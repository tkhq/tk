//! Lists secrets, resolves names, and delivers exported secret values.

use std::path::PathBuf;

use anyhow::{Context, Error, Result};
use serde_json::{json, to_value};
use turnkey_client::generated::{
    ListSecretsRequest, ListSecretsResponse, SecretMetadata, external::options::v1::Pagination,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    Listing, SecretOutput,
    input::{SecretName, SecretRef, UniqueKeyValues, quorum_for},
};
use crate::{
    auth::{ResolvedAuth, SecureCreateError, build_turnkey_client, secure_create, state_dir},
    errors::{InvalidInput, MissingResource},
    export::{Binding, ExportTarget, Exported, SECRET_EXPORT, export_value, remove, strip_result},
    operations::{OperationOutput, query},
};

pub(super) async fn list(
    auth: ResolvedAuth,
    limit: u32,
    listing: Listing,
) -> Result<OperationOutput> {
    let limit = limit as usize;
    let (secrets, next_cursor) = match listing {
        Listing::Filtered { after, selector } => {
            let mut secrets = list_all(&auth, after, Some(limit + 1), |secret| {
                selector.matches(secret)
            })
            .await?;
            let next_cursor = (secrets.len() > limit).then(|| {
                secrets.pop();
                secrets.last().map(|secret| secret.secret_id.clone())
            });
            (secrets, next_cursor.flatten())
        }
        Listing::Page(cursor) => {
            let ResolvedAuth {
                org_id,
                api_base_url,
                stamper,
                ..
            } = auth;
            let client = build_turnkey_client(stamper, &api_base_url)?;
            let ListSecretsResponse { secrets } = client
                .list_secrets(ListSecretsRequest {
                    organization_id: org_id.to_string(),
                    pagination_options: Some(Pagination {
                        limit: limit.to_string(),
                        before: String::new(),
                        after: cursor.map(|id| id.to_string()).unwrap_or_default(),
                    }),
                })
                .await?;
            let next_cursor = (secrets.len() == limit)
                .then(|| secrets.last().map(|secret| secret.secret_id.clone()))
                .flatten();
            (secrets, next_cursor)
        }
    };
    Ok(OperationOutput::result(
        "secret.list",
        json!({"secrets": to_value(secrets)?, "nextCursor": next_cursor}),
    ))
}

pub(super) async fn list_all(
    auth: &ResolvedAuth,
    after: Option<Uuid>,
    cap: Option<usize>,
    mut keep: impl FnMut(&SecretMetadata) -> bool,
) -> Result<Vec<SecretMetadata>> {
    let mut secrets = Vec::new();
    let mut request = ListSecretsRequest {
        organization_id: auth.org_id.to_string(),
        pagination_options: Some(Pagination {
            limit: "100".into(),
            before: String::new(),
            after: after.map(|id| id.to_string()).unwrap_or_default(),
        }),
    };
    loop {
        let ListSecretsResponse { secrets: page } =
            query("/public/v1/query/list_secrets", &request, auth).await?;
        let full = page.len() == 100;
        if full
            && let Some(pagination) = &mut request.pagination_options
            && let Some(last) = page.last()
        {
            pagination.after = last.secret_id.clone();
        }
        let room = cap.map_or(usize::MAX, |cap| cap - secrets.len());
        secrets.extend(page.into_iter().filter(&mut keep).take(room));
        if !full || cap.is_some_and(|cap| secrets.len() >= cap) {
            break;
        }
    }
    Ok(secrets)
}

pub(super) async fn resolve_name(auth: &ResolvedAuth, name: SecretName) -> Result<Uuid> {
    let matches = list_all(auth, None, None, |secret| {
        secret.name.as_deref() == Some(name.as_str())
    })
    .await?;
    match matches.as_slice() {
        [] => Err(MissingResource::new("secret", name).into()),
        [one] => Uuid::parse_str(&one.secret_id).context("secret id from the API is not a UUID"),
        many => Err(InvalidInput(format!(
            "{} secrets are named {name}; export by id instead: {}",
            many.len(),
            many.iter()
                .map(|secret| secret.secret_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .into()),
    }
}

pub(super) async fn run(
    auth: ResolvedAuth,
    secret: SecretRef,
    out: Option<PathBuf>,
    context: UniqueKeyValues,
) -> Result<SecretOutput> {
    let quorum = quorum_for(auth.api_base_url.as_str())?;
    let state_dir = state_dir()?;
    let secret_id = match secret {
        SecretRef::Id(id) => id,
        SecretRef::Name(name) => resolve_name(&auth, name).await?,
    };
    let binding = Binding::of(&auth);
    let pending_dir = binding.pending_dir(&state_dir);
    let target = ExportTarget::Secret {
        id: secret_id,
        context: context.into(),
    };
    match export_value(&pending_dir, &quorum, binding, &auth, target).await? {
        Exported::Decrypted {
            record,
            value,
            consumed,
        } => {
            let delivered = deliver(record, value, out).await?;
            if let Some(path) = consumed {
                remove(&path).await?;
            }
            Ok(delivered)
        }
        Exported::Pending(record) => Ok(record.into()),
    }
}

async fn deliver(
    record: OperationOutput,
    value: Zeroizing<String>,
    out: Option<PathBuf>,
) -> Result<SecretOutput> {
    let mut data = record.into_data();
    strip_result(&mut data);
    match out {
        Some(path) => {
            secure_create(&path, value.as_bytes())
                .await
                .map_err(|error| match error {
                    SecureCreateError::Exists => Error::new(InvalidInput(format!(
                        "refusing to overwrite {}",
                        path.display()
                    ))),
                    SecureCreateError::Io(error) => {
                        Error::new(error).context(format!("write {}", path.display()))
                    }
                })?;
            data["out"] = path.to_string_lossy().into();
            Ok(OperationOutput::result(SECRET_EXPORT, data).into())
        }
        None => {
            data["value"] = value.as_str().into();
            Ok(SecretOutput {
                record: OperationOutput::result(SECRET_EXPORT, data),
                plain: Some(value),
            })
        }
    }
}
