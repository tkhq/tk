//! Exports key material to a one-time recipient key. Pending exports persist
//! that key so the same command can resume after approval.

use std::{
    fmt::Display,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Error, Result};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_slice, json, to_vec};
use tokio::fs;
use tracing::warn;
use turnkey_client::generated::immutable::{
    activity::v1::{ExportSecretParams, ExportSecretsIntent},
    models::v1::{KeyValue, TransportEncryptionSuite},
};
use turnkey_enclave_encrypt::{QuorumPublicKey, client::ExportClient};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{ResolvedAuth, SecureCreateError, secure_create, secure_create_dir_all},
    errors::{ActivityError, ActivityErrorKind, InvalidInput, Malformed},
    operations::{OperationOutput, observed, query_activity, submit_activity},
};

pub(crate) const SECRET_EXPORT: &str = "secret.export";
const NEXT_STEP: &str = "After approval, run the same export command again.";

/// Key material to export, with the request fields its activity takes.
pub(crate) enum ExportTarget {
    Secret { id: Uuid, context: Vec<KeyValue> },
}

impl ExportTarget {
    fn resource(&self) -> Resource {
        match self {
            Self::Secret { id, context: _ } => Resource::Secret(*id),
        }
    }

    async fn submit(self, auth: &ResolvedAuth, target_public_key: String) -> Result<Value> {
        let submitted = match self {
            Self::Secret { id, context } => {
                submit_activity(
                    auth,
                    SECRET_EXPORT,
                    "export_secrets",
                    "ACTIVITY_TYPE_EXPORT_SECRETS",
                    &ExportSecretsIntent {
                        secrets: vec![ExportSecretParams {
                            secret_id: id.to_string(),
                            target_public_key,
                            encryption_suite: TransportEncryptionSuite::EnclaveEncryptV1,
                            request_context: context,
                        }],
                    },
                )
                .await?
            }
        };
        Ok(submitted.into_data())
    }
}

#[derive(Clone, Copy)]
enum Resource {
    Secret(Uuid),
}

impl Resource {
    fn command(self) -> &'static str {
        match self {
            Self::Secret(_) => SECRET_EXPORT,
        }
    }

    fn pending_path(self, dir: &Path) -> PathBuf {
        match self {
            Self::Secret(id) => dir.join(format!("{id}.json")),
        }
    }

    /// Builds the export result while retaining ciphertext for decryption.
    fn record_data(self, response: Value) -> Value {
        let activity = &response["activity"];
        let activity = json!({
            "id": activity["id"],
            "status": activity["status"],
            "type": activity["type"],
            "result": activity["result"],
        });
        match self {
            Self::Secret(id) => json!({"secretId": id, "activity": activity}),
        }
    }

    fn decrypt(
        self,
        mut recipient: ExportClient,
        record: &OperationOutput,
        org_id: Uuid,
    ) -> Result<Zeroizing<String>> {
        let value = match self {
            Self::Secret(_) => {
                let bundle =
                    record.data()["activity"]["result"]["exportSecretsResult"]["secretPayloads"]
                        .as_array()
                        .and_then(|payloads| match payloads.as_slice() {
                            [Value::String(bundle)] => Some(bundle.as_str()),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            ActivityError::new(
                                ActivityErrorKind::MalformedResponse,
                                "export result did not contain exactly one payload",
                            )
                        })?;
                recipient.decrypt_secret(bundle, org_id.to_string())?
            }
        };
        if value.is_empty() {
            return Err(ActivityError::new(
                ActivityErrorKind::MalformedResponse,
                "exported secret is empty",
            )
            .into());
        }
        Ok(value)
    }
}

/// Identifies the credential and endpoint that own a pending export.
#[derive(Clone)]
pub(crate) struct Binding {
    organization_id: Uuid,
    api_base_url: String,
    api_public_key: String,
}

impl Binding {
    pub(crate) fn of(auth: &ResolvedAuth) -> Self {
        Self {
            organization_id: auth.org_id,
            api_base_url: auth.api_base_url.as_str().trim_end_matches('/').to_owned(),
            api_public_key: hex::encode(auth.stamper.compressed_public_key()),
        }
    }

    pub(crate) fn pending_dir(&self, state: &Path) -> PathBuf {
        state
            .join("secrets/pending")
            .join(self.organization_id.to_string())
            .join(&self.api_public_key)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingExport {
    version: u32,
    organization_id: Uuid,
    api_base_url: String,
    api_public_key: String,
    secret_id: Uuid,
    activity_id: String,
    target_public_key: String,
    key_material: Zeroizing<String>,
}

impl PendingExport {
    async fn load(path: &Path, binding: &Binding) -> Result<Option<Self>> {
        let bytes = match fs::read(path).await {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        };
        let state: Self = from_slice(&bytes).map_err(|error| {
            Malformed::new(
                format!(
                    "pending export state {} is malformed; delete it to start over",
                    path.display()
                ),
                error,
            )
        })?;
        if state.version != 1 {
            return Err(InvalidInput(format!(
                "pending export state {} has unsupported version {}",
                path.display(),
                state.version
            ))
            .into());
        }
        let mismatch: Option<(&str, &dyn Display, &dyn Display)> =
            if state.organization_id != binding.organization_id {
                Some((
                    "organization",
                    &state.organization_id,
                    &binding.organization_id,
                ))
            } else if state.api_base_url != binding.api_base_url {
                Some(("API base URL", &state.api_base_url, &binding.api_base_url))
            } else if state.api_public_key != binding.api_public_key {
                Some(("credential", &state.api_public_key, &binding.api_public_key))
            } else {
                None
            };
        if let Some((field, stored, current)) = mismatch {
            return Err(InvalidInput(format!(
                r#"pending export state {} belongs to a different {field} ({stored}, not {current}); resume it with the identity that started it"#,
                path.display()
            ))
            .into());
        }
        Ok(Some(state))
    }

    async fn create(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            secure_create_dir_all(parent).await?;
        }
        let bytes = Zeroizing::new(to_vec(self)?);
        secure_create(path, &bytes).await.map_err(|error| match error {
            SecureCreateError::Exists => InvalidInput(
                "another export of this secret is already pending; run the command again to continue it".into(),
            )
            .into(),
            SecureCreateError::Io(error) => Error::new(error).context("write pending export state"),
        })
    }

    fn recipient(&self, path: &Path, quorum: &QuorumPublicKey) -> Result<ExportClient> {
        let ikm = Zeroizing::new(hex::decode(&*self.key_material).map_err(|error| {
            Malformed::new(
                format!(
                    "pending export state {} has invalid key material; delete it to start over",
                    path.display()
                ),
                error,
            )
        })?);
        if ikm.len() != 32 {
            return Err(InvalidInput(format!(
                "pending export state {} key material must be 32 bytes",
                path.display()
            ))
            .into());
        }
        let recipient = ExportClient::dangerous_from_bytes(&*ikm, quorum)?;
        if recipient.target_public_key()? != self.target_public_key {
            return Err(InvalidInput(format!(
                "pending export state {} key material does not match its target key",
                path.display()
            ))
            .into());
        }
        Ok(recipient)
    }
}

pub(crate) enum Exported {
    Pending(OperationOutput),
    Decrypted {
        record: OperationOutput,
        value: Zeroizing<String>,
        consumed: Option<PathBuf>,
    },
}

pub(crate) async fn export_value(
    pending_dir: &Path,
    quorum: &QuorumPublicKey,
    binding: Binding,
    auth: &ResolvedAuth,
    target: ExportTarget,
) -> Result<Exported> {
    let resource = target.resource();
    let path = resource.pending_path(pending_dir);

    if let Some(state) = PendingExport::load(&path, &binding).await? {
        let fetched = query_activity(auth, &state.activity_id).await?;
        let record = match observed(resource.command(), resource.record_data(fetched)) {
            Ok(record) => record,
            Err(error) => {
                if let Err(remove_error) = remove(&path).await {
                    warn!(?remove_error, "pending export state was left behind");
                }
                return Err(error);
            }
        };
        if record.is_pending() {
            return Ok(Exported::Pending(pending(resource, record)));
        }
        let recipient = state.recipient(&path, quorum)?;
        let value = resource
            .decrypt(recipient, &record, auth.org_id)
            .with_context(|| {
                format!(
                    "decrypt the completed export; delete {} to start a new export",
                    path.display()
                )
            })?;
        return Ok(Exported::Decrypted {
            record,
            value,
            consumed: Some(path),
        });
    }

    let mut ikm = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *ikm);
    let recipient = ExportClient::dangerous_from_bytes(*ikm, quorum)?;
    let target_public_key = recipient.target_public_key()?;
    let submitted = target.submit(auth, target_public_key.clone()).await?;
    let record = OperationOutput::result(resource.command(), resource.record_data(submitted));
    if record.is_pending() {
        let activity_id = record.data()["activity"]["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| {
                ActivityError::new(
                    ActivityErrorKind::MalformedResponse,
                    "pending export has no activity id",
                )
            })?;
        let Resource::Secret(secret_id) = resource;
        let state = PendingExport {
            version: 1,
            organization_id: binding.organization_id,
            api_base_url: binding.api_base_url,
            api_public_key: binding.api_public_key,
            secret_id,
            target_public_key,
            key_material: Zeroizing::new(hex::encode(ikm.as_slice())),
            activity_id,
        };
        state.create(&path).await.with_context(|| {
            format!(
                "save the recovery key for export activity {}; that export cannot be finished, so reject it and run a new export",
                state.activity_id
            )
        })?;
        return Ok(Exported::Pending(pending(resource, record)));
    }
    let value = resource.decrypt(recipient, &record, auth.org_id)?;
    Ok(Exported::Decrypted {
        record,
        value,
        consumed: None,
    })
}

pub(crate) async fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

fn pending(resource: Resource, record: OperationOutput) -> OperationOutput {
    let mut data = record.into_data();
    strip_result(&mut data);
    data["nextStep"] = NEXT_STEP.into();
    OperationOutput::result(resource.command(), data)
}

/// Removes ciphertext from command output.
pub(crate) fn strip_result(data: &mut Value) {
    if let Some(activity) = data["activity"].as_object_mut() {
        activity.remove("result");
    }
}

#[cfg(test)]
mod tests;
