//! Imports wallets and private keys; only ciphertext leaves this process.

use std::{
    fmt::{self, Display, Formatter},
    io::ErrorKind,
    path::Path,
};

use anyhow::{Context, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{from_slice, to_vec};
use sha2::{Digest, Sha256};
use tokio::{fs, try_join};
use tracing::warn;
use turnkey_client::generated::{
    GetWhoamiRequest, GetWhoamiResponse,
    immutable::{
        activity::v1::{
            ImportPrivateKeyIntent, ImportWalletIntent, InitImportPrivateKeyIntent,
            InitImportWalletIntent,
        },
        common::v1::{AddressFormat, Curve},
    },
};
use turnkey_enclave_encrypt::client::ImportClient;
use zeroize::Zeroizing;

use crate::{
    auth::{ResolvedAuth, SecureCreateError, secure_create, secure_create_dir_all, state_dir},
    errors::{ActivityError, ActivityErrorKind, InvalidInput, Malformed},
    export::{Binding, remove},
    operations::{OperationOutput, observed, query, query_activity, submit_activity},
    path_segment::{PathSegment, json_file},
    secrets::input::quorum_for,
};

const NEXT_STEP: &str = "After approval, run the same import command again.";

pub enum ImportTarget {
    Wallet {
        name: String,
        mnemonic: Zeroizing<String>,
    },
    PrivateKey {
        name: String,
        curve: Curve,
        address_formats: Vec<AddressFormat>,
        key: Zeroizing<[u8; 32]>,
    },
}

impl Display for ImportTarget {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wallet { name, mnemonic: _ } => write!(f, "wallet {name}"),
            Self::PrivateKey { name, .. } => write!(f, "private key {name}"),
        }
    }
}

impl ImportTarget {
    fn command(&self) -> &'static str {
        match self {
            Self::Wallet { .. } => "wallet.import",
            Self::PrivateKey { .. } => "private-key.import",
        }
    }
}

struct PendingStem<'a>(&'a ImportTarget);

impl Display for PendingStem<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (kind, name) = match self.0 {
            ImportTarget::Wallet { name, mnemonic: _ } => ("wallet", name),
            ImportTarget::PrivateKey { name, .. } => ("private-key", name),
        };
        write!(
            f,
            "import-{kind}-{}",
            hex::encode(Sha256::digest(name.as_bytes()))
        )
    }
}

impl PathSegment for PendingStem<'_> {}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingImport {
    version: u32,
    binding: Binding,
    import: String,
    activity_id: String,
}

impl PendingImport {
    async fn load(path: &Path, binding: &Binding, target: &ImportTarget) -> Result<Option<Self>> {
        let bytes = match fs::read(path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        };
        let state: Self = from_slice(&bytes).map_err(|error| {
            Malformed::new(
                format!(
                    "pending import state {} is malformed; delete it to start over",
                    path.display()
                ),
                error,
            )
        })?;
        if state.version != 1 {
            return Err(InvalidInput(format!(
                "pending import state {} has unsupported version {}",
                path.display(),
                state.version
            ))
            .into());
        }
        if state.binding != *binding {
            return Err(InvalidInput(format!(
                "pending import state {} belongs to a different organization, API base URL, or credential; resume it with the identity that started it",
                path.display()
            ))
            .into());
        }
        if state.import != target.to_string() {
            return Err(InvalidInput(format!(
                "pending import state {} does not record an import of {target}; delete it to start over",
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
        secure_create(path, &to_vec(self)?)
            .await
            .map_err(|error| match error {
                SecureCreateError::Exists => InvalidInput(format!(
                    "another import of {} is already pending; run the command again to continue it",
                    self.import
                ))
                .into(),
                SecureCreateError::Io(error) => {
                    Error::new(error).context("write pending import state")
                }
            })
    }
}

pub(crate) fn parse_import_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        Err("name must not be blank".into())
    } else {
        Ok(raw.to_owned())
    }
}

pub(crate) fn parse_curve(value: &str) -> Result<Curve, String> {
    Curve::from_str_name(value)
        .filter(|curve| *curve != Curve::Unspecified)
        .ok_or_else(|| format!("unknown curve {value:?}; expected a CURVE_ name"))
}

pub(crate) fn parse_address_format(value: &str) -> Result<AddressFormat, String> {
    AddressFormat::from_str_name(value)
        .filter(|format| *format != AddressFormat::Unspecified)
        .ok_or_else(|| {
            format!("unknown address format {value:?}; expected an ADDRESS_FORMAT_ name")
        })
}

pub(crate) async fn import(auth: ResolvedAuth, target: ImportTarget) -> Result<OperationOutput> {
    let quorum = quorum_for(auth.api_base_url.as_str())?;
    let command = target.command();
    let org_id = auth.org_id.to_string();
    let binding = Binding::of(&auth);
    let path = json_file(&binding.pending_dir(&state_dir()?), &PendingStem(&target));
    let whoami = GetWhoamiRequest {
        organization_id: org_id.clone(),
    };
    let (
        saved,
        GetWhoamiResponse {
            organization_id: _,
            organization_name: _,
            user_id,
            username: _,
        },
    ) = try_join!(
        PendingImport::load(&path, &binding, &target),
        query("/public/v1/query/whoami", &whoami, &auth),
    )?;

    let (init_type, init_result) = match &target {
        ImportTarget::Wallet { .. } => {
            ("ACTIVITY_TYPE_INIT_IMPORT_WALLET", "initImportWalletResult")
        }
        ImportTarget::PrivateKey { .. } => (
            "ACTIVITY_TYPE_INIT_IMPORT_PRIVATE_KEY",
            "initImportPrivateKeyResult",
        ),
    };
    let init = match &saved {
        Some(state) => match observed(command, query_activity(&auth, &state.activity_id).await?) {
            Ok(record) => record,
            Err(error) => {
                if let Err(remove_error) = remove(&path).await {
                    warn!(?remove_error, "pending import state was left behind");
                }
                return Err(error);
            }
        },
        None => match &target {
            ImportTarget::Wallet { .. } => {
                submit_activity(
                    &auth,
                    command,
                    "init_import_wallet",
                    init_type,
                    &InitImportWalletIntent {
                        user_id: user_id.clone(),
                    },
                )
                .await?
            }
            ImportTarget::PrivateKey { .. } => {
                submit_activity(
                    &auth,
                    command,
                    "init_import_private_key",
                    init_type,
                    &InitImportPrivateKeyIntent {
                        user_id: user_id.clone(),
                    },
                )
                .await?
            }
        },
    };
    let activity = &init.data()["activity"];
    if init.is_pending() {
        if saved.is_none() {
            let activity_id = activity["id"].as_str().map(str::to_owned).ok_or_else(|| {
                ActivityError::new(
                    ActivityErrorKind::MalformedResponse,
                    "pending init import has no activity id",
                )
            })?;
            let state = PendingImport {
                version: 1,
                binding,
                import: target.to_string(),
                activity_id,
            };
            state.create(&path).await.with_context(|| {
                format!(
                    "save init-import activity {}; reject it and run the import again",
                    state.activity_id
                )
            })?;
        }
        let mut data = init.into_data();
        data["nextStep"] = NEXT_STEP.into();
        return Ok(OperationOutput::result(command, data));
    }
    let bundle = match (
        activity["id"].as_str(),
        activity["type"].as_str(),
        activity["result"][init_result]["importBundle"].as_str(),
    ) {
        (_, Some(kind), Some(bundle)) if kind == init_type => bundle,
        (Some(id), _, _) => {
            return Err(ActivityError::new(
                ActivityErrorKind::MalformedResponse,
                format!("activity {id} is not a completed {init_type} activity"),
            )
            .into());
        }
        (None, _, _) => {
            return Err(ActivityError::new(
                ActivityErrorKind::MalformedResponse,
                format!("{init_type} response has no activity id"),
            )
            .into());
        }
    };

    let described = target.to_string();
    let mut client = ImportClient::new(&quorum)?;
    let imported = match target {
        ImportTarget::Wallet { name, mnemonic } => {
            let encrypted_bundle =
                client.encrypt_wallet_with_bundle(mnemonic.as_str(), bundle, &org_id, &user_id)?;
            drop(mnemonic);
            submit_activity(
                &auth,
                command,
                "import_wallet",
                "ACTIVITY_TYPE_IMPORT_WALLET",
                &ImportWalletIntent {
                    user_id,
                    wallet_name: name,
                    encrypted_bundle,
                    accounts: Vec::new(),
                },
            )
            .await?
        }
        ImportTarget::PrivateKey {
            name,
            curve,
            address_formats,
            key,
        } => {
            let encrypted_bundle = client.encrypt_private_key_with_bundle(
                key.as_slice(),
                bundle,
                &org_id,
                &user_id,
            )?;
            drop(key);
            submit_activity(
                &auth,
                command,
                "import_private_key",
                "ACTIVITY_TYPE_IMPORT_PRIVATE_KEY",
                &ImportPrivateKeyIntent {
                    user_id,
                    private_key_name: name,
                    encrypted_bundle,
                    curve,
                    address_formats,
                },
            )
            .await?
        }
    };
    // The saved init activity is spent only once the import is submitted, so a
    // failed submission can be retried; failing to remove it must not report
    // the import as failed.
    if saved.is_some()
        && let Err(remove_error) = remove(&path).await
    {
        warn!(?remove_error, "pending import state was left behind");
        let mut data = imported.into_data();
        data["nextStep"] = format!(
            "Delete {} before importing another {described}.",
            path.display()
        )
        .into();
        return Ok(OperationOutput::result(command, data));
    }
    Ok(imported)
}
