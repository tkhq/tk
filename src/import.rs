use std::{
    fmt::{self, Display, Formatter},
    path::Path,
};

use anyhow::{Context, Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::to_vec;
use sha2::{Digest, Sha256};
use tokio::try_join;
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
    errors::{ActivityError, ActivityErrorKind, InvalidInput},
    export::{Binding, discard, read_usable, remove_unusable},
    operations::{OperationOutput, observed, query, query_activity, submit_activity},
    path_segment::{PathSegment, json_file},
    resources::Name,
    secrets::input::quorum_for,
};

const NEXT_STEP: &str = "After approval, run the same import command again.";

pub enum ImportTarget {
    Wallet {
        name: Name,
        mnemonic: Zeroizing<String>,
    },
    PrivateKey {
        name: Name,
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
    fn is_recorded_by(&self, recorded: &RecordedImport) -> bool {
        match (self, recorded) {
            (Self::Wallet { name, mnemonic: _ }, RecordedImport::Wallet(recorded))
            | (Self::PrivateKey { name, .. }, RecordedImport::PrivateKey(recorded)) => {
                name == recorded
            }
            _ => false,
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
            hex::encode(Sha256::digest(name.as_str()))
        )
    }
}

impl PathSegment for PendingStem<'_> {}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum RecordedImport {
    Wallet(Name),
    PrivateKey(Name),
}

struct Version1;

impl Serialize for Version1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(1)
    }
}

impl<'de> Deserialize<'de> for Version1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u32::deserialize(deserializer)? {
            1 => Ok(Self),
            version => Err(D::Error::custom(format!("unsupported version {version}"))),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingImport {
    version: Version1,
    binding: Binding,
    import: RecordedImport,
    activity_id: String,
}

impl PendingImport {
    async fn load(path: &Path, binding: &Binding, target: &ImportTarget) -> Result<Option<Self>> {
        let Some(state) = read_usable::<Self>(path).await? else {
            return Ok(None);
        };
        if state.binding != *binding {
            return Err(InvalidInput(format!(
                "pending import state {} belongs to a different organization, API base URL, or credential; resume it with the identity that started it",
                path.display()
            ))
            .into());
        }
        if !target.is_recorded_by(&state.import) {
            remove_unusable(path, format!("it does not record an import of {target}")).await?;
            return Ok(None);
        }
        Ok(Some(state))
    }

    async fn create(&self, path: &Path, target: &ImportTarget) -> Result<()> {
        if let Some(dir) = path.parent() {
            secure_create_dir_all(dir).await?;
        }
        secure_create(path, &to_vec(self)?)
            .await
            .map_err(|error| match error {
                SecureCreateError::Exists => InvalidInput(format!(
                    "another import of {target} is already pending; run the command again to continue it"
                ))
                .into(),
                SecureCreateError::Io(error) => {
                    Error::new(error).context("write pending import state")
                }
            })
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
    let (command, init_type, init_result) = match &target {
        ImportTarget::Wallet { .. } => (
            "wallet.import",
            "ACTIVITY_TYPE_INIT_IMPORT_WALLET",
            "initImportWalletResult",
        ),
        ImportTarget::PrivateKey { .. } => (
            "private-key.import",
            "ACTIVITY_TYPE_INIT_IMPORT_PRIVATE_KEY",
            "initImportPrivateKeyResult",
        ),
    };
    let org_id = auth.org_id.to_string();
    let binding = Binding::of(&auth)?;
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

    let init = match &saved {
        Some(state) => match observed(command, query_activity(&auth, &state.activity_id).await?) {
            Ok(record) => record,
            Err(error) => {
                discard(&path).await;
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
            let activity_id = init
                .pending_activity_id()
                .map(str::to_owned)
                .ok_or_else(|| {
                    ActivityError::new(
                        ActivityErrorKind::MalformedResponse,
                        "pending init-import has no activity id",
                    )
                })?;
            let state = PendingImport {
                version: Version1,
                binding,
                import: match &target {
                    ImportTarget::Wallet { name, mnemonic: _ } => {
                        RecordedImport::Wallet(name.clone())
                    }
                    ImportTarget::PrivateKey { name, .. } => {
                        RecordedImport::PrivateKey(name.clone())
                    }
                },
                activity_id,
            };
            state.create(&path, &target).await.with_context(|| {
                format!(
                    "save init-import activity {}; reject it and run the import again",
                    state.activity_id
                )
            })?;
        }
        return Ok(init.map_data(|data| data["nextStep"] = NEXT_STEP.into()));
    }
    let mut client = ImportClient::new(&quorum)?;
    let encrypted = (|| -> Result<String> {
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
        Ok(match &target {
            ImportTarget::Wallet { name: _, mnemonic } => {
                client.encrypt_wallet_with_bundle(mnemonic.as_str(), bundle, &org_id, &user_id)?
            }
            ImportTarget::PrivateKey { key, .. } => {
                client.encrypt_private_key_with_bundle(key.as_slice(), bundle, &org_id, &user_id)?
            }
        })
    })();
    let encrypted_bundle = match encrypted {
        Ok(encrypted_bundle) => encrypted_bundle,
        Err(error) => {
            if saved.is_some() {
                discard(&path).await;
            }
            return Err(error);
        }
    };
    let described = saved.is_some().then(|| target.to_string());
    let imported = match target {
        ImportTarget::Wallet { name, mnemonic } => {
            drop(mnemonic);
            submit_activity(
                &auth,
                command,
                "import_wallet",
                "ACTIVITY_TYPE_IMPORT_WALLET",
                &ImportWalletIntent {
                    user_id,
                    wallet_name: name.into(),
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
            drop(key);
            submit_activity(
                &auth,
                command,
                "import_private_key",
                "ACTIVITY_TYPE_IMPORT_PRIVATE_KEY",
                &ImportPrivateKeyIntent {
                    user_id,
                    private_key_name: name.into(),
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
    if let Some(described) = described
        && !discard(&path).await
    {
        return Ok(imported.map_data(|data| {
            data["nextStep"] = format!(
                "Delete {} before importing another {described}.",
                path.display()
            )
            .into();
        }));
    }
    Ok(imported)
}

#[cfg(test)]
mod tests;
