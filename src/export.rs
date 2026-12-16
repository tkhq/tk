//! Exports key material; rerunning a pending export's command finishes it.

use std::{
    fmt::{self, Display, Formatter},
    fs::symlink_metadata,
    io::ErrorKind,
    mem::take,
    path::{Path, PathBuf},
};

use anyhow::{Context, Error, Result};
use clap::ValueEnum;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, from_slice, json, to_vec};
use sha2::{Digest, Sha256};
use ssh_key::private::Ed25519Keypair;
use tokio::fs;
use tracing::warn;
use turnkey_client::generated::immutable::{
    activity::v1::{
        ExportPrivateKeyIntent, ExportSecretParams, ExportSecretsIntent, ExportWalletAccountIntent,
        ExportWalletIntent,
    },
    common::v1::Curve,
    models::v1::{KeyValue, TransportEncryptionSuite},
};
use turnkey_enclave_encrypt::{QuorumPublicKey, client::ExportClient};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{ResolvedAuth, SecureCreateError, secure_create, secure_create_dir_all, state_dir},
    errors::{ActivityError, ActivityErrorKind, InvalidInput, Malformed},
    operations::{OperationOutput, observed, query_activity, submit_activity},
    path_segment::{PathSegment, child, json_file},
    sessions::public_key::CompressedPublicKey,
};

const NEXT_STEP: &str = "After approval, run the same export command again.";

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(test, derive(PartialEq))]
pub enum KeyFormat {
    #[default]
    Hexadecimal,
    Solana,
}

impl KeyFormat {
    fn encode(self, key: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
        match self {
            Self::Hexadecimal => Ok(Zeroizing::new(hex::encode(&*key))),
            Self::Solana => {
                let seed = seed(&key)?;
                let public = Ed25519Keypair::from_seed(seed).public.0;
                let mut keypair = Zeroizing::new([0u8; 64]);
                keypair[..32].copy_from_slice(seed);
                keypair[32..].copy_from_slice(&public);
                Ok(Zeroizing::new(bs58::encode(&*keypair).into_string()))
            }
        }
    }

    pub(crate) fn account(self, address: String) -> Result<AccountKey> {
        match self {
            Self::Hexadecimal => Ok(AccountKey::Hexadecimal(address)),
            Self::Solana => match bs58::decode(&address)
                .into_vec()
                .ok()
                .and_then(|public| <[u8; 32]>::try_from(public).ok())
            {
                Some(public) => Ok(AccountKey::Solana { address, public }),
                None => Err(InvalidInput(format!(
                    "{address} is not a Solana address; export it with --key-format hexadecimal"
                ))
                .into()),
            },
        }
    }

    pub(crate) fn curve(self, curve: Curve) -> Result<Curve> {
        match (self, curve) {
            (Self::Solana, Curve::Ed25519) | (Self::Hexadecimal, _) => Ok(curve),
            (Self::Solana, _) => Err(InvalidInput(format!(
                "--key-format solana needs a CURVE_ED25519 key, not {}",
                curve.as_str_name()
            ))
            .into()),
        }
    }

    pub(crate) fn decode(self, text: &str) -> Result<Zeroizing<[u8; 32]>> {
        let key = match self {
            // Decode errors quote a character of the key, so they are not kept as a source.
            Self::Hexadecimal => Zeroizing::new(
                hex::decode(text.strip_prefix("0x").unwrap_or(text))
                    .map_err(|_key_bearing| InvalidInput("private key is not valid hex".into()))?,
            ),
            Self::Solana => {
                let mut decoded =
                    Zeroizing::new(bs58::decode(text).into_vec().map_err(|_key_bearing| {
                        InvalidInput("private key is not valid base58".into())
                    })?);
                if decoded.len() == 64 {
                    let derived = Ed25519Keypair::from_seed(seed(&decoded[..32])?).public;
                    if decoded[32..] != derived.0[..] {
                        return Err(InvalidInput(
                            "Solana keypair's public key does not match its private key".into(),
                        )
                        .into());
                    }
                    decoded.truncate(32);
                }
                decoded
            }
        };
        Ok(Zeroizing::new(*seed(&key)?))
    }
}

pub enum AccountKey {
    Hexadecimal(String),
    Solana { address: String, public: [u8; 32] },
}

impl AccountKey {
    fn address(&self) -> &str {
        match self {
            Self::Hexadecimal(address) | Self::Solana { address, public: _ } => address,
        }
    }

    fn encode(&self, key: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
        match self {
            Self::Hexadecimal(_) => KeyFormat::Hexadecimal.encode(key),
            Self::Solana { address, public } => {
                if Ed25519Keypair::from_seed(seed(&key)?).public.0 != *public {
                    return Err(ActivityError::new(
                        ActivityErrorKind::MalformedResponse,
                        format!("exported key does not derive Solana address {address}"),
                    )
                    .into());
                }
                KeyFormat::Solana.encode(key)
            }
        }
    }
}

fn seed(key: &[u8]) -> Result<&[u8; 32]> {
    key.try_into()
        .map_err(|_wrong_length| InvalidInput("private key must be 32 bytes".into()).into())
}

pub enum ExportTarget {
    Secret { id: Uuid, context: Vec<KeyValue> },
    Wallet(Uuid),
    WalletAccount(AccountKey),
    PrivateKey { id: Uuid, format: KeyFormat },
}

impl ExportTarget {
    fn command(&self) -> &'static str {
        match self {
            Self::Secret { .. } => "secret.export",
            Self::Wallet(_) => "wallet.export",
            Self::WalletAccount(_) => "wallet.account.export",
            Self::PrivateKey { .. } => "private-key.export",
        }
    }

    async fn submit(
        &mut self,
        auth: &ResolvedAuth,
        command: &'static str,
        target_public_key: String,
    ) -> Result<Value> {
        let submitted = match self {
            Self::Secret { id, context } => {
                submit_activity(
                    auth,
                    command,
                    "export_secrets",
                    "ACTIVITY_TYPE_EXPORT_SECRETS",
                    &ExportSecretsIntent {
                        secrets: vec![ExportSecretParams {
                            secret_id: id.to_string(),
                            target_public_key,
                            encryption_suite: TransportEncryptionSuite::EnclaveEncryptV1,
                            request_context: take(context),
                        }],
                    },
                )
                .await?
            }
            Self::Wallet(id) => {
                submit_activity(
                    auth,
                    command,
                    "export_wallet",
                    "ACTIVITY_TYPE_EXPORT_WALLET",
                    &ExportWalletIntent {
                        wallet_id: id.to_string(),
                        target_public_key,
                        language: None,
                    },
                )
                .await?
            }
            Self::WalletAccount(account) => {
                submit_activity(
                    auth,
                    command,
                    "export_wallet_account",
                    "ACTIVITY_TYPE_EXPORT_WALLET_ACCOUNT",
                    &ExportWalletAccountIntent {
                        address: account.address().to_owned(),
                        target_public_key,
                    },
                )
                .await?
            }
            Self::PrivateKey { id, format: _ } => {
                submit_activity(
                    auth,
                    command,
                    "export_private_key",
                    "ACTIVITY_TYPE_EXPORT_PRIVATE_KEY",
                    &ExportPrivateKeyIntent {
                        private_key_id: id.to_string(),
                        target_public_key,
                    },
                )
                .await?
            }
        };
        Ok(submitted.into_data())
    }
}

impl Display for ExportTarget {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret { id, context: _ } => write!(f, "secret {id}"),
            Self::Wallet(id) => write!(f, "wallet {id}"),
            Self::WalletAccount(account) => write!(f, "wallet account {}", account.address()),
            Self::PrivateKey { id, format: _ } => write!(f, "private key {id}"),
        }
    }
}

struct PendingStem<'a>(&'a ExportTarget);

impl Display for PendingStem<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.0 {
            ExportTarget::Secret { id, context: _ } => write!(f, "{id}"),
            ExportTarget::Wallet(id) => write!(f, "wallet-{id}"),
            ExportTarget::WalletAccount(account) => write!(
                f,
                "wallet-account-{}",
                hex::encode(Sha256::digest(account.address()))
            ),
            ExportTarget::PrivateKey { id, format: _ } => write!(f, "private-key-{id}"),
        }
    }
}

impl PathSegment for PendingStem<'_> {}

impl ExportTarget {
    fn noun(&self) -> &'static str {
        match self {
            Self::Secret { .. } => "secret",
            Self::Wallet(_) => "wallet",
            Self::WalletAccount(_) => "wallet account",
            Self::PrivateKey { .. } => "private key",
        }
    }

    fn pending_path(&self, dir: &Path) -> PathBuf {
        json_file(dir, &PendingStem(self))
    }

    /// Builds the export result while retaining ciphertext for decryption.
    fn record_data(&self, response: Value) -> Value {
        let activity = &response["activity"];
        let activity = json!({
            "id": activity["id"],
            "status": activity["status"],
            "type": activity["type"],
            "result": activity["result"],
        });
        match self {
            Self::Secret { id, context: _ } => json!({"secretId": id, "activity": activity}),
            Self::Wallet(id) => json!({"walletId": id, "activity": activity}),
            Self::WalletAccount(account) => {
                json!({"address": account.address(), "activity": activity})
            }
            Self::PrivateKey { id, format: _ } => {
                json!({"privateKeyId": id, "activity": activity})
            }
        }
    }

    fn decrypt(
        &self,
        mut recipient: ExportClient,
        record: &OperationOutput,
        org_id: Uuid,
    ) -> Result<Zeroizing<String>> {
        let result = &record.data()["activity"]["result"];
        let bundle = |key: &str| {
            result[key]["exportBundle"].as_str().ok_or_else(|| {
                ActivityError::new(
                    ActivityErrorKind::MalformedResponse,
                    format!("{key} did not contain an export bundle"),
                )
            })
        };
        let org_id = org_id.to_string();
        let value = match self {
            Self::Secret { .. } => {
                let bundle = result["exportSecretsResult"]["secretPayloads"]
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
                recipient.decrypt_secret(bundle, org_id)?
            }
            Self::Wallet(_) => {
                recipient.decrypt_wallet_mnemonic_phrase(bundle("exportWalletResult")?, org_id)?
            }
            Self::WalletAccount(account) => account.encode(
                recipient.decrypt_private_key(bundle("exportWalletAccountResult")?, org_id)?,
            )?,
            Self::PrivateKey { id: _, format } => format.encode(
                recipient.decrypt_private_key(bundle("exportPrivateKeyResult")?, org_id)?,
            )?,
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

/// Identifies the credential and endpoint that own a pending export or import.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Binding {
    organization_id: Uuid,
    api_base_url: String,
    api_public_key: CompressedPublicKey,
}

impl Binding {
    pub(crate) fn of(auth: &ResolvedAuth) -> Self {
        Self {
            organization_id: auth.org_id,
            api_base_url: auth.api_base_url.as_str().trim_end_matches('/').to_owned(),
            api_public_key: CompressedPublicKey::from(&auth.stamper),
        }
    }

    pub(crate) fn pending_dir(&self, state: &Path) -> PathBuf {
        child(
            &child(&state.join("secrets/pending"), &self.organization_id),
            &self.api_public_key,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingExport {
    version: u32,
    organization_id: Uuid,
    api_base_url: String,
    api_public_key: CompressedPublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    export: Option<String>,
    activity_id: String,
    target_public_key: String,
    key_material: Zeroizing<String>,
}

impl PendingExport {
    async fn load(path: &Path, binding: &Binding, target: &ExportTarget) -> Result<Option<Self>> {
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
        if !matches!(state.version, 1 | 2) {
            return Err(InvalidInput(format!(
                "pending export state {} has unsupported version {}",
                path.display(),
                state.version
            ))
            .into());
        }
        let recorded = match target {
            ExportTarget::Secret { id, context: _ } => {
                state.version == 1 && state.secret_id == Some(*id) && state.export.is_none()
            }
            ExportTarget::Wallet(_)
            | ExportTarget::WalletAccount(_)
            | ExportTarget::PrivateKey { .. } => {
                state.version == 2
                    && state.secret_id.is_none()
                    && state.export.as_deref() == Some(target.to_string().as_str())
            }
        };
        if !recorded {
            return Err(InvalidInput(format!(
                "pending export state {} does not record an export of {target}; delete it to start over",
                path.display()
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

    async fn create(&self, path: &Path, noun: &str) -> Result<()> {
        if let Some(parent) = path.parent() {
            secure_create_dir_all(parent).await?;
        }
        let bytes = Zeroizing::new(to_vec(self)?);
        secure_create(path, &bytes).await.map_err(|error| match error {
            SecureCreateError::Exists => InvalidInput(format!(
                "another export of this {noun} is already pending; run the command again to continue it"
            ))
            .into(),
            SecureCreateError::Io(error) => Error::new(error).context("write pending export state"),
        })
    }

    fn recipient(&self, path: &Path, quorum: &QuorumPublicKey) -> Result<ExportClient> {
        let decoded = Zeroizing::new(hex::decode(&*self.key_material).map_err(|error| {
            Malformed::new(
                format!(
                    "pending export state {} has invalid key material; delete it to start over",
                    path.display()
                ),
                error,
            )
        })?);
        let ikm = Zeroizing::new(<[u8; 32]>::try_from(decoded.as_slice()).map_err(
            |_wrong_length| {
                InvalidInput(format!(
                    "pending export state {} key material must be 32 bytes",
                    path.display()
                ))
            },
        )?);
        let recipient = ExportClient::dangerous_from_bytes(ikm.as_slice(), quorum)?;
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
    mut target: ExportTarget,
) -> Result<Exported> {
    let command = target.command();
    let path = target.pending_path(pending_dir);

    if let Some(state) = PendingExport::load(&path, &binding, &target).await? {
        let fetched = query_activity(auth, &state.activity_id).await?;
        let record = match observed(command, target.record_data(fetched)) {
            Ok(record) => record,
            Err(error) => {
                if let Err(remove_error) = remove(&path).await {
                    warn!(?remove_error, "pending export state was left behind");
                }
                return Err(error);
            }
        };
        if record.is_pending() {
            return Ok(Exported::Pending(pending(command, record)));
        }
        let recipient = state.recipient(&path, quorum)?;
        let value = target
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
    let recipient = ExportClient::dangerous_from_bytes(ikm.as_slice(), quorum)?;
    let target_public_key = recipient.target_public_key()?;
    let submitted = target
        .submit(auth, command, target_public_key.clone())
        .await?;
    let record = OperationOutput::result(command, target.record_data(submitted));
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
        let (version, secret_id, export) = match &target {
            ExportTarget::Secret { id, context: _ } => (1, Some(*id), None),
            ExportTarget::Wallet(_)
            | ExportTarget::WalletAccount(_)
            | ExportTarget::PrivateKey { .. } => (2, None, Some(target.to_string())),
        };
        let state = PendingExport {
            version,
            organization_id: binding.organization_id,
            api_base_url: binding.api_base_url,
            api_public_key: binding.api_public_key,
            secret_id,
            export,
            target_public_key,
            key_material: Zeroizing::new(hex::encode(ikm.as_slice())),
            activity_id,
        };
        state.create(&path, target.noun()).await.with_context(|| {
            format!(
                "save the recovery key for export activity {}; that export cannot be finished, so reject it and run a new export",
                state.activity_id
            )
        })?;
        return Ok(Exported::Pending(pending(command, record)));
    }
    let value = target.decrypt(recipient, &record, auth.org_id)?;
    Ok(Exported::Decrypted {
        record,
        value,
        consumed: None,
    })
}

pub(crate) async fn export(
    auth: &ResolvedAuth,
    quorum: &QuorumPublicKey,
    target: ExportTarget,
    out: Option<PathBuf>,
) -> Result<SecretOutput> {
    let command = target.command();
    let binding = Binding::of(auth);
    let pending_dir = binding.pending_dir(&state_dir()?);
    match export_value(&pending_dir, quorum, binding, auth, target).await? {
        Exported::Decrypted {
            record,
            value,
            consumed,
        } => deliver(command, record, value, out, consumed).await,
        Exported::Pending(record) => Ok(record.into()),
    }
}

async fn deliver(
    command: &'static str,
    record: OperationOutput,
    value: Zeroizing<String>,
    out: Option<PathBuf>,
    consumed: Option<PathBuf>,
) -> Result<SecretOutput> {
    let mut data = record.into_data();
    strip_result(&mut data);
    if let Some(path) = &out {
        secure_create(path, value.as_bytes())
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
    }
    // The recovery key is removed only after the value is written, so a failed
    // write can be retried; failing to remove it must not report a delivered value as failed.
    if let Some(path) = consumed
        && let Err(remove_error) = remove(&path).await
    {
        warn!(?remove_error, "pending export state was left behind");
        data["nextStep"] = format!(
            "Delete {}; it holds the key that decrypts this export.",
            path.display()
        )
        .into();
    }
    match out {
        Some(_) => Ok(OperationOutput::result(command, data).into()),
        None => {
            data["value"] = value.as_str().into();
            Ok(SecretOutput {
                record: OperationOutput::result(command, data),
                plain: Some(value),
            })
        }
    }
}

pub(crate) fn new_out_file(out: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if let Some(path) = &out
        && symlink_metadata(path).is_ok()
    {
        return Err(InvalidInput(format!("refusing to overwrite {}", path.display())).into());
    }
    Ok(out)
}

pub struct SecretOutput {
    pub(crate) record: OperationOutput,
    pub(crate) plain: Option<Zeroizing<String>>,
}

impl From<OperationOutput> for SecretOutput {
    fn from(record: OperationOutput) -> Self {
        Self {
            record,
            plain: None,
        }
    }
}

impl Drop for SecretOutput {
    fn drop(&mut self) {
        self.record.zeroize_data();
    }
}

impl Serialize for SecretOutput {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.record.serialize(serializer)
    }
}

impl Display for SecretOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.plain {
            Some(value) => f.write_str(value),
            None => self.record.fmt(f),
        }
    }
}

pub(crate) async fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

fn pending(command: &'static str, record: OperationOutput) -> OperationOutput {
    let mut data = record.into_data();
    strip_result(&mut data);
    data["nextStep"] = NEXT_STEP.into();
    OperationOutput::result(command, data)
}

/// Removes ciphertext from command output.
fn strip_result(data: &mut Value) {
    if let Some(activity) = data["activity"].as_object_mut() {
        activity.remove("result");
    }
}

#[cfg(test)]
mod tests;
