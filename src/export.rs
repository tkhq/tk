use std::{
    fmt::{self, Display, Formatter},
    fs::symlink_metadata,
    io::ErrorKind,
    mem::replace,
    path::{Path, PathBuf},
};

use anyhow::{Context, Error, Result, anyhow, ensure};
use clap::ValueEnum;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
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
    models::v1::TransportEncryptionSuite,
};
use turnkey_enclave_encrypt::{QuorumPublicKey, client::ExportClient};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{ResolvedAuth, SecureCreateError, secure_create, secure_create_dir_all},
    errors::{ActivityError, ActivityErrorKind, InvalidInput},
    operations::{OperationOutput, observed, query_activity, submit_activity},
    path_segment::{PathSegment, child, json_file},
    secrets::input::UniqueKeyValues,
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

    pub(crate) fn without_curve(self) -> Option<CurveKeyFormat> {
        match self {
            Self::Hexadecimal => Some(CurveKeyFormat { format: self }),
            Self::Solana => None,
        }
    }

    pub(crate) fn for_curve(self, curve: Curve) -> Result<CurveKeyFormat> {
        match (self, curve) {
            (Self::Solana, Curve::Ed25519) | (Self::Hexadecimal, _) => {
                Ok(CurveKeyFormat { format: self })
            }
            (Self::Solana, _) => Err(InvalidInput(format!(
                "--key-format solana needs a CURVE_ED25519 key, not {}",
                curve.as_str_name()
            ))
            .into()),
        }
    }
}

pub(crate) struct CurveKeyFormat {
    format: KeyFormat,
}

impl CurveKeyFormat {
    fn encode(&self, key: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
        match self.format {
            KeyFormat::Hexadecimal => Ok(Zeroizing::new(hex::encode(&*key))),
            KeyFormat::Solana => {
                let seed = exported_seed(&key)?;
                Ok(solana_keypair(
                    seed,
                    Ed25519Keypair::from_seed(seed).public.0,
                ))
            }
        }
    }

    pub(crate) fn decode(self, text: &str) -> Result<Zeroizing<[u8; 32]>> {
        let key = match self.format {
            // Decode errors quote a character of the key, so they are not kept as a source.
            KeyFormat::Hexadecimal => Zeroizing::new(
                hex::decode(text.strip_prefix("0x").unwrap_or(text))
                    .map_err(|_key_bearing| InvalidInput("private key is not valid hex".into()))?,
            ),
            KeyFormat::Solana => {
                let mut decoded =
                    Zeroizing::new(bs58::decode(text).into_vec().map_err(|_key_bearing| {
                        InvalidInput("private key is not valid base58".into())
                    })?);
                if let ([seed, public], []) = decoded.as_chunks::<32>() {
                    if *public != Ed25519Keypair::from_seed(seed).public.0 {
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
        <[u8; 32]>::try_from(key.as_slice())
            .map(Zeroizing::new)
            .map_err(|_wrong_length| InvalidInput("private key must be 32 bytes".into()).into())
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
            Self::Hexadecimal(_) => Ok(Zeroizing::new(hex::encode(&*key))),
            Self::Solana { address, public } => {
                let seed = exported_seed(&key)?;
                if Ed25519Keypair::from_seed(seed).public.0 != *public {
                    return Err(ActivityError::new(
                        ActivityErrorKind::MalformedResponse,
                        format!("exported key does not derive Solana address {address}"),
                    )
                    .into());
                }
                Ok(solana_keypair(seed, *public))
            }
        }
    }
}

fn solana_keypair(seed: &[u8; 32], public: [u8; 32]) -> Zeroizing<String> {
    let mut keypair = Zeroizing::new([0u8; 64]);
    keypair[..32].copy_from_slice(seed);
    keypair[32..].copy_from_slice(&public);
    Zeroizing::new(bs58::encode(&*keypair).into_string())
}

fn exported_seed(key: &[u8]) -> Result<&[u8; 32]> {
    key.try_into().map_err(|_wrong_length| {
        ActivityError::new(
            ActivityErrorKind::MalformedResponse,
            "exported private key is not 32 bytes",
        )
        .into()
    })
}

pub enum ExportTarget {
    Secret { id: Uuid, context: UniqueKeyValues },
    Wallet(Uuid),
    WalletAccount(AccountKey),
    PrivateKey { id: Uuid, format: CurveKeyFormat },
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

    fn is_recorded_by(&self, recorded: &Recorded) -> bool {
        match (self, recorded) {
            (Self::Secret { id, context: _ }, Recorded::Secret(recorded))
            | (Self::Wallet(id), Recorded::Key(RecordedKey::Wallet(recorded)))
            | (
                Self::PrivateKey { id, format: _ },
                Recorded::Key(RecordedKey::PrivateKey(recorded)),
            ) => id == recorded,
            (Self::WalletAccount(account), Recorded::Key(RecordedKey::WalletAccount(recorded))) => {
                account.address() == recorded
            }
            _ => false,
        }
    }

    async fn submit(&mut self, auth: &ResolvedAuth, target_public_key: String) -> Result<Value> {
        let command = self.command();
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
                            request_context: replace(context, UniqueKeyValues::empty()).into(),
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

#[derive(PartialEq, Serialize, Deserialize)]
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
#[serde(rename_all = "camelCase")]
enum RecordedKey {
    Wallet(Uuid),
    WalletAccount(String),
    PrivateKey(Uuid),
}

enum Recorded {
    Secret(Uuid),
    Key(RecordedKey),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingExportFile {
    version: u32,
    organization_id: Uuid,
    api_base_url: String,
    api_public_key: CompressedPublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    export: Option<RecordedKey>,
    activity_id: String,
    target_public_key: String,
    key_material: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(try_from = "PendingExportFile")]
struct PendingExport {
    binding: Binding,
    recorded: Recorded,
    activity_id: String,
    target_public_key: String,
    key_material: Zeroizing<[u8; 32]>,
}

impl TryFrom<PendingExportFile> for PendingExport {
    type Error = String;

    fn try_from(file: PendingExportFile) -> Result<Self, String> {
        let PendingExportFile {
            version,
            organization_id,
            api_base_url,
            api_public_key,
            secret_id,
            export,
            activity_id,
            target_public_key,
            key_material,
        } = file;
        let recorded = match (version, secret_id, export) {
            (1, Some(id), None) => Recorded::Secret(id),
            (2, None, Some(key)) => Recorded::Key(key),
            (1, ..) => return Err("version 1 records exactly one secretId".into()),
            (2, ..) => return Err("version 2 records exactly one export".into()),
            _ => return Err(format!("unsupported version {version}")),
        };
        let mut ikm = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&*key_material, &mut *ikm)
            .map_err(|_malformed| "key material is not 32 hex-encoded bytes")?;
        Ok(Self {
            binding: Binding {
                organization_id,
                api_base_url,
                api_public_key,
            },
            recorded,
            activity_id,
            target_public_key,
            key_material: ikm,
        })
    }
}

impl From<PendingExport> for PendingExportFile {
    fn from(state: PendingExport) -> Self {
        let PendingExport {
            binding:
                Binding {
                    organization_id,
                    api_base_url,
                    api_public_key,
                },
            recorded,
            activity_id,
            target_public_key,
            key_material,
        } = state;
        let (version, secret_id, export) = match recorded {
            Recorded::Secret(id) => (1, Some(id), None),
            Recorded::Key(key) => (2, None, Some(key)),
        };
        Self {
            version,
            organization_id,
            api_base_url,
            api_public_key,
            secret_id,
            export,
            activity_id,
            target_public_key,
            key_material: Zeroizing::new(hex::encode(key_material.as_slice())),
        }
    }
}

impl PendingExport {
    async fn load(
        path: &Path,
        binding: &Binding,
        target: &ExportTarget,
        quorum: &QuorumPublicKey,
    ) -> Result<Option<(String, ExportClient)>> {
        let Some(state) = read_usable::<Self>(path).await? else {
            return Ok(None);
        };
        let stored = &state.binding;
        let mismatch: Option<(&str, &dyn Display, &dyn Display)> =
            if stored.organization_id != binding.organization_id {
                Some((
                    "organization",
                    &stored.organization_id,
                    &binding.organization_id,
                ))
            } else if stored.api_base_url != binding.api_base_url {
                Some(("API base URL", &stored.api_base_url, &binding.api_base_url))
            } else if stored.api_public_key != binding.api_public_key {
                Some((
                    "credential",
                    &stored.api_public_key,
                    &binding.api_public_key,
                ))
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
        let usable = if target.is_recorded_by(&state.recorded) {
            state.recipient(quorum)
        } else {
            Err(anyhow!("it does not record an export of {target}"))
        };
        match usable {
            Ok(recipient) => Ok(Some((state.activity_id, recipient))),
            Err(unusable) => {
                remove_unusable(path, unusable).await?;
                Ok(None)
            }
        }
    }

    async fn create(self, path: &Path, target: &ExportTarget) -> Result<()> {
        let file = PendingExportFile::from(self);
        let bytes = Zeroizing::new(to_vec(&file)?);
        async {
            if let Some(dir) = path.parent() {
                secure_create_dir_all(dir).await?;
            }
            secure_create(path, &bytes)
                .await
                .map_err(|error| match error {
                    SecureCreateError::Exists => InvalidInput(format!(
                        "another export of {target} is already pending; run the command again to continue it"
                    ))
                    .into(),
                    SecureCreateError::Io(error) => Error::new(error).context("write pending export state"),
                })
        }
        .await
        .with_context(|| {
            format!(
                "save the recovery key for export activity {}; that export cannot be finished, so reject it and run a new export",
                file.activity_id
            )
        })
    }

    fn recipient(&self, quorum: &QuorumPublicKey) -> Result<ExportClient> {
        let recipient = ExportClient::dangerous_from_bytes(self.key_material.as_slice(), quorum)?;
        ensure!(
            recipient.target_public_key()? == self.target_public_key,
            "key material does not match its target key"
        );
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
    state: &Path,
    quorum: &QuorumPublicKey,
    auth: &ResolvedAuth,
    mut target: ExportTarget,
) -> Result<Exported> {
    let binding = Binding::of(auth);
    let command = target.command();
    let path = json_file(&binding.pending_dir(state), &PendingStem(&target));

    if let Some((activity_id, recipient)) =
        PendingExport::load(&path, &binding, &target, quorum).await?
    {
        let fetched = query_activity(auth, &activity_id).await?;
        let record = match observed(command, target.record_data(fetched)) {
            Ok(record) => record,
            Err(error) => {
                discard(&path).await;
                return Err(error);
            }
        };
        if record.is_pending() {
            return Ok(Exported::Pending(pending(record)));
        }
        let value = match target.decrypt(recipient, &record, auth.org_id) {
            Ok(value) => value,
            Err(error) => {
                discard(&path).await;
                return Err(error).context(
                    "decrypt the completed export; run the command again to start a new export",
                );
            }
        };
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
    let submitted = target.submit(auth, target_public_key.clone()).await?;
    let record = OperationOutput::result(command, target.record_data(submitted));
    if record.is_pending() {
        let activity_id = record
            .pending_activity_id()
            .map(str::to_owned)
            .ok_or_else(|| {
                ActivityError::new(
                    ActivityErrorKind::MalformedResponse,
                    "pending export has no activity id",
                )
            })?;
        let state = PendingExport {
            binding,
            recorded: match &target {
                ExportTarget::Secret { id, context: _ } => Recorded::Secret(*id),
                ExportTarget::Wallet(id) => Recorded::Key(RecordedKey::Wallet(*id)),
                ExportTarget::WalletAccount(account) => {
                    Recorded::Key(RecordedKey::WalletAccount(account.address().to_owned()))
                }
                ExportTarget::PrivateKey { id, format: _ } => {
                    Recorded::Key(RecordedKey::PrivateKey(*id))
                }
            },
            activity_id,
            target_public_key,
            key_material: ikm,
        };
        state.create(&path, &target).await?;
        return Ok(Exported::Pending(pending(record)));
    }
    let value = target.decrypt(recipient, &record, auth.org_id)?;
    Ok(Exported::Decrypted {
        record,
        value,
        consumed: None,
    })
}

pub(crate) async fn export(
    state: &Path,
    auth: &ResolvedAuth,
    quorum: &QuorumPublicKey,
    target: ExportTarget,
    out: Option<NewFile>,
) -> Result<SecretOutput> {
    let (record, value, consumed) = match export_value(state, quorum, auth, target).await? {
        Exported::Decrypted {
            record,
            value,
            consumed,
        } => (record, value, consumed),
        Exported::Pending(record) => return Ok(record.into()),
    };
    if let Some(NewFile(path)) = &out {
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
    }
    // The recovery key is removed only after the value is written, so a failed
    // write can be retried; failing to remove it must not report a delivered value as failed.
    let undeleted = match consumed {
        Some(path) if !discard(&path).await => Some(path),
        _ => None,
    };
    let plain = out.is_none().then_some(value);
    let record = record.map_data(|data| {
        strip_result(data);
        if let Some(NewFile(path)) = &out {
            data["out"] = path.to_string_lossy().into();
        }
        if let Some(path) = undeleted {
            data["nextStep"] = format!(
                "Delete {}; it holds the key that decrypts this export.",
                path.display()
            )
            .into();
        }
        if let Some(value) = &plain {
            data["value"] = value.as_str().into();
        }
    });
    Ok(SecretOutput { record, plain })
}

pub(crate) struct NewFile(PathBuf);

impl NewFile {
    pub(crate) fn parse(path: PathBuf) -> Result<Self> {
        if symlink_metadata(&path).is_ok() {
            return Err(InvalidInput(format!("refusing to overwrite {}", path.display())).into());
        }
        Ok(Self(path))
    }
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

pub(crate) async fn read_usable<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let bytes = match fs::read(path).await {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    match from_slice(&bytes) {
        Ok(state) => Ok(Some(state)),
        Err(unreadable) => {
            remove_unusable(path, unreadable).await?;
            Ok(None)
        }
    }
}

pub(crate) async fn remove_unusable(path: &Path, reason: impl Display) -> Result<()> {
    warn!(
        path = %path.display(),
        reason = %format_args!("{reason:#}"),
        "removing pending state that cannot be resumed"
    );
    remove(path).await
}

pub(crate) async fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

pub(crate) async fn discard(path: &Path) -> bool {
    match remove(path).await {
        Ok(()) => true,
        Err(remove_error) => {
            warn!(?remove_error, "pending state was left behind");
            false
        }
    }
}

fn pending(record: OperationOutput) -> OperationOutput {
    record.map_data(|data| {
        strip_result(data);
        data["nextStep"] = NEXT_STEP.into();
    })
}

fn strip_result(data: &mut Value) {
    if let Some(activity) = data["activity"].as_object_mut() {
        activity.remove("result");
    }
}

#[cfg(test)]
mod tests;
