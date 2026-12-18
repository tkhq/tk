use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::json;
use tokio::fs;
use turnkey_api_key_stamper::TurnkeyApiKey;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    auth::{
        KeyAlgorithm, SecureCreateError, StoredApiKey, read_key, secure_create,
        secure_create_dir_all, state_dir,
    },
    operations::OperationOutput,
    path_segment::json_file,
    sessions::public_key::ApiKeyId,
};

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// New credential JSON path; defaults to a file named by the key's ID
    /// under ~/.config/turnkey/tk/api-keys/.
    ///
    /// Existing files are never overwritten.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Curve of the new credential.
    #[arg(long, value_enum, default_value_t)]
    curve: KeyAlgorithm,
}

impl GenerateArgs {
    pub async fn run(self) -> Result<OperationOutput> {
        let Self { output, curve } = self;
        let GeneratedApiKey {
            id,
            public_key,
            path,
        } = generate(output, curve).await?;
        let mut record = json!({"publicKey": public_key, "curve": curve, "path": path});
        id.insert_key_id(&mut record);
        Ok(OperationOutput::result("api-key.generate", record))
    }
}

pub(crate) struct GeneratedApiKey {
    pub(crate) id: ApiKeyId,
    pub(crate) public_key: String,
    pub(crate) path: PathBuf,
}

pub(crate) async fn generate(
    output: Option<PathBuf>,
    curve: KeyAlgorithm,
) -> Result<GeneratedApiKey> {
    let key = TurnkeyApiKey::generate(curve.algorithm());
    let id = ApiKeyId::try_from(&key)?;
    let path = match output {
        Some(path) => path,
        None => managed_path(&id).await?,
    };
    let public_key = hex::encode(key.public_key());
    secure_create(&path, &encode(&key, curve, public_key.clone())?)
        .await
        .with_context(|| format!("create {}", path.display()))?;
    Ok(GeneratedApiKey {
        id,
        public_key,
        path,
    })
}

pub(crate) struct ImportedApiKey {
    pub(crate) id: ApiKeyId,
    pub(crate) path: PathBuf,
    pub(crate) created: bool,
}

pub(crate) async fn import(key: &TurnkeyApiKey) -> Result<ImportedApiKey> {
    let curve = KeyAlgorithm::of(key)?;
    let id = ApiKeyId::try_from(key)?;
    let path = managed_path(&id).await?;
    let encoded = encode(key, curve, hex::encode(key.public_key()))?;
    let created = match secure_create(&path, &encoded).await {
        Ok(()) => true,
        Err(SecureCreateError::Exists) if ApiKeyId::try_from(&read_key(&path).await?)? == id => {
            false
        }
        Err(error) => {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
    };
    Ok(ImportedApiKey { id, path, created })
}

async fn managed_path(id: &ApiKeyId) -> Result<PathBuf> {
    let dir = state_dir()?.join("api-keys");
    secure_create_dir_all(&dir).await?;
    let dir = fs::canonicalize(&dir)
        .await
        .with_context(|| format!("resolve {}", dir.display()))?;
    Ok(json_file(&dir, id))
}

fn encode(
    key: &TurnkeyApiKey,
    curve: KeyAlgorithm,
    public_key: String,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut stored = StoredApiKey {
        public_key,
        private_key: hex::encode(key.private_key()),
        curve,
    };
    let encoded = serde_json::to_vec(&stored);
    stored.private_key.zeroize();
    Ok(Zeroizing::new(encoded?))
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use super::*;

    #[tokio::test]
    async fn generated_credentials_are_valid_private_and_not_in_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        let output = GenerateArgs {
            output: Some(path.clone()),
            curve: KeyAlgorithm::P256,
        }
        .run()
        .await
        .unwrap();
        let stored: StoredApiKey = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        TurnkeyApiKey::from_strings(
            KeyAlgorithm::P256.algorithm(),
            &stored.private_key,
            Some(&stored.public_key),
        )
        .unwrap();
        let result = serde_json::to_value(output).unwrap();
        assert_eq!(result["data"]["publicKey"], stored.public_key);
        assert!(!result.to_string().contains(&stored.private_key));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[tokio::test]
    async fn an_ml_dsa_44_credential_round_trips_through_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        let GeneratedApiKey {
            id,
            public_key,
            path,
        } = generate(Some(path), KeyAlgorithm::MlDsa44).await.unwrap();
        let stored: StoredApiKey = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.curve, KeyAlgorithm::MlDsa44);
        assert_eq!(stored.public_key, public_key);
        assert_eq!(public_key.len(), 2624);

        let key = read_key(&path).await.unwrap();
        assert!(matches!(key, TurnkeyApiKey::MlDsa44(_)));
        assert_eq!(ApiKeyId::try_from(&key).unwrap(), id);
        assert_eq!(id.to_string().len(), 64);
    }

    #[tokio::test]
    async fn existing_destination_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        fs::write(&path, b"existing").unwrap();
        let error = GenerateArgs {
            output: Some(path.clone()),
            curve: KeyAlgorithm::P256,
        }
        .run()
        .await
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<SecureCreateError>(),
            Some(SecureCreateError::Exists)
        ));
        assert_eq!(fs::read(path).unwrap(), b"existing");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dangling_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let path = dir.path().join("link");
        symlink(&target, &path).unwrap();
        let error = GenerateArgs {
            output: Some(path),
            curve: KeyAlgorithm::P256,
        }
        .run()
        .await
        .unwrap_err();
        // O_CREAT|O_EXCL fails with EEXIST on a symlink, dangling or not.
        assert!(matches!(
            error.downcast_ref::<SecureCreateError>(),
            Some(SecureCreateError::Exists)
        ));
        assert!(!target.exists());
    }
}
