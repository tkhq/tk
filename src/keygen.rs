use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::json;
use tokio::fs;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    auth::{
        Credential, KeyAlgorithm, SecureCreateError, StoredApiKey, read_key, secure_create,
        secure_create_dir_all, state_dir,
    },
    operations::OperationOutput,
    path_segment::json_file,
    sessions::public_key::{ApiKeyId, RegisterablePublicKey},
};

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// New credential JSON path; defaults to a file named by the key's ID
    /// under ~/.config/turnkey/tk/api-keys/.
    ///
    /// Existing files are never overwritten.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Signature algorithm of the new credential.
    #[arg(long, value_enum, default_value_t)]
    algorithm: KeyAlgorithm,
}

impl GenerateArgs {
    pub async fn run(self) -> Result<OperationOutput> {
        let Self { output, algorithm } = self;
        let GeneratedApiKey { public_key, path } = generate(output, algorithm).await?;
        let mut record =
            json!({"publicKey": public_key.to_string(), "curve": algorithm, "path": path});
        public_key.insert_key_id(&mut record);
        Ok(OperationOutput::result("api-key.generate", record))
    }
}

pub(crate) struct GeneratedApiKey {
    pub(crate) public_key: RegisterablePublicKey,
    pub(crate) path: PathBuf,
}

pub(crate) async fn generate(
    output: Option<PathBuf>,
    curve: KeyAlgorithm,
) -> Result<GeneratedApiKey> {
    let credential = Credential::generate(curve);
    let path = match output {
        Some(path) => path,
        None => managed_path(&credential.public_key().to_id()).await?,
    };
    secure_create(&path, &encode(&credential)?)
        .await
        .with_context(|| format!("create {}", path.display()))?;
    let (_, public_key) = credential.into_parts();
    Ok(GeneratedApiKey { public_key, path })
}

pub(crate) struct ImportedApiKey {
    pub(crate) public_key: RegisterablePublicKey,
    pub(crate) path: PathBuf,
    pub(crate) created: bool,
}

pub(crate) async fn import(credential: Credential) -> Result<ImportedApiKey> {
    let path = managed_path(&credential.public_key().to_id()).await?;
    let created = match secure_create(&path, &encode(&credential)?).await {
        Ok(()) => true,
        Err(SecureCreateError::Exists)
            if read_key(&path).await?.public_key() == credential.public_key() =>
        {
            false
        }
        Err(error) => {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
    };
    let (_, public_key) = credential.into_parts();
    Ok(ImportedApiKey {
        public_key,
        path,
        created,
    })
}

async fn managed_path(id: &ApiKeyId) -> Result<PathBuf> {
    let dir = state_dir()?.join("api-keys");
    secure_create_dir_all(&dir).await?;
    let dir = fs::canonicalize(&dir)
        .await
        .with_context(|| format!("resolve {}", dir.display()))?;
    Ok(json_file(&dir, id))
}

fn encode(credential: &Credential) -> Result<Zeroizing<Vec<u8>>> {
    let public_key = credential.public_key();
    let mut stored = StoredApiKey {
        public_key: public_key.to_string(),
        private_key: hex::encode(credential.stamper().private_key()),
        curve: public_key.curve(),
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

    use turnkey_api_key_stamper::{TurnkeyApiKey, TurnkeyP256ApiKey};

    use super::*;

    #[tokio::test]
    async fn generated_credentials_are_valid_private_and_not_in_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        let output = GenerateArgs {
            output: Some(path.clone()),
            algorithm: KeyAlgorithm::P256,
        }
        .run()
        .await
        .unwrap();
        let stored: StoredApiKey = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        TurnkeyP256ApiKey::from_strings(&stored.private_key, Some(&stored.public_key)).unwrap();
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
        let GeneratedApiKey { public_key, path } =
            generate(Some(path), KeyAlgorithm::MlDsa44).await.unwrap();
        let stored: StoredApiKey = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.curve, KeyAlgorithm::MlDsa44);
        assert_eq!(stored.public_key, public_key.to_string());
        assert_eq!(stored.public_key.len(), 2624);

        let credential = read_key(&path).await.unwrap();
        assert!(matches!(credential.stamper(), TurnkeyApiKey::MlDsa44(_)));
        assert_eq!(*credential.public_key(), public_key);
        assert_eq!(public_key.to_id().to_string().len(), 64);
    }

    #[tokio::test]
    async fn existing_destination_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        fs::write(&path, b"existing").unwrap();
        let error = GenerateArgs {
            output: Some(path.clone()),
            algorithm: KeyAlgorithm::P256,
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
            algorithm: KeyAlgorithm::P256,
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
