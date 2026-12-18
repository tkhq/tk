use std::{fs, path::PathBuf};

use serde_json::json;
use tempfile::TempDir;
use turnkey_api_key_stamper::TurnkeyP256ApiKey;

use super::*;

const ORG: &str = "00000000-0000-4000-8000-000000000001";

fn binding() -> Binding {
    Binding::of(&ResolvedAuth::for_tests(
        ORG,
        "https://api.turnkey.com",
        TurnkeyP256ApiKey::generate(),
    ))
    .unwrap()
}

fn wallet() -> ImportTarget {
    ImportTarget::Wallet {
        name: Name::parse("main").unwrap(),
        mnemonic: Zeroizing::new(String::new()),
    }
}

fn write_state(dir: &TempDir, binding: &Binding, version: u32, wallet: &str) -> PathBuf {
    let path = dir.path().join("pending.json");
    fs::write(
        &path,
        to_vec(&json!({
            "version": version,
            "binding": binding,
            "import": {"wallet": wallet},
            "activityId": "a1",
        }))
        .unwrap(),
    )
    .unwrap();
    path
}

#[tokio::test]
async fn unusable_state_is_removed() {
    let binding = binding();
    for (version, recorded) in [(2, "main"), (1, "other")] {
        let dir = TempDir::new().unwrap();
        let path = write_state(&dir, &binding, version, recorded);

        let loaded = PendingImport::load(&path, &binding, &wallet())
            .await
            .unwrap();

        assert!(loaded.is_none());
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn state_of_another_identity_is_kept() {
    let dir = TempDir::new().unwrap();
    let path = write_state(&dir, &binding(), 1, "main");

    let error = PendingImport::load(&path, &binding(), &wallet())
        .await
        .err()
        .expect("state of another identity is refused");

    let InvalidInput(message) = error
        .downcast_ref::<InvalidInput>()
        .expect("refused state is an InvalidInput error");
    assert_eq!(
        *message,
        format!(
            "pending import state {} belongs to a different organization, API base URL, or credential; resume it with the identity that started it",
            path.display()
        )
    );
    assert!(path.exists());
}
