// Asserts on the classified error code.
#![allow(clippy::disallowed_types)]
use tempfile::TempDir;
use turnkey_api_key_stamper::TurnkeyP256ApiKey;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path as route};

use super::*;
use crate::errors::{ErrorCode, classify};

const ORG: &str = "00000000-0000-4000-8000-000000000001";

struct Fixture {
    dir: TempDir,
    auth: ResolvedAuth,
    binding: Binding,
    target: ExportTarget,
    path: PathBuf,
    id: Uuid,
}

fn fixture(server: &MockServer, target: fn(Uuid) -> ExportTarget) -> Fixture {
    let dir = TempDir::new().unwrap();
    let auth = ResolvedAuth::for_tests(ORG, &server.uri(), TurnkeyP256ApiKey::generate());
    let binding = Binding::of(&auth).unwrap();
    let pending_dir = binding.pending_dir(dir.path());
    let id = Uuid::new_v4();
    let target = target(id);
    let path = json_file(&pending_dir, &PendingStem(&target));
    Fixture {
        dir,
        auth,
        binding,
        target,
        path,
        id,
    }
}

fn secret(id: Uuid) -> ExportTarget {
    ExportTarget::Secret {
        id,
        context: UniqueKeyValues::empty(),
    }
}

#[tokio::test]
async fn a_submission_that_fails_leaves_no_recipient_key_on_disk() {
    let server = MockServer::start().await;
    Mock::given(route("/public/v1/submit/export_secrets"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"message": "unavailable"})))
        .mount(&server)
        .await;
    let Fixture {
        dir,
        auth,
        binding: _,
        target,
        path,
        id: _,
    } = fixture(&server, secret);

    let error = export_value(
        dir.path(),
        &QuorumPublicKey::production_signer(),
        &auth,
        target,
    )
    .await
    .err()
    .expect("export should have failed");

    assert_eq!(classify(&error).code, ErrorCode::ApiError);
    assert!(!path.exists());
}

#[tokio::test]
async fn state_written_against_another_endpoint_is_refused() {
    let server = MockServer::start().await;
    let Fixture {
        dir,
        auth,
        binding,
        target,
        path,
        id: secret_id,
    } = fixture(&server, secret);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        to_vec(&json!({
            "version": 1,
            "organizationId": binding.organization_id,
            "apiBaseUrl": "https://api.turnkey.com",
            "apiPublicKey": binding.api_public_key,
            "secretId": secret_id,
            "activityId": "a1",
            "targetPublicKey": "04aabb",
            "keyMaterial": "11".repeat(32),
        }))
        .unwrap(),
    )
    .unwrap();

    let error = export_value(
        dir.path(),
        &QuorumPublicKey::production_signer(),
        &auth,
        target,
    )
    .await
    .err()
    .expect("export should have failed");

    assert_eq!(classify(&error).code, ErrorCode::InvalidInput);
    let InvalidInput(message) = error
        .downcast_ref::<InvalidInput>()
        .expect("refused state is an InvalidInput error");
    assert_eq!(
        *message,
        format!(
            "pending export state {} belongs to a different API base URL (https://api.turnkey.com, not {}); resume it with the identity that started it",
            path.display(),
            server.uri()
        )
    );
    assert!(path.exists());
}

#[tokio::test]
async fn unusable_state_is_replaced_by_a_new_export() {
    let server = MockServer::start().await;
    Mock::given(route("/public/v1/submit/export_wallet"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"message": "unavailable"})))
        .mount(&server)
        .await;
    fn state(binding: &Binding, version: u32, wallet: Uuid) -> Vec<u8> {
        to_vec(&json!({
            "version": version,
            "organizationId": binding.organization_id,
            "apiBaseUrl": binding.api_base_url,
            "apiPublicKey": binding.api_public_key,
            "export": {"wallet": wallet},
            "activityId": "a1",
            "targetPublicKey": "04aabb",
            "keyMaterial": "11".repeat(32),
        }))
        .unwrap()
    }
    let cases: [fn(&Binding, Uuid) -> Vec<u8>; 4] = [
        |_, _| b"{".to_vec(),
        |binding, wallet| state(binding, 3, wallet),
        |binding, _| state(binding, 2, Uuid::new_v4()),
        |binding, wallet| state(binding, 2, wallet),
    ];
    for contents in cases {
        let Fixture {
            dir,
            auth,
            binding,
            target,
            path,
            id: wallet_id,
        } = fixture(&server, ExportTarget::Wallet);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents(&binding, wallet_id)).unwrap();

        let error = export_value(
            dir.path(),
            &QuorumPublicKey::production_signer(),
            &auth,
            target,
        )
        .await
        .err()
        .expect("the new export reaches the failing server");

        assert_eq!(classify(&error).code, ErrorCode::ApiError);
        assert!(!path.exists());
    }
}

#[test]
fn solana_encoding_must_derive_the_exported_address() {
    let public = Ed25519Keypair::from_seed(&[7u8; 32]).public.0;
    let account = |public: [u8; 32]| {
        KeyFormat::Solana
            .account(bs58::encode(public).into_string())
            .unwrap()
    };
    assert_eq!(
        *account(public)
            .encode(Zeroizing::new(vec![7u8; 32]))
            .unwrap(),
        bs58::encode([[7u8; 32], public].concat()).into_string()
    );
    account([1u8; 32])
        .encode(Zeroizing::new(vec![7u8; 32]))
        .unwrap_err()
        .downcast::<ActivityError>()
        .unwrap();
}
