use std::fs::write;

use tempfile::TempDir;

use super::*;

const ORG: &str = "00000000-0000-4000-8000-000000000001";

struct Fixture {
    dir: TempDir,
    public_key: String,
}

impl Fixture {
    fn new(private_suffix: &str, meta: Option<&str>) -> Self {
        let key = TurnkeyP256ApiKey::generate();
        let public_key = hex::encode(key.compressed_public_key());
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("ci");
        write(
            with_extension(&base, "private"),
            format!("{}{private_suffix}\n", hex::encode(key.private_key())),
        )
        .unwrap();
        write(with_extension(&base, "public"), format!("{public_key}\n")).unwrap();
        if let Some(meta) = meta {
            write(with_extension(&base, "meta"), meta).unwrap();
        }
        Self { dir, public_key }
    }

    fn path(&self, suffix: &str) -> KeyRef {
        format!("{}/ci{suffix}", self.dir.path().display())
            .parse()
            .unwrap()
    }
}

fn public_key(key: &TurnkeyP256ApiKey) -> String {
    hex::encode(key.compressed_public_key())
}

#[tokio::test]
async fn a_p256_key_loads_by_path_with_or_without_its_extension() {
    let meta = format!(r#"{{"name":"ci","organizations":["{ORG}"],"public_key":"","scheme":""}}"#);
    let fixture = Fixture::new(":p256", Some(&meta));
    for path in [fixture.path(""), fixture.path(".private")] {
        let loaded = load(path).await.unwrap();
        assert_eq!(public_key(&loaded.key), fixture.public_key);
        assert_eq!(loaded.organization_id, Some(ORG.parse().unwrap()));
    }
}

#[tokio::test]
async fn metadata_without_exactly_one_organization_names_none() {
    for meta in [
        None,
        Some(r#"{"organizations":null}"#.to_owned()),
        Some(format!(
            r#"{{"organizations":["{ORG}","00000000-0000-4000-8000-000000000002"]}}"#
        )),
    ] {
        let fixture = Fixture::new("", meta.as_deref());
        assert_eq!(load(fixture.path("")).await.unwrap().organization_id, None);
    }
}

#[tokio::test]
async fn other_curves_mismatched_pairs_and_bad_metadata_are_refused() {
    let secp = Fixture::new(":secp256k1", None);
    let error = load(secp.path("")).await.err().unwrap();
    let InvalidInput(message) = error.downcast_ref::<InvalidInput>().unwrap();
    assert!(message.contains("uses curve secp256k1"), "{message}");

    let mismatched = Fixture::new("", None);
    write(
        with_extension(&mismatched.dir.path().join("ci"), "public"),
        public_key(&TurnkeyP256ApiKey::generate()),
    )
    .unwrap();
    assert!(load(mismatched.path("")).await.is_err());

    let malformed = Fixture::new("", Some("not json"));
    let error = load(malformed.path("")).await.err().unwrap();
    assert!(error.downcast_ref::<Malformed>().is_some(), "{error:#}");

    let missing = load(format!("{}/absent", secp.dir.path().display()).parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        missing.downcast_ref::<MissingCredentialFile>().is_some(),
        "{missing:#}"
    );
}

#[test]
fn a_key_name_is_one_path_component() {
    let KeyRef::Name(name) = "ci".parse().unwrap() else {
        panic!("a bare name must parse as a key name");
    };
    assert_eq!(name.to_string(), "ci");
    let KeyRef::Path(path) = "../keys/ci.private".parse().unwrap() else {
        panic!("a value with a slash must parse as a path");
    };
    assert_eq!(path, PathBuf::from("../keys/ci"));
    for text in ["", ".", "..", r"..\ci", "c\0i"] {
        text.parse::<KeyRef>().unwrap_err();
    }
}
