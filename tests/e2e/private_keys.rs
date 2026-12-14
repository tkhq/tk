use std::{fs, os::unix::fs::PermissionsExt};

use serde_json::json;

use crate::run::{Run, result};

#[test]
#[ignore]
fn private_key_create_list_and_get() {
    let run = Run::new();
    let name = run.name("private-key");
    let created = run.submit(
        run.admin().args([
            "private-key",
            "create",
            "--input-json",
            &json!({"privateKeys": [{
                "privateKeyName": name,
                "curve": "CURVE_SECP256K1",
                "privateKeyTags": [],
                "addressFormats": ["ADDRESS_FORMAT_ETHEREUM"],
            }]})
            .to_string(),
        ]),
        "private-key.create",
    );
    assert_eq!(
        created["data"]["activity"]["type"],
        "ACTIVITY_TYPE_CREATE_PRIVATE_KEYS_V2"
    );
    let key = &result(&created, "createPrivateKeysResultV2")["privateKeys"][0];
    let private_key_id = key["privateKeyId"].as_str().unwrap().to_string();
    assert_eq!(key["addresses"][0]["format"], "ADDRESS_FORMAT_ETHEREUM");

    let listed = run.ok(run.admin().args(["private-key", "list"]));
    assert_eq!(listed["command"], "private-key.list");
    let ids: Vec<&str> = listed["data"]["privateKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["privateKeyId"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&private_key_id.as_str()), "{ids:?}");

    let got = run.ok(run
        .admin()
        .args(["private-key", "get", "--id", &private_key_id]));
    assert_eq!(got["command"], "private-key.get");
    assert_eq!(got["data"]["privateKey"]["privateKeyId"], private_key_id);
    assert_eq!(got["data"]["privateKey"]["privateKeyName"], name);
    assert_eq!(got["data"]["privateKey"]["curve"], "CURVE_SECP256K1");

    let refused = run.err(run.admin().args([
        "private-key",
        "export",
        "--id",
        &private_key_id,
        "--key-format",
        "solana",
    ]));
    assert_eq!(refused["code"], "invalid_input", "{refused}");
}

#[test]
#[ignore]
fn private_key_export_import_round_trip_in_both_formats() {
    let run = Run::new();
    let created = run.submit(
        run.admin().args([
            "private-key",
            "create",
            "--input-json",
            &json!({"privateKeys": [{
                "privateKeyName": run.name("solana-key"),
                "curve": "CURVE_ED25519",
                "privateKeyTags": [],
                "addressFormats": ["ADDRESS_FORMAT_SOLANA"],
            }]})
            .to_string(),
        ]),
        "private-key.create",
    );
    let key = &result(&created, "createPrivateKeysResultV2")["privateKeys"][0];
    let id = key["privateKeyId"].as_str().unwrap().to_string();
    let address = key["addresses"][0]["address"].as_str().unwrap().to_string();

    let hex_export = run.export_as(
        run.admin().args(["private-key", "export", "--id", &id]),
        "private-key.export",
    );
    assert_eq!(hex_export["data"]["privateKeyId"], id);
    assert_eq!(
        hex_export["data"]["activity"]["type"],
        "ACTIVITY_TYPE_EXPORT_PRIVATE_KEY"
    );
    let hex_key = hex_export["data"]["value"].as_str().unwrap().to_string();

    let solana_export = run.export_as(
        run.admin().args([
            "private-key",
            "export",
            "--id",
            &id,
            "--key-format",
            "solana",
        ]),
        "private-key.export",
    );
    let solana_key = solana_export["data"]["value"].as_str().unwrap().to_string();
    let keypair = bs58::decode(&solana_key).into_vec().unwrap();
    assert_eq!(hex::encode(&keypair[..32]), hex_key);
    assert_eq!(bs58::encode(&keypair[32..]).into_string(), address);

    let out = run.home().join("exported-key");
    let written = run.export_as(
        run.admin().args([
            "private-key",
            "export",
            "--id",
            &id,
            "--out",
            out.to_str().unwrap(),
        ]),
        "private-key.export",
    );
    assert!(written["data"].get("value").is_none(), "{written}");
    assert_eq!(fs::read_to_string(&out).unwrap(), hex_key);
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let dest = Run::new();
    let imported = dest.submit(
        dest.admin()
            .args([
                "private-key",
                "import",
                "--name",
                &dest.name("imported"),
                "--curve",
                "CURVE_ED25519",
                "--address-format",
                "ADDRESS_FORMAT_SOLANA",
                "--key-format",
                "solana",
            ])
            .write_stdin(solana_key),
        "private-key.import",
    );
    assert_eq!(
        result(&imported, "importPrivateKeyResult")["addresses"][0]["address"],
        address
    );
}
