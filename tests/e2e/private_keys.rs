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
}
