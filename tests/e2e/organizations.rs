use serde_json::json;

use crate::run::{Run, result};

#[test]
#[ignore]
fn organization_create_makes_a_sub_organization_the_admin_key_roots() {
    let run = Run::new();
    let name = run.name("created-org");
    let created = run.submit(
        run.parent().args([
            "organization",
            "create",
            "--input-json",
            &json!({
                "subOrganizationName": name,
                "rootUsers": [{
                    "userName": run.name("created-root"),
                    "apiKeys": [{
                        "apiKeyName": run.name("created-root-key"),
                        "publicKey": run.admin_public_key(),
                        "curveType": "API_KEY_CURVE_P256",
                    }],
                    "authenticators": [],
                    "oauthProviders": [],
                }],
                "rootQuorumThreshold": 1,
            })
            .to_string(),
        ]),
        "organization.create",
    );
    let sub_org = result(&created, "createSubOrganizationResultV8")["subOrganizationId"]
        .as_str()
        .unwrap_or_else(|| panic!("sub-organization id missing: {created}"))
        .to_string();
    run.delete_sub_organization(&sub_org);
    assert_eq!(
        created["data"]["activity"]["type"],
        "ACTIVITY_TYPE_CREATE_SUB_ORGANIZATION_V8"
    );
}
