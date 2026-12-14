//! Imports wallets and private keys by encrypting them locally to an
//! enclave-signed import bundle, so only ciphertext leaves this process.

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde_json::Value;
use turnkey_client::generated::{
    GetWhoamiRequest, GetWhoamiResponse,
    immutable::{
        activity::v1::{
            ImportPrivateKeyIntent, ImportWalletIntent, InitImportPrivateKeyIntent,
            InitImportWalletIntent,
        },
        common::v1::{AddressFormat, Curve},
    },
};
use turnkey_enclave_encrypt::client::ImportClient;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::ResolvedAuth,
    errors::InvalidInput,
    operations::{OperationOutput, observed, query, query_activity, submit_activity},
    secrets::input::quorum_for,
};

/// Key material to import, with the request fields its activity takes.
pub enum ImportTarget {
    Wallet {
        name: String,
        mnemonic: Zeroizing<String>,
    },
    PrivateKey {
        name: String,
        curve: Curve,
        address_formats: Vec<AddressFormat>,
        key: Zeroizing<Vec<u8>>,
    },
}

impl ImportTarget {
    fn command(&self) -> &'static str {
        match self {
            Self::Wallet { .. } => "wallet.import",
            Self::PrivateKey { .. } => "private-key.import",
        }
    }
}

/// Parses a protobuf enum flag value by its wire name, such as `CURVE_SECP256K1`.
pub(crate) fn parse_enum<T: DeserializeOwned>(raw: &str) -> Result<T, String> {
    serde_json::from_value(Value::String(raw.to_owned()))
        .map_err(|error| format!("unknown value {raw}: {error}"))
}

/// Runs init import (or continues the approved one named by
/// `init_activity_id`), encrypts the key material to its bundle, and submits
/// the import.
pub(crate) async fn import(
    auth: ResolvedAuth,
    target: ImportTarget,
    init_activity_id: Option<Uuid>,
) -> Result<OperationOutput> {
    let quorum = quorum_for(auth.api_base_url.as_str())?;
    let command = target.command();
    let org_id = auth.org_id.to_string();
    let GetWhoamiResponse {
        organization_id: _,
        organization_name: _,
        user_id,
        username: _,
    } = query(
        "/public/v1/query/whoami",
        &GetWhoamiRequest {
            organization_id: org_id.clone(),
        },
        &auth,
    )
    .await?;

    let (init_type, init_result) = match &target {
        ImportTarget::Wallet { .. } => {
            ("ACTIVITY_TYPE_INIT_IMPORT_WALLET", "initImportWalletResult")
        }
        ImportTarget::PrivateKey { .. } => (
            "ACTIVITY_TYPE_INIT_IMPORT_PRIVATE_KEY",
            "initImportPrivateKeyResult",
        ),
    };
    let init = match init_activity_id {
        Some(id) => observed(command, query_activity(&auth, &id.to_string()).await?)?,
        None => match &target {
            ImportTarget::Wallet { .. } => {
                submit_activity(
                    &auth,
                    command,
                    "init_import_wallet",
                    init_type,
                    &InitImportWalletIntent {
                        user_id: user_id.clone(),
                    },
                )
                .await?
            }
            ImportTarget::PrivateKey { .. } => {
                submit_activity(
                    &auth,
                    command,
                    "init_import_private_key",
                    init_type,
                    &InitImportPrivateKeyIntent {
                        user_id: user_id.clone(),
                    },
                )
                .await?
            }
        },
    };
    let activity = &init.data()["activity"];
    if init.is_pending() {
        let next_step = format!(
            "After approval, run the same import command again with --init-activity-id {}.",
            activity["id"].as_str().unwrap_or("ACTIVITY_ID")
        );
        let mut data = init.into_data();
        data["nextStep"] = next_step.into();
        return Ok(OperationOutput::result(command, data));
    }
    let bundle = match (
        activity["type"].as_str(),
        activity["result"][init_result]["importBundle"].as_str(),
    ) {
        (Some(kind), Some(bundle)) if kind == init_type => bundle,
        _ => {
            return Err(InvalidInput(format!(
                "activity {} is not a completed {init_type} activity",
                activity["id"]
            ))
            .into());
        }
    };

    let mut client = ImportClient::new(&quorum)?;
    match target {
        ImportTarget::Wallet { name, mnemonic } => {
            let encrypted_bundle =
                client.encrypt_wallet_with_bundle(mnemonic.as_str(), bundle, &org_id, &user_id)?;
            drop(mnemonic);
            submit_activity(
                &auth,
                command,
                "import_wallet",
                "ACTIVITY_TYPE_IMPORT_WALLET",
                &ImportWalletIntent {
                    user_id,
                    wallet_name: name,
                    encrypted_bundle,
                    accounts: Vec::new(),
                },
            )
            .await
        }
        ImportTarget::PrivateKey {
            name,
            curve,
            address_formats,
            key,
        } => {
            let encrypted_bundle = client.encrypt_private_key_with_bundle(
                key.as_slice(),
                bundle,
                &org_id,
                &user_id,
            )?;
            drop(key);
            submit_activity(
                &auth,
                command,
                "import_private_key",
                "ACTIVITY_TYPE_IMPORT_PRIVATE_KEY",
                &ImportPrivateKeyIntent {
                    user_id,
                    private_key_name: name,
                    encrypted_bundle,
                    curve,
                    address_formats,
                },
            )
            .await
        }
    }
}
