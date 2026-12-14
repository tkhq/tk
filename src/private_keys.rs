use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use serde_json::to_value;
use turnkey_client::generated::{
    GetPrivateKeyRequest, GetPrivateKeyResponse, GetPrivateKeysRequest,
    immutable::{
        activity::v1::CreatePrivateKeysIntentV2,
        common::v1::{AddressFormat, Curve},
    },
};
use uuid::Uuid;

use crate::{
    auth::{ResolvedAuth, build_turnkey_client},
    errors::MissingResource,
    export::{ExportTarget, KeyFormat, SecretOutput, export, new_out_file},
    import::{ImportTarget, import, parse_enum},
    operations::{OperationOutput, query, submit_activity},
    resources::BodyArgs,
    secrets::input::{quorum_for, read_value},
};

#[derive(Debug, Subcommand)]
pub enum PrivateKeyCommand {
    /// List private keys.
    List,
    /// Fetch one private key by ID.
    Get {
        /// Private key ID.
        #[arg(long)]
        id: Uuid,
    },
    /// Create private keys from a `CreatePrivateKeysIntentV2` parameters object.
    Create(BodyArgs),
    /// Export a private key.
    Export {
        /// Private key ID.
        #[arg(long)]
        id: Uuid,
        /// Encoding of the exported key.
        #[arg(long, value_enum, default_value_t)]
        key_format: KeyFormat,
        /// Write the key to this new file (0600) instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import a private key, read from a file, stdin, or a prompt.
    ///
    /// The key is encrypted locally; only ciphertext is sent.
    Import {
        /// Name of the new private key.
        #[arg(long)]
        name: String,
        /// Curve of the key, such as `CURVE_SECP256K1`.
        #[arg(long, value_parser = parse_enum::<Curve>)]
        curve: Curve,
        /// Address format to derive, such as `ADDRESS_FORMAT_ETHEREUM`.
        #[arg(long = "address-format", value_parser = parse_enum::<AddressFormat>)]
        address_formats: Vec<AddressFormat>,
        /// Encoding of the key being imported.
        #[arg(long, value_enum, default_value_t)]
        key_format: KeyFormat,
        /// File holding the key.
        #[arg(long)]
        from_file: Option<PathBuf>,
        /// Approved init-import activity to continue instead of starting a new one.
        #[arg(long)]
        init_activity_id: Option<Uuid>,
    },
}

pub enum PreparedPrivateKeyCommand {
    List,
    Get(Uuid),
    Create(CreatePrivateKeysIntentV2),
    Export {
        target: ExportTarget,
        out: Option<PathBuf>,
    },
    Import {
        target: ImportTarget,
        init_activity_id: Option<Uuid>,
    },
}

impl PrivateKeyCommand {
    pub fn prepare(self, non_interactive: bool) -> Result<PreparedPrivateKeyCommand> {
        Ok(match self {
            Self::List => PreparedPrivateKeyCommand::List,
            Self::Get { id } => PreparedPrivateKeyCommand::Get(id),
            Self::Create(input) => PreparedPrivateKeyCommand::Create(input.parse()?),
            Self::Export {
                id,
                key_format,
                out,
            } => PreparedPrivateKeyCommand::Export {
                target: ExportTarget::PrivateKey {
                    id,
                    format: key_format,
                },
                out: new_out_file(out)?,
            },
            Self::Import {
                name,
                curve,
                address_formats,
                key_format,
                from_file,
                init_activity_id,
            } => {
                let curve = key_format.curve(curve)?;
                let text = read_value(from_file.as_deref(), non_interactive, "Private key: ")?;
                PreparedPrivateKeyCommand::Import {
                    target: ImportTarget::PrivateKey {
                        name,
                        curve,
                        address_formats,
                        key: key_format.decode(&text)?,
                    },
                    init_activity_id,
                }
            }
        })
    }
}

impl PreparedPrivateKeyCommand {
    pub async fn run(self, auth: ResolvedAuth) -> Result<SecretOutput> {
        match self {
            Self::Export { target, out } => {
                let quorum = quorum_for(auth.api_base_url.as_str())?;
                if let ExportTarget::PrivateKey {
                    id,
                    format: format @ KeyFormat::Solana,
                } = &target
                {
                    let GetPrivateKeyResponse { private_key } = query(
                        "/public/v1/query/get_private_key",
                        &GetPrivateKeyRequest {
                            organization_id: auth.org_id.to_string(),
                            private_key_id: id.to_string(),
                        },
                        &auth,
                    )
                    .await?;
                    let private_key = private_key
                        .ok_or_else(|| MissingResource::new("private key", id.to_string()))?;
                    format.curve(private_key.curve)?;
                }
                export(&auth, &quorum, target, out).await
            }
            Self::Import {
                target,
                init_activity_id,
            } => import(auth, target, init_activity_id).await.map(Into::into),
            Self::Create(params) => submit_activity(
                &auth,
                "private-key.create",
                "create_private_keys",
                "ACTIVITY_TYPE_CREATE_PRIVATE_KEYS_V2",
                &params,
            )
            .await
            .map(Into::into),
            Self::List => {
                let organization_id = auth.org_id.to_string();
                let client = build_turnkey_client(auth.stamper, &auth.api_base_url)?;
                let data = client
                    .get_private_keys(GetPrivateKeysRequest { organization_id })
                    .await?;
                Ok(OperationOutput::result("private-key.list", to_value(data)?).into())
            }
            Self::Get(id) => {
                let organization_id = auth.org_id.to_string();
                let client = build_turnkey_client(auth.stamper, &auth.api_base_url)?;
                let data = client
                    .get_private_key(GetPrivateKeyRequest {
                        organization_id,
                        private_key_id: id.to_string(),
                    })
                    .await?;
                if data.private_key.is_none() {
                    return Err(MissingResource::new("private key", id.to_string()).into());
                }
                Ok(OperationOutput::result("private-key.get", to_value(data)?).into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::{Parser, error::ErrorKind};

    use super::*;

    #[derive(Debug, Parser)]
    struct PrivateKeyParser {
        #[command(subcommand)]
        command: PrivateKeyCommand,
    }

    #[test]
    fn private_key_id_is_checked_before_authentication() {
        assert_eq!(
            PrivateKeyParser::try_parse_from(["private-key", "get", "--id", "not-an-id"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
    }
}
