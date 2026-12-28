use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use serde_json::to_value;
use turnkey_client::generated::{
    GetPrivateKeyRequest, GetPrivateKeyResponse, GetPrivateKeysRequest,
    external::data::v1::PrivateKey,
    immutable::{
        activity::v1::CreatePrivateKeysIntentV2,
        common::v1::{AddressFormat, Curve},
    },
};
use uuid::Uuid;

use crate::{
    auth::{ResolvedAuth, build_turnkey_client, state_dir},
    errors::MissingResource,
    export::{ExportTarget, KeyFormat, NewFile, SecretOutput, export},
    import::{ImportTarget, import, parse_address_format, parse_curve},
    operations::{OperationOutput, query, submit_activity},
    resources::{BodyArgs, Name},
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
    /// Encrypt and import a new named private key.
    Import {
        /// Name of the new private key.
        #[arg(long, value_parser = Name::parse)]
        name: Name,
        /// Curve of the key, such as `CURVE_SECP256K1`.
        #[arg(long, value_parser = parse_curve)]
        curve: Curve,
        /// Address format to derive, such as `ADDRESS_FORMAT_ETHEREUM`.
        #[arg(long = "address-format", value_name = "ADDRESS_FORMAT", value_parser = parse_address_format)]
        address_formats: Vec<AddressFormat>,
        /// Encoding of the key being imported.
        #[arg(long, value_enum, default_value_t)]
        key_format: KeyFormat,
        /// File holding the key; without it, the key is read from stdin or a no-echo prompt.
        #[arg(long)]
        from_file: Option<PathBuf>,
    },
}

pub enum PreparedPrivateKeyCommand {
    List,
    Get(Uuid),
    Create(CreatePrivateKeysIntentV2),
    Export {
        id: Uuid,
        format: KeyFormat,
        out: Option<NewFile>,
    },
    Import(ImportTarget),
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
                id,
                format: key_format,
                out: out.map(NewFile::parse).transpose()?,
            },
            Self::Import {
                name,
                curve,
                address_formats,
                key_format,
                from_file,
            } => {
                let decoder = key_format.for_curve(curve)?;
                let text = read_value(from_file.as_deref(), non_interactive, "private key")?;
                let key = decoder.decode(&text)?;
                PreparedPrivateKeyCommand::Import(ImportTarget::PrivateKey {
                    name,
                    curve,
                    address_formats,
                    key,
                })
            }
        })
    }
}

impl PreparedPrivateKeyCommand {
    pub async fn run(self, auth: ResolvedAuth) -> Result<SecretOutput> {
        match self {
            Self::Export { id, format, out } => {
                let quorum = quorum_for(auth.api_base_url.as_str())?;
                let state = state_dir()?;
                let format = match format.without_curve() {
                    Some(format) => format,
                    None => format.for_curve(fetch_private_key(&auth, id).await?.curve)?,
                };
                export(
                    &state,
                    &auth,
                    &quorum,
                    ExportTarget::PrivateKey { id, format },
                    out,
                )
                .await
            }
            Self::Import(target) => import(auth, target).await.map(Into::into),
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
                let client =
                    build_turnkey_client(auth.credential.into_stamper(), &auth.api_base_url)?;
                let data = client
                    .get_private_keys(GetPrivateKeysRequest { organization_id })
                    .await?;
                Ok(OperationOutput::result("private-key.list", to_value(data)?).into())
            }
            Self::Get(id) => {
                let private_key = fetch_private_key(&auth, id).await?;
                let data = to_value(GetPrivateKeyResponse {
                    private_key: Some(private_key),
                })?;
                Ok(OperationOutput::result("private-key.get", data).into())
            }
        }
    }
}

async fn fetch_private_key(auth: &ResolvedAuth, id: Uuid) -> Result<PrivateKey> {
    let GetPrivateKeyResponse { private_key } = query(
        "/public/v1/query/get_private_key",
        &GetPrivateKeyRequest {
            organization_id: auth.org_id.to_string(),
            private_key_id: id.to_string(),
        },
        auth,
    )
    .await?;
    private_key.ok_or_else(|| MissingResource::new("private key", id.to_string()).into())
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use clap::{Parser, error::ErrorKind};

    use super::{AddressFormat, Curve, KeyFormat, PrivateKeyCommand};

    #[derive(Debug, Parser)]
    struct PrivateKeyParser {
        #[command(subcommand)]
        command: PrivateKeyCommand,
    }

    #[test]
    fn import_rejects_unspecified_values_and_blank_names_during_parsing() {
        let PrivateKeyCommand::Import {
            name,
            curve,
            address_formats,
            key_format,
            from_file,
        } = PrivateKeyParser::try_parse_from([
            "private-key",
            "import",
            "--name",
            "hot",
            "--curve",
            "CURVE_SECP256K1",
            "--address-format",
            "ADDRESS_FORMAT_ETHEREUM",
        ])
        .unwrap()
        .command
        else {
            panic!("expected import");
        };
        assert_eq!(String::from(name), "hot");
        assert_eq!(curve, Curve::Secp256k1);
        assert_eq!(address_formats, [AddressFormat::Ethereum]);
        assert_eq!(key_format, KeyFormat::Hexadecimal);
        assert_eq!(from_file, None);

        let rejected: &[(&[&str], &str)] = &[
            (
                &[
                    "private-key",
                    "import",
                    "--name",
                    " ",
                    "--curve",
                    "CURVE_SECP256K1",
                ],
                "name must not be blank",
            ),
            (
                &[
                    "private-key",
                    "import",
                    "--name",
                    "hot",
                    "--curve",
                    "CURVE_UNSPECIFIED",
                ],
                r#"unknown curve "CURVE_UNSPECIFIED"; expected a CURVE_ name"#,
            ),
            (
                &[
                    "private-key",
                    "import",
                    "--name",
                    "hot",
                    "--curve",
                    "CURVE_SECP256K1",
                    "--address-format",
                    "ADDRESS_FORMAT_UNSPECIFIED",
                ],
                r#"unknown address format "ADDRESS_FORMAT_UNSPECIFIED"; expected an ADDRESS_FORMAT_ name"#,
            ),
        ];
        for (args, message) in rejected {
            let error = PrivateKeyParser::try_parse_from(args.iter().copied()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ValueValidation, "{error}");
            assert_eq!(
                error.source().map(ToString::to_string).as_deref(),
                Some(*message),
                "{error}"
            );
        }
    }
}
