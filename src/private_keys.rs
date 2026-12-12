use anyhow::Result;
use clap::Subcommand;
use serde_json::to_value;
use turnkey_client::generated::{
    GetPrivateKeyRequest, GetPrivateKeysRequest, immutable::activity::v1::CreatePrivateKeysIntentV2,
};
use uuid::Uuid;

use crate::{
    auth::{ResolvedAuth, build_turnkey_client},
    errors::MissingResource,
    operations::{OperationOutput, submit_activity},
    resources::BodyArgs,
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
}

pub enum PreparedPrivateKeyCommand {
    List,
    Get(Uuid),
    Create(CreatePrivateKeysIntentV2),
}

impl PrivateKeyCommand {
    pub fn prepare(self) -> Result<PreparedPrivateKeyCommand> {
        Ok(match self {
            Self::List => PreparedPrivateKeyCommand::List,
            Self::Get { id } => PreparedPrivateKeyCommand::Get(id),
            Self::Create(input) => PreparedPrivateKeyCommand::Create(input.parse()?),
        })
    }
}

impl PreparedPrivateKeyCommand {
    pub async fn run(self, auth: ResolvedAuth) -> Result<OperationOutput> {
        match self {
            Self::Create(params) => {
                submit_activity(
                    &auth,
                    "private-key.create",
                    "create_private_keys",
                    "ACTIVITY_TYPE_CREATE_PRIVATE_KEYS_V2",
                    &params,
                )
                .await
            }
            Self::List => {
                let organization_id = auth.org_id.to_string();
                let client = build_turnkey_client(auth.stamper, &auth.api_base_url)?;
                let data = client
                    .get_private_keys(GetPrivateKeysRequest { organization_id })
                    .await?;
                Ok(OperationOutput::result("private-key.list", to_value(data)?))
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
                Ok(OperationOutput::result("private-key.get", to_value(data)?))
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
