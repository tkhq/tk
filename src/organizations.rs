use anyhow::Result;
use clap::Subcommand;
use turnkey_client::generated::immutable::activity::v1::CreateSubOrganizationIntentV8;

use crate::{
    auth::ResolvedAuth,
    operations::{OperationOutput, submit_activity},
    resources::BodyArgs,
};

#[derive(Debug, Subcommand)]
pub enum OrganizationCommand {
    /// Create a sub-organization from a `CreateSubOrganizationIntentV8` parameters object.
    Create(BodyArgs),
}

pub enum PreparedOrganizationCommand {
    Create(CreateSubOrganizationIntentV8),
}

impl OrganizationCommand {
    pub fn prepare(self) -> Result<PreparedOrganizationCommand> {
        match self {
            Self::Create(input) => Ok(PreparedOrganizationCommand::Create(input.parse()?)),
        }
    }
}

impl PreparedOrganizationCommand {
    pub async fn run(self, auth: ResolvedAuth) -> Result<OperationOutput> {
        match self {
            Self::Create(params) => {
                submit_activity(
                    &auth,
                    "organization.create",
                    "create_sub_organization",
                    "ACTIVITY_TYPE_CREATE_SUB_ORGANIZATION_V8",
                    &params,
                )
                .await
            }
        }
    }
}
