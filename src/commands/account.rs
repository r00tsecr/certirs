use crate::connect::connect_ldap;
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use clap::{Args, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AccountAction {
    Create,
    Read,
    Update,
    Delete,
}

#[derive(Debug, Clone, Args)]
pub struct AccountArgs {
    /// Action to perform
    pub account_action: AccountAction,
    /// SAM account name to target
    #[arg(long = "user", required = true)]
    pub user: String,
    #[arg(long = "group")]
    pub group: Option<String>,
    #[arg(long = "dns")]
    pub dns: Option<String>,
    #[arg(long = "upn")]
    pub upn: Option<String>,
    #[arg(long = "sam")]
    pub sam: Option<String>,
    #[arg(long = "spns")]
    pub spns: Option<String>,
    #[arg(long = "pass")]
    pub passw: Option<String>,
    #[command(flatten)]
    pub target: TargetArgs,
}

pub fn run(args: AccountArgs) -> Result<()> {
    let target = Target::from_args(&args.target)?;
    connect_ldap(&target)?;
    anyhow::bail!(
        "LDAP bound but account {:?} for '{}' is not available without directory write path",
        format!("{:?}", args.account_action).to_lowercase(),
        args.user
    );
}
