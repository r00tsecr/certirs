use crate::connect::connect_ldap;
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct TemplateArgs {
    /// Name of the certificate template
    #[arg(long = "template", required = true)]
    pub template: String,
    #[arg(long = "write-configuration")]
    pub write_configuration: Option<PathBuf>,
    /// Apply default ESC1 configuration (optional target SID, default S-1-5-11)
    #[arg(long = "write-default-configuration", num_args = 0..=1, default_missing_value = "S-1-5-11")]
    pub write_default_configuration: Option<String>,
    #[arg(long = "save-configuration")]
    pub save_configuration: Option<PathBuf>,
    #[arg(long = "no-save")]
    pub no_save: bool,
    #[arg(long = "force")]
    pub force: bool,
    #[command(flatten)]
    pub target: TargetArgs,
}

pub fn run(args: TemplateArgs) -> Result<()> {
    let target = Target::from_args(&args.target)?;
    connect_ldap(&target)?;
    anyhow::bail!(
        "LDAP connected but template '{}' could not be read or modified",
        args.template
    );
}
