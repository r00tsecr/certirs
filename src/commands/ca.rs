use crate::connect::{connect_host, connect_ldap};
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use clap::Args;

#[derive(Debug, Clone, Args)]
pub struct CaArgs {
    #[arg(long = "ca")]
    pub ca: Option<String>,
    #[arg(long = "ace-type", default_value = "allow", value_parser = ["allow", "deny"])]
    pub ace_type: String,
    #[arg(long = "enable-template")]
    pub enable_template: Option<String>,
    #[arg(long = "disable-template")]
    pub disable_template: Option<String>,
    #[arg(long = "list-templates")]
    pub list_templates: bool,
    #[arg(long = "issue-request")]
    pub issue_request: Option<String>,
    #[arg(long = "deny-request")]
    pub deny_request: Option<String>,
    #[arg(long = "add-officer")]
    pub add_officer: Option<String>,
    #[arg(long = "remove-officer")]
    pub remove_officer: Option<String>,
    #[arg(long = "add-manager")]
    pub add_manager: Option<String>,
    #[arg(long = "remove-manager")]
    pub remove_manager: Option<String>,
    #[arg(long = "backup")]
    pub backup: bool,
    #[arg(long = "config")]
    pub config: Option<String>,
    #[arg(long = "dynamic-endpoint")]
    pub dynamic_endpoint: bool,
    #[command(flatten)]
    pub target: TargetArgs,
}

pub fn run(args: CaArgs) -> Result<()> {
    let target = Target::from_args(&args.target)?;
    if args.backup {
        let host = target
            .target
            .as_deref()
            .or(target.dc_ip.as_deref())
            .ok_or(crate::error::Error::NoTarget)?;
        connect_host(host, 445, target.timeout, "smb")?;
        anyhow::bail!("CA backup requires a reachable CA host");
    }
    connect_ldap(&target)?;
    anyhow::bail!(
        "CA management for '{}' failed: directory/RPC path not reachable",
        args.ca.as_deref().unwrap_or("<unspecified>")
    );
}
