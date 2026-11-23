use crate::connect::connect_host;
use crate::relay::{parse_relay_target, RelayAttack};
use anyhow::Result;
use clap::Args;
use std::time::Duration;

#[derive(Debug, Clone, Args)]
pub struct RelayArgs {
    /// protocol://<ip or hostname> of certificate authority
    #[arg(long = "target", required = true)]
    pub target: String,
    #[arg(long = "ca")]
    pub ca: Option<String>,
    #[arg(long = "template")]
    pub template: Option<String>,
    #[arg(long = "upn")]
    pub upn: Option<String>,
    #[arg(long = "dns")]
    pub dns: Option<String>,
    #[arg(long = "sid")]
    pub sid: Option<String>,
    #[arg(long = "subject")]
    pub subject: Option<String>,
    #[arg(long = "retrieve")]
    pub retrieve: Option<i64>,
    #[arg(long = "key-size", default_value_t = 2048)]
    pub key_size: u32,
    #[arg(long = "archive-key")]
    pub archive_key: Option<String>,
    #[arg(long = "pfx-password")]
    pub pfx_password: Option<String>,
    #[arg(long = "application-policies", num_args = 1..)]
    pub application_policies: Vec<String>,
    #[arg(long = "smime")]
    pub smime: Option<String>,
    #[arg(long = "out")]
    pub out: Option<String>,
    #[arg(long = "interface", default_value = "0.0.0.0")]
    pub interface: String,
    #[arg(long = "port", default_value_t = 445)]
    pub port: u16,
    #[arg(long = "forever")]
    pub forever: bool,
    #[arg(long = "no-skip")]
    pub no_skip: bool,
    #[arg(long = "enum-templates")]
    pub enum_templates: bool,
    #[arg(long = "timeout", default_value_t = 10)]
    pub timeout: u64,
}

pub fn run(args: RelayArgs) -> Result<()> {
    let parsed = parse_relay_target(&args.target, args.ca.as_deref(), args.enum_templates)?;
    eprintln!(
        "[*] Targeting {} ({})",
        parsed.enrollment_url.as_deref().unwrap_or(&parsed.original),
        parsed.esc_label()
    );
    let port = match parsed.attack {
        RelayAttack::Esc8Http => {
            if parsed.scheme == "https" {
                443
            } else {
                80
            }
        }
        RelayAttack::Esc11Rpc => 135,
    };
    connect_host(
        &parsed.host,
        port,
        Duration::from_secs(args.timeout.max(1)),
        &parsed.scheme,
    )?;
    anyhow::bail!(
        "relay target {} is reachable but NTLM relay listener was not started without a client",
        parsed.host
    );
}
