use crate::certificate::{create_csr, create_csr_attributes, write_file};
use crate::connect::{connect_host, connect_ldap};
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Args)]
pub struct ReqArgs {
    /// Certificate Authority name
    #[arg(long = "ca")]
    pub ca: Option<String>,
    /// Certificate template (default: User)
    #[arg(long = "template", default_value = "User")]
    pub template: String,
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
    #[arg(long = "on-behalf-of")]
    pub on_behalf_of: Option<String>,
    #[arg(long = "pfx")]
    pub pfx: Option<PathBuf>,
    #[arg(long = "pfx-password")]
    pub pfx_password: Option<String>,
    #[arg(long = "key-size", default_value_t = 2048)]
    pub key_size: u32,
    #[arg(long = "archive-key")]
    pub archive_key: bool,
    #[arg(long = "cax-cert")]
    pub cax_cert: bool,
    #[arg(long = "renew")]
    pub renew: bool,
    #[arg(long = "application-policies", num_args = 1..)]
    pub application_policies: Vec<String>,
    #[arg(long = "smime")]
    pub smime: Option<String>,
    #[arg(long = "out")]
    pub out: Option<PathBuf>,
    #[arg(long = "web")]
    pub web: bool,
    #[arg(long = "dcom")]
    pub dcom: bool,
    #[arg(long = "dynamic-endpoint")]
    pub dynamic_endpoint: bool,
    #[arg(long = "http-scheme", default_value = "http", value_parser = ["http", "https"])]
    pub http_scheme: String,
    #[arg(long = "http-port")]
    pub http_port: Option<u16>,
    #[arg(long = "no-channel-binding")]
    pub no_channel_binding: bool,
    #[command(flatten)]
    pub target: TargetArgs,
}

pub fn run(args: ReqArgs) -> Result<()> {
    let username = args
        .target
        .username
        .as_deref()
        .and_then(|u| u.split('@').next())
        .unwrap_or("User");

    let (csr, _key) = create_csr(
        username,
        args.upn.as_deref(),
        args.dns.as_deref(),
        args.sid.as_deref(),
        args.subject.as_deref(),
        args.key_size,
    )?;
    let attrs = create_csr_attributes(
        &args.template,
        args.dns.as_deref(),
        args.upn.as_deref(),
        args.sid.as_deref(),
    );
    eprintln!(
        "[*] Generated CSR ({} bytes) for template '{}' with attributes: {}",
        csr.len(),
        args.template,
        attrs.join(", ")
    );
    if let Some(out) = &args.out {
        if out.extension().and_then(|e| e.to_str()) == Some("csr") {
            write_file(out, &csr)?;
            eprintln!("[*] Wrote CSR to {}", out.display());
        }
    }

    let target = Target::from_args(&args.target)?;
    if args.web {
        let host = target
            .target
            .as_deref()
            .or(target.dc_ip.as_deref())
            .ok_or(crate::error::Error::NoTarget)?;
        let port = args
            .http_port
            .unwrap_or(if args.http_scheme == "https" { 443 } else { 80 });
        connect_host(
            host,
            port,
            Duration::from_secs(args.target.timeout.max(1)),
            "http",
        )?;
        anyhow::bail!("web enrollment endpoint did not respond");
    }
    if args.dcom {
        let host = target
            .target
            .as_deref()
            .or(target.dc_ip.as_deref())
            .ok_or(crate::error::Error::NoTarget)?;
        connect_host(host, 135, target.timeout, "dcom")?;
        anyhow::bail!("DCOM enrollment endpoint did not respond");
    }

    // RPC enrollment talks to the CA / DC
    connect_ldap(&target)?;
    anyhow::bail!("RPC certificate enrollment is unavailable without a reachable CA");
}
