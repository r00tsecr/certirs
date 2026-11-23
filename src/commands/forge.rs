use crate::certificate::{create_pfx, forge, identities_from_der, load_pfx, write_file, ForgeSpec};
use anyhow::Context;
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct ForgeArgs {
    /// Path to CA certificate and private key (PFX). If omitted, a self-signed CA is generated.
    #[arg(long = "ca-pfx")]
    pub ca_pfx: Option<PathBuf>,
    /// Password for the CA PFX file
    #[arg(long = "ca-password")]
    pub ca_password: Option<String>,
    /// User Principal Name SAN
    #[arg(long = "upn")]
    pub upn: Option<String>,
    /// DNS name SAN
    #[arg(long = "dns")]
    pub dns: Option<String>,
    /// Object SID SAN / security extension
    #[arg(long = "sid")]
    pub sid: Option<String>,
    /// Subject DN
    #[arg(long = "subject")]
    pub subject: Option<String>,
    /// RSA key length
    #[arg(long = "key-size", default_value_t = 2048)]
    pub key_size: u32,
    /// Validity period in days
    #[arg(long = "validity-period", default_value_t = 365)]
    pub validity_period: u32,
    /// Output PFX path
    #[arg(long = "out")]
    pub out: Option<PathBuf>,
    /// Password for the output PFX
    #[arg(long = "pfx-password")]
    pub pfx_password: Option<String>,
    /// Template certificate to clone (accepted, subject used as fallback)
    #[arg(long = "template")]
    pub template: Option<PathBuf>,
    /// Issuer DN
    #[arg(long = "issuer")]
    pub issuer: Option<String>,
    /// CRL distribution point
    #[arg(long = "crl")]
    pub crl: Option<String>,
    /// Custom serial number
    #[arg(long = "serial")]
    pub serial: Option<String>,
}

pub fn run(args: ForgeArgs) -> Result<()> {
    let ca = if let Some(path) = &args.ca_pfx {
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        Some(load_pfx(&data, args.ca_password.as_deref())?)
    } else {
        None
    };

    let spec = ForgeSpec {
        ca_cert_der: ca.as_ref().map(|c| c.cert_der.as_slice()),
        ca_key_der: ca.as_ref().and_then(|c| c.key_der.as_deref()),
        upn: args.upn.as_deref(),
        dns: args.dns.as_deref(),
        sid: args.sid.as_deref(),
        subject: args.subject.as_deref(),
        key_size: args.key_size,
        validity_days: args.validity_period,
        pfx_password: args.pfx_password.as_deref(),
    };

    let (pfx, cert_der, _key) = forge(spec)?;
    let ids = identities_from_der(&cert_der)?;
    eprintln!("{}", ids.format());

    let out = args.out.unwrap_or_else(|| {
        let stem = args
            .upn
            .as_deref()
            .or(args.dns.as_deref())
            .unwrap_or("forged")
            .split('@')
            .next()
            .unwrap()
            .trim_end_matches('$')
            .to_lowercase();
        if ca.is_some() {
            PathBuf::from(format!("{stem}_forged.pfx"))
        } else {
            PathBuf::from("ca.pfx")
        }
    });
    write_file(&out, &pfx)?;
    eprintln!(
        "[*] Saved forged certificate and private key to {}",
        out.display()
    );
    let _ = create_pfx;
    Ok(())
}
