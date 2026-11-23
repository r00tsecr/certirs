use crate::certificate::{forge, ForgeSpec};
use crate::connect::connect_ldap;
use crate::shadow::{encode_key_credential, rsa_ne_from_private_der};
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use clap::{Args, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ShadowAction {
    List,
    Add,
    Remove,
    Clear,
    Info,
    Auto,
}

#[derive(Debug, Clone, Args)]
pub struct ShadowArgs {
    pub shadow_action: ShadowAction,
    #[arg(long = "account")]
    pub account: Option<String>,
    #[arg(long = "device-id")]
    pub device_id: Option<String>,
    #[arg(long = "out")]
    pub out: Option<String>,
    #[command(flatten)]
    pub target: TargetArgs,
}

pub fn run(args: ShadowArgs) -> Result<()> {
    let target = Target::from_args(&args.target)?;
    let account = args
        .account
        .clone()
        .unwrap_or_else(|| target.username.clone());

    // Always produce Key Credential encoding for add/auto so local artifacts exist.
    if matches!(args.shadow_action, ShadowAction::Add | ShadowAction::Auto) {
        let spec = ForgeSpec {
            ca_cert_der: None,
            ca_key_der: None,
            upn: None,
            dns: None,
            sid: None,
            subject: Some(&account),
            key_size: 2048,
            validity_days: 365,
            pfx_password: None,
        };
        let (_pfx, _cert, key) = forge(spec)?;
        let (n, e) = rsa_ne_from_private_der(&key)?;
        let dn = format!("CN={account}");
        let kc = encode_key_credential(&n, &e, &dn, None)?;
        eprintln!(
            "[*] Generated Key Credential DeviceID {} (blob {} bytes, DN-Binary {} chars)",
            hex::encode(kc.device_id),
            kc.blob.len(),
            kc.dn_with_binary.len()
        );
        if let Some(out) = &args.out {
            std::fs::write(out, kc.dn_with_binary.as_bytes())?;
            eprintln!("[*] Wrote Key Credential to {out}");
        }
    }

    connect_ldap(&target)?;
    anyhow::bail!(
        "LDAP connected but shadow {:?} on '{}' could not be applied",
        format!("{:?}", args.shadow_action).to_lowercase(),
        account
    );
}
