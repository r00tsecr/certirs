use crate::certificate::{
    cert_to_pem, create_pfx, identities_from_der, key_to_pem, load_pem_cert, load_pfx, write_file,
};
use anyhow::Context;
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct CertArgs {
    /// Load certificate and private key from PFX/P12 file
    #[arg(long = "pfx")]
    pub pfx: Option<PathBuf>,
    /// Password for the input PFX/P12 file
    #[arg(long = "password")]
    pub password: Option<String>,
    /// Load private key from PEM or DER file
    #[arg(long = "key")]
    pub key: Option<PathBuf>,
    /// Load certificate from PEM or DER file
    #[arg(long = "cert")]
    pub cert: Option<PathBuf>,
    /// Export to PFX/P12 file
    #[arg(long = "export")]
    pub export: bool,
    /// Output filename
    #[arg(long = "out")]
    pub out: Option<PathBuf>,
    /// Don't include certificate in output
    #[arg(long = "nocert")]
    pub nocert: bool,
    /// Don't include private key in output
    #[arg(long = "nokey")]
    pub nokey: bool,
    /// Password to protect the output PFX
    #[arg(long = "export-password")]
    pub export_password: Option<String>,
}

pub fn run(args: CertArgs) -> Result<()> {
    if args.pfx.is_none() && args.cert.is_none() && args.key.is_none() {
        anyhow::bail!("--pfx, --cert, or --key is required");
    }

    let mut cert_der: Option<Vec<u8>> = None;
    let mut key_der: Option<Vec<u8>> = None;
    let mut key_pem: Option<String> = None;

    if let Some(path) = &args.pfx {
        eprintln!("[*] Loading PFX {}", path.display());
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let loaded = load_pfx(&data, args.password.as_deref())?;
        let ids = identities_from_der(&loaded.cert_der)?;
        eprintln!("{}", ids.format());
        cert_der = Some(loaded.cert_der);
        key_der = loaded.key_der;
        key_pem = loaded.key_pem;
    }

    if let Some(path) = &args.cert {
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let der = load_pem_cert(&data)?;
        let ids = identities_from_der(&der)?;
        eprintln!("{}", ids.format());
        cert_der = Some(der);
    }

    if let Some(path) = &args.key {
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if let Ok(pem) = std::str::from_utf8(&data) {
            if pem.contains("PRIVATE KEY") {
                key_pem = Some(pem.to_string());
                if let Ok(pkey) = openssl::pkey::PKey::private_key_from_pem(&data) {
                    key_der = pkey.private_key_to_pkcs8().ok();
                }
            } else {
                key_der = Some(data.clone());
            }
        } else {
            key_der = Some(data);
        }
    }

    if args.export {
        let cert = cert_der.as_deref().ok_or_else(|| {
            crate::error::Error::msg("Both certificate and private key are required for PFX export")
        })?;
        let key = key_der.as_deref().ok_or_else(|| {
            crate::error::Error::msg("Both certificate and private key are required for PFX export")
        })?;
        let pfx = create_pfx(cert, key, args.export_password.as_deref())?;
        if let Some(out) = &args.out {
            write_file(out, &pfx)?;
            eprintln!("[*] Data written to {}", out.display());
        } else {
            use std::io::Write;
            std::io::stdout().write_all(&pfx)?;
        }
        return Ok(());
    }

    let mut output = String::new();
    if let Some(der) = &cert_der {
        if !args.nocert {
            output.push_str(&cert_to_pem(der));
        }
    }
    if !args.nokey {
        if let Some(pem) = &key_pem {
            output.push_str(pem);
            if !pem.ends_with('\n') {
                output.push('\n');
            }
        } else if let Some(der) = &key_der {
            output.push_str(&key_to_pem(der));
        }
    }
    if output.is_empty() {
        anyhow::bail!("Output is empty");
    }
    if let Some(out) = &args.out {
        write_file(out, output.as_bytes())?;
        eprintln!("[*] Data written to {}", out.display());
    } else {
        print!("{output}");
    }
    Ok(())
}
