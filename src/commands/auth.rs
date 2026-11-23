use crate::certificate::{identities_from_der, load_pfx};
use crate::identity::{choose_principal, CertId};
use crate::kerberos::{
    finish_pkinit, parse_as_rep, retrieve_nt_hash, send_recv, write_ccache, write_kirbi,
};
use crate::ldap::{run_shell, LdapSession};
use crate::pkinit::build_pkinit_as_req;
use crate::target::{split_user, Target, TargetArgs};
use anyhow::Context;
use anyhow::Result;
use clap::Args;
use std::io::BufReader;
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct AuthArgs {
    /// Path to certificate and private key (PFX/P12)
    #[arg(long = "pfx", required = true)]
    pub pfx: PathBuf,
    /// Password for the PFX/P12 file
    #[arg(long = "password")]
    pub password: Option<String>,
    #[arg(long = "no-save")]
    pub no_save: bool,
    #[arg(long = "no-hash")]
    pub no_hash: bool,
    #[arg(long = "print")]
    pub print: bool,
    #[arg(long = "kirbi")]
    pub kirbi: bool,
    #[arg(long = "dc-ip")]
    pub dc_ip: Option<String>,
    #[arg(long = "ns")]
    pub ns: Option<String>,
    #[arg(long = "dns-tcp")]
    pub dns_tcp: bool,
    #[arg(long = "timeout", default_value_t = 5)]
    pub timeout: u64,
    #[arg(long = "username")]
    pub username: Option<String>,
    #[arg(long = "domain")]
    pub domain: Option<String>,
    #[arg(long = "ldap-shell")]
    pub ldap_shell: bool,
    #[arg(long = "ldap-scheme", default_value = "ldaps")]
    pub ldap_scheme: String,
    #[arg(long = "ldap-port")]
    pub ldap_port: Option<u16>,
    #[arg(long = "ldap-user-dn")]
    pub ldap_user_dn: Option<String>,
}

pub fn run(args: AuthArgs) -> Result<()> {
    let data = std::fs::read(&args.pfx).with_context(|| format!("read {}", args.pfx.display()))?;
    let loaded = load_pfx(&data, args.password.as_deref())?;
    let ids = identities_from_der(&loaded.cert_der)?;
    eprintln!("{}", ids.format());

    let key = loaded
        .key_der
        .as_deref()
        .ok_or_else(|| crate::error::Error::msg("PFX has no private key"))?;

    let mut targs = TargetArgs::default();
    targs.dc_ip = args.dc_ip.clone();
    targs.timeout = args.timeout;
    targs.ldap_scheme = args.ldap_scheme.clone();
    targs.ldap_port = args.ldap_port;
    targs.ldap_user_dn = args.ldap_user_dn.clone();

    if args.ldap_shell {
        let (user, domain) = split_user(args.username.as_deref());
        let domain = args.domain.clone().unwrap_or(domain);
        targs.username = if user.is_empty() {
            None
        } else if domain.is_empty() {
            Some(user)
        } else {
            Some(format!("{user}@{domain}"))
        };
        let target = Target::from_args(&targs)?;
        let host = target.ldap_host().ok_or(crate::error::Error::NoTarget)?;
        let use_ssl = target.ldap_scheme != "ldap";
        let mut session = LdapSession::connect_schannel(
            &host,
            target.ldap_port,
            use_ssl,
            args.ldap_user_dn.as_deref(),
            &loaded.cert_der,
            key,
            target.timeout,
        )?;
        let stdin = std::io::stdin();
        let mut input = BufReader::new(stdin.lock());
        run_shell(&mut session, &mut input)?;
        return Ok(());
    }

    let (cli_user, cli_domain) = split_user(args.username.as_deref());
    let cli_domain = args.domain.clone().unwrap_or(cli_domain);
    let cert_ids: Vec<CertId> = ids
        .upns
        .iter()
        .map(|v| CertId {
            kind: "UPN".into(),
            value: v.clone(),
        })
        .chain(ids.dns_names.iter().map(|v| CertId {
            kind: "DNS Host Name".into(),
            value: v.clone(),
        }))
        .collect();
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    let resolved = choose_principal(
        &cert_ids,
        if cli_user.is_empty() { None } else { Some(cli_user) },
        if cli_domain.is_empty() { None } else { Some(cli_domain) },
        &mut input,
    )
    .map_err(|_| anyhow::anyhow!("authentication aborted"))?;
    let username = resolved.username;
    let domain = resolved.domain;
    let as_req = build_pkinit_as_req(&username, &domain, &loaded.cert_der, key)?;
    eprintln!("[*] Using principal: '{}@{}'", as_req.username, as_req.realm);

    targs.username = Some(format!("{username}@{domain}"));
    let target = Target::from_args(&targs)?;
    let host = target.kdc_host().ok_or(crate::error::Error::NoTarget)?;
    eprintln!("[*] Trying to get TGT...");
    eprintln!("[*] Connecting to kerberos://{host}:88");
    let reply = send_recv(&host, 88, target.timeout, &as_req.as_req)?;
    let as_rep = parse_as_rep(&reply)?;
    let finished = finish_pkinit(&as_req.dh, as_rep)?;
    eprintln!("[*] Got TGT");

    let cname = if finished.as_rep.cname.is_empty() {
        vec![username.clone()]
    } else {
        finished.as_rep.cname.clone()
    };
    let crealm = if finished.as_rep.crealm.is_empty() {
        as_req.realm.clone()
    } else {
        finished.as_rep.crealm.clone()
    };
    let sname = vec!["krbtgt".to_string(), crealm.clone()];
    let kirbi = write_kirbi(
        &crealm,
        &cname,
        &crealm,
        &sname,
        finished.session_etype,
        &finished.session_key,
        &finished.as_rep.ticket,
        &finished.times,
    );
    let ccache = write_ccache(
        &crealm,
        &cname,
        &crealm,
        &sname,
        finished.session_etype,
        &finished.session_key,
        &finished.as_rep.ticket,
        &finished.times,
    );
    if args.print {
        eprintln!("[*] Ticket:");
        println!(
            "{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &kirbi)
        );
    }
    if !args.no_save {
        if args.kirbi {
            let path = format!("{}.kirbi", username.trim_end_matches('$'));
            std::fs::write(&path, &kirbi)?;
            eprintln!("[*] Saved Kirbi file to '{path}'");
        } else {
            let path = format!("{}.ccache", username.trim_end_matches('$'));
            std::fs::write(&path, &ccache)?;
            eprintln!("[*] Saved credential cache to '{path}'");
        }
    }
    if args.no_hash {
        return Ok(());
    }
    eprintln!("[*] Trying to retrieve NT hash for '{username}'");
    match retrieve_nt_hash(&host, target.timeout, &finished, &username) {
        Ok((lm, nt)) => {
            eprintln!("[*] Got hash for '{username}@{domain}': {lm}:{nt}");
        }
        Err(e) => {
            eprintln!("[-] Failed to extract NT hash: {e}");
            eprintln!("[*] TGT was saved; hash extraction did not succeed");
        }
    }
    Ok(())
}
