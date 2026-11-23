//! Connection target and authentication options shared by AD-facing commands.

use crate::error::{Error, Result};
use clap::Args;
use std::time::Duration;

#[derive(Debug, Clone, Args, Default)]
pub struct TargetArgs {
    /// IP address of the domain controller
    #[arg(long = "dc-ip")]
    pub dc_ip: Option<String>,
    /// Hostname of the domain controller
    #[arg(long = "dc-host")]
    pub dc_host: Option<String>,
    /// IP address of the target machine
    #[arg(long = "target-ip")]
    pub target_ip: Option<String>,
    /// DNS name or IP of the target machine
    #[arg(long = "target")]
    pub target: Option<String>,
    /// Nameserver for DNS resolution
    #[arg(long = "ns")]
    pub ns: Option<String>,
    /// Use TCP for DNS queries
    #[arg(long = "dns-tcp")]
    pub dns_tcp: bool,
    /// Timeout for connections in seconds
    #[arg(long = "timeout", default_value_t = 10)]
    pub timeout: u64,
    /// Username to authenticate with (user@domain)
    #[arg(short = 'u', long = "username")]
    pub username: Option<String>,
    /// Password for authentication
    #[arg(short = 'p', long = "password")]
    pub password: Option<String>,
    /// NTLM hash ([lmhash:]nthash)
    #[arg(long = "hashes")]
    pub hashes: Option<String>,
    /// Use Kerberos authentication
    #[arg(short = 'k', long = "kerberos")]
    pub do_kerberos: bool,
    /// AES key for Kerberos
    #[arg(long = "aes")]
    pub aes: Option<String>,
    /// Don't ask for password
    #[arg(long = "no-pass")]
    pub no_pass: bool,
    /// LDAP scheme
    #[arg(long = "ldap-scheme", default_value = "ldaps", value_parser = ["ldap", "ldaps"])]
    pub ldap_scheme: String,
    /// LDAP port
    #[arg(long = "ldap-port")]
    pub ldap_port: Option<u16>,
    /// Disable LDAP channel binding
    #[arg(long = "no-ldap-channel-binding")]
    pub no_ldap_channel_binding: bool,
    /// Disable LDAP signing
    #[arg(long = "no-ldap-signing")]
    pub no_ldap_signing: bool,
    /// SIMPLE LDAP authentication
    #[arg(long = "ldap-simple-auth")]
    pub do_simple: bool,
    /// Distinguished Name of the account
    #[arg(long = "ldap-user-dn")]
    pub ldap_user_dn: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub domain: String,
    pub username: String,
    pub password: Option<String>,
    pub dc_ip: Option<String>,
    pub dc_host: Option<String>,
    pub target: Option<String>,
    pub target_ip: Option<String>,
    pub timeout: Duration,
    pub ldap_scheme: String,
    pub ldap_port: u16,
    pub hashes: Option<String>,
    pub do_kerberos: bool,
    pub do_simple: bool,
    pub ldap_signing: bool,
    pub ldap_user_dn: Option<String>,
    pub smb_port: u16,
    pub http_port: u16,
    pub https_port: u16,
}

impl Target {
    pub fn from_args(args: &TargetArgs) -> Result<Self> {
        let (username, domain) = split_user(args.username.as_deref());
        let ldap_port =
            args.ldap_port
                .unwrap_or(if args.ldap_scheme == "ldap" { 389 } else { 636 });
        Ok(Target {
            domain,
            username,
            password: args.password.clone(),
            dc_ip: args.dc_ip.clone(),
            dc_host: args.dc_host.clone(),
            target: args.target.clone(),
            target_ip: args.target_ip.clone(),
            timeout: Duration::from_secs(args.timeout.max(1)),
            ldap_scheme: args.ldap_scheme.clone(),
            ldap_port,
            hashes: args.hashes.clone(),
            do_kerberos: args.do_kerberos,
            do_simple: args.do_simple,
            ldap_signing: !args.no_ldap_signing,
            ldap_user_dn: args.ldap_user_dn.clone(),
            smb_port: 445,
            http_port: 80,
            https_port: 443,
        })
    }

    pub fn ldap_host(&self) -> Option<String> {
        self.dc_ip
            .clone()
            .or_else(|| self.dc_host.clone())
            .or_else(|| self.target_ip.clone())
            .or_else(|| self.target.clone())
            .or_else(|| {
                if self.domain.is_empty() {
                    None
                } else {
                    Some(self.domain.clone())
                }
            })
    }

    pub fn kdc_host(&self) -> Option<String> {
        self.dc_ip
            .clone()
            .or_else(|| self.dc_host.clone())
            .or_else(|| {
                if self.domain.is_empty() {
                    None
                } else {
                    Some(self.domain.clone())
                }
            })
    }

    pub fn ldap_endpoint(&self) -> Result<(String, u16)> {
        let host = self.ldap_host().ok_or(Error::NoTarget)?;
        Ok((host, self.ldap_port))
    }
}

pub fn split_user(principal: Option<&str>) -> (String, String) {
    match principal {
        Some(p) if p.contains('@') => {
            let (u, d) = p.rsplit_once('@').unwrap();
            (u.to_string(), d.to_string())
        }
        Some(p) if p.contains('\\') => {
            let (d, u) = p.split_once('\\').unwrap();
            (u.to_string(), d.to_string())
        }
        Some(p) => (p.to_string(), String::new()),
        None => (String::new(), String::new()),
    }
}
