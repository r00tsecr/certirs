//! Relay target interpretation: HTTP Web Enrollment (ESC8) vs RPC ICPR (ESC11).

use crate::error::{Error, Result};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RelayAttack {
    Esc8Http,
    Esc11Rpc,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayTarget {
    pub attack: RelayAttack,
    pub original: String,
    pub host: String,
    pub scheme: String,
    pub enrollment_url: Option<String>,
    pub ca_name: Option<String>,
}

/// Parse a Certipy relay target.
///
/// `rpc://ca.corp.local` → ESC11; `http(s)://ca` or a bare host → ESC8 Web Enrollment.
pub fn parse_relay_target(
    target: &str,
    ca: Option<&str>,
    enum_templates: bool,
) -> Result<RelayTarget> {
    let target = target.trim();
    if target.is_empty() {
        return Err(Error::msg("relay target is empty"));
    }

    if let Some(rest) = target.strip_prefix("rpc://") {
        if ca.is_none() {
            return Err(Error::msg(
                "a certificate authority is required for RPC attacks (ESC11)",
            ));
        }
        let host = rest.split('/').next().unwrap_or(rest).to_string();
        return Ok(RelayTarget {
            attack: RelayAttack::Esc11Rpc,
            original: target.to_string(),
            host,
            scheme: "rpc".into(),
            enrollment_url: None,
            ca_name: ca.map(|s| s.to_string()),
        });
    }

    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        format!("http://{target}")
    };

    let (scheme, after) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(Error::msg(format!("invalid target URL: {target}")));
    };

    let host = after
        .split('/')
        .next()
        .unwrap_or(after)
        .split(':')
        .next()
        .unwrap_or(after)
        .to_string();

    let mut enrollment = url.clone();
    if !enrollment.contains("/certsrv/") {
        if !enrollment.ends_with('/') {
            enrollment.push('/');
        }
        if enum_templates {
            enrollment.push_str("certsrv/certrqxt.asp");
        } else {
            enrollment.push_str("certsrv/certfnsh.asp");
        }
    }

    Ok(RelayTarget {
        attack: RelayAttack::Esc8Http,
        original: target.to_string(),
        host,
        scheme: scheme.to_string(),
        enrollment_url: Some(enrollment),
        ca_name: ca.map(|s| s.to_string()),
    })
}

impl RelayTarget {
    pub fn esc_label(&self) -> &'static str {
        match self.attack {
            RelayAttack::Esc8Http => "ESC8",
            RelayAttack::Esc11Rpc => "ESC11",
        }
    }
}
