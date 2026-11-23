//! Certificate identity selection, matching Certipy's `auth` prompts.

use std::io::{BufRead, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertId {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPrincipal {
    pub id_type: Option<String>,
    pub identity: Option<String>,
    pub cert_username: Option<String>,
    pub cert_domain: Option<String>,
    pub username: String,
    pub domain: String,
}

#[derive(Debug)]
pub struct Aborted;

pub fn id_to_parts(kind: &str, value: &str) -> (String, String) {
    if kind == "DNS Host Name" {
        let mut parts = value.split('.');
        let host = parts.next().unwrap_or(value);
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() {
            (value.to_string(), String::new())
        } else {
            (format!("{host}$"), rest.join("."))
        }
    } else if kind == "UPN" {
        match value.rsplit_once('@') {
            Some((user, domain)) => (user.to_string(), domain.to_string()),
            None => (value.to_string(), String::new()),
        }
    } else {
        (String::new(), String::new())
    }
}

fn prompt_index(prompt_lines: &[String], count: usize, input: &mut dyn BufRead) -> Result<usize, Aborted> {
    for line in prompt_lines {
        eprintln!("{line}");
    }
    loop {
        eprint!("> ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if input.read_line(&mut line).is_err() || line.is_empty() && input.fill_buf().ok().is_some_and(|b| b.is_empty())
        {
            if line.is_empty() {
                return Err(Aborted);
            }
        }
        if line.is_empty() {
            return Err(Aborted);
        }
        match line.trim().parse::<usize>() {
            Ok(i) if i < count => return Ok(i),
            Ok(_) => eprintln!("[-] Invalid index"),
            Err(_) => eprintln!("[-] Invalid input, enter a number"),
        }
    }
}

/// Pick the certificate identity the way Python `Authenticate.authenticate` does.
pub fn choose_principal(
    identities: &[CertId],
    mut username: Option<String>,
    mut domain: Option<String>,
    input: &mut dyn BufRead,
) -> Result<ResolvedPrincipal, Aborted> {
    let mut id_type = None;
    let mut identity = None;
    let mut cert_username = None;
    let mut cert_domain = None;

    if identities.is_empty() {
        eprintln!("[-] Could not find identity in the provided certificate");
    } else if identities.len() == 1 {
        let (u, d) = id_to_parts(&identities[0].kind, &identities[0].value);
        id_type = Some(identities[0].kind.clone());
        identity = Some(identities[0].value.clone());
        cert_username = Some(u);
        cert_domain = Some(d);
    } else {
        eprintln!("[*] Found multiple identities in certificate");
        if let Some(ref user) = username {
            let mut matching = Vec::new();
            for id in identities {
                let (u, d) = id_to_parts(&id.kind, &id.value);
                if !u.is_empty()
                    && (u.eq_ignore_ascii_case(user) || format!("{u}$").eq_ignore_ascii_case(user))
                {
                    matching.push((id, u, d));
                }
            }
            if matching.len() == 1 {
                let (id, u, d) = matching.remove(0);
                eprintln!("[*] Using identity: {}: {}", id.kind, id.value);
                id_type = Some(id.kind.clone());
                identity = Some(id.value.clone());
                cert_username = Some(u);
                cert_domain = Some(d);
            } else if matching.len() > 1 {
                eprintln!("[*] Found multiple identities for username '{user}'");
                eprintln!("[*] Please select one:");
                let lines: Vec<String> = matching
                    .iter()
                    .enumerate()
                    .map(|(i, (id, u, d))| {
                        format!("    [{i}] {}: {:?} ({u}@{d})", id.kind, id.value)
                    })
                    .collect();
                let idx = prompt_index(&lines, matching.len(), input)?;
                let (id, u, d) = &matching[idx];
                id_type = Some(id.kind.clone());
                identity = Some(id.value.clone());
                cert_username = Some(u.clone());
                cert_domain = Some(d.clone());
            } else {
                eprintln!("[-] No identities match username '{user}'");
                eprintln!("[*] Please select an identity:");
                let picked = prompt_all(identities, input)?;
                id_type = Some(picked.0);
                identity = Some(picked.1);
                cert_username = Some(picked.2);
                cert_domain = Some(picked.3);
            }
        } else {
            eprintln!("[*] Please select an identity:");
            let picked = prompt_all(identities, input)?;
            id_type = Some(picked.0);
            identity = Some(picked.1);
            cert_username = Some(picked.2);
            cert_domain = Some(picked.3);
        }
    }

    if username.as_deref().is_none_or(|s| s.is_empty()) {
        username = cert_username.clone();
    }
    if domain.as_deref().is_none_or(|s| s.is_empty()) {
        domain = cert_domain.clone();
    }

    confirm_mismatch(
        username.as_deref(),
        domain.as_deref(),
        cert_username.as_deref(),
        cert_domain.as_deref(),
        input,
    )?;

    let username = username.unwrap_or_default();
    let domain = domain.unwrap_or_default();
    if username.is_empty() || domain.is_empty() {
        eprintln!(
            "[-] Username or domain is not specified, and identity information was not found in the certificate"
        );
        return Err(Aborted);
    }
    Ok(ResolvedPrincipal {
        id_type,
        identity,
        cert_username,
        cert_domain,
        username: username.to_lowercase(),
        domain: domain.to_lowercase(),
    })
}

fn prompt_all(identities: &[CertId], input: &mut dyn BufRead) -> Result<(String, String, String, String), Aborted> {
    let lines: Vec<String> = identities
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let (u, d) = id_to_parts(&id.kind, &id.value);
            let u = if u.is_empty() { "unknown".into() } else { u };
            let d = if d.is_empty() { "unknown".into() } else { d };
            format!("    [{i}] {}: {:?} ({u}@{d})", id.kind, id.value)
        })
        .collect();
    let idx = prompt_index(&lines, identities.len(), input)?;
    let id = &identities[idx];
    let (u, d) = id_to_parts(&id.kind, &id.value);
    Ok((id.kind.clone(), id.value.clone(), u, d))
}

fn confirm_mismatch(
    username: Option<&str>,
    domain: Option<&str>,
    cert_username: Option<&str>,
    cert_domain: Option<&str>,
    input: &mut dyn BufRead,
) -> Result<(), Aborted> {
    if let (Some(cu), Some(u)) = (cert_username, username) {
        if !cu.is_empty()
            && !cu.eq_ignore_ascii_case(u)
            && !format!("{cu}$").eq_ignore_ascii_case(u)
        {
            eprintln!(
                "[-] The provided username does not match the identity found in the certificate: '{u}' - '{cu}'"
            );
            if !confirm("Do you want to continue? (Y/n): ", input)? {
                return Err(Aborted);
            }
        }
    }
    if let (Some(cd), Some(d)) = (cert_domain, domain) {
        let d_l = d.to_ascii_lowercase();
        let cd_l = cd.to_ascii_lowercase();
        let prefix = format!("{}.", d_l.trim_end_matches('.'));
        if !cd.is_empty() && d_l != cd_l && !cd_l.starts_with(&prefix) {
            eprintln!(
                "[-] The provided domain does not match the identity found in the certificate: '{d}' - '{cd}'"
            );
            if !confirm("Do you want to continue? (Y/n): ", input)? {
                return Err(Aborted);
            }
        }
    }
    Ok(())
}

fn confirm(prompt: &str, input: &mut dyn BufRead) -> Result<bool, Aborted> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if input.read_line(&mut line).is_err() || line.is_empty() {
        return Err(Aborted);
    }
    Ok(line.trim().to_ascii_lowercase() != "n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn upn(v: &str) -> CertId {
        CertId {
            kind: "UPN".into(),
            value: v.into(),
        }
    }
    fn dns(v: &str) -> CertId {
        CertId {
            kind: "DNS Host Name".into(),
            value: v.into(),
        }
    }

    #[test]
    fn single_identity_used_directly() {
        let mut input = Cursor::new("");
        let got = choose_principal(&[upn("Admin@CORP.LOCAL")], None, None, &mut input).unwrap();
        assert_eq!(got.username, "admin");
        assert_eq!(got.domain, "corp.local");
        assert_eq!(got.id_type.as_deref(), Some("UPN"));
    }

    #[test]
    fn username_selects_one_of_many() {
        let mut input = Cursor::new("");
        let ids = vec![upn("a@corp.local"), dns("dc.corp.local")];
        let got = choose_principal(&ids, Some("dc$".into()), None, &mut input).unwrap();
        assert_eq!(got.username, "dc$");
        assert_eq!(got.domain, "corp.local");
        assert_eq!(got.identity.as_deref(), Some("dc.corp.local"));
    }

    #[test]
    fn prompt_picks_index() {
        let mut input = Cursor::new("1\n");
        let ids = vec![upn("a@corp.local"), upn("b@other.local")];
        let got = choose_principal(&ids, None, None, &mut input).unwrap();
        assert_eq!(got.username, "b");
        assert_eq!(got.domain, "other.local");
    }

    #[test]
    fn mismatch_no_aborts() {
        let mut input = Cursor::new("n\n");
        let err = choose_principal(
            &[upn("admin@corp.local")],
            Some("other".into()),
            Some("corp.local".into()),
            &mut input,
        );
        assert!(err.is_err());
    }

    #[test]
    fn mismatch_yes_continues() {
        let mut input = Cursor::new("y\n");
        let got = choose_principal(
            &[upn("admin@corp.local")],
            Some("other".into()),
            Some("corp.local".into()),
            &mut input,
        )
        .unwrap();
        assert_eq!(got.username, "other");
    }
}
