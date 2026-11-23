//! Offline parse of BOF / Windows .reg certificate template cache dumps.

use crate::constants::oid_to_name;
use crate::error::{Error, Result};
use crate::esc::{assess_template, Assessment, RawTemplate};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserFormat {
    Bof,
    Reg,
    Oc2Bof,
}

impl ParserFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "bof" => Ok(ParserFormat::Bof),
            "reg" => Ok(ParserFormat::Reg),
            "oc2_bof" | "oc2-bof" => Ok(ParserFormat::Oc2Bof),
            other => Err(Error::Parse(format!("unknown format {other}"))),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedTemplate {
    pub name: String,
    pub attributes: BTreeMap<String, AttrValue>,
}

#[derive(Debug, Clone)]
pub enum AttrValue {
    Dword(i64),
    Sz(String),
    MultiSz(Vec<String>),
    Binary(Vec<u8>),
}

impl AttrValue {
    pub fn as_u32(&self) -> u32 {
        match self {
            AttrValue::Dword(v) => *v as u32,
            AttrValue::Sz(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn as_strings(&self) -> Vec<String> {
        match self {
            AttrValue::Sz(s) => vec![s.clone()],
            AttrValue::MultiSz(v) => v.clone(),
            _ => Vec::new(),
        }
    }
}

fn map_name(name: &str) -> String {
    match name {
        "DisplayName" => "displayName".into(),
        "ValidityPeriod" => "pKIExpirationPeriod".into(),
        "RenewalOverlap" => "pKIOverlapPeriod".into(),
        "ExtKeyUsageSyntax" => "pKIExtendedKeyUsage".into(),
        "Security" => "nTSecurityDescriptor".into(),
        other => other.to_string(),
    }
}

/// Parse BOF-style registry dump of CertificateTemplateCache.
pub fn parse_bof(contents: &str) -> Result<Vec<ParsedTemplate>> {
    let cleaned =
        Regex::new(r"\n\n\d{2}/\d{2} (\d{2}:){2}\d{2} UTC \[output\]\nreceived output:\n")
            .unwrap()
            .replace_all(contents, "");

    let prefix = r"HKEY_USERS\.DEFAULT\Software\Microsoft\Cryptography\CertificateTemplateCache\";
    let mut templates = Vec::new();
    let mut current: Option<ParsedTemplate> = None;
    let mut lines = cleaned.lines().peekable();

    while let Some(line) = lines.next() {
        if line.contains(prefix) {
            if let Some(t) = current.take() {
                templates.push(t);
            }
            let name = line.split('\\').last().unwrap_or("").trim().to_string();
            current = Some(ParsedTemplate {
                name,
                attributes: BTreeMap::new(),
            });
            continue;
        }
        if !line.starts_with('\t') {
            continue;
        }
        let stripped = line.trim();
        let parts: Vec<&str> = stripped.splitn(3, char::is_whitespace).collect();
        // name datatype ...
        let re_parts: Vec<&str> = Regex::new(r"\s+").unwrap().splitn(stripped, 3).collect();
        if re_parts.len() < 2 {
            let _ = parts;
            continue;
        }
        let name = map_name(re_parts[0]);
        let datatype = re_parts[1];
        let Some(template) = current.as_mut() else {
            continue;
        };
        match datatype {
            "REG_DWORD" => {
                let rest = stripped.split("REG_DWORD").nth(1).unwrap_or("").trim();
                let val = parse_int(rest);
                template.attributes.insert(name, AttrValue::Dword(val));
            }
            "REG_SZ" => {
                let rest = stripped.split("REG_SZ").nth(1).unwrap_or("").trim();
                template
                    .attributes
                    .insert(name, AttrValue::Sz(rest.to_string()));
            }
            "REG_MULTI_SZ" => {
                let rest = stripped.split("REG_MULTI_SZ").nth(1).unwrap_or("").trim();
                let vals = if rest.is_empty() {
                    Vec::new()
                } else {
                    rest.split("\\0").map(|s| s.to_string()).collect()
                };
                template.attributes.insert(name, AttrValue::MultiSz(vals));
            }
            "REG_BINARY" => {
                let mut hex_parts = Vec::new();
                loop {
                    match lines.peek() {
                        Some(next) if next.starts_with(' ') => {
                            let n = lines.next().unwrap();
                            hex_parts.extend(n.split_whitespace().map(|s| s.to_string()));
                        }
                        _ => break,
                    }
                }
                let hex: String = hex_parts.concat();
                let data = hex::decode(hex.replace(' ', "")).unwrap_or_default();
                template.attributes.insert(name, AttrValue::Binary(data));
            }
            _ => {}
        }
    }
    if let Some(t) = current {
        templates.push(t);
    }
    Ok(templates)
}

fn parse_int(s: &str) -> i64 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse().unwrap_or(0)
    }
}

/// Parse a Windows .reg export of the template cache.
pub fn parse_reg(contents: &str) -> Result<Vec<ParsedTemplate>> {
    if !contents.contains("Windows Registry Editor Version") && !contents.contains("HKEY_USERS") {
        return Err(Error::Parse(
            "Unexpected file format, Windows registry file expected".into(),
        ));
    }
    let prefix =
        "[HKEY_USERS\\.DEFAULT\\Software\\Microsoft\\Cryptography\\CertificateTemplateCache\\";
    let mut templates = Vec::new();
    let mut current: Option<ParsedTemplate> = None;
    let mut pending_hex: Option<(String, String)> = None;

    for line in contents.lines() {
        let line = line.trim_end();
        if let Some((name, mut hex)) = pending_hex.take() {
            let continued = line.trim();
            hex.push_str(continued);
            if hex.trim_end().ends_with('\\') {
                pending_hex = Some((name, hex));
                continue;
            }
            if let Some(t) = current.as_mut() {
                insert_reg_value(t, &name, &hex);
            }
            continue;
        }
        if line.starts_with(prefix)
            || line.contains("CertificateTemplateCache\\") && line.starts_with('[')
        {
            if let Some(t) = current.take() {
                templates.push(t);
            }
            let inner = line.trim_start_matches('[').trim_end_matches(']');
            let name = inner.split('\\').last().unwrap_or("").to_string();
            current = Some(ParsedTemplate {
                name,
                attributes: BTreeMap::new(),
            });
            continue;
        }
        if !line.starts_with('"') {
            continue;
        }
        let Some((name, raw)) = line.split_once('=') else {
            continue;
        };
        let name = map_name(name.trim().trim_matches('"'));
        let raw = raw.trim();
        if raw.ends_with('\\') && (raw.starts_with("hex:") || raw.starts_with("hex(7):")) {
            pending_hex = Some((name, raw.to_string()));
            continue;
        }
        if let Some(t) = current.as_mut() {
            insert_reg_value(t, &name, raw);
        }
    }
    if let Some(t) = current {
        templates.push(t);
    }
    Ok(templates)
}

fn insert_reg_value(t: &mut ParsedTemplate, name: &str, raw: &str) {
    if raw.starts_with('"') {
        let s = raw.trim_matches('"');
        t.attributes
            .insert(name.to_string(), AttrValue::Sz(s.to_string()));
    } else if let Some(hex) = raw.strip_prefix("dword:") {
        let mut v = i64::from_str_radix(hex, 16).unwrap_or(0);
        if v >= 2i64.pow(31) {
            v -= 2i64.pow(32);
        }
        t.attributes.insert(name.to_string(), AttrValue::Dword(v));
    } else if let Some(hex) = raw.strip_prefix("hex:") {
        t.attributes
            .insert(name.to_string(), AttrValue::Binary(parse_reg_hex(hex)));
    } else if let Some(hex) = raw.strip_prefix("hex(7):") {
        let bytes = parse_reg_hex(hex);
        let text = String::from_utf16_lossy(
            &bytes
                .chunks(2)
                .filter_map(|c| {
                    if c.len() == 2 {
                        Some(u16::from_le_bytes([c[0], c[1]]))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>(),
        );
        let vals: Vec<String> = text
            .trim_end_matches('\0')
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        t.attributes
            .insert(name.to_string(), AttrValue::MultiSz(vals));
    }
}

fn parse_reg_hex(s: &str) -> Vec<u8> {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    hex::decode(cleaned).unwrap_or_default()
}

pub fn parse_oc2_bof(contents: &str) -> Result<Vec<ParsedTemplate>> {
    let prefix = r"HKEY_USERS\.DEFAULT\Software\Microsoft\Cryptography\CertificateTemplateCache\";
    let mut templates = Vec::new();
    let mut current: Option<ParsedTemplate> = None;
    let mut name: Option<String> = None;
    let mut datatype: Option<String> = None;
    let offset = 11;

    for line in contents.lines() {
        if line.contains(prefix) {
            if let Some(t) = current.take() {
                templates.push(t);
            }
            let tname = line.split('\\').last().unwrap_or("").trim().to_string();
            current = Some(ParsedTemplate {
                name: tname,
                attributes: BTreeMap::new(),
            });
            name = None;
            datatype = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("Reg Value") {
            name = Some(
                rest.get((offset as usize).saturating_sub(9)..)
                    .unwrap_or(rest)
                    .trim()
                    .trim_end_matches(':')
                    .to_string(),
            );
            // Python uses line[offset:-1] with offset=11 → skip "Reg Value " (10 chars) plus one?
            // "Reg Value".len()==9, offset=11 means line[11:-1]
            if line.len() > 12 {
                name = Some(line[11..line.len().saturating_sub(1)].to_string());
            }
        } else if line.starts_with("Reg Type") {
            if line.len() > 12 {
                datatype = Some(line[11..line.len().saturating_sub(1)].to_string());
            }
        } else if line.starts_with("Reg Data") {
            if line.len() <= 12 {
                continue;
            }
            let data = line[11..line.len().saturating_sub(1)].trim().to_string();
            let (Some(n), Some(dt), Some(t)) = (name.as_ref(), datatype.as_ref(), current.as_mut())
            else {
                continue;
            };
            let mapped = map_name(n);
            match dt.as_str() {
                "REG_DWORD" => {
                    t.attributes.insert(
                        mapped,
                        AttrValue::Dword(i64::from_str_radix(&data, 16).unwrap_or(0)),
                    );
                }
                "REG_SZ" => {
                    t.attributes.insert(mapped, AttrValue::Sz(data));
                }
                "REG_MULTI_SZ" => {
                    let vals = if data.is_empty() {
                        Vec::new()
                    } else {
                        data.split(' ').map(|s| s.to_string()).collect()
                    };
                    t.attributes.insert(mapped, AttrValue::MultiSz(vals));
                }
                "REG_BINARY" => {
                    t.attributes.insert(
                        mapped,
                        AttrValue::Binary(hex::decode(&data).unwrap_or_default()),
                    );
                }
                _ => {}
            }
        }
    }
    if let Some(t) = current {
        templates.push(t);
    }
    Ok(templates)
}

pub fn parsed_to_raw(t: &ParsedTemplate, published: &[String]) -> RawTemplate {
    let enabled = published.is_empty() || published.iter().any(|p| p.eq_ignore_ascii_case(&t.name));
    let eku = t
        .attributes
        .get("pKIExtendedKeyUsage")
        .map(|v| v.as_strings())
        .unwrap_or_default();
    let app_pol = t
        .attributes
        .get("msPKI-RA-Application-Policies")
        .map(|v| v.as_strings())
        .unwrap_or_default();
    let policies = t
        .attributes
        .get("msPKI-Certificate-Policy")
        .map(|v| v.as_strings())
        .unwrap_or_default();
    let sd = t.attributes.get("nTSecurityDescriptor").and_then(|v| {
        if let AttrValue::Binary(b) = v {
            Some(b.clone())
        } else {
            None
        }
    });
    RawTemplate {
        name: t.name.clone(),
        display_name: t.attributes.get("displayName").and_then(|v| match v {
            AttrValue::Sz(s) => Some(s.clone()),
            _ => None,
        }),
        enabled,
        eku,
        application_policies: app_pol,
        certificate_name_flag: t
            .attributes
            .get("msPKI-Certificate-Name-Flag")
            .map(|v| v.as_u32())
            .unwrap_or(0),
        enrollment_flag: t
            .attributes
            .get("msPKI-Enrollment-Flag")
            .map(|v| v.as_u32())
            .unwrap_or(0),
        private_key_flag: t
            .attributes
            .get("msPKI-Private-Key-Flag")
            .map(|v| v.as_u32())
            .unwrap_or(0),
        authorized_signatures_required: t
            .attributes
            .get("msPKI-RA-Signature")
            .map(|v| v.as_u32())
            .unwrap_or(0),
        schema_version: t
            .attributes
            .get("msPKI-Template-Schema-Version")
            .map(|v| v.as_u32())
            .unwrap_or(1),
        certificate_policies: policies,
        issuance_policies_linked_groups: Vec::new(),
        security_descriptor: sd,
    }
}

#[derive(Debug, Clone)]
pub struct ParseResult {
    pub templates: Vec<(ParsedTemplate, Assessment)>,
}

/// Parse a file and classify templates using the shipped ESC classifier.
pub fn parse_and_assess(
    contents: &str,
    format: ParserFormat,
    published: &[String],
    user_sids: &[String],
) -> Result<ParseResult> {
    let parsed = match format {
        ParserFormat::Bof => parse_bof(contents)?,
        ParserFormat::Reg => parse_reg(contents)?,
        ParserFormat::Oc2Bof => parse_oc2_bof(contents)?,
    };
    let mut templates = Vec::new();
    for t in parsed {
        let raw = parsed_to_raw(&t, published);
        let assessment = assess_template(&raw, user_sids);
        templates.push((t, assessment));
    }
    Ok(ParseResult { templates })
}

pub fn parse_file(
    path: &Path,
    format: ParserFormat,
    published: &[String],
    user_sids: &[String],
) -> Result<ParseResult> {
    let bytes = std::fs::read(path)?;
    let contents = if bytes.starts_with(&[0xff, 0xfe]) || looks_utf16le(&bytes) {
        decode_utf16le(&bytes)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    parse_and_assess(&contents, format, published, user_sids)
}

fn looks_utf16le(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let start = if bytes.starts_with(&[0xff, 0xfe]) {
        2
    } else {
        0
    };
    let u16s: Vec<u16> = bytes[start..]
        .chunks(2)
        .filter_map(|c| {
            if c.len() == 2 {
                Some(u16::from_le_bytes([c[0], c[1]]))
            } else {
                None
            }
        })
        .collect();
    String::from_utf16_lossy(&u16s)
}

pub fn format_parse_result(result: &ParseResult, vulnerable_only: bool) -> String {
    let mut out = String::from("Certificate Templates\n");
    let mut any = false;
    for (t, a) in &result.templates {
        if vulnerable_only && a.issues.is_empty() {
            continue;
        }
        any = true;
        let display = t
            .attributes
            .get("displayName")
            .and_then(|v| match v {
                AttrValue::Sz(s) => Some(s.as_str()),
                _ => None,
            })
            .unwrap_or(&t.name);
        out.push_str(&format!("  Template Name: {}\n", t.name));
        out.push_str(&format!("  Display Name: {display}\n"));
        if let Some(eku) = t.attributes.get("pKIExtendedKeyUsage") {
            let names: Vec<String> = eku.as_strings().iter().map(|e| oid_to_name(e)).collect();
            out.push_str(&format!("  Extended Key Usage: {}\n", names.join(", ")));
        }
        if a.issues.is_empty() {
            out.push_str("  Vulnerabilities: none\n");
        } else {
            out.push_str("  Vulnerabilities:\n");
            for issue in &a.issues {
                out.push_str(&format!("    [{}] {}\n", issue.id, issue.detail));
            }
        }
        out.push('\n');
    }
    if !any {
        out.push_str("  (no templates)\n");
    }
    out
}
