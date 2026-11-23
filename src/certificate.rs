//! Local certificate, CSR, PFX, and identity handling (UPN / DNS / SID).

use crate::constants::{
    OID_NTDS_CA_SECURITY_EXT, OID_NTDS_OBJECTSID, OID_PRINCIPAL_NAME, SAN_URL_PREFIX,
};
use crate::error::{Error, Result};
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509Extension, X509NameBuilder, X509ReqBuilder, X509};
use std::fs;
use std::path::Path;
use x509_parser::prelude::*;
use yasna::models::ObjectIdentifier;
use yasna::Tag;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identities {
    pub upns: Vec<String>,
    pub dns_names: Vec<String>,
    pub san_url_sid: Option<String>,
    pub security_extension_sid: Option<String>,
    pub subject: Option<String>,
}

impl Identities {
    pub fn format(&self) -> String {
        let mut lines = Vec::new();
        lines.push("Certificate identities:".to_string());
        let mut found = false;
        for upn in &self.upns {
            lines.push(format!("    SAN UPN: '{upn}'"));
            found = true;
        }
        for dns in &self.dns_names {
            lines.push(format!("    SAN DNS Host Name: '{dns}'"));
            found = true;
        }
        if let Some(sid) = &self.san_url_sid {
            lines.push(format!("    SAN URL SID: '{sid}'"));
            found = true;
        }
        if let Some(sid) = &self.security_extension_sid {
            lines.push(format!("    Security Extension SID: '{sid}'"));
            found = true;
        }
        if let Some(subject) = &self.subject {
            lines.push(format!("    Subject: '{subject}'"));
            found = true;
        }
        if !found {
            lines.push("    No identities found in this certificate".to_string());
        }
        lines.join("\n")
    }

    pub fn contains_upn(&self, upn: &str) -> bool {
        self.upns.iter().any(|u| u.eq_ignore_ascii_case(upn))
    }

    pub fn contains_dns(&self, dns: &str) -> bool {
        self.dns_names.iter().any(|d| d.eq_ignore_ascii_case(dns))
    }

    pub fn contains_sid(&self, sid: &str) -> bool {
        self.san_url_sid
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(sid))
            || self
                .security_extension_sid
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(sid))
    }
}

#[derive(Debug, Clone)]
pub struct LoadedCert {
    pub cert_der: Vec<u8>,
    pub key_der: Option<Vec<u8>>,
    pub key_pem: Option<String>,
    pub cert_pem: String,
}

pub fn identities_from_der(der: &[u8]) -> Result<Identities> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| Error::Certificate(format!("parse certificate: {e}")))?;
    let mut ids = Identities {
        subject: Some(cert.subject.to_string()),
        ..Default::default()
    };

    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => ids.dns_names.push(dns.to_string()),
                GeneralName::URI(uri) => {
                    let lower = uri.to_ascii_lowercase();
                    if let Some(pos) = lower.find(SAN_URL_PREFIX) {
                        ids.san_url_sid =
                            Some(uri[pos + SAN_URL_PREFIX.len()..].trim().to_string());
                    }
                }
                GeneralName::OtherName(oid, value) => {
                    if oid.to_id_string() == OID_PRINCIPAL_NAME {
                        if let Some(upn) = extract_utf8(value) {
                            ids.upns.push(upn);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_NTDS_CA_SECURITY_EXT {
            ids.security_extension_sid = extract_sid_from_extension(ext.value);
        }
    }

    Ok(ids)
}

fn extract_utf8(bytes: &[u8]) -> Option<String> {
    if let Ok(s) = yasna::parse_der(bytes, |r| {
        r.read_tagged(Tag::context(0), |r| r.read_utf8string())
    }) {
        return Some(s);
    }
    if let Ok(s) = yasna::parse_der(bytes, |r| r.read_utf8string()) {
        return Some(s);
    }
    // Skip explicit tag header if present and try UTF8String.
    if bytes.len() > 4 && bytes[0] == 0xa0 {
        if let Ok(s) = yasna::parse_der(&bytes[2..], |r| r.read_utf8string()) {
            return Some(s);
        }
    }
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.trim_matches('\0').to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| !c.is_control() || c == '\n'))
}

fn extract_sid_from_extension(value: &[u8]) -> Option<String> {
    if let Some(pos) = value.windows(5).position(|w| w == b"S-1-5") {
        let rest = &value[pos..];
        let s = rest
            .iter()
            .take_while(|b| **b >= b' ' && **b < 0x7f)
            .copied()
            .collect::<Vec<_>>();
        return String::from_utf8(s).ok().filter(|s| s.starts_with("S-1-"));
    }
    None
}

pub fn load_pem_cert(data: &[u8]) -> Result<Vec<u8>> {
    if let Ok((_, cert)) = parse_x509_pem(data) {
        return Ok(cert.contents);
    }
    let (_, _) = X509Certificate::from_der(data)
        .map_err(|e| Error::Certificate(format!("certificate is not PEM or DER: {e}")))?;
    Ok(data.to_vec())
}

pub fn cert_to_pem(der: &[u8]) -> String {
    pem_encode("CERTIFICATE", der)
}

pub fn key_to_pem(pkcs8: &[u8]) -> String {
    pem_encode("PRIVATE KEY", pkcs8)
}

fn pem_encode(tag: &str, der: &[u8]) -> String {
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    let mut out = format!("-----BEGIN {tag}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {tag}-----\n"));
    out
}

pub fn create_pfx(cert_der: &[u8], key_der: &[u8], password: Option<&str>) -> Result<Vec<u8>> {
    let cert = X509::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    let pkey = PKey::private_key_from_der(key_der)
        .or_else(|_| PKey::private_key_from_pkcs8(key_der))
        .map_err(|e| Error::Certificate(format!("load private key: {e}")))?;
    let mut builder = openssl::pkcs12::Pkcs12::builder();
    builder.pkey(&pkey);
    builder.cert(&cert);
    builder.name("certipy");
    let pkcs12 = builder
        .build2(password.unwrap_or(""))
        .map_err(|e| Error::Certificate(format!("build PFX: {e}")))?;
    pkcs12
        .to_der()
        .map_err(|e| Error::Certificate(format!("encode PFX: {e}")))
}

pub fn load_pfx(data: &[u8], password: Option<&str>) -> Result<LoadedCert> {
    let pkcs12 =
        openssl::pkcs12::Pkcs12::from_der(data).map_err(|e| Error::Certificate(e.to_string()))?;
    let parsed = pkcs12
        .parse2(password.unwrap_or(""))
        .map_err(|e| Error::Certificate(format!("parse PFX: {e}")))?;
    let cert = parsed
        .cert
        .ok_or_else(|| Error::Certificate("PFX has no certificate".into()))?;
    let cert_der = cert
        .to_der()
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let cert_pem = cert_to_pem(&cert_der);
    let (key_der, key_pem) = if let Some(pkey) = parsed.pkey {
        let der = pkey
            .private_key_to_der()
            .or_else(|_| pkey.private_key_to_pkcs8())
            .map_err(|e| Error::Certificate(e.to_string()))?;
        let pem = pkey
            .private_key_to_pem_pkcs8()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|_| key_to_pem(&der));
        (Some(der), Some(pem))
    } else {
        (None, None)
    };
    Ok(LoadedCert {
        cert_der,
        key_der,
        key_pem,
        cert_pem,
    })
}

fn sid_extension_inner(sid: &str) -> Vec<u8> {
    let oid = ObjectIdentifier::from_slice(&[1, 3, 6, 1, 4, 1, 311, 25, 2, 1]);
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_tagged(Tag::context(0), |w| {
                w.write_sequence(|w| {
                    w.next().write_oid(&oid);
                    w.next().write_tagged(Tag::context(0), |w| {
                        w.write_bytes(sid.as_bytes());
                    });
                });
            });
        });
    })
}

fn general_names_der(upn: Option<&str>, dns: Option<&str>, sid: Option<&str>) -> Vec<u8> {
    let upn_oid = ObjectIdentifier::from_slice(&[1, 3, 6, 1, 4, 1, 311, 20, 2, 3]);
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            if let Some(d) = dns {
                w.next().write_tagged_implicit(Tag::context(2), |w| {
                    w.write_ia5_string(d);
                });
            }
            if let Some(u) = upn {
                w.next().write_tagged_implicit(Tag::context(0), |w| {
                    w.write_sequence(|w| {
                        w.next().write_oid(&upn_oid);
                        w.next().write_tagged(Tag::context(0), |w| {
                            w.write_utf8string(u);
                        });
                    });
                });
            }
            if let Some(s) = sid {
                let uri = format!("{SAN_URL_PREFIX}{s}");
                w.next().write_tagged_implicit(Tag::context(6), |w| {
                    w.write_ia5_string(&uri);
                });
            }
        });
    })
}

fn oid_to_dot(oid: &[u64]) -> String {
    oid.iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn x509_extension(oid: &[u64], inner: &[u8], critical: bool) -> Result<X509Extension> {
    let obj = Asn1Object::from_str(&oid_to_dot(oid))
        .map_err(|e| Error::Certificate(format!("OID: {e}")))?;
    let oct = Asn1OctetString::new_from_bytes(inner)
        .map_err(|e| Error::Certificate(format!("octet: {e}")))?;
    X509Extension::new_from_der(&obj, critical, &oct)
        .map_err(|e| Error::Certificate(format!("extension: {e}")))
}

fn cn_from_identity(upn: Option<&str>, dns: Option<&str>) -> String {
    if let Some(u) = upn {
        return u.split('@').next().unwrap_or(u).to_string();
    }
    if let Some(d) = dns {
        let host = d.split('.').next().unwrap_or(d);
        return format!("{host}$");
    }
    "Certipy".to_string()
}

fn generate_rsa(bits: u32) -> Result<PKey<Private>> {
    let bits = if bits < 2048 { 2048 } else { bits };
    let rsa = Rsa::generate(bits).map_err(|e| Error::Certificate(format!("RSA: {e}")))?;
    PKey::from_rsa(rsa).map_err(|e| Error::Certificate(e.to_string()))
}

fn pkey_der(pkey: &PKey<Private>) -> Result<Vec<u8>> {
    pkey.private_key_to_pkcs8()
        .or_else(|_| pkey.private_key_to_der())
        .map_err(|e| Error::Certificate(e.to_string()))
}

fn make_name(cn: &str) -> Result<openssl::x509::X509Name> {
    let mut b = X509NameBuilder::new().map_err(|e| Error::Certificate(e.to_string()))?;
    b.append_entry_by_text("CN", cn)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    Ok(b.build())
}

fn random_serial() -> Result<openssl::asn1::Asn1Integer> {
    let mut bn = BigNum::new().map_err(|e| Error::Certificate(e.to_string()))?;
    bn.rand(64, openssl::bn::MsbOption::MAYBE_ZERO, false)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    bn.to_asn1_integer()
        .map_err(|e| Error::Certificate(e.to_string()))
}

fn append_identity_extensions(
    builder: &mut openssl::x509::X509Builder,
    upn: Option<&str>,
    dns: Option<&str>,
    sid: Option<&str>,
) -> Result<()> {
    if upn.is_some() || dns.is_some() || sid.is_some() {
        let san = general_names_der(upn, dns, sid);
        builder
            .append_extension(x509_extension(&[2, 5, 29, 17], &san, false)?)
            .map_err(|e| Error::Certificate(e.to_string()))?;
    }
    if let Some(s) = sid {
        let inner = sid_extension_inner(s);
        builder
            .append_extension(x509_extension(
                &[1, 3, 6, 1, 4, 1, 311, 25, 2],
                &inner,
                false,
            )?)
            .map_err(|e| Error::Certificate(e.to_string()))?;
    }
    Ok(())
}

pub struct ForgeSpec<'a> {
    pub ca_cert_der: Option<&'a [u8]>,
    pub ca_key_der: Option<&'a [u8]>,
    pub upn: Option<&'a str>,
    pub dns: Option<&'a str>,
    pub sid: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub key_size: u32,
    pub validity_days: u32,
    pub pfx_password: Option<&'a str>,
}

/// Forge a CA-signed end-entity certificate, or a self-signed CA if no CA key is given.
pub fn forge(spec: ForgeSpec<'_>) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if let (Some(ca_cert), Some(ca_key)) = (spec.ca_cert_der, spec.ca_key_der) {
        forge_signed(&spec, ca_cert, ca_key)
    } else {
        forge_self_signed_ca(&spec)
    }
}

fn forge_self_signed_ca(spec: &ForgeSpec<'_>) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let pkey = generate_rsa(spec.key_size)?;
    let cn = spec.subject.unwrap_or("Certipy CA");
    let name = make_name(cn)?;
    let mut builder =
        openssl::x509::X509Builder::new().map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_version(2)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_subject_name(&name)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_issuer_name(&name)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_serial_number(random_serial()?.as_ref())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let days = spec.validity_days.max(1) as u32;
    builder
        .set_not_before(
            Asn1Time::days_from_now(0)
                .map_err(|e| Error::Certificate(e.to_string()))?
                .as_ref(),
        )
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_not_after(
            Asn1Time::days_from_now(days)
                .map_err(|e| Error::Certificate(e.to_string()))?
                .as_ref(),
        )
        .map_err(|e| Error::Certificate(e.to_string()))?;
    append_identity_extensions(&mut builder, spec.upn, spec.dns, spec.sid)?;
    // Basic constraints CA:TRUE
    let bc = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_bool(true);
        });
    });
    builder
        .append_extension(x509_extension(&[2, 5, 29, 19], &bc, true)?)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .sign(&pkey, MessageDigest::sha256())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let cert = builder.build();
    let cert_der = cert
        .to_der()
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let key_der = pkey_der(&pkey)?;
    let pfx = create_pfx(&cert_der, &key_der, spec.pfx_password)?;
    Ok((pfx, cert_der, key_der))
}

fn load_pkey(key_der: &[u8]) -> Result<PKey<Private>> {
    PKey::private_key_from_der(key_der)
        .or_else(|_| PKey::private_key_from_pkcs8(key_der))
        .or_else(|_| PKey::private_key_from_pem(key_der))
        .map_err(|e| Error::Certificate(format!("load key: {e}")))
}

fn forge_signed(
    spec: &ForgeSpec<'_>,
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let ca_cert = X509::from_der(ca_cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    let ca_key = load_pkey(ca_key_der)?;
    let pkey = generate_rsa(spec.key_size)?;
    let cn = spec
        .subject
        .map(|s| {
            s.split(',')
                .find_map(|p| p.trim().strip_prefix("CN=").map(|x| x.to_string()))
                .unwrap_or_else(|| s.to_string())
        })
        .unwrap_or_else(|| cn_from_identity(spec.upn, spec.dns));
    let name = make_name(&cn)?;
    let mut builder =
        openssl::x509::X509Builder::new().map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_version(2)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_subject_name(&name)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_issuer_name(ca_cert.subject_name())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_serial_number(random_serial()?.as_ref())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let days = spec.validity_days.max(1) as u32;
    builder
        .set_not_before(
            Asn1Time::days_from_now(0)
                .map_err(|e| Error::Certificate(e.to_string()))?
                .as_ref(),
        )
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_not_after(
            Asn1Time::days_from_now(days)
                .map_err(|e| Error::Certificate(e.to_string()))?
                .as_ref(),
        )
        .map_err(|e| Error::Certificate(e.to_string()))?;
    append_identity_extensions(&mut builder, spec.upn, spec.dns, spec.sid)?;
    builder
        .sign(&ca_key, MessageDigest::sha256())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let cert = builder.build();
    let cert_der = cert
        .to_der()
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let key_der = pkey_der(&pkey)?;
    let pfx = create_pfx(&cert_der, &key_der, spec.pfx_password)?;
    Ok((pfx, cert_der, key_der))
}

/// Create a CSR (DER) with UPN/DNS/SID SAN plus the RSA private key (PKCS#8 DER).
pub fn create_csr(
    username: &str,
    alt_upn: Option<&str>,
    alt_dns: Option<&str>,
    alt_sid: Option<&str>,
    subject: Option<&str>,
    key_size: u32,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if username.trim().is_empty() && subject.is_none() {
        return Err(Error::Certificate(
            "Cannot create CSR: username is empty".into(),
        ));
    }
    let pkey = generate_rsa(key_size)?;
    let cn = subject
        .and_then(|s| {
            s.split(',')
                .find_map(|p| p.trim().strip_prefix("CN=").map(|x| x.to_string()))
        })
        .unwrap_or_else(|| {
            if username.is_empty() {
                cn_from_identity(alt_upn, alt_dns)
            } else {
                username.to_string()
            }
        });
    let name = make_name(&cn)?;
    let mut builder = X509ReqBuilder::new().map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_subject_name(&name)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| Error::Certificate(e.to_string()))?;
    if alt_upn.is_some() || alt_dns.is_some() || alt_sid.is_some() {
        let san = general_names_der(alt_upn, alt_dns, alt_sid);
        let ext = x509_extension(&[2, 5, 29, 17], &san, false)?;
        let mut stack =
            openssl::stack::Stack::new().map_err(|e| Error::Certificate(e.to_string()))?;
        stack
            .push(ext)
            .map_err(|e| Error::Certificate(e.to_string()))?;
        if let Some(s) = alt_sid {
            let inner = sid_extension_inner(s);
            stack
                .push(x509_extension(
                    &[1, 3, 6, 1, 4, 1, 311, 25, 2],
                    &inner,
                    false,
                )?)
                .map_err(|e| Error::Certificate(e.to_string()))?;
        }
        builder
            .add_extensions(&stack)
            .map_err(|e| Error::Certificate(e.to_string()))?;
    }
    builder
        .sign(&pkey, MessageDigest::sha256())
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let csr = builder.build();
    let der = csr
        .to_der()
        .map_err(|e| Error::Certificate(e.to_string()))?;
    Ok((der, pkey_der(&pkey)?))
}

/// Microsoft enrollment attributes (`CertificateTemplate:`, `SAN:...`).
pub fn create_csr_attributes(
    template: &str,
    alt_dns: Option<&str>,
    alt_upn: Option<&str>,
    alt_sid: Option<&str>,
) -> Vec<String> {
    let mut attributes = vec![format!("CertificateTemplate:{template}")];
    if alt_dns.is_some() || alt_upn.is_some() || alt_sid.is_some() {
        let mut san_parts = Vec::new();
        if let Some(d) = alt_dns {
            san_parts.push(format!("dns={d}"));
        }
        if let Some(u) = alt_upn {
            san_parts.push(format!("upn={u}"));
        }
        if let Some(s) = alt_sid {
            san_parts.push(format!("url={SAN_URL_PREFIX}{s}"));
        }
        attributes.push(format!("SAN:{}", san_parts.join("&")));
    }
    attributes
}

pub fn identities_from_csr(der: &[u8]) -> Result<Identities> {
    // CSR is CertificationRequest; x509-parser can parse it.
    let (_, csr) = X509CertificationRequest::from_der(der)
        .map_err(|e| Error::Certificate(format!("parse CSR: {e}")))?;
    let mut ids = Identities {
        subject: Some(csr.certification_request_info.subject.to_string()),
        ..Default::default()
    };
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => ids.dns_names.push(dns.to_string()),
                        GeneralName::URI(uri) => {
                            let lower = uri.to_ascii_lowercase();
                            if let Some(pos) = lower.find(SAN_URL_PREFIX) {
                                ids.san_url_sid =
                                    Some(uri[pos + SAN_URL_PREFIX.len()..].trim().to_string());
                            }
                        }
                        GeneralName::OtherName(oid, value) => {
                            if oid.to_id_string() == OID_PRINCIPAL_NAME {
                                if let Some(upn) = extract_utf8(value) {
                                    ids.upns.push(upn);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    // Also scan raw CSR bytes for SID / UPN if the extension parser missed OtherName.
    if ids.san_url_sid.is_none() {
        if let Some(pos) = der
            .windows(SAN_URL_PREFIX.len())
            .position(|w| w.eq_ignore_ascii_case(SAN_URL_PREFIX.as_bytes()))
        {
            let rest = &der[pos + SAN_URL_PREFIX.len()..];
            let s: String = rest
                .iter()
                .take_while(|b| **b >= b' ' && **b < 0x7f && **b != b'&')
                .map(|b| *b as char)
                .collect();
            if s.starts_with("S-1-") {
                ids.san_url_sid = Some(
                    s.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                        .to_string(),
                );
            }
        }
    }
    if ids.upns.is_empty() {
        // Look for UTF-8 UPN near the principal-name OID.
        let oid = oid_der(&[1, 3, 6, 1, 4, 1, 311, 20, 2, 3]);
        if let Some(pos) = der.windows(oid.len()).position(|w| w == oid.as_slice()) {
            let rest = &der[pos + oid.len()..];
            if let Some(upn) = find_utf8_string(rest) {
                ids.upns.push(upn);
            }
        }
    }
    let _ = OID_NTDS_OBJECTSID;
    Ok(ids)
}

fn oid_der(arcs: &[u64]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_oid(&ObjectIdentifier::from_slice(arcs));
    })
}

fn find_utf8_string(data: &[u8]) -> Option<String> {
    // UTF8String tag 0x0c
    let mut i = 0;
    while i + 2 < data.len() && i < 64 {
        if data[i] == 0x0c {
            let len = data[i + 1] as usize;
            if i + 2 + len <= data.len() {
                if let Ok(s) = std::str::from_utf8(&data[i + 2..i + 2 + len]) {
                    if s.contains('@') {
                        return Some(s.to_string());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::msg(format!("read {}: {e}", path.display())))
}

pub fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).map_err(|e| Error::msg(format!("write {}: {e}", path.display())))
}

pub fn openssl_pkey_from_der(key_der: &[u8]) -> Result<PKey<Private>> {
    PKey::private_key_from_der(key_der)
        .or_else(|_| PKey::private_key_from_pkcs8(key_der))
        .map_err(|e| Error::Certificate(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_wrap_roundtrip_tag() {
        let pem = pem_encode("CERTIFICATE", &[0x30, 0x00]);
        assert!(pem.contains("BEGIN CERTIFICATE"));
    }
}
