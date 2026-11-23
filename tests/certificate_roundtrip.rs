//! Local cert/forge/CSR tests drive the shipped certificate functions.

use certipy::certificate::{
    create_csr, create_csr_attributes, create_pfx, forge, identities_from_csr, identities_from_der,
    load_pfx, ForgeSpec,
};

const UPN: &str = "administrator@corp.local";
const DNS: &str = "dc.corp.local";
const SID: &str = "S-1-5-21-1-2-3-500";

#[test]
fn forge_self_signed_then_inspect_identities() {
    let spec = ForgeSpec {
        ca_cert_der: None,
        ca_key_der: None,
        upn: Some(UPN),
        dns: Some(DNS),
        sid: Some(SID),
        subject: Some("Certipy CA"),
        key_size: 2048,
        validity_days: 365,
        pfx_password: None,
    };
    let (pfx, cert_der, key_der) = forge(spec).expect("forge self-signed");
    let ids = identities_from_der(&cert_der).expect("identities");
    assert!(ids.contains_upn(UPN), "UPN missing: {ids:?}");
    assert!(ids.contains_dns(DNS), "DNS missing: {ids:?}");
    assert!(ids.contains_sid(SID), "SID missing: {ids:?}");

    let loaded = load_pfx(&pfx, None).expect("load pfx");
    let ids2 = identities_from_der(&loaded.cert_der).expect("identities from pfx");
    assert!(ids2.contains_upn(UPN));
    assert!(loaded.key_der.is_some());
    assert!(!key_der.is_empty());
}

#[test]
fn forge_ca_signed_roundtrip() {
    let ca_spec = ForgeSpec {
        ca_cert_der: None,
        ca_key_der: None,
        upn: None,
        dns: None,
        sid: None,
        subject: Some("Corp CA"),
        key_size: 2048,
        validity_days: 365,
        pfx_password: Some("capass"),
    };
    let (ca_pfx, ca_cert, ca_key) = forge(ca_spec).expect("ca");
    let _ = ca_pfx;
    let spec = ForgeSpec {
        ca_cert_der: Some(&ca_cert),
        ca_key_der: Some(&ca_key),
        upn: Some(UPN),
        dns: Some(DNS),
        sid: Some(SID),
        subject: Some("CN=Administrator"),
        key_size: 2048,
        validity_days: 30,
        pfx_password: Some("leaf"),
    };
    let (pfx, cert_der, _) = forge(spec).expect("signed");
    let ids = identities_from_der(&cert_der).expect("ids");
    assert!(ids.contains_upn(UPN), "{ids:?}");
    assert!(ids.contains_dns(DNS), "{ids:?}");
    assert!(ids.contains_sid(SID), "{ids:?}");
    let loaded = load_pfx(&pfx, Some("leaf")).expect("load passworded pfx");
    assert!(identities_from_der(&loaded.cert_der)
        .unwrap()
        .contains_upn(UPN));
}

#[test]
fn pfx_password_roundtrip() {
    let spec = ForgeSpec {
        ca_cert_der: None,
        ca_key_der: None,
        upn: Some(UPN),
        dns: None,
        sid: None,
        subject: None,
        key_size: 2048,
        validity_days: 10,
        pfx_password: Some("secret"),
    };
    let (pfx, cert_der, key) = forge(spec).unwrap();
    let rebuilt = create_pfx(&cert_der, &key, Some("secret")).unwrap();
    assert!(!rebuilt.is_empty());
    load_pfx(&pfx, Some("secret")).unwrap();
}

#[test]
fn csr_includes_upn_dns_sid() {
    let (csr, key) = create_csr("user", Some(UPN), Some(DNS), Some(SID), None, 2048).expect("csr");
    assert!(!key.is_empty());
    let ids = identities_from_csr(&csr).expect("parse csr");
    assert!(ids.contains_upn(UPN), "CSR UPN missing: {ids:?}");
    assert!(ids.contains_dns(DNS), "CSR DNS missing: {ids:?}");
    assert!(ids.contains_sid(SID), "CSR SID missing: {ids:?}");
    let attrs = create_csr_attributes("User", Some(DNS), Some(UPN), Some(SID));
    assert!(attrs
        .iter()
        .any(|a| a.starts_with("CertificateTemplate:User")));
    let san = attrs.iter().find(|a| a.starts_with("SAN:")).unwrap();
    assert!(san.contains(&format!("upn={UPN}")));
    assert!(san.contains(&format!("dns={DNS}")));
    assert!(san.contains(SID));
}
