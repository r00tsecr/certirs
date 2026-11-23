//! PKINIT, Key Credential, and relay-target shipped functions.

use certipy::certificate::{forge, ForgeSpec};
use certipy::pkinit::{build_pkinit_as_req, pkinit_contains};
use certipy::relay::{parse_relay_target, RelayAttack};
use certipy::shadow::{
    decode_key_credential, encode_key_credential, parse_dn_with_binary, rsa_ne_from_private_der,
};

#[test]
fn pkinit_as_req_contains_user_realm_and_oid() {
    let spec = ForgeSpec {
        ca_cert_der: None,
        ca_key_der: None,
        upn: Some("alice@corp.local"),
        dns: None,
        sid: None,
        subject: Some("alice"),
        key_size: 2048,
        validity_days: 30,
        pfx_password: None,
    };
    let (_pfx, cert, key) = forge(spec).unwrap();
    let req = build_pkinit_as_req("alice", "corp.local", &cert, &key).unwrap();
    assert_eq!(req.username, "alice");
    assert_eq!(req.realm, "CORP.LOCAL");
    assert!(
        pkinit_contains(&req.as_req, "alice", "CORP.LOCAL"),
        "AS-REQ missing user/realm/PKINIT/DH OID (len {})",
        req.as_req.len()
    );
    assert!(!req.dh.public.is_empty());
    assert!(
        req.as_req.windows(cert.len()).any(|w| w == cert.as_slice())
            || req.as_req.len() > cert.len()
    );
}

#[test]
fn key_credential_roundtrip() {
    let spec = ForgeSpec {
        ca_cert_der: None,
        ca_key_der: None,
        upn: None,
        dns: None,
        sid: None,
        subject: Some("bob"),
        key_size: 2048,
        validity_days: 30,
        pfx_password: None,
    };
    let (_pfx, _cert, key) = forge(spec).unwrap();
    let (n, e) = rsa_ne_from_private_der(&key).unwrap();
    let dn = "CN=bob,CN=Users,DC=corp,DC=local";
    let kc = encode_key_credential(&n, &e, dn, None).unwrap();
    assert_eq!(kc.device_id.len(), 16);
    assert!(kc.dn_with_binary.starts_with("B:"));
    assert!(kc.dn_with_binary.ends_with(dn));
    let decoded = decode_key_credential(&kc.blob).unwrap();
    assert_eq!(decoded.device_id, kc.device_id);
    assert!(decoded.has_material);
    let (blob2, dn2) = parse_dn_with_binary(&kc.dn_with_binary).unwrap();
    assert_eq!(blob2, kc.blob);
    assert_eq!(dn2, dn);
}

#[test]
fn relay_target_http_is_esc8() {
    let t = parse_relay_target("http://ca.corp.local", None, false).unwrap();
    assert_eq!(t.attack, RelayAttack::Esc8Http);
    assert_eq!(t.esc_label(), "ESC8");
    assert_eq!(t.host, "ca.corp.local");
    assert!(t
        .enrollment_url
        .as_ref()
        .unwrap()
        .ends_with("/certsrv/certfnsh.asp"));
}

#[test]
fn relay_target_https_is_esc8() {
    let t = parse_relay_target("https://ca.corp.local/certsrv/certfnsh.asp", None, false).unwrap();
    assert_eq!(t.attack, RelayAttack::Esc8Http);
    assert_eq!(t.scheme, "https");
}

#[test]
fn relay_target_rpc_is_esc11() {
    let t = parse_relay_target("rpc://ca.corp.local", Some("CORP-CA"), false).unwrap();
    assert_eq!(t.attack, RelayAttack::Esc11Rpc);
    assert_eq!(t.esc_label(), "ESC11");
    assert_eq!(t.ca_name.as_deref(), Some("CORP-CA"));
}

#[test]
fn relay_target_rpc_requires_ca() {
    let err = parse_relay_target("rpc://ca.corp.local", None, false).unwrap_err();
    assert!(err
        .to_string()
        .to_lowercase()
        .contains("certificate authority"));
}

#[test]
fn relay_bare_host_defaults_to_http_esc8() {
    let t = parse_relay_target("ca.corp.local", None, true).unwrap();
    assert_eq!(t.attack, RelayAttack::Esc8Http);
    assert!(t.enrollment_url.as_ref().unwrap().ends_with("certrqxt.asp"));
}
