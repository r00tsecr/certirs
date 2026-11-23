//! AD CS constants: EKUs, flags, extended rights, well-known SIDs.

use std::collections::HashMap;
use std::sync::OnceLock;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn banner() -> String {
    format!("Certipy v{VERSION} - by Oliver Lyak (ly4k)\n")
}

pub const SAN_URL_PREFIX: &str = "tag:microsoft.com,2022-09-14:sid:";

pub const OID_PRINCIPAL_NAME: &str = "1.3.6.1.4.1.311.20.2.3";
pub const OID_NTDS_CA_SECURITY_EXT: &str = "1.3.6.1.4.1.311.25.2";
pub const OID_NTDS_OBJECTSID: &str = "1.3.6.1.4.1.311.25.2.1";
pub const OID_APPLICATION_POLICIES: &str = "1.3.6.1.4.1.311.21.10";
pub const OID_PKINIT_AUTHDATA: &str = "1.3.6.1.5.2.3.1";
pub const OID_CMS_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_DH_KEY_AGREEMENT: &str = "1.2.840.10046.2.1";

pub const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
pub const EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
pub const EKU_SMART_CARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
pub const EKU_PKINIT_CLIENT: &str = "1.3.6.1.5.2.3.4";
pub const EKU_CERTIFICATE_REQUEST_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";
pub const EKU_ANY_PURPOSE: &str = "2.5.29.37.0";

pub const EXTENDED_RIGHT_ENROLL: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
pub const EXTENDED_RIGHT_ALL: &str = "00000000-0000-0000-0000-000000000000";
pub const EXTENDED_RIGHT_AUTOENROLL: &str = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";

/// CertificateNameFlag.ENROLLEE_SUPPLIES_SUBJECT
pub const FLAG_ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x00000001;
/// EnrollmentFlag.PEND_ALL_REQUESTS
pub const FLAG_PEND_ALL_REQUESTS: u32 = 0x00000002;
/// EnrollmentFlag.NO_SECURITY_EXTENSION
pub const FLAG_NO_SECURITY_EXTENSION: u32 = 0x00080000;
/// PrivateKeyFlag.REQUIRE_PRIVATE_KEY_ARCHIVAL
pub const FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL: u32 = 0x00000001;

pub const AD_RIGHT_WRITE_PROPERTY: u32 = 32;
pub const AD_RIGHT_EXTENDED_RIGHT: u32 = 256;
pub const AD_RIGHT_WRITE_DACL: u32 = 262144;
pub const AD_RIGHT_WRITE_OWNER: u32 = 524288;
pub const AD_RIGHT_GENERIC_WRITE: u32 = 131112;
pub const AD_RIGHT_GENERIC_ALL: u32 = 983551;

pub const CA_RIGHT_MANAGE_CA: u32 = 1;
pub const CA_RIGHT_MANAGE_CERTIFICATES: u32 = 2;
pub const CA_RIGHT_ENROLL: u32 = 512;

pub const ACE_TYPE_ACCESS_ALLOWED: u8 = 0x00;
pub const ACE_TYPE_ACCESS_ALLOWED_OBJECT: u8 = 0x05;
pub const ACE_OBJECT_TYPE_PRESENT: u32 = 0x1;
pub const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;
pub const INHERITED_ACE: u8 = 0x10;

pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_SELF_RELATIVE: u16 = 0x8000;

fn oid_map() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        HashMap::from([
            (EKU_CLIENT_AUTH, "Client Authentication"),
            (EKU_SERVER_AUTH, "Server Authentication"),
            (EKU_SMART_CARD_LOGON, "Smart Card Logon"),
            (EKU_PKINIT_CLIENT, "PKINIT Client Authentication"),
            (EKU_CERTIFICATE_REQUEST_AGENT, "Certificate Request Agent"),
            (EKU_ANY_PURPOSE, "Any Purpose"),
            ("1.3.6.1.5.5.7.3.3", "Code Signing"),
            ("1.3.6.1.5.5.7.3.4", "Secure Email"),
            ("1.3.6.1.5.2.3.5", "KDC Authentication"),
            ("1.3.6.1.4.1.311.10.3.4", "Encrypting File System"),
            ("1.3.6.1.4.1.311.10.3.10", "Qualified Subordination"),
            ("1.3.6.1.4.1.311.21.5", "Private Key Archival"),
            ("1.3.6.1.4.1.311.21.6", "Key Recovery Agent"),
            ("1.3.6.1.4.1.311.21.19", "Directory Service Email Replication"),
            ("1.3.6.1.5.5.7.3.4", "Secure Email"),
            ("1.3.6.1.5.5.7.3.9", "OCSP Signing"),
            ("1.3.6.1.5.5.8.2.2", "IP security IKE intermediate"),
        ])
    })
}

fn name_to_oid() -> &'static HashMap<String, &'static str> {
    static MAP: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        oid_map()
            .iter()
            .map(|(oid, name)| (name.to_lowercase(), *oid))
            .collect()
    })
}

pub fn oid_to_name(oid: &str) -> String {
    oid_map()
        .get(oid)
        .map(|s| s.to_string())
        .unwrap_or_else(|| oid.to_string())
}

pub fn name_or_oid_to_oid(value: &str) -> String {
    if let Some(oid) = name_to_oid().get(&value.to_lowercase()) {
        return oid.to_string();
    }
    value.to_string()
}

pub fn is_admin_sid(sid: &str) -> bool {
    if sid == "S-1-5-9" || sid == "S-1-5-32-544" {
        return true;
    }
    let re = regex::Regex::new(r"^S-1-5-21-.+-(498|500|502|512|516|518|519|521)$").unwrap();
    re.is_match(sid)
}

/// GUID bytes in Windows mixed-endian form.
pub fn guid_to_bytes(guid: &str) -> Option<[u8; 16]> {
    let g = guid.trim().trim_matches(|c| c == '{' || c == '}');
    let parts: Vec<&str> = g.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let mut out = [0u8; 16];
    let p0 = u32::from_str_radix(parts[0], 16).ok()?;
    let p1 = u16::from_str_radix(parts[1], 16).ok()?;
    let p2 = u16::from_str_radix(parts[2], 16).ok()?;
    out[0..4].copy_from_slice(&p0.to_le_bytes());
    out[4..6].copy_from_slice(&p1.to_le_bytes());
    out[6..8].copy_from_slice(&p2.to_le_bytes());
    let rest = format!("{}{}", parts[3], parts[4]);
    let rest_bytes = hex::decode(rest).ok()?;
    if rest_bytes.len() != 8 {
        return None;
    }
    out[8..16].copy_from_slice(&rest_bytes);
    Some(out)
}

pub fn bytes_to_guid(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let p0 = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let p1 = u16::from_le_bytes(bytes[4..6].try_into().ok()?);
    let p2 = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        p0,
        p1,
        p2,
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}
