//! Key Credential Link (Shadow Credentials) encoding — MS-ADTS 2.2.20.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const VERSION: u32 = 0x00000200;

const KEY_ID: u8 = 0x01;
const KEY_HASH: u8 = 0x02;
const KEY_MATERIAL: u8 = 0x03;
const KEY_USAGE: u8 = 0x04;
const KEY_SOURCE: u8 = 0x05;
const DEVICE_ID: u8 = 0x06;
const CUSTOM_KEY_INFO: u8 = 0x07;
const LAST_LOGON: u8 = 0x08;
const CREATION_TIME: u8 = 0x09;

const KEY_USAGE_NGC: u8 = 0x01;
const KEY_SOURCE_AD: u8 = 0x00;

#[derive(Debug, Clone)]
pub struct KeyCredential {
    pub device_id: [u8; 16],
    pub blob: Vec<u8>,
    pub dn_with_binary: String,
}

/// Encode a Key Credential from an RSA public key (PKCS#8 or PKCS#1 DER of the private key,
/// or SubjectPublicKeyInfo). Device ID is random if not supplied.
pub fn encode_key_credential(
    rsa_public_n: &[u8],
    rsa_public_e: &[u8],
    target_dn: &str,
    device_id: Option<[u8; 16]>,
) -> Result<KeyCredential> {
    let device_id = device_id.unwrap_or_else(|| {
        let u = Uuid::new_v4();
        *u.as_bytes()
    });
    let material = bcrypt_rsakey_blob(rsa_public_n, rsa_public_e);
    let key_id = Sha256::digest(&material);

    let ticks = now_filetime();
    let mut rest = Vec::new();
    push_entry(&mut rest, KEY_MATERIAL, &material);
    push_entry(&mut rest, KEY_USAGE, &[KEY_USAGE_NGC]);
    push_entry(&mut rest, KEY_SOURCE, &[KEY_SOURCE_AD]);
    push_entry(&mut rest, DEVICE_ID, &device_id);
    push_entry(&mut rest, CUSTOM_KEY_INFO, &[0x01, 0x00]); // version 1, flags 0
    push_entry(&mut rest, LAST_LOGON, &ticks.to_le_bytes());
    push_entry(&mut rest, CREATION_TIME, &ticks.to_le_bytes());

    let key_hash = Sha256::digest(&rest);

    let mut blob = Vec::new();
    blob.extend_from_slice(&VERSION.to_le_bytes());
    push_entry(&mut blob, KEY_ID, &key_id);
    push_entry(&mut blob, KEY_HASH, &key_hash);
    blob.extend_from_slice(&rest);

    let hex = hex::encode_upper(&blob);
    let dn_with_binary = format!("B:{}:{}:{}", hex.len(), hex, target_dn);

    Ok(KeyCredential {
        device_id,
        blob,
        dn_with_binary,
    })
}

fn push_entry(out: &mut Vec<u8>, id: u8, value: &[u8]) {
    let len = value.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.push(id);
    out.extend_from_slice(value);
}

fn bcrypt_rsakey_blob(n: &[u8], e: &[u8]) -> Vec<u8> {
    // BCRYPT_RSAKEY_BLOB
    let n = strip_leading_zeros(n);
    let e = strip_leading_zeros(e);
    let bitlen = (n.len() * 8) as u32;
    let mut buf = Vec::new();
    buf.extend_from_slice(b"RSA1"); // BCRYPT_RSAPUBLIC_MAGIC 0x31415352
    buf.extend_from_slice(&bitlen.to_le_bytes());
    buf.extend_from_slice(&(e.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(n.len() as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // cbPrime1
    buf.extend_from_slice(&0u32.to_le_bytes()); // cbPrime2
    buf.extend_from_slice(e);
    buf.extend_from_slice(n);
    buf
}

fn strip_leading_zeros(v: &[u8]) -> &[u8] {
    let i = v
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(v.len().saturating_sub(1));
    &v[i..]
}

fn now_filetime() -> u64 {
    // 100-ns intervals from 1601-01-01
    const EPOCH_DIFF: u64 = 116444736000000000;
    let unix_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    EPOCH_DIFF + unix_ns / 100
}

/// Decode a Key Credential blob; returns device id and presence of key material.
pub fn decode_key_credential(blob: &[u8]) -> Result<DecodedKeyCredential> {
    if blob.len() < 4 {
        return Err(Error::Parse("key credential too short".into()));
    }
    let version = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    if version != VERSION {
        return Err(Error::Parse(format!(
            "unsupported Key Credential version 0x{version:08x}"
        )));
    }
    let mut pos = 4usize;
    let mut device_id = None;
    let mut has_material = false;
    let mut key_usage = None;
    while pos + 3 <= blob.len() {
        let len = u16::from_le_bytes(blob[pos..pos + 2].try_into().unwrap()) as usize;
        let id = blob[pos + 2];
        pos += 3;
        if pos + len > blob.len() {
            break;
        }
        let value = &blob[pos..pos + len];
        match id {
            DEVICE_ID if value.len() == 16 => {
                let mut d = [0u8; 16];
                d.copy_from_slice(value);
                device_id = Some(d);
            }
            KEY_MATERIAL => has_material = true,
            KEY_USAGE if !value.is_empty() => key_usage = Some(value[0]),
            _ => {}
        }
        pos += len;
    }
    Ok(DecodedKeyCredential {
        device_id: device_id.ok_or_else(|| Error::Parse("missing DeviceId".into()))?,
        has_material,
        key_usage,
    })
}

#[derive(Debug, Clone)]
pub struct DecodedKeyCredential {
    pub device_id: [u8; 16],
    pub has_material: bool,
    pub key_usage: Option<u8>,
}

pub fn parse_dn_with_binary(s: &str) -> Result<(Vec<u8>, String)> {
    // B:<len>:<hex>:<DN>
    let rest = s
        .strip_prefix("B:")
        .ok_or_else(|| Error::Parse("not DN-Binary".into()))?;
    let mut parts = rest.splitn(3, ':');
    let _len = parts
        .next()
        .ok_or_else(|| Error::Parse("DN-Binary length".into()))?;
    let hexdata = parts
        .next()
        .ok_or_else(|| Error::Parse("DN-Binary hex".into()))?;
    let dn = parts
        .next()
        .ok_or_else(|| Error::Parse("DN-Binary DN".into()))?;
    let blob = hex::decode(hexdata).map_err(|e| Error::Parse(format!("hex: {e}")))?;
    Ok((blob, dn.to_string()))
}

/// Extract RSA n,e from an openssl PKey DER (private PKCS#8).
pub fn rsa_ne_from_private_der(key_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let pkey = openssl::pkey::PKey::private_key_from_der(key_der)
        .or_else(|_| openssl::pkey::PKey::private_key_from_pkcs8(key_der))
        .map_err(|e| Error::Certificate(format!("RSA key: {e}")))?;
    let rsa = pkey
        .rsa()
        .map_err(|e| Error::Certificate(format!("not RSA: {e}")))?;
    let n = rsa.n().to_vec();
    let e = rsa.e().to_vec();
    Ok((n, e))
}
