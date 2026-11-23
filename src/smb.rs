//! SMB2 client for a signed IPC$ connection to the winreg pipe.
//!
//! Dialects through 3.1.1 are offered. Signing follows the dialect: HMAC-SHA256
//! up to 2.1, AES-CMAC with the SMB 3.0 label, and the 3.1.1 preauth hash.
//! Transform encryption is not enabled.

use crate::der::{der_app, der_ctx_explicit, der_octet_string, der_seq};
use crate::error::{Error, Result};
use crate::ntlm::{self, Authenticate};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use sha2::{Digest, Sha512};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const TREE_CONNECT: u16 = 3;
const CREATE: u16 = 5;
const READ: u16 = 8;
const WRITE: u16 = 9;

const STATUS_SUCCESS: u32 = 0;
const STATUS_MORE_PROCESSING: u32 = 0xC000_0016;
const STATUS_PENDING: u32 = 0x0000_0103;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

const DIALECT_202: u16 = 0x0202;
const DIALECT_210: u16 = 0x0210;
const DIALECT_300: u16 = 0x0300;
const DIALECT_302: u16 = 0x0302;
const DIALECT_311: u16 = 0x0311;

const FLAGS_SIGNED: u32 = 0x0000_0008;

pub const PREAUTH_INIT: [u8; 64] = [0u8; 64];

pub fn preauth_update(previous: &[u8], message: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(previous);
    hasher.update(message);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// One-iteration SP800-108 HMAC-SHA256, L = 128, returning the first 16 bytes.
pub fn derive_signing_key(dialect: u16, session_key: &[u8], preauth: &[u8]) -> Result<[u8; 16]> {
    if session_key.len() < 16 {
        return Err(Error::msg("SMB session key must be 16 bytes"));
    }
    if dialect < DIALECT_300 {
        let mut out = [0u8; 16];
        out.copy_from_slice(&session_key[..16]);
        return Ok(out);
    }
    let (label, context): (&[u8], &[u8]) = if dialect >= DIALECT_311 {
        (b"SMBSigningKey\0", preauth)
    } else {
        (b"SMB2AESCMAC\0", b"SmbSign\0")
    };
    kdf(&session_key[..16], label, context)
}

fn kdf(key: &[u8], label: &[u8], context: &[u8]) -> Result<[u8; 16]> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&1u32.to_be_bytes());
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend_from_slice(context);
    msg.extend_from_slice(&128u32.to_be_bytes());
    let mac = hmac_sha256(key, &msg)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    Ok(out)
}

pub fn message_signature(dialect: u16, signing_key: &[u8], packet: &[u8]) -> Result<[u8; 16]> {
    let mut buf = packet.to_vec();
    if buf.len() >= 64 {
        buf[48..64].fill(0);
    }
    if dialect < DIALECT_300 {
        let mac = hmac_sha256(signing_key, &buf)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac[..16]);
        return Ok(out);
    }
    aes_cmac(signing_key, &buf)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let pkey = PKey::hmac(key).map_err(|e| Error::msg(format!("HMAC key: {e}")))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|e| Error::msg(format!("HMAC: {e}")))?;
    signer
        .update(data)
        .map_err(|e| Error::msg(format!("HMAC: {e}")))?;
    signer
        .sign_to_vec()
        .map_err(|e| Error::msg(format!("HMAC: {e}")))
}

fn aes_cmac(key: &[u8], data: &[u8]) -> Result<[u8; 16]> {
    let pkey = PKey::cmac(&openssl::symm::Cipher::aes_128_cbc(), key)
        .map_err(|e| Error::msg(format!("CMAC key: {e}")))?;
    let mut signer =
        Signer::new_without_digest(&pkey).map_err(|e| Error::msg(format!("CMAC: {e}")))?;
    signer
        .update(data)
        .map_err(|e| Error::msg(format!("CMAC: {e}")))?;
    let mac = signer
        .sign_to_vec()
        .map_err(|e| Error::msg(format!("CMAC: {e}")))?;
    if mac.len() < 16 {
        return Err(Error::msg("CMAC too short"));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    Ok(out)
}

fn der_oid(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    out.extend(crate::der::encode_length(body.len()));
    out.extend_from_slice(body);
    out
}

pub fn spnego_neg_token_init(mech_token: &[u8]) -> Vec<u8> {
    let spnego = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
    let ntlm = der_oid(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]);
    let mech_list = der_ctx_explicit(0, &der_seq(&[ntlm]));
    let token = der_ctx_explicit(2, &der_octet_string(mech_token));
    let seq = der_seq(&[mech_list, token]);
    let neg = der_ctx_explicit(0, &seq);
    let mut body = spnego;
    body.extend(neg);
    der_app(0, &body)
}

pub fn spnego_neg_token_resp(token: &[u8]) -> Vec<u8> {
    let inner = der_ctx_explicit(2, &der_octet_string(token));
    der_ctx_explicit(1, &der_seq(&[inner]))
}

pub struct SmbClient {
    stream: TcpStream,
    host: String,
    message_id: u64,
    session_id: u64,
    tree_id: u32,
    dialect: u16,
    signing_key: [u8; 16],
    sign: bool,
    file_id: [u8; 16],
}

impl SmbClient {
    pub fn connect(
        host: &str,
        port: u16,
        timeout: Duration,
        user: &str,
        password: &str,
        domain: &str,
        nt_hash: Option<&[u8]>,
    ) -> Result<Self> {
        let addr = format!("{host}:{port}");
        let mut addrs = addr
            .to_socket_addrs()
            .map_err(|e| Error::msg(format!("SMB resolve {addr}: {e}")))?;
        let sock = addrs
            .next()
            .ok_or_else(|| Error::msg(format!("SMB resolve {addr}")))?;
        let stream = TcpStream::connect_timeout(&sock, timeout).map_err(|e| Error::Connection {
            endpoint: format!("smb://{addr}"),
            source: e,
        })?;
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();

        let mut client = SmbClient {
            stream,
            host: host.to_string(),
            message_id: 0,
            session_id: 0,
            tree_id: 0,
            dialect: 0,
            signing_key: [0u8; 16],
            sign: false,
            file_id: [0u8; 16],
        };
        client.login(user, password, domain, nt_hash)?;
        Ok(client)
    }

    fn login(
        &mut self,
        user: &str,
        password: &str,
        domain: &str,
        nt_hash: Option<&[u8]>,
    ) -> Result<()> {
        let mut conn_hash = PREAUTH_INIT;
        let neg = self.transact(NEGOTIATE, &negotiate_body(), Some(&mut conn_hash))?;
        self.require_status(&neg, STATUS_SUCCESS, "SMB negotiate")?;
        if neg.len() < 64 + 8 {
            return Err(Error::msg("truncated SMB negotiate response"));
        }
        self.dialect = u16::from_le_bytes(neg[68..70].try_into().unwrap());
        if self.dialect == DIALECT_311 {
            conn_hash = preauth_update(&conn_hash, &neg);
        }
        let mut session_hash = conn_hash;

        let type1 = ntlm::negotiate(true);
        let setup1 = session_setup_body(&spnego_neg_token_init(&type1.message));
        let resp1 = self.transact(SESSION_SETUP, &setup1, Some(&mut session_hash))?;
        self.require_status(&resp1, STATUS_MORE_PROCESSING, "SMB session setup")?;
        self.session_id = u64::from_le_bytes(resp1[40..48].try_into().unwrap());
        if self.dialect == DIALECT_311 {
            session_hash = preauth_update(&session_hash, &resp1);
        }
        let challenge_blob = session_security_buffer(&resp1)?;
        let challenge_raw = ntlm_blob(&challenge_blob)?;
        let challenge = ntlm::parse_challenge(&challenge_raw)?;
        let auth: Authenticate = ntlm::authenticate(
            &type1.message,
            type1.flags,
            &challenge,
            user,
            password,
            domain,
            nt_hash,
            None,
            "HOST",
        )?;

        let setup2 = session_setup_body(&spnego_neg_token_resp(&auth.message));
        let resp2 = self.transact(SESSION_SETUP, &setup2, Some(&mut session_hash))?;
        self.require_status(&resp2, STATUS_SUCCESS, "SMB session setup")?;
        self.signing_key = derive_signing_key(self.dialect, &auth.exported_session_key, &session_hash)?;
        self.sign = true;
        Ok(())
    }

    pub fn open_pipe(&mut self, name: &str) -> Result<()> {
        let path = format!("\\\\{}\\IPC$", self.host);
        let resp = self.transact(TREE_CONNECT, &tree_connect_body(&path), None)?;
        self.require_status(&resp, STATUS_SUCCESS, "SMB tree connect")?;
        self.tree_id = u32::from_le_bytes(resp[36..40].try_into().unwrap());
        if self.tree_id == 0 {
            return Err(Error::msg("SMB tree connect returned an empty tree id"));
        }
        let resp = self.transact(CREATE, &create_body(name), None)?;
        self.require_status(&resp, STATUS_SUCCESS, "SMB create")?;
        if resp.len() < 144 {
            return Err(Error::msg("truncated SMB create response"));
        }
        self.file_id.copy_from_slice(&resp[128..144]);
        Ok(())
    }

    pub fn write_pipe(&mut self, data: &[u8]) -> Result<()> {
        let mut body = vec![0u8; 48];
        body[0..2].copy_from_slice(&49u16.to_le_bytes());
        body[2..4].copy_from_slice(&112u16.to_le_bytes());
        body[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        body[16..32].copy_from_slice(&self.file_id);
        body.extend_from_slice(data);
        let resp = self.transact(WRITE, &body, None)?;
        self.require_status(&resp, STATUS_SUCCESS, "SMB write")?;
        Ok(())
    }

    pub fn read_pipe(&mut self, length: u32) -> Result<Vec<u8>> {
        let mut all = Vec::new();
        let mut want = length;
        for _ in 0..8 {
            let mut body = vec![0u8; 49];
            body[0..2].copy_from_slice(&49u16.to_le_bytes());
            body[2] = 0x50;
            body[4..8].copy_from_slice(&want.to_le_bytes());
            body[16..32].copy_from_slice(&self.file_id);
            let resp = self.transact(READ, &body, None)?;
            let status = status_of(&resp);
            if status != STATUS_SUCCESS && status != STATUS_BUFFER_OVERFLOW {
                return Err(Error::msg(format!(
                    "SMB read: SMB status 0x{status:08X}"
                )));
            }
            let chunk = read_payload(&resp)?;
            all.extend_from_slice(&chunk);
            if resp.len() < 76 {
                break;
            }
            let remaining = u32::from_le_bytes(resp[72..76].try_into().unwrap());
            if remaining == 0 {
                break;
            }
            want = remaining;
        }
        Ok(all)
    }

    fn transact(
        &mut self,
        command: u16,
        body: &[u8],
        mut preauth: Option<&mut [u8; 64]>,
    ) -> Result<Vec<u8>> {
        let mut packet = self.header(command);
        packet.extend_from_slice(body);
        if self.sign {
            let flags = u32::from_le_bytes(packet[16..20].try_into().unwrap()) | FLAGS_SIGNED;
            packet[16..20].copy_from_slice(&flags.to_le_bytes());
            let sig = message_signature(self.dialect, &self.signing_key, &packet)?;
            packet[48..64].copy_from_slice(&sig);
        }
        if let Some(hash) = preauth.as_deref_mut() {
            *hash = preauth_update(hash, &packet);
        }
        write_netbios(&mut self.stream, &packet)?;
        self.read_packet()
    }

    fn header(&mut self, command: u16) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        header[0..4].copy_from_slice(b"\xfeSMB");
        header[4..6].copy_from_slice(&64u16.to_le_bytes());
        let charge: u16 = if command == NEGOTIATE || self.dialect == DIALECT_202 {
            0
        } else {
            1
        };
        header[6..8].copy_from_slice(&charge.to_le_bytes());
        header[12..14].copy_from_slice(&command.to_le_bytes());
        header[14..16].copy_from_slice(&127u16.to_le_bytes());
        header[24..32].copy_from_slice(&self.message_id.to_le_bytes());
        self.message_id = self.message_id.wrapping_add(1);
        header[36..40].copy_from_slice(&self.tree_id.to_le_bytes());
        header[40..48].copy_from_slice(&self.session_id.to_le_bytes());
        header
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            let packet = read_netbios(&mut self.stream)?;
            if packet.len() < 64 || &packet[0..4] != b"\xfeSMB" {
                return Err(Error::msg("truncated SMB2 response"));
            }
            let status = status_of(&packet);
            if status == STATUS_PENDING {
                continue;
            }
            return Ok(packet);
        }
    }

    fn require_status(&self, packet: &[u8], expected: u32, what: &str) -> Result<()> {
        let status = status_of(packet);
        if status != expected {
            return Err(Error::msg(format!(
                "{what}: SMB status 0x{status:08X}"
            )));
        }
        Ok(())
    }
}

fn status_of(packet: &[u8]) -> u32 {
    u32::from_le_bytes(packet[8..12].try_into().unwrap())
}

fn negotiate_body() -> Vec<u8> {
    let dialects = [DIALECT_202, DIALECT_210, DIALECT_300, DIALECT_302, DIALECT_311];
    let mut body = vec![0u8; 36];
    body[0..2].copy_from_slice(&36u16.to_le_bytes());
    body[2..4].copy_from_slice(&(dialects.len() as u16).to_le_bytes());
    body[4..6].copy_from_slice(&1u16.to_le_bytes());
    body[8..12].copy_from_slice(&0x40u32.to_le_bytes());
    let mut guid = [0u8; 16];
    let _ = openssl::rand::rand_bytes(&mut guid);
    body[12..28].copy_from_slice(&guid);
    for dialect in dialects {
        body.extend_from_slice(&dialect.to_le_bytes());
    }
    // Fixed negotiate body is 36 bytes plus 10 bytes of dialects. Pad so the
    // first context is 8-byte aligned from the start of the SMB2 header.
    let mut packet_len = 64 + body.len();
    while packet_len % 8 != 0 {
        body.push(0);
        packet_len += 1;
    }
    let context_offset = packet_len as u32;
    body[28..32].copy_from_slice(&context_offset.to_le_bytes());
    body[32..34].copy_from_slice(&2u16.to_le_bytes());

    let mut salt = [0u8; 32];
    let _ = openssl::rand::rand_bytes(&mut salt);
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&38u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&32u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&salt);
    while (64 + body.len()) % 8 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&4u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0x0001u16.to_le_bytes());
    body
}

fn session_setup_body(token: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 24];
    body[0..2].copy_from_slice(&25u16.to_le_bytes());
    body[3] = 1;
    body[12..14].copy_from_slice(&88u16.to_le_bytes());
    body[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    body.extend_from_slice(token);
    body
}

fn tree_connect_body(path: &str) -> Vec<u8> {
    let utf = utf16(path);
    let mut body = vec![0u8; 8];
    body[0..2].copy_from_slice(&9u16.to_le_bytes());
    body[4..6].copy_from_slice(&72u16.to_le_bytes());
    body[6..8].copy_from_slice(&(utf.len() as u16).to_le_bytes());
    body.extend_from_slice(&utf);
    body
}

fn create_body(name: &str) -> Vec<u8> {
    let utf = utf16(name);
    let mut body = vec![0u8; 56];
    body[0..2].copy_from_slice(&57u16.to_le_bytes());
    body[4..8].copy_from_slice(&2u32.to_le_bytes());
    body[24..28].copy_from_slice(&3u32.to_le_bytes());
    body[28..32].copy_from_slice(&0x80u32.to_le_bytes());
    body[32..36].copy_from_slice(&1u32.to_le_bytes());
    body[36..40].copy_from_slice(&1u32.to_le_bytes());
    body[40..44].copy_from_slice(&0x40u32.to_le_bytes());
    body[44..46].copy_from_slice(&120u16.to_le_bytes());
    body[46..48].copy_from_slice(&(utf.len() as u16).to_le_bytes());
    body.extend_from_slice(&utf);
    body
}

fn session_security_buffer(packet: &[u8]) -> Result<Vec<u8>> {
    if packet.len() >= 72 {
        let offset = u16::from_le_bytes(packet[68..70].try_into().unwrap()) as usize;
        let len = u16::from_le_bytes(packet[70..72].try_into().unwrap()) as usize;
        if len > 0 && offset.saturating_add(len) <= packet.len() {
            return Ok(packet[offset..offset + len].to_vec());
        }
    }
    ntlm_blob(packet)
}

fn ntlm_blob(buf: &[u8]) -> Result<Vec<u8>> {
    buf.windows(8)
        .position(|w| w == b"NTLMSSP\0")
        .map(|pos| buf[pos..].to_vec())
        .ok_or_else(|| Error::msg("SMB response did not contain an NTLM token"))
}

fn read_payload(packet: &[u8]) -> Result<Vec<u8>> {
    if packet.len() < 72 {
        return Err(Error::msg("truncated SMB read response"));
    }
    let data_offset = packet[66] as usize;
    let data_len = u32::from_le_bytes(packet[68..72].try_into().unwrap()) as usize;
    if data_offset.saturating_add(data_len) > packet.len() {
        return Err(Error::msg("SMB read data is outside the packet"));
    }
    Ok(packet[data_offset..data_offset + data_len].to_vec())
}

fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

fn write_netbios(stream: &mut TcpStream, packet: &[u8]) -> Result<()> {
    if packet.len() > 0x00ff_ffff {
        return Err(Error::msg("SMB packet too large"));
    }
    let len = packet.len();
    let hdr = [
        0u8,
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
    ];
    stream
        .write_all(&hdr)
        .map_err(|e| Error::msg(format!("SMB write: {e}")))?;
    stream
        .write_all(packet)
        .map_err(|e| Error::msg(format!("SMB write: {e}")))?;
    Ok(())
}

fn read_netbios(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| Error::msg(format!("SMB read: {e}")))?;
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    if len > 16 * 1024 * 1024 {
        return Err(Error::msg("SMB packet too large"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| Error::msg(format!("SMB read: {e}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key16() -> [u8; 16] {
        let mut key = [0u8; 16];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        key
    }

    #[test]
    fn signing_keys_match_the_kdf_vectors() {
        let key = key16();
        assert_eq!(
            hex::encode(derive_signing_key(0x0300, &key, &[]).unwrap()),
            "6234814cbb8ea9227440ebfeb5eacbe1"
        );
        assert_eq!(
            hex::encode(derive_signing_key(0x0311, &key, &[0x11u8; 64]).unwrap()),
            "2ba4010234c6e36ebc562bf0bd1d31a9"
        );
        assert_eq!(
            hex::encode(message_signature(0x0210, &key, b"abc").unwrap()),
            "d601cc177559b0248459787f7e804ed7"
        );
    }

    #[test]
    fn aes_cmac_known_answer() {
        let key = hex::decode("9294727a3638bb1c13f48ef8158bfc9d").unwrap();
        assert_eq!(
            hex::encode(aes_cmac(&key, b"Hi There").unwrap()),
            "88653da73d1ef8ea7ca6c49dcb34ab13"
        );
    }

    #[test]
    fn spnego_tokens_match_the_golden_bytes() {
        let token = b"NTLMSSP\0\x01\x01\x01\x01\x01\x01\x01\x01";
        assert_eq!(
            hex::encode(spnego_neg_token_init(token)),
            "603006062b0601050502a0263024a00e300c060a2b06010401823702020aa21204104e544c4d535350000101010101010101"
        );
        assert_eq!(
            hex::encode(spnego_neg_token_resp(b"CHALLENGE")),
            "a10f300da20b04094348414c4c454e4745"
        );
    }

    #[test]
    fn negotiate_context_offset_is_aligned() {
        let body = negotiate_body();
        let offset = u32::from_le_bytes(body[28..32].try_into().unwrap());
        assert_eq!(offset, 112);
        assert_eq!(body.len() > 112 - 64, true);
        let at = (offset as usize) - 64;
        assert_eq!(u16::from_le_bytes(body[at..at + 2].try_into().unwrap()), 1);
    }
}
