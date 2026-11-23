//! NTLMv2 (MS-NLMP) messages and session sealing for LDAP Sicily binds.
//!
//! The messages match the Certipy/Impacket flow: NTLMv2 responses, optional MIC when
//! the challenge asks for one, and RC4 sealing with extended session security.

use crate::error::{Error, Result};

pub const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
pub const NEGOTIATE_REQUEST_TARGET: u32 = 0x0000_0004;
pub const NEGOTIATE_SIGN: u32 = 0x0000_0010;
pub const NEGOTIATE_SEAL: u32 = 0x0000_0020;
pub const NEGOTIATE_NTLM: u32 = 0x0000_0200;
pub const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
pub const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
pub const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
pub const NEGOTIATE_128: u32 = 0x2000_0000;
pub const NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
pub const NEGOTIATE_56: u32 = 0x8000_0000;

const AV_EOL: u16 = 0;
const AV_NB_COMPUTER_NAME: u16 = 1;
const AV_DNS_COMPUTER_NAME: u16 = 3;
const AV_FLAGS: u16 = 6;
const AV_TIMESTAMP: u16 = 7;
const AV_TARGET_NAME: u16 = 9;
const AV_CHANNEL_BINDINGS: u16 = 10;

#[derive(Debug, Clone)]
pub struct Negotiate {
    pub message: Vec<u8>,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    pub target_info: Vec<u8>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Authenticate {
    pub message: Vec<u8>,
    pub exported_session_key: Vec<u8>,
    pub flags: u32,
}

pub fn negotiate(signing: bool) -> Negotiate {
    let mut flags = NEGOTIATE_UNICODE
        | NEGOTIATE_REQUEST_TARGET
        | NEGOTIATE_NTLM
        | NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NEGOTIATE_TARGET_INFO
        | NEGOTIATE_128
        | NEGOTIATE_56;
    if signing {
        flags |= NEGOTIATE_SIGN | NEGOTIATE_SEAL | NEGOTIATE_KEY_EXCH | NEGOTIATE_ALWAYS_SIGN;
    }
    // Header is 32 bytes. Empty domain and workstation buffers point at the payload start.
    let mut message = Vec::with_capacity(32);
    message.extend_from_slice(b"NTLMSSP\0");
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&flags.to_le_bytes());
    message.extend_from_slice(&security_buffer(0, 32));
    message.extend_from_slice(&security_buffer(0, 32));
    Negotiate { message, flags }
}

pub fn parse_challenge(raw: &[u8]) -> Result<Challenge> {
    if raw.len() < 32 || &raw[..8] != b"NTLMSSP\0" {
        return Err(Error::msg("server did not return an NTLM challenge"));
    }
    let msg_type = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    if msg_type != 2 {
        return Err(Error::msg(format!("unexpected NTLM message type {msg_type}")));
    }
    let flags = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&raw[24..32]);
    let mut target_info = Vec::new();
    if flags & NEGOTIATE_TARGET_INFO != 0 && raw.len() >= 48 {
        let (len, offset) = read_security_buffer(&raw[40..48])?;
        if offset + len <= raw.len() {
            target_info = raw[offset..offset + len].to_vec();
        }
    }
    Ok(Challenge {
        flags,
        server_challenge,
        target_info,
        raw: raw.to_vec(),
    })
}

pub fn authenticate(
    negotiate_msg: &[u8],
    negotiate_flags: u32,
    challenge: &Challenge,
    user: &str,
    password: &str,
    domain: &str,
    nt_hash: Option<&[u8]>,
    channel_binding: Option<&[u8]>,
    service: &str,
) -> Result<Authenticate> {
    let mut flags = negotiate_flags;
    for bit in [
        NEGOTIATE_EXTENDED_SESSIONSECURITY,
        NEGOTIATE_128,
        NEGOTIATE_KEY_EXCH,
        NEGOTIATE_SEAL,
        NEGOTIATE_SIGN,
        NEGOTIATE_ALWAYS_SIGN,
    ] {
        if challenge.flags & bit == 0 {
            flags &= !bit;
        }
    }

    let nt_hash = match nt_hash {
        Some(h) if h.len() == 16 => h.to_vec(),
        Some(_) => return Err(Error::msg("NT hash must be 16 bytes")),
        None => ntowf_v1(password),
    };
    let response_key = ntowf_v2(&nt_hash, user, domain);
    let mut client_challenge = [0u8; 8];
    openssl::rand::rand_bytes(&mut client_challenge)
        .map_err(|e| Error::msg(format!("NTLM random: {e}")))?;

    let av = prepare_target_info(&challenge.target_info, channel_binding, service)?;
    let timestamp = av_timestamp(&av).unwrap_or([0u8; 8]);
    let temp = build_temp(&timestamp, &client_challenge, &av);
    let nt_proof = hmac_md5(&response_key, &concat(&challenge.server_challenge, &temp));
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let mut lm_response = hmac_md5(&response_key, &concat(&challenge.server_challenge, &client_challenge)).to_vec();
    lm_response.extend_from_slice(&client_challenge);
    let session_base_key = hmac_md5(&response_key, &nt_proof);

    // NTLMv2 key-exchange key is the session base key.
    let key_exchange_key = session_base_key;
    let (exported_session_key, encrypted_session_key) = if flags & NEGOTIATE_KEY_EXCH != 0 {
        let mut exported = vec![0u8; 16];
        openssl::rand::rand_bytes(&mut exported)
            .map_err(|e| Error::msg(format!("NTLM random: {e}")))?;
        let encrypted = rc4_once(&key_exchange_key, &exported);
        (exported, encrypted)
    } else {
        (key_exchange_key.to_vec(), Vec::new())
    };

    let hostname = av_dns_computer(&av).unwrap_or_default();
    let domain_utf = utf16(domain);
    let user_utf = utf16(user);
    let with_mic = channel_binding.is_some() || av_requests_mic(&challenge.target_info);
    let message = build_type3(
        flags,
        &lm_response,
        &nt_response,
        &domain_utf,
        &user_utf,
        &hostname,
        &encrypted_session_key,
        with_mic,
        negotiate_msg,
        &challenge.raw,
        &exported_session_key,
    );

    Ok(Authenticate {
        message,
        exported_session_key,
        flags,
    })
}

pub struct NtlmSeal {
    client: Rc4,
    server: Rc4,
    client_sign: [u8; 16],
    server_sign: [u8; 16],
    client_seq: u32,
    server_seq: u32,
    ess: bool,
    key_exch: bool,
}

impl NtlmSeal {
    pub fn establish(flags: u32, exported_session_key: &[u8]) -> Result<Self> {
        if exported_session_key.len() != 16 {
            return Err(Error::msg("NTLM session key must be 16 bytes"));
        }
        let ess = flags & NEGOTIATE_EXTENDED_SESSIONSECURITY != 0;
        if !ess {
            let key = exported_session_key.to_vec();
            return Ok(NtlmSeal {
                client: Rc4::new(&key),
                server: Rc4::new(&key),
                client_sign: [0u8; 16],
                server_sign: [0u8; 16],
                client_seq: 0,
                server_seq: 0,
                ess: false,
                key_exch: flags & NEGOTIATE_KEY_EXCH != 0,
            });
        }
        let client_sign = md5(&concat(
            exported_session_key,
            b"session key to client-to-server signing key magic constant\x00",
        ));
        let server_sign = md5(&concat(
            exported_session_key,
            b"session key to server-to-client signing key magic constant\x00",
        ));
        let material = if flags & NEGOTIATE_128 != 0 {
            exported_session_key.to_vec()
        } else if flags & NEGOTIATE_56 != 0 {
            exported_session_key[..7].to_vec()
        } else {
            exported_session_key[..5].to_vec()
        };
        let client_seal_key = md5(&concat(
            &material,
            b"session key to client-to-server sealing key magic constant\x00",
        ));
        let server_seal_key = md5(&concat(
            &material,
            b"session key to server-to-client sealing key magic constant\x00",
        ));
        Ok(NtlmSeal {
            client: Rc4::new(&client_seal_key),
            server: Rc4::new(&server_seal_key),
            client_sign,
            server_sign,
            client_seq: 0,
            server_seq: 0,
            ess: true,
            key_exch: flags & NEGOTIATE_KEY_EXCH != 0,
        })
    }

    /// Seal one LDAP message. The result is the SASL wrapper (4-byte length + token).
    pub fn wrap(&mut self, plain: &[u8]) -> Vec<u8> {
        let seq = self.client_seq;
        let sealed = self.client.process(plain);
        let sig = self.signature(true, seq, plain);
        self.client_seq = self.client_seq.wrapping_add(1);
        let mut body = sig;
        body.extend_from_slice(&sealed);
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    /// Open one SASL token (signature || ciphertext), without the 4-byte length.
    pub fn open(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        if token.len() < 16 {
            return Err(Error::msg("truncated NTLM sealed message"));
        }
        let plain = self.server.process(&token[16..]);
        // With key exchange the checksum is also RC4'd, which advances 8 keystream bytes.
        if self.ess && self.key_exch {
            let _ = self.server.process(&[0u8; 8]);
        }
        self.server_seq = self.server_seq.wrapping_add(1);
        Ok(plain)
    }

    /// The other side of a seal: client and server keystreams and sequence numbers swap.
    pub fn peer(self) -> Self {
        NtlmSeal {
            client: self.server,
            server: self.client,
            client_sign: self.server_sign,
            server_sign: self.client_sign,
            client_seq: self.server_seq,
            server_seq: self.client_seq,
            ess: self.ess,
            key_exch: self.key_exch,
        }
    }

    fn signature(&mut self, client: bool, seq: u32, message: &[u8]) -> Vec<u8> {
        if !self.ess {
            let mut sig = vec![0x01, 0, 0, 0];
            let crc = crc32(message);
            let mut check = (crc as u32).to_le_bytes().to_vec();
            check.extend_from_slice(&seq.to_le_bytes());
            let enc = if client {
                self.client.process(&check)
            } else {
                self.server.process(&check)
            };
            sig.extend_from_slice(&enc);
            return sig;
        }
        let sign = if client { self.client_sign } else { self.server_sign };
        let mut mac_input = seq.to_le_bytes().to_vec();
        mac_input.extend_from_slice(message);
        let hmac = hmac_md5(&sign, &mac_input);
        let checksum = if self.key_exch {
            if client {
                self.client.process(&hmac[..8])
            } else {
                self.server.process(&hmac[..8])
            }
        } else {
            hmac[..8].to_vec()
        };
        let mut sig = 1u32.to_le_bytes().to_vec();
        sig.extend_from_slice(&checksum);
        sig.extend_from_slice(&seq.to_le_bytes());
        sig
    }
}

fn build_type3(
    flags: u32,
    lm: &[u8],
    nt: &[u8],
    domain: &[u8],
    user: &[u8],
    workstation: &[u8],
    session_key: &[u8],
    with_mic: bool,
    type1: &[u8],
    type2: &[u8],
    exported_session_key: &[u8],
) -> Vec<u8> {
    let header = if with_mic { 80 } else { 64 };
    let mut payload = Vec::new();
    let lm_off = header + payload.len();
    payload.extend_from_slice(lm);
    let nt_off = header + payload.len();
    payload.extend_from_slice(nt);
    let dom_off = header + payload.len();
    payload.extend_from_slice(domain);
    let user_off = header + payload.len();
    payload.extend_from_slice(user);
    let ws_off = header + payload.len();
    payload.extend_from_slice(workstation);
    let sk_off = header + payload.len();
    payload.extend_from_slice(session_key);

    let mut msg = Vec::new();
    msg.extend_from_slice(b"NTLMSSP\0");
    msg.extend_from_slice(&3u32.to_le_bytes());
    msg.extend_from_slice(&security_buffer(lm.len(), lm_off));
    msg.extend_from_slice(&security_buffer(nt.len(), nt_off));
    msg.extend_from_slice(&security_buffer(domain.len(), dom_off));
    msg.extend_from_slice(&security_buffer(user.len(), user_off));
    msg.extend_from_slice(&security_buffer(workstation.len(), ws_off));
    msg.extend_from_slice(&security_buffer(session_key.len(), sk_off));
    msg.extend_from_slice(&flags.to_le_bytes());
    if with_mic {
        msg.extend_from_slice(&[0u8; 16]);
    }
    msg.extend_from_slice(&payload);
    if with_mic {
        let mut cat = Vec::with_capacity(type1.len() + type2.len() + msg.len());
        cat.extend_from_slice(type1);
        cat.extend_from_slice(type2);
        cat.extend_from_slice(&msg);
        let mic = hmac_md5(exported_session_key, &cat);
        msg[64..80].copy_from_slice(&mic);
    }
    msg
}

fn prepare_target_info(
    target_info: &[u8],
    channel_binding: Option<&[u8]>,
    service: &str,
) -> Result<Vec<u8>> {
    let mut pairs = parse_av(target_info);
    if !pairs.iter().any(|(id, _)| *id == AV_TIMESTAMP) {
        let ts = now_filetime();
        pairs.push((AV_TIMESTAMP, ts.to_le_bytes().to_vec()));
    }
    let hostname = pairs
        .iter()
        .find(|(id, _)| *id == AV_DNS_COMPUTER_NAME)
        .map(|(_, v)| v.clone())
        .or_else(|| {
            pairs
                .iter()
                .find(|(id, _)| *id == AV_NB_COMPUTER_NAME)
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_default();
    let mut spn = utf16(&format!("{service}/"));
    spn.extend_from_slice(&hostname);
    if let Some((_, val)) = pairs.iter_mut().find(|(id, _)| *id == AV_TARGET_NAME) {
        *val = spn;
    } else {
        pairs.push((AV_TARGET_NAME, spn));
    }
    if let Some(cb) = channel_binding {
        if cb.len() != 16 {
            return Err(Error::msg("channel binding token must be 16 bytes"));
        }
        pairs.retain(|(id, _)| *id != AV_CHANNEL_BINDINGS);
        pairs.push((AV_CHANNEL_BINDINGS, cb.to_vec()));
    }
    pairs.retain(|(id, _)| *id != AV_EOL);
    pairs.push((AV_EOL, Vec::new()));
    Ok(encode_av(&pairs))
}

/// Recover the exported session key from an NTLMv2 Type 3 message.
///
/// `domain` is the domain string the client put in the message, not a forced uppercase copy.
pub fn recover_exported_session_key(
    type3: &[u8],
    user: &str,
    password: &str,
    domain: &str,
) -> Result<[u8; 16]> {
    if type3.len() < 64 || &type3[..8] != b"NTLMSSP\0" {
        return Err(Error::msg("not an NTLM authenticate message"));
    }
    let nt_len = u16::from_le_bytes(type3[20..22].try_into().unwrap()) as usize;
    let nt_off = u32::from_le_bytes(type3[24..28].try_into().unwrap()) as usize;
    let sk_len = u16::from_le_bytes(type3[52..54].try_into().unwrap()) as usize;
    let sk_off = u32::from_le_bytes(type3[56..60].try_into().unwrap()) as usize;
    if nt_len < 16 || nt_off.saturating_add(nt_len) > type3.len() {
        return Err(Error::msg("truncated NTLM NT response"));
    }
    let nt_proof = &type3[nt_off..nt_off + 16];
    let response_key = ntowf_v2(&ntowf_v1(password), user, domain);
    let session_base = hmac_md5(&response_key, nt_proof);
    if sk_len == 0 {
        return Ok(session_base);
    }
    if sk_len < 16 || sk_off.saturating_add(16) > type3.len() {
        return Err(Error::msg("truncated NTLM session key"));
    }
    let exported = rc4_once(&session_base, &type3[sk_off..sk_off + 16]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&exported[..16]);
    Ok(out)
}

/// MD5 of the GSS tls-server-end-point channel-binding structure (RFC 5929, RFC 5056).
pub fn tls_server_endpoint(cert_der: &[u8]) -> Result<[u8; 16]> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| Error::msg(format!("certificate: {e}")))?;
    let oid = cert.signature_algorithm.algorithm.to_id_string();
    let hash = certificate_hash(oid.as_str(), cert_der);
    Ok(gss_tls_endpoint(&hash))
}

pub fn gss_tls_endpoint(cert_hash: &[u8]) -> [u8; 16] {
    let mut app = b"tls-server-end-point:".to_vec();
    app.extend_from_slice(cert_hash);
    let mut raw = vec![0u8; 16];
    raw.extend_from_slice(&(app.len() as u32).to_le_bytes());
    raw.extend(app);
    md5(&raw)
}

fn certificate_hash(signature_oid: &str, der: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    match signature_oid {
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" | "2.16.840.1.101.3.4.2.2" => {
            Sha384::digest(der).to_vec()
        }
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" | "2.16.840.1.101.3.4.2.3" => {
            Sha512::digest(der).to_vec()
        }
        _ => Sha256::digest(der).to_vec(),
    }
}

fn build_temp(timestamp: &[u8; 8], client_challenge: &[u8; 8], av: &[u8]) -> Vec<u8> {
    let mut temp = Vec::new();
    temp.extend_from_slice(&[0x01, 0x01]);
    temp.extend_from_slice(&[0, 0]);
    temp.extend_from_slice(&[0, 0, 0, 0]);
    temp.extend_from_slice(timestamp);
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0, 0, 0, 0]);
    temp.extend_from_slice(av);
    temp
}

fn av_timestamp(av: &[u8]) -> Option<[u8; 8]> {
    parse_av(av)
        .into_iter()
        .find(|(id, v)| *id == AV_TIMESTAMP && v.len() >= 8)
        .map(|(_, v)| {
            let mut t = [0u8; 8];
            t.copy_from_slice(&v[..8]);
            t
        })
}

fn av_dns_computer(av: &[u8]) -> Option<Vec<u8>> {
    parse_av(av)
        .into_iter()
        .find(|(id, _)| *id == AV_DNS_COMPUTER_NAME || *id == AV_NB_COMPUTER_NAME)
        .map(|(_, v)| v)
}

fn av_requests_mic(target_info: &[u8]) -> bool {
    parse_av(target_info).into_iter().any(|(id, v)| {
        id == AV_FLAGS && v.len() >= 4 && u32::from_le_bytes(v[..4].try_into().unwrap()) & 0x2 != 0
    })
}

fn parse_av(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= data.len() {
        let id = u16::from_le_bytes(data[i..i + 2].try_into().unwrap());
        let len = u16::from_le_bytes(data[i + 2..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + len > data.len() {
            break;
        }
        let val = data[i..i + len].to_vec();
        i += len;
        if id == AV_EOL {
            break;
        }
        out.push((id, val));
    }
    out
}

fn encode_av(pairs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, val) in pairs {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(val.len() as u16).to_le_bytes());
        out.extend_from_slice(val);
    }
    out
}

fn now_filetime() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    116_444_736_000_000_000u64.saturating_add(unix.saturating_mul(10_000_000))
}

fn security_buffer(len: usize, offset: usize) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&(len as u16).to_le_bytes());
    buf[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    buf[4..8].copy_from_slice(&(offset as u32).to_le_bytes());
    buf
}

fn read_security_buffer(buf: &[u8]) -> Result<(usize, usize)> {
    if buf.len() < 8 {
        return Err(Error::msg("truncated NTLM security buffer"));
    }
    let len = u16::from_le_bytes(buf[0..2].try_into().unwrap()) as usize;
    let offset = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
    Ok((len, offset))
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

pub fn ntowf_v1(password: &str) -> Vec<u8> {
    md4(&utf16(password)).to_vec()
}

fn ntowf_v2(nt_hash: &[u8], user: &str, domain: &str) -> [u8; 16] {
    let mut data = utf16(&user.to_uppercase());
    data.extend(utf16(domain));
    hmac_md5(nt_hash, &data)
}

fn md5(data: &[u8]) -> [u8; 16] {
    let digest = openssl::hash::hash(openssl::hash::MessageDigest::md5(), data)
        .expect("md5");
    let mut out = [0u8; 16];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let key_hash;
    let key = if key.len() > 64 {
        key_hash = md5(key);
        &key_hash[..]
    } else {
        key
    };
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(data);
    let inner = md5(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&inner);
    md5(&outer)
}

fn rc4_once(key: &[u8], data: &[u8]) -> Vec<u8> {
    Rc4::new(key).process(data)
}

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    fn process(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            out.push(byte ^ k);
        }
        out
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn md4(message: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let mut msg = message.to_vec();
    let bit_len = (message.len() as u64).saturating_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut a = 0x6745_2301u32;
    let mut b = 0xefcd_ab89u32;
    let mut c = 0x98ba_dcfeu32;
    let mut d = 0x1032_5476u32;
    for chunk in msg.chunks(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        let s1 = [3u32, 7, 11, 19];
        for i in 0..16 {
            let t = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left(s1[i % 4]);
            a = d;
            d = c;
            c = b;
            b = t;
        }
        let s2 = [3u32, 5, 9, 13];
        let idx2 = [0usize, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for i in 0..16 {
            let t = a
                .wrapping_add(g(b, c, d))
                .wrapping_add(x[idx2[i]])
                .wrapping_add(0x5a82_7999)
                .rotate_left(s2[i % 4]);
            a = d;
            d = c;
            c = b;
            b = t;
        }
        let s3 = [3u32, 9, 11, 15];
        let idx3 = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for i in 0..16 {
            let t = a
                .wrapping_add(h(b, c, d))
                .wrapping_add(x[idx3[i]])
                .wrapping_add(0x6ed9_eba1)
                .rotate_left(s3[i % 4]);
            a = d;
            d = c;
            c = b;
            b = t;
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md4_empty_and_password() {
        assert_eq!(hex::encode(md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(
            hex::encode(ntowf_v1("password")),
            "8846f7eaee8fb117ad06bdd830b7586c"
        );
    }

    #[test]
    fn hmac_md5_rfc2104() {
        let mac = hmac_md5(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(hex::encode(mac), "80070713463e7749b90c2dc24911e275");
    }

    #[test]
    fn rc4_known_answer() {
        let mut rc4 = Rc4::new(b"Key");
        assert_eq!(hex::encode(rc4.process(b"Plaintext")), "bbf316e8d940af0ad3");
    }

    #[test]
    fn mic_is_placed_when_challenge_requests_it() {
        let neg = negotiate(true);
        let mut av = Vec::new();
        av.extend_from_slice(&3u16.to_le_bytes());
        let host = utf16("DC.adcs.local");
        av.extend_from_slice(&(host.len() as u16).to_le_bytes());
        av.extend_from_slice(&host);
        av.extend_from_slice(&6u16.to_le_bytes());
        av.extend_from_slice(&4u16.to_le_bytes());
        av.extend_from_slice(&0x2u32.to_le_bytes());
        av.extend_from_slice(&0u16.to_le_bytes());
        av.extend_from_slice(&0u16.to_le_bytes());
        let mut raw = Vec::new();
        raw.extend_from_slice(b"NTLMSSP\0");
        raw.extend_from_slice(&2u32.to_le_bytes());
        raw.extend_from_slice(&security_buffer(0, 56));
        raw.extend_from_slice(&NEGOTIATE_UNICODE.to_le_bytes());
        raw.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        raw.extend_from_slice(&[0u8; 8]);
        let info_off = raw.len() + 8;
        raw.extend_from_slice(&security_buffer(av.len(), info_off));
        raw.extend_from_slice(&av);
        // flags must include the bits we offered so they survive negotiation
        let flags = neg.flags;
        raw[20..24].copy_from_slice(&flags.to_le_bytes());
        let challenge = parse_challenge(&raw).unwrap();
        let auth = authenticate(
            &neg.message,
            neg.flags,
            &challenge,
            "Administrator",
            "password",
            "adcs.local",
            None,
            None,
            "HOST",
        )
        .unwrap();
        assert!(auth.message.len() > 80);
        assert_ne!(&auth.message[64..80], &[0u8; 16]);
        let mut zeroed = auth.message.clone();
        zeroed[64..80].fill(0);
        let mut cat = neg.message.clone();
        cat.extend_from_slice(&challenge.raw);
        cat.extend_from_slice(&zeroed);
        let expect = hmac_md5(&auth.exported_session_key, &cat);
        assert_eq!(&auth.message[64..80], &expect);
    }

    #[test]
    fn sealed_messages_roundtrip_in_both_directions() {
        let flags = NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NEGOTIATE_128
            | NEGOTIATE_KEY_EXCH
            | NEGOTIATE_SEAL
            | NEGOTIATE_SIGN;
        let key = [0x42u8; 16];
        let mut client = NtlmSeal::establish(flags, &key).unwrap();
        let mut peer = NtlmSeal::establish(flags, &key).unwrap();

        for plain in [b"one".as_slice(), b"two-ldap-message".as_slice()] {
            let wrapped = client.wrap(plain);
            let token = &wrapped[4..];
            let opened = peer.client.process(&token[16..]);
            if peer.key_exch {
                let _ = peer.client.process(&[0u8; 8]);
            }
            assert_eq!(opened, plain);
        }

        let reply = b"search-result";
        let seq = peer.server_seq;
        let sealed = peer.server.process(reply);
        let sig = peer.signature(false, seq, reply);
        let mut token = sig;
        token.extend_from_slice(&sealed);
        assert_eq!(client.open(&token).unwrap(), reply);
    }

    #[test]
    fn peer_opens_what_the_client_sealed() {
        let flags = NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NEGOTIATE_128
            | NEGOTIATE_KEY_EXCH
            | NEGOTIATE_SEAL
            | NEGOTIATE_SIGN;
        let key = [0x42u8; 16];
        let mut client = NtlmSeal::establish(flags, &key).unwrap();
        let mut server = NtlmSeal::establish(flags, &key).unwrap().peer();
        let wrapped = client.wrap(b"hello-ldap");
        assert_eq!(server.open(&wrapped[4..]).unwrap(), b"hello-ldap");
        let reply = server.wrap(b"result");
        assert_eq!(client.open(&reply[4..]).unwrap(), b"result");
    }

    #[test]
    fn gss_channel_binding_matches_the_structure() {
        assert_eq!(
            hex::encode(gss_tls_endpoint(b"abc")),
            "feb0fffbc725957540b287e8c838dfd9"
        );
    }

    #[test]
    fn channel_binding_is_in_the_authenticate_message_and_forces_a_mic() {
        let neg = negotiate(false);
        let mut raw = Vec::new();
        raw.extend_from_slice(b"NTLMSSP\0");
        raw.extend_from_slice(&2u32.to_le_bytes());
        raw.extend_from_slice(&security_buffer(0, 48));
        raw.extend_from_slice(&neg.flags.to_le_bytes());
        raw.extend_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        raw.extend_from_slice(&[0u8; 8]);
        let host = utf16("CA");
        let mut av = Vec::new();
        av.extend_from_slice(&3u16.to_le_bytes());
        av.extend_from_slice(&(host.len() as u16).to_le_bytes());
        av.extend_from_slice(&host);
        av.extend_from_slice(&0u16.to_le_bytes());
        av.extend_from_slice(&0u16.to_le_bytes());
        let info_off = raw.len() + 8;
        raw.extend_from_slice(&security_buffer(av.len(), info_off));
        raw.extend_from_slice(&av);
        let challenge = parse_challenge(&raw).unwrap();
        let cbt = [0xABu8; 16];
        let auth = authenticate(
            &neg.message,
            neg.flags,
            &challenge,
            "Administrator",
            "password",
            "adcs.local",
            None,
            Some(&cbt),
            "HTTP",
        )
        .unwrap();
        assert!(auth.message.windows(16).any(|w| w == cbt));
        assert_ne!(&auth.message[64..80], &[0u8; 16]);
        let recovered = recover_exported_session_key(
            &auth.message,
            "Administrator",
            "password",
            "adcs.local",
        )
        .unwrap();
        assert_eq!(recovered, auth.exported_session_key.as_slice());
    }
}
