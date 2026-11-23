//! Kerberos TCP send/receive, KRB-ERROR, AS-REP, and MIT ccache.

use crate::connect::tcp_connect_stream;
use rand::RngCore;
use crate::der::{as_integer, as_octets, find_ctx, seq_children, tlv, unwrap_explicit};
use crate::error::{Error, Result};
use crate::krb_crypto::{krb_decrypt, truncate_key};
use crate::pkinit::DhState;
use std::io::{Read, Write};
use std::time::Duration;

pub fn send_recv(host: &str, port: u16, timeout: Duration, msg: &[u8]) -> Result<Vec<u8>> {
    let mut stream = tcp_connect_stream(host, port, timeout)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| Error::msg(format!("set timeout: {e}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| Error::msg(format!("set timeout: {e}")))?;
    let len = (msg.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(msg))
        .map_err(|e| Error::Connection {
            endpoint: format!("kerberos://{host}:{port}"),
            source: e,
        })?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).map_err(|e| Error::Connection {
        endpoint: format!("kerberos://{host}:{port}"),
        source: e,
    })?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n == 0 || n > 8 * 1024 * 1024 {
        return Err(Error::msg(format!("invalid Kerberos record length {n}")));
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).map_err(|e| Error::Connection {
        endpoint: format!("kerberos://{host}:{port}"),
        source: e,
    })?;
    Ok(buf)
}

pub fn krb5_error_name(code: i64) -> &'static str {
    match code {
        6 => "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        7 => "KDC_ERR_S_PRINCIPAL_UNKNOWN",
        12 => "KDC_ERR_POLICY",
        14 => "KDC_ERR_ETYPE_NOSUPP",
        18 => "KDC_ERR_CLIENT_REVOKED",
        24 => "KDC_ERR_PREAUTH_FAILED",
        25 => "KDC_ERR_PREAUTH_REQUIRED",
        60 => "KDC_ERR_GENERIC",
        68 => "KDC_ERR_WRONG_REALM",
        75 => "KDC_ERR_CLIENT_NAME_MISMATCH",
        76 => "KDC_ERR_KDC_NAME_MISMATCH",
        77 => "KDC_ERR_INCONSISTENT_KEY_PURPOSE",
        78 => "KDC_ERR_DIGEST_IN_CERT_NOT_ACCEPTED",
        79 => "KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED",
        80 => "KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED",
        81 => "KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED",
        87 => "KDC_ERR_INVALID_CERTIFICATE",
        88 => "KDC_ERR_REVOKED_CERTIFICATE",
        89 => "KDC_ERR_REVOCATION_STATUS_UNKNOWN",
        90 => "KDC_ERR_PREAUTH_EXPIRED",
        91 => "KDC_ERR_PREAUTH_BAD_AUTHENTICATION_SET",
        _ => "UNKNOWN",
    }
}

pub fn explain_krb_error(code: i64) -> String {
    let name = krb5_error_name(code);
    match code {
        75 => format!("{name}: username does not match the certificate identity (use --username / --domain)"),
        68 => format!("{name}: wrong domain/realm (use --domain matching the certificate)"),
        77 => format!("{name}: certificate is not valid for client authentication (EKU)"),
        87 | 88 => format!("{name}: object SID / certificate mismatch with the account"),
        6 => format!("{name}: the KDC does not know this principal"),
        _ => format!("KDC error {code} ({name})"),
    }
}

pub fn parse_krb_error(msg: &[u8]) -> Result<i64> {
    let (tag, inner, _) = tlv(msg)?;
    if tag != 0x7e {
        return Err(Error::Parse(format!(
            "not a KRB-ERROR (tag 0x{tag:02x})"
        )));
    }
    let children = seq_children(inner)?;
    let code_der = find_ctx(&children, 6).ok_or_else(|| Error::Parse("no error-code".into()))?;
    as_integer(code_der)
}

#[derive(Debug, Clone)]
pub struct AsRep {
    pub raw: Vec<u8>,
    pub etype: i64,
    pub cipher: Vec<u8>,
    pub ticket: Vec<u8>,
    pub crealm: String,
    pub cname: Vec<String>,
    pub pk_as_rep: Vec<u8>,
}

pub fn parse_as_rep(msg: &[u8]) -> Result<AsRep> {
    let (tag, inner, _) = tlv(msg)?;
    if tag == 0x7e {
        let code = parse_krb_error(msg)?;
        return Err(Error::msg(explain_krb_error(code)));
    }
    if tag != 0x6b {
        return Err(Error::Parse(format!(
            "unexpected Kerberos reply tag 0x{tag:02x}"
        )));
    }
    let children = seq_children(inner)?;
    let padata = find_ctx(&children, 2);
    let mut pk_as_rep = None;
    if let Some(pd) = padata {
        for (_t, seq) in seq_children(pd).unwrap_or_default() {
            let fields = seq_children(&seq).unwrap_or_default();
            let typ = find_ctx(&fields, 1)
                .and_then(|v| as_integer(v).ok())
                .unwrap_or(-1);
            if typ == 17 {
                if let Some(val) = find_ctx(&fields, 2) {
                    pk_as_rep = Some(as_octets(val).unwrap_or(val).to_vec());
                }
            }
        }
    }
    let crealm = find_ctx(&children, 3)
        .map(|v| {
            let s = unwrap_explicit(v).unwrap_or(v);
            String::from_utf8_lossy(if s.first() == Some(&0x1b) {
                tlv(s).map(|(_, i, _)| i).unwrap_or(s)
            } else {
                s
            })
            .into_owned()
        })
        .unwrap_or_default();
    let cname = parse_principal(find_ctx(&children, 4).unwrap_or(&[]));
    let ticket = find_ctx(&children, 5)
        .map(|v| {
            // Ticket is APPLICATION 1; may already be 0x61 or explicit wrapper
            if v.first() == Some(&0x61) {
                v.to_vec()
            } else if let Ok((0x61, _, _)) = tlv(v) {
                v.to_vec()
            } else {
                // reconstruct app tag
                let mut t = vec![0x61];
                crate::der::encode_length(v.len())
                    .into_iter()
                    .for_each(|b| t.push(b));
                t.extend(v);
                t
            }
        })
        .ok_or_else(|| Error::Parse("AS-REP missing ticket".into()))?;
    let enc = find_ctx(&children, 6).ok_or_else(|| Error::Parse("AS-REP missing enc-part".into()))?;
    let enc_fields = seq_children(enc).or_else(|_| {
        let inner = unwrap_explicit(enc)?;
        seq_children(inner)
    })?;
    let etype = find_ctx(&enc_fields, 0)
        .and_then(|v| as_integer(v).ok())
        .unwrap_or(0);
    let cipher = find_ctx(&enc_fields, 2)
        .and_then(|v| as_octets(v).ok().map(|s| s.to_vec()))
        .ok_or_else(|| Error::Parse("AS-REP missing cipher".into()))?;
    Ok(AsRep {
        raw: msg.to_vec(),
        etype,
        cipher,
        ticket,
        crealm,
        cname,
        pk_as_rep: pk_as_rep
            .ok_or_else(|| Error::msg("PA_PK_AS_REP was not found in AS_REP"))?,
    })
}

fn parse_principal(der: &[u8]) -> Vec<String> {
    let inner = unwrap_explicit(der).unwrap_or(der);
    let fields = seq_children(inner).unwrap_or_default();
    let names = find_ctx(&fields, 1).unwrap_or(&[]);
    let seq = unwrap_explicit(names).unwrap_or(names);
    seq_children(seq)
        .unwrap_or_default()
        .into_iter()
        .map(|(_, v)| {
            let s = if v.first() == Some(&0x1b) {
                tlv(&v).map(|(_, i, _)| i.to_vec()).unwrap_or(v)
            } else {
                v
            };
            String::from_utf8_lossy(&s).into_owned()
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct PkinitReply {
    pub session_key: Vec<u8>,
    pub session_etype: i64,
    pub as_rep_key: Vec<u8>,
    pub as_rep: AsRep,
    pub times: TicketTimes,
}

#[derive(Debug, Clone)]
pub struct TicketTimes {
    pub authtime: u32,
    pub starttime: u32,
    pub endtime: u32,
    pub renew_till: u32,
    pub flags: u32,
}

/// Complete PKINIT DH, derive AS-REP key, decrypt EncASRepPart.
pub fn finish_pkinit(dh: &DhState, as_rep: AsRep) -> Result<PkinitReply> {
    let (server_pub, server_nonce) = parse_dh_rep(&as_rep.pk_as_rep)?;
    let shared = dh.exchange(&server_pub)?;
    let mut full_key = shared;
    full_key.extend(&dh.nonce);
    full_key.extend(&server_nonce);
    let t_key = match as_rep.etype {
        18 => truncate_key(&full_key, 32),
        17 => truncate_key(&full_key, 16),
        other => {
            return Err(Error::msg(format!(
                "unexpected encryption type in AS_REP: {other}"
            )))
        }
    };
    let dec = krb_decrypt(&t_key, 3, &as_rep.cipher)?;
    let (sk, sk_etype, times) = parse_enc_as_rep_part(&dec)?;
    Ok(PkinitReply {
        session_key: sk,
        session_etype: sk_etype,
        as_rep_key: t_key,
        as_rep,
        times,
    })
}

fn parse_dh_rep(padata: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // PaPkAsRep CHOICE dhInfo [0] DHRepInfo
    let (tag, inner, _) = tlv(padata)?;
    let dhinfo = if tag == 0xa0 {
        inner
    } else {
        padata
    };
    let fields = seq_children(dhinfo)?;
    let signed = find_ctx(&fields, 0)
        .ok_or_else(|| Error::Parse("dhSignedData missing".into()))?;
    let signed_bytes = as_octets(signed).unwrap_or(signed);
    let server_nonce = find_ctx(&fields, 1)
        .map(|v| as_octets(v).unwrap_or(v).to_vec())
        .unwrap_or_default();
    let pub_key = extract_kdc_public_key(signed_bytes)?;
    Ok((pub_key, server_nonce))
}

fn extract_kdc_public_key(cms: &[u8]) -> Result<Vec<u8>> {
    // Walk ContentInfo -> SignedData -> encapContentInfo -> eContent -> KDCDHKeyInfo
    let (_, ci, _) = tlv(cms)?;
    let ci_fields = seq_children(ci)?;
    // [0] explicit SignedData
    let sd_wrap = ci_fields
        .iter()
        .find(|(t, _)| *t == 0xa0)
        .map(|(_, v)| v.as_slice())
        .ok_or_else(|| Error::Parse("SignedData missing".into()))?;
    let sd = unwrap_explicit(sd_wrap).unwrap_or(sd_wrap);
    let sd_fields = seq_children(sd)?;
    // encapContentInfo is third SEQUENCE
    // SignedData: version INTEGER, digestAlgs SET, encapContentInfo SEQUENCE, ...
    let mut seqs: Vec<&[u8]> = Vec::new();
    for (t, v) in &sd_fields {
        if *t == 0x30 {
            seqs.push(v);
        }
    }
    let encap_val = seqs
        .get(1)
        .copied()
        .or_else(|| seqs.first().copied())
        .ok_or_else(|| Error::Parse("encapContentInfo missing".into()))?;
    let encap_fields = seq_children(encap_val)?;
    let econtent = find_ctx(&encap_fields, 0)
        .ok_or_else(|| Error::Parse("eContent missing".into()))?;
    let content = as_octets(econtent).unwrap_or(econtent);
    // KDCDHKeyInfo: subjectPublicKey [0] EXPLICIT BIT STRING
    let info = seq_children(content).or_else(|_| {
        let (_, inner, _) = tlv(content)?;
        seq_children(inner)
    })?;
    let spk = find_ctx(&info, 0).ok_or_else(|| Error::Parse("subjectPublicKey missing".into()))?;
    let bit = unwrap_explicit(spk).unwrap_or(spk);
    let (tag, bits, _) = tlv(bit).unwrap_or((0x03, bit, &[]));
    let payload = if tag == 0x03 {
        if bits.is_empty() {
            return Err(Error::Parse("empty BIT STRING".into()));
        }
        &bits[1..]
    } else {
        bits
    };
    // BIT STRING contents are INTEGER of the DH public value
    if let Ok((0x02, intb, _)) = tlv(payload) {
        Ok(intb.to_vec())
    } else {
        Ok(payload.to_vec())
    }
}

fn parse_enc_as_rep_part(dec: &[u8]) -> Result<(Vec<u8>, i64, TicketTimes)> {
    let inner = if dec.first() == Some(&0x79) || dec.first() == Some(&0x7a) {
        let (_, v, _) = tlv(dec)?;
        v
    } else {
        dec
    };
    let fields = seq_children(inner)?;
    let key = find_ctx(&fields, 0).ok_or_else(|| Error::Parse("session key missing".into()))?;
    let key_fields = seq_children(unwrap_explicit(key).unwrap_or(key))?;
    let etype = find_ctx(&key_fields, 0)
        .and_then(|v| as_integer(v).ok())
        .unwrap_or(18);
    let kv = find_ctx(&key_fields, 1)
        .and_then(|v| as_octets(v).ok().map(|s| s.to_vec()))
        .ok_or_else(|| Error::Parse("session keyvalue missing".into()))?;
    let flags = find_ctx(&fields, 4)
        .and_then(bitstring_flags)
        .unwrap_or(0x4000_0000);
    let authtime = find_ctx(&fields, 5)
        .and_then(kerberos_time)
        .unwrap_or(0);
    let starttime = find_ctx(&fields, 6)
        .and_then(kerberos_time)
        .unwrap_or(authtime);
    let endtime = find_ctx(&fields, 7)
        .and_then(kerberos_time)
        .unwrap_or(authtime.saturating_add(10 * 3600));
    let renew_till = find_ctx(&fields, 8)
        .and_then(kerberos_time)
        .unwrap_or(endtime);
    Ok((
        kv,
        etype,
        TicketTimes {
            authtime,
            starttime,
            endtime,
            renew_till,
            flags,
        },
    ))
}

fn bitstring_flags(v: &[u8]) -> Option<u32> {
    let inner = unwrap_explicit(v).unwrap_or(v);
    let (_, bits, _) = tlv(inner).ok()?;
    if bits.len() < 5 {
        return None;
    }
    Some(u32::from_be_bytes([bits[1], bits[2], bits[3], bits[4]]))
}

fn kerberos_time(v: &[u8]) -> Option<u32> {
    let inner = unwrap_explicit(v).unwrap_or(v);
    let bytes = if inner.first() == Some(&0x18) {
        tlv(inner).ok()?.1
    } else {
        inner
    };
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.trim_end_matches('Z');
    if s.len() < 14 {
        return None;
    }
    let y: i32 = s[0..4].parse().ok()?;
    let mo: u32 = s[4..6].parse().ok()?;
    let d: u32 = s[6..8].parse().ok()?;
    let h: u32 = s[8..10].parse().ok()?;
    let mi: u32 = s[10..12].parse().ok()?;
    let se: u32 = s[12..14].parse().ok()?;
    let days = days_from_civil(y, mo, d)?;
    Some((days * 86400 + h as u64 * 3600 + mi as u64 * 60 + se as u64) as u32)
}

fn days_from_civil(mut y: i32, m: u32, d: u32) -> Option<u64> {
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as u64;
    Some((era as i64 * 146097 + doe as i64 - 719468) as u64)
}

/// User-to-user TGS to pull the NT hash out of PAC_CREDENTIAL_INFO, matching Certipy.
pub fn retrieve_nt_hash(
    host: &str,
    timeout: Duration,
    reply: &PkinitReply,
    username: &str,
) -> Result<(String, String)> {
    let session_etype = reply.session_etype as u32;
    let now = time::OffsetDateTime::now_utc();
    let cusec = now.microsecond();
    let now_sec = now.replace_nanosecond(0).unwrap();
    let ctime = crate::der::der_generalized_time(
        now_sec.year(),
        now_sec.month() as u8,
        now_sec.day(),
        now_sec.hour(),
        now_sec.minute(),
        now_sec.second(),
    );
    let crealm = crate::der::der_general_string(&reply.as_rep.crealm);
    let cname = encode_principal_pub(1, &reply.as_rep.cname);
    let authenticator_body = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_u8(5))),
        crate::der::der_ctx_explicit(1, &crealm),
        crate::der::der_ctx_explicit(2, &cname),
        crate::der::der_ctx_explicit(4, &yasna::construct_der(|w| w.write_u32(cusec))),
        crate::der::der_ctx_explicit(5, &ctime),
    ]);
    let authenticator = crate::der::der_app(2, &authenticator_body);
    let enc_auth = crate::krb_crypto::krb_encrypt(&reply.session_key, 7, &authenticator)?;
    let enc_auth_seq = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(
            0,
            &yasna::construct_der(|w| w.write_i64(reply.session_etype)),
        ),
        crate::der::der_ctx_explicit(2, &crate::der::der_octet_string(&enc_auth)),
    ]);
    // empty ap-options
    let ap_options = vec![0xa2, 0x07, 0x03, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
    let ap_req_body = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_u8(5))),
        crate::der::der_ctx_explicit(1, &yasna::construct_der(|w| w.write_u8(14))),
        ap_options,
        crate::der::der_ctx_explicit(3, &reply.as_rep.ticket),
        crate::der::der_ctx_explicit(4, &enc_auth_seq),
    ]);
    let ap_req = crate::der::der_app(14, &ap_req_body);

    let mut nonce_b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut nonce_b);
    let nonce = u32::from_be_bytes(nonce_b) & 0x7fff_ffff;
    let till = now_sec + time::Duration::days(1);
    let till_der = crate::der::der_generalized_time(
        till.year(),
        till.month() as u8,
        till.day(),
        till.hour(),
        till.minute(),
        till.second(),
    );
    // forwardable, renewable, canonicalize, enc-tkt-in-skey, renewable-ok
    let kdc_opts = vec![0xa0, 0x07, 0x03, 0x05, 0x00, 0x40, 0x81, 0x00, 0x18];
    let sname = encode_principal_pub(0, &[username.to_string()]);
    let etypes = crate::der::der_seq(&[
        yasna::construct_der(|w| w.write_i64(reply.session_etype)),
        yasna::construct_der(|w| w.write_i64(23)),
    ]);
    let tickets = crate::der::der_seq(&[reply.as_rep.ticket.clone()]);
    let req_body = crate::der::der_seq(&[
        kdc_opts,
        crate::der::der_ctx_explicit(2, &crate::der::der_general_string(&reply.as_rep.crealm)),
        crate::der::der_ctx_explicit(3, &sname),
        crate::der::der_ctx_explicit(5, &till_der),
        crate::der::der_ctx_explicit(7, &yasna::construct_der(|w| w.write_u32(nonce))),
        crate::der::der_ctx_explicit(8, &etypes),
        crate::der::der_ctx_explicit(11, &tickets),
    ]);
    let pa = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(1, &yasna::construct_der(|w| w.write_i64(1))),
        crate::der::der_ctx_explicit(2, &crate::der::der_octet_string(&ap_req)),
    ]);
    let tgs_body = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(1, &yasna::construct_der(|w| w.write_u8(5))),
        crate::der::der_ctx_explicit(2, &yasna::construct_der(|w| w.write_u8(12))),
        crate::der::der_ctx_explicit(3, &crate::der::der_seq(&[pa])),
        crate::der::der_ctx_explicit(4, &req_body),
    ]);
    let tgs_req = crate::der::der_app(12, &tgs_body);
    let tgs_rep = send_recv(host, 88, timeout, &tgs_req)?;
    let pac = extract_pac_from_tgs(&tgs_rep, &reply.session_key)?;
    let (lm, nt) = decrypt_pac_credential(&pac, &reply.as_rep_key)?;
    let _ = session_etype;
    Ok((lm, nt))
}

fn encode_principal_pub(name_type: i64, parts: &[String]) -> Vec<u8> {
    let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    let nt = crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_i64(name_type)));
    let names: Vec<Vec<u8>> = refs
        .iter()
        .map(|p| crate::der::der_general_string(p))
        .collect();
    let ns = crate::der::der_ctx_explicit(1, &crate::der::der_seq(&names));
    crate::der::der_seq(&[nt, ns])
}

fn extract_pac_from_tgs(msg: &[u8], session_key: &[u8]) -> Result<Vec<u8>> {
    let (tag, inner, _) = tlv(msg)?;
    if tag == 0x7e {
        let code = parse_krb_error(msg)?;
        return Err(Error::msg(explain_krb_error(code)));
    }
    if tag != 0x6d {
        return Err(Error::Parse(format!("unexpected TGS-REP tag 0x{tag:02x}")));
    }
    let children = seq_children(inner)?;
    let ticket = find_ctx(&children, 4).or_else(|| find_ctx(&children, 5));
    // TGS-REP: ticket is [4] in some encodings? RFC: [5] ticket, [6] enc-part.
    // AS-REP and TGS-REP share KDC-REP: ticket [5], enc-part [6].
    let ticket = find_ctx(&children, 5).or(ticket).ok_or_else(|| Error::Parse("TGS ticket missing".into()))?;
    let ticket_inner = if ticket.first() == Some(&0x61) {
        let (_, v, _) = tlv(ticket)?;
        v.to_vec()
    } else {
        unwrap_explicit(ticket).unwrap_or(ticket).to_vec()
    };
    let tfields = seq_children(&ticket_inner)?;
    let enc = find_ctx(&tfields, 3).ok_or_else(|| Error::Parse("ticket enc-part missing".into()))?;
    let enc_fields = seq_children(unwrap_explicit(enc).unwrap_or(enc))?;
    let cipher = find_ctx(&enc_fields, 2)
        .and_then(|v| as_octets(v).ok().map(|s| s.to_vec()))
        .ok_or_else(|| Error::Parse("ticket cipher missing".into()))?;
    let dec = crate::krb_crypto::krb_decrypt(session_key, 2, &cipher)?;
    let part = if dec.first() == Some(&0x63) {
        let (_, v, _) = tlv(&dec)?;
        v.to_vec()
    } else {
        dec
    };
    let fields = seq_children(&part)?;
    let ad = find_ctx(&fields, 10).ok_or_else(|| Error::Parse("no authorization-data".into()))?;
    let ad_seq = unwrap_explicit(ad).unwrap_or(ad);
    let first = seq_children(ad_seq)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::Parse("empty authorization-data".into()))?
        .1;
    let ad_fields = seq_children(&first)?;
    let ad_data = find_ctx(&ad_fields, 1)
        .and_then(|v| as_octets(v).ok().map(|s| s.to_vec()))
        .ok_or_else(|| Error::Parse("ad-data missing".into()))?;
    // AD-IF-RELEVANT contains another AuthorizationData sequence
    let inner_ad = seq_children(&ad_data).unwrap_or_default();
    if inner_ad.is_empty() {
        return Ok(ad_data);
    }
    let first_inner = &inner_ad[0].1;
    let inner_fields = seq_children(first_inner)?;
    if let Some(v) = find_ctx(&inner_fields, 1) {
        if let Ok(oct) = as_octets(v) {
            return Ok(oct.to_vec());
        }
    }
    Ok(ad_data)
}

fn decrypt_pac_credential(pac: &[u8], t_key: &[u8]) -> Result<(String, String)> {
    if pac.len() < 8 {
        return Err(Error::Parse("PAC too short".into()));
    }
    let cbuffers = u32::from_le_bytes(pac[0..4].try_into().unwrap()) as usize;
    let mut off = 8usize;
    for _ in 0..cbuffers {
        if off + 16 > pac.len() {
            break;
        }
        let ul_type = u32::from_le_bytes(pac[off..off + 4].try_into().unwrap());
        let size = u32::from_le_bytes(pac[off + 4..off + 8].try_into().unwrap()) as usize;
        let offset = u64::from_le_bytes(pac[off + 8..off + 16].try_into().unwrap()) as usize;
        off += 16;
        if ul_type != 2 || offset > pac.len() || offset + size > pac.len() || size < 8 {
            continue;
        }
        let buf = &pac[offset..offset + size];
        let etype = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let cipher = &buf[8..];
        let key = if t_key.len() == 32 {
            t_key.to_vec()
        } else {
            let mut k = t_key.to_vec();
            k.resize(32, 0);
            k
        };
        let plain = crate::krb_crypto::krb_decrypt(&key, 16, cipher).or_else(|_| {
            if etype == 17 && t_key.len() >= 16 {
                crate::krb_crypto::krb_decrypt(&t_key[..16], 16, cipher)
            } else {
                Err(Error::msg("PAC credential decrypt failed"))
            }
        })?;
        return Ok(ntlm_hashes_from_serialized(&plain));
    }
    Err(Error::msg("Could not find credentials in PAC"))
}

fn ntlm_hashes_from_serialized(data: &[u8]) -> (String, String) {
    let empty_lm = "aad3b435b51404eeaad3b435b51404ee";
    if let Some(pos) = data.windows(16).position(|w| w == hex::decode(empty_lm).unwrap().as_slice())
    {
        if pos + 32 <= data.len() {
            let nt = hex::encode(&data[pos + 16..pos + 32]);
            return (empty_lm.to_string(), nt);
        }
    }
    // Version(4)=0 Flags(4) LM(16) NT(16)
    for i in 0..data.len().saturating_sub(40) {
        if data[i..i + 8] == [0, 0, 0, 0, 0, 0, 0, 0] {
            let lm = hex::encode(&data[i + 8..i + 24]);
            let nt = hex::encode(&data[i + 24..i + 40]);
            if nt.chars().any(|c| c != '0') {
                return (lm, nt);
            }
        }
    }
    if data.len() >= 16 {
        return (empty_lm.to_string(), hex::encode(&data[data.len() - 16..]));
    }
    (empty_lm.to_string(), String::new())
}

/// MIT ccache version 0x0504.
pub fn write_ccache(
    crealm: &str,
    cname: &[String],
    srealm: &str,
    sname: &[String],
    etype: i64,
    session_key: &[u8],
    ticket: &[u8],
    times: &TicketTimes,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(&0x0504u16.to_be_bytes());
    // header: one tag (DeltaTime)
    let header = {
        let mut h = Vec::new();
        h.extend(&1u16.to_be_bytes()); // tag
        h.extend(&8u16.to_be_bytes());
        h.extend(&0i32.to_be_bytes());
        h.extend(&0u32.to_be_bytes());
        h
    };
    out.extend(&(header.len() as u16).to_be_bytes());
    out.extend(&header);
    write_principal(&mut out, 1, crealm, cname);
    write_principal(&mut out, 1, crealm, cname);
    write_principal(&mut out, 2, srealm, sname);
    out.extend(&(etype as u16).to_be_bytes());
    out.extend(&(session_key.len() as u32).to_be_bytes());
    out.extend(session_key);
    out.extend(&times.authtime.to_be_bytes());
    out.extend(&times.starttime.to_be_bytes());
    out.extend(&times.endtime.to_be_bytes());
    out.extend(&times.renew_till.to_be_bytes());
    out.push(0); // is_skey
    out.extend(&times.flags.to_be_bytes());
    out.extend(&0u32.to_be_bytes()); // addrs
    out.extend(&0u32.to_be_bytes()); // authdata
    out.extend(&(ticket.len() as u32).to_be_bytes());
    out.extend(ticket);
    out.extend(&0u32.to_be_bytes()); // second ticket
    out
}

/// Kirbi / KRB-CRED (etype 0), the bytes Impacket `CCache.toKRBCRED()` writes.
pub fn write_kirbi(
    crealm: &str,
    cname: &[String],
    srealm: &str,
    sname: &[String],
    etype: i64,
    session_key: &[u8],
    ticket: &[u8],
    times: &TicketTimes,
) -> Vec<u8> {
    let key = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_i64(etype))),
        crate::der::der_ctx_explicit(1, &crate::der::der_octet_string(session_key)),
    ]);
    let mut info = vec![crate::der::der_ctx_explicit(0, &key)];
    info.push(crate::der::der_ctx_explicit(
        1,
        &crate::der::der_general_string(crealm),
    ));
    info.push(crate::der::der_ctx_explicit(
        2,
        &encode_principal_pub(1, cname),
    ));
    let flag_bytes = times.flags.to_be_bytes();
    let flags = {
        let mut b = vec![0x03, 0x05, 0x00];
        b.extend(flag_bytes);
        b
    };
    info.push(crate::der::der_ctx_explicit(3, &flags));
    for (tag, ts) in [
        (4u8, times.authtime),
        (5, times.starttime),
        (6, times.endtime),
        (7, times.renew_till),
    ] {
        info.push(crate::der::der_ctx_explicit(tag, &gtime_from_unix(ts)));
    }
    info.push(crate::der::der_ctx_explicit(
        8,
        &crate::der::der_general_string(srealm),
    ));
    info.push(crate::der::der_ctx_explicit(
        9,
        &encode_principal_pub(2, sname),
    ));
    let cred_info = crate::der::der_seq(&info);
    let enc_part = crate::der::der_app(29, &crate::der::der_seq(&[crate::der::der_ctx_explicit(
        0,
        &crate::der::der_seq(&[cred_info]),
    )]));
    let encrypted = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_i64(0))),
        crate::der::der_ctx_explicit(2, &crate::der::der_octet_string(&enc_part)),
    ]);
    let body = crate::der::der_seq(&[
        crate::der::der_ctx_explicit(0, &yasna::construct_der(|w| w.write_u8(5))),
        crate::der::der_ctx_explicit(1, &yasna::construct_der(|w| w.write_u8(22))),
        crate::der::der_ctx_explicit(2, &crate::der::der_seq(&[ticket.to_vec()])),
        crate::der::der_ctx_explicit(3, &encrypted),
    ]);
    crate::der::der_app(22, &body)
}

fn gtime_from_unix(ts: u32) -> Vec<u8> {
    let dt = time::OffsetDateTime::from_unix_timestamp(ts as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    crate::der::der_generalized_time(
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

#[cfg(test)]
mod kirbi_tests {
    use super::*;

    #[test]
    fn kirbi_is_krb_cred() {
        let times = TicketTimes {
            authtime: 1_700_000_000,
            starttime: 1_700_000_000,
            endtime: 1_700_036_000,
            renew_till: 1_700_036_000,
            flags: 0x4000_0000,
        };
        let ticket = crate::der::der_app(1, &crate::der::der_seq(&[]));
        let kirbi = write_kirbi(
            "CORP.LOCAL",
            &["alice".into()],
            "CORP.LOCAL",
            &["krbtgt".into(), "CORP.LOCAL".into()],
            18,
            &[7u8; 32],
            &ticket,
            &times,
        );
        assert_eq!(kirbi[0], 0x76, "KRB-CRED application 22");
        assert!(kirbi.windows(b"CORP.LOCAL".len()).any(|w| w == b"CORP.LOCAL"));
        assert!(kirbi.windows(b"alice".len()).any(|w| w == b"alice"));
    }
}

fn write_principal(out: &mut Vec<u8>, nametype: u32, realm: &str, parts: &[String]) {
    out.extend(&nametype.to_be_bytes());
    out.extend(&(parts.len() as u32).to_be_bytes());
    out.extend(&(realm.len() as u32).to_be_bytes());
    out.extend(realm.as_bytes());
    for p in parts {
        out.extend(&(p.len() as u32).to_be_bytes());
        out.extend(p.as_bytes());
    }
}
