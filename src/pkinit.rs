//! PKINIT AS-REQ construction (RFC 4556 / MS-PKCA).

use crate::constants::OID_PKINIT_AUTHDATA;
use crate::der::{
    der_app, der_bit_string, der_ctx_explicit, der_ctx_implicit, der_general_string,
    der_generalized_time, der_integer_unsigned, der_octet_string, der_seq, der_set,
};
use crate::error::{Error, Result};
use openssl::bn::{BigNum, BigNumContext};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::x509::X509;
use rand::RngCore;
use sha1::{Digest, Sha1};
use yasna::models::ObjectIdentifier;

/// RFC 2412 well-known group 2 (1024-bit MODP).
const DH_P_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

#[derive(Debug, Clone)]
pub struct DhState {
    pub p: Vec<u8>,
    pub g: u32,
    pub private: Vec<u8>,
    pub public: Vec<u8>,
    pub nonce: Vec<u8>,
}

impl DhState {
    pub fn generate() -> Result<Self> {
        let p = BigNum::from_hex_str(DH_P_HEX).map_err(|e| Error::msg(format!("DH p: {e}")))?;
        let g = BigNum::from_u32(2).map_err(|e| Error::msg(format!("DH g: {e}")))?;
        let mut priv_bytes = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut priv_bytes);
        let private = BigNum::from_slice(&priv_bytes)
            .map_err(|e| Error::msg(format!("DH private: {e}")))?;
        let mut ctx = BigNumContext::new().map_err(|e| Error::msg(format!("BN ctx: {e}")))?;
        let mut public = BigNum::new().map_err(|e| Error::msg(format!("BN: {e}")))?;
        public
            .mod_exp(&g, &private, &p, &mut ctx)
            .map_err(|e| Error::msg(format!("DH pub: {e}")))?;
        let mut nonce = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        Ok(DhState {
            p: p.to_vec(),
            g: 2,
            private: private.to_vec(),
            public: public.to_vec(),
            nonce,
        })
    }

    pub fn exchange(&self, peer_public: &[u8]) -> Result<Vec<u8>> {
        let p = BigNum::from_slice(&self.p).map_err(|e| Error::msg(format!("DH p: {e}")))?;
        let private =
            BigNum::from_slice(&self.private).map_err(|e| Error::msg(format!("DH priv: {e}")))?;
        let peer =
            BigNum::from_slice(peer_public).map_err(|e| Error::msg(format!("DH peer: {e}")))?;
        let mut ctx = BigNumContext::new().map_err(|e| Error::msg(format!("BN ctx: {e}")))?;
        let mut shared = BigNum::new().map_err(|e| Error::msg(format!("BN: {e}")))?;
        shared
            .mod_exp(&peer, &private, &p, &mut ctx)
            .map_err(|e| Error::msg(format!("DH shared: {e}")))?;
        Ok(shared.to_vec())
    }
}

/// Built PKINIT request material.
#[derive(Debug, Clone)]
pub struct PkinitAsReq {
    pub as_req: Vec<u8>,
    pub username: String,
    pub realm: String,
    pub dh_nonce: Vec<u8>,
    pub dh: DhState,
}

/// Build a PKINIT AS-REQ for `username`@`realm` signed with the client certificate.
pub fn build_pkinit_as_req(
    username: &str,
    realm: &str,
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<PkinitAsReq> {
    let realm = realm.to_ascii_uppercase();
    let mut nonce_b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut nonce_b);
    let body_nonce = u32::from_be_bytes(nonce_b) & 0x7fff_ffff;
    rand::thread_rng().fill_bytes(&mut nonce_b);
    let pk_nonce = u32::from_be_bytes(nonce_b) & 0x7fff_ffff;

    let dh = DhState::generate()?;
    let now = time::OffsetDateTime::now_utc();
    let now_sec = now.replace_nanosecond(0).unwrap();
    let till = now_sec + time::Duration::days(1);
    let cusec = now.microsecond();

    let req_body = encode_kdc_req_body(username, &realm, body_nonce, till);
    let checksum = Sha1::digest(&req_body);
    let authpack = encode_authpack(&checksum, pk_nonce, cusec, now_sec, &dh)?;
    let signed = sign_authpack(&authpack, cert_der, key_der)?;
    let as_req = encode_as_req(&req_body, &signed);

    if !as_req
        .windows(username.len())
        .any(|w| w == username.as_bytes())
    {
        return Err(Error::msg("PKINIT AS-REQ missing username"));
    }

    Ok(PkinitAsReq {
        as_req,
        username: username.to_string(),
        realm,
        dh_nonce: dh.nonce.clone(),
        dh,
    })
}

fn encode_kdc_req_body(
    username: &str,
    realm: &str,
    nonce: u32,
    till: time::OffsetDateTime,
) -> Vec<u8> {
    // forwardable | renewable | renewable-ok
    let options = vec![0xa0, 0x07, 0x03, 0x05, 0x00, 0x40, 0x80, 0x00, 0x10];
    let cname = der_ctx_explicit(1, &encode_principal(1, &[username]));
    let realm_f = der_ctx_explicit(2, &der_general_string(realm));
    let sname = der_ctx_explicit(3, &encode_principal(2, &["krbtgt", realm]));
    let till_der = der_generalized_time(
        till.year(),
        till.month() as u8,
        till.day(),
        till.hour(),
        till.minute(),
        till.second(),
    );
    let till_f = der_ctx_explicit(5, &till_der);
    let rtime_f = der_ctx_explicit(6, &till_der);
    let nonce_f = der_ctx_explicit(
        7,
        &yasna::construct_der(|w| w.write_u32(nonce)),
    );
    let etype_seq = der_seq(&[
        yasna::construct_der(|w| w.write_i8(18)),
        yasna::construct_der(|w| w.write_i8(17)),
    ]);
    let etype_f = der_ctx_explicit(8, &etype_seq);
    der_seq(&[
        options, cname, realm_f, sname, till_f, rtime_f, nonce_f, etype_f,
    ])
}

fn encode_principal(name_type: i64, parts: &[&str]) -> Vec<u8> {
    let nt = der_ctx_explicit(0, &yasna::construct_der(|w| w.write_i64(name_type)));
    let names: Vec<Vec<u8>> = parts.iter().map(|p| der_general_string(p)).collect();
    let ns = der_ctx_explicit(1, &der_seq(&names));
    der_seq(&[nt, ns])
}

fn encode_authpack(
    checksum: &[u8],
    nonce: u32,
    cusec: u32,
    now: time::OffsetDateTime,
    dh: &DhState,
) -> Result<Vec<u8>> {
    let ctime = der_generalized_time(
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    );
    let pk_auth = der_seq(&[
        der_ctx_explicit(0, &yasna::construct_der(|w| w.write_u32(cusec))),
        der_ctx_explicit(1, &ctime),
        der_ctx_explicit(2, &yasna::construct_der(|w| w.write_u32(nonce))),
        der_ctx_explicit(3, &der_octet_string(checksum)),
    ]);

    let dh_oid = yasna::construct_der(|w| {
        w.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10046, 2, 1]));
    });
    let params = der_seq(&[
        der_integer_unsigned(&dh.p),
        der_integer_unsigned(&2u32.to_be_bytes()),
        der_integer_unsigned(&[0]),
    ]);
    let alg = der_seq(&[dh_oid, params]);
    let pk = der_bit_string(&der_integer_unsigned(&dh.public));
    let spki = der_seq(&[alg, pk]);

    Ok(der_seq(&[
        der_ctx_explicit(0, &pk_auth),
        der_ctx_explicit(1, &spki),
        der_ctx_explicit(3, &der_octet_string(&dh.nonce)),
    ]))
}

fn sign_authpack(authpack: &[u8], cert_der: &[u8], key_der: &[u8]) -> Result<Vec<u8>> {
    let pkey = PKey::private_key_from_der(key_der)
        .or_else(|_| PKey::private_key_from_pkcs8(key_der))
        .map_err(|e| Error::Certificate(format!("PKINIT key: {e}")))?;
    let cert = X509::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    let issuer = cert
        .issuer_name()
        .to_der()
        .map_err(|e| Error::Certificate(e.to_string()))?;
    let serial = cert
        .serial_number()
        .to_bn()
        .map_err(|e| Error::Certificate(e.to_string()))?
        .to_vec();

    let digest = Sha1::digest(authpack);
    let sha1_alg = der_seq(&[
        yasna::construct_der(|w| {
            w.write_oid(&ObjectIdentifier::from_slice(&[1, 3, 14, 3, 2, 26]));
        }),
        yasna::construct_der(|w| w.write_null()),
    ]);
    let content_type_attr = der_seq(&[
        yasna::construct_der(|w| {
            w.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 113549, 1, 9, 3]));
        }),
        der_set(&[yasna::construct_der(|w| {
            w.write_oid(&ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 2, 3, 1]));
        })]),
    ]);
    let message_digest_attr = der_seq(&[
        yasna::construct_der(|w| {
            w.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 113549, 1, 9, 4]));
        }),
        der_set(&[der_octet_string(&digest)]),
    ]);
    let signed_attrs_set = der_set(&[content_type_attr, message_digest_attr]);
    let signature = rsa_sha1_sign(&pkey, &signed_attrs_set)?;

    let sid = der_seq(&[issuer, der_integer_unsigned(&serial)]);
    let rsa_alg = der_seq(&[
        yasna::construct_der(|w| {
            w.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 113549, 1, 1, 5]));
        }),
        yasna::construct_der(|w| w.write_null()),
    ]);
    // signedAttrs [0] IMPLICIT SET (replace UNIVERSAL SET tag with context 0)
    let skip = 1 + length_skip(&signed_attrs_set)?;
    let signed_attrs_impl = der_ctx_implicit(0, true, &signed_attrs_set[skip..]);

    let signer_info = der_seq(&[
        yasna::construct_der(|w| w.write_u8(1)),
        sid,
        sha1_alg.clone(),
        signed_attrs_impl,
        rsa_alg,
        der_octet_string(&signature),
    ]);

    let pkinit_oid = yasna::construct_der(|w| {
        w.write_oid(&ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 2, 3, 1]));
    });
    let econtent = der_ctx_explicit(0, &der_octet_string(authpack));
    let encap = der_seq(&[pkinit_oid, econtent]);
    let certs = der_ctx_implicit(0, true, cert_der);
    let digest_algs = der_set(&[sha1_alg]);
    let signer_infos = der_set(&[signer_info]);
    let signed_data = der_seq(&[
        yasna::construct_der(|w| w.write_u8(3)),
        digest_algs,
        encap,
        certs,
        signer_infos,
    ]);
    let signed_data_oid = yasna::construct_der(|w| {
        w.write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 113549, 1, 7, 2]));
    });
    Ok(der_seq(&[
        signed_data_oid,
        der_ctx_explicit(0, &signed_data),
    ]))
}

fn length_skip(der: &[u8]) -> Result<usize> {
    if der.len() < 2 {
        return Err(Error::Parse("short DER".into()));
    }
    let b = der[1];
    if b < 0x80 {
        Ok(1)
    } else {
        Ok(1 + (b & 0x7f) as usize)
    }
}

fn rsa_sha1_sign(pkey: &PKey<openssl::pkey::Private>, data: &[u8]) -> Result<Vec<u8>> {
    let mut signer = Signer::new(MessageDigest::sha1(), pkey)
        .map_err(|e| Error::Certificate(format!("sign: {e}")))?;
    signer
        .update(data)
        .map_err(|e| Error::Certificate(format!("sign: {e}")))?;
    signer
        .sign_to_vec()
        .map_err(|e| Error::Certificate(format!("sign: {e}")))
}

fn encode_as_req(req_body: &[u8], signed_authpack: &[u8]) -> Vec<u8> {
    let pac = der_seq(&[
        der_ctx_explicit(1, &yasna::construct_der(|w| w.write_i64(128))),
        der_ctx_explicit(
            2,
            &der_octet_string(&der_seq(&[der_ctx_explicit(
                0,
                &yasna::construct_der(|w| w.write_bool(true)),
            )])),
        ),
    ]);
    // PA-PK-AS-REQ: SEQUENCE { signedAuthPack [0] IMPLICIT OCTET STRING }
    let pk_inner = der_ctx_implicit(0, false, signed_authpack);
    let pk = der_seq(&[
        der_ctx_explicit(1, &yasna::construct_der(|w| w.write_i64(16))),
        der_ctx_explicit(2, &der_octet_string(&der_seq(&[pk_inner]))),
    ]);
    let padata = der_ctx_explicit(3, &der_seq(&[pac, pk]));
    let body = der_seq(&[
        der_ctx_explicit(1, &yasna::construct_der(|w| w.write_u8(5))),
        der_ctx_explicit(2, &yasna::construct_der(|w| w.write_u8(10))),
        padata,
        der_ctx_explicit(4, req_body),
    ]);
    der_app(10, &body)
}

/// True if the blob looks like a PKINIT AS-REQ for this user/realm.
pub fn pkinit_contains(as_req: &[u8], username: &str, realm: &str) -> bool {
    let has_user = as_req
        .windows(username.len())
        .any(|w| w == username.as_bytes());
    let realm_up = realm.to_ascii_uppercase();
    let has_realm = as_req
        .windows(realm_up.len())
        .any(|w| w.eq_ignore_ascii_case(realm_up.as_bytes()));
    let oid_der = [0x06u8, 0x07, 0x2b, 0x06, 0x01, 0x05, 0x02, 0x03, 0x01];
    let dh_oid = [0x06u8, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3e, 0x02, 0x01];
    // 1.2.840.10046.2.1 = 2a 86 48 ce 3e 02 01
    let has_oid = as_req.windows(oid_der.len()).any(|w| w == oid_der);
    let has_dh = as_req.windows(dh_oid.len()).any(|w| w == dh_oid);
    let _ = OID_PKINIT_AUTHDATA;
    has_user && has_realm && has_oid && has_dh
}
