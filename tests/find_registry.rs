//! Local stand-in for `find` with sealed LDAP, signed SMB 3.1.1, and HTTPS channel binding.

use base64::Engine;
use certipy::commands::find::{execute, pretty, FindOptions};
use certipy::ndr::{
    encode_open_response, encode_query_response, parse_open_key_path, parse_query_name,
};
use certipy::ntlm::{
    recover_exported_session_key, tls_server_endpoint, NtlmSeal, NEGOTIATE_128,
    NEGOTIATE_56, NEGOTIATE_ALWAYS_SIGN, NEGOTIATE_EXTENDED_SESSIONSECURITY, NEGOTIATE_KEY_EXCH,
    NEGOTIATE_NTLM, NEGOTIATE_REQUEST_TARGET, NEGOTIATE_SEAL, NEGOTIATE_SIGN,
    NEGOTIATE_TARGET_INFO, NEGOTIATE_UNICODE,
};
use certipy::security::{build_ca_sd, build_template_sd, Ace, SecurityDescriptor, Sid};
use certipy::smb::{derive_signing_key, message_signature, preauth_update, PREAUTH_INIT};
use certipy::target::Target;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::{X509, X509NameBuilder};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const USER_SID: &str = "S-1-5-21-1-2-3-1101";
const DOMAIN_SID: &str = "S-1-5-21-1-2-3";
const CA_NAME: &str = "adcs-ESC8-DC-CA";
const POLICY: &str = "CertificateAuthority_MicrosoftDefault.Policy";

#[test]
fn find_reads_registry_web_and_channel_binding() {
    let user_sid = Sid::parse(USER_SID).unwrap().to_bytes();
    let domain_sid = Sid::parse(DOMAIN_SID).unwrap().to_bytes();
    let template_sd = build_template_sd(USER_SID, &[USER_SID], &[]).unwrap();
    let ca_sd = build_ca_sd(USER_SID, &[USER_SID], &[USER_SID]).unwrap();
    let ea_sd = enrollment_sd(USER_SID, USER_SID, "User");

    let ldap = TcpListener::bind("127.0.0.1:0").unwrap();
    let smb = TcpListener::bind("127.0.0.1:0").unwrap();
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let https = TcpListener::bind("127.0.0.1:0").unwrap();
    let ldap_port = ldap.local_addr().unwrap().port();
    let smb_port = smb.local_addr().unwrap().port();
    let http_port = http.local_addr().unwrap().port();
    let https_port = https.local_addr().unwrap().port();

    let stop = Arc::new(AtomicBool::new(false));
    let names = Arc::new(Mutex::new(Vec::new()));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let signed = Arc::new(AtomicUsize::new(0));
    let bad_sig = Arc::new(AtomicBool::new(false));

    let ldap_thread = thread::spawn({
        let stop = stop.clone();
        move || serve_ldap(ldap, &user_sid, &domain_sid, &template_sd, &stop)
    });
    let smb_thread = thread::spawn({
        let stop = stop.clone();
        let names = names.clone();
        let paths = paths.clone();
        let signed = signed.clone();
        let bad_sig = bad_sig.clone();
        move || serve_smb(smb, &ca_sd, &ea_sd, &names, &paths, &signed, &bad_sig, &stop)
    });
    let http_thread = thread::spawn({
        let stop = stop.clone();
        move || serve_http(http, &stop)
    });
    let https_thread = thread::spawn({
        let stop = stop.clone();
        move || serve_https(https, &stop)
    });

    let mut target = target(ldap_port);
    target.smb_port = smb_port;
    target.http_port = http_port;
    target.https_port = https_port;
    target.timeout = Duration::from_secs(5);
    let report = execute(&target, &options());
    stop.store(true, Ordering::SeqCst);
    let _ = ldap_thread.join();
    let _ = smb_thread.join();
    let _ = http_thread.join();
    let _ = https_thread.join();
    let report = report.expect("find execute");

    assert!(!bad_sig.load(Ordering::SeqCst), "SMB signature did not verify");
    assert!(signed.load(Ordering::SeqCst) >= 4, "expected signed SMB traffic");
    let seen_names = names.lock().unwrap().clone();
    for required in [
        "Active",
        "EditFlags",
        "RequestDisposition",
        "DisableExtensionList",
        "InterfaceFlags",
        "Security",
        "EnrollmentAgentRights",
    ] {
        assert!(
            seen_names.iter().any(|name| name == required),
            "missing registry value {required} in {seen_names:?}"
        );
    }
    let seen_paths = paths.lock().unwrap().clone();
    assert!(
        seen_paths.iter().any(|path| path.contains(CA_NAME) && path.contains("PolicyModules")),
        "open-key paths: {seen_paths:?}"
    );

    let text = pretty(&report);
    assert!(text.contains("User Specified SAN"), "{text}");
    assert!(text.contains("Enabled"), "{text}");
    assert!(text.contains("Request Disposition"), "{text}");
    assert!(text.contains("Issue"), "{text}");
    assert!(text.contains("Enforce Encryption for Requests"), "{text}");
    assert!(text.contains("Disabled"), "{text}");
    assert!(text.contains(POLICY), "{text}");
    assert!(text.contains("1.3.6.1.4.1.311.25.2"), "{text}");
    assert!(text.contains("Channel Binding (EPA)"), "{text}");
    assert!(text.contains("Enrollment Agent Restrictions"), "{text}");
    assert!(text.contains("ManageCa"), "{text}");
    assert!(text.contains("ESC6"), "{text}");
    assert!(text.contains("ESC7"), "{text}");
    assert!(text.contains("ESC8"), "{text}");
    assert!(text.contains("ESC11"), "{text}");
    assert!(text.contains("ESC16"), "{text}");

    let ca = report
        .get("Certificate Authorities")
        .and_then(|value| value.as_object())
        .and_then(|map| map.get("0"))
        .and_then(|value| value.as_object())
        .expect("ca");
    assert_eq!(ca.get("User Specified SAN").and_then(|v| v.as_str()), Some("Enabled"));
    assert_eq!(ca.get("Request Disposition").and_then(|v| v.as_str()), Some("Issue"));
    assert_eq!(
        ca.get("Enforce Encryption for Requests").and_then(|v| v.as_str()),
        Some("Disabled")
    );
    assert_eq!(ca.get("Active Policy").and_then(|v| v.as_str()), Some(POLICY));
    let extensions = ca
        .get("Disabled Extensions")
        .and_then(|v| v.as_array())
        .expect("extensions");
    assert!(extensions.iter().any(|v| v.as_str() == Some("1.3.6.1.4.1.311.25.2")));
    let web = ca.get("Web Enrollment").and_then(|v| v.as_object()).expect("web");
    assert_eq!(
        web.get("HTTP").and_then(|v| v.get("Enabled")).and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        web.get("HTTPS").and_then(|v| v.get("Enabled")).and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        web.get("HTTPS")
            .and_then(|v| v.get("Channel Binding (EPA)"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let vulns = ca.get("[!] Vulnerabilities").and_then(|v| v.as_object()).expect("vulns");
    assert_eq!(
        vulns.get("ESC8").and_then(|v| v.as_str()),
        Some("Web Enrollment is enabled over HTTP.")
    );
    assert!(vulns.contains_key("ESC6"));
    assert!(vulns.contains_key("ESC7"));
    assert!(vulns.contains_key("ESC11"));
    assert!(vulns.contains_key("ESC16"));
    let perms = ca.get("Permissions").and_then(|v| v.as_object()).expect("perms");
    assert!(perms.get("Owner").and_then(|v| v.as_str()).unwrap_or("").contains("Administrator"));
    let enroll = ca
        .get("[+] User Enrollable Principals")
        .and_then(|v| v.as_array())
        .expect("enrollable");
    assert!(enroll.iter().any(|v| v.as_str().unwrap_or("").contains("Administrator")));
}

fn options() -> FindOptions {
    FindOptions {
        text: true,
        stdout: true,
        json: false,
        csv: false,
        output: None,
        enabled: false,
        dc_only: false,
        vulnerable: true,
        oids: false,
        hide_admins: false,
        sid: None,
        dn: None,
    }
}

fn target(port: u16) -> Target {
    Target {
        domain: "adcs.local".into(),
        username: "Administrator".into(),
        password: Some("test-password".into()),
        dc_ip: Some("127.0.0.1".into()),
        dc_host: None,
        target: None,
        target_ip: None,
        timeout: Duration::from_secs(5),
        ldap_scheme: "ldap".into(),
        ldap_port: port,
        hashes: None,
        do_kerberos: false,
        do_simple: false,
        ldap_signing: true,
        ldap_user_dn: None,
        smb_port: 445,
        http_port: 80,
        https_port: 443,
    }
}

fn enrollment_sd(agent: &str, target: &str, template: &str) -> Vec<u8> {
    let mut app = Vec::new();
    app.extend_from_slice(&1u32.to_le_bytes());
    app.extend_from_slice(&Sid::parse(target).unwrap().to_bytes());
    let mut name: Vec<u8> = template.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    name.extend_from_slice(&0u16.to_le_bytes());
    app.extend_from_slice(&name);
    let owner = Sid::parse(agent).unwrap();
    let ace = Ace::access_allowed_callback(owner.clone(), 0, app);
    SecurityDescriptor {
        owner: owner.clone(),
        group: owner,
        aces: vec![ace],
    }
    .to_bytes()
}

fn serve_http(listener: TcpListener, stop: &AtomicBool) {
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let _ = read_headers(&mut stream);
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nWWW-Authenticate: NTLM\r\nConnection: close\r\n\r\n",
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return,
        }
    }
}

fn serve_https(listener: TcpListener, stop: &AtomicBool) {
    let rsa = Rsa::generate(2048).expect("rsa");
    let pkey = PKey::from_rsa(rsa).expect("pkey");
    let mut name = X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "ca.invalid").expect("cn");
    let name = name.build();
    let mut builder = X509::builder().expect("x509");
    builder.set_version(2).expect("version");
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    let cbt = tls_server_endpoint(&cert.to_der().unwrap()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(&pkey).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.check_private_key().unwrap();
    let acceptor = acceptor.build();

    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::SeqCst) {
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => return,
        };
        stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
        stream.set_nonblocking(false).ok();
        let Ok(mut tls) = acceptor.accept(stream) else {
            continue;
        };
        loop {
            let Some(req) = read_headers(&mut tls) else {
                break;
            };
            let response = https_response(&req, &cbt);
            if tls.write_all(response.as_bytes()).is_err() {
                break;
            }
        }
    }
}

fn https_response(request: &str, cbt: &[u8; 16]) -> String {
    let unauthorized = |extra: &str| {
        format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: keep-alive\r\nWWW-Authenticate: {extra}\r\n\r\n"
        )
    };
    let Some(token) = authorization_token(request) else {
        return unauthorized("NTLM");
    };
    if token.len() < 12 || &token[..8] != b"NTLMSSP\0" {
        return unauthorized("NTLM");
    }
    let kind = u32::from_le_bytes(token[8..12].try_into().unwrap());
    if kind == 1 {
        return unauthorized(&format!(
            "NTLM {}",
            base64::engine::general_purpose::STANDARD.encode(ntlm_type2(true))
        ));
    }
    if kind == 3 && token.windows(16).any(|window| window == cbt) {
        return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".into();
    }
    unauthorized("NTLM")
}

fn authorization_token(request: &str) -> Option<Vec<u8>> {
    for line in request.lines() {
        let Some(rest) = line
            .strip_prefix("Authorization:")
            .or_else(|| line.strip_prefix("authorization:"))
        else {
            continue;
        };
        let rest = rest.trim();
        let Some(rest) = rest
            .strip_prefix("NTLM")
            .or_else(|| rest.strip_prefix("ntlm"))
        else {
            continue;
        };
        let rest = rest.trim();
        if rest.is_empty() {
            return None;
        }
        return base64::engine::general_purpose::STANDARD.decode(rest).ok();
    }
    None
}

fn read_headers(stream: &mut impl Read) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
}

fn serve_smb(
    listener: TcpListener,
    ca_sd: &[u8],
    ea_sd: &[u8],
    names: &Mutex<Vec<String>>,
    paths: &Mutex<Vec<String>>,
    signed: &AtomicUsize,
    bad_sig: &AtomicBool,
    stop: &AtomicBool,
) {
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::SeqCst) {
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => return,
        };
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_nonblocking(false).ok();
        let _ = smb_session(&stream, ca_sd, ea_sd, names, paths, signed, bad_sig);
    }
}

fn smb_session(
    mut stream: &TcpStream,
    ca_sd: &[u8],
    ea_sd: &[u8],
    names: &Mutex<Vec<String>>,
    paths: &Mutex<Vec<String>>,
    signed: &AtomicUsize,
    bad_sig: &AtomicBool,
) -> std::io::Result<()> {
    let neg_req = read_nb(&mut stream)?;
    let mut conn_hash = preauth_update(&PREAUTH_INIT, &neg_req);
    let neg_resp = negotiate_response(message_id(&neg_req));
    conn_hash = preauth_update(&conn_hash, &neg_resp);
    write_nb(&mut stream, &neg_resp)?;

    let mut session_hash = conn_hash;
    let setup1 = read_nb(&mut stream)?;
    session_hash = preauth_update(&session_hash, &setup1);
    let setup1_resp = session_response(message_id(&setup1), 0x0102_0304_0506_0708, 0xC000_0016, &ntlm_type2(true));
    session_hash = preauth_update(&session_hash, &setup1_resp);
    write_nb(&mut stream, &setup1_resp)?;

    let setup2 = read_nb(&mut stream)?;
    session_hash = preauth_update(&session_hash, &setup2);
    let type3 = ntlm_from(&setup2).unwrap_or_default();
    let key = recover_exported_session_key(&type3, "Administrator", "test-password", "adcs.local")
        .unwrap_or([0u8; 16]);
    let signing_key = derive_signing_key(0x0311, &key, &session_hash).unwrap_or([0u8; 16]);
    let setup2_resp = session_response(message_id(&setup2), 0x0102_0304_0506_0708, 0, b"");
    write_nb(&mut stream, &setup2_resp)?;

    let mut queued: Vec<u8> = Vec::new();
    let mut partial: Vec<u8> = Vec::new();
    let mut partial_op = 0u16;
    let mut partial_call = 0u32;
    let mut tree_id = 0u32;
    loop {
        let packet = match read_nb(&mut stream) {
            Ok(packet) => packet,
            Err(_) => return Ok(()),
        };
        if packet.len() < 64 {
            return Ok(());
        }
        let flags = u32::from_le_bytes(packet[16..20].try_into().unwrap());
        if flags & 0x08 != 0 {
            let expect = message_signature(0x0311, &signing_key, &packet).unwrap_or([0u8; 16]);
            if packet[48..64] == expect {
                signed.fetch_add(1, Ordering::SeqCst);
            } else {
                bad_sig.store(true, Ordering::SeqCst);
                let resp = smb_packet(command_of(&packet), 0xC000_0022, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &[]);
                write_nb(&mut stream, &resp)?;
                continue;
            }
        }
        let command = command_of(&packet);
        let response = match command {
            3 => {
                tree_id = 7;
                smb_packet(3, 0, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &tree_body())
            }
            5 => smb_packet(5, 0, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &create_response()),
            9 => {
                if let Some(payload) = write_payload(&packet) {
                    if let Some(reply) = take_rpc(&payload, &mut partial, &mut partial_op, &mut partial_call, ca_sd, ea_sd, names, paths) {
                        queued = reply;
                    }
                }
                smb_packet(9, 0, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &write_body(queued.len() as u32))
            }
            8 => {
                let body = read_body(&queued);
                queued.clear();
                smb_packet(8, 0, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &body)
            }
            _ => smb_packet(command, 0xC000_0001, message_id(&packet), 0x0102_0304_0506_0708, tree_id, &[]),
        };
        write_nb(&mut stream, &response)?;
    }
}

fn take_rpc(
    payload: &[u8],
    partial: &mut Vec<u8>,
    partial_op: &mut u16,
    partial_call: &mut u32,
    ca_sd: &[u8],
    ea_sd: &[u8],
    names: &Mutex<Vec<String>>,
    paths: &Mutex<Vec<String>>,
) -> Option<Vec<u8>> {
    if payload.len() < 16 {
        return None;
    }
    let ptype = payload[2];
    let flags = payload[3];
    let call_id = u32::from_le_bytes(payload.get(12..16)?.try_into().ok()?);
    if ptype == 11 {
        return Some(bind_ack(call_id));
    }
    if ptype != 0 || payload.len() < 24 {
        return None;
    }
    *partial_op = u16::from_le_bytes(payload[22..24].try_into().ok()?);
    *partial_call = call_id;
    partial.extend_from_slice(&payload[24..]);
    if flags & 0x02 == 0 {
        return None;
    }
    let stub = std::mem::take(partial);
    Some(rpc_response(call_id, &rpc_stub(*partial_op, &stub, ca_sd, ea_sd, names, paths)))
}

fn rpc_stub(
    opnum: u16,
    stub: &[u8],
    ca_sd: &[u8],
    ea_sd: &[u8],
    names: &Mutex<Vec<String>>,
    paths: &Mutex<Vec<String>>,
) -> Vec<u8> {
    match opnum {
        2 => encode_open_response(&[0x11; 16], 0),
        5 => encode_open_response(&[0x11; 16], 0),
        15 => {
            if let Ok(path) = parse_open_key_path(stub) {
                paths.lock().unwrap().push(path);
            }
            encode_open_response(&[0x22; 16], 0)
        }
        17 => {
            let name = parse_query_name(stub).unwrap_or_default();
            names.lock().unwrap().push(name.clone());
            registry_value(&name, ca_sd, ea_sd)
        }
        _ => encode_query_response(0, b"", 0, 0, 2),
    }
}

fn registry_value(name: &str, ca_sd: &[u8], ea_sd: &[u8]) -> Vec<u8> {
    match name {
        "Active" => encode_query_response(1, &utf16z(POLICY), utf16z(POLICY).len() as u32, utf16z(POLICY).len() as u32, 0),
        "EditFlags" => dword_value(0x0004_0000),
        "RequestDisposition" => dword_value(0),
        "InterfaceFlags" => dword_value(0),
        "DisableExtensionList" => {
            let mut data = utf16z("1.3.6.1.4.1.311.25.2");
            data.extend_from_slice(&0u16.to_le_bytes());
            encode_query_response(7, &data, data.len() as u32, data.len() as u32, 0)
        }
        "Security" => encode_query_response(3, ca_sd, ca_sd.len() as u32, ca_sd.len() as u32, 0),
        "EnrollmentAgentRights" => encode_query_response(3, ea_sd, ea_sd.len() as u32, ea_sd.len() as u32, 0),
        _ => encode_query_response(0, b"", 0, 0, 2),
    }
}

fn dword_value(value: u32) -> Vec<u8> {
    let data = value.to_le_bytes();
    encode_query_response(4, &data, 4, 4, 0)
}

fn utf16z(value: &str) -> Vec<u8> {
    let mut out: Vec<u8> = value.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn negotiate_response(message_id: u64) -> Vec<u8> {
    let mut body = vec![0u8; 64];
    body[0..2].copy_from_slice(&65u16.to_le_bytes());
    body[2..4].copy_from_slice(&1u16.to_le_bytes());
    body[4..6].copy_from_slice(&0x0311u16.to_le_bytes());
    body[6..8].copy_from_slice(&1u16.to_le_bytes());
    body[24..28].copy_from_slice(&0x40u32.to_le_bytes());
    body[56..58].copy_from_slice(&128u16.to_le_bytes());
    body[60..64].copy_from_slice(&128u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&38u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&32u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&[0x22u8; 32]);
    smb_packet(0, 0, message_id, 0, 0, &body)
}

fn session_response(message_id: u64, session_id: u64, status: u32, token: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&9u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&72u16.to_le_bytes());
    body.extend_from_slice(&(token.len() as u16).to_le_bytes());
    body.extend_from_slice(token);
    smb_packet(1, status, message_id, session_id, 0, &body)
}

fn tree_body() -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[0..2].copy_from_slice(&16u16.to_le_bytes());
    body[2] = 2;
    body
}

fn create_response() -> Vec<u8> {
    let mut body = vec![0u8; 80];
    body[0..2].copy_from_slice(&89u16.to_le_bytes());
    body[64..80].fill(0xAB);
    body
}

fn write_body(count: u32) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[0..2].copy_from_slice(&17u16.to_le_bytes());
    body[4..8].copy_from_slice(&count.to_le_bytes());
    body
}

fn read_body(data: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[0..2].copy_from_slice(&17u16.to_le_bytes());
    body[2] = 0x50;
    body[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(data);
    body
}

fn write_payload(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 72 {
        return None;
    }
    let offset = u16::from_le_bytes(packet[66..68].try_into().ok()?) as usize;
    let len = u32::from_le_bytes(packet[68..72].try_into().ok()?) as usize;
    if offset + len > packet.len() {
        return None;
    }
    Some(packet[offset..offset + len].to_vec())
}

fn ntlm_from(packet: &[u8]) -> Option<Vec<u8>> {
    let start = packet.windows(8).position(|window| window == b"NTLMSSP\0")?;
    Some(packet[start..].to_vec())
}

fn smb_packet(command: u16, status: u32, message_id: u64, session_id: u64, tree_id: u32, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 64];
    packet[0..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[6..8].copy_from_slice(&1u16.to_le_bytes());
    packet[8..12].copy_from_slice(&status.to_le_bytes());
    packet[12..14].copy_from_slice(&command.to_le_bytes());
    packet[14..16].copy_from_slice(&1u16.to_le_bytes());
    packet[16..20].copy_from_slice(&1u32.to_le_bytes());
    packet[24..32].copy_from_slice(&message_id.to_le_bytes());
    packet[36..40].copy_from_slice(&tree_id.to_le_bytes());
    packet[40..48].copy_from_slice(&session_id.to_le_bytes());
    packet.extend_from_slice(body);
    packet
}

fn message_id(packet: &[u8]) -> u64 {
    u64::from_le_bytes(packet[24..32].try_into().unwrap_or([0; 8]))
}

fn command_of(packet: &[u8]) -> u16 {
    u16::from_le_bytes(packet[12..14].try_into().unwrap_or([0, 0]))
}

fn bind_ack(call_id: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4280u16.to_le_bytes());
    body.extend_from_slice(&4280u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&[
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
    ]);
    body.extend_from_slice(&2u32.to_le_bytes());
    dcerpc(12, 0x03, call_id, &body)
}

fn rpc_response(call_id: u32, stub: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(stub.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.push(0);
    body.push(0);
    body.extend_from_slice(stub);
    dcerpc(2, 0x03, call_id, &body)
}

fn dcerpc(ptype: u8, flags: u8, call_id: u32, body: &[u8]) -> Vec<u8> {
    let frag_len = (16 + body.len()) as u16;
    let mut out = Vec::new();
    out.push(5);
    out.push(0);
    out.push(ptype);
    out.push(flags);
    out.extend_from_slice(&[0x10, 0, 0, 0]);
    out.extend_from_slice(&frag_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&call_id.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn read_nb(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_nb(stream: &mut impl Write, packet: &[u8]) -> std::io::Result<()> {
    let len = packet.len();
    let hdr = [0u8, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    stream.write_all(&hdr)?;
    stream.write_all(packet)?;
    Ok(())
}

fn ntlm_type2(signing: bool) -> Vec<u8> {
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
    let host = utf16z("CA");
    let mut av = Vec::new();
    av.extend_from_slice(&3u16.to_le_bytes());
    av.extend_from_slice(&(host.len() as u16).to_le_bytes());
    av.extend_from_slice(&host);
    av.extend_from_slice(&6u16.to_le_bytes());
    av.extend_from_slice(&4u16.to_le_bytes());
    av.extend_from_slice(&2u32.to_le_bytes());
    av.extend_from_slice(&0u16.to_le_bytes());
    av.extend_from_slice(&0u16.to_le_bytes());
    let mut raw = Vec::new();
    raw.extend_from_slice(b"NTLMSSP\0");
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&48u32.to_le_bytes());
    raw.extend_from_slice(&flags.to_le_bytes());
    raw.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    raw.extend_from_slice(&[0u8; 8]);
    let info_off = raw.len() + 8;
    raw.extend_from_slice(&(av.len() as u16).to_le_bytes());
    raw.extend_from_slice(&(av.len() as u16).to_le_bytes());
    raw.extend_from_slice(&(info_off as u32).to_le_bytes());
    raw.extend_from_slice(&av);
    raw
}

fn serve_ldap(
    listener: TcpListener,
    user_sid: &[u8],
    domain_sid: &[u8],
    template_sd: &[u8],
    stop: &AtomicBool,
) {
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::SeqCst) {
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => return,
        };
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_nonblocking(false).ok();
        let _ = ldap_session(stream, user_sid, domain_sid, template_sd);
    }
}

fn ldap_session(mut stream: TcpStream, user_sid: &[u8], domain_sid: &[u8], template_sd: &[u8]) -> std::io::Result<()> {
    let mut seal: Option<NtlmSeal> = None;
    loop {
        let msg = if seal.is_none() {
            match read_ber(&mut stream) {
                Ok(msg) => msg,
                Err(_) => return Ok(()),
            }
        } else {
            let mut lb = [0u8; 4];
            stream.read_exact(&mut lb)?;
            let n = u32::from_be_bytes(lb) as usize;
            let mut token = vec![0u8; n];
            stream.read_exact(&mut token)?;
            match seal.as_mut().unwrap().open(&token) {
                Ok(plain) => plain,
                Err(_) => return Ok(()),
            }
        };
        let Some((id, op, body)) = split_msg(&msg) else {
            return Ok(());
        };
        let packets = if op == 0x60 {
            match bind_choice(body) {
                Some(0x89) => vec![bind_response(id, b"NTLM")],
                Some(0x8a) => vec![bind_response(id, &ntlm_type2(true))],
                _ => {
                    if let Some(raw) = body.windows(8).position(|w| w == b"NTLMSSP\0") {
                        if let Ok(key) = recover_exported_session_key(
                            &body[raw..],
                            "Administrator",
                            "test-password",
                            "adcs.local",
                        ) {
                            let flags = u32::from_le_bytes(body[raw + 60..raw + 64].try_into().unwrap());
                            if let Ok(established) = NtlmSeal::establish(flags, &key) {
                                let response = bind_response(id, b"");
                                write_ldap(&mut stream, &response, &mut seal)?;
                                seal = Some(established.peer());
                                continue;
                            }
                        }
                    }
                    vec![bind_response(id, b"")]
                }
            }
        } else if op == 0x63 {
            search_packets(id, body, user_sid, domain_sid, template_sd)
        } else {
            return Ok(());
        };
        for packet in packets {
            write_ldap(&mut stream, &packet, &mut seal)?;
        }
    }
}

fn write_ldap(stream: &mut TcpStream, msg: &[u8], seal: &mut Option<NtlmSeal>) -> std::io::Result<()> {
    if let Some(seal) = seal {
        stream.write_all(&seal.wrap(msg))
    } else {
        stream.write_all(msg)
    }
}

fn search_packets(id: i32, body: &[u8], user_sid: &[u8], domain_sid: &[u8], template_sd: &[u8]) -> Vec<Vec<u8>> {
    if !user_sid.is_empty() && body.windows(user_sid.len()).any(|window| window == user_sid) {
        return vec![
            entry(id, "CN=Administrator,CN=Users,DC=adcs,DC=local", vec![attr("name", &[b"Administrator"])]),
            done(id),
        ];
    }
    let text = String::from_utf8_lossy(body);
    if text.contains("ldapServiceName") {
        return vec![
            entry(
                id,
                "",
                vec![
                    attr("defaultNamingContext", &[b"DC=adcs,DC=local"]),
                    attr("configurationNamingContext", &[b"CN=Configuration,DC=adcs,DC=local"]),
                    attr("ldapServiceName", &[b"esc8-dc.adcs.local:adcs-dc$@ADCS.LOCAL"]),
                ],
            ),
            done(id),
        ];
    }
    if text.contains("pKICertificateTemplate") {
        return vec![
            entry(
                id,
                "CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=adcs,DC=local",
                vec![
                    attr("cn", &[b"User"]),
                    attr("name", &[b"User"]),
                    attr("displayName", &[b"User"]),
                    attr("msPKI-Certificate-Name-Flag", &[b"1"]),
                    attr("msPKI-Enrollment-Flag", &[b"0"]),
                    attr("msPKI-Private-Key-Flag", &[b"0"]),
                    attr("msPKI-Template-Schema-Version", &[b"2"]),
                    attr("pKIExtendedKeyUsage", &[b"1.3.6.1.5.5.7.3.2"]),
                    attr("nTSecurityDescriptor", &[template_sd]),
                ],
            ),
            done(id),
        ];
    }
    if text.contains("pKIEnrollmentService") {
        return vec![
            entry(
                id,
                "CN=adcs-ESC8-DC-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=adcs,DC=local",
                vec![
                    attr("cn", &[b"adcs-ESC8-DC-CA"]),
                    attr("name", &[b"adcs-ESC8-DC-CA"]),
                    attr("dNSHostName", &[b"ca.invalid"]),
                    attr("cACertificateDN", &[b"CN=adcs-ESC8-DC-CA,DC=adcs,DC=local"]),
                    attr("certificateTemplates", &[b"User"]),
                ],
            ),
            done(id),
        ];
    }
    if text.contains("sAMAccountName") {
        return vec![
            entry(
                id,
                "CN=Administrator,CN=Users,DC=adcs,DC=local",
                vec![
                    attr("objectSid", &[user_sid]),
                    attr("primaryGroupID", &[b"513"]),
                    attr("name", &[b"Administrator"]),
                ],
            ),
            done(id),
        ];
    }
    if text.contains("objectClass=domain") {
        return vec![entry(id, "DC=adcs,DC=local", vec![attr("objectSid", &[domain_sid])]), done(id)];
    }
    vec![done(id)]
}

fn bind_choice(body: &[u8]) -> Option<u8> {
    let (_, _, rest) = tlv(body)?;
    let (_, _, rest) = tlv(rest)?;
    let (tag, _, _) = tlv(rest)?;
    Some(tag)
}

fn split_msg(msg: &[u8]) -> Option<(i32, u8, &[u8])> {
    let (tag, body, _) = tlv(msg)?;
    if tag != 0x30 {
        return None;
    }
    let (id_tag, id_val, rest) = tlv(body)?;
    if id_tag != 0x02 {
        return None;
    }
    let mut id = 0i32;
    for byte in id_val {
        id = (id << 8) | *byte as i32;
    }
    let (op, op_body, _) = tlv(rest)?;
    Some((id, op, op_body))
}

fn read_ber(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag)?;
    let mut lb = [0u8; 1];
    stream.read_exact(&mut lb)?;
    let (len, len_bytes) = if lb[0] < 0x80 {
        (lb[0] as usize, vec![lb[0]])
    } else {
        let n = (lb[0] & 0x7f) as usize;
        let mut extra = vec![0u8; n];
        stream.read_exact(&mut extra)?;
        let mut len = 0usize;
        for byte in &extra {
            len = (len << 8) | *byte as usize;
        }
        let mut len_bytes = vec![lb[0]];
        len_bytes.extend_from_slice(&extra);
        (len, len_bytes)
    };
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let mut out = vec![tag[0]];
    out.extend(len_bytes);
    out.extend(body);
    Ok(out)
}

fn bind_response(id: i32, creds: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(enumerated(0));
    body.extend(octet(b""));
    body.extend(octet(b""));
    if !creds.is_empty() {
        body.extend(tlv_owned(0x87, creds));
    }
    ldap(id, app(1, &body))
}

fn done(id: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(enumerated(0));
    body.extend(octet(b""));
    body.extend(octet(b""));
    ldap(id, app(5, &body))
}

fn entry(id: i32, dn: &str, attrs: Vec<Vec<u8>>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(octet(dn.as_bytes()));
    body.extend(seq(&attrs));
    ldap(id, app(4, &body))
}

fn attr(name: &str, values: &[&[u8]]) -> Vec<u8> {
    let vals: Vec<Vec<u8>> = values.iter().copied().map(octet).collect();
    seq(&[octet(name.as_bytes()), set(&vals)])
}

fn ldap(id: i32, op: Vec<u8>) -> Vec<u8> {
    seq(&[integer(id), op])
}

fn app(n: u8, body: &[u8]) -> Vec<u8> {
    tlv_owned(0x60 | n, body)
}

fn enumerated(n: u8) -> Vec<u8> {
    tlv_owned(0x0a, &[n])
}

fn integer(n: i32) -> Vec<u8> {
    let raw = n.to_be_bytes();
    let mut start = 0;
    while start + 1 < raw.len()
        && ((raw[start] == 0 && raw[start + 1] & 0x80 == 0)
            || (raw[start] == 0xff && raw[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv_owned(0x02, &raw[start..])
}

fn octet(data: &[u8]) -> Vec<u8> {
    tlv_owned(0x04, data)
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend(part);
    }
    tlv_owned(0x30, &body)
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend(part);
    }
    tlv_owned(0x31, &body)
}

fn tlv_owned(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber_len(data.len()));
    out.extend_from_slice(data);
    out
}

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, header) = if data[1] < 0x80 {
        (data[1] as usize, 2)
    } else {
        let n = (data[1] & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if data.len() < header + len {
        return None;
    }
    Some((tag, &data[header..header + len], &data[header + len..]))
}
