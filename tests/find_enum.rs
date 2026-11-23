//! Local LDAP stand-in for `find`: Sicily NTLM without sealing, one published template.

use certipy::commands::find::{execute, pretty, FindOptions};
use certipy::ntlm::{
    NEGOTIATE_128, NEGOTIATE_56, NEGOTIATE_EXTENDED_SESSIONSECURITY, NEGOTIATE_NTLM,
    NEGOTIATE_REQUEST_TARGET, NEGOTIATE_UNICODE,
};
use certipy::security::{build_template_sd, Sid};
use certipy::target::Target;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const USER_SID: &str = "S-1-5-21-1-2-3-1101";
const DOMAIN_SID: &str = "S-1-5-21-1-2-3";

#[test]
fn find_enumerates_template_over_ldap() {
    let user_sid = Sid::parse(USER_SID).unwrap().to_bytes();
    let domain_sid = Sid::parse(DOMAIN_SID).unwrap().to_bytes();
    let template_sd = build_template_sd(USER_SID, &[USER_SID], &[]).unwrap();
    let saw_binary_sid = Arc::new(AtomicBool::new(false));
    let (port, server) = serve(true, user_sid, domain_sid, template_sd, saw_binary_sid.clone());

    let report = execute(&target(port), &options()).expect("find execute");
    let _ = server.join();
    assert!(
        saw_binary_sid.load(Ordering::SeqCst),
        "objectSid lookup was not sent as raw SID bytes"
    );

    let text = pretty(&report);
    assert!(text.contains("Template Name"), "{text}");
    assert!(text.contains("User"), "{text}");
    assert!(text.contains("ESC1"), "{text}");
    assert!(text.contains("ESC4"), "{text}");
    assert!(text.contains("adcs-ESC8-DC-CA"), "{text}");
    assert!(!text.contains("ESC15"), "{text}");

    let templates = report
        .get("Certificate Templates")
        .and_then(|v| v.as_object())
        .expect("templates");
    let template = templates.get("0").and_then(|v| v.as_object()).expect("template 0");
    assert_eq!(
        template.get("Template Name").and_then(|v| v.as_str()),
        Some("User")
    );
    assert_eq!(template.get("Enabled").and_then(|v| v.as_bool()), Some(true));
    let authorities = template
        .get("Certificate Authorities")
        .and_then(|v| v.as_array())
        .expect("publishing CAs");
    assert!(authorities.iter().any(|v| v.as_str() == Some("adcs-ESC8-DC-CA")));
    let vulns = template
        .get("[!] Vulnerabilities")
        .and_then(|v| v.as_object())
        .expect("vulnerabilities");
    assert!(vulns.contains_key("ESC1"));
    assert!(vulns.contains_key("ESC4"));
    assert_eq!(
        vulns.get("ESC4").and_then(|v| v.as_str()),
        Some("Template is owned by user.")
    );

    let cas = report
        .get("Certificate Authorities")
        .and_then(|v| v.as_object())
        .expect("cas");
    let ca = cas.get("0").and_then(|v| v.as_object()).expect("ca 0");
    assert_eq!(
        ca.get("Request Disposition").and_then(|v| v.as_str()),
        Some("Unknown")
    );
    assert_eq!(
        ca.get("Active Policy").and_then(|v| v.as_str()),
        Some("Unknown")
    );
}

#[test]
fn find_rejects_an_empty_template_search() {
    let user_sid = Sid::parse(USER_SID).unwrap().to_bytes();
    let domain_sid = Sid::parse(DOMAIN_SID).unwrap().to_bytes();
    let (port, server) = serve(false, user_sid, domain_sid, Vec::new(), Arc::new(AtomicBool::new(false)));
    let err = execute(&target(port), &options()).expect_err("empty directory");
    let _ = server.join();
    let message = format!("{err:#}");
    assert!(
        message.contains(
            "LDAP connected but AD CS enumeration did not return templates (empty directory)"
        ),
        "{message}"
    );
}

fn options() -> FindOptions {
    FindOptions {
        text: true,
        stdout: true,
        json: false,
        csv: false,
        output: None,
        enabled: false,
        dc_only: true,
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
        timeout: Duration::from_secs(2),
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

fn serve(
    with_template: bool,
    user_sid: Vec<u8>,
    domain_sid: Vec<u8>,
    template_sd: Vec<u8>,
    saw_binary_sid: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(false);
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
        loop {
            let msg = match read_message(&mut stream) {
                Ok(m) => m,
                Err(_) => return,
            };
            let Some((id, op, body)) = split_msg(&msg) else {
                return;
            };
            let packets = if op == 0x60 {
                vec![bind_packet(id, body)]
            } else if op == 0x63 {
                search_packets(
                    id,
                    body,
                    with_template,
                    &user_sid,
                    &domain_sid,
                    &template_sd,
                    &saw_binary_sid,
                )
            } else {
                return;
            };
            for packet in packets {
                if stream.write_all(&packet).is_err() {
                    return;
                }
            }
            let _ = stream.flush();
        }
    });
    (port, handle)
}

fn bind_packet(id: i32, body: &[u8]) -> Vec<u8> {
    match bind_choice(body) {
        Some(0x89) => bind_response(id, b"NTLM"),
        Some(0x8a) => bind_response(id, &ntlm_type2()),
        _ => bind_response(id, b""),
    }
}

fn search_packets(
    id: i32,
    body: &[u8],
    with_template: bool,
    user_sid: &[u8],
    domain_sid: &[u8],
    template_sd: &[u8],
    saw_binary_sid: &AtomicBool,
) -> Vec<Vec<u8>> {
    if contains_bytes(body, user_sid) {
        saw_binary_sid.store(true, Ordering::SeqCst);
        return vec![
            entry(
                id,
                "CN=Administrator,CN=Users,DC=adcs,DC=local",
                vec![attr("name", &[b"Administrator"])],
            ),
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
        if !with_template {
            return vec![done(id)];
        }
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
                    attr("dNSHostName", &[b"ESC8-DC.adcs.local"]),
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
        return vec![
            entry(
                id,
                "DC=adcs,DC=local",
                vec![attr("objectSid", &[domain_sid])],
            ),
            done(id),
        ];
    }
    vec![done(id)]
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn ntlm_type2() -> Vec<u8> {
    let flags = NEGOTIATE_UNICODE
        | NEGOTIATE_REQUEST_TARGET
        | NEGOTIATE_NTLM
        | NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NEGOTIATE_128
        | NEGOTIATE_56;
    let mut raw = Vec::new();
    raw.extend_from_slice(b"NTLMSSP\0");
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&32u32.to_le_bytes());
    raw.extend_from_slice(&flags.to_le_bytes());
    raw.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    raw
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
    for b in id_val {
        id = (id << 8) | *b as i32;
    }
    let (op, op_body, _) = tlv(rest)?;
    Some((id, op, op_body))
}

fn read_message(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag)?;
    let mut lb = [0u8; 1];
    stream.read_exact(&mut lb)?;
    let (len, len_bytes) = if lb[0] < 0x80 {
        (lb[0] as usize, vec![lb[0]])
    } else {
        let n = (lb[0] & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad BER length",
            ));
        }
        let mut extra = vec![0u8; n];
        stream.read_exact(&mut extra)?;
        let mut len = 0usize;
        for b in &extra {
            len = (len << 8) | *b as usize;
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
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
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
