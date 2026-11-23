//! Offline BOF/reg parse runs through the shipped parser + ESC classifier.

use certipy::constants::FLAG_ENROLLEE_SUPPLIES_SUBJECT;
use certipy::parse::{format_parse_result, parse_and_assess, parse_bof, ParserFormat};
use certipy::security::build_template_sd;

const USER: &str = "S-1-5-21-1-2-3-1104";

fn bof_esc1_fixture() -> String {
    let sd = build_template_sd("S-1-5-21-1-2-3-512", &[USER], &[]).unwrap();
    let hex = hex::encode_upper(&sd);
    // BOF REG_BINARY continuation lines start with a space; 32 hex chars per group of bytes as pairs.
    let mut hex_lines = String::new();
    let bytes: Vec<&str> = hex
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    for chunk in bytes.chunks(16) {
        hex_lines.push(' ');
        hex_lines.push_str(&chunk.join(" "));
        hex_lines.push('\n');
    }
    format!(
        "HKEY_USERS\\.DEFAULT\\Software\\Microsoft\\Cryptography\\CertificateTemplateCache\\ESC1Template\n\
\tDisplayName\tREG_SZ\tVulnerable ESC1\n\
\tmsPKI-Certificate-Name-Flag\tREG_DWORD\t{flag}\n\
\tmsPKI-Enrollment-Flag\tREG_DWORD\t0\n\
\tmsPKI-Private-Key-Flag\tREG_DWORD\t0\n\
\tmsPKI-Template-Schema-Version\tREG_DWORD\t2\n\
\tmsPKI-RA-Signature\tREG_DWORD\t0\n\
\tExtKeyUsageSyntax\tREG_MULTI_SZ\t1.3.6.1.5.5.7.3.2\n\
\tSecurity\tREG_BINARY\n\
{hex_lines}",
        flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT
    )
}

#[test]
fn parse_bof_esc1_template() {
    let fixture = bof_esc1_fixture();
    let parsed = parse_bof(&fixture).expect("parse bof");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "ESC1Template");

    let result = parse_and_assess(
        &fixture,
        ParserFormat::Bof,
        &["ESC1Template".into()],
        &[USER.into()],
    )
    .expect("assess");
    assert_eq!(result.templates.len(), 1);
    let (_t, a) = &result.templates[0];
    assert!(
        a.has("ESC1"),
        "expected ESC1 from BOF parse, got {:?}",
        a.labels()
    );
    let text = format_parse_result(&result, true);
    assert!(text.contains("ESC1"), "{text}");
}

#[test]
fn committed_esc1_fixture_classifies() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/esc1.bof");
    let result = certipy::parse::parse_file(
        &path,
        ParserFormat::Bof,
        &["ESC1Template".into()],
        &[USER.into()],
    )
    .expect("parse committed fixture");
    assert!(
        result.templates.iter().any(|(_, a)| a.has("ESC1")),
        "committed fixture should classify ESC1, got {:?}",
        result
            .templates
            .iter()
            .map(|(_, a)| a.labels())
            .collect::<Vec<_>>()
    );
}

#[test]
fn parse_bof_counts_templates() {
    let fixture =
        "HKEY_USERS\\.DEFAULT\\Software\\Microsoft\\Cryptography\\CertificateTemplateCache\\A\n\
\tDisplayName\tREG_SZ\tA\n\
HKEY_USERS\\.DEFAULT\\Software\\Microsoft\\Cryptography\\CertificateTemplateCache\\B\n\
\tDisplayName\tREG_SZ\tB\n";
    let parsed = parse_bof(fixture).unwrap();
    assert_eq!(parsed.len(), 2);
}
