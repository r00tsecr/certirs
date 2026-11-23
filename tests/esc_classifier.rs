//! Classifier tests call the shipped `assess_template` / `classify_ca` / `classify_oid`
//! / `classify_esc14` functions on representative attribute sets.

use certipy::constants::{
    FLAG_ENROLLEE_SUPPLIES_SUBJECT, FLAG_NO_SECURITY_EXTENSION, OID_NTDS_CA_SECURITY_EXT,
};
use certipy::esc::{
    assess_template, classify_ca, classify_esc14, classify_oid, CertificateMapping, FlagState,
    RawCa, RawOid, RawTemplate, WebEnrollment,
};
use certipy::security::{build_ca_sd, build_template_sd};

const USER: &str = "S-1-5-21-1-2-3-1104";
const DA: &str = "S-1-5-21-1-2-3-512";
const AUTH_USERS: &str = "S-1-5-11";

fn enroll_sd() -> Vec<u8> {
    build_template_sd(DA, &[USER], &[]).unwrap()
}

fn base_template() -> RawTemplate {
    RawTemplate {
        name: "Test".into(),
        enabled: true,
        eku: vec!["1.3.6.1.5.5.7.3.2".into()],
        schema_version: 2,
        security_descriptor: Some(enroll_sd()),
        ..Default::default()
    }
}

fn sids() -> Vec<String> {
    vec![USER.to_string()]
}

#[test]
fn esc1_enrollee_supplies_subject_client_auth() {
    let mut t = base_template();
    t.certificate_name_flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC1"), "expected ESC1, got {:?}", a.labels());
}

#[test]
fn esc2_any_purpose() {
    let mut t = base_template();
    t.eku = vec!["2.5.29.37.0".into()];
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC2"), "expected ESC2, got {:?}", a.labels());
}

#[test]
fn esc3_enrollment_agent_eku() {
    let mut t = base_template();
    t.eku = vec!["1.3.6.1.4.1.311.20.2.1".into()];
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC3"), "expected ESC3, got {:?}", a.labels());
}

#[test]
fn esc4_dangerous_acl() {
    let mut t = base_template();
    t.security_descriptor = Some(build_template_sd(DA, &[USER], &[USER]).unwrap());
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC4"), "expected ESC4, got {:?}", a.labels());
}

#[test]
fn esc4_owned_by_user() {
    let mut t = base_template();
    t.security_descriptor = Some(build_template_sd(USER, &[USER], &[]).unwrap());
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC4"), "expected ESC4 owner, got {:?}", a.labels());
    assert_eq!(
        a.issues
            .iter()
            .find(|i| i.id == "ESC4")
            .map(|i| i.detail.as_str()),
        Some("Template is owned by user.")
    );
}

#[test]
fn esc9_no_security_extension() {
    let mut t = base_template();
    t.enrollment_flag = FLAG_NO_SECURITY_EXTENSION;
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC9"), "expected ESC9, got {:?}", a.labels());
}

#[test]
fn esc13_template_linked_group() {
    let mut t = base_template();
    t.certificate_policies = vec!["1.2.3.4.5".into()];
    t.issuance_policies_linked_groups = vec!["CN=VIP,DC=corp,DC=local".into()];
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC13"), "expected ESC13, got {:?}", a.labels());
}

#[test]
fn esc15_schema_v1_enrollee_subject() {
    let mut t = base_template();
    t.certificate_name_flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
    t.schema_version = 1;
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC15"), "expected ESC15, got {:?}", a.labels());
}

#[test]
fn esc17_server_auth_enrollee_subject() {
    let mut t = base_template();
    t.certificate_name_flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
    t.eku = vec!["1.3.6.1.5.5.7.3.1".into()];
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC17"), "expected ESC17, got {:?}", a.labels());
}

fn ca_enroll_sd() -> Vec<u8> {
    build_ca_sd(DA, &[USER], &[]).unwrap()
}

#[test]
fn esc6_user_specified_san() {
    let ca = RawCa {
        name: "CORP-CA".into(),
        user_specified_san: FlagState::Enabled,
        request_disposition: "Issue".into(),
        security_descriptor: Some(ca_enroll_sd()),
        ..Default::default()
    };
    let a = classify_ca(&ca, &sids());
    assert!(a.has("ESC6"), "expected ESC6, got {:?}", a.labels());
}

#[test]
fn esc7_manage_ca() {
    let ca = RawCa {
        name: "CORP-CA".into(),
        request_disposition: "Issue".into(),
        security_descriptor: Some(build_ca_sd(DA, &[USER], &[USER]).unwrap()),
        ..Default::default()
    };
    let a = classify_ca(&ca, &sids());
    assert!(a.has("ESC7"), "expected ESC7, got {:?}", a.labels());
}

#[test]
fn esc8_http_web_enrollment() {
    let ca = RawCa {
        name: "CORP-CA".into(),
        request_disposition: "Issue".into(),
        web_enrollment: Some(WebEnrollment {
            http: FlagState::Enabled,
            https: FlagState::Disabled,
            channel_binding: FlagState::Unknown,
        }),
        security_descriptor: Some(ca_enroll_sd()),
        ..Default::default()
    };
    let a = classify_ca(&ca, &sids());
    assert!(a.has("ESC8"), "expected ESC8, got {:?}", a.labels());
}

#[test]
fn esc11_unencrypted_icpr() {
    let ca = RawCa {
        name: "CORP-CA".into(),
        request_disposition: "Issue".into(),
        enforce_encrypt_icertrequest: FlagState::Disabled,
        security_descriptor: Some(ca_enroll_sd()),
        ..Default::default()
    };
    let a = classify_ca(&ca, &sids());
    assert!(a.has("ESC11"), "expected ESC11, got {:?}", a.labels());
}

#[test]
fn esc16_security_extension_disabled() {
    let ca = RawCa {
        name: "CORP-CA".into(),
        request_disposition: "Issue".into(),
        disabled_extensions: vec![OID_NTDS_CA_SECURITY_EXT.to_string()],
        security_descriptor: Some(ca_enroll_sd()),
        ..Default::default()
    };
    let a = classify_ca(&ca, &sids());
    assert!(a.has("ESC16"), "expected ESC16, got {:?}", a.labels());
}

#[test]
fn esc13_oid_acl() {
    let oid = RawOid {
        name: "Policy".into(),
        oid: "1.2.3.4".into(),
        linked_group: Some("CN=VIP".into()),
        security_descriptor: Some(build_template_sd(DA, &[], &[USER]).unwrap()),
    };
    let a = classify_oid(&oid, &sids());
    assert!(a.has("ESC13"), "expected OID ESC13, got {:?}", a.labels());
}

#[test]
fn esc14_mapping_output() {
    let mappings = vec![CertificateMapping {
        principal: "Administrator".into(),
        alt_security_identities: vec!["X509:<S>CN=Administrator".into()],
    }];
    let a = classify_esc14(&mappings);
    assert!(a.has("ESC14"), "expected ESC14, got {:?}", a.labels());
    assert!(a.issues[0].detail.contains("Administrator"));
}

#[test]
fn approval_blocks_esc1() {
    let mut t = base_template();
    t.certificate_name_flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
    t.enrollment_flag = 0x2; // PEND_ALL_REQUESTS
    let a = assess_template(&t, &sids());
    assert!(!a.has("ESC1"));
}

#[test]
fn empty_eku_is_any_purpose() {
    let mut t = base_template();
    t.eku.clear();
    let a = assess_template(&t, &sids());
    assert!(a.has("ESC2"));
}

#[test]
fn no_enroll_skips_esc1() {
    let mut t = base_template();
    t.certificate_name_flag = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
    t.security_descriptor = Some(build_template_sd(DA, &[AUTH_USERS], &[]).unwrap());
    let a = assess_template(&t, &sids());
    assert!(!a.has("ESC1"));
}
