//! ESC1–ESC17 classification over in-memory template / CA / OID attribute sets.
//!
//! Conditions match Python Certipy `find`/`parse` (`get_template_vulnerabilities`,
//! `get_ca_vulnerabilities`, `get_oid_vulnerabilities`) plus ESC14 mapping output.

use crate::constants::{
    name_or_oid_to_oid, oid_to_name, AD_RIGHT_EXTENDED_RIGHT, AD_RIGHT_GENERIC_ALL,
    AD_RIGHT_GENERIC_WRITE, AD_RIGHT_WRITE_DACL, AD_RIGHT_WRITE_OWNER, AD_RIGHT_WRITE_PROPERTY,
    CA_RIGHT_ENROLL, CA_RIGHT_MANAGE_CA, CA_RIGHT_MANAGE_CERTIFICATES, EKU_ANY_PURPOSE,
    EKU_CERTIFICATE_REQUEST_AGENT, EKU_CLIENT_AUTH, EKU_PKINIT_CLIENT, EKU_SERVER_AUTH,
    EKU_SMART_CARD_LOGON, EXTENDED_RIGHT_ALL, EXTENDED_RIGHT_ENROLL,
    FLAG_ENROLLEE_SUPPLIES_SUBJECT, FLAG_NO_SECURITY_EXTENSION, FLAG_PEND_ALL_REQUESTS,
    OID_NTDS_CA_SECURITY_EXT,
};
use crate::security::SecurityDescriptor;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EscIssue {
    pub id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Assessment {
    pub issues: Vec<EscIssue>,
    pub remarks: Vec<(String, String)>,
    pub enrollable_sids: Vec<String>,
    pub acl_sids: Vec<String>,
}

impl Assessment {
    pub fn labels(&self) -> Vec<String> {
        self.issues.iter().map(|i| i.id.clone()).collect()
    }

    pub fn has(&self, id: &str) -> bool {
        self.issues.iter().any(|i| i.id == id)
    }

    fn push(&mut self, id: &str, detail: impl Into<String>) {
        self.issues.push(EscIssue {
            id: id.to_string(),
            detail: detail.into(),
        });
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawTemplate {
    pub name: String,
    pub display_name: Option<String>,
    pub enabled: bool,
    /// Extended key usage OIDs or display names (pKIExtendedKeyUsage).
    pub eku: Vec<String>,
    /// msPKI-RA-Application-Policies
    pub application_policies: Vec<String>,
    /// msPKI-Certificate-Name-Flag
    pub certificate_name_flag: u32,
    /// msPKI-Enrollment-Flag
    pub enrollment_flag: u32,
    /// msPKI-Private-Key-Flag
    pub private_key_flag: u32,
    /// msPKI-RA-Signature
    pub authorized_signatures_required: u32,
    /// msPKI-Template-Schema-Version
    pub schema_version: u32,
    /// msPKI-Certificate-Policy
    pub certificate_policies: Vec<String>,
    /// Groups linked through issuance policy OIDs (msDS-OIDToGroupLink).
    pub issuance_policies_linked_groups: Vec<String>,
    pub security_descriptor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateAttrs {
    pub name: String,
    pub enabled: bool,
    pub any_purpose: bool,
    pub client_authentication: bool,
    pub server_authentication: bool,
    pub enrollment_agent: bool,
    pub enrollee_supplies_subject: bool,
    pub requires_manager_approval: bool,
    pub no_security_extension: bool,
    pub authorized_signatures_required: u32,
    pub schema_version: u32,
    pub application_policies: Vec<String>,
    pub issuance_policies_linked_groups: Vec<String>,
    pub certificate_policies: Vec<String>,
    pub user_can_enroll: bool,
    pub enrollable_sids: Vec<String>,
    pub owned_by_user: bool,
    pub dangerous_acl: bool,
    pub acl_sids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCa {
    pub name: String,
    pub user_specified_san: FlagState,
    pub request_disposition: String,
    pub web_enrollment: Option<WebEnrollment>,
    pub enforce_encrypt_icertrequest: FlagState,
    pub disabled_extensions: Vec<String>,
    pub security_descriptor: Option<Vec<u8>>,
    pub active_policy: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlagState {
    #[default]
    Unknown,
    Enabled,
    Disabled,
}

impl FlagState {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "enabled" => FlagState::Enabled,
            "disabled" => FlagState::Disabled,
            _ => FlagState::Unknown,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WebEnrollment {
    pub http: FlagState,
    pub https: FlagState,
    pub channel_binding: FlagState,
}

#[derive(Debug, Clone, Default)]
pub struct RawOid {
    pub name: String,
    pub oid: String,
    pub linked_group: Option<String>,
    pub security_descriptor: Option<Vec<u8>>,
}

/// Weak / explicit certificate mapping record used for ESC14.
#[derive(Debug, Clone)]
pub struct CertificateMapping {
    pub principal: String,
    pub alt_security_identities: Vec<String>,
}

fn resolve_eku_names(eku: &[String]) -> Vec<String> {
    eku.iter()
        .map(|e| {
            let oid = name_or_oid_to_oid(e);
            oid_to_name(&oid)
        })
        .collect()
}

/// Interpret raw template attributes the same way Python `_determine_template_capabilities` does.
pub fn interpret_template(raw: &RawTemplate, user_sids: &[String]) -> TemplateAttrs {
    let eku_names = resolve_eku_names(&raw.eku);
    let any_purpose = eku_names.iter().any(|e| e == "Any Purpose") || eku_names.is_empty();
    let client_auth_ekus = [
        "Client Authentication",
        "Smart Card Logon",
        "PKINIT Client Authentication",
    ];
    let client_authentication = any_purpose
        || client_auth_ekus
            .iter()
            .any(|e| eku_names.iter().any(|x| x == e));
    let server_authentication =
        eku_names.iter().any(|e| e == "Server Authentication") || any_purpose;
    let enrollment_agent =
        any_purpose || eku_names.iter().any(|e| e == "Certificate Request Agent");

    let enrollee_supplies_subject = raw.certificate_name_flag & FLAG_ENROLLEE_SUPPLIES_SUBJECT != 0;
    let requires_manager_approval = raw.enrollment_flag & FLAG_PEND_ALL_REQUESTS != 0;
    let no_security_extension = raw.enrollment_flag & FLAG_NO_SECURITY_EXTENSION != 0;

    let mut attrs = TemplateAttrs {
        name: raw.name.clone(),
        enabled: raw.enabled,
        any_purpose,
        client_authentication,
        server_authentication,
        enrollment_agent,
        enrollee_supplies_subject,
        requires_manager_approval,
        no_security_extension,
        authorized_signatures_required: raw.authorized_signatures_required,
        schema_version: if raw.schema_version == 0 {
            1
        } else {
            raw.schema_version
        },
        application_policies: raw
            .application_policies
            .iter()
            .map(|p| oid_to_name(&name_or_oid_to_oid(p)))
            .collect(),
        issuance_policies_linked_groups: raw.issuance_policies_linked_groups.clone(),
        certificate_policies: raw.certificate_policies.clone(),
        ..Default::default()
    };

    if let Some(sd_bytes) = &raw.security_descriptor {
        if let Ok(sd) = SecurityDescriptor::parse(sd_bytes) {
            apply_template_acl(&mut attrs, &sd, user_sids);
        }
    }

    attrs
}

fn apply_template_acl(attrs: &mut TemplateAttrs, sd: &SecurityDescriptor, user_sids: &[String]) {
    let owner = sd.owner.to_string();
    if user_sids.iter().any(|s| s == &owner) {
        attrs.owned_by_user = true;
        attrs.acl_sids.push(owner.clone());
    }

    let mut enrollable = Vec::new();
    let mut vulnerable_acl = Vec::new();
    for (sid, rights) in sd.rights_by_sid() {
        if !user_sids.iter().any(|s| s == &sid) {
            continue;
        }
        let has_object_enroll = rights
            .extended_rights
            .iter()
            .any(|r| r.eq_ignore_ascii_case(EXTENDED_RIGHT_ENROLL))
            && rights.rights & AD_RIGHT_EXTENDED_RIGHT != 0;
        let has_all_extended = rights
            .extended_rights
            .iter()
            .any(|r| r.eq_ignore_ascii_case(EXTENDED_RIGHT_ALL))
            && rights.rights & AD_RIGHT_EXTENDED_RIGHT != 0;
        if has_object_enroll
            || has_all_extended
            || rights.has_standard_control_access
            || rights.rights & AD_RIGHT_GENERIC_ALL == AD_RIGHT_GENERIC_ALL
            || (rights.rights & AD_RIGHT_GENERIC_ALL != 0
                && (rights.rights & AD_RIGHT_GENERIC_ALL) == AD_RIGHT_GENERIC_ALL)
        {
            enrollable.push(sid.clone());
        }
        // GENERIC_ALL is a combination; treat bit-contains via equality-style flags like Python `in`.
        // Python IntFlag `in` checks if the flag bits are a subset.
        let dangerous = [
            AD_RIGHT_GENERIC_ALL,
            AD_RIGHT_WRITE_OWNER,
            AD_RIGHT_WRITE_DACL,
            AD_RIGHT_GENERIC_WRITE,
        ];
        if dangerous.iter().any(|d| rights.rights & d == *d) {
            vulnerable_acl.push(sid.clone());
        } else if rights.rights & AD_RIGHT_WRITE_PROPERTY == AD_RIGHT_WRITE_PROPERTY
            && rights
                .extended_rights
                .iter()
                .any(|r| r.eq_ignore_ascii_case(EXTENDED_RIGHT_ALL))
            && rights.rights & AD_RIGHT_EXTENDED_RIGHT != 0
        {
            vulnerable_acl.push(sid.clone());
        }

        // Enroll via GENERIC_ALL (Python: CertificateRights.GENERIC_ALL in rights)
        if rights.rights & AD_RIGHT_GENERIC_ALL == AD_RIGHT_GENERIC_ALL
            && !enrollable.iter().any(|s| s == &sid)
        {
            enrollable.push(sid.clone());
        }
    }
    enrollable.sort();
    enrollable.dedup();
    vulnerable_acl.sort();
    vulnerable_acl.dedup();
    attrs.user_can_enroll = !enrollable.is_empty();
    attrs.enrollable_sids = enrollable;
    if !attrs.owned_by_user {
        attrs.dangerous_acl = !vulnerable_acl.is_empty();
        attrs.acl_sids = vulnerable_acl;
    }
}

/// Classify a template (ESC1, ESC2, ESC3, ESC4, ESC9, ESC13, ESC15, ESC17).
pub fn classify_template(attrs: &TemplateAttrs) -> Assessment {
    let mut out = Assessment {
        enrollable_sids: attrs.enrollable_sids.clone(),
        acl_sids: attrs.acl_sids.clone(),
        ..Default::default()
    };

    let requires_approval =
        attrs.requires_manager_approval || attrs.authorized_signatures_required > 0;

    if attrs.enabled && attrs.user_can_enroll {
        if !requires_approval {
            if attrs.enrollee_supplies_subject && attrs.client_authentication {
                out.push(
                    "ESC1",
                    "Enrollee supplies subject and template allows client authentication.",
                );
            }
            if attrs.any_purpose {
                out.push("ESC2", "Template can be used for any purpose.");
            }
            if attrs.enrollment_agent {
                out.push("ESC3", "Template has Certificate Request Agent EKU set.");
            }
            if attrs.no_security_extension && attrs.client_authentication {
                out.push("ESC9", "Template has no security extension.");
                out.remarks.push((
                    "ESC9".into(),
                    "Other prerequisites may be required for this to be exploitable. See the wiki for more details.".into(),
                ));
            }
            if attrs.client_authentication
                && !attrs.certificate_policies.is_empty()
                && !attrs.issuance_policies_linked_groups.is_empty()
            {
                let groups = &attrs.issuance_policies_linked_groups;
                let detail = if groups.len() == 1 {
                    format!(
                        "Template allows client authentication and issuance policy is linked to group '{}'.",
                        groups[0]
                    )
                } else {
                    format!(
                        "Template allows client authentication and issuance policy is linked to groups {groups:?}."
                    )
                };
                out.push("ESC13", detail);
            }
            if attrs.enrollee_supplies_subject && attrs.schema_version == 1 {
                out.push(
                    "ESC15",
                    "Enrollee supplies subject and schema version is 1.",
                );
                out.remarks.push((
                    "ESC15".into(),
                    "Only applicable if the environment has not been patched. See CVE-2024-49019 or the wiki for more details.".into(),
                ));
            }
            if attrs.enrollee_supplies_subject && attrs.server_authentication {
                out.push(
                    "ESC17",
                    "Enrollee supplies subject and template allows server authentication.",
                );
                out.remarks.push((
                    "ESC17".into(),
                    "Other prerequisites may be required for this to be exploitable. See the wiki for more details.".into(),
                ));
            }
        }

        if attrs.client_authentication
            && (attrs.schema_version == 1
                || (attrs.schema_version > 1
                    && attrs.authorized_signatures_required > 0
                    && attrs
                        .application_policies
                        .iter()
                        .any(|p| p == "Any Purpose")))
        {
            let reason = if attrs.schema_version == 1 {
                "has schema version 1"
            } else {
                "requires a signature with the Any Purpose application policy"
            };
            out.remarks.push((
                "ESC2 Target Template".into(),
                format!(
                    "Template can be targeted as part of ESC2 exploitation. This is not a vulnerability by itself. See the wiki for more details. Template {reason}."
                ),
            ));
        }
        if attrs.client_authentication
            && (attrs.schema_version == 1
                || (attrs.schema_version > 1
                    && attrs.authorized_signatures_required > 0
                    && attrs
                        .application_policies
                        .iter()
                        .any(|p| p == "Certificate Request Agent")))
        {
            let reason = if attrs.schema_version == 1 {
                "has schema version 1"
            } else {
                "requires a signature with the Certificate Request Agent application policy"
            };
            out.remarks.push((
                "ESC3 Target Template".into(),
                format!(
                    "Template can be targeted as part of ESC3 exploitation. This is not a vulnerability by itself. See the wiki for more details. Template {reason}."
                ),
            ));
        }
    }

    if attrs.owned_by_user {
        out.push("ESC4", "Template is owned by user.");
    } else if attrs.dangerous_acl {
        out.push("ESC4", "User has dangerous permissions.");
    }

    out
}

pub fn assess_template(raw: &RawTemplate, user_sids: &[String]) -> Assessment {
    classify_template(&interpret_template(raw, user_sids))
}

fn will_issue(disposition: &str) -> bool {
    matches!(disposition, "Issue" | "Unknown" | "")
}

fn apply_ca_acl(
    sd: &SecurityDescriptor,
    user_sids: &[String],
) -> (bool, Vec<String>, bool, Vec<String>) {
    let mut enrollable = Vec::new();
    let mut vulnerable = Vec::new();
    for (sid, rights) in sd.rights_by_sid() {
        if !user_sids.iter().any(|s| s == &sid) {
            continue;
        }
        if rights.rights & CA_RIGHT_ENROLL == CA_RIGHT_ENROLL {
            enrollable.push(sid.clone());
        }
        if rights.rights & CA_RIGHT_MANAGE_CA == CA_RIGHT_MANAGE_CA
            || rights.rights & CA_RIGHT_MANAGE_CERTIFICATES == CA_RIGHT_MANAGE_CERTIFICATES
        {
            vulnerable.push(sid.clone());
        }
    }
    enrollable.sort();
    enrollable.dedup();
    vulnerable.sort();
    vulnerable.dedup();
    (
        !enrollable.is_empty(),
        enrollable,
        !vulnerable.is_empty(),
        vulnerable,
    )
}

/// Classify a CA (ESC6, ESC7, ESC8, ESC11, ESC16).
pub fn classify_ca(raw: &RawCa, user_sids: &[String]) -> Assessment {
    let mut out = Assessment::default();
    let issue = will_issue(&raw.request_disposition);

    let mut user_can_enroll = false;
    if let Some(sd_bytes) = &raw.security_descriptor {
        if let Ok(sd) = SecurityDescriptor::parse(sd_bytes) {
            let (enroll, enroll_sids, vuln, vuln_sids) = apply_ca_acl(&sd, user_sids);
            user_can_enroll = enroll;
            out.enrollable_sids = enroll_sids;
            if vuln {
                out.acl_sids = vuln_sids;
                out.push("ESC7", "User has dangerous permissions.");
            }
        }
    }

    if raw.user_specified_san == FlagState::Enabled && issue && user_can_enroll {
        out.push("ESC6", "Enrollee can specify SAN.");
        out.remarks.push((
            "ESC6".into(),
            "Other prerequisites may be required for this to be exploitable.".into(),
        ));
    }

    if let Some(policy) = &raw.active_policy {
        if policy != "CertificateAuthority_MicrosoftDefault.Policy" && policy != "Unknown" {
            out.remarks.push((
                "Policy".into(),
                "Not using the built-in Microsoft default policy.".into(),
            ));
        }
    }

    if let Some(web) = &raw.web_enrollment {
        if issue {
            let http_enabled = web.http == FlagState::Enabled;
            let https_enabled = web.https == FlagState::Enabled;
            let channel_binding_enforced = web.channel_binding == FlagState::Enabled;
            if http_enabled && https_enabled && !channel_binding_enforced {
                out.push(
                    "ESC8",
                    "Web Enrollment is enabled over HTTP and HTTPS, and Channel Binding is disabled.",
                );
            } else if http_enabled {
                out.push("ESC8", "Web Enrollment is enabled over HTTP.");
            } else if https_enabled && !channel_binding_enforced {
                out.push(
                    "ESC8",
                    "Web Enrollment is enabled over HTTPS and Channel Binding is disabled.",
                );
            } else if https_enabled && web.channel_binding == FlagState::Unknown {
                out.remarks.push((
                    "ESC8".into(),
                    "Channel Binding couldn't be verified for HTTPS Web Enrollment.".into(),
                ));
            }
        }
    }

    if raw.enforce_encrypt_icertrequest == FlagState::Disabled && issue {
        out.push(
            "ESC11",
            "Encryption is not enforced for ICPR (RPC) requests.",
        );
    }

    if issue
        && user_can_enroll
        && raw
            .disabled_extensions
            .iter()
            .any(|e| e == OID_NTDS_CA_SECURITY_EXT)
    {
        out.push("ESC16", "Security Extension is disabled.");
    }

    out
}

/// Issuance-policy OID ACL/ownership ESC13.
pub fn classify_oid(raw: &RawOid, user_sids: &[String]) -> Assessment {
    let mut out = Assessment::default();
    let Some(sd_bytes) = &raw.security_descriptor else {
        return out;
    };
    let Ok(sd) = SecurityDescriptor::parse(sd_bytes) else {
        return out;
    };
    let owner = sd.owner.to_string();
    if user_sids.iter().any(|s| s == &owner) {
        out.acl_sids.push(owner);
        out.push("ESC13", "Issuance Policy OID is owned by user.");
        return out;
    }
    let mut vuln = Vec::new();
    for (sid, rights) in sd.rights_by_sid() {
        if !user_sids.iter().any(|s| s == &sid) {
            continue;
        }
        let dangerous = [
            AD_RIGHT_GENERIC_ALL,
            AD_RIGHT_WRITE_OWNER,
            AD_RIGHT_WRITE_DACL,
            AD_RIGHT_WRITE_PROPERTY,
        ];
        if dangerous.iter().any(|d| rights.rights & d == *d) {
            vuln.push(sid);
        }
    }
    if !vuln.is_empty() {
        out.acl_sids = vuln;
        out.push("ESC13", "User has dangerous permissions.");
    }
    out
}

/// ESC14: weak or explicit certificate mapping via altSecurityIdentities.
pub fn classify_esc14(mappings: &[CertificateMapping]) -> Assessment {
    let mut out = Assessment::default();
    if mappings.is_empty() {
        return out;
    }
    let mut details = Vec::new();
    for m in mappings {
        if m.alt_security_identities.is_empty() {
            continue;
        }
        for ident in &m.alt_security_identities {
            let kind = mapping_kind(ident);
            details.push(format!("{}: {ident} ({kind})", m.principal));
        }
    }
    if !details.is_empty() {
        out.push(
            "ESC14",
            format!(
                "Certificate mapping identities present: {}",
                details.join("; ")
            ),
        );
    }
    out
}

fn mapping_kind(ident: &str) -> &'static str {
    let u = ident.to_ascii_uppercase();
    if u.starts_with("X509:<I>") && u.contains("<S>") {
        "explicit strong"
    } else if u.starts_with("X509:<SR>")
        || u.starts_with("X509:<SKI>")
        || u.starts_with("X509:<SHA1-PUKEY>")
    {
        "explicit strong"
    } else if u.starts_with("X509:<S>") || u.starts_with("X509:<I>") {
        "weak explicit"
    } else if u.starts_with("X509:<UPN>") {
        "UPN"
    } else {
        "implicit/other"
    }
}

pub fn eku_client_auth() -> &'static str {
    EKU_CLIENT_AUTH
}
pub fn eku_server_auth() -> &'static str {
    EKU_SERVER_AUTH
}
pub fn eku_any() -> &'static str {
    EKU_ANY_PURPOSE
}
pub fn eku_agent() -> &'static str {
    EKU_CERTIFICATE_REQUEST_AGENT
}
pub fn eku_smartcard() -> &'static str {
    EKU_SMART_CARD_LOGON
}
pub fn eku_pkinit() -> &'static str {
    EKU_PKINIT_CLIENT
}

pub fn format_assessment(name: &str, kind: &str, assessment: &Assessment) -> String {
    let mut s = format!("{kind}: {name}\n");
    if assessment.issues.is_empty() {
        s.push_str("  Vulnerabilities: none\n");
    } else {
        s.push_str("  Vulnerabilities:\n");
        for issue in &assessment.issues {
            s.push_str(&format!("    {}: {}\n", issue.id, issue.detail));
        }
    }
    if !assessment.enrollable_sids.is_empty() {
        s.push_str(&format!(
            "  Enrollable SIDs: {}\n",
            assessment.enrollable_sids.join(", ")
        ));
    }
    s
}
