//! Enumerate AD CS objects over LDAP and print the Certipy text report.

use crate::constants::{
    is_admin_sid, oid_to_name, AD_RIGHT_EXTENDED_RIGHT, AD_RIGHT_GENERIC_ALL, AD_RIGHT_WRITE_DACL,
    AD_RIGHT_WRITE_OWNER, AD_RIGHT_WRITE_PROPERTY, EXTENDED_RIGHT_ALL, EXTENDED_RIGHT_AUTOENROLL,
    EXTENDED_RIGHT_ENROLL, FLAG_ENROLLEE_SUPPLIES_SUBJECT, FLAG_NO_SECURITY_EXTENSION,
    FLAG_PEND_ALL_REQUESTS, FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL,
};
use crate::error::Error;
use crate::esc::{
    assess_template, classify_oid, interpret_template, FlagState, RawCa, RawOid, RawTemplate,
    WebEnrollment,
};
use crate::ldap::{escape_filter, parse_nt_hash, LdapEntry, LdapSession};
use crate::ntlm::{self, tls_server_endpoint};
use crate::rrp::{read_ca_configuration, CaRegistry};
use crate::security::{SecurityDescriptor, Sid};
use crate::target::{Target, TargetArgs};
use anyhow::Result;
use base64::Engine;
use clap::Args;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Args)]
pub struct FindArgs {
    #[arg(long = "text")]
    pub text: bool,
    #[arg(long = "stdout")]
    pub stdout: bool,
    #[arg(long = "json")]
    pub json: bool,
    #[arg(long = "csv")]
    pub csv: bool,
    #[arg(long = "output")]
    pub output: Option<String>,
    #[arg(long = "enabled")]
    pub enabled: bool,
    #[arg(long = "dc-only")]
    pub dc_only: bool,
    #[arg(long = "vulnerable")]
    pub vulnerable: bool,
    #[arg(long = "oids")]
    pub oids: bool,
    #[arg(long = "hide-admins")]
    pub hide_admins: bool,
    #[arg(long = "sid")]
    pub sid: Option<String>,
    #[arg(long = "dn")]
    pub dn: Option<String>,
    #[command(flatten)]
    pub target: TargetArgs,
}

#[derive(Debug, Clone)]
pub struct FindOptions {
    pub text: bool,
    pub stdout: bool,
    pub json: bool,
    pub csv: bool,
    pub output: Option<String>,
    pub enabled: bool,
    pub dc_only: bool,
    pub vulnerable: bool,
    pub oids: bool,
    pub hide_admins: bool,
    pub sid: Option<String>,
    pub dn: Option<String>,
}

impl FindOptions {
    fn from_args(args: &FindArgs) -> Self {
        let text = args.text || args.stdout;
        FindOptions {
            text,
            stdout: args.stdout,
            json: args.json,
            csv: args.csv,
            output: args.output.clone(),
            enabled: args.enabled,
            dc_only: args.dc_only,
            vulnerable: args.vulnerable,
            oids: args.oids,
            hide_admins: args.hide_admins,
            sid: args.sid.clone(),
            dn: args.dn.clone(),
        }
    }
}

pub fn run(args: FindArgs) -> Result<()> {
    let target = Target::from_args(&args.target)?;
    let opts = FindOptions::from_args(&args);
    let report = execute(&target, &opts)?;
    emit(&opts, &report)?;
    Ok(())
}

pub fn execute(target: &Target, opts: &FindOptions) -> Result<Value> {
    let mut session = LdapSession::connect_directory(target).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut finder = Finder {
        session: &mut session,
        target,
        domain: String::new(),
        names: HashMap::new(),
    };
    finder.domain = finder.session.domain.clone();
    let user_sids = finder.user_sids(&target.username, opts.sid.as_deref(), opts.dn.as_deref());

    eprintln!("[*] Finding certificate templates");
    let templates = finder.templates().map_err(|e| anyhow::anyhow!("{e}"))?;
    let n = templates.len();
    eprintln!(
        "[*] Found {} certificate template{}",
        n,
        if n == 1 { "" } else { "s" }
    );
    if templates.is_empty() {
        anyhow::bail!(
            "LDAP connected but AD CS enumeration did not return templates (empty directory)"
        );
    }

    eprintln!("[*] Finding certificate authorities");
    let cas = finder.cas().map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!(
        "[*] Found {} certificate authorit{}",
        cas.len(),
        if cas.len() == 1 { "y" } else { "ies" }
    );

    let mut enabled = 0usize;
    let published = published_names(&cas);
    for ca in &cas {
        let id = text_one(ca, "objectGUID").unwrap_or_default();
        let names = text_all(ca, "certificateTemplates");
        for template in &templates {
            let tname = template_name(template);
            if names.iter().any(|n| n.eq_ignore_ascii_case(&tname)) {
                enabled += 1;
                let _ = id;
            }
        }
    }
    eprintln!(
        "[*] Found {} enabled certificate template{}",
        enabled,
        if enabled == 1 { "" } else { "s" }
    );

    eprintln!("[*] Finding issuance policies");
    let oids = finder.oids().map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!(
        "[*] Found {} issuance polic{}",
        oids.len(),
        if oids.len() == 1 { "y" } else { "ies" }
    );
    let linked = link_count(&templates, &oids);
    eprintln!(
        "[*] Found {} OID{} linked to {}",
        linked,
        if linked == 1 { "" } else { "s" },
        if linked == 1 { "a template" } else { "templates" }
    );

    let mut ca_entries = Map::new();
    for (i, ca) in cas.iter().enumerate() {
        let entry = finder.ca_entry(ca, &templates, &user_sids, opts);
        ca_entries.insert(i.to_string(), entry);
    }

    let mut template_entries = Map::new();
    for template in &templates {
        let raw = raw_template(template, &oids, &published);
        if opts.enabled && !raw.enabled {
            continue;
        }
        let assessment = assess_template(&raw, &user_sids);
        if opts.vulnerable && assessment.issues.is_empty() {
            continue;
        }
        let authorities = publishing_cas(template, &cas);
        let entry = finder.template_entry(template, &raw, &assessment, opts.hide_admins, &authorities);
        let idx = template_entries.len().to_string();
        template_entries.insert(idx, entry);
    }

    let mut oid_entries = Map::new();
    if opts.oids {
        for oid in &oids {
            let (raw, linked) = raw_oid(oid, &templates);
            let assessment = classify_oid(&raw, &user_sids);
            if opts.vulnerable && assessment.issues.is_empty() {
                continue;
            }
            let entry = finder.oid_entry(oid, &raw, &linked, &assessment, opts.hide_admins);
            let idx = oid_entries.len().to_string();
            oid_entries.insert(idx, entry);
        }
    }

    let mut output = Map::new();
    if ca_entries.is_empty() {
        output.insert(
            "Certificate Authorities".into(),
            Value::String("[!] Could not find any CAs".into()),
        );
    } else {
        output.insert("Certificate Authorities".into(), Value::Object(ca_entries));
    }
    if template_entries.is_empty() {
        output.insert(
            "Certificate Templates".into(),
            Value::String("[!] Could not find any certificate templates".into()),
        );
    } else {
        output.insert(
            "Certificate Templates".into(),
            Value::Object(template_entries),
        );
    }
    if opts.oids {
        if oid_entries.is_empty() {
            output.insert(
                "Issuance Policies".into(),
                Value::String("[!] Could not find any issuance policy".into()),
            );
        } else {
            output.insert("Issuance Policies".into(), Value::Object(oid_entries));
        }
    }
    Ok(Value::Object(output))
}

fn emit(opts: &FindOptions, report: &Value) -> Result<()> {
    let text = pretty(report);
    let not_specified = !opts.json && !opts.text && !opts.csv;
    let prefix = opts.output.clone().unwrap_or_else(|| {
        chrono::Utc::now().format("%Y%m%d%H%M%S").to_string()
    });
    if opts.text || not_specified {
        if opts.stdout {
            eprintln!("[*] Enumeration output:");
            println!("{text}");
        } else {
            let path = format!("{prefix}_Certipy.txt");
            std::fs::write(&path, text.as_bytes())?;
            eprintln!("[*] Wrote text output to '{path}'");
        }
    }
    if opts.json || not_specified {
        let path = format!("{prefix}_Certipy.json");
        std::fs::write(&path, serde_json::to_string_pretty(report)?)?;
        eprintln!("[*] Wrote JSON output to '{path}'");
    }
    if opts.csv {
        let path = format!("{prefix}_Templates_Certipy.csv");
        std::fs::write(&path, csv_templates(report))?;
        eprintln!("[*] Wrote templates CSV output to '{path}'");
    }
    Ok(())
}

struct Finder<'a> {
    session: &'a mut LdapSession,
    target: &'a Target,
    domain: String,
    names: HashMap<String, String>,
}

impl Finder<'_> {
    fn templates(&mut self) -> Result<Vec<LdapEntry>, Error> {
        let base = format!(
            "CN=Certificate Templates,CN=Public Key Services,CN=Services,{}",
            self.session.configuration_naming_context
        );
        self.session.search_at(
            &base,
            2,
            "(objectClass=pKICertificateTemplate)",
            &[
                "cn",
                "name",
                "displayName",
                "pKIExpirationPeriod",
                "pKIOverlapPeriod",
                "msPKI-Enrollment-Flag",
                "msPKI-Private-Key-Flag",
                "msPKI-Certificate-Name-Flag",
                "msPKI-Certificate-Policy",
                "msPKI-Minimal-Key-Size",
                "msPKI-RA-Signature",
                "msPKI-Template-Schema-Version",
                "msPKI-RA-Application-Policies",
                "pKIExtendedKeyUsage",
                "nTSecurityDescriptor",
                "objectGUID",
                "whenCreated",
                "whenChanged",
            ],
            true,
        )
    }

    fn cas(&mut self) -> Result<Vec<LdapEntry>, Error> {
        let base = format!(
            "CN=Enrollment Services,CN=Public Key Services,CN=Services,{}",
            self.session.configuration_naming_context
        );
        self.session.search_at(
            &base,
            2,
            "(objectClass=pKIEnrollmentService)",
            &[
                "cn",
                "name",
                "dNSHostName",
                "cACertificateDN",
                "cACertificate",
                "certificateTemplates",
                "objectGUID",
            ],
            false,
        )
    }

    fn oids(&mut self) -> Result<Vec<LdapEntry>, Error> {
        let base = format!(
            "CN=OID,CN=Public Key Services,CN=Services,{}",
            self.session.configuration_naming_context
        );
        self.session.search_at(
            &base,
            2,
            "(objectClass=msPKI-Enterprise-Oid)",
            &[
                "cn",
                "name",
                "displayName",
                "msDS-OIDToGroupLink",
                "msPKI-Cert-Template-OID",
                "nTSecurityDescriptor",
                "objectGUID",
            ],
            true,
        )
    }

    fn user_sids(&mut self, username: &str, sid: Option<&str>, dn: Option<&str>) -> Vec<String> {
        let mut sids = Vec::new();
        let user = self.session.search(
            &self.session.default_naming_context.clone(),
            &format!("(sAMAccountName={})", escape_filter(username)),
            &["objectSid", "distinguishedName", "primaryGroupID", "name"],
        );
        let user = user.ok().and_then(|e| {
            if e.len() == 1 {
                Some(e.into_iter().next().unwrap())
            } else if !username.ends_with('$') {
                self.session
                    .search(
                        &self.session.default_naming_context.clone(),
                        &format!("(sAMAccountName={}$)", escape_filter(username)),
                        &["objectSid", "distinguishedName", "primaryGroupID", "name"],
                    )
                    .ok()
                    .and_then(|e| e.into_iter().next())
            } else {
                None
            }
        });
        let mut user_dn = dn.map(|s| s.to_string());
        if let Some(user) = &user {
            if let Some(raw) = raw_one(user, "objectSid") {
                if let Ok((parsed, _)) = Sid::from_bytes(raw) {
                    push_sid(&mut sids, parsed.to_string());
                }
            }
            if user_dn.is_none() {
                user_dn = Some(user.dn.clone());
            }
        }
        if let Some(sid) = sid {
            push_sid(&mut sids, sid.to_string());
        }
        for well in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"] {
            push_sid(&mut sids, well.to_string());
        }
        let domain_sid = self.domain_sid();
        if let Some(ds) = &domain_sid {
            push_sid(&mut sids, format!("{ds}-513"));
            push_sid(&mut sids, format!("{ds}-515"));
            if let Some(user) = &user {
                if let Some(rid) = text_one(user, "primaryGroupID") {
                    push_sid(&mut sids, format!("{ds}-{rid}"));
                }
            }
        }
        if let Some(dn) = user_dn.clone() {
            if let Ok(entries) = self.session.search_at(
                &dn,
                0,
                "(objectClass=*)",
                &["tokenGroups"],
                false,
            ) {
                if let Some(entry) = entries.first() {
                    for raw in raw_all(entry, "tokenGroups") {
                        if let Ok((parsed, _)) = Sid::from_bytes(raw) {
                            push_sid(&mut sids, parsed.to_string());
                        }
                    }
                }
            }
            let filter = format!("(member:1.2.840.113556.1.4.1941:={})", escape_filter(&dn));
            if let Ok(groups) = self.session.search(
                &self.session.default_naming_context.clone(),
                &filter,
                &["objectSid"],
            ) {
                for group in groups {
                    if let Some(raw) = raw_one(&group, "objectSid") {
                        if let Ok((parsed, _)) = Sid::from_bytes(raw) {
                            push_sid(&mut sids, parsed.to_string());
                        }
                    }
                }
            }
        }
        let _ = user_dn;
        sids
    }

    fn domain_sid(&mut self) -> Option<String> {
        let base = self.session.default_naming_context.clone();
        let entries = self
            .session
            .search_at(&base, 0, "(objectClass=domain)", &["objectSid"], false)
            .ok()?;
        let raw = raw_one(entries.first()?, "objectSid")?;
        let (sid, _) = Sid::from_bytes(raw).ok()?;
        Some(sid.to_string())
    }

    fn lookup(&mut self, sid: &str) -> String {
        if let Some(name) = self.names.get(sid) {
            return name.clone();
        }
        let name = if let Some(well) = well_known_sid(sid) {
            format!("{}\\{well}", self.domain)
        } else if let Some(rid_name) = rid_name(sid) {
            format!("{}\\{rid_name}", self.domain)
        } else if let Some(found) = self.lookup_ldap(sid) {
            format!("{}\\{found}", self.domain)
        } else {
            sid.to_string()
        };
        self.names.insert(sid.to_string(), name.clone());
        name
    }

    fn lookup_ldap(&mut self, sid: &str) -> Option<String> {
        let filter = sid_filter(sid).ok()?;
        let base = self.session.default_naming_context.clone();
        let entries = self
            .session
            .search(&base, &filter, &["name", "sAMAccountName"])
            .ok()?;
        let entry = entries.first()?;
        text_one(entry, "name").or_else(|| text_one(entry, "sAMAccountName"))
    }

    fn template_entry(
        &mut self,
        template: &LdapEntry,
        raw: &RawTemplate,
        assessment: &crate::esc::Assessment,
        hide_admins: bool,
        certificate_authorities: &[String],
    ) -> Value {
        let attrs = interpret_template(raw, &[]);
        let mut map = Map::new();
        insert_str(&mut map, "Template Name", &raw.name);
        if let Some(display) = &raw.display_name {
            insert_str(&mut map, "Display Name", display);
        }
        if !certificate_authorities.is_empty() {
            map.insert(
                "Certificate Authorities".into(),
                string_list(certificate_authorities),
            );
        }
        map.insert("Enabled".into(), Value::Bool(raw.enabled));
        map.insert("Client Authentication".into(), Value::Bool(attrs.client_authentication));
        map.insert("Enrollment Agent".into(), Value::Bool(attrs.enrollment_agent));
        map.insert("Any Purpose".into(), Value::Bool(attrs.any_purpose));
        map.insert(
            "Enrollee Supplies Subject".into(),
            Value::Bool(attrs.enrollee_supplies_subject),
        );
        let name_flags = flag_names(raw.certificate_name_flag, CERT_NAME_FLAGS);
        if !name_flags.is_empty() {
            map.insert("Certificate Name Flag".into(), string_list(&name_flags));
        }
        let enroll_flags = flag_names(raw.enrollment_flag, ENROLLMENT_FLAGS);
        if !enroll_flags.is_empty() {
            map.insert("Enrollment Flag".into(), string_list(&enroll_flags));
        }
        let key_flags = flag_names(raw.private_key_flag, PRIVATE_KEY_FLAGS);
        if !key_flags.is_empty() {
            map.insert("Private Key Flag".into(), string_list(&key_flags));
        }
        if !raw.eku.is_empty() {
            let names: Vec<String> = raw.eku.iter().map(|e| oid_to_name(e)).collect();
            map.insert("Extended Key Usage".into(), string_list(&names));
        }
        map.insert(
            "Requires Manager Approval".into(),
            Value::Bool(attrs.requires_manager_approval),
        );
        map.insert(
            "Requires Key Archival".into(),
            Value::Bool(raw.private_key_flag & FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL != 0),
        );
        if !raw.application_policies.is_empty() {
            let names: Vec<String> = raw
                .application_policies
                .iter()
                .map(|p| oid_to_name(p))
                .collect();
            map.insert("RA Application Policies".into(), string_list(&names));
        }
        map.insert(
            "Authorized Signatures Required".into(),
            Value::from(raw.authorized_signatures_required),
        );
        map.insert("Schema Version".into(), Value::from(attrs.schema_version));
        if let Some(period) = filetime_text(raw_one(template, "pKIExpirationPeriod")) {
            insert_str(&mut map, "Validity Period", &period);
        }
        if let Some(period) = filetime_text(raw_one(template, "pKIOverlapPeriod")) {
            insert_str(&mut map, "Renewal Period", &period);
        }
        if let Some(key) = text_one(template, "msPKI-Minimal-Key-Size") {
            if let Ok(n) = key.parse::<u64>() {
                map.insert("Minimum RSA Key Length".into(), Value::from(n));
            }
        }
        if let Some(created) = text_one(template, "whenCreated") {
            insert_str(&mut map, "Template Created", &generalized_time(&created));
        }
        if let Some(changed) = text_one(template, "whenChanged") {
            insert_str(&mut map, "Template Last Modified", &generalized_time(&changed));
        }
        if !raw.certificate_policies.is_empty() {
            map.insert(
                "Issuance Policies".into(),
                string_list(&raw.certificate_policies),
            );
        }
        if !raw.issuance_policies_linked_groups.is_empty() {
            map.insert(
                "Linked Groups".into(),
                string_list(&raw.issuance_policies_linked_groups),
            );
        }
        if let Some(sd) = raw.security_descriptor.as_deref().and_then(|b| SecurityDescriptor::parse(b).ok()) {
            let perms = self.template_permissions(&sd, hide_admins);
            if let Some(obj) = perms.as_object() {
                if !obj.is_empty() {
                    map.insert("Permissions".into(), perms);
                }
            }
        }
        if !assessment.enrollable_sids.is_empty() {
            let names = self.names_of(&assessment.enrollable_sids);
            map.insert("[+] User Enrollable Principals".into(), string_list(&names));
        }
        if !assessment.acl_sids.is_empty() {
            let names = self.names_of(&assessment.acl_sids);
            map.insert("[+] User ACL Principals".into(), string_list(&names));
        }
        if !assessment.issues.is_empty() {
            let mut vulns = Map::new();
            for issue in &assessment.issues {
                vulns.insert(issue.id.clone(), Value::String(issue.detail.clone()));
            }
            map.insert("[!] Vulnerabilities".into(), Value::Object(vulns));
        }
        if !assessment.remarks.is_empty() {
            let mut remarks = Map::new();
            for (k, v) in &assessment.remarks {
                remarks.insert(k.clone(), Value::String(v.clone()));
            }
            map.insert("[*] Remarks".into(), Value::Object(remarks));
        }
        Value::Object(map)
    }

    fn names_of(&mut self, sids: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for sid in sids {
            let name = self.lookup(sid);
            if !out.iter().any(|n: &String| n == &name) {
                out.push(name);
            }
        }
        out
    }

    fn template_permissions(&mut self, sd: &SecurityDescriptor, hide_admins: bool) -> Value {
        let mut enrollment = Map::new();
        let mut enroll_rights = Vec::new();
        let mut all_extended = Vec::new();
        let mut full = Vec::new();
        let mut write_owner = Vec::new();
        let mut write_dacl = Vec::new();
        let mut write_property: Vec<(String, Vec<String>)> = Vec::new();
        for (sid, rights) in sd.rights_by_sid() {
            if hide_admins && is_admin_sid(&sid) {
                continue;
            }
            let name = self.lookup(&sid);
            let extended = rights.rights & AD_RIGHT_EXTENDED_RIGHT != 0;
            let has = |guid: &str| {
                rights
                    .extended_rights
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(guid))
            };
            if extended && has(EXTENDED_RIGHT_ENROLL) {
                push_unique(&mut enroll_rights, name.clone());
            }
            if extended && has(EXTENDED_RIGHT_ALL) {
                push_unique(&mut all_extended, name.clone());
            }
            if extended && rights.rights & AD_RIGHT_GENERIC_ALL == AD_RIGHT_GENERIC_ALL {
                push_unique(&mut full, name.clone());
            }
            if extended && rights.rights & AD_RIGHT_WRITE_OWNER == AD_RIGHT_WRITE_OWNER {
                push_unique(&mut write_owner, name.clone());
            }
            if extended && rights.rights & AD_RIGHT_WRITE_DACL == AD_RIGHT_WRITE_DACL {
                push_unique(&mut write_dacl, name.clone());
            }
            if rights.rights & AD_RIGHT_WRITE_PROPERTY == AD_RIGHT_WRITE_PROPERTY && extended {
                for guid in &rights.extended_rights {
                    let label = extended_right_name(guid);
                    if let Some((_, list)) = write_property.iter_mut().find(|(k, _)| k == &label) {
                        push_unique(list, name.clone());
                    } else {
                        write_property.push((label, vec![name.clone()]));
                    }
                }
            }
        }
        if !enroll_rights.is_empty() {
            enrollment.insert("Enrollment Rights".into(), string_list(&enroll_rights));
        }
        if !all_extended.is_empty() {
            enrollment.insert("All Extended Rights".into(), string_list(&all_extended));
        }
        let mut object = Map::new();
        let owner = sd.owner.to_string();
        if !hide_admins || !is_admin_sid(&owner) {
            object.insert("Owner".into(), Value::String(self.lookup(&owner)));
        }
        if !full.is_empty() {
            object.insert("Full Control Principals".into(), string_list(&full));
        }
        if !write_owner.is_empty() {
            object.insert("Write Owner Principals".into(), string_list(&write_owner));
        }
        if !write_dacl.is_empty() {
            object.insert("Write Dacl Principals".into(), string_list(&write_dacl));
        }
        for (label, list) in write_property {
            if !list.is_empty() {
                object.insert(format!("Write Property {label}"), string_list(&list));
            }
        }
        let mut perms = Map::new();
        if !enrollment.is_empty() {
            perms.insert("Enrollment Permissions".into(), Value::Object(enrollment));
        }
        if !object.is_empty() {
            perms.insert("Object Control Permissions".into(), Value::Object(object));
        }
        Value::Object(perms)
    }

    fn oid_entry(
        &mut self,
        oid: &LdapEntry,
        raw: &RawOid,
        linked_templates: &[String],
        assessment: &crate::esc::Assessment,
        hide_admins: bool,
    ) -> Value {
        let mut map = Map::new();
        let name = text_one(oid, "cn")
            .or_else(|| text_one(oid, "name"))
            .unwrap_or_else(|| raw.name.clone());
        insert_str(&mut map, "Issuance Policy Name", &name);
        if let Some(display) = text_one(oid, "displayName") {
            insert_str(&mut map, "Display Name", &display);
        }
        if !linked_templates.is_empty() {
            map.insert(
                "Certificate Template(s)".into(),
                string_list(linked_templates),
            );
        }
        if let Some(group) = &raw.linked_group {
            insert_str(&mut map, "Linked Group", group);
        }
        if let Some(sd) = raw
            .security_descriptor
            .as_deref()
            .and_then(|b| SecurityDescriptor::parse(b).ok())
        {
            let owner = sd.owner.to_string();
            if !hide_admins || !is_admin_sid(&owner) {
                let mut object = Map::new();
                object.insert("Owner".into(), Value::String(self.lookup(&owner)));
                let mut perms = Map::new();
                perms.insert("Object Control Permissions".into(), Value::Object(object));
                map.insert("Permissions".into(), Value::Object(perms));
            }
        }
        if !assessment.acl_sids.is_empty() {
            let names = self.names_of(&assessment.acl_sids);
            map.insert("[+] User ACL Principals".into(), string_list(&names));
        }
        if !assessment.issues.is_empty() {
            let mut vulns = Map::new();
            for issue in &assessment.issues {
                vulns.insert(issue.id.clone(), Value::String(issue.detail.clone()));
            }
            map.insert("[!] Vulnerabilities".into(), Value::Object(vulns));
        }
        Value::Object(map)
    }

    fn load_registry(&self, ca_name: &str, dns: &str) -> crate::error::Result<CaRegistry> {
        let host = resolve_host(dns, self.target.smb_port, self.target.dc_ip.as_deref())
            .map_err(Error::msg)?;
        let nt_hash = parse_nt_hash(self.target.hashes.as_deref())?;
        read_ca_configuration(
            &host,
            self.target.smb_port,
            self.target.timeout,
            &self.target.username,
            self.target.password.as_deref().unwrap_or(""),
            &self.target.domain,
            nt_hash.as_deref(),
            ca_name,
        )
    }

    fn web_enrollment(&self, dns: &str) -> Value {
        let http = probe_certsrv(
            dns,
            self.target.http_port,
            false,
            self.target.dc_ip.as_deref(),
            self.target.timeout,
        );
        let https = probe_certsrv(
            dns,
            self.target.https_port,
            true,
            self.target.dc_ip.as_deref(),
            self.target.timeout,
        );
        let channel_binding = if https {
            Some(self.channel_binding(dns))
        } else {
            None
        };
        web_flags(http, https, channel_binding)
    }

    fn channel_binding(&self, dns: &str) -> FlagState {
        if self.target.do_kerberos {
            eprintln!(
                "[!] Failed to check channel binding: Kerberos authentication is not implemented"
            );
            return FlagState::Unknown;
        }
        let host = match resolve_host(dns, self.target.https_port, self.target.dc_ip.as_deref()) {
            Ok(host) => host,
            Err(err) => {
                eprintln!("[!] Failed to check channel binding: {err}");
                return FlagState::Unknown;
            }
        };
        let without = match ntlm_https_status(&host, self.target, dns, false) {
            Ok(status) => status,
            Err(err) => {
                eprintln!("[!] Failed to check channel binding: {err}");
                return FlagState::Unknown;
            }
        };
        if without != 401 {
            return FlagState::Disabled;
        }
        match ntlm_https_status(&host, self.target, dns, true) {
            Ok(401) => {
                eprintln!(
                    "[!] Failed to check channel binding: Channel binding (EPA) produces the same response as without it"
                );
                FlagState::Unknown
            }
            Ok(_) => FlagState::Enabled,
            Err(err) => {
                eprintln!("[!] Failed to check channel binding: {err}");
                FlagState::Unknown
            }
        }
    }

    fn ca_permissions(&mut self, sd: &SecurityDescriptor, hide_admins: bool) -> Value {
        let mut perms = Map::new();
        let owner = sd.owner.to_string();
        if !hide_admins || !is_admin_sid(&owner) {
            perms.insert("Owner".into(), Value::String(self.lookup(&owner)));
        }
        const RIGHTS: &[(u32, &str)] = &[
            (1, "ManageCa"),
            (2, "ManageCertificates"),
            (4, "Auditor"),
            (8, "Operator"),
            (256, "Read"),
            (512, "Enroll"),
        ];
        let mut access = Map::new();
        for (bit, name) in RIGHTS {
            let mut principals = Vec::new();
            for (sid, rights) in sd.rights_by_sid() {
                if hide_admins && is_admin_sid(&sid) {
                    continue;
                }
                if rights.rights & bit == 0 {
                    continue;
                }
                let principal = self.lookup(&sid);
                if !principals.iter().any(|existing: &String| existing == &principal) {
                    principals.push(principal);
                }
            }
            if !principals.is_empty() {
                access.insert((*name).into(), string_list(&principals));
            }
        }
        if !access.is_empty() {
            perms.insert("Access Rights".into(), Value::Object(access));
        }
        Value::Object(perms)
    }

    fn ca_entry(
        &mut self,
        ca: &LdapEntry,
        _templates: &[LdapEntry],
        user_sids: &[String],
        opts: &FindOptions,
    ) -> Value {
        let name = text_one(ca, "name")
            .or_else(|| text_one(ca, "cn"))
            .unwrap_or_else(|| cn_from_dn(&ca.dn));
        let dns = text_one(ca, "dNSHostName").unwrap_or_default();
        let registry = if opts.dc_only || dns.is_empty() {
            None
        } else {
            eprintln!("[*] Retrieving CA configuration for '{name}' via RRP");
            match self.load_registry(&name, &dns) {
                Ok(cfg) => {
                    eprintln!("[*] Successfully retrieved CA configuration for '{name}'");
                    Some(cfg)
                }
                Err(err) => {
                    eprintln!("[!] Failed to get CA configuration for '{name}' via RRP: {err}");
                    None
                }
            }
        };
        let web = if opts.dc_only || dns.is_empty() {
            web_unknown()
        } else {
            eprintln!("[*] Checking web enrollment for CA '{name}' @ '{dns}'");
            self.web_enrollment(&dns)
        };
        let mut map = Map::new();
        insert_str(&mut map, "CA Name", &name);
        if !dns.is_empty() {
            insert_str(&mut map, "DNS Name", &dns);
        }
        if let Some(subject) = text_one(ca, "cACertificateDN") {
            insert_str(&mut map, "Certificate Subject", &subject);
        }
        if let Some(der) = raw_one(ca, "cACertificate") {
            if let Some((serial, start, end)) = cert_fields(der) {
                insert_str(&mut map, "Certificate Serial Number", &serial);
                insert_str(&mut map, "Certificate Validity Start", &start);
                insert_str(&mut map, "Certificate Validity End", &end);
            }
        }
        map.insert("Web Enrollment".into(), web);
        let (san, disposition, enforce, policy, disabled, security, agents) = match &registry {
            Some(cfg) => {
                let san = if cfg.edit_flags & 0x0004_0000 != 0 {
                    "Enabled"
                } else {
                    "Disabled"
                };
                let disposition = if cfg.request_disposition & 0x100 != 0 {
                    "Pending"
                } else {
                    "Issue"
                };
                let enforce = if cfg.interface_flags & 0x0000_0200 != 0 {
                    "Enabled"
                } else {
                    "Disabled"
                };
                (
                    san,
                    disposition,
                    enforce,
                    cfg.active_policy.clone(),
                    Some(cfg.disabled_extensions.clone()),
                    Some(cfg.security.clone()),
                    cfg.enrollment_agent.clone(),
                )
            }
            None => (
                "Unknown",
                "Unknown",
                "Unknown",
                "Unknown".into(),
                None,
                None,
                None,
            ),
        };
        insert_str(&mut map, "User Specified SAN", san);
        insert_str(&mut map, "Request Disposition", disposition);
        insert_str(&mut map, "Enforce Encryption for Requests", enforce);
        insert_str(&mut map, "Active Policy", &policy);
        if !opts.dc_only {
            if let Some(list) = &disabled {
                map.insert("Disabled Extensions".into(), string_list(list));
            } else {
                insert_str(&mut map, "Disabled Extensions", "Unknown");
            }
        }
        if let Some(restrictions) = agents {
            let mut out = Map::new();
            for restriction in restrictions {
                let agent = self.lookup(&restriction.agent);
                let targets = if restriction.targets.is_empty() {
                    vec!["<All>".to_string()]
                } else {
                    restriction
                        .targets
                        .iter()
                        .map(|sid| self.lookup(sid))
                        .collect::<Vec<_>>()
                };
                let mut item = Map::new();
                item.insert("Template".into(), Value::String(restriction.template));
                item.insert("Targets".into(), string_list(&targets));
                out.insert(agent, Value::Object(item));
            }
            map.insert("Enrollment Agent Restrictions".into(), Value::Object(out));
        }
        if let Some(bytes) = security.as_deref() {
            if let Ok(sd) = SecurityDescriptor::parse(bytes) {
                let perms = self.ca_permissions(&sd, opts.hide_admins);
                if perms.as_object().is_some_and(|obj| !obj.is_empty()) {
                    map.insert("Permissions".into(), perms);
                }
            }
        }
        let raw_ca = RawCa {
            name: name.clone(),
            user_specified_san: FlagState::parse(san),
            request_disposition: disposition.into(),
            web_enrollment: web_state(&map),
            enforce_encrypt_icertrequest: FlagState::parse(enforce),
            disabled_extensions: disabled.unwrap_or_default(),
            security_descriptor: security,
            active_policy: Some(policy),
        };
        let assessment = crate::esc::classify_ca(&raw_ca, user_sids);
        if !assessment.enrollable_sids.is_empty() {
            let names = self.names_of(&assessment.enrollable_sids);
            map.insert("[+] User Enrollable Principals".into(), string_list(&names));
        }
        if !assessment.acl_sids.is_empty() {
            let names = self.names_of(&assessment.acl_sids);
            map.insert("[+] User ACL Principals".into(), string_list(&names));
        }
        if !assessment.issues.is_empty() {
            let mut vulns = Map::new();
            for issue in &assessment.issues {
                vulns.insert(issue.id.clone(), Value::String(issue.detail.clone()));
            }
            map.insert("[!] Vulnerabilities".into(), Value::Object(vulns));
        }
        if !assessment.remarks.is_empty() {
            let mut remarks = Map::new();
            for (key, value) in &assessment.remarks {
                remarks.insert(key.clone(), Value::String(value.clone()));
            }
            map.insert("[*] Remarks".into(), Value::Object(remarks));
        }
        Value::Object(map)
    }
}

fn web_state(map: &Map<String, Value>) -> Option<WebEnrollment> {
    let web = map.get("Web Enrollment")?.as_object()?;
    let https = web.get("HTTPS")?.as_object()?;
    Some(WebEnrollment {
        http: flag_from_enabled(web.get("HTTP")?),
        https: flag_from_enabled(web.get("HTTPS")?),
        channel_binding: match https.get("Channel Binding (EPA)") {
            Some(Value::Bool(true)) => FlagState::Enabled,
            Some(Value::Bool(false)) => FlagState::Disabled,
            Some(Value::String(text)) => FlagState::parse(text),
            _ => FlagState::Unknown,
        },
    })
}

fn flag_from_enabled(v: &Value) -> FlagState {
    match v.get("Enabled") {
        Some(Value::Bool(true)) => FlagState::Enabled,
        Some(Value::Bool(false)) => FlagState::Disabled,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("enabled") => FlagState::Enabled,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("disabled") => FlagState::Disabled,
        _ => FlagState::Unknown,
    }
}

fn web_unknown() -> Value {
    let mut http = Map::new();
    http.insert("Enabled".into(), Value::String("Unknown".into()));
    let mut https = Map::new();
    https.insert("Enabled".into(), Value::String("Unknown".into()));
    let mut web = Map::new();
    web.insert("HTTP".into(), Value::Object(http));
    web.insert("HTTPS".into(), Value::Object(https));
    Value::Object(web)
}

fn web_flags(http_on: bool, https_on: bool, channel_binding: Option<FlagState>) -> Value {
    let mut http = Map::new();
    http.insert("Enabled".into(), Value::Bool(http_on));
    let mut https = Map::new();
    https.insert("Enabled".into(), Value::Bool(https_on));
    if https_on {
        if let Some(state) = channel_binding {
            let value = match state {
                FlagState::Enabled => Value::Bool(true),
                FlagState::Disabled => Value::Bool(false),
                FlagState::Unknown => Value::String("Unknown".into()),
            };
            https.insert("Channel Binding (EPA)".into(), value);
        }
    }
    let mut web = Map::new();
    web.insert("HTTP".into(), Value::Object(http));
    web.insert("HTTPS".into(), Value::Object(https));
    Value::Object(web)
}

fn probe_certsrv(
    host: &str,
    port: u16,
    https: bool,
    fallback_ip: Option<&str>,
    timeout: Duration,
) -> bool {
    let connect_host = match resolve_host(host, port, fallback_ip) {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("[!] Error checking web enrollment: could not resolve {host}");
            return false;
        }
    };
    match http_status(&connect_host, port, https, host, timeout) {
        Ok(401) => true,
        Ok(_) => false,
        Err(e) => {
            eprintln!("[!] Error checking web enrollment: {e}");
            false
        }
    }
}

fn resolve_host(name: &str, port: u16, fallback: Option<&str>) -> Result<String, String> {
    if let Ok(mut addrs) = (name, port).to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            return Ok(addr.ip().to_string());
        }
    }
    if let Some(ip) = fallback {
        return Ok(ip.to_string());
    }
    Err(format!("could not resolve {name}"))
}

fn http_status(host: &str, port: u16, https: bool, sni: &str, timeout: Duration) -> Result<u16, String> {
    let addr = format!("{host}:{port}");
    let mut addrs = addr
        .to_socket_addrs()
        .map_err(|e| e.to_string())?;
    let sock = addrs.next().ok_or_else(|| format!("could not resolve {host}"))?;
    let tcp = TcpStream::connect_timeout(&sock, timeout).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            "timed out".to_string()
        } else {
            e.to_string()
        }
    })?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let req = format!(
        "GET /certsrv/ HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Certipy\r\nConnection: close\r\n\r\n"
    );
    if https {
        let mut ctx = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
            .map_err(|e| e.to_string())?;
        ctx.set_verify(openssl::ssl::SslVerifyMode::NONE);
        let ssl = openssl::ssl::Ssl::new(ctx.build().as_ref()).map_err(|e| e.to_string())?;
        let mut stream = openssl::ssl::SslStream::new(ssl, tcp).map_err(|e| e.to_string())?;
        stream.connect().map_err(|e| e.to_string())?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        read_status(&mut stream)
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        read_status(&mut stream)
    }
}

fn read_status(stream: &mut impl Read) -> Result<u16, String> {
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).map_err(io_text)?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "unexpected HTTP response".to_string())?;
    Ok(code)
}

struct HttpMsg {
    status: u16,
    headers: Vec<(String, String)>,
}

fn ntlm_https_status(ip: &str, target: &Target, sni: &str, use_cbt: bool) -> Result<u16, String> {
    let mut stream = tls_connect(ip, target.https_port, sni, target.timeout)?;
    let first = http_exchange(&mut stream, sni, None)?;
    if first.status != 401 {
        return Ok(first.status);
    }
    if header_value(&first.headers, "www-authenticate").is_none() {
        return Err("No authentication challenge returned from server".into());
    }
    let type1 = ntlm::negotiate(false);
    let type1_header = format!(
        "NTLM {}",
        base64::engine::general_purpose::STANDARD.encode(&type1.message)
    );
    let second = http_exchange(&mut stream, sni, Some(&type1_header))?;
    let www = header_value(&second.headers, "www-authenticate")
        .ok_or_else(|| "No authentication challenge returned from server".to_string())?;
    let token = ntlm_token(&www)?;
    let raw = token
        .windows(8)
        .position(|window| window == b"NTLMSSP\0")
        .map(|pos| token[pos..].to_vec())
        .ok_or_else(|| "Server did not return a valid NTLM challenge".to_string())?;
    let challenge = ntlm::parse_challenge(&raw).map_err(|err| err.to_string())?;
    let cbt = if use_cbt {
        let cert = stream
            .ssl()
            .peer_certificate()
            .ok_or_else(|| "no peer certificate".to_string())?;
        let der = cert.to_der().map_err(|err| err.to_string())?;
        Some(tls_server_endpoint(&der).map_err(|err| err.to_string())?)
    } else {
        None
    };
    let nt_hash = parse_nt_hash(target.hashes.as_deref()).map_err(|err| err.to_string())?;
    let binding = cbt.as_ref().map(|token| token.as_slice());
    let auth = ntlm::authenticate(
        &type1.message,
        type1.flags,
        &challenge,
        &target.username,
        target.password.as_deref().unwrap_or(""),
        &target.domain,
        nt_hash.as_deref(),
        binding,
        "HTTP",
    )
    .map_err(|err| err.to_string())?;
    let type3_header = format!(
        "NTLM {}",
        base64::engine::general_purpose::STANDARD.encode(&auth.message)
    );
    let third = http_exchange(&mut stream, sni, Some(&type3_header))?;
    Ok(third.status)
}

fn tls_connect(
    ip: &str,
    port: u16,
    sni: &str,
    timeout: Duration,
) -> Result<openssl::ssl::SslStream<TcpStream>, String> {
    let addr = format!("{ip}:{port}");
    let mut addrs = addr.to_socket_addrs().map_err(|err| err.to_string())?;
    let sock = addrs
        .next()
        .ok_or_else(|| format!("could not resolve {ip}"))?;
    let tcp = TcpStream::connect_timeout(&sock, timeout).map_err(io_text)?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let mut ctx = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
        .map_err(|err| err.to_string())?;
    ctx.set_verify(openssl::ssl::SslVerifyMode::NONE);
    let mut ssl = openssl::ssl::Ssl::new(ctx.build().as_ref()).map_err(|err| err.to_string())?;
    ssl.set_hostname(sni).ok();
    let mut stream = openssl::ssl::SslStream::new(ssl, tcp).map_err(|err| err.to_string())?;
    stream.connect().map_err(|err| err.to_string())?;
    Ok(stream)
}

fn http_exchange(
    stream: &mut openssl::ssl::SslStream<TcpStream>,
    sni: &str,
    authorization: Option<&str>,
) -> Result<HttpMsg, String> {
    let mut req = format!(
        "GET /certsrv/ HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Certipy\r\nConnection: Keep-Alive\r\n"
    );
    if let Some(authorization) = authorization {
        req.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(io_text)?;
    read_http(stream)
}

fn read_http(stream: &mut impl Read) -> Result<HttpMsg, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).map_err(io_text)?;
        if n == 0 {
            return Err("unexpected HTTP response".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP header too large".into());
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut body = buf[header_end + 4..].to_vec();
    let status = header_text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "unexpected HTTP response".to_string())?;
    let mut headers = Vec::new();
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    if let Some(len) = header_value(&headers, "content-length").and_then(|value| value.parse().ok()) {
        while body.len() < len {
            let n = stream.read(&mut tmp).map_err(io_text)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    }
    Ok(HttpMsg { status, headers })
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    let mut values = Vec::new();
    for (key, value) in headers {
        if key.eq_ignore_ascii_case(name) {
            values.push(value.clone());
        }
    }
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

fn ntlm_token(header: &str) -> Result<Vec<u8>, String> {
    for part in header.split(',') {
        let part = part.trim();
        let Some(rest) = part
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("NTLM"))
            .map(|_| part[4..].trim())
        else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        return base64::engine::general_purpose::STANDARD
            .decode(rest)
            .map_err(|err| format!("Failed to decode server challenge: {err}"));
    }
    Err("Server did not return a valid NTLM challenge".into())
}

fn io_text(err: std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::TimedOut || err.kind() == std::io::ErrorKind::WouldBlock {
        "timed out".into()
    } else {
        err.to_string()
    }
}

fn raw_template(template: &LdapEntry, oids: &[LdapEntry], published: &[String]) -> RawTemplate {
    let (display, ldap_name) = template_keys(template);
    let enabled = published.iter().any(|p| {
        p.eq_ignore_ascii_case(&ldap_name) || p.eq_ignore_ascii_case(&display)
    });
    let policies = text_all(template, "msPKI-Certificate-Policy");
    let mut linked = Vec::new();
    for oid in oids {
        let value = text_one(oid, "msPKI-Cert-Template-OID").unwrap_or_default();
        if policies.iter().any(|p| p == &value) {
            if let Some(group) = text_one(oid, "msDS-OIDToGroupLink") {
                linked.push(group);
            }
        }
    }
    RawTemplate {
        name: display,
        display_name: text_one(template, "displayName"),
        enabled,
        eku: text_all(template, "pKIExtendedKeyUsage"),
        application_policies: text_all(template, "msPKI-RA-Application-Policies"),
        certificate_name_flag: int_attr(template, "msPKI-Certificate-Name-Flag"),
        enrollment_flag: int_attr(template, "msPKI-Enrollment-Flag"),
        private_key_flag: int_attr(template, "msPKI-Private-Key-Flag"),
        authorized_signatures_required: int_attr(template, "msPKI-RA-Signature"),
        schema_version: {
            let v = int_attr(template, "msPKI-Template-Schema-Version");
            if v == 0 { 1 } else { v }
        },
        certificate_policies: policies,
        issuance_policies_linked_groups: linked,
        security_descriptor: raw_one(template, "nTSecurityDescriptor").map(|b| b.to_vec()),
    }
}

fn published_names(cas: &[LdapEntry]) -> Vec<String> {
    let mut out = Vec::new();
    for ca in cas {
        for name in text_all(ca, "certificateTemplates") {
            if !out.iter().any(|n: &String| n.eq_ignore_ascii_case(&name)) {
                out.push(name);
            }
        }
    }
    out
}

fn link_count(templates: &[LdapEntry], oids: &[LdapEntry]) -> usize {
    let mut n = 0;
    for template in templates {
        let policies = text_all(template, "msPKI-Certificate-Policy");
        for oid in oids {
            let value = text_one(oid, "msPKI-Cert-Template-OID").unwrap_or_default();
            if policies.iter().any(|p| p == &value) {
                n += 1;
            }
        }
    }
    n
}

fn template_keys(template: &LdapEntry) -> (String, String) {
    let display = text_one(template, "cn")
        .or_else(|| text_one(template, "name"))
        .unwrap_or_else(|| cn_from_dn(&template.dn));
    let ldap_name = text_one(template, "name").unwrap_or_else(|| display.clone());
    (display, ldap_name)
}

fn template_name(template: &LdapEntry) -> String {
    template_keys(template).1
}

fn publishing_cas(template: &LdapEntry, cas: &[LdapEntry]) -> Vec<String> {
    let (display, ldap_name) = template_keys(template);
    let mut out = Vec::new();
    for ca in cas {
        let listed = text_all(ca, "certificateTemplates");
        let publishes = listed.iter().any(|n| {
            n.eq_ignore_ascii_case(&ldap_name) || n.eq_ignore_ascii_case(&display)
        });
        if publishes {
            let ca_name = text_one(ca, "name")
                .or_else(|| text_one(ca, "cn"))
                .unwrap_or_else(|| cn_from_dn(&ca.dn));
            push_unique(&mut out, ca_name);
        }
    }
    out
}

fn raw_oid(oid: &LdapEntry, templates: &[LdapEntry]) -> (RawOid, Vec<String>) {
    let name = text_one(oid, "cn")
        .or_else(|| text_one(oid, "name"))
        .unwrap_or_else(|| cn_from_dn(&oid.dn));
    let oid_value = text_one(oid, "msPKI-Cert-Template-OID").unwrap_or_default();
    let mut linked = Vec::new();
    for template in templates {
        let policies = text_all(template, "msPKI-Certificate-Policy");
        if !oid_value.is_empty() && policies.iter().any(|p| p == &oid_value) {
            linked.push(template_keys(template).0);
        }
    }
    let raw = RawOid {
        name,
        oid: oid_value,
        linked_group: text_one(oid, "msDS-OIDToGroupLink"),
        security_descriptor: raw_one(oid, "nTSecurityDescriptor").map(|b| b.to_vec()),
    };
    (raw, linked)
}

fn cn_from_dn(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|p| p.split_once('='))
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| dn.to_string())
}

fn text_one(entry: &LdapEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first().cloned())
        .filter(|s| !s.is_empty() && !s.contains('\u{fffd}'))
}

fn text_all(entry: &LdapEntry, name: &str) -> Vec<String> {
    entry
        .attrs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| {
            v.iter()
                .filter(|s| !s.is_empty() && !s.contains('\u{fffd}'))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn raw_one<'a>(entry: &'a LdapEntry, name: &str) -> Option<&'a [u8]> {
    entry
        .raw
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first().map(|b| b.as_slice()))
}

fn raw_all<'a>(entry: &'a LdapEntry, name: &str) -> Vec<&'a [u8]> {
    entry
        .raw
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.iter().map(|b| b.as_slice()).collect())
        .unwrap_or_default()
}

fn int_attr(entry: &LdapEntry, name: &str) -> u32 {
    if let Some(text) = text_one(entry, name) {
        if let Ok(n) = text.parse::<u32>() {
            return n;
        }
        if let Ok(n) = text.parse::<i32>() {
            return n as u32;
        }
    }
    if let Some(raw) = raw_one(entry, name) {
        if raw.len() <= 4 && !raw.is_empty() {
            let mut n = 0u32;
            for b in raw {
                n = (n << 8) | *b as u32;
            }
            return n;
        }
    }
    0
}

fn sid_filter(sid: &str) -> Result<String, Error> {
    let parsed = Sid::parse(sid)?;
    let mut filter = String::from("(objectSid=");
    for b in parsed.to_bytes() {
        filter.push_str(&format!("\\{b:02x}"));
    }
    filter.push(')');
    Ok(filter)
}

fn push_sid(sids: &mut Vec<String>, sid: String) {
    if !sids.iter().any(|s| s == &sid) {
        sids.push(sid);
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|v| v == &value) {
        list.push(value);
    }
}

fn well_known_sid(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-9" => "Enterprise Domain Controllers",
        "S-1-5-18" => "Local System",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-548" => "Account Operators",
        "S-1-5-32-549" => "Server Operators",
        "S-1-5-32-550" => "Print Operators",
        "S-1-5-32-551" => "Backup Operators",
        _ => return None,
    })
}

fn rid_name(sid: &str) -> Option<&'static str> {
    let rid: u32 = sid.rsplit('-').next()?.parse().ok()?;
    if !sid.contains("-21-") {
        return None;
    }
    Some(match rid {
        498 => "Enterprise Read-only Domain Controllers",
        500 => "Administrator",
        512 => "Domain Admins",
        513 => "Domain Users",
        515 => "Domain Computers",
        516 => "Domain Controllers",
        517 => "Cert Publishers",
        518 => "Schema Admins",
        519 => "Enterprise Admins",
        521 => "Read-only Domain Controllers",
        553 => "RAS and IAS Servers",
        _ => return None,
    })
}

fn extended_right_name(guid: &str) -> String {
    if guid.eq_ignore_ascii_case(EXTENDED_RIGHT_ENROLL) {
        "Enroll".into()
    } else if guid.eq_ignore_ascii_case(EXTENDED_RIGHT_AUTOENROLL) {
        "AutoEnroll".into()
    } else if guid.eq_ignore_ascii_case(EXTENDED_RIGHT_ALL) {
        "All-Extended-Rights".into()
    } else {
        guid.to_string()
    }
}

const CERT_NAME_FLAGS: &[(&str, u32)] = &[
    ("EnrolleeSuppliesSubject", 0x0000_0001),
    ("AddEmail", 0x0000_0002),
    ("AddObjGuid", 0x0000_0004),
    ("OldCertSuppliesSubjectAndAltName", 0x0000_0008),
    ("AddDirectoryPath", 0x0000_0100),
    ("EnrolleeSuppliesSubjectAltName", 0x0001_0000),
    ("SubjectAltRequireDomainDns", 0x0040_0000),
    ("SubjectAltRequireSpn", 0x0080_0000),
    ("SubjectAltRequireDirectoryGuid", 0x0100_0000),
    ("SubjectAltRequireUpn", 0x0200_0000),
    ("SubjectAltRequireEmail", 0x0400_0000),
    ("SubjectAltRequireDns", 0x0800_0000),
    ("SubjectRequireDnsAsCn", 0x1000_0000),
    ("SubjectRequireEmail", 0x2000_0000),
    ("SubjectRequireCommonName", 0x4000_0000),
    ("SubjectRequireDirectoryPath", 0x8000_0000),
];

const ENROLLMENT_FLAGS: &[(&str, u32)] = &[
    ("IncludeSymmetricAlgorithms", 0x0000_0001),
    ("PendAllRequests", FLAG_PEND_ALL_REQUESTS),
    ("PublishToKraContainer", 0x0000_0004),
    ("PublishToDs", 0x0000_0008),
    ("AutoEnrollmentCheckUserDsCertificate", 0x0000_0010),
    ("AutoEnrollment", 0x0000_0020),
    ("PreviousApprovalValidateReenrollment", 0x0000_0040),
    ("UserInteractionRequired", 0x0000_0100),
    ("AddTemplateName", 0x0000_0200),
    ("RemoveInvalidCertificateFromPersonalStore", 0x0000_0400),
    ("AllowEnrollOnBehalfOf", 0x0000_0800),
    ("AddOcspNocheck", 0x0000_1000),
    ("EnableKeyReuseOnNtTokenKeysetStorageFull", 0x0000_2000),
    ("Norevocationinfoinissuedcerts", 0x0000_4000),
    ("IncludeBasicConstraintsForEeCerts", 0x0000_8000),
    ("AllowPreviousApprovalKeybasedrenewalValidateReenrollment", 0x0001_0000),
    ("IssuancePoliciesFromRequest", 0x0002_0000),
    ("SkipAutoRenewal", 0x0004_0000),
    ("NoSecurityExtension", FLAG_NO_SECURITY_EXTENSION),
];

const PRIVATE_KEY_FLAGS: &[(&str, u32)] = &[
    ("RequirePrivateKeyArchival", FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL),
    ("ExportableKey", 0x0000_0010),
    ("StrongKeyProtectionRequired", 0x0000_0020),
    ("RequireAlternateSignatureAlgorithm", 0x0000_0040),
    ("RequireSameKeyRenewal", 0x0000_0080),
    ("UseLegacyProvider", 0x0000_0100),
    ("EkTrustOnUse", 0x0000_0200),
    ("EkValidateCert", 0x0000_0400),
    ("EkValidateKey", 0x0000_0800),
    ("AttestPreferred", 0x0000_1000),
    ("AttestRequired", 0x0000_2000),
    ("AttestationWithoutPolicy", 0x0000_4000),
    ("HelloLogonKey", 0x0020_0000),
];

fn flag_names(value: u32, flags: &[(&str, u32)]) -> Vec<String> {
    if value == 0 {
        return Vec::new();
    }
    flags
        .iter()
        .filter(|(_, bit)| *bit != 0 && value & *bit != 0)
        .map(|(name, _)| (*name).to_string())
        .collect()
}

fn filetime_text(bytes: Option<&[u8]>) -> Option<String> {
    let bytes = bytes?;
    if bytes.len() < 8 {
        return None;
    }
    let ticks = i64::from_le_bytes(bytes[..8].try_into().ok()?);
    let seconds = (-ticks) / 10_000_000;
    if seconds <= 0 {
        return None;
    }
    Some(span_to_str(seconds))
}

fn span_to_str(span: i64) -> String {
    const UNITS: &[(i64, &str, &str)] = &[
        (31_536_000, "year", "years"),
        (2_592_000, "month", "months"),
        (604_800, "week", "weeks"),
        (86_400, "day", "days"),
        (3_600, "hour", "hours"),
    ];
    for (size, one, many) in UNITS {
        if span % size == 0 && span / size >= 1 {
            let n = span / size;
            return format!("{n} {}", if n == 1 { one } else { many });
        }
    }
    format!("{span} seconds")
}

fn generalized_time(raw: &str) -> String {
    let digits: String = raw.chars().take(14).filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 14 {
        return raw.to_string();
    }
    format!(
        "{}-{}-{}T{}:{}:{}+00:00",
        &digits[0..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    )
}

fn cert_fields(der: &[u8]) -> Option<(String, String, String)> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let serial = cert
        .raw_serial()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>()
        .trim_start_matches('0')
        .to_string();
    let serial = if serial.is_empty() { "0".into() } else { serial };
    let start = cert_time(cert.validity().not_before.to_datetime());
    let end = cert_time(cert.validity().not_after.to_datetime());
    Some((serial, start, end))
}

fn cert_time(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}+00:00",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn insert_str(map: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        map.insert(key.into(), Value::String(value.to_string()));
    }
}

fn string_list(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::String).collect())
}

pub fn pretty(value: &Value) -> String {
    let mut out = String::new();
    if let Value::Object(map) = value {
        for (k, v) in map {
            pretty_kv(k, v, 0, &mut out);
        }
    }
    out
}

fn pretty_kv(key: &str, value: &Value, indent: usize, out: &mut String) {
    let indent_str = "  ".repeat(indent);
    let key_str = format!("{indent_str}{key}");
    match value {
        Value::Object(map) => {
            out.push_str(&key_str);
            out.push('\n');
            for (k, v) in map {
                pretty_kv(k, v, indent + 1, out);
            }
        }
        Value::Array(items) if items.is_empty() => {
            out.push_str(&format!("{key_str:<40}"));
            out.push_str(":\n");
        }
        Value::Array(items) if items.iter().all(|i| i.is_object()) => {
            out.push_str(&key_str);
            out.push('\n');
            for item in items {
                if let Value::Object(map) = item {
                    for (k, v) in map {
                        pretty_kv(k, v, indent + 1, out);
                    }
                }
            }
        }
        Value::Array(items) => {
            let strs: Vec<String> = items.iter().map(scalar).collect();
            out.push_str(&format!("{key_str:<40}"));
            out.push_str(": ");
            if let Some(first) = strs.first() {
                out.push_str(first);
            }
            out.push('\n');
            for extra in strs.iter().skip(1) {
                out.push_str(&" ".repeat(42));
                out.push_str(extra);
                out.push('\n');
            }
        }
        Value::Null => {}
        other => {
            out.push_str(&format!("{key_str:<40}"));
            out.push_str(": ");
            out.push_str(&scalar(other));
            out.push('\n');
        }
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn csv_templates(report: &Value) -> String {
    let mut out = String::from("Template Name;Enabled;Vulnerabilities\n");
    let Some(templates) = report.get("Certificate Templates").and_then(|v| v.as_object()) else {
        return out;
    };
    for entry in templates.values() {
        let name = entry.get("Template Name").and_then(|v| v.as_str()).unwrap_or("");
        let enabled = entry.get("Enabled").map(scalar).unwrap_or_default();
        let vulns = entry
            .get("[!] Vulnerabilities")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .map(|(k, v)| format!("{k}: {}", scalar(v)))
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .unwrap_or_default();
        out.push_str(&format!("\"{name}\";\"{enabled}\";\"{vulns}\"\n"));
    }
    out
}

// Silence unused constant warnings for flags that are part of the name list only.
const _: u32 = FLAG_ENROLLEE_SUPPLIES_SUBJECT;
