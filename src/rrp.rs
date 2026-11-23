//! Read-only Remote Registry queries for one CA's CertSvc configuration.
//!
//! The pipe is opened with SMB, then OpenLocalMachine / BaseRegOpenKey /
//! BaseRegQueryValue / BaseRegCloseKey. A pipe that is not running yet is
//! retried three times.

use crate::dcerpc::RpcPipe;
use crate::error::{Error, Result};
use crate::ndr::{
    encode_close_key, encode_open_key, encode_open_local_machine, encode_query_value,
    parse_open_response, parse_query_response,
};
use crate::security::SecurityDescriptor;
use crate::smb::SmbClient;
use std::thread;
use std::time::Duration;

const OP_OPEN_LOCAL_MACHINE: u16 = 2;
const OP_CLOSE_KEY: u16 = 5;
const OP_OPEN_KEY: u16 = 15;
const OP_QUERY_VALUE: u16 = 17;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;

const QUERY_LEN: u32 = 4096;

#[derive(Debug, Clone)]
pub struct RegValue {
    pub kind: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EnrollmentRestriction {
    pub agent: String,
    pub targets: Vec<String>,
    pub template: String,
}

#[derive(Debug, Clone)]
pub struct CaRegistry {
    pub active_policy: String,
    pub edit_flags: u32,
    pub request_disposition: u32,
    pub disabled_extensions: Vec<String>,
    pub interface_flags: u32,
    pub security: Vec<u8>,
    pub enrollment_agent: Option<Vec<EnrollmentRestriction>>,
}

pub fn read_ca_configuration(
    host: &str,
    port: u16,
    timeout: Duration,
    user: &str,
    password: &str,
    domain: &str,
    nt_hash: Option<&[u8]>,
    ca_name: &str,
) -> Result<CaRegistry> {
    let mut last = None;
    for attempt in 0..3 {
        match read_once(host, port, timeout, user, password, domain, nt_hash, ca_name) {
            Ok(value) => return Ok(value),
            Err(err) => {
                let text = err.to_string();
                let pipe_down = text.contains("0xC00000AC") || text.contains("STATUS_PIPE_NOT_AVAILABLE");
                if pipe_down && attempt < 2 {
                    thread::sleep(Duration::from_secs(1));
                    last = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last.unwrap_or_else(|| Error::msg("failed to connect to remote registry")))
}

fn read_once(
    host: &str,
    port: u16,
    timeout: Duration,
    user: &str,
    password: &str,
    domain: &str,
    nt_hash: Option<&[u8]>,
    ca_name: &str,
) -> Result<CaRegistry> {
    let mut smb = SmbClient::connect(host, port, timeout, user, password, domain, nt_hash)?;
    smb.open_pipe(r"\winreg")?;
    let mut rpc = RpcPipe::bind(&mut smb)?;

    let hklm = call_open(&mut rpc, OP_OPEN_LOCAL_MACHINE, &encode_open_local_machine())?;
    let policy_modules = format!(
        "SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\{ca_name}\\PolicyModules"
    );
    let policy_key = open_key(&mut rpc, &hklm, &policy_modules)?;
    let active = query_string(&mut rpc, &policy_key, "Active")?.unwrap_or_else(|| {
        "CertificateAuthority_MicrosoftDefault.Policy".to_string()
    });
    let active = active.trim_matches('\u{0}').to_string();
    let active = if active.is_empty() {
        "CertificateAuthority_MicrosoftDefault.Policy".to_string()
    } else {
        active
    };
    close_key(&mut rpc, &policy_key);

    let policy_path = format!(
        "SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\{ca_name}\\PolicyModules\\{active}"
    );
    let module_key = open_key(&mut rpc, &hklm, &policy_path)?;
    let edit_flags = query_dword(&mut rpc, &module_key, "EditFlags")?.unwrap_or(0);
    let request_disposition = query_dword(&mut rpc, &module_key, "RequestDisposition")?.unwrap_or(0);
    let disabled_extensions = query_multi(&mut rpc, &module_key, "DisableExtensionList")?.unwrap_or_default();
    close_key(&mut rpc, &module_key);

    let config_path = format!("SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\{ca_name}");
    let config_key = open_key(&mut rpc, &hklm, &config_path)?;
    let interface_flags = query_dword(&mut rpc, &config_key, "InterfaceFlags")?.unwrap_or(0);
    let security = match query_optional(&mut rpc, &config_key, "Security")? {
        Some(value) if value.kind == REG_BINARY => value.data,
        Some(value) => {
            return Err(Error::msg(format!(
                "expected a binary security descriptor, got type {}",
                value.kind
            )))
        }
        None => return Err(Error::msg("CA security descriptor was not found")),
    };
    let enrollment_agent = match query_optional(&mut rpc, &config_key, "EnrollmentAgentRights") {
        Ok(Some(value)) if value.kind == REG_BINARY && !value.data.is_empty() => {
            Some(parse_enrollment_agent_rights(&value.data))
        }
        _ => None,
    };
    close_key(&mut rpc, &config_key);
    close_key(&mut rpc, &hklm);

    Ok(CaRegistry {
        active_policy: active,
        edit_flags,
        request_disposition,
        disabled_extensions,
        interface_flags,
        security,
        enrollment_agent,
    })
}

fn call_open(rpc: &mut RpcPipe<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
    let response = rpc.request(opnum, stub)?;
    let (key, error) = parse_open_response(&response)?;
    if error != 0 {
        return Err(Error::msg(format!("remote registry open failed: {error}")));
    }
    Ok(key)
}

fn open_key(rpc: &mut RpcPipe<'_>, parent: &[u8], path: &str) -> Result<Vec<u8>> {
    call_open(rpc, OP_OPEN_KEY, &encode_open_key(parent, path))
}

fn close_key(rpc: &mut RpcPipe<'_>, key: &[u8]) {
    let _ = rpc.request(OP_CLOSE_KEY, &encode_close_key(key));
}

fn query_optional(rpc: &mut RpcPipe<'_>, key: &[u8], name: &str) -> Result<Option<RegValue>> {
    let mut size = QUERY_LEN;
    for _ in 0..2 {
        let response = rpc.request(OP_QUERY_VALUE, &encode_query_value(key, name, size))?;
        let parsed = parse_query_response(&response)?;
        if parsed.error == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if parsed.error == ERROR_MORE_DATA {
            size = parsed.cb_data.max(parsed.cb_len).max(size.saturating_add(1024));
            continue;
        }
        if parsed.error != 0 {
            return Err(Error::msg(format!(
                "remote registry query '{name}' failed: {}",
                parsed.error
            )));
        }
        return Ok(Some(RegValue {
            kind: parsed.reg_type,
            data: parsed.data,
        }));
    }
    Err(Error::msg(format!("remote registry query '{name}' returned ERROR_MORE_DATA")))
}

fn query_string(rpc: &mut RpcPipe<'_>, key: &[u8], name: &str) -> Result<Option<String>> {
    match query_optional(rpc, key, name)? {
        Some(value) if value.kind == REG_SZ || value.kind == REG_EXPAND_SZ || value.kind == REG_MULTI_SZ => {
            Ok(Some(utf16_z(&value.data)))
        }
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

fn query_dword(rpc: &mut RpcPipe<'_>, key: &[u8], name: &str) -> Result<Option<u32>> {
    match query_optional(rpc, key, name)? {
        Some(value) if value.kind == REG_DWORD && value.data.len() >= 4 => {
            Ok(Some(u32::from_le_bytes(value.data[..4].try_into().unwrap())))
        }
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

fn query_multi(rpc: &mut RpcPipe<'_>, key: &[u8], name: &str) -> Result<Option<Vec<String>>> {
    match query_optional(rpc, key, name)? {
        Some(value) if value.kind == REG_MULTI_SZ || value.kind == REG_SZ => {
            let text = utf16_z(&value.data);
            let items = text
                .split('\u{0}')
                .filter(|item| !item.is_empty())
                .map(|item| item.to_string())
                .collect();
            Ok(Some(items))
        }
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

fn utf16_z(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\u{0}')
        .to_string()
}

pub fn parse_enrollment_agent_rights(data: &[u8]) -> Vec<EnrollmentRestriction> {
    let Ok(sd) = SecurityDescriptor::parse(data) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ace in sd.aces {
        if ace.ace_type != 0x09 {
            continue;
        }
        out.push(restriction_from_opaque(
            &ace.sid.to_string(),
            &ace.application_data,
        ));
    }
    out
}

fn restriction_from_opaque(agent: &str, opaque: &[u8]) -> EnrollmentRestriction {
    if opaque.len() < 4 {
        return EnrollmentRestriction {
            agent: agent.to_string(),
            targets: Vec::new(),
            template: "<All>".into(),
        };
    }
    let sid_count = u32::from_le_bytes(opaque[0..4].try_into().unwrap());
    let mut index = 4usize;
    let mut targets = Vec::new();
    for _ in 0..sid_count.min(1024) {
        if index >= opaque.len() {
            break;
        }
        let Some(sid_len) = sid_len_at(opaque, index) else {
            break;
        };
        if index + sid_len > opaque.len() {
            break;
        }
        if let Ok((sid, _)) = crate::security::Sid::from_bytes(&opaque[index..]) {
            targets.push(sid.to_string());
        }
        index += sid_len;
    }
    let template = if index < opaque.len().saturating_sub(2) {
        let raw = &opaque[index..opaque.len() - 2];
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units)
            .trim_end_matches('\u{0}')
            .to_string();
        if text.is_empty() {
            "<All>".into()
        } else {
            text
        }
    } else {
        "<All>".into()
    };
    EnrollmentRestriction {
        agent: agent.to_string(),
        targets,
        template,
    }
}

fn sid_len_at(data: &[u8], offset: usize) -> Option<usize> {
    if offset + 2 > data.len() {
        return None;
    }
    let sub_count = data[offset + 1] as usize;
    Some(8 + 4 * sub_count)
}
