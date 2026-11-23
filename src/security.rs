//! Windows SID and security descriptor parsing used by ESC4/ESC7/ESC13 ACL checks.

use crate::constants::{
    bytes_to_guid, guid_to_bytes, ACE_INHERITED_OBJECT_TYPE_PRESENT, ACE_OBJECT_TYPE_PRESENT,
    ACE_TYPE_ACCESS_ALLOWED, ACE_TYPE_ACCESS_ALLOWED_OBJECT, AD_RIGHT_EXTENDED_RIGHT,
    EXTENDED_RIGHT_ALL, SE_DACL_PRESENT, SE_SELF_RELATIVE,
};

const ACE_TYPE_ACCESS_ALLOWED_CALLBACK: u8 = 0x09;
use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    pub revision: u8,
    pub identifier_authority: u64,
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 || parts[0] != "S" {
            return Err(Error::Sid(s.to_string()));
        }
        let revision: u8 = parts[1].parse().map_err(|_| Error::Sid(s.to_string()))?;
        let identifier_authority: u64 = parts[2].parse().map_err(|_| Error::Sid(s.to_string()))?;
        let mut sub_authorities = Vec::new();
        for p in &parts[3..] {
            sub_authorities.push(p.parse().map_err(|_| Error::Sid(s.to_string()))?);
        }
        Ok(Sid {
            revision,
            identifier_authority,
            sub_authorities,
        })
    }

    pub fn to_string(&self) -> String {
        let mut out = format!("S-{}-{}", self.revision, self.identifier_authority);
        for sa in &self.sub_authorities {
            out.push('-');
            out.push_str(&sa.to_string());
        }
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + self.sub_authorities.len() * 4);
        buf.push(self.revision);
        buf.push(self.sub_authorities.len() as u8);
        let ia = self.identifier_authority.to_be_bytes();
        buf.extend_from_slice(&ia[2..8]);
        for sa in &self.sub_authorities {
            buf.extend_from_slice(&sa.to_le_bytes());
        }
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 8 {
            return Err(Error::Sid("truncated SID".into()));
        }
        let revision = data[0];
        let count = data[1] as usize;
        let needed = 8 + count * 4;
        if data.len() < needed {
            return Err(Error::Sid("truncated SID body".into()));
        }
        let mut ia_bytes = [0u8; 8];
        ia_bytes[2..8].copy_from_slice(&data[2..8]);
        let identifier_authority = u64::from_be_bytes(ia_bytes);
        let mut sub_authorities = Vec::with_capacity(count);
        for i in 0..count {
            let off = 8 + i * 4;
            sub_authorities.push(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()));
        }
        Ok((
            Sid {
                revision,
                identifier_authority,
                sub_authorities,
            },
            needed,
        ))
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct Ace {
    pub ace_type: u8,
    pub ace_flags: u8,
    pub mask: u32,
    pub sid: Sid,
    pub object_type: Option<[u8; 16]>,
    pub inherited_object_type: Option<[u8; 16]>,
    /// Trailing bytes of an ACCESS_ALLOWED_CALLBACK_ACE (type 0x09).
    pub application_data: Vec<u8>,
}

impl Ace {
    pub fn access_allowed(sid: Sid, mask: u32) -> Self {
        Ace {
            ace_type: ACE_TYPE_ACCESS_ALLOWED,
            ace_flags: 0,
            mask,
            sid,
            object_type: None,
            inherited_object_type: None,
            application_data: Vec::new(),
        }
    }

    pub fn access_allowed_object(sid: Sid, mask: u32, object_type: [u8; 16]) -> Self {
        Ace {
            ace_type: ACE_TYPE_ACCESS_ALLOWED_OBJECT,
            ace_flags: 0,
            mask,
            sid,
            object_type: Some(object_type),
            inherited_object_type: None,
            application_data: Vec::new(),
        }
    }

    /// ACCESS_ALLOWED_CALLBACK_ACE. `application_data` is the enrollment-agent blob.
    pub fn access_allowed_callback(sid: Sid, mask: u32, application_data: Vec<u8>) -> Self {
        Ace {
            ace_type: ACE_TYPE_ACCESS_ALLOWED_CALLBACK,
            ace_flags: 0,
            mask,
            sid,
            object_type: None,
            inherited_object_type: None,
            application_data,
        }
    }

    pub fn extended_rights(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.ace_type == ACE_TYPE_ACCESS_ALLOWED_OBJECT
            && self.mask & AD_RIGHT_EXTENDED_RIGHT != 0
        {
            if let Some(guid) = self.object_type.and_then(|g| bytes_to_guid(&g)) {
                out.push(guid);
            } else {
                out.push(EXTENDED_RIGHT_ALL.to_string());
            }
        }
        out
    }

    pub fn has_standard_control_access(&self) -> bool {
        self.ace_type == ACE_TYPE_ACCESS_ALLOWED && self.mask & AD_RIGHT_EXTENDED_RIGHT != 0
    }

    fn to_bytes(&self) -> Vec<u8> {
        let sid_bytes = self.sid.to_bytes();
        match self.ace_type {
            ACE_TYPE_ACCESS_ALLOWED => {
                let size = 4 + 4 + sid_bytes.len();
                let mut buf = Vec::with_capacity(size);
                buf.push(self.ace_type);
                buf.push(self.ace_flags);
                buf.extend_from_slice(&(size as u16).to_le_bytes());
                buf.extend_from_slice(&self.mask.to_le_bytes());
                buf.extend_from_slice(&sid_bytes);
                buf
            }
            ACE_TYPE_ACCESS_ALLOWED_OBJECT => {
                let mut flags = 0u32;
                if self.object_type.is_some() {
                    flags |= ACE_OBJECT_TYPE_PRESENT;
                }
                if self.inherited_object_type.is_some() {
                    flags |= ACE_INHERITED_OBJECT_TYPE_PRESENT;
                }
                let extra = (if self.object_type.is_some() { 16 } else { 0 })
                    + (if self.inherited_object_type.is_some() {
                        16
                    } else {
                        0
                    });
                let size = 4 + 4 + 4 + extra + sid_bytes.len();
                let mut buf = Vec::with_capacity(size);
                buf.push(self.ace_type);
                buf.push(self.ace_flags);
                buf.extend_from_slice(&(size as u16).to_le_bytes());
                buf.extend_from_slice(&self.mask.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                if let Some(g) = self.object_type {
                    buf.extend_from_slice(&g);
                }
                if let Some(g) = self.inherited_object_type {
                    buf.extend_from_slice(&g);
                }
                buf.extend_from_slice(&sid_bytes);
                buf
            }
            ACE_TYPE_ACCESS_ALLOWED_CALLBACK => {
                let size = 8 + sid_bytes.len() + self.application_data.len();
                let mut buf = Vec::with_capacity(size);
                buf.push(self.ace_type);
                buf.push(self.ace_flags);
                buf.extend_from_slice(&(size as u16).to_le_bytes());
                buf.extend_from_slice(&self.mask.to_le_bytes());
                buf.extend_from_slice(&sid_bytes);
                buf.extend_from_slice(&self.application_data);
                buf
            }
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AceRights {
    pub rights: u32,
    pub extended_rights: Vec<String>,
    pub inherited: bool,
    pub has_standard_control_access: bool,
}

#[derive(Debug, Clone)]
pub struct SecurityDescriptor {
    pub owner: Sid,
    pub group: Sid,
    pub aces: Vec<Ace>,
}

impl SecurityDescriptor {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 20 {
            return Err(Error::Parse("security descriptor too short".into()));
        }
        let revision = data[0];
        if revision != 1 {
            return Err(Error::Parse(format!("unsupported SD revision {revision}")));
        }
        let control = u16::from_le_bytes(data[2..4].try_into().unwrap());
        let offset_owner = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
        let offset_group = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        let offset_dacl = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;

        if offset_owner == 0 || offset_owner >= data.len() {
            return Err(Error::Parse("missing owner SID".into()));
        }
        let (owner, _) = Sid::from_bytes(&data[offset_owner..])?;

        let group = if offset_group > 0 && offset_group < data.len() {
            Sid::from_bytes(&data[offset_group..])
                .map(|(s, _)| s)
                .unwrap_or_else(|_| owner.clone())
        } else {
            owner.clone()
        };

        let mut aces = Vec::new();
        if control & SE_DACL_PRESENT != 0 && offset_dacl > 0 && offset_dacl + 8 <= data.len() {
            let acl = &data[offset_dacl..];
            let ace_count = u16::from_le_bytes(acl[4..6].try_into().unwrap()) as usize;
            let mut pos = 8usize;
            for _ in 0..ace_count {
                if pos + 4 > acl.len() {
                    break;
                }
                let ace_type = acl[pos];
                let ace_flags = acl[pos + 1];
                let ace_size =
                    u16::from_le_bytes(acl[pos + 2..pos + 4].try_into().unwrap()) as usize;
                if ace_size < 8 || pos + ace_size > acl.len() {
                    break;
                }
                let body = &acl[pos..pos + ace_size];
                if let Ok(ace) = parse_ace(ace_type, ace_flags, body) {
                    aces.push(ace);
                }
                pos += ace_size;
            }
        }

        Ok(SecurityDescriptor { owner, group, aces })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let owner_bytes = self.owner.to_bytes();
        let group_bytes = self.group.to_bytes();
        let ace_blobs: Vec<Vec<u8>> = self.aces.iter().map(|a| a.to_bytes()).collect();
        let ace_total: usize = ace_blobs.iter().map(|b| b.len()).sum();
        let acl_size = 8 + ace_total;

        let offset_owner = 20usize;
        let offset_group = offset_owner + owner_bytes.len();
        let offset_dacl = offset_group + group_bytes.len();
        let total = offset_dacl + acl_size;

        let mut buf = vec![0u8; total];
        buf[0] = 1; // revision
        buf[1] = 0;
        let control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
        buf[2..4].copy_from_slice(&control.to_le_bytes());
        buf[4..8].copy_from_slice(&(offset_owner as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&(offset_group as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&0u32.to_le_bytes()); // SACL
        buf[16..20].copy_from_slice(&(offset_dacl as u32).to_le_bytes());
        buf[offset_owner..offset_owner + owner_bytes.len()].copy_from_slice(&owner_bytes);
        buf[offset_group..offset_group + group_bytes.len()].copy_from_slice(&group_bytes);

        // ACL header
        buf[offset_dacl] = 2; // AclRevision
        buf[offset_dacl + 1] = 0;
        buf[offset_dacl + 2..offset_dacl + 4].copy_from_slice(&(acl_size as u16).to_le_bytes());
        buf[offset_dacl + 4..offset_dacl + 6]
            .copy_from_slice(&(self.aces.len() as u16).to_le_bytes());
        buf[offset_dacl + 6..offset_dacl + 8].copy_from_slice(&0u16.to_le_bytes());
        let mut pos = offset_dacl + 8;
        for blob in ace_blobs {
            buf[pos..pos + blob.len()].copy_from_slice(&blob);
            pos += blob.len();
        }
        buf
    }

    pub fn rights_by_sid(&self) -> Vec<(String, AceRights)> {
        let mut map: Vec<(String, AceRights)> = Vec::new();
        for ace in &self.aces {
            let sid = ace.sid.to_string();
            let entry = if let Some((_, existing)) = map.iter_mut().find(|(s, _)| s == &sid) {
                existing
            } else {
                map.push((
                    sid.clone(),
                    AceRights {
                        rights: 0,
                        extended_rights: Vec::new(),
                        inherited: ace.ace_flags & crate::constants::INHERITED_ACE != 0,
                        has_standard_control_access: false,
                    },
                ));
                &mut map.last_mut().unwrap().1
            };
            entry.rights |= ace.mask;
            entry.extended_rights.extend(ace.extended_rights());
            if ace.has_standard_control_access() {
                entry.has_standard_control_access = true;
            }
        }
        map
    }
}

fn parse_ace(ace_type: u8, ace_flags: u8, body: &[u8]) -> Result<Ace> {
    let mask = u32::from_le_bytes(body[4..8].try_into().unwrap());
    match ace_type {
        ACE_TYPE_ACCESS_ALLOWED => {
            let (sid, _) = Sid::from_bytes(&body[8..])?;
            Ok(Ace {
                ace_type,
                ace_flags,
                mask,
                sid,
                object_type: None,
                inherited_object_type: None,
                application_data: Vec::new(),
            })
        }
        ACE_TYPE_ACCESS_ALLOWED_CALLBACK => {
            let (sid, n) = Sid::from_bytes(&body[8..])?;
            let application_data = body[8 + n..].to_vec();
            Ok(Ace {
                ace_type,
                ace_flags,
                mask,
                sid,
                object_type: None,
                inherited_object_type: None,
                application_data,
            })
        }
        ACE_TYPE_ACCESS_ALLOWED_OBJECT => {
            let flags = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let mut pos = 12usize;
            let mut object_type = None;
            let mut inherited_object_type = None;
            if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                if pos + 16 > body.len() {
                    return Err(Error::Parse("truncated object ACE".into()));
                }
                let mut g = [0u8; 16];
                g.copy_from_slice(&body[pos..pos + 16]);
                object_type = Some(g);
                pos += 16;
            }
            if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                if pos + 16 > body.len() {
                    return Err(Error::Parse("truncated inherited object ACE".into()));
                }
                let mut g = [0u8; 16];
                g.copy_from_slice(&body[pos..pos + 16]);
                inherited_object_type = Some(g);
                pos += 16;
            }
            let (sid, _) = Sid::from_bytes(&body[pos..])?;
            Ok(Ace {
                ace_type,
                ace_flags,
                mask,
                sid,
                object_type,
                inherited_object_type,
                application_data: Vec::new(),
            })
        }
        _ => Err(Error::Parse(format!("unsupported ACE type {ace_type}"))),
    }
}

/// Build a template SD with owner + Enroll object ACE + optional GenericAll.
pub fn build_template_sd(
    owner: &str,
    enroll_sids: &[&str],
    generic_all_sids: &[&str],
) -> Result<Vec<u8>> {
    let owner_sid = Sid::parse(owner)?;
    let mut aces = Vec::new();
    let enroll_guid = guid_to_bytes(crate::constants::EXTENDED_RIGHT_ENROLL)
        .ok_or_else(|| Error::msg("bad enroll GUID"))?;
    for s in enroll_sids {
        aces.push(Ace::access_allowed_object(
            Sid::parse(s)?,
            AD_RIGHT_EXTENDED_RIGHT,
            enroll_guid,
        ));
    }
    for s in generic_all_sids {
        aces.push(Ace::access_allowed(
            Sid::parse(s)?,
            crate::constants::AD_RIGHT_GENERIC_ALL,
        ));
    }
    let sd = SecurityDescriptor {
        owner: owner_sid.clone(),
        group: owner_sid,
        aces,
    };
    Ok(sd.to_bytes())
}

pub fn build_ca_sd(owner: &str, enroll_sids: &[&str], manage_sids: &[&str]) -> Result<Vec<u8>> {
    let owner_sid = Sid::parse(owner)?;
    let mut aces = Vec::new();
    for s in enroll_sids {
        aces.push(Ace::access_allowed(
            Sid::parse(s)?,
            crate::constants::CA_RIGHT_ENROLL,
        ));
    }
    for s in manage_sids {
        aces.push(Ace::access_allowed(
            Sid::parse(s)?,
            crate::constants::CA_RIGHT_MANAGE_CA | crate::constants::CA_RIGHT_MANAGE_CERTIFICATES,
        ));
    }
    let sd = SecurityDescriptor {
        owner: owner_sid.clone(),
        group: owner_sid,
        aces,
    };
    Ok(sd.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_roundtrip() {
        let s = Sid::parse("S-1-5-21-1-2-3-1104").unwrap();
        assert_eq!(s.to_string(), "S-1-5-21-1-2-3-1104");
        let bytes = s.to_bytes();
        let (parsed, n) = Sid::from_bytes(&bytes).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(parsed.to_string(), s.to_string());
    }

    #[test]
    fn sd_roundtrip_enroll() {
        let raw = build_template_sd("S-1-5-21-1-2-3-512", &["S-1-5-21-1-2-3-1104"], &[]).unwrap();
        let sd = SecurityDescriptor::parse(&raw).unwrap();
        assert_eq!(sd.owner.to_string(), "S-1-5-21-1-2-3-512");
        assert_eq!(sd.aces.len(), 1);
        assert_eq!(sd.aces[0].sid.to_string(), "S-1-5-21-1-2-3-1104");
        let rights = sd.aces[0].extended_rights();
        assert!(rights
            .iter()
            .any(|r| r == crate::constants::EXTENDED_RIGHT_ENROLL));
    }
}
