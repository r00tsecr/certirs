//! NDR pieces used by the read-only Remote Registry calls.
//!
//! Top-level pointers are written inline after their referent id, which is how
//! Impacket serializes an NDRCALL. Referent ids are deterministic so tests can
//! match a fixed buffer.

use crate::error::{Error, Result};

const REF_BASE: u32 = 0x0002_0000;

pub struct NdrWriter {
    buf: Vec<u8>,
    next_ref: u32,
}

impl NdrWriter {
    pub fn new() -> Self {
        NdrWriter {
            buf: Vec::new(),
            next_ref: REF_BASE,
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn referent(&mut self) -> u32 {
        let id = self.next_ref;
        self.next_ref = self.next_ref.wrapping_add(4);
        id
    }

    fn align4(&mut self) {
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
    }

    pub fn null_ptr(&mut self) {
        self.u32(0);
    }

    /// RPC_UNICODE_STRING, including the trailing UTF-16 NUL that `checkNullString` appends.
    pub fn unicode(&mut self, value: &str) {
        let mut utf: Vec<u8> = value.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        utf.extend_from_slice(&0u16.to_le_bytes());
        let byte_len = utf.len() as u32;
        let wchar_count = (utf.len() / 2) as u32;
        self.u32(byte_len);
        self.u32(byte_len);
        let referent = self.referent();
        self.u32(referent);
        self.u32(wchar_count);
        self.u32(0);
        self.u32(wchar_count);
        self.buf.extend_from_slice(&utf);
        self.align4();
    }

    pub fn hkey(&mut self, key: &[u8]) {
        let mut raw = [0u8; 20];
        let n = key.len().min(20);
        raw[..n].copy_from_slice(&key[..n]);
        self.buf.extend_from_slice(&raw);
    }

    pub fn byte_array(&mut self, data: &[u8]) {
        let referent = self.referent();
        self.u32(referent);
        self.u32(data.len() as u32);
        self.u32(0);
        self.u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        self.align4();
    }

    pub fn lp_ulong(&mut self, value: u32) {
        let referent = self.referent();
        self.u32(referent);
        self.u32(value);
    }
}

impl Default for NdrWriter {
    fn default() -> Self {
        Self::new()
    }
}

pub struct NdrReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> NdrReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        NdrReader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn u32(&mut self) -> Result<u32> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes(raw.try_into().unwrap()))
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return Err(Error::Parse("truncated NDR".into()));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn skip(&mut self, n: usize) -> Result<()> {
        let _ = self.take(n)?;
        Ok(())
    }

    pub fn hkey(&mut self) -> Result<Vec<u8>> {
        Ok(self.take(20)?.to_vec())
    }

    pub fn unicode(&mut self) -> Result<String> {
        let _length = self.u32()?;
        let _maximum = self.u32()?;
        let referent = self.u32()?;
        if referent == 0 {
            return Ok(String::new());
        }
        let _max_count = self.u32()?;
        let _offset = self.u32()?;
        let actual = self.u32()? as usize;
        let nbytes = actual.saturating_mul(2);
        let raw = self.take(nbytes)?.to_vec();
        let pad = (4 - (nbytes % 4)) % 4;
        self.skip(pad)?;
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = units.iter().position(|c| *c == 0).unwrap_or(units.len());
        Ok(String::from_utf16_lossy(&units[..end]))
    }

    pub fn byte_array(&mut self) -> Result<Vec<u8>> {
        let referent = self.u32()?;
        if referent == 0 {
            return Ok(Vec::new());
        }
        let _max = self.u32()? as usize;
        let _offset = self.u32()?;
        let actual = self.u32()? as usize;
        let raw = self.take(actual)?.to_vec();
        let pad = (4 - (actual % 4)) % 4;
        self.skip(pad)?;
        Ok(raw)
    }

    pub fn lp_ulong(&mut self) -> Result<u32> {
        let referent = self.u32()?;
        if referent == 0 {
            return Ok(0);
        }
        self.u32()
    }
}

pub fn encode_open_local_machine() -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.null_ptr();
    w.u32(0x0200_0000);
    w.into_bytes()
}

pub fn encode_open_key(parent: &[u8], path: &str) -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.hkey(parent);
    w.unicode(path);
    w.u32(1);
    w.u32(0x0200_0000);
    w.into_bytes()
}

pub fn encode_query_value(parent: &[u8], name: &str, data_len: u32) -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.hkey(parent);
    w.unicode(name);
    w.lp_ulong(0);
    let filler = vec![b' '; data_len as usize];
    w.byte_array(&filler);
    w.lp_ulong(data_len);
    w.lp_ulong(data_len);
    w.into_bytes()
}

pub fn encode_close_key(key: &[u8]) -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.hkey(key);
    w.into_bytes()
}

pub fn encode_open_response(uuid: &[u8; 16], error: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(uuid);
    buf.extend_from_slice(&error.to_le_bytes());
    buf
}

pub fn encode_query_response(reg_type: u32, data: &[u8], cb_data: u32, cb_len: u32, error: u32) -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.lp_ulong(reg_type);
    w.byte_array(data);
    w.lp_ulong(cb_data);
    w.lp_ulong(cb_len);
    w.u32(error);
    w.into_bytes()
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub reg_type: u32,
    pub data: Vec<u8>,
    pub cb_data: u32,
    pub cb_len: u32,
    pub error: u32,
}

pub fn parse_open_response(stub: &[u8]) -> Result<(Vec<u8>, u32)> {
    let mut r = NdrReader::new(stub);
    let key = r.hkey()?;
    let error = r.u32()?;
    Ok((key, error))
}

pub fn parse_query_response(stub: &[u8]) -> Result<QueryResult> {
    let mut r = NdrReader::new(stub);
    let reg_type = r.lp_ulong()?;
    let data = r.byte_array()?;
    let cb_data = r.lp_ulong()?;
    let cb_len = r.lp_ulong()?;
    let error = r.u32()?;
    Ok(QueryResult {
        reg_type,
        data,
        cb_data,
        cb_len,
        error,
    })
}

pub fn parse_open_key_path(stub: &[u8]) -> Result<String> {
    let mut r = NdrReader::new(stub);
    let _ = r.hkey()?;
    r.unicode()
}

pub fn parse_query_name(stub: &[u8]) -> Result<String> {
    parse_open_key_path(stub)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_local_machine_matches_impacket() {
        assert_eq!(hex::encode(encode_open_local_machine()), "0000000000000002");
    }

    #[test]
    fn unicode_a_uses_the_first_referent() {
        let mut w = NdrWriter::new();
        w.unicode("A");
        w.u32(1);
        w.u32(0x0200_0000);
        assert_eq!(
            hex::encode(w.into_bytes()),
            "040000000400000000000200020000000000000002000000410000000100000000000002"
        );
    }

    #[test]
    fn impacket_query_responses_parse() {
        let sz = hex::decode("65fd000001000000409000005a000000000000005a0000004300650072007400690066006900630061007400650041007500740068006f0072006900740079005f004d006900630072006f0073006f0066007400440065006600610075006c0074002e0050006f006c006900630079000000aaaabc4c00005a00000037e300005a00000000000000").unwrap();
        let parsed = parse_query_response(&sz).unwrap();
        assert_eq!(parsed.reg_type, 1);
        assert_eq!(parsed.error, 0);
        let text = String::from_utf16_lossy(
            &parsed
                .data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            text.trim_end_matches('\u{0}'),
            "CertificateAuthority_MicrosoftDefault.Policy"
        );

        let dw = hex::decode("0aa40000040000005fc4000004000000000000000400000000000400136e00000400000063b000000400000000000000").unwrap();
        let parsed = parse_query_response(&dw).unwrap();
        assert_eq!(parsed.reg_type, 4);
        assert_eq!(parsed.error, 0);
        assert_eq!(u32::from_le_bytes(parsed.data[..4].try_into().unwrap()), 0x0004_0000);

        let opened = hex::decode("000000002222222222222222222222222222222200000000").unwrap();
        let (key, err) = parse_open_response(&opened).unwrap();
        assert_eq!(err, 0);
        assert_eq!(&key[4..], &[0x22u8; 16]);
    }

    #[test]
    fn missing_and_more_data_round_trip() {
        let missing = encode_query_response(0, b"", 0, 0, 2);
        let parsed = parse_query_response(&missing).unwrap();
        assert_eq!(parsed.error, 2);
        assert!(parsed.data.is_empty());

        let more = encode_query_response(0, b"", 200, 8, 234);
        let parsed = parse_query_response(&more).unwrap();
        assert_eq!(parsed.error, 234);
        assert_eq!(parsed.cb_data, 200);
        assert_eq!(parsed.cb_len, 8);
    }
}
