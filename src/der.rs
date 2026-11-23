//! Minimal DER TLV helpers for walking Kerberos / CMS structures.

use crate::error::{Error, Result};

pub fn tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if data.is_empty() {
        return Err(Error::Parse("truncated DER".into()));
    }
    let tag = data[0];
    let (header, len) = read_len(&data[1..])?;
    let start = 1 + header;
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::Parse("DER length overflow".into()))?;
    if end > data.len() {
        return Err(Error::Parse("DER value truncated".into()));
    }
    Ok((tag, &data[start..end], &data[end..]))
}

fn read_len(data: &[u8]) -> Result<(usize, usize)> {
    if data.is_empty() {
        return Err(Error::Parse("truncated DER length".into()));
    }
    let b = data[0];
    if b < 0x80 {
        return Ok((1, b as usize));
    }
    let n = (b & 0x7f) as usize;
    if n == 0 || n > 4 || data.len() < 1 + n {
        return Err(Error::Parse("invalid DER length".into()));
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | data[1 + i] as usize;
    }
    Ok((1 + n, len))
}

pub fn unwrap_explicit(value: &[u8]) -> Result<&[u8]> {
    let (_, inner, rest) = tlv(value)?;
    let _ = rest;
    Ok(inner)
}

pub fn as_integer(value: &[u8]) -> Result<i64> {
    let mut v = value;
    if let Ok((0x02, inner, _)) = tlv(value) {
        v = inner;
    }
    if v.is_empty() || v.len() > 8 {
        return Err(Error::Parse("integer too large".into()));
    }
    let mut n: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
    for b in v {
        n = (n << 8) | (*b as i64);
    }
    Ok(n)
}

pub fn as_u32(value: &[u8]) -> Result<u32> {
    Ok(as_integer(value)? as u32)
}

pub fn as_octets(value: &[u8]) -> Result<&[u8]> {
    match tlv(value) {
        Ok((0x04, inner, _)) => Ok(inner),
        Ok((tag, inner, _)) if tag & 0x20 == 0 && tag & 0xc0 == 0x80 => Ok(inner),
        Ok((_, inner, _)) => {
            if let Ok((0x04, o, _)) = tlv(inner) {
                Ok(o)
            } else {
                Ok(inner)
            }
        }
        Err(_) => Ok(value),
    }
}

pub fn seq_children(seq: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut rest = seq;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (tag, val, r) = tlv(rest)?;
        out.push((tag, val.to_vec()));
        rest = r;
    }
    Ok(out)
}

pub fn find_ctx<'a>(children: &'a [(u8, Vec<u8>)], n: u8) -> Option<&'a [u8]> {
    let prim = 0x80 | n;
    let cons = 0xa0 | n;
    children
        .iter()
        .find(|(t, _)| *t == cons || *t == prim)
        .map(|(_, v)| v.as_slice())
}

pub fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

pub fn der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    let mut out = vec![0x02];
    out.extend(encode_length(v.len()));
    out.extend(v);
    out
}

pub fn der_generalized_time(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Vec<u8> {
    let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    let b = s.as_bytes();
    let mut out = vec![0x18];
    out.extend(encode_length(b.len()));
    out.extend(b);
    out
}

pub fn der_general_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = vec![0x1b];
    out.extend(encode_length(b.len()));
    out.extend(b);
    out
}

pub fn der_octet_string(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x04];
    out.extend(encode_length(data.len()));
    out.extend(data);
    out
}

pub fn der_bit_string(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x03];
    out.extend(encode_length(data.len() + 1));
    out.push(0);
    out.extend(data);
    out
}

pub fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for p in parts {
        body.extend(p);
    }
    let mut out = vec![0x30];
    out.extend(encode_length(body.len()));
    out.extend(body);
    out
}

pub fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut items = parts.to_vec();
    items.sort();
    let mut body: Vec<u8> = Vec::new();
    for p in items {
        body.extend(p);
    }
    let mut out = vec![0x31];
    out.extend(encode_length(body.len()));
    out.extend(body);
    out
}

pub fn der_ctx_explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa0 | n];
    out.extend(encode_length(inner.len()));
    out.extend(inner);
    out
}

pub fn der_ctx_implicit(n: u8, constructed: bool, inner: &[u8]) -> Vec<u8> {
    let tag = if constructed { 0xa0 | n } else { 0x80 | n };
    let mut out = vec![tag];
    out.extend(encode_length(inner.len()));
    out.extend(inner);
    out
}

pub fn der_app(n: u8, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60 | n];
    out.extend(encode_length(inner.len()));
    out.extend(inner);
    out
}
