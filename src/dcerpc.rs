//! DCERPC bind and request/response over an SMB named pipe.
//!
//! Only the read-only Remote Registry interface is bound. Requests that do not
//! fit in one fragment are split; responses are reassembled until the last fragment.

use crate::error::{Error, Result};
use crate::smb::SmbClient;

const RRP_UUID: [u8; 16] = [
    0x01, 0xD0, 0x8C, 0x33, 0x44, 0x22, 0xF1, 0x31, 0xAA, 0xAA, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03,
];
const NDR_UUID: [u8; 16] = [
    0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
];

const MAX_XMIT: u16 = 4280;

pub struct RpcPipe<'a> {
    smb: &'a mut SmbClient,
    call_id: u32,
}

impl<'a> RpcPipe<'a> {
    pub fn bind(smb: &'a mut SmbClient) -> Result<Self> {
        let mut pipe = RpcPipe { smb, call_id: 1 };
        let pdu = header(11, 0x03, &bind_body(), pipe.call_id);
        pipe.smb.write_pipe(&pdu)?;
        let ack = pipe.read_pdu()?;
        if ack.len() < 16 {
            return Err(Error::msg("truncated DCERPC bind ack"));
        }
        if ack[2] == 3 {
            return Err(Error::msg("DCERPC bind fault"));
        }
        if ack[2] != 12 {
            return Err(Error::msg(format!("unexpected DCERPC packet type {}", ack[2])));
        }
        Ok(pipe)
    }

    pub fn request(&mut self, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
        self.call_id = self.call_id.wrapping_add(1);
        self.write_request(opnum, stub)?;
        let mut out = Vec::new();
        loop {
            let pdu = self.read_pdu()?;
            if pdu.len() < 16 {
                return Err(Error::msg("truncated DCERPC response"));
            }
            let flags = pdu[3];
            out.extend_from_slice(response_stub(&pdu)?);
            if flags & 0x02 != 0 {
                break;
            }
        }
        Ok(out)
    }

    fn write_request(&mut self, opnum: u16, stub: &[u8]) -> Result<()> {
        let max_stub = MAX_XMIT as usize - 24;
        if stub.len() <= max_stub {
            let pdu = request_pdu(self.call_id, opnum, stub, 0x03, stub.len());
            return self.smb.write_pipe(&pdu);
        }
        let mut offset = 0;
        let mut first = true;
        while offset < stub.len() {
            let end = (offset + max_stub).min(stub.len());
            let last = end == stub.len();
            let flags = match (first, last) {
                (true, true) => 0x03,
                (true, false) => 0x01,
                (false, true) => 0x02,
                (false, false) => 0x00,
            };
            let pdu = request_pdu(self.call_id, opnum, &stub[offset..end], flags, stub.len());
            self.smb.write_pipe(&pdu)?;
            offset = end;
            first = false;
        }
        Ok(())
    }

    fn read_pdu(&mut self) -> Result<Vec<u8>> {
        let mut buf = self.smb.read_pipe(MAX_XMIT as u32)?;
        if buf.len() < 10 {
            return Err(Error::msg("truncated DCERPC PDU"));
        }
        let need = u16::from_le_bytes(buf[8..10].try_into().unwrap()) as usize;
        while buf.len() < need {
            let more = self.smb.read_pipe(MAX_XMIT as u32)?;
            if more.is_empty() {
                break;
            }
            buf.extend_from_slice(&more);
        }
        if buf.len() < need {
            return Err(Error::msg("truncated DCERPC PDU"));
        }
        Ok(buf[..need].to_vec())
    }
}

fn bind_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&MAX_XMIT.to_le_bytes());
    body.extend_from_slice(&MAX_XMIT.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&RRP_UUID);
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&NDR_UUID);
    body.extend_from_slice(&2u32.to_le_bytes());
    body
}

fn header(ptype: u8, flags: u8, body: &[u8], call_id: u32) -> Vec<u8> {
    let frag_len = (16 + body.len()) as u16;
    let mut out = Vec::with_capacity(16 + body.len());
    out.push(5);
    out.push(0);
    out.push(ptype);
    out.push(flags);
    out.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&frag_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&call_id.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn request_pdu(call_id: u32, opnum: u16, stub: &[u8], flags: u8, alloc: usize) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(alloc as u32).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&opnum.to_le_bytes());
    body.extend_from_slice(stub);
    header(0, flags, &body, call_id)
}

fn response_stub(pdu: &[u8]) -> Result<&[u8]> {
    if pdu[2] == 3 {
        let status = if pdu.len() >= 28 {
            u32::from_le_bytes(pdu[24..28].try_into().unwrap())
        } else {
            0
        };
        return Err(Error::msg(format!("DCERPC fault 0x{status:08X}")));
    }
    if pdu[2] != 2 {
        return Err(Error::msg(format!(
            "unexpected DCERPC packet type {}",
            pdu[2]
        )));
    }
    if pdu.len() < 24 {
        return Err(Error::msg("truncated DCERPC response"));
    }
    let frag = u16::from_le_bytes(pdu[8..10].try_into().unwrap()) as usize;
    let end = frag.min(pdu.len());
    if end < 24 {
        return Err(Error::msg("truncated DCERPC response"));
    }
    Ok(&pdu[24..end])
}
