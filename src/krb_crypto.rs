//! Kerberos AES-CTS-HMAC-SHA1-96 (RFC 3961 / 3962) and PKINIT key truncation.

use crate::error::{Error, Result};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use sha1::{Digest, Sha1};

pub fn truncate_key(value: &[u8], keysize: usize) -> Vec<u8> {
    let mut output = Vec::new();
    let mut current_num: u8 = 0;
    while output.len() < keysize {
        let mut hasher = Sha1::new();
        hasher.update([current_num]);
        hasher.update(value);
        let digest = hasher.finalize();
        let need = keysize - output.len();
        if digest.len() > need {
            output.extend(&digest[..need]);
            break;
        }
        output.extend(&digest[..]);
        current_num = current_num.wrapping_add(1);
    }
    output
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a
}

fn rotate_right(b: &[u8], n: usize) -> Vec<u8> {
    if b.is_empty() {
        return Vec::new();
    }
    let nbytes = (n / 8) % b.len();
    let nbits = n % 8;
    if nbits == 0 {
        if nbytes == 0 {
            return b.to_vec();
        }
        let mut out = b[b.len() - nbytes..].to_vec();
        out.extend(&b[..b.len() - nbytes]);
        return out;
    }
    (0..b.len())
        .map(|i| {
            let src = (i + b.len() - nbytes) % b.len();
            let prev = (i + b.len() - nbytes - 1) % b.len();
            let v = ((b[src] as u16) >> nbits) | ((b[prev] as u16) << (8 - nbits));
            (v & 0xff) as u8
        })
        .collect()
}

fn add_ones_complement(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut sl: Vec<u16> = a
        .iter()
        .zip(b.iter())
        .map(|(x, y)| *x as u16 + *y as u16)
        .collect();
    let mut c: u16 = 0;
    for i in (0..sl.len()).rev() {
        sl[i] += c;
        c = sl[i] >> 8;
        sl[i] &= 0xff;
    }
    if c != 0 {
        for i in (0..sl.len()).rev() {
            sl[i] += c;
            c = sl[i] >> 8;
            sl[i] &= 0xff;
        }
    }
    sl.into_iter().map(|x| x as u8).collect()
}

pub fn nfold(ba: &[u8], nbytes: usize) -> Vec<u8> {
    let inbits = ba.len() * 8;
    let outbits = nbytes * 8;
    let lcm = inbits * outbits / gcd(inbits, outbits);
    let mut big = Vec::new();
    for i in 0..(lcm / inbits) {
        big.extend(rotate_right(ba, 13 * i));
    }
    let mut out = vec![0u8; nbytes];
    for chunk in big.chunks(nbytes) {
        let mut piece = chunk.to_vec();
        piece.resize(nbytes, 0);
        out = add_ones_complement(&out, &piece);
    }
    out
}

fn aes_ecb_encrypt(key: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let cipher = if key.len() == 32 {
        Cipher::aes_256_ecb()
    } else {
        Cipher::aes_128_ecb()
    };
    let mut c = Crypter::new(cipher, Mode::Encrypt, key, None)
        .map_err(|e| Error::msg(format!("AES ECB: {e}")))?;
    c.pad(false);
    let mut out = vec![0u8; block.len() + cipher.block_size()];
    let n = c
        .update(block, &mut out)
        .map_err(|e| Error::msg(format!("AES ECB update: {e}")))?;
    let n2 = c
        .finalize(&mut out[n..])
        .map_err(|e| Error::msg(format!("AES ECB final: {e}")))?;
    out.truncate(n + n2);
    Ok(out)
}

pub fn derive(key: &[u8], constant: &[u8], keysize: usize) -> Result<Vec<u8>> {
    let mut plaintext = nfold(constant, 16);
    let mut out = Vec::new();
    while out.len() < keysize {
        plaintext = aes_ecb_encrypt(key, &plaintext)?;
        out.extend(&plaintext);
    }
    out.truncate(keysize);
    Ok(out)
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let pkey = PKey::hmac(key).map_err(|e| Error::msg(format!("HMAC key: {e}")))?;
    let mut signer = Signer::new(MessageDigest::sha1(), &pkey)
        .map_err(|e| Error::msg(format!("HMAC: {e}")))?;
    signer
        .update(data)
        .map_err(|e| Error::msg(format!("HMAC update: {e}")))?;
    signer
        .sign_to_vec()
        .map_err(|e| Error::msg(format!("HMAC sign: {e}")))
}

fn aes_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = if key.len() == 32 {
        Cipher::aes_256_cbc()
    } else {
        Cipher::aes_128_cbc()
    };
    let mut c = Crypter::new(cipher, Mode::Encrypt, key, Some(iv))
        .map_err(|e| Error::msg(format!("AES CBC: {e}")))?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = c
        .update(data, &mut out)
        .map_err(|e| Error::msg(format!("AES CBC update: {e}")))?;
    let n2 = c
        .finalize(&mut out[n..])
        .map_err(|e| Error::msg(format!("AES CBC final: {e}")))?;
    out.truncate(n + n2);
    Ok(out)
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = if key.len() == 32 {
        Cipher::aes_256_cbc()
    } else {
        Cipher::aes_128_cbc()
    };
    let mut c = Crypter::new(cipher, Mode::Decrypt, key, Some(iv))
        .map_err(|e| Error::msg(format!("AES CBC: {e}")))?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = c
        .update(data, &mut out)
        .map_err(|e| Error::msg(format!("AES CBC dec: {e}")))?;
    let n2 = c
        .finalize(&mut out[n..])
        .map_err(|e| Error::msg(format!("AES CBC dec final: {e}")))?;
    out.truncate(n + n2);
    Ok(out)
}

/// RFC 2040 / Kerberos CS3 ciphertext stealing.
pub fn aes_cts_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let iv = [0u8; 16];
    if data.len() <= 16 {
        let mut block = [0u8; 16];
        block[..data.len()].copy_from_slice(data);
        let enc = aes_cbc_encrypt(key, &iv, &block)?;
        return Ok(enc[..data.len()].to_vec());
    }
    let pad = (16 - (data.len() % 16)) % 16;
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat(0u8).take(pad));
    let mut c = aes_cbc_encrypt(key, &iv, &padded)?;
    if pad == 0 {
        return Ok(c);
    }
    let n = c.len();
    // CS3: swap last two blocks, then truncate
    let (cn2, cn1) = (c[n - 32..n - 16].to_vec(), c[n - 16..].to_vec());
    c[n - 32..n - 16].copy_from_slice(&cn1);
    c[n - 16..].copy_from_slice(&cn2);
    c.truncate(data.len());
    Ok(c)
}

pub fn aes_cts_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let iv = [0u8; 16];
    if data.len() <= 16 {
        let mut block = [0u8; 16];
        block[..data.len()].copy_from_slice(data);
        let dec = aes_cbc_decrypt(key, &iv, &block)?;
        return Ok(dec[..data.len()].to_vec());
    }
    if data.len() % 16 == 0 {
        return aes_cbc_decrypt(key, &iv, data);
    }
    cts_decrypt_cs3(key, data)
}

fn aes_ecb_decrypt(key: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let cipher = if key.len() == 32 {
        Cipher::aes_256_ecb()
    } else {
        Cipher::aes_128_ecb()
    };
    let mut c = Crypter::new(cipher, Mode::Decrypt, key, None)
        .map_err(|e| Error::msg(format!("AES ECB dec: {e}")))?;
    c.pad(false);
    let mut out = vec![0u8; block.len() + 16];
    let n = c
        .update(block, &mut out)
        .map_err(|e| Error::msg(format!("AES ECB dec update: {e}")))?;
    let n2 = c
        .finalize(&mut out[n..])
        .map_err(|e| Error::msg(format!("AES ECB dec final: {e}")))?;
    out.truncate(n + n2);
    Ok(out)
}

fn cts_decrypt_cs3(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let len = data.len();
    let pad = (16 - (len % 16)) % 16;
    if pad == 0 {
        return aes_cbc_decrypt(key, &[0u8; 16], data);
    }
    // Cn = last `len % 16` bytes, Cn-1 = previous 16
    let last_len = len % 16;
    let cn = &data[len - last_len..];
    let cn1 = &data[len - last_len - 16..len - last_len];
    let dn = aes_ecb_decrypt(key, cn1)?;
    let mut cn_padded = cn.to_vec();
    cn_padded.extend(&dn[last_len..]);
    let mut reconstructed = data[..len - last_len - 16].to_vec();
    reconstructed.extend(&cn_padded);
    reconstructed.extend(cn1);
    let mut pt = aes_cbc_decrypt(key, &[0u8; 16], &reconstructed)?;
    pt.truncate(len);
    Ok(pt)
}

pub fn krb_encrypt(key: &[u8], usage: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut ke_const = usage.to_be_bytes().to_vec();
    ke_const.push(0xaa);
    let mut ki_const = usage.to_be_bytes().to_vec();
    ki_const.push(0x55);
    let ke = derive(key, &ke_const, key.len())?;
    let ki = derive(key, &ki_const, key.len())?;
    let mut confounder = vec![0u8; 16];
    openssl::rand::rand_bytes(&mut confounder).map_err(|e| Error::msg(format!("rand: {e}")))?;
    let mut data = confounder;
    data.extend(plaintext);
    let hmac = hmac_sha1(&ki, &data)?;
    let mut ct = aes_cts_encrypt(&ke, &data)?;
    ct.extend(&hmac[..12]);
    Ok(ct)
}

pub fn krb_decrypt(key: &[u8], usage: u32, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 + 12 {
        return Err(Error::msg("Kerberos ciphertext too short"));
    }
    let (ct, mac) = ciphertext.split_at(ciphertext.len() - 12);
    let mut ke_const = usage.to_be_bytes().to_vec();
    ke_const.push(0xaa);
    let mut ki_const = usage.to_be_bytes().to_vec();
    ki_const.push(0x55);
    let ke = derive(key, &ke_const, key.len())?;
    let ki = derive(key, &ki_const, key.len())?;
    let data = aes_cts_decrypt(&ke, ct)?;
    let hmac = hmac_sha1(&ki, &data)?;
    if &hmac[..12] != mac {
        return Err(Error::msg("Kerberos checksum mismatch"));
    }
    if data.len() < 16 {
        return Err(Error::msg("Kerberos plaintext missing confounder"));
    }
    Ok(data[16..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfold_matches_rfc3961() {
        assert_eq!(
            hex::encode(nfold(b"password", 16)),
            "70617373776f72649323830b9b9bbb7b"
        );
        assert_eq!(
            hex::encode(nfold(b"kerberos", 8)),
            "6b65726265726f73"
        );
        assert_eq!(
            hex::encode(nfold(&[0, 0, 0, 3, 0xaa], 16)),
            "be349a4d24be500eaf57abd5ea80757a"
        );
    }

    #[test]
    fn truncate_key_len() {
        assert_eq!(truncate_key(b"abc", 32).len(), 32);
        assert_eq!(truncate_key(b"abc", 16).len(), 16);
    }

    #[test]
    fn aes_cts_roundtrip_aligned() {
        let key = [7u8; 32];
        let data = vec![1u8; 32];
        let ct = aes_cts_encrypt(&key, &data).unwrap();
        let pt = aes_cts_decrypt(&key, &ct).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn aes_cts_roundtrip_unaligned() {
        let key = [9u8; 32];
        let data: Vec<u8> = (0..40).collect();
        let ct = aes_cts_encrypt(&key, &data).unwrap();
        assert_eq!(ct.len(), data.len());
        let pt = aes_cts_decrypt(&key, &ct).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn krb_aes_roundtrip() {
        let key = [3u8; 32];
        let pt = b"hello kerberos enc-part";
        let ct = krb_encrypt(&key, 3, pt).unwrap();
        let out = krb_decrypt(&key, 3, &ct).unwrap();
        assert_eq!(out, pt);
    }
}
