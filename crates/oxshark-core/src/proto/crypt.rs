//! Key schedules and record ciphers shared by TLS, DTLS and QUIC (passive decryption with logged secrets).
use aes::cipher::{generic_array::GenericArray, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek};
use aes_gcm::aead::{consts::{U12, U16, U8}, Aead as _, Payload};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash { Md5, Sha1, Sha256, Sha384 }
impl Hash {
    pub fn len(self) -> usize { match self { Hash::Md5 => 16, Hash::Sha1 => 20, Hash::Sha256 => 32, Hash::Sha384 => 48 } }
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! go { ($h:ty) => {{ let mut m = <Hmac<$h> as Mac>::new_from_slice(key).unwrap(); for p in parts { m.update(p); } m.finalize().into_bytes().to_vec() }}; }
        match self { Hash::Md5 => go!(md5::Md5), Hash::Sha1 => go!(sha1::Sha1), Hash::Sha256 => go!(Sha256), Hash::Sha384 => go!(Sha384) }
    }
    /// HKDF-Expand (RFC 5869).
    pub fn expand(self, prk: &[u8], info: &[u8], n: usize) -> Vec<u8> {
        let (mut out, mut t, mut i) = (vec![], vec![], 1u8);
        while out.len() < n { t = self.hmac(prk, &[&t, info, &[i]]); out.extend_from_slice(&t); i += 1; }
        out.truncate(n);
        out
    }
    /// HKDF-Expand-Label with an empty context (RFC 8446 section 7.1). `prefix` is "tls13 " or "dtls13".
    pub fn expand_label(self, secret: &[u8], prefix: &str, label: &str, n: usize) -> Vec<u8> {
        let mut info = vec![(n >> 8) as u8, n as u8, (prefix.len() + label.len()) as u8];
        info.extend_from_slice(prefix.as_bytes()); info.extend_from_slice(label.as_bytes()); info.push(0);
        self.expand(secret, &info, n)
    }
    fn p_hash(self, secret: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
        let (mut out, mut a) = (vec![], seed.to_vec());
        while out.len() < n { a = self.hmac(secret, &[&a]); out.extend(self.hmac(secret, &[&a, seed])); }
        out.truncate(n);
        out
    }
}
/// The TLS PRF: `h` is the suite's hash for TLS 1.2, ignored before that.
pub fn prf(ver: u16, h: Hash, secret: &[u8], label: &str, seeds: &[&[u8]], n: usize) -> Vec<u8> {
    let mut seed = label.as_bytes().to_vec();
    for s in seeds { seed.extend_from_slice(s); }
    if ver >= 0x0303 { return h.p_hash(secret, &seed, n); }
    let half = secret.len().div_ceil(2);
    let mut a = Hash::Md5.p_hash(&secret[..half], &seed, n);
    for (x, y) in a.iter_mut().zip(Hash::Sha1.p_hash(&secret[secret.len() - half..], &seed, n)) { *x ^= y; }
    a
}
pub fn sha256(d: &[u8]) -> [u8; 32] { Sha256::digest(d).into() }
pub fn md5_hex(d: &[u8]) -> String { crate::field::hexstr(&md5::Md5::digest(d)) }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc { Null, Gcm, Ccm, Ccm8, ChaCha, Cbc }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kx { Rsa, Dhe, Ecdhe, Psk, DhePsk, EcdhePsk, RsaPsk, Other }
/// What a cipher suite name says about keys.
#[derive(Clone, Copy, Debug)]
pub struct Suite { pub kx: Kx, pub enc: Enc, pub key: usize, pub mac: Hash, pub hash: Hash }
pub fn suite(id: u16) -> Option<Suite> {
    let n = super::tls_tables::SUITES.iter().find(|s| s.0 == id as u64)?.1;
    let kx = match n.split("_WITH_").next()? {
        "TLS_RSA" => Kx::Rsa,
        "TLS_PSK" => Kx::Psk,
        "TLS_DHE_PSK" => Kx::DhePsk, "TLS_RSA_PSK" => Kx::RsaPsk, "TLS_ECDHE_PSK" => Kx::EcdhePsk,
        x if x.starts_with("TLS_ECDH") => Kx::Ecdhe,
        x if x.starts_with("TLS_DHE") || x.starts_with("TLS_DH_") => Kx::Dhe,
        _ => Kx::Other,
    };
    let key = if n.contains("AES_128") { 16 } else { 32 };
    let enc = if n.contains("CHACHA20") { Enc::ChaCha } else if n.contains("_NULL_") { Enc::Null } else if !n.contains("_AES_") { return Some(Suite { kx, enc: Enc::Null, key: usize::MAX, mac: Hash::Sha1, hash: Hash::Sha256 }) }
        else if n.contains("_GCM_") { Enc::Gcm } else if n.contains("_CCM_8") { Enc::Ccm8 } else if n.contains("_CCM") { Enc::Ccm } else { Enc::Cbc };
    let mac = if n.ends_with("SHA384") { Hash::Sha384 } else if n.ends_with("SHA256") { Hash::Sha256 } else if n.ends_with("MD5") { Hash::Md5 } else { Hash::Sha1 };
    Some(Suite { kx, enc, key, mac, hash: if n.ends_with("SHA384") { Hash::Sha384 } else { Hash::Sha256 } })
}
impl Suite { pub fn usable(&self) -> bool { self.key != usize::MAX } }

/// An AEAD key.
pub enum Aead {
    G16(Box<aes_gcm::Aes128Gcm>), G32(Box<aes_gcm::Aes256Gcm>), Cha(Box<chacha20poly1305::ChaCha20Poly1305>),
    C16(Box<ccm::Ccm<aes::Aes128, U16, U12>>), C32(Box<ccm::Ccm<aes::Aes256, U16, U12>>), S16(Box<ccm::Ccm<aes::Aes128, U8, U12>>), S32(Box<ccm::Ccm<aes::Aes256, U8, U12>>),
}
impl Aead {
    pub fn new(e: Enc, key: &[u8]) -> Option<Aead> {
        Some(match (e, key.len()) {
            (Enc::Gcm, 16) => Aead::G16(Box::new(KeyInit::new_from_slice(key).ok()?)), (Enc::Gcm, 32) => Aead::G32(Box::new(KeyInit::new_from_slice(key).ok()?)),
            (Enc::Ccm, 16) => Aead::C16(Box::new(KeyInit::new_from_slice(key).ok()?)), (Enc::Ccm, 32) => Aead::C32(Box::new(KeyInit::new_from_slice(key).ok()?)),
            (Enc::Ccm8, 16) => Aead::S16(Box::new(KeyInit::new_from_slice(key).ok()?)), (Enc::Ccm8, 32) => Aead::S32(Box::new(KeyInit::new_from_slice(key).ok()?)),
            (Enc::ChaCha, 32) => Aead::Cha(Box::new(KeyInit::new_from_slice(key).ok()?)),
            _ => return None,
        })
    }
    pub fn tag(&self) -> usize { match self { Aead::S16(_) | Aead::S32(_) => 8, _ => 16 } }
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        let (n, p) = (GenericArray::from_slice(nonce), Payload { msg, aad });
        match self { Aead::G16(k) => k.decrypt(n, p), Aead::G32(k) => k.decrypt(n, p), Aead::Cha(k) => k.decrypt(n, p), Aead::C16(k) => k.decrypt(n, p), Aead::C32(k) => k.decrypt(n, p), Aead::S16(k) => k.decrypt(n, p), Aead::S32(k) => k.decrypt(n, p) }.ok()
    }
}
/// Header-protection mask (RFC 9001 section 5.4, RFC 9147 section 4.2.3).
pub fn hp_mask(e: Enc, key: &[u8], sample: &[u8; 16]) -> [u8; 5] {
    let mut out = [0u8; 5];
    if e == Enc::ChaCha {
        let Ok(mut c) = chacha20::ChaCha20::new_from_slices(key, &sample[4..]) else { return out };
        c.seek(64u64 * u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]) as u64);
        c.apply_keystream(&mut out);
    } else {
        let mut b = GenericArray::clone_from_slice(sample);
        if key.len() == 16 { aes::Aes128::new(GenericArray::from_slice(key)).encrypt_block(&mut b) } else if key.len() == 32 { aes::Aes256::new(GenericArray::from_slice(key)).encrypt_block(&mut b) }
        out.copy_from_slice(&b[..5]);
    }
    out
}
pub fn xor_nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n.copy_from_slice(&iv[..12]);
    for (a, b) in n[4..].iter_mut().zip(seq.to_be_bytes()) { *a ^= b; }
    n
}

/// Read state of one direction of a TLS <= 1.2 connection.
pub struct Old { ver: u16, enc: Enc, aead: Option<Aead>, key: Vec<u8>, iv: Vec<u8>, mac: Hash, mac_key: Vec<u8>, etm: bool, pub seq: u64 }
/// Both directions' read states, client first, from the master secret.
pub fn old_keys(ver: u16, s: Suite, etm: bool, master: &[u8], cr: &[u8; 32], sr: &[u8; 32]) -> Option<[Old; 2]> {
    if !s.usable() || ver < 0x0301 { return None; }
    let (mk, iv) = match s.enc { Enc::Gcm | Enc::Ccm | Enc::Ccm8 => (0, 4), Enc::ChaCha => (0, 12), Enc::Cbc => (s.mac.len(), if ver == 0x0301 { 16 } else { 0 }), Enc::Null => (s.mac.len(), 0) };
    let kl = if s.enc == Enc::Null { 0 } else { s.key };
    let kb = prf(ver, s.hash, master, "key expansion", &[sr, cr], 2 * (mk + kl + iv));
    let part = |c: usize| {
        let (m, k, i) = (c * mk, 2 * mk + c * kl, 2 * (mk + kl) + c * iv);
        let key = kb[k..k + kl].to_vec();
        Old { ver, enc: s.enc, aead: Aead::new(s.enc, &key), key, iv: kb[i..i + iv].to_vec(), mac: s.mac, mac_key: kb[m..m + mk].to_vec(), etm: etm && s.enc == Enc::Cbc, seq: 0 }
    };
    Some([part(0), part(1)])
}
impl Old {
    /// Decrypts one record. `wire_ver` is the record header's version, `seq` the 64-bit sequence (epoch included for DTLS).
    pub fn open(&mut self, seq: u64, typ: u8, wire_ver: u16, d: &[u8]) -> Option<Vec<u8>> {
        let mut a = [0u8; 11];
        a[..8].copy_from_slice(&seq.to_be_bytes()); a[8] = typ; a[9..].copy_from_slice(&wire_ver.to_be_bytes());
        self.open_with(seq, &a, d)
    }
    /// `pre` is the authenticated pseudo-header up to the length.
    pub fn open_with(&mut self, seq: u64, pre: &[u8], d: &[u8]) -> Option<Vec<u8>> {
        let hdr = |n: usize| [pre, &(n as u16).to_be_bytes()].concat();
        if let Some(k) = &self.aead {
            if self.enc == Enc::ChaCha { return k.open(&xor_nonce(&self.iv, seq), &hdr(d.len().checked_sub(16)?), d); }
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.iv);
            n[4..].copy_from_slice(d.get(..8)?);
            return k.open(&n, &hdr(d.len().checked_sub(8 + k.tag())?), &d[8..]);
        }
        let ml = self.mac.len();
        if self.enc == Enc::Null {
            let (b, m) = d.split_at(d.len().checked_sub(ml)?);
            return (self.mac.hmac(&self.mac_key, &[&hdr(b.len()), b]) == m).then(|| b.to_vec());
        }
        let mut d = d;
        if self.etm {
            let (b, m) = d.split_at(d.len().checked_sub(ml)?);
            if self.mac.hmac(&self.mac_key, &[&hdr(b.len()), b]) != m { return None; }
            d = b;
        }
        let iv = if self.ver >= 0x0302 { let (i, r) = d.split_at_checked(16)?; d = r; i.to_vec() } else { let i = std::mem::take(&mut self.iv); self.iv = d.get(d.len().checked_sub(16)?..)?.to_vec(); i };
        if d.is_empty() || d.len() % 16 != 0 { return None; }
        let mut v = d.to_vec();
        macro_rules! cbc { ($c:ty) => {{ let mut c = cbc::Decryptor::<$c>::new_from_slices(&self.key, &iv).ok()?; for b in v.chunks_exact_mut(16) { c.decrypt_block_mut(GenericArray::from_mut_slice(b)); } }}; }
        if self.key.len() == 16 { cbc!(aes::Aes128) } else { cbc!(aes::Aes256) }
        let pad = *v.last()? as usize;
        let n = v.len().checked_sub(pad + 1)?;
        if v[n..].iter().any(|x| *x as usize != pad) { return None; }
        v.truncate(n);
        if !self.etm {
            let m = v.split_off(v.len().checked_sub(ml)?);
            if self.mac.hmac(&self.mac_key, &[&hdr(v.len()), &v]) != m { return None; }
        }
        Some(v)
    }
}

/// Traffic keys of one TLS 1.3 epoch.
pub struct New { pub secret: Vec<u8>, pub hash: Hash, pub enc: Enc, pub aead: Aead, pub iv: Vec<u8>, pub klen: usize, pub prefix: &'static str, pub seq: u64 }
impl New {
    pub fn new(s: Suite, secret: &[u8], prefix: &'static str) -> Option<New> {
        if !s.usable() || secret.len() != s.hash.len() { return None; }
        let key = s.hash.expand_label(secret, prefix, "key", s.key);
        Some(New { secret: secret.to_vec(), hash: s.hash, enc: s.enc, aead: Aead::new(s.enc, &key)?, iv: s.hash.expand_label(secret, prefix, "iv", 12), klen: s.key, prefix, seq: 0 })
    }
    /// Keys after a KeyUpdate.
    pub fn next(&self) -> Option<New> {
        let sec = self.hash.expand_label(&self.secret, self.prefix, "traffic upd", self.hash.len());
        New::new(Suite { kx: Kx::Other, enc: self.enc, key: self.klen, mac: self.hash, hash: self.hash }, &sec, self.prefix)
    }
    /// Decrypts a record, returning its real content type and plaintext.
    pub fn open(&self, seq: u64, hdr: &[u8], d: &[u8]) -> Option<(u8, Vec<u8>)> {
        let mut v = self.aead.open(&xor_nonce(&self.iv, seq), hdr, d)?;
        while v.last() == Some(&0) { v.pop(); }
        Some((v.pop()?, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::unhex;
    fn h(s: &str) -> Vec<u8> { unhex(&s.replace([' ', '\n'], "")).unwrap() }
    #[test]
    fn rfc8448_server_handshake_keys() {
        // RFC 8448 section 3, server handshake traffic secret.
        let s = h("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        assert_eq!(Hash::Sha256.expand_label(&s, "tls13 ", "key", 16), h("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(Hash::Sha256.expand_label(&s, "tls13 ", "iv", 12), h("5d313eb2671276ee13000b30"));
    }
    #[test]
    fn rfc8448_application_record() {
        // RFC 8448 section 3, client application data: bytes 00..31.
        let s = h("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
        let n = New::new(suite(0x1301).unwrap(), &s, "tls13 ").unwrap();
        assert_eq!(n.iv, h("5b78923dee08579033e523d9"));
        let rec = h("1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21694915e4");
        let (t, p) = n.open(0, &rec[..5], &rec[5..]).unwrap();
        assert_eq!((t, p), (23, (0u8..50).collect()));
        assert!(n.open(1, &rec[..5], &rec[5..]).is_none());
    }
    #[test]
    fn suites() {
        let s = suite(0xc030).unwrap();
        assert_eq!((s.kx, s.enc, s.key, s.hash), (Kx::Ecdhe, Enc::Gcm, 32, Hash::Sha384));
        assert_eq!(suite(0xc0a8).unwrap().enc, Enc::Ccm8);
        assert!(!suite(0x000a).unwrap().usable());
        assert!(suite(0xdead).is_none());
    }
}
