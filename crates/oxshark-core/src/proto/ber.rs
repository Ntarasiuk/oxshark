//! BER/DER reader (ITU-T X.690) and a small table-driven walker for ASN.1 types.
use crate::dissect::*;
use crate::field::*;
use crate::stream::Frame;

fields! {
    BER = proto("ber", "Basic Encoding Rules (ASN.1 X.690)", "BER");
    PAD = uint("ber.bitstring.padding", "Padding");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&BER, ber)] };

/// One element. `id` is the identifier octet; numbers above 30 are in `num` only.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tlv { pub id: u8, pub num: u32, pub off: usize, pub body: usize, pub end: usize, /** End of the contents (before any end-of-contents octets). */ pub stop: usize }
impl Tlv {
    pub fn len(&self) -> usize { self.stop - self.body }
    pub fn full(&self) -> usize { self.end - self.off }
}
/// Reads the element at `o`; its contents must lie within `d`.
pub fn tlv(d: &[u8], o: usize) -> R<Tlv> { tlv_at(d, o, 0) }
fn head(d: &[u8], o: usize) -> R<(u8, u32, usize, Option<usize>)> {
    let id = *d.get(o).ok_or(Short)?;
    let mut p = o + 1;
    let mut num = (id & 31) as u32;
    if num == 31 {
        num = 0;
        loop { let c = *d.get(p).ok_or(Short)?; p += 1; if num >> 25 != 0 { return Err(Short); } num = num << 7 | (c & 127) as u32; if c & 128 == 0 { break; } }
    }
    let l = *d.get(p).ok_or(Short)?; p += 1;
    if l < 128 { return Ok((id, num, p, Some(l as usize))); }
    let k = (l & 127) as usize;
    if k == 0 { return if id & 32 != 0 { Ok((id, num, p, None)) } else { Err(Short) }; }
    let mut n = 0usize;
    for c in d.get(p..p + k).ok_or(Short)? { if n >> 32 != 0 { return Err(Short); } n = n << 8 | *c as usize; }
    Ok((id, num, p + k, Some(n)))
}
fn tlv_at(d: &[u8], o: usize, depth: u8) -> R<Tlv> {
    let (id, num, body, n) = head(d, o)?;
    if let Some(n) = n { let end = body + n; return if end <= d.len() { Ok(Tlv { id, num, off: o, body, end, stop: end }) } else { Err(Short) }; }
    // Indefinite length: skip elements up to the end-of-contents marker.
    if depth > 24 { return Err(Short); }
    let mut p = body;
    while d.get(p..p + 2).ok_or(Short)? != [0, 0] { p = tlv_at(d, p, depth + 1)?.end; }
    Ok(Tlv { id, num, off: o, body, end: p + 2, stop: p })
}
/// Reads the element at `o` and checks its identifier.
pub fn want(d: &[u8], o: usize, id: u8) -> R<Tlv> { let t = tlv(d, o)?; if t.id == id { Ok(t) } else { Err(Short) } }
/// The elements inside `t`, stopping at the first malformed one.
pub fn items<'a>(d: &'a [u8], t: Tlv) -> impl Iterator<Item = Tlv> + 'a {
    let d = &d[..t.stop]; let mut o = t.body;
    std::iter::from_fn(move || { if o >= d.len() { return None; } match tlv(d, o) { Ok(x) => { o = x.end; Some(x) } Err(_) => { o = usize::MAX; None } } })
}
/// Two's complement contents; values wider than 64 bits keep their low bits.
pub fn ival(d: &[u8], t: Tlv) -> i64 {
    let b = &d[t.body..t.stop];
    b.iter().fold(if b.first().is_some_and(|c| c & 128 != 0) { -1 } else { 0 }, |v, c| v << 8 | *c as i64)
}
pub fn oid(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let mut v = 0u64;
    let mut first = true;
    for c in b {
        v = v << 7 | (c & 127) as u64;
        if c & 128 != 0 { continue; }
        if first { let a = (v / 40).min(2); let _ = write!(s, "{a}.{}", v - a * 40); first = false; } else { let _ = write!(s, ".{v}"); }
        v = 0;
    }
    s
}
/// `YYYYMMDDHHMMSS[.fff]Z` or `YYMMDDHHMM[SS]Z` as Unix nanoseconds.
pub fn gtime(b: &[u8]) -> Option<i64> {
    let n = b.iter().take_while(|c| c.is_ascii_digit()).count();
    let g = |o: usize, l: usize| b[o..o + l].iter().fold(0u32, |v, c| v * 10 + (c - b'0') as u32);
    let (y, o) = match n { 14 | 12 if n == 14 || b.len() != 13 => (g(0, 4) as i64, 4), 10 | 12 => { let y = g(0, 2) as i64; (if y < 50 { 2000 + y } else { 1900 + y }, 2) } _ => return None };
    let s = if n >= o + 10 { g(o + 8, 2) } else { 0 };
    let (m, d, h, mi) = (g(o, 2), g(o + 2, 2), g(o + 4, 2), g(o + 6, 2));
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 { return None; }
    Some(from_civil(y, m, d, h, mi, s))
}
/// TCP framing for protocols that send bare BER messages starting with SEQUENCE.
pub fn frame(d: &[u8]) -> Frame {
    if d[0] != 0x30 { return Frame::Reject; }
    match head(d, 0) {
        Ok((_, _, p, Some(n))) if n < 1 << 24 => if d.len() < p + n { Frame::Need(p + n) } else { Frame::Pdu(p + n) },
        Ok(_) => match tlv(d, 0) { Ok(t) => Frame::Pdu(t.end), Err(_) if d.len() < 1 << 20 => Frame::Need(0), _ => Frame::Reject },
        Err(_) => if d.len() < 8 { Frame::Need(0) } else { Frame::Reject },
    }
}

/// How to show an ASN.1 value.
pub enum Asn {
    Int(&'static Field), Uint(&'static Field), Bool(&'static Field), Str(&'static Field), Bytes(&'static Field), Oid(&'static Field), Time(&'static Field),
    /// BIT STRING with named bits, most significant first.
    Bits(&'static Field, &'static [&'static Field]),
    Seq(&'static Field, &'static [M]),
    /// The number of items, then each item.
    SeqOf(&'static Field, &'static Asn),
    Via(for<'a> fn(&mut Cx<'a>, Buf<'a>, Tlv) -> R),
}
/// SEQUENCE member: identifier octet, and whether the type's own tag follows inside it (EXPLICIT).
pub struct M(pub u8, pub bool, pub Asn);

impl<'a> Cx<'a> {
    pub fn asn_int(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> i64 { let v = ival(b.d, t); self.add(f, b, t.body, t.len(), Value::I(v)); v }
    pub fn asn_uint(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> u64 { let v = ival(b.d, t) as u64; let v = if t.len() <= 4 { v as u32 as u64 } else { v }; self.add(f, b, t.body, t.len(), Value::U(v)); v }
    pub fn asn_str(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> &'a str { let s = self.utf8(&b.d[t.body..t.stop]); self.add(f, b, t.body, t.len(), Value::S(s)); s }
    pub fn asn_bytes(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> N { self.add(f, b, t.body, t.len(), Value::Y(&b.d[t.body..t.stop])) }
    pub fn asn_bool(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> bool { let v = ival(b.d, t) != 0; self.add(f, b, t.body, t.len(), Value::B(v)); v }
    pub fn asn_oid(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> String { let s = oid(&b.d[t.body..t.stop]); self.add_str(f, b, t.body, t.len(), &s); s }
    /// Element count node, labelled "N items".
    pub fn asn_count(&mut self, f: &'static Field, b: Buf<'a>, t: Tlv) -> N {
        let n = items(b.d, t).count();
        let k = self.add(f, b, t.body, t.len(), Value::U(n as u64));
        crate::label!(self, k, "{}: {n} item{}", f.label, if n == 1 { "" } else { "s" });
        k
    }
    /// Shows element `t` as described by `a`.
    pub fn asn(&mut self, a: &'static Asn, b: Buf<'a>, t: Tlv) -> R {
        if self.depth > 60 { return Err(Short); }
        match a {
            Asn::Int(f) => { self.asn_int(f, b, t); }
            Asn::Uint(f) => { self.asn_uint(f, b, t); }
            Asn::Bool(f) => { self.asn_bool(f, b, t); }
            Asn::Str(f) => { self.asn_str(f, b, t); }
            Asn::Bytes(f) => { self.asn_bytes(f, b, t); }
            Asn::Oid(f) => { self.asn_oid(f, b, t); }
            Asn::Time(f) => { if let Some(v) = gtime(&b.d[t.body..t.stop]) { self.add(f, b, t.body, t.len(), Value::T(v)); } }
            Asn::Bits(f, bits) => {
                if t.len() == 0 { return Err(Short); }
                self.be(&PAD, b, t.body, 1)?;
                self.bytes(f, b, t.body + 1, t.len() - 1)?;
                self.open();
                for (i, f) in bits.iter().enumerate() { let o = t.body + 1 + i / 8; if o >= t.stop { break; } self.bits(f, b, o, 1, 0x80 >> (i % 8))?; }
                self.close();
            }
            Asn::Seq(f, ms) => {
                self.add(f, b, t.off, t.full(), Value::None);
                self.open();
                let inner = b.sub(0, t.stop);
                let mut o = t.body;
                while o < t.stop {
                    let x = tlv(inner.d, o)?;
                    if let Some(m) = ms.iter().find(|m| m.0 == x.id) { if m.1 { let y = tlv(&inner.d[..x.stop], x.body)?; self.asn(&m.2, inner, y)?; } else { self.asn(&m.2, inner, x)?; } }
                    o = x.end;
                }
                self.close();
            }
            Asn::SeqOf(f, of) => { self.asn_count(f, b, t); self.open(); for x in items(b.d, t) { self.asn(of, b, x)?; } self.close(); }
            Asn::Via(f) => f(self, b, t)?,
        }
        Ok(())
    }
}

/// Untyped view, for elements no other dissector claims.
fn ber<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&BER, b, b.len()); let mut o = 0; while o < b.len() { let t = tlv(b.d, o)?; dump(cx, b, t); o = t.end; } Ok(()) }
fn dump<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) {
    let cl = ["Universal", "Application", "Context", "Private"][(t.id >> 6) as usize];
    let k = text!(cx, b, t.off, t.full(), "{cl} {}, {} bytes", t.num, t.len());
    if t.id & 32 != 0 { if cx.depth < 40 { cx.open(); for x in items(b.d, t) { dump(cx, b, x); } cx.close(); } }
    else { match t.id { 2 | 10 => append!(cx, k, ": {}", ival(b.d, t)), 6 => append!(cx, k, ": {}", oid(&b.d[t.body..t.stop])), _ => append!(cx, k, ": {}", escape(&String::from_utf8_lossy(&b.d[t.body..t.stop.min(t.body + 64)]))) } }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn lengths() {
        assert_eq!(tlv(&[4, 2, 1, 2], 0).unwrap(), Tlv { id: 4, num: 4, off: 0, body: 2, end: 4, stop: 4 });
        assert_eq!(tlv(&[4, 0x81, 1, 9], 0).unwrap().body, 3);
        assert!(tlv(&[4, 3, 1, 2], 0).is_err() && tlv(&[4], 0).is_err() && tlv(&[], 0).is_err() && tlv(&[4, 0x89, 255, 255, 255, 255, 255, 255, 255, 255, 255], 0).is_err());
        assert_eq!(tlv(&[0x5f, 0x81, 1, 0], 0).unwrap().num, 129);
    }
    #[test] fn indefinite() {
        let t = tlv(&[0x30, 0x80, 2, 1, 5, 0, 0, 7], 0).unwrap();
        assert_eq!((t.stop, t.end), (5, 7));
        assert!(tlv(&[0x30, 0x80].repeat(5000), 0).is_err());
    }
    #[test] fn ints() { let i = |b: &[u8]| ival(b, tlv(b, 0).unwrap()); assert_eq!(i(&[2, 1, 255]), -1); assert_eq!(i(&[2, 2, 0, 200]), 200); assert_eq!(i(&[2, 0]), 0); }
    #[test] fn oids() { assert_eq!(oid(&[0x2b, 6, 1, 2, 1]), "1.3.6.1.2.1"); assert_eq!(oid(&[0x88, 0x37, 3]), "2.999.3"); assert_eq!(oid(&[]), ""); }
    #[test] fn times() { assert_eq!(gtime(b"19700101000001Z"), Some(1_000_000_000)); assert_eq!(gtime(b"700101000001Z"), Some(1_000_000_000)); assert_eq!(gtime(b"1970"), None); assert_eq!(gtime(b"19701301000001Z"), None); }
}
