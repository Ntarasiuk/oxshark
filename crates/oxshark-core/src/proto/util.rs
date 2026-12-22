//! Small helpers shared by the table-driven dissectors.
use crate::dissect::*;
use crate::field::*;

/// Adds consecutive fields of the given byte sizes, big-endian; returns the offset after the last one.
pub fn seq<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: &[(&'static Field, usize)]) -> R<usize> { seq_as(cx, b, o, l, false) }
/// Little-endian [`seq`].
pub fn seq_le<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: &[(&'static Field, usize)]) -> R<usize> { seq_as(cx, b, o, l, true) }
pub fn seq_as<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, l: &[(&'static Field, usize)], le: bool) -> R<usize> {
    for &(f, n) in l { any(cx, f, b, o, n, le)?; o += n; }
    Ok(o)
}
/// Adds one field, decoding `n` bytes the way its type asks for.
pub fn any<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize, le: bool) -> R {
    match f.ty {
        Ty::Uint | Ty::Bool | Ty::Frame if (1..=8).contains(&n) => { cx.num(f, b, o, n, le)?; }
        Ty::Int if (1..=8).contains(&n) => { if le { cx.le_i(f, b, o, n)?; } else { cx.be_i(f, b, o, n)?; } }
        Ty::Float => { let v = match (n, le) { (4, false) => f32::from_bits(b.be32(o)?) as f64, (4, true) => f32::from_bits(b.le32(o)?) as f64, (_, false) => f64::from_bits(b.be64(o)?), _ => f64::from_bits(b.le64(o)?) }; cx.add(f, b, o, n, Value::F(v)); }
        Ty::Ipv4 if n == 4 => { cx.ip4(f, b, o)?; }
        Ty::Ipv6 if n == 16 => { cx.ip6(f, b, o)?; }
        Ty::Mac if n == 6 => { cx.mac(f, b, o)?; }
        Ty::Str => { cx.str(f, b, o, n)?; }
        Ty::Bytes => { if n > 0 { cx.bytes(f, b, o, n)?; } }
        _ => { b.bytes(o, n)?; cx.add(f, b, o, n, Value::None); }
    }
    Ok(())
}
pub fn v4(a: [u8; 4]) -> std::net::Ipv4Addr { a.into() }
pub fn v6(a: [u8; 16]) -> std::net::Ipv6Addr { a.into() }
/// Name of `v` or a fallback.
pub fn name(f: &Field, v: u64) -> &'static str { f.lookup(v).unwrap_or("Unknown") }
/// Colon-separated hex of a byte range (EUI-64, WWN).
pub fn colon<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize, rev: bool) -> R {
    let mut v = b.bytes(o, n)?.to_vec(); if rev { v.reverse(); }
    if cx.mode != Mode::Index { cx.add_str(f, b, o, n, &mac_str(&v)); }
    Ok(())
}
/// Dotted OID from its BER content octets.
pub fn oid(v: &[u8]) -> String {
    let (mut s, mut n, mut first) = (String::new(), 0u64, true);
    for &c in v {
        n = n.wrapping_shl(7) | (c & 0x7f) as u64;
        if c & 0x80 != 0 { continue; }
        if first { let a = (n / 40).min(2); s = format!("{a}.{}", n - a * 40); first = false; } else { s.push_str(&format!(".{n}")); }
        n = 0;
    }
    s
}
/// Runs `f` on an encapsulated packet without letting it touch the outer columns.
pub fn quiet<'a>(cx: &mut Cx<'a>, f: impl FnOnce(&mut Cx<'a>)) {
    let save = (cx.src, cx.dst, cx.protocol, cx.info.clone(), cx.sport, cx.dport);
    f(cx);
    (cx.src, cx.dst, cx.protocol, cx.info, cx.sport, cx.dport) = save;
}
/// `prefix` + protocol name as a static string (there are only as many as there are protocols).
pub fn prefixed(prefix: &str, p: &str) -> &'static str {
    static M: std::sync::LazyLock<std::sync::RwLock<hashbrown::HashSet<&'static str>>> = std::sync::LazyLock::new(Default::default);
    let s = format!("{prefix}{p}");
    if let Some(x) = M.read().ok().and_then(|m| m.get(s.as_str()).copied()) { return x; }
    let Ok(mut m) = M.write() else { return "" };
    if let Some(x) = m.get(s.as_str()) { return x; }
    let x: &'static str = Box::leak(s.into_boxed_str()); m.insert(x); x
}
/// Digits packed low nibble first, stopping at a filler.
pub fn bcd(v: &[u8]) -> String {
    let mut s = String::with_capacity(v.len() * 2);
    for c in v { for n in [c & 15, c >> 4] { if n == 15 { return s; } s.push(char::from_digit(n as u32, 16).unwrap()); } }
    s
}
/// Mobile country and network code from their 3-byte packing.
pub fn plmn(v: [u8; 3]) -> (String, String) {
    let d = |n: u8| char::from_digit(n as u32, 16).unwrap();
    let mcc: String = [d(v[0] & 15), d(v[0] >> 4), d(v[1] & 15)].iter().collect();
    let mut mnc: String = [d(v[2] & 15), d(v[2] >> 4)].iter().collect();
    if v[1] >> 4 != 15 { mnc.push(d(v[1] >> 4)); }
    (mcc, mnc)
}
/// Length-prefixed labels joined with dots (APN, DNS name encoding).
pub fn labels(v: &[u8]) -> String {
    let (mut o, mut s) = (0, String::new());
    while o < v.len() { let l = v[o] as usize; if l == 0 { break; } if !s.is_empty() { s.push('.'); } s.push_str(&String::from_utf8_lossy(&v[o + 1..(o + 1 + l).min(v.len())])); o += 1 + l; }
    s
}
/// Seconds since 1900 as nanoseconds since the Unix epoch.
pub fn ntp_secs(v: u32) -> Value<'static> { Value::T((v as i64 - 2_208_988_800 + if v >> 31 == 0 { 1 << 32 } else { 0 }) * 1_000_000_000) }
/// True if the checksum over the IP pseudo header and `b` is valid.
pub fn pseudo_ok(cx: &Cx, proto: u8, b: Buf) -> bool {
    let (l, p) = ((b.len() as u32).to_be_bytes(), [0, 0, 0, proto]);
    match (&cx.src, &cx.dst) { (Addr::V4(s), Addr::V4(d)) => super::ip::checksum(&[s, d, &l, &p, b.d]) == 0, (Addr::V6(s), Addr::V6(d)) => super::ip::checksum(&[s, d, &l, &p, b.d]) == 0, _ => true }
}
/// Checksum field with its generated status (`ok`: None = not verified).
pub fn cksum<'a>(cx: &mut Cx<'a>, f: &'static Field, st: &'static Field, b: Buf<'a>, o: usize, ok: Option<bool>) -> R {
    cx.be(f, b, o, 2)?;
    let n = last(cx);
    match ok { Some(true) => append!(cx, n, " [correct]"), Some(false) => append!(cx, n, " [incorrect]"), None => append!(cx, n, " [unverified]") }
    cx.gen(st, Value::U(match ok { Some(false) => 0, Some(true) => 1, None => 2 })); Ok(())
}
/// ISO 8473 Fletcher checksum over data that includes its check octets.
pub fn fletcher(d: &[u8]) -> bool { let (mut a, mut b) = (0u32, 0u32); for &x in d { a = (a + x as u32) % 255; b = (b + a) % 255; } a == 0 && b == 0 }
/// The node added last, or NOP when the current mode keeps no tree.
pub fn last(cx: &Cx) -> N { cx.nodes.len().checked_sub(1).unwrap_or(NOP) }
