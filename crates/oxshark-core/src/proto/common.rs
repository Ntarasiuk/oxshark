//! Helpers shared by the application-protocol modules: GUIDs, FILETIMEs, BER and decoder metadata lookup.
use crate::dissect::*;
use crate::field::{Field, Value};
use crate::stream::{Meta, Pdu, Val};

/// Text form of a GUID; the first three groups are little-endian when `le`.
pub fn guid_str(d: &[u8], le: bool) -> String {
    let mut g = [0u8; 16];
    for (a, b) in g.iter_mut().zip(d) { *a = *b; }
    if le { g[..4].reverse(); g[4..6].reverse(); g[6..8].reverse(); }
    let h = crate::field::hexstr(&g);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}
pub fn guid<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, le: bool) -> R<&'a [u8]> {
    let d = b.bytes(o, 16)?;
    if !matches!(cx.mode, Mode::Index | Mode::Columns) { let s = guid_str(d, le); cx.add_str(f, b, o, 16, &s); }
    Ok(d)
}
/// Windows FILETIME (100 ns units since 1601) as nanoseconds since the Unix epoch.
pub fn filetime(v: u64) -> i64 { (v as i64).wrapping_sub(116_444_736_000_000_000).saturating_mul(100) }
pub fn nttime<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R {
    let v = b.le64(o)?;
    if v != 0 && v < i64::MAX as u64 { cx.add(f, b, o, 8, Value::T(filetime(v))); } else { let n = cx.add(f, b, o, 8, Value::T(0)); label!(cx, n, "{}: {}", f.label, if v == 0 { "No time specified (0)" } else { "Infinity" }); }
    Ok(())
}
pub fn unix_time<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, secs: i64, nanos: i64, len: usize) { cx.add(f, b, o, len, Value::T(secs.saturating_mul(1_000_000_000).saturating_add(nanos))); }

/// BER tag, header length and content length (clamped to the buffer) at `o`.
pub fn ber(b: Buf, o: usize) -> R<(u8, usize, usize)> {
    let t = b.u8(o)?;
    let l = b.u8(o + 1)? as usize;
    let (h, l) = if l < 0x80 { (2, l) } else if l == 0x80 { (2, b.len().saturating_sub(o + 2)) } else { let n = l & 0x7f; if n > 4 { return Err(Short); } (2 + n, b.be(o + 2, n)? as usize) };
    Ok((t, h, l.min(b.len().saturating_sub(o + h))))
}
pub fn oid(d: &[u8]) -> String {
    let (mut s, mut v, mut first) = (String::new(), 0u64, true);
    for c in d {
        v = v.wrapping_shl(7) | (c & 0x7f) as u64;
        if c & 0x80 == 0 {
            use std::fmt::Write;
            if first { let a = (v / 40).min(2); let _ = write!(s, "{a}.{}", v - a * 40); first = false; } else { let _ = write!(s, ".{v}"); }
            v = 0;
        }
    }
    s
}

/// Generated values a decoder attached to a message, or a run of them belonging to one of its parts.
#[derive(Clone, Copy, Default)]
pub struct Kv<'a>(pub &'a [(&'static Field, Val)]);
impl<'a> Kv<'a> {
    pub fn of(cx: &Cx<'a>) -> Kv<'a> { Kv(cx.pdu.and_then(|p| p.meta.as_deref()).map_or(&[], |m| &m.kv)) }
    pub fn get(&self, f: &'static Field) -> Option<&'a Val> { self.0.iter().find(|k| std::ptr::eq(k.0, f)).map(|k| &k.1) }
    pub fn u(&self, f: &'static Field) -> Option<u64> { match self.get(f) { Some(Val::U(v)) => Some(*v), _ => None } }
    pub fn s(&self, f: &'static Field) -> Option<&'a str> { match self.get(f) { Some(Val::S(v)) => Some(v), _ => None } }
    /// Entries following marker `(f, id)`, up to the next `f` marker.
    pub fn part(&self, f: &'static Field, id: u64) -> Kv<'a> {
        let Some(i) = self.0.iter().position(|k| std::ptr::eq(k.0, f) && matches!(k.1, Val::U(v) if v == id)) else { return Kv(&[]) };
        let r = &self.0[i + 1..];
        Kv(&r[..r.iter().position(|k| std::ptr::eq(k.0, f)).unwrap_or(r.len())])
    }
    /// Adds a generated node for `f` when the decoder supplied one.
    pub fn show(&self, cx: &mut Cx<'a>, f: &'static Field) {
        if let Some(v) = self.get(f) { cx.gen(f, match v { Val::U(v) => Value::U(*v), Val::S(s) => Value::S(s), Val::D(d) => Value::D(*d), Val::B(b) => Value::B(*b), Val::Y(y) => Value::Y(y) }); }
    }
}
/// Finds the later message that answers this one: its part `(id_f, id)` carries `(to_f, this frame)`.
pub fn reply<'a>(cx: &Cx<'a>, id_f: &'static Field, id: u64, to_f: &'static Field) -> Option<(&'a Pdu, Kv<'a>)> {
    if matches!(cx.mode, Mode::Index | Mode::Columns) { return None; }
    let s = cx.stream?;
    let k = s.pdus.partition_point(|p| p.pkt < cx.pkt);
    s.pdus[k..].iter().take(8192).filter(|p| p.dir != cx.dir).find_map(|p| {
        let kv = Kv(p.meta.as_deref().map_or(&[][..], |m| &m.kv)).part(id_f, id);
        (kv.u(to_f) == Some(cx.pkt as u64 + 1)).then_some((p, kv))
    })
}
/// Adds the "response in" node to a request.
pub fn response_in<'a>(cx: &mut Cx<'a>, id_f: &'static Field, id: u64, to_f: &'static Field, in_f: &'static Field) {
    if let Some((p, _)) = reply(cx, id_f, id, to_f) { cx.gen(in_f, Value::U(p.pkt as u64 + 1)); }
}
/// Outstanding requests by transaction id.
pub struct Pending<T = ()>(pub hashbrown::HashMap<u64, (u32, i64, T)>);
impl<T> Default for Pending<T> { fn default() -> Self { Pending(Default::default()) } }
impl<T> Pending<T> {
    pub fn put(&mut self, id: u64, pkt: u32, ts: i64, v: T) { if self.0.len() < 1 << 16 { self.0.insert(id, (pkt, ts, v)); } }
    /// Records which request `id` answers, and how long it took.
    pub fn take(&mut self, id: u64, ts: i64, m: &mut Meta, to_f: &'static Field, time_f: &'static Field) -> Option<T> {
        let (p, t, v) = self.0.remove(&id)?;
        m.kv.push((to_f, Val::U(p as u64 + 1)));
        m.kv.push((time_f, Val::D(ts - t)));
        Some(v)
    }
}
/// Whole messages delimited by a length read with `len`; `min` header bytes are needed first.
pub fn fixed(d: &[u8], min: usize, len: impl Fn(&[u8]) -> Option<usize>) -> crate::stream::Frame {
    use crate::stream::Frame::*;
    if d.len() < min { return Need(min); }
    match len(d) { Some(n) if n >= min && n <= 64 << 20 => if d.len() < n { Need(n) } else { Pdu(n) }, _ => Reject }
}
pub fn be32(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?)) }
pub fn le32(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?)) }
pub fn be16(d: &[u8], o: usize) -> Option<u16> { Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?)) }
pub fn le16(d: &[u8], o: usize) -> Option<u16> { Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?)) }
pub fn le64(d: &[u8], o: usize) -> Option<u64> { Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?)) }
pub fn utf16s(d: &[u8]) -> String { char::decode_utf16(d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0)).map(|c| c.unwrap_or('\u{fffd}')).collect() }
/// Printable text line at the start of `d` (without CRLF) and the bytes it spans.
pub fn line(d: &[u8]) -> Option<(&[u8], usize)> { let i = memchr::memchr(b'\n', d)?; Some((d[..i].strip_suffix(b"\r").unwrap_or(&d[..i]), i + 1)) }

pub fn ntstatus(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "STATUS_SUCCESS", 0x102 => "STATUS_TIMEOUT", 0x103 => "STATUS_PENDING", 0x104 => "STATUS_REPARSE", 0x105 => "STATUS_MORE_ENTRIES", 0x107 => "STATUS_SOME_NOT_MAPPED", 0x10b => "STATUS_NOTIFY_CLEANUP", 0x10c => "STATUS_NOTIFY_ENUM_DIR",
        0x80000005 => "STATUS_BUFFER_OVERFLOW", 0x80000006 => "STATUS_NO_MORE_FILES", 0x8000001a => "STATUS_NO_MORE_ENTRIES", 0x8000002d => "STATUS_STOPPED_ON_SYMLINK",
        0xc0000001 => "STATUS_UNSUCCESSFUL", 0xc0000002 => "STATUS_NOT_IMPLEMENTED", 0xc0000003 => "STATUS_INVALID_INFO_CLASS", 0xc0000004 => "STATUS_INFO_LENGTH_MISMATCH", 0xc0000008 => "STATUS_INVALID_HANDLE",
        0xc000000d => "STATUS_INVALID_PARAMETER", 0xc000000e => "STATUS_NO_SUCH_DEVICE", 0xc000000f => "STATUS_NO_SUCH_FILE", 0xc0000010 => "STATUS_INVALID_DEVICE_REQUEST", 0xc0000011 => "STATUS_END_OF_FILE",
        0xc0000016 => "STATUS_MORE_PROCESSING_REQUIRED", 0xc0000022 => "STATUS_ACCESS_DENIED", 0xc0000023 => "STATUS_BUFFER_TOO_SMALL", 0xc0000033 => "STATUS_OBJECT_NAME_INVALID", 0xc0000034 => "STATUS_OBJECT_NAME_NOT_FOUND",
        0xc0000035 => "STATUS_OBJECT_NAME_COLLISION", 0xc000003a => "STATUS_OBJECT_PATH_NOT_FOUND", 0xc0000043 => "STATUS_SHARING_VIOLATION", 0xc0000054 => "STATUS_FILE_LOCK_CONFLICT", 0xc0000055 => "STATUS_LOCK_NOT_GRANTED",
        0xc0000056 => "STATUS_DELETE_PENDING", 0xc0000061 => "STATUS_PRIVILEGE_NOT_HELD", 0xc0000064 => "STATUS_NO_SUCH_USER", 0xc000006a => "STATUS_WRONG_PASSWORD", 0xc000006d => "STATUS_LOGON_FAILURE", 0xc000006e => "STATUS_ACCOUNT_RESTRICTION",
        0xc0000071 => "STATUS_PASSWORD_EXPIRED", 0xc0000072 => "STATUS_ACCOUNT_DISABLED", 0xc0000073 => "STATUS_NONE_MAPPED", 0xc000007e => "STATUS_RANGE_NOT_LOCKED", 0xc000007f => "STATUS_DISK_FULL", 0xc000009a => "STATUS_INSUFFICIENT_RESOURCES",
        0xc00000ac => "STATUS_PIPE_NOT_AVAILABLE", 0xc00000ae => "STATUS_PIPE_BUSY", 0xc00000b0 => "STATUS_PIPE_DISCONNECTED", 0xc00000b5 => "STATUS_IO_TIMEOUT", 0xc00000ba => "STATUS_FILE_IS_A_DIRECTORY", 0xc00000bb => "STATUS_NOT_SUPPORTED",
        0xc00000c9 => "STATUS_NETWORK_NAME_DELETED", 0xc00000cc => "STATUS_BAD_NETWORK_NAME", 0xc00000d0 => "STATUS_REQUEST_NOT_ACCEPTED", 0xc0000101 => "STATUS_DIRECTORY_NOT_EMPTY", 0xc0000103 => "STATUS_NOT_A_DIRECTORY",
        0xc0000120 => "STATUS_CANCELLED", 0xc0000121 => "STATUS_CANNOT_DELETE", 0xc0000128 => "STATUS_FILE_CLOSED", 0xc000014b => "STATUS_PIPE_BROKEN", 0xc000015b => "STATUS_LOGON_TYPE_NOT_GRANTED", 0xc0000184 => "STATUS_INVALID_DEVICE_STATE",
        0xc0000203 => "STATUS_USER_SESSION_DELETED", 0xc0000225 => "STATUS_NOT_FOUND", 0xc0000234 => "STATUS_ACCOUNT_LOCKED_OUT", 0xc0000257 => "STATUS_PATH_NOT_COVERED", 0xc000035c => "STATUS_NETWORK_SESSION_EXPIRED",
        0xc0000275 => "STATUS_NOT_A_REPARSE_POINT", 0xc000019c => "STATUS_FS_DRIVER_REQUIRED", _ => return None,
    })
}
/// CRC-32 (ISO 3309), as used to label opaque handles.
pub fn crc32(d: &[u8]) -> u32 { !d.iter().fold(!0u32, |mut r, b| { r ^= *b as u32; for _ in 0..8 { r = if r & 1 == 1 { r >> 1 ^ 0xedb8_8320 } else { r >> 1 }; } r }) }
/// TLS records inside a protocol that upgraded without a fixed switching point: frames them with the TLS decoder.
#[derive(Default)]
pub struct Tls(Option<Box<dyn crate::stream::Decoder>>);
pub static TLS_MARK: Field = crate::field::uint("tls.x.inside", "");
impl Tls {
    pub fn is(d: &[u8]) -> bool { d.len() >= 2 && matches!(d[0], 20..=23) && d[1] == 3 }
    pub fn frame(&mut self, d: &[u8], cx: &mut crate::stream::FrameCx) -> crate::stream::Frame {
        use crate::stream::Frame;
        let Some(t) = REG.by_name.get("tls") else { return Frame::Pdu(d.len()) };
        if self.0.is_none() { self.0 = t.decoder.map(|c| c()); }
        let r = match (&mut self.0, t.frame) { (Some(c), _) => c.frame(d, cx), (_, Some(f)) => f(d), _ => Frame::Pdu(d.len()) };
        if matches!(r, Frame::Pdu(_)) { cx.meta.kv.push((&TLS_MARK, Val::U(1))); }
        r
    }
    /// Dissects a message framed by [`Tls::frame`]; false when it is something else.
    pub fn show<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> bool { if Kv::of(cx).u(&TLS_MARK).is_none() { return false; } if !cx.call_named("tls", b) { cx.data(b); } true }
}
