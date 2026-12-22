//! HTTP/3 (RFC 9114) and QPACK (RFC 9204), fed with streams by the QUIC decoder.
use super::http3_tables::*;
use super::tls::{notes, Notes};
use super::tls_hs::{grease, varint};
use crate::dissect::*;
use crate::field::*;
use crate::stream::*;
use std::collections::{BTreeMap, HashMap, VecDeque};

fields! {
    HTTP3 = proto("http3", "Hypertext Transfer Protocol Version 3", "HTTP3");
    UNI = none("http3.stream.uni", "Uni Stream");
    UNI_TYPE = hex("http3.stream_uni_type", "Uni Stream Type", 16).vals_fn(stream_name);
    REQ = none("http3.stream", "Request Stream");
    PUSH_ID = uint("http3.push_id", "Push ID");
    FRAME = none("http3.frame", "Frame");
    FTYPE = hex("http3.frame_type", "Type", 16).vals_fn(frame_name);
    FSID = uint("http3.frame_streamid", "Stream ID");
    FLEN = uint("http3.frame_length", "Length");
    FPAY = bytes("http3.frame_payload", "Frame Payload");
    DATA = bytes("http3.data", "Data");
    H_COUNT = uint("http3.headers.count", "Headers Count");
    H_DLEN = uint("http3.headers.decoded_length", "Decoded Headers Length");
    HEADER = none("http3.headers.header", "Header");
    H_NLEN = uint("http3.headers.header.name.length", "Name Length");
    H_NAME = string("http3.header.header.name", "Name");
    H_VLEN = uint("http3.headers.header.value.length", "Value Length");
    H_VALUE = string("http3.headers.header.value", "Value");
    URI = string("http3.request.full_uri", "Full request URI");
    BLOCKED = boolean("http3.header.qpack.blocked", "HEADERS head-of-line-blocked on QPACK encoder stream").flag("True", "False");
    BL_REQ = uint("http3.header.qpack.blocked.rcint", "Required instruction count");
    BL_HAVE = uint("http3.header.qpack.blocked.wcint", "Available instruction count");
    ENC = bytes("http3.qpack.encoder", "QPACK encoder");
    ICNT = uint("http3.qpack.encoder.icnt", "QPACK encoder instruction count");
    ICNT_INC = uint("http3.qpack.encoder.icnt.inc", "QPACK encoder instruction count increment");
    E_IDX = bytes("http3.qpack.encoder.opcode.insert_indexed", "Insert with Name Reference");
    E_REF = hex("http3.qpack.encoder.opcode.insert_indexed.ref", "Name Reference", 16);
    E_IVAL = string("http3.qpack.encoder.opcode.insert_indexed.val", "Value");
    E_IHVAL = bytes("http3.qpack.encoder.opcode.insert_indexed.hval", "Value (Huffman)");
    E_INS = bytes("http3.qpack.encoder.opcode.insert", "Insert with Literal Name");
    E_NAME = string("http3.qpack.encoder.opcode.insert.name", "Literal Name");
    E_HNAME = bytes("http3.qpack.encoder.opcode.insert.hname", "Literal Name (Huffman)");
    E_VAL = string("http3.qpack.encoder.opcode.insert.val", "Value");
    E_HVAL = bytes("http3.qpack.encoder.opcode.insert.hval", "Value (Huffman)");
    E_DUP = bytes("http3.qpack.encoder.opcode.duplicate", "Duplicate");
    E_CAP = bytes("http3.qpack.encoder.opcode.dtable_cap", "Set Dynamic Table Capacity");
    E_CAPV = uint("http3.qpack.encoder.opcode.dtable_cap.val", "Capacity");
    DEC = bytes("http3.qpack.decoder", "QPACK decoder");
    D_ACK = bytes("http3.qpack.decoder.opcode.section_ack", "Section ACK");
    D_ACKID = hex("http3.qpack.decoder.opcode.section_ack.stream_id", "Section ACK stream ID", 16);
    D_CAN = bytes("http3.qpack.decoder.opcode.cancel_stream", "Cancel stream");
    D_CANID = hex("http3.qpack.decoder.opcode.cancel_stream.id", "Cancel stream stream ID", 16);
    D_INC = bytes("http3.qpack.decoder.opcode.icnt_inc", "Instruction count increment");
    D_INCV = uint("http3.qpack.decoder.opcode.icnt_inc.val", "Instruction count increment value");
    SETTINGS = none("http3.settings", "Settings");
    S_ID = hex("http3.settings.id", "Settings Identifier", 16).vals_fn(setting_name);
    S_VAL = uint("http3.settings.value", "Settings Value");
    S_CAP = uint("http3.settings.qpack.max_table_capacity", "Max Table Capacity");
    S_MAX = uint("http3.settings.max_field_section_size", "Max header list size");
    S_BLK = uint("http3.settings.qpack.blocked_streams", "Blocked Streams");
    S_CON = uint("http3.settings.extended_connect", "Extended CONNECT");
    S_WT = uint("http3.settings.webtransport", "WebTransport");
    S_DG = uint("http3.settings.h3_datagram", "H3 DATAGRAM");
    S_DG4 = uint("http3.settings.h3_datagram_draft04", "H3 DATAGRAM Draft04");
    PU_ID = uint("http3.priority_update_element_id", "Priority Update Element ID");
    PU_VAL = string("http3.priority_update_field_value", "Priority Update Field Value");
    HN_AUTHORITY = string("http3.headers.authority", ":authority");
    HN_STATUS = uint("http3.headers.status", ":status");
    HN_PATH = string("http3.headers.path", ":path");
    HN_PROTOCOL = string("http3.headers.protocol", ":protocol");
    HN_METHOD = string("http3.headers.method", ":method");
    HN_SCHEME = string("http3.headers.scheme", ":scheme");
    HN_ACCEPT = string("http3.headers.accept", "accept");
    HN_ACHARSET = string("http3.headers.accept_charset", "accept-charset");
    HN_AENC = string("http3.headers.accept_encoding", "accept-encoding");
    HN_ALANG = string("http3.headers.accept_language", "accept-language");
    HN_ARANGES = string("http3.headers.accept_ranges", "accept-ranges");
    HN_ACAO = string("http3.headers.access_control_allow_origin", "access-control-allow-origin");
    HN_AGE = uint("http3.headers.age", "age");
    HN_ALLOW = string("http3.headers.allow", "allow");
    HN_AUTH = string("http3.headers.authorization", "authorization");
    HN_CC = string("http3.headers.cache_control", "cache-control");
    HN_CDISP = string("http3.headers.content_disposition", "content-disposition");
    HN_CENC = string("http3.headers.content_encoding", "content-encoding");
    HN_CLANG = string("http3.headers.content_language", "content-language");
    HN_CLEN = uint("http3.headers.content_length", "content-length");
    HN_CLOC = string("http3.headers.content_location", "content-location");
    HN_CRANGE = string("http3.headers.content_range", "content-range");
    HN_CTYPE = string("http3.headers.content_type", "content-type");
    HN_COOKIE = string("http3.headers.cookie", "cookie");
    HN_DATE = string("http3.headers.date", "date");
    HN_ETAG = string("http3.headers.etag", "etag");
    HN_EXPECT = string("http3.headers.expect", "expect");
    HN_EXPIRES = string("http3.headers.expires", "expires");
    HN_FROM = string("http3.headers.from", "from");
    HN_IFM = string("http3.headers.if_match", "if-match");
    HN_IFMS = string("http3.headers.if_modified_since", "if-modified-since");
    HN_IFNM = string("http3.headers.if_none_match", "if-none-match");
    HN_IFR = string("http3.headers.if_range", "if-range");
    HN_IFUS = string("http3.headers.if_unmodified_since", "if-unmodified-since");
    HN_LASTM = string("http3.headers.last_modified", "last-modified");
    HN_LINK = string("http3.headers.link", "link");
    HN_LOC = string("http3.headers.location", "location");
    HN_MAXF = uint("http3.headers.max_forwards", "max-forwards");
    HN_PAUTHN = string("http3.headers.proxy_authenticate", "proxy-authenticate");
    HN_PAUTHZ = string("http3.headers.proxy_authorization", "proxy-authorization");
    HN_RANGE = string("http3.headers.range", "range");
    HN_REFERER = string("http3.headers.referer", "referer");
    HN_REFRESH = string("http3.headers.refresh", "refresh");
    HN_RETRY = string("http3.headers.retry_after", "retry-after");
    HN_SERVER = string("http3.headers.server", "server");
    HN_SETC = string("http3.headers.set_cookie", "set-cookie");
    HN_STS = string("http3.headers.strict_transport_security", "strict-transport-security");
    HN_UA = string("http3.headers.user_agent", "user-agent");
    HN_VARY = string("http3.headers.vary", "vary");
    HN_VIA = string("http3.headers.via", "via");
    HN_WWW = string("http3.headers.www_authenticate", "www-authenticate");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[] };

const GR: &str = "Reserved (GREASE)";
/// Reserved identifiers have the form 0x1f * N + 0x21.
fn h3_grease(v: u64) -> bool { v >= 0x21 && (v - 0x21) % 0x1f == 0 }
fn stream_name(v: u64) -> Option<&'static str> { Some(match v { 0 => "Control Stream", 1 => "Push Stream", 2 => "QPACK Encoder Stream", 3 => "QPACK Decoder Stream", 0x54 => "WebTransport Stream", v if h3_grease(v) => GR, _ => return None }) }
fn frame_name(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "DATA", 1 => "HEADERS", 3 => "CANCEL_PUSH", 4 => "SETTINGS", 5 => "PUSH_PROMISE", 7 => "GOAWAY", 13 => "MAX_PUSH_ID", 0xf0700 | 0xf0701 => "PRIORITY_UPDATE", 0x41 => "WEBTRANSPORT_STREAM", v if h3_grease(v) => GR, _ => return None })
}
fn setting_name(v: u64) -> Option<&'static str> {
    Some(match v { 1 => "Max Table Capacity", 6 => "Max Field Section Size", 7 => "Blocked Streams", 8 => "Extended CONNECT", 0x33 => "H3 DATAGRAM", 0xffd277 => "H3 DATAGRAM Draft04", 0x2b603742 => "WebTransport", v if h3_grease(v) => GR, _ => return None })
}
pub fn reason(s: u64) -> &'static str {
    match s {
        100 => "Continue", 101 => "Switching Protocols", 102 => "Processing", 103 => "Early Hints", 200 => "OK", 201 => "Created", 202 => "Accepted", 203 => "Non-authoritative Information", 204 => "No Content", 205 => "Reset Content", 206 => "Partial Content", 207 => "Multi-Status",
        300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Found", 303 => "See Other", 304 => "Not Modified", 305 => "Use Proxy", 307 => "Temporary Redirect", 308 => "Permanent Redirect",
        400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 406 => "Not Acceptable", 407 => "Proxy Authentication Required", 408 => "Request Time-out", 409 => "Conflict", 410 => "Gone", 411 => "Length Required", 412 => "Precondition Failed", 413 => "Request Entity Too Large", 414 => "Request-URI Too Long", 415 => "Unsupported Media Type", 416 => "Requested Range Not Satisfiable", 417 => "Expectation Failed", 418 => "I'm a teapot", 421 => "Misdirected Request", 422 => "Unprocessable Content", 425 => "Too Early", 426 => "Upgrade Required", 428 => "Precondition Required", 429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Time-out", 505 => "HTTP Version not supported", 511 => "Network Authentication Required", _ => "Unknown",
    }
}

// --- QPACK primitives ---
/// Canonical Huffman decoding (RFC 7541 section 5.2). None on an invalid code or padding.
pub fn huffman(d: &[u8]) -> Option<Vec<u8>> {
    static T: std::sync::LazyLock<(Vec<u16>, [(u32, u32, u32); 31])> = std::sync::LazyLock::new(|| {
        let mut s: Vec<u16> = (0..257).collect();
        s.sort_by_key(|i| (HUFF_LEN[*i as usize], *i));
        // Per length: first code, count, index of its first symbol.
        let (mut t, mut code, mut i) = ([(0u32, 0u32, 0u32); 31], 0u32, 0u32);
        for (l, e) in t.iter_mut().enumerate().skip(1) { code <<= 1; let n = HUFF_LEN.iter().filter(|x| **x as usize == l).count() as u32; *e = (code, n, i); code += n; i += n; }
        (s, t)
    });
    let (mut v, mut c, mut l) = (Vec::with_capacity(d.len() * 8 / 5), 0u32, 0usize);
    for b in d.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i & 1) as u32)) {
        c = c << 1 | b; l += 1;
        if l > 30 { return None; }
        let (f, n, i) = T.1[l];
        if c >= f && c - f < n { let s = T.0[(i + c - f) as usize]; if s == 256 { return None; } v.push(s as u8); c = 0; l = 0; }
    }
    (l < 8 && c == (1 << l) - 1).then_some(v)
}
/// Prefixed integer (RFC 7541 section 5.1): value and size.
fn pint(d: &[u8], o: usize, bits: u32) -> R<(u64, usize)> {
    let m = (1u64 << bits) - 1;
    let mut v = *d.get(o).ok_or(Short)? as u64 & m;
    if v < m { return Ok((v, 1)); }
    for k in 0..10 {
        let b = *d.get(o + 1 + k).ok_or(Short)? as u64;
        v = v.wrapping_add((b & 0x7f) << (7 * k as u32).min(63));
        if b & 0x80 == 0 { return Ok((v, k + 2)); }
    }
    Err(Short)
}
/// String literal whose length has a `bits`-bit prefix below its Huffman flag.
struct Lit { huff: bool, off: usize, len: usize, end: usize }
fn lit(d: &[u8], o: usize, bits: u32) -> R<Lit> {
    let huff = d.get(o).ok_or(Short)? >> bits & 1 == 1;
    let (n, k) = pint(d, o, bits)?;
    let end = (o + k).checked_add(n as usize).filter(|e| *e <= d.len()).ok_or(Short)?;
    Ok(Lit { huff, off: o + k, len: n as usize, end })
}
fn text(d: &[u8], l: &Lit) -> Option<Box<str>> { let s = &d[l.off..l.end]; Some(if l.huff { String::from_utf8_lossy(&huffman(s)?).into() } else { String::from_utf8_lossy(s).into() }) }

type Pair = (Box<str>, Box<str>);
/// Dynamic table written by one endpoint's encoder.
#[derive(Default)]
struct Table { ents: VecDeque<Pair>, count: u64, size: usize, cap: usize, /** SETTINGS_QPACK_MAX_TABLE_CAPACITY of the reader. */ max: u64 }
impl Table {
    fn insert(&mut self, p: Pair) {
        let n = p.0.len() + p.1.len() + 32;
        self.size += n; self.ents.push_back(p); self.count += 1;
        self.evict();
    }
    fn evict(&mut self) { while self.size > self.cap { let Some(p) = self.ents.pop_front() else { self.size = 0; break }; self.size -= p.0.len() + p.1.len() + 32; } }
    /// Entry by absolute index.
    fn abs(&self, i: u64) -> Option<&Pair> { let first = self.count - self.ents.len() as u64; self.ents.get(i.checked_sub(first)? as usize) }
    /// Runs all complete encoder instructions; returns bytes used and instructions run.
    fn run(&mut self, d: &[u8]) -> (usize, u64) {
        let (mut o, mut k) = (0, 0);
        while let Ok((op, e)) = enc_op(d, o) {
            match op {
                EncOp::Ref(st, i, l) => {
                    let n = if st { STATIC.get(i as usize).map(|x| x.0.into()) } else { self.count.checked_sub(i.saturating_add(1)).and_then(|a| self.abs(a)).map(|p| p.0.clone()) };
                    self.insert((n.unwrap_or_default(), text(d, &l).unwrap_or_default()));
                }
                EncOp::Lit(n, v) => self.insert((text(d, &n).unwrap_or_default(), text(d, &v).unwrap_or_default())),
                EncOp::Cap(c) => { self.cap = c.min(1 << 24) as usize; self.evict(); }
                EncOp::Dup(i) => { let p = self.count.checked_sub(i.saturating_add(1)).and_then(|a| self.abs(a)).cloned().unwrap_or_default(); self.insert(p); }
            }
            if !matches!(op_kind(d[o]), 1) { k += 1; }
            o = e;
        }
        (o, k)
    }
    /// Decodes a field section: headers, or the insert count it is still waiting for.
    fn section(&self, d: &[u8]) -> R<Result<Vec<Pair>, u64>> {
        let (e, k) = pint(d, 0, 8)?;
        let neg = d.get(k).ok_or(Short)? & 0x80 != 0;
        let (db, k2) = pint(d, k, 7)?;
        let mut o = k + k2;
        let ric = if e == 0 { 0 } else {
            let me = self.max / 32;
            if me == 0 { return Err(Short); }
            let (full, max) = (2 * me, self.count + me);
            let mut r = max / full * full + (e - 1);
            if r > max { r = r.checked_sub(full).ok_or(Short)?; }
            r
        };
        if ric > self.count { return Ok(Err(ric)); }
        let base = if neg { ric.checked_sub(db + 1).ok_or(Short)? } else { ric.wrapping_add(db) };
        let (mut v, mut total) = (vec![], 0usize);
        let st = |i: u64| STATIC.get(i as usize).map(|x| (x.0.into(), x.1.into())).ok_or(Short);
        let rel = |i: u64| base.checked_sub(i.wrapping_add(1)).and_then(|a| self.abs(a)).cloned().ok_or(Short);
        let post = |i: u64| self.abs(base.wrapping_add(i)).cloned().ok_or(Short);
        while o < d.len() {
            let b = d[o];
            let p: Pair = if b & 0x80 != 0 { let (i, k) = pint(d, o, 6)?; o += k; if b & 0x40 != 0 { st(i)? } else { rel(i)? } }
                else if b & 0x40 != 0 { let (i, k) = pint(d, o, 4)?; let l = lit(d, o + k, 7)?; o = l.end; ((if b & 0x10 != 0 { st(i)? } else { rel(i)? }).0, text(d, &l).ok_or(Short)?) }
                else if b & 0x20 != 0 { let n = lit(d, o, 3)?; let l = lit(d, n.end, 7)?; o = l.end; (text(d, &n).ok_or(Short)?, text(d, &l).ok_or(Short)?) }
                else if b & 0x10 != 0 { let (i, k) = pint(d, o, 4)?; o += k; post(i)? }
                else { let (i, k) = pint(d, o, 3)?; let l = lit(d, o + k, 7)?; o = l.end; (post(i)?.0, text(d, &l).ok_or(Short)?) };
            total += p.0.len() + p.1.len();
            if total > 1 << 20 { return Err(Short); }
            v.push(p);
        }
        Ok(Ok(v))
    }
}
enum EncOp { Ref(bool, u64, Lit), Lit(Lit, Lit), Cap(u64), Dup(u64) }
/// 3 insert with name reference, 2 literal name, 1 capacity, 0 duplicate.
fn op_kind(b: u8) -> u8 { if b & 0x80 != 0 { 3 } else if b & 0x40 != 0 { 2 } else if b & 0x20 != 0 { 1 } else { 0 } }
fn enc_op(d: &[u8], o: usize) -> R<(EncOp, usize)> {
    let b = *d.get(o).ok_or(Short)?;
    Ok(match op_kind(b) {
        3 => { let (i, k) = pint(d, o, 6)?; let l = lit(d, o + k, 7)?; let e = l.end; (EncOp::Ref(b & 0x40 != 0, i, l), e) }
        2 => { let n = lit(d, o, 5)?; let l = lit(d, n.end, 7)?; let e = l.end; (EncOp::Lit(n, l), e) }
        1 => { let (c, k) = pint(d, o, 5)?; (EncOp::Cap(c), o + k) }
        _ => { let (i, k) = pint(d, o, 5)?; (EncOp::Dup(i), o + k) }
    })
}

// --- stream state, driven by the decoder ---
/// Puts stream pieces in order.
#[derive(Default)]
pub struct Reasm { next: u64, pend: BTreeMap<u64, (u32, Vec<u8>)>, held: usize }
impl Reasm {
    /// Adds a piece; returns the bytes that became contiguous and the (packet, size) of each part.
    pub fn add(&mut self, off: u64, d: &[u8], pkt: u32) -> (Vec<u8>, Vec<(u32, u32)>) {
        if off > self.next {
            if self.held + d.len() <= 16 << 20 && self.pend.len() < 1 << 16 && self.pend.get(&off).is_none_or(|x| x.1.len() < d.len()) { self.held += d.len(); if let Some(x) = self.pend.insert(off, (pkt, d.to_vec())) { self.held -= x.1.len(); } }
            return (vec![], vec![]);
        }
        let (mut v, mut f) = (vec![], vec![]);
        let mut push = |next: &mut u64, off: u64, d: &[u8], pkt: u32| { let s = (*next - off) as usize; if s < d.len() { v.extend_from_slice(&d[s..]); f.push((pkt, (d.len() - s) as u32)); *next += (d.len() - s) as u64; } };
        push(&mut self.next, off, d, pkt);
        while let Some(e) = self.pend.first_entry().filter(|e| *e.key() <= self.next) { let (o, (p, x)) = e.remove_entry(); self.held -= x.len(); push(&mut self.next, o, &x, p); }
        (v, f)
    }
}
#[derive(Default)]
struct Stream3 { re: Reasm, kind: Option<u64>, buf: Vec<u8>, frags: Vec<(u32, u32)>, start: u64, dead: bool }
#[derive(Default)]
pub struct H3 { streams: HashMap<(u64, u8), Stream3>, /** Tables by the endpoint that encodes with them. */ tables: [Table; 2] }
notes! { N_DATA N_KIND N_NEW N_OFF N_HDRS N_WAIT N_HAVE N_BAD N_ICNT N_INC }
pub const REQUEST: u64 = u64::MAX;
impl H3 {
    pub fn feed(&mut self, dir: u8, id: u64, off: u64, d: &[u8], pkt: u32, meta: &mut Meta) {
        let di = dir as usize & 1;
        if self.streams.len() > 1 << 16 { return; }
        let s = self.streams.entry((id, dir)).or_default();
        if s.dead { return; }
        let (v, f) = s.re.add(off, d, pkt);
        if v.is_empty() { return; }
        s.buf.extend_from_slice(&v); s.frags.extend(f);
        let mut o = 0;
        let new = s.kind.is_none();
        if new { if id & 2 == 0 { s.kind = Some(REQUEST); } else { let Ok((k, n)) = varint(&s.buf, 0) else { return }; s.kind = Some(k); o = n; if k == 1 { let Ok((_, n)) = varint(&s.buf, o) else { s.kind = None; return }; o += n; } } }
        let kind = s.kind.unwrap_or(REQUEST);
        let mut notes = vec![];
        match kind {
            2 => { let (n, k) = self.tables[di].run(&s.buf[o..]); o += n; notes.push((&N_INC, Val::U(k))); notes.push((&N_ICNT, Val::U(self.tables[di].count))); }
            3 => while let Ok((_, k)) = dec_op(&s.buf, o) { o += k; },
            0 | 1 | REQUEST => while let Ok((t, l, h)) = frame_head(&s.buf, o) {
                let Some(b) = s.buf.get(o + h..).and_then(|x| x.get(..l)) else { if l > 64 << 20 { s.dead = true; } break };
                match t {
                    1 | 5 => {
                        let skip = if t == 5 { varint(b, 0).map_or(0, |x| x.1) } else { 0 };
                        match self.tables[di].section(&b[skip..]) {
                            Ok(Ok(h)) => { let mut y = vec![]; for (n, v) in &h { for x in [n, v] { y.extend((x.len() as u32).to_be_bytes()); y.extend(x.as_bytes()); } } notes.push((&N_HDRS, Val::Y(y.into()))); }
                            Ok(Err(w)) => { notes.push((&N_WAIT, Val::U(w))); notes.push((&N_HAVE, Val::U(self.tables[di].count))); }
                            Err(_) => notes.push((&N_BAD, Val::B(true))),
                        }
                    }
                    4 => { let mut p = 0; while let Ok((i, a)) = varint(b, p) { let Ok((v, c)) = varint(b, p + a) else { break }; if i == 1 { self.tables[1 - di].max = v; } p += a + c; } }
                    _ => {}
                }
                o += h + l;
            },
            _ => { o = s.buf.len(); }
        }
        if o == 0 { return; }
        meta.note(&N_DATA, Val::Y(s.buf[..o].into()));
        meta.note(&N_KIND, Val::U(kind)); meta.note(&N_NEW, Val::B(new)); meta.note(&N_OFF, Val::U(s.start));
        if s.frags.len() > 1 { for (p, n) in &s.frags { meta.note(&super::quic::N_FRAG, Val::U((*p as u64) << 32 | *n as u64)); } }
        meta.kv.extend(notes);
        s.start += o as u64;
        s.buf.drain(..o);
        s.frags.clear();
        if !s.buf.is_empty() { s.frags.push((pkt, s.buf.len() as u32)); }
    }
}
fn frame_head(d: &[u8], o: usize) -> R<(u64, usize, usize)> { let (t, a) = varint(d, o)?; let (l, b) = varint(d, o + a)?; Ok((t, l as usize, a + b)) }
/// Decoder-stream instruction: (kind, value), size.
fn dec_op(d: &[u8], o: usize) -> R<((u8, u64), usize)> {
    let b = *d.get(o).ok_or(Short)?;
    let (k, bits) = if b & 0x80 != 0 { (0, 7) } else if b & 0x40 != 0 { (1, 6) } else { (2, 6) };
    let (v, n) = pint(d, o, bits)?;
    Ok(((k, v), n))
}

/// Shows one chunk of a stream; returns its summary for the packet list.
pub fn stream<'a>(cx: &mut Cx<'a>, m: Notes<'a>, id: u64, server: bool) -> String {
    let mut info = String::new();
    let Some(d) = m.bytes(&N_DATA) else { return info };
    let b = cx.source("Reassembled QUIC stream", d);
    let depth = cx.depth;
    if chunk(cx, m, id, server, b, &mut info).is_err() { cx.expert(Sev::Error, "Malformed", "Malformed HTTP/3 data"); }
    cx.depth = depth;
    info
}
fn say(i: &mut String, s: &str) { if !i.is_empty() { i.push_str(", "); } i.push_str(s); }
fn chunk<'a>(cx: &mut Cx<'a>, m: Notes<'a>, id: u64, _server: bool, b: Buf<'a>, info: &mut String) -> R {
    let kind = m.num(&N_KIND).unwrap_or(REQUEST);
    let mut o = 0;
    if kind == REQUEST { cx.add(&REQ, b, 0, b.len(), Value::None); cx.open(); }
    else {
        let n = cx.add(&UNI, b, 0, b.len(), Value::None);
        cx.open();
        if matches!(m.get(&N_NEW), Some(Val::B(true))) {
            label!(cx, n, "UNI STREAM: {} off={}", stream_name(kind).unwrap_or("Unknown"), m.num(&N_OFF).unwrap_or(0));
            let (_, k) = varint(b.d, 0)?; cx.add(&UNI_TYPE, b, 0, k, Value::U(kind)); o = k;
            if kind == 1 { let (p, k) = varint(b.d, o)?; cx.add(&PUSH_ID, b, o, k, Value::U(p)); o += k; }
        }
    }
    super::quic::fragments(cx, m, false, b);
    if o >= b.len() { return Ok(()); }
    match kind {
        2 => return encoder(cx, m, b.at(o), info),
        3 => {
            let d = b.at(o);
            cx.bytes(&DEC, d, 0, d.len())?; cx.open();
            let (mut o, mut n) = (0, 0);
            while o < d.len() {
                let ((k, v), l) = dec_op(d.d, o)?;
                let (f, g, s) = match k { 0 => (&D_ACK, &D_ACKID, "SECTION_ACK[id="), 1 => (&D_CAN, &D_CANID, "CANCEL_STREAM[id="), _ => (&D_INC, &D_INCV, "ICNT_INC[") };
                let i = cx.add(f, d, o, l, Value::Y(&d.d[o..o + l])); label!(cx, i, "{s}{v}]");
                cx.open(); cx.add(g, d, o, l, Value::U(v)); cx.close();
                o += l; n += 1;
            }
            say(info, &format!("QPACK DEC[{n}]"));
            return Ok(());
        }
        0 | 1 | REQUEST => {}
        _ => return Ok(()),
    }
    let mut hdrs = m.0.iter().filter(|k| [&N_HDRS, &N_WAIT, &N_BAD].iter().any(|f| std::ptr::eq(k.0, *f)));
    while o < b.len() {
        let (t, l, h) = frame_head(b.d, o)?;
        let p = b.sub(o + h, l);
        let n = cx.add(&FRAME, b, o, h + l, Value::None);
        let nm = frame_name(t).unwrap_or("Unknown");
        label!(cx, n, "{nm} len={l}");
        cx.open();
        cx.gen(&FSID, Value::U(id));
        let (_, k) = varint(b.d, o)?;
        cx.add(&FTYPE, b, o, k, Value::U(t)); cx.add(&FLEN, b, o + k, h - k, Value::U(l as u64));
        if l > 0 { cx.bytes(&FPAY, p, 0, l)?; }
        match t {
            0 => { cx.bytes(&DATA, p, 0, l)?; say(info, nm); }
            1 | 5 => {
                let mut s = nm.to_string();
                if t == 5 { let (v, k) = varint(p.d, 0)?; cx.add(&PUSH_ID, p, 0, k, Value::U(v)); }
                match hdrs.next() {
                    Some((_, Val::Y(y))) => { let x = headers(cx, y)?; if !x.is_empty() { let _ = std::fmt::Write::write_fmt(&mut s, format_args!(": {x}")); if x.as_bytes()[0].is_ascii_digit() { append!(cx, n, ", {x}"); } } }
                    Some((_, Val::U(w))) => { cx.gen(&BLOCKED, Value::U(1)); cx.gen(&BL_REQ, Value::U(*w)); if let Some(v) = m.num(&N_HAVE) { cx.gen(&BL_HAVE, Value::U(v)); } }
                    _ => cx.expert(Sev::Error, "Undecoded", "Error decoding QPACK buffer"),
                }
                say(info, &s);
            }
            4 => {
                let mut q = 0;
                while q < l {
                    let (i, a) = varint(p.d, q)?; let (v, c) = varint(p.d, q + a)?;
                    let n = cx.add(&SETTINGS, p, q, a + c, Value::None);
                    let sn = setting_name(i).unwrap_or("Unknown");
                    if h3_grease(i) { label!(cx, n, "Settings - {GR}"); } else { label!(cx, n, "Settings - {sn}: {v}"); }
                    cx.open();
                    cx.add(&S_ID, p, q, a, Value::U(i)); cx.add(&S_VAL, p, q + a, c, Value::U(v));
                    if let Some(f) = match i { 1 => Some(&S_CAP), 6 => Some(&S_MAX), 7 => Some(&S_BLK), 8 => Some(&S_CON), 0x33 => Some(&S_DG), 0xffd277 => Some(&S_DG4), 0x2b603742 => Some(&S_WT), _ => None } { cx.add(f, p, q + a, c, Value::U(v)); }
                    cx.close();
                    q += a + c;
                }
                say(info, nm);
            }
            0xf0700 | 0xf0701 => { let (v, k) = varint(p.d, 0)?; cx.add(&PU_ID, p, 0, k, Value::U(v)); cx.str(&PU_VAL, p, k, l - k)?; say(info, nm); }
            _ if h3_grease(t) || grease(t) => {}
            _ => say(info, nm),
        }
        cx.close();
        o += h + l;
    }
    Ok(())
}
fn encoder<'a>(cx: &mut Cx<'a>, m: Notes<'a>, d: Buf<'a>, info: &mut String) -> R {
    let (inc, tot) = (m.num(&N_INC).unwrap_or(0), m.num(&N_ICNT).unwrap_or(0));
    let n = cx.bytes(&ENC, d, 0, d.len()).map(|_| cx.nodes.len().wrapping_sub(1))?;
    if cx.full() { label!(cx, n, "QPACK encoder stream; {inc} instructions ({tot} total)"); }
    cx.open();
    let (mut o, mut k) = (0, 0);
    while o < d.len() {
        let (op, e) = enc_op(d.d, o)?;
        let y = Value::Y(&d.d[o..e]);
        let f = [&E_DUP, &E_CAP, &E_INS, &E_IDX][op_kind(d.d[o]) as usize];
        let i = cx.add(f, d, o, e - o, y);
        cx.open();
        let show = |cx: &mut Cx<'a>, l: &Lit, f: &'static Field, hf: &'static Field| { if l.huff { let _ = cx.bytes(hf, d, l.off, l.len); } let s = text(d.d, l).unwrap_or_default(); cx.add_str(f, d, l.off, l.len, &s); s };
        match &op {
            EncOp::Ref(_, r, l) => { cx.add(&E_REF, d, o, 1, Value::U(*r)); let v = show(cx, l, &E_IVAL, &E_IHVAL); label!(cx, i, "INSERT_INDEXED[{r}={v}]"); }
            EncOp::Lit(a, l) => { let a = show(cx, a, &E_NAME, &E_HNAME); let v = show(cx, l, &E_VAL, &E_HVAL); label!(cx, i, "INSERT[{a}={v}]"); }
            EncOp::Cap(c) => { cx.add(&E_CAPV, d, o, e - o, Value::U(*c)); label!(cx, i, "DTABLE_CAP[{c}]"); }
            EncOp::Dup(r) => { label!(cx, i, "DUPLICATE[{r}]"); }
        }
        cx.close();
        o = e; k += 1;
    }
    cx.gen(&ICNT_INC, Value::U(inc)); cx.gen(&ICNT, Value::U(tot));
    say(info, &format!("QPACK ENC[{k}]"));
    Ok(())
}
/// Shows decoded headers; returns "GET url" or "200 OK".
fn headers<'a>(cx: &mut Cx<'a>, y: &'a [u8]) -> R<String> {
    let b = cx.source("Decompressed Header", y);
    let mut v = vec![];
    let mut o = 0;
    while o < y.len() { let n = b.be32(o)? as usize; let x = b.be32(o + 4 + n)? as usize; b.bytes(o + 8 + n, x)?; v.push((o, n, x)); o += 8 + n + x; }
    cx.gen(&H_DLEN, Value::U(y.len() as u64)); cx.gen(&H_COUNT, Value::U(v.len() as u64));
    let mut p = [""; 5];
    for (o, n, x) in v {
        let (nm, val) = (cx.utf8(&y[o + 4..o + 4 + n]), cx.utf8(&y[o + 8 + n..o + 8 + n + x]));
        if let Some(i) = [":method", ":scheme", ":authority", ":path", ":status"].iter().position(|s| *s == nm) { p[i] = val; }
        let i = cx.add(&HEADER, b, o, 8 + n + x, Value::None);
        if nm == ":status" { label!(cx, i, "Header: {nm}: {val} {}", reason(val.parse().unwrap_or(0))); } else { label!(cx, i, "Header: {nm}: {val}"); }
        cx.open();
        cx.be(&H_NLEN, b, o, 4)?; cx.add(&H_NAME, b, o + 4, n, Value::S(nm));
        cx.be(&H_VLEN, b, o + 4 + n, 4)?; cx.add(&H_VALUE, b, o + 8 + n, x, Value::S(val));
        if let Some(f) = named(nm) { match f.ty { Ty::Uint => if let Ok(u) = val.parse() { cx.add(f, b, o + 8 + n, x, Value::U(u)); }, _ => { cx.add(f, b, o + 8 + n, x, Value::S(val)); } } }
        cx.close();
    }
    let [method, scheme, auth, path, status] = p;
    if !method.is_empty() { let u = if scheme.is_empty() && auth.is_empty() { path.to_string() } else { format!("{scheme}://{auth}{path}") }; let s = cx.arena.alloc_str(&u); cx.gen(&URI, Value::S(s)); return Ok(format!("{method} {u}")); }
    if !status.is_empty() { return Ok(format!("{status} {}", reason(status.parse().unwrap_or(0)))); }
    Ok(String::new())
}
/// The dedicated field of a well-known header (its label is the header's name).
fn named(n: &str) -> Option<&'static Field> { let i = FIELDS.iter().position(|f| std::ptr::eq(*f, &HN_AUTHORITY))?; FIELDS[i..].iter().find(|f| f.label == n).copied() }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::unhex;
    #[test]
    fn huffman_rfc7541() {
        assert_eq!(huffman(&unhex("f1e3c2e5f23a6ba0ab90f4ff").unwrap()).unwrap(), b"www.example.com");
        assert_eq!(huffman(&unhex("a8eb10649cbf").unwrap()).unwrap(), b"no-cache");
        assert_eq!(huffman(&[0xff, 0xff, 0xff, 0xff]), None);
    }
    #[test]
    fn qpack_rfc9204_appendix_b() {
        let h = |s: &str| unhex(s).unwrap();
        let t = Table { max: 220, ..Default::default() };
        // B.1: literal with static name reference.
        assert_eq!(t.section(&h("0000510b2f696e6465782e68746d6c")).unwrap().unwrap(), vec![(":path".into(), "/index.html".into())]);
        // B.2: dynamic table via the encoder stream, then a post-base indexed section.
        let mut t = t;
        let e = h("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
        assert_eq!(t.run(&e), (e.len(), 2));
        assert_eq!(t.section(&h("03811011")).unwrap().unwrap(), vec![(":authority".into(), "www.example.com".into()), (":path".into(), "/sample/path".into())]);
        // B.3 and B.4: speculative insert and duplicate.
        t.run(&h("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"));
        t.run(&h("02"));
        assert_eq!(t.section(&h("050080c181")).unwrap().unwrap(), vec![(":authority".into(), "www.example.com".into()), (":path".into(), "/".into()), ("custom-key".into(), "custom-value".into())]);
        assert_eq!(t.size, 217);
        // A section that needs a later insert waits.
        assert_eq!(t.section(&h("0600")).unwrap(), Err(5));
    }
    #[test]
    fn reassembly() {
        let mut r = Reasm::default();
        assert!(r.add(3, b"def", 1).0.is_empty());
        assert_eq!(r.add(0, b"abcd", 2), (b"abcdef".to_vec(), vec![(2, 4), (1, 2)]));
        assert!(r.add(0, b"abc", 3).0.is_empty());
    }
}
