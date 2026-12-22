//! HTTP/2 (RFC 9113) with HPACK (RFC 7541), and gRPC message framing.
use super::http::{decode_body, find_later, kv, kv_s, kv_u, kv_y, status_text, wants, K_NO, K_REQ};
use super::media::{base64, by_type, essence, json, sub_named, text_lines, unpercent};
use crate::dissect::{Bind::*, *};
use crate::field::*;
use super::websocket::Ws;
use crate::stream::{Decoder, Frame, FrameCx, Inner, Meta, Pdu, Val};
use hashbrown::HashMap;
use std::collections::VecDeque;
use std::sync::{Arc, LazyLock};

const ERRORS: &[(u64, &str)] = &[(0, "NO_ERROR"), (1, "PROTOCOL_ERROR"), (2, "INTERNAL_ERROR"), (3, "FLOW_CONTROL_ERROR"), (4, "SETTINGS_TIMEOUT"), (5, "STREAM_CLOSED"), (6, "FRAME_SIZE_ERROR"), (7, "REFUSED_STREAM"), (8, "CANCEL"), (9, "COMPRESSION_ERROR"), (10, "CONNECT_ERROR"), (11, "ENHANCE_YOUR_CALM"), (12, "INADEQUATE_SECURITY"), (13, "HTTP_1_1_REQUIRED")];
fields! {
    HTTP2 = proto("http2", "HyperText Transfer Protocol 2", "HTTP2");
    STREAM = none("http2.stream", "Stream");
    MAGIC = string("http2.magic", "Magic");
    LENGTH = uint("http2.length", "Length");
    TYPE = uint("http2.type", "Type").vals(&[(0, "DATA"), (1, "HEADERS"), (2, "PRIORITY"), (3, "RST_STREAM"), (4, "SETTINGS"), (5, "PUSH_PROMISE"), (6, "PING"), (7, "GOAWAY"), (8, "WINDOW_UPDATE"), (9, "CONTINUATION"), (10, "ALTSVC"), (12, "ORIGIN"), (16, "PRIORITY_UPDATE")]);
    FLAGS = hex("http2.flags", "Flags", 2);
    FL_END = boolean("http2.flags.end_stream", "End Stream").flag("True", "False");
    FL_EH = boolean("http2.flags.eh", "End Headers").flag("True", "False");
    FL_PAD = boolean("http2.flags.padded", "Padded").flag("True", "False");
    FL_PRI = boolean("http2.flags.priority", "Priority").flag("True", "False");
    FL_ACKP = boolean("http2.flags.ack.ping", "ACK").flag("True", "False");
    FL_ACKS = boolean("http2.flags.ack.settings", "ACK").flag("True", "False");
    FU = hex("http2.flags.unused", "Unused", 2);
    FU_SET = hex("http2.flags.unused_settings", "Unused", 2);
    FU_PING = hex("http2.flags.unused_ping", "Unused", 2);
    FU_CONT = hex("http2.flags.unused_continuation", "Unused", 2);
    FU_PUSH = hex("http2.flags.unused_push_promise", "Unused", 2);
    FU_DATA = hex("http2.flags.unused_data", "Unused", 2);
    FU_HDR = hex("http2.flags.unused_headers", "Unused", 2);
    RESV = hex("http2.r", "Reserved", 8);
    STREAMID = uint("http2.streamid", "Stream Identifier");
    PADDING = hex("http2.padding", "Pad Length", 2);
    PAD_LEN = uint("http2.pad_length", "Pad Length");
    EXCL = boolean("http2.exclusive", "Exclusive").flag("True", "False");
    DEP = uint("http2.stream_dependency", "Stream Dependency");
    WEIGHT = uint("http2.headers.weight", "Weight");
    WEIGHT_R = uint("http2.headers.weight_real", "Weight real");
    DATA_ = bytes("http2.data.data", "Data");
    DATA_PAD = bytes("http2.data.padding", "Padding");
    FRAGS = none("http2.body.fragments", "Body fragments");
    FRAG = framenum("http2.body.fragment", "Body fragment");
    FRAG_N = uint("http2.body.fragment.count", "Body fragment count");
    REASM_IN = framenum("http2.body.reassembled.in", "Reassembled body in frame");
    REASM_LEN = uint("http2.body.reassembled.length", "Reassembled body length");
    REASM_DATA = bytes("http2.body.reassembled.data", "Reassembled body data");
    BLOCK = bytes("http2.headers", "Header Block Fragment");
    HDR_PAD = bytes("http2.headers.padding", "Padding");
    HEADER = none("http2.header", "Header");
    HLEN = uint("http2.header.length", "Header Length");
    HCOUNT = uint("http2.header.count", "Header Count");
    HNLEN = uint("http2.header.name.length", "Name Length");
    HNAME = string("http2.header.name", "Name");
    HVLEN = uint("http2.header.value.length", "Value Length");
    HVALUE = string("http2.header.value", "Value");
    HUNESC = string("http2.header.unescaped", "Unescaped");
    HREPR = string("http2.header.repr", "Representation");
    HINDEX = uint("http2.header.index", "Index");
    HTSU = none("http2.header_table_size_update", "Header table size update");
    HTSU_N = uint("http2.header_table_size_update.header_table_size", "Header table size");
    FULL_URI = string("http2.request.full_uri", "Full request URI");
    RST_ERR = uint("http2.rst_stream.error", "Error").vals(ERRORS);
    SETTINGS = none("http2.settings", "Settings");
    SET_ID = uint("http2.settings.id", "Settings Identifier").vals_fn(setting);
    SET_HTS = uint("http2.settings.header_table_size", "Header table size");
    SET_PUSH = uint("http2.settings.enable_push", "Enable PUSH");
    SET_MCS = uint("http2.settings.max_concurrent_streams", "Max concurrent streams");
    SET_IWS = uint("http2.settings.initial_window_size", "Initial Window Size");
    SET_MFS = uint("http2.settings.max_frame_size", "Max frame size");
    SET_MHL = uint("http2.settings.max_header_list_size", "Max header list size");
    SET_XC = uint("http2.settings.extended_connect", "Extended CONNECT");
    SET_NOP = uint("http2.settings.no_rfc7540_priorities", "No RFC7540 Priorities");
    SET_RENEG = uint("http2.settings.tls_reneg_permitted", "TLS Renegotiation Permitted");
    SET_UNK = uint("http2.settings.unknown", "Unknown Settings");
    PP_R = hex("http2.push_promise.r", "Reserved", 8);
    PP_ID = uint("http2.push_promise.promised_stream_id", "Promised-Stream-ID");
    PP_BLOCK = bytes("http2.push_promise.header", "Header Block Fragment");
    PP_PAD = bytes("http2.push_promise.padding", "Padding");
    PING = bytes("http2.ping", "Ping");
    PONG = bytes("http2.pong", "Pong");
    GA_R = hex("http2.goaway.r", "Reserved", 8);
    GA_LAST = uint("http2.goaway.last_stream_id", "Last-Stream-ID");
    GA_ERR = uint("http2.goaway.error", "Error").vals(ERRORS);
    GA_DATA = bytes("http2.goaway.addata", "Additional Debug Data");
    WU_R = hex("http2.window_update.r", "Reserved", 8);
    WU_INC = uint("http2.window_update.window_size_increment", "Window Size Increment");
    CONT_BLOCK = bytes("http2.continuation.header", "Header Block Fragment");
    CONT_PAD = bytes("http2.continuation.padding", "Padding");
    ALT_OLEN = uint("http2.altsvc.origin.len", "Origin Length");
    ALT_ORIGIN = string("http2.altsvc.origin", "Origin");
    ALT_VALUE = string("http2.altsvc.field_value", "Field/Value");
    ORIGIN_LEN = uint("http2.origin.origin_len", "Origin Length");
    ORIGIN = string("http2.origin.origin", "Origin");
    PU_ID = uint("http2.priority_update_stream_id", "Priority Update Stream ID");
    PU_VALUE = string("http2.priority_update_field_value", "Priority Update Field Value");
    UNKNOWN = bytes("http2.unknown", "Unknown");
    TIME = duration("http2.time", "Time since request");
    REQ_IN = framenum("http2.request_in", "Request in frame");
    RSP_IN = framenum("http2.response_in", "Response in frame");
    CW_B = int("http2.calculated.connection.window_size.before", "Connection window size (before)");
    CW_A = int("http2.calculated.connection.window_size.after", "Connection window size (after)");
    SW_B = int("http2.calculated.stream.window_size.before", "Stream window size (before)");
    SW_A = int("http2.calculated.stream.window_size.after", "Stream window size (after)");
    BAD_ENC = none("http2.body_decompression_failed", "Body decompression failed");
    H_AUTHORITY = string("http2.headers.authority", ":authority");
    H_STATUS = uint("http2.headers.status", ":status");
    H_PATH = string("http2.headers.path", ":path");
    H_METHOD = string("http2.headers.method", ":method");
    H_SCHEME = string("http2.headers.scheme", ":scheme");
    H_PROTOCOL = string("http2.headers.protocol", ":protocol");
    H_ACCEPT = string("http2.headers.accept", "accept");
    H_ACHAR = string("http2.headers.accept_charset", "accept-charset");
    H_AENC = string("http2.headers.accept_encoding", "accept-encoding");
    H_ALANG = string("http2.headers.accept_language", "accept-language");
    H_ARANGES = string("http2.headers.accept_ranges", "accept-ranges");
    H_ACAO = string("http2.headers.access_control_allow_origin", "access-control-allow-origin");
    H_AGE = uint("http2.headers.age", "age");
    H_ALLOW = string("http2.headers.allow", "allow");
    H_AUTHZ = string("http2.headers.authorization", "authorization");
    H_CC = string("http2.headers.cache_control", "cache-control");
    H_CDISP = string("http2.headers.content_disposition", "content-disposition");
    H_CENC = string("http2.headers.content_encoding", "content-encoding");
    H_CLANG = string("http2.headers.content_language", "content-language");
    H_CLEN = uint("http2.headers.content_length", "content-length");
    H_CLOC = string("http2.headers.content_location", "content-location");
    H_CRANGE = string("http2.headers.content_range", "content-range");
    H_CTYPE = string("http2.headers.content_type", "content-type");
    H_COOKIE = string("http2.headers.cookie", "cookie");
    H_DATE = string("http2.headers.date", "date");
    H_ETAG = string("http2.headers.etag", "etag");
    H_EXPECT = string("http2.headers.expect", "expect");
    H_EXPIRES = string("http2.headers.expires", "expires");
    H_FROM = string("http2.headers.from", "from");
    H_IFM = string("http2.headers.if_match", "if-match");
    H_IFMS = string("http2.headers.if_modified_since", "if-modified-since");
    H_IFNM = string("http2.headers.if_none_match", "if-none-match");
    H_IFR = string("http2.headers.if_range", "if-range");
    H_IFUS = string("http2.headers.if_unmodified_since", "if-unmodified-since");
    H_LM = string("http2.headers.last_modified", "last-modified");
    H_LINK = string("http2.headers.link", "link");
    H_LOC = string("http2.headers.location", "location");
    H_MAXF = uint("http2.headers.max_forwards", "max-forwards");
    H_PAUTHN = string("http2.headers.proxy_authenticate", "proxy-authenticate");
    H_PAUTHZ = string("http2.headers.proxy_authorization", "proxy-authorization");
    H_RANGE = string("http2.headers.range", "range");
    H_REFERER = string("http2.headers.referer", "referer");
    H_REFRESH = string("http2.headers.refresh", "refresh");
    H_RETRY = string("http2.headers.retry_after", "retry-after");
    H_SERVER = string("http2.headers.server", "server");
    H_SETC = string("http2.headers.set_cookie", "set-cookie");
    H_STS = string("http2.headers.strict_transport_security", "strict-transport-security");
    H_UA = string("http2.headers.user_agent", "user-agent");
    H_VARY = string("http2.headers.vary", "vary");
    H_VIA = string("http2.headers.via", "via");
    H_WWW = string("http2.headers.www_authenticate", "www-authenticate");
    GRPC = proto("grpc", "GRPC Message", "GRPC");
    G_TYPE = uint("grpc.frame_type", "Frame Type").vals(&[(0, "Data"), (1, "Trailer")]);
    G_COMP = uint("grpc.compressed_flag", "Compressed Flag").vals(&[(0, "Not Compressed"), (1, "Compressed")]);
    G_LEN = uint("grpc.message_length", "Message Length");
    G_DATA = bytes("grpc.message_data", "Message Data");
    G_BAD = none("grpc.body_decompression_failed", "Body decompression failed");
    G_MAL = none("grpc.body_malformed", "Malformed message data");
}
static HEADERS: &[&Field] = &[&H_AUTHORITY, &H_STATUS, &H_PATH, &H_METHOD, &H_SCHEME, &H_PROTOCOL, &H_ACCEPT, &H_ACHAR, &H_AENC, &H_ALANG, &H_ARANGES, &H_ACAO, &H_AGE, &H_ALLOW, &H_AUTHZ, &H_CC, &H_CDISP, &H_CENC, &H_CLANG, &H_CLEN, &H_CLOC, &H_CRANGE, &H_CTYPE, &H_COOKIE, &H_DATE, &H_ETAG, &H_EXPECT, &H_EXPIRES, &H_FROM, &H_IFM, &H_IFMS, &H_IFNM, &H_IFR, &H_IFUS, &H_LM, &H_LINK, &H_LOC, &H_MAXF, &H_PAUTHN, &H_PAUTHZ, &H_RANGE, &H_REFERER, &H_REFRESH, &H_RETRY, &H_SERVER, &H_SETC, &H_STS, &H_UA, &H_VARY, &H_VIA, &H_WWW];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&HTTP2, http2).on(&[HeurTcp]).heur(is_http2).decoder(|| Box::new(Http2::default())),
    Dissector::new(&GRPC, |cx, b| { grpc_body(cx, b, "application/grpc", "", "", None); Ok(()) }),
] };
/// The client preface, or the SETTINGS frame a server may send before seeing it.
fn is_http2(d: &[u8]) -> bool {
    d.starts_with(b"PRI * HTTP/2.0") || d.len() >= 9 && d[..2] == [0, 0] && d[2] % 6 == 0 && d[3..9] == [4, 0, 0, 0, 0, 0]
        && d.get(9..9 + d[2] as usize).is_some_and(|p| p.chunks_exact(6).all(|c| c[0] == 0 && (1..=16).contains(&c[1])))
}
fn setting(v: u64) -> Option<&'static str> {
    Some(match v { 1 => "Header table size", 2 => "Enable PUSH", 3 => "Max concurrent streams", 4 => "Initial Windows size", 5 => "Max frame size", 6 => "Max header list size", 8 => "Extended CONNECT", 9 => "No RFC7540 Priorities", 16 => "TLS Renegotiation Permitted", _ => return None })
}

// --- HPACK ---
static STATIC: [(&str, &str); 61] = [(":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"), (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""), ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""), ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""), ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", "")];
/// Code length per symbol. The RFC 7541 code is canonical, so the lengths define it completely.
static HUFF_LEN: [u8; 257] = [13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30];
struct Huff { first: [u32; 31], base: [u16; 31], count: [u16; 31], syms: [u16; 257] }
static HUFF: LazyLock<Huff> = LazyLock::new(|| {
    let mut h = Huff { first: [0; 31], base: [0; 31], count: [0; 31], syms: [0; 257] };
    let (mut code, mut k) = (0u32, 0);
    for l in 1..31 {
        code <<= 1;
        h.first[l] = code; h.base[l] = k as u16;
        for (s, _) in HUFF_LEN.iter().enumerate().filter(|x| *x.1 as usize == l) { h.syms[k] = s as u16; k += 1; code += 1; }
        h.count[l] = k as u16 - h.base[l];
    }
    h
});
/// Decodes an HPACK/QPACK Huffman string (RFC 7541 section 5.2). `None` if it contains EOS or bad padding.
pub fn huffman(d: &[u8]) -> Option<Vec<u8>> {
    let h = &*HUFF;
    let mut out = Vec::with_capacity(d.len() * 8 / 5);
    let (mut acc, mut n, mut i) = (0u64, 0u32, 0);
    loop {
        while n <= 56 && i < d.len() { acc = acc << 8 | d[i] as u64; n += 8; i += 1; }
        let mut l = 5;
        loop {
            // What is left must be fewer than 8 one bits.
            if l > n { return (n < 8 && acc & ((1 << n) - 1) == (1 << n) - 1).then_some(out); }
            if l > 30 { return None; }
            let c = (acc >> (n - l)) as u32 & ((1 << l) - 1);
            let k = c.wrapping_sub(h.first[l as usize]);
            if c >= h.first[l as usize] && k < h.count[l as usize] as u32 {
                let s = h.syms[h.base[l as usize] as usize + k as usize];
                if s == 256 { return None; }
                out.push(s as u8); n -= l; break;
            }
            l += 1;
        }
    }
}
/// Prefix-coded integer (RFC 7541 section 5.1): (value, bytes used). `None` when truncated or oversized.
pub fn prefix_int(d: &[u8], bits: u32) -> Option<(u64, usize)> {
    let m = (1u64 << bits) - 1;
    let mut v = *d.first()? as u64 & m;
    if v < m { return Some((v, 1)); }
    for i in 0..8 {
        let b = *d.get(1 + i)? as u64;
        v += (b & 0x7f) << (7 * i);
        if b & 0x80 == 0 { return Some((v, i + 2)); }
    }
    None
}
fn hstr(d: &[u8]) -> Option<(Arc<str>, usize)> {
    let (l, n) = prefix_int(d, 7)?;
    let raw = d.get(n..n.checked_add(l as usize)?)?;
    let v = if d[0] & 0x80 != 0 { huffman(raw).map_or_else(|| "<Huffman decoding failed>".into(), |v| String::from_utf8_lossy(&v).into()) } else { String::from_utf8_lossy(raw).into() };
    Some((v, n + l as usize))
}
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
enum Repr { Indexed, IncIdx, IncNew, NoIdx, NoNew, NeverIdx, NeverNew, Resize }
const REPRS: [&str; 8] = ["Indexed Header Field", "Literal Header Field with Incremental Indexing - Indexed Name", "Literal Header Field with Incremental Indexing - New Name", "Literal Header Field without Indexing - Indexed Name", "Literal Header Field without Indexing - New Name", "Literal Header Field never Indexed - Indexed Name", "Literal Header Field never Indexed - New Name", ""];
#[derive(Debug)]
struct Hdr { name: Arc<str>, value: Arc<str>, repr: Repr, index: u32, off: u32, len: u32 }
/// One direction's decoding context.
struct Hpack { table: VecDeque<(Arc<str>, Arc<str>)>, size: usize, max: usize }
impl Default for Hpack { fn default() -> Self { Hpack { table: VecDeque::new(), size: 0, max: 4096 } } }
impl Hpack {
    fn get(&self, i: u64) -> (Arc<str>, Arc<str>) {
        match i { 1..=61 => { let e = STATIC[i as usize - 1]; (e.0.into(), e.1.into()) } _ => self.table.get((i as usize).wrapping_sub(62)).cloned().unwrap_or_else(|| ("<unknown>".into(), "".into())) }
    }
    fn evict(&mut self, room: usize) { while self.size + room > self.max { let Some(e) = self.table.pop_back() else { break }; self.size -= e.0.len() + e.1.len() + 32; } }
    /// Decodes the complete instructions in `d`, returning how many bytes they took.
    fn decode(&mut self, d: &[u8], out: &mut Vec<Hdr>) -> usize {
        let (mut o, mut total) = (0, 0);
        while o < d.len() {
            let r = &d[o..];
            let b = r[0];
            let (bits, base) = if b & 0x80 != 0 { (7, Repr::Indexed) } else if b & 0x40 != 0 { (6, Repr::IncIdx) } else if b & 0x20 != 0 { (5, Repr::Resize) } else if b & 0x10 != 0 { (4, Repr::NeverIdx) } else { (4, Repr::NoIdx) };
            let Some((i, mut n)) = prefix_int(r, bits) else { break };
            let (mut name, mut value, mut repr): (Arc<str>, Arc<str>, Repr) = ("".into(), "".into(), base);
            match base {
                Repr::Resize => { self.max = (i as usize).min(1 << 20); self.evict(0); }
                Repr::Indexed => (name, value) = self.get(i),
                _ => {
                    if i > 0 { name = self.get(i).0; } else {
                        repr = match base { Repr::IncIdx => Repr::IncNew, Repr::NoIdx => Repr::NoNew, _ => Repr::NeverNew };
                        let Some((s, l)) = hstr(&r[n..]) else { break }; name = s; n += l;
                    }
                    let Some((s, l)) = hstr(&r[n..]) else { break }; value = s; n += l;
                    if base == Repr::IncIdx {
                        let sz = name.len() + value.len() + 32;
                        self.evict(sz);
                        if sz <= self.max { self.size += sz; self.table.push_front((name.clone(), value.clone())); }
                    }
                }
            }
            total += name.len() + value.len();
            // Keep the table in step, but stop collecting when a small block expands enormously.
            if total < 1 << 20 && out.len() < 10_000 { out.push(Hdr { name, value, repr, index: i as u32, off: o as u32, len: n as u32 }); }
            o += n;
        }
        o
    }
}

// --- connection state ---
static K_HDRS: Field = none("", "");
static K_PKT: Field = none("", "");
static K_TIME: Field = none("", "");
static K_WIN: Field = none("", "");
static K_URI: Field = none("", "");
static K_PATH: Field = none("", "");
static K_CT: Field = none("", "");
static K_CE: Field = none("", "");
static K_BODY: Field = none("", "");
static K_FRAGS: Field = none("", "");
static K_STATE: Field = none("", "");
static K_REASM: Field = none("", "");
static K_OPEN: Field = none("", "");
/// `K_STATE` of DATA frames.
const PARTIAL: u64 = 0; const COMPLETE: u64 = 1; const GRPC_MSGS: u64 = 2;
static K_FIRST: Field = none("", "");

#[derive(Default)]
struct Side { hdrs: bool, ct: Box<str>, ce: Box<str>, body: Vec<u8>, frags: Vec<(u32, u32)>, over: bool }
struct Strm { win: [i64; 2], path: Box<str>, scheme: Box<str>, auth: Box<str>, uri: Box<str>, ws: Option<Box<Ws>>, req: Option<(u32, i64, u8)>, side: [Side; 2] }
#[derive(Default)]
struct Dir { hp: Hpack, started: bool, left: Vec<u8>, promised: Option<u32> }
pub struct Http2 { dirs: [Dir; 2], streams: HashMap<u32, Strm>, conn: [i64; 2], init: [i64; 2] }
impl Default for Http2 { fn default() -> Self { Http2 { dirs: Default::default(), streams: HashMap::new(), conn: [65535; 2], init: [65535; 2] } } }
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_BODY: usize = 16 << 20;

impl Http2 {
    fn stream(&mut self, id: u32) -> &mut Strm {
        let w = self.init;
        if self.streams.len() > 65536 && !self.streams.contains_key(&id) { self.streams.clear(); }
        self.streams.entry(id).or_insert_with(|| Strm { win: w, path: "".into(), scheme: "http".into(), auth: "".into(), uri: "".into(), ws: None, req: None, side: Default::default() })
    }
    fn headers(&mut self, d: usize, id: u32, frag: &[u8], end: bool, cx: &mut FrameCx) {
        let mut out = vec![];
        let dir = &mut self.dirs[d];
        let had = dir.left.len();
        if had > 0 { dir.left.extend_from_slice(frag); let b = std::mem::take(&mut dir.left); let n = dir.hp.decode(&b, &mut out); dir.left = b[n..].to_vec(); }
        else { let n = dir.hp.decode(frag, &mut out); dir.left = frag[n..].to_vec(); }
        if end { dir.left.clear(); }
        let target = dir.promised.unwrap_or(id);
        if end { dir.promised = None; }
        let get = |n: &str| out.iter().find(|h| &*h.name == n).map(|h| h.value.clone());
        let (method, path, status) = (get(":method"), get(":path"), get(":status"));
        let (scheme, auth) = (get(":scheme"), get(":authority").or_else(|| get("host")));
        let (ct, ce) = (get("content-type"), get("content-encoding"));
        let (proto, ext) = (get(":protocol"), get("sec-websocket-extensions"));
        let (pkt, ts) = (cx.pkt, cx.ts);
        let s = self.stream(target);
        if path.is_some() || auth.is_some() {
            if let Some(p) = path { s.path = (&*p).into(); }
            if let Some(v) = scheme { s.scheme = (&*v).into(); }
            if let Some(a) = auth { s.auth = (&*a).into(); }
            s.uri = if s.path.is_empty() { s.auth.clone() } else if s.auth.is_empty() { "".into() } else { format!("{}://{}{}", s.scheme, s.auth, s.path).into() };
        }
        if proto.as_deref() == Some("websocket") { s.ws = Some(Default::default()); }
        if let (Some(w), Some(e)) = (&mut s.ws, ext) { if status.is_some() && e.contains("permessage-deflate") { w.pmc = true; } }
        if method.is_some() { s.req = Some((pkt, ts, if target == id { d as u8 } else { 1 - d as u8 })); cx.meta.kv.push((&K_NO, Val::U(target as u64))); }
        else if let Some((p, t, _)) = s.req.filter(|r| r.2 as usize != d) { cx.meta.kv.extend([(&K_REQ, Val::U(target as u64)), (&K_PKT, Val::U(p as u64 + 1)), (&K_TIME, Val::D(ts - t))]); }
        let side = &mut s.side[d];
        side.hdrs = true;
        if let Some(v) = ct { side.ct = (&*v).into(); }
        if let Some(v) = ce { side.ce = (&*v).into(); }
        // Representation, index and extent of each header, packed for the dissector.
        let mut info = Vec::with_capacity(out.len() * 13);
        for h in &out {
            let (a, b) = ((h.off as usize).saturating_sub(had), (h.off + h.len) as usize - had.min((h.off + h.len) as usize));
            info.push(h.repr as u8);
            for v in [h.index, a as u32, (b - a) as u32] { info.extend_from_slice(&v.to_be_bytes()); }
        }
        if !out.is_empty() { cx.meta.kv.push((&K_HDRS, Val::Y(info.into()))); }
        cx.meta.headers = out.iter().map(|h| ((&*h.name).into(), (&*h.value).into())).collect();
    }
    fn data(&mut self, d: usize, id: u32, p: &[u8], end: bool, cx: &mut FrameCx) {
        let l = p.len() as i64;
        let cb = self.conn[d]; self.conn[d] -= l;
        let ca = self.conn[d];
        let s = self.stream(id);
        let sb = s.win[d]; s.win[d] -= l;
        cx.meta.kv.push((&K_WIN, win(&[cb, ca, sb, sb - l])));
        if !s.path.is_empty() { cx.meta.kv.push((&K_PATH, Val::S(s.path.clone()))); }
        let side = &mut s.side[d];
        if let Some(w) = &mut s.ws {
            side.body.extend_from_slice(p);
            let mut o = 0;
            while o < side.body.len() {
                let mut c = FrameCx { dir: cx.dir, pkt: cx.pkt, ts: cx.ts, datagram: false, ports: cx.ports, keys: cx.keys, meta: Meta::default(), switch: None };
                match w.frame(&side.body[o..], &mut c) {
                    Frame::Pdu(n) => {
                        c.meta.kv.push((&super::websocket::K_OUTER, Val::S(format!("DATA[{id}]").into())));
                        let pdu = Pdu { pkt: cx.pkt, off: 0, len: n as u32, segs: None, meta: Some(Box::new(c.meta)), dir: cx.dir, proto: None };
                        cx.meta.inner.push(Inner { proto: REG.by_name.get("websocket").copied(), name: "WebSocket", pdu, data: side.body[o..o + n].into() }); o += n;
                    }
                    Frame::Need(_) if side.body.len() < MAX_BODY => break,
                    _ => o = side.body.len(),
                }
            }
            side.body.drain(..o);
            return;
        }
        let grpc = side.ct.starts_with("application/grpc");
        let text = side.ct.starts_with("application/grpc-web-text");
        let (mut state, key) = (PARTIAL, Val::U((id as u64) << 1 | d as u64));
        if side.over || side.body.len() + p.len() > MAX_BODY { side.over = true; side.body = vec![]; side.frags = vec![]; }
        else if grpc {
            side.frags.push((cx.pkt, p.len() as u32));
            let fresh = side.body.is_empty();
            if !fresh { side.body.extend_from_slice(p); }
            let all: &[u8] = if fresh { p } else { &side.body };
            let (o, first) = grpc_whole(all, text);
            if o > 0 && text {
                state = GRPC_MSGS;
                if !fresh { cx.meta.kv.extend([(&K_BODY, Val::Y(std::mem::take(&mut side.body).into())), (&K_FRAGS, frag_list(&side.frags)), (&K_REASM, key)]); }
                side.frags.clear();
            } else if o > 0 {
                state = GRPC_MSGS;
                let part = o < all.len();
                if !fresh || part { cx.meta.kv.push((&K_BODY, Val::Y(all[..o].into()))); }
                if side.frags.len() > 1 {
                    let before: u32 = side.frags[..side.frags.len() - 1].iter().map(|f| f.1).sum();
                    if let Some(l) = side.frags.last_mut() { l.1 = (first as u32).saturating_sub(before); }
                    cx.meta.kv.extend([(&K_FRAGS, frag_list(&side.frags)), (&K_FIRST, Val::U(first as u64)), (&K_REASM, key)]);
                }
                side.body = all[o..].to_vec(); side.frags.clear();
                if part { side.frags.push((cx.pkt, side.body.len() as u32)); }
            } else if fresh { side.body = p.to_vec(); }
        } else if !side.hdrs {
            // Data on a stream whose headers were not captured is left as it is.
        } else if end {
            state = COMPLETE;
            if !side.frags.is_empty() {
                side.frags.push((cx.pkt, p.len() as u32)); side.body.extend_from_slice(p);
                cx.meta.kv.extend([(&K_FRAGS, frag_list(&side.frags)), (&K_BODY, Val::Y(std::mem::take(&mut side.body).into())), (&K_REASM, key)]);
                side.frags = vec![];
            }
        } else { side.frags.push((cx.pkt, p.len() as u32)); side.body.extend_from_slice(p); }
        cx.meta.kv.push((&K_STATE, Val::U(state)));
        if !side.frags.is_empty() { cx.meta.kv.push((&K_OPEN, Val::B(true))); }
        if !side.ct.is_empty() && (grpc || state != PARTIAL) { cx.meta.kv.push((&K_CT, Val::S(side.ct.clone()))); }
        if !side.ce.is_empty() && state != PARTIAL { cx.meta.kv.push((&K_CE, Val::S(side.ce.clone()))); }
    }
}
fn win(v: &[i64]) -> Val { Val::Y(v.iter().flat_map(|x| (*x as i32).to_be_bytes()).collect()) }
fn frag_list(f: &[(u32, u32)]) -> Val { Val::Y(f.iter().flat_map(|x| [x.0.to_be_bytes(), x.1.to_be_bytes()]).flatten().collect()) }
/// Payload without padding and priority, for frame types that have them: (start, end).
fn body_range(ty: u8, fl: u8, p: &[u8]) -> Option<(usize, usize)> {
    let (mut s, mut e) = (0, p.len());
    if fl & 8 != 0 && matches!(ty, 0 | 1 | 5 | 9) { s = 1; e = e.checked_sub(*p.first()? as usize)?; }
    if ty == 1 && fl & 0x20 != 0 { s += 5; }
    if ty == 5 { s += 4; }
    (s <= e).then_some((s, e))
}
impl Decoder for Http2 {
    fn frame(&mut self, data: &[u8], cx: &mut FrameCx) -> Frame {
        let d = cx.dir as usize & 1;
        if !self.dirs[d].started && data[0] == b'P' {
            if data.starts_with(PREFACE) { return Frame::Pdu(24); }
            if PREFACE.starts_with(data) { return Frame::Need(24); }
        }
        if data.len() < 9 { return Frame::Need(9); }
        let (len, ty, fl) = (u32::from_be_bytes([0, data[0], data[1], data[2]]) as usize, data[3], data[4]);
        // Default frame limit is 16 KiB; anything far above it means we are out of step.
        if len > 1 << 22 || !self.dirs[d].started && len > 16384 { return Frame::Reject; }
        if data.len() < 9 + len { return Frame::Need(9 + len); }
        self.dirs[d].started = true;
        let id = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) & 0x7fff_ffff;
        let p = &data[9..9 + len];
        match ty {
            0 => if let Some((s, e)) = body_range(ty, fl, p) { self.data(d, id, &p[s..e], fl & 1 != 0, cx); },
            1 | 5 | 9 => if let Some((s, e)) = body_range(ty, fl, p) {
                if ty != 9 { self.dirs[d].left.clear(); self.dirs[d].promised = None; }
                if ty == 5 { self.dirs[d].promised = Some(u32::from_be_bytes([p[s - 4], p[s - 3], p[s - 2], p[s - 1]]) & 0x7fff_ffff); }
                self.headers(d, id, &p[s..e], fl & 4 != 0, cx);
            },
            4 if fl & 1 == 0 => for c in p.chunks_exact(6).filter(|c| c[..2] == [0, 4]) {
                let v = u32::from_be_bytes([c[2], c[3], c[4], c[5]]) as i64;
                let delta = v - self.init[1 - d]; self.init[1 - d] = v;
                for s in self.streams.values_mut() { s.win[1 - d] += delta; }
            },
            8 if len >= 4 => {
                let inc = (u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff) as i64;
                let w = if id == 0 { &mut self.conn[1 - d] } else { &mut self.stream(id).win[1 - d] };
                let b = *w; *w += inc;
                cx.meta.kv.push((&K_WIN, win(&[b, b + inc])));
            }
            _ => {}
        }
        if id != 0 { if let Some(s) = self.streams.get(&id).filter(|s| !s.uri.is_empty()) { cx.meta.kv.push((&K_URI, Val::S(s.uri.clone()))); } }
        Frame::Pdu(9 + len)
    }
}

// --- dissection ---
fn http2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let old = cx.protocol;
    cx.layer(&HTTP2, b, b.len());
    if old.starts_with("GRPC") { cx.protocol = old; }
    if b.d.starts_with(PREFACE) {
        let n = cx.add(&STREAM, b, 0, 24, Value::None); label!(cx, n, "Stream: Magic");
        cx.open(); cx.str(&MAGIC, b, 0, 24)?; cx.close();
        info!(cx, "Magic");
        return Ok(());
    }
    let (len, ty, fl, id) = (b.be24(0)? as usize, b.u8(3)?, b.u8(4)?, b.be32(5)? & 0x7fff_ffff);
    let hs: &'a [(Box<str>, Box<str>)] = cx.pdu.and_then(|p| p.meta.as_deref()).map_or(&[], |m| &m.headers);
    let find = |n: &str| hs.iter().find(|h| &*h.0 == n).map(|h| &*h.1);
    let known = TYPE.lookup(ty as u64);
    let what = if !matches!(ty, 1 | 5 | 9) { None } else if let Some(m) = find(":method") { Some((m, find(":path").or(find(":authority")).unwrap_or(""))) }
        else { find(":status").map(|s| (s, s.parse().ok().and_then(status_text).unwrap_or(""))) };
    match known { Some(t) => info!(cx, "{t}[{id}]"), None => info!(cx, "Unknown type ({ty})[{id}]") }
    if let Some((a, c)) = what { info_add!(cx, ": {a} {c}"); }
    let n = cx.add(&STREAM, b, 0, 9 + len, Value::None);
    label!(cx, n, "Stream: {}, Stream ID: {id}, Length {len}", known.unwrap_or("Unknown type"));
    if let Some((a, c)) = what { append!(cx, n, ", {a} {c}"); }
    cx.open();
    cx.be(&LENGTH, b, 0, 3)?; cx.be(&TYPE, b, 3, 1)?;
    let i = cx.be(&FLAGS, b, 4, 1).map(|_| cx.nodes.len().wrapping_sub(1))?;
    let list: &[(&'static Field, u64)] = match ty {
        0 => &[(&FU_DATA, 0xf6), (&FL_PAD, 8), (&FL_END, 1)], 1 => &[(&FU_HDR, 0xd2), (&FL_PRI, 0x20), (&FL_PAD, 8), (&FL_EH, 4), (&FL_END, 1)],
        4 => &[(&FU_SET, 0xfe), (&FL_ACKS, 1)], 5 => &[(&FU_PUSH, 0xf3), (&FL_PAD, 8), (&FL_EH, 4)], 6 => &[(&FU_PING, 0xfe), (&FL_ACKP, 1)],
        9 => &[(&FU_CONT, 0xfb), (&FL_PAD, 8), (&FL_EH, 4)], _ => &[(&FU, 0xff)] };
    if cx.full() { for (f, m) in list { if fl as u64 & m != 0 && !f.name.contains("unused") { append!(cx, i, ", {}", f.label); } } }
    cx.open(); cx.flags(b, 4, 1, list)?; cx.close();
    cx.bits(&RESV, b, 5, 4, 0x8000_0000)?; cx.bits(&STREAMID, b, 5, 4, 0x7fff_ffff)?;
    let p = b.sub(9, len);
    let w = kv_y(cx, &K_WIN).map(|w| w.chunks_exact(4).map(|c| i32::from_be_bytes([c[0], c[1], c[2], c[3]]) as i64).collect::<Vec<_>>()).unwrap_or_default();
    match ty {
        0 | 1 | 5 | 9 => {
            let padded = fl & 8 != 0;
            let pad = if padded { cx.be(&PADDING, p, 0, 1)? } else { 0 };
            cx.gen(&PAD_LEN, Value::U(pad));
            let mut o = padded as usize;
            if ty == 1 && fl & 0x20 != 0 { priority(cx, p, o)?; }
            if ty == 5 { cx.bits(&PP_R, p, o, 4, 0x8000_0000)?; cx.bits(&PP_ID, p, o, 4, 0x7fff_ffff)?; }
            let Some((s, e)) = body_range(ty, fl, p.d) else { return Err(Short) };
            o = s;
            let d = p.sub(o, e - o);
            if ty == 0 { data(cx, id, p, d, e, w)?; return Ok(()); }
            cx.bytes(match ty { 1 => &BLOCK, 5 => &PP_BLOCK, _ => &CONT_BLOCK }, d, 0, d.len())?;
            headers(cx, d, hs);
            if e < p.len() { cx.bytes(match ty { 1 => &HDR_PAD, 5 => &PP_PAD, _ => &CONT_PAD }, p, e, p.len() - e)?; }
            if let Some(f) = kv_u(cx, &K_PKT) {
                if let Some(Val::D(t)) = kv(cx, &K_TIME) { cx.gen(&TIME, Value::D(*t)); }
                cx.gen(&REQ_IN, Value::U(f));
            } else if wants(cx, &RSP_IN) { if let Some(f) = kv_u(cx, &K_NO).and_then(|n| find_later(cx, &K_REQ, n)) { cx.gen(&RSP_IN, Value::U(f as u64 + 1)); } }
        }
        2 => priority(cx, p, 0)?,
        3 => { cx.be(&RST_ERR, p, 0, 4)?; }
        4 => settings(cx, p)?,
        6 => { cx.bytes(if fl & 1 != 0 { &PONG } else { &PING }, p, 0, 8)?; }
        7 => {
            cx.bits(&GA_R, p, 0, 4, 0x8000_0000)?; cx.bits(&GA_LAST, p, 0, 4, 0x7fff_ffff)?; cx.be(&GA_ERR, p, 4, 4)?;
            if p.len() > 8 { cx.bytes(&GA_DATA, p, 8, p.len() - 8)?; }
        }
        8 => {
            cx.bits(&WU_R, p, 0, 4, 0x8000_0000)?; cx.bits(&WU_INC, p, 0, 4, 0x7fff_ffff)?;
            if let [x, y] = w[..] { let (f, g) = if id == 0 { (&CW_B, &CW_A) } else { (&SW_B, &SW_A) }; cx.gen(f, Value::I(x)); cx.gen(g, Value::I(y)); }
        }
        10 => { let l = cx.be(&ALT_OLEN, p, 0, 2)? as usize; if l > 0 { cx.str(&ALT_ORIGIN, p, 2, l)?; } if p.len() > 2 + l { cx.str(&ALT_VALUE, p, 2 + l, p.len() - 2 - l)?; } }
        12 => { let mut o = 0; while o < p.len() { let l = cx.be(&ORIGIN_LEN, p, o, 2)? as usize; cx.str(&ORIGIN, p, o + 2, l)?; o += 2 + l; } }
        16 => { let v = p.be32(0)? & 0x7fff_ffff; cx.add(&PU_ID, p, 0, 4, Value::U(v as u64)); cx.str(&PU_VALUE, p, 4, p.len() - 4)?; }
        _ => { if !p.is_empty() { cx.bytes(&UNKNOWN, p, 0, p.len())?; } }
    }
    uri(cx);
    cx.close();
    Ok(())
}
/// The entries of a SETTINGS payload, also carried by HTTP/1.1's HTTP2-Settings header.
pub fn settings<'a>(cx: &mut Cx<'a>, p: Buf<'a>) -> R {
    for o in (0..p.len()).step_by(6) {
        let (k, v) = (p.be16(o)? as u64, p.be32(o + 2)?);
        let n = cx.add(&SETTINGS, p, o, 6, Value::None);
        match setting(k) { Some(s) => label!(cx, n, "Settings - {s} : {v}"), None => label!(cx, n, "Settings - Unknown ({k}) : {v}") }
        cx.open(); cx.be(&SET_ID, p, o, 2)?;
        cx.be(match k { 1 => &SET_HTS, 2 => &SET_PUSH, 3 => &SET_MCS, 4 => &SET_IWS, 5 => &SET_MFS, 6 => &SET_MHL, 8 => &SET_XC, 9 => &SET_NOP, 16 => &SET_RENEG, _ => &SET_UNK }, p, o + 2, 4)?;
        cx.close();
    }
    Ok(())
}
fn uri(cx: &mut Cx) { if let Some(u) = kv_s(cx, &K_URI) { cx.gen(&FULL_URI, Value::S(u)); } }
fn priority<'a>(cx: &mut Cx<'a>, p: Buf<'a>, o: usize) -> R {
    cx.bits(&EXCL, p, o, 4, 0x8000_0000)?; cx.bits(&DEP, p, o, 4, 0x7fff_ffff)?;
    let w = cx.be(&WEIGHT, p, o + 4, 1)?; cx.gen(&WEIGHT_R, Value::U(w + 1));
    Ok(())
}
fn headers<'a>(cx: &mut Cx<'a>, d: Buf<'a>, hs: &'a [(Box<str>, Box<str>)]) {
    let info = kv_y(cx, &K_HDRS).unwrap_or(&[]);
    if hs.is_empty() || cx.mode == Mode::Columns { return; }
    let count = info.chunks_exact(13).filter(|i| i[0] != Repr::Resize as u8).count();
    cx.gen(&HLEN, Value::U(hs.iter().zip(info.chunks_exact(13)).filter(|x| x.1[0] != Repr::Resize as u8).map(|(h, _)| h.0.len() + h.1.len() + 8).sum::<usize>() as u64));
    cx.gen(&HCOUNT, Value::U(count as u64));
    for ((name, value), i) in hs.iter().zip(info.chunks_exact(13)) {
        let g = |k: usize| u32::from_be_bytes([i[k], i[k + 1], i[k + 2], i[k + 3]]) as usize;
        let (index, o, l) = (g(1) as u64, g(5), g(9));
        if i[0] == Repr::Resize as u8 { cx.add(&HTSU, d, o, l, Value::None); cx.open(); cx.add(&HTSU_N, d, o, l, Value::U(index)); cx.close(); continue; }
        let n = cx.add(&HEADER, d, o, l, Value::None);
        let known: &'static Option<&'static Field> = header_field(name);
        let status = known.is_some_and(|f| std::ptr::eq(f, &H_STATUS)).then(|| value.parse().ok().and_then(status_text)).flatten();
        label!(cx, n, "Header: {name}: {}{}{}", escape(value), if status.is_some() { " " } else { "" }, status.unwrap_or(""));
        cx.open();
        cx.add(&HNLEN, d, o, l, Value::U(name.len() as u64)); cx.add(&HNAME, d, o, l, Value::S(name));
        cx.add(&HVLEN, d, o, l, Value::U(value.len() as u64)); cx.add(&HVALUE, d, o, l, Value::S(value));
        if let Some(f) = *known { match f.ty { Ty::Uint => { if let Ok(v) = value.parse() { cx.add(f, d, o, l, Value::U(v)); } } _ => { cx.add(f, d, o, l, Value::S(value)); } } }
        if wants(cx, &HUNESC) { let s = if value.contains('%') { cx.arena.alloc_str(&unpercent(value.as_bytes(), false)) } else { &**value }; cx.gen(&HUNESC, Value::S(s)); }
        cx.add(&HREPR, d, o, l, Value::S(REPRS[(i[0] & 7) as usize]));
        if index > 0 { cx.add(&HINDEX, d, o, l, Value::U(index)); }
        cx.close();
    }
}
fn header_field(n: &str) -> &'static Option<&'static Field> {
    static M: LazyLock<HashMap<&'static str, Option<&'static Field>>> = LazyLock::new(|| HEADERS.iter().map(|f| (f.label, Some(*f))).collect());
    M.get(n).unwrap_or(&None)
}
fn data<'a>(cx: &mut Cx<'a>, id: u32, p: Buf<'a>, d: Buf<'a>, e: usize, w: Vec<i64>) -> R {
    let (state, ct, ce) = (kv_u(cx, &K_STATE), kv_s(cx, &K_CT).unwrap_or(""), kv_s(cx, &K_CE).unwrap_or(""));
    let grpc = ct.starts_with("application/grpc");
    let mut body = d;
    let frags = kv_y(cx, &K_FRAGS);
    if let Some(f) = frags {
        let whole = kv_y(cx, &K_BODY).unwrap_or(d.d);
        let whole = kv_u(cx, &K_FIRST).and_then(|n| whole.get(..n as usize)).unwrap_or(whole);
        let n = cx.gen(&FRAGS, Value::None); label!(cx, n, "{} Body fragments ({} bytes)", f.len() / 8, whole.len());
        cx.open();
        for c in f.chunks_exact(8) { let (k, l) = (u32::from_be_bytes([c[0], c[1], c[2], c[3]]), u32::from_be_bytes([c[4], c[5], c[6], c[7]])); let n = cx.gen(&FRAG, Value::U(k as u64 + 1)); label!(cx, n, "Frame: {}, payload: {l} bytes", k + 1); }
        cx.gen(&FRAG_N, Value::U(f.len() as u64 / 8)); cx.gen(&REASM_LEN, Value::U(whole.len() as u64)); cx.gen(&REASM_DATA, Value::Y(whole));
        cx.close();
    }
    if let Some(v) = kv_y(cx, &K_BODY) { body = cx.source("Reassembled body", v); }
    let mut failed = false;
    if state == Some(COMPLETE) && !ce.is_empty() && !body.is_empty() {
        match decode_body(ce, body.d) {
            Some(v) => { text!(cx, body, 0, body.len(), "Content-encoded entity body ({ce}): {} bytes -> {} bytes", body.len(), v.len()); body = cx.source_vec("Uncompressed entity body", &v); }
            None => { text!(cx, body, 0, body.len(), "Content-encoded entity body ({ce}): {} bytes", body.len()); cx.gen(&BAD_ENC, Value::None); failed = true; }
        }
    }
    if state != Some(COMPLETE) && wants(cx, &REASM_IN) {
        // Only a frame that leaves something behind belongs to a later one.
        let key = (id as u64) << 1 | cx.dir as u64;
        if kv(cx, &K_OPEN).is_some() { if let Some(f) = find_later(cx, &K_REASM, key) { cx.gen(&REASM_IN, Value::U(f as u64 + 1)); } }
    }
    if grpc { let n = cx.add(&DATA_, d, 0, d.len(), Value::Y(d.d)); label!(cx, n, "DATA payload ({} bytes)", d.len()); }
    else if !body.is_empty() { cx.add(&DATA_, body, 0, body.len(), Value::Y(body.d)); }
    if e < p.len() { cx.bytes(&DATA_PAD, p, e, p.len() - e)?; }
    if let [a, b, c, d] = w[..] { cx.gen(&CW_B, Value::I(a)); cx.gen(&CW_A, Value::I(b)); cx.gen(&SW_B, Value::I(c)); cx.gen(&SW_A, Value::I(d)); }
    uri(cx);
    cx.close();
    if failed { return Ok(()); }
    let path = kv_s(cx, &K_PATH).unwrap_or("");
    let who = if cx.dir == 0 { "Request" } else { "Response" };
    match state {
        Some(GRPC_MSGS) => grpc_body(cx, body, &essence(ct), path, who, Some(ce)),
        Some(COMPLETE) if ct.starts_with("application/grpc") => grpc_body(cx, body, &essence(ct), path, who, Some(ce)),
        Some(COMPLETE) if !ct.is_empty() => by_type(cx, ct, body, 0),
        _ => {}
    }
    Ok(())
}

// --- gRPC ---
/// How much of `d` is whole messages, and the end of the first. Base64 text cannot be cut at a message boundary, so there it is all or nothing.
pub fn grpc_whole(d: &[u8], text: bool) -> (usize, usize) {
    let dec = if text { base64(&d[..d.len() & !3]) } else { None };
    let all = dec.as_deref().unwrap_or(d);
    let (mut o, mut first) = (0, 0);
    while let Some(h) = all.get(o..o + 5) { let e = o + 5 + u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize; if e > all.len() { break; } o = e; if first == 0 { first = e; } }
    if text { if o > 0 && o == all.len() && d.len() % 4 == 0 { (d.len(), d.len()) } else { (0, 0) } } else { (o, first) }
}
/// Length-prefixed gRPC messages in `b`. `ct` is the bare media type, `enc` the message encoding if known.
pub fn grpc_body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ct: &str, path: &str, who: &str, enc: Option<&str>) {
    let mut b = b;
    let (web, text) = (ct.starts_with("application/grpc-web"), ct.starts_with("application/grpc-web-text"));
    let name = if text { "GRPC-Web-Text" } else if web { "GRPC-Web" } else { "GRPC" };
    if cx.mode == Mode::Index { return; }
    info_add!(cx, " ({name})");
    if text { if let Some(v) = base64(b.d) { b = cx.source_vec("Decoded grpc-web-text", &v); } }
    let sub = ct.split_once('+').map_or("", |x| x.1);
    let mut o = 0;
    while o < b.len() {
        let m = b.at(o);
        let Ok(l) = m.be32(1) else { cx.layer(&GRPC, m, m.len()); cx.add(&G_MAL, m, 0, m.len(), Value::None); break };
        let len = l as usize;
        let body = m.sub(5, len);
        let n = cx.layer(&GRPC, m, 5 + body.len()); cx.protocol = name;
        let trailer = m.d[0] & 0x80 != 0;
        label!(cx, n, "{name} Message{}{path}{}{who}{}", if path.is_empty() { "" } else { ": " }, if who.is_empty() { "" } else { ", " }, if trailer { " (Trailer)" } else { "" });
        let _ = cx.bits(&G_TYPE, m, 0, 1, 0x80); let _ = cx.bits(&G_COMP, m, 0, 1, 1);
        cx.add(&G_LEN, m, 1, 4, Value::U(l as u64));
        o += 5 + body.len();
        if body.len() < len { cx.add(&G_MAL, m, 0, m.len(), Value::None); break; }
        if body.is_empty() { continue; }
        let k = cx.add(&G_DATA, body, 0, body.len(), Value::Y(body.d)); label!(cx, k, "Message Data: {} bytes", body.len());
        let mut inner = body;
        if m.d[0] & 1 != 0 {
            match decode_body(enc.filter(|e| !e.is_empty() && *e != "identity").unwrap_or("gzip"), body.d) { Some(v) => inner = cx.source_vec("Uncompressed gRPC message", &v), None => { cx.add(&G_BAD, body, 0, body.len(), Value::None); continue; } }
        }
        if trailer { text_lines(cx, inner, ct); }
        else if sub == "json" { json(cx, inner, ct); }
        // The bare type says nothing about the encoding, and some services send JSON.
        else if sub.is_empty() && inner.d.trim_ascii().starts_with(b"{") && inner.d.trim_ascii().ends_with(b"}") { json(cx, inner, &format!("{ct}+json")); }
        else if matches!(sub, "" | "proto") { sub_named(cx, "protobuf", inner); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> { let s: String = s.split_whitespace().collect(); (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect() }
    fn dec(h: &mut Hpack, s: &str) -> Vec<String> { let (b, mut o) = (hex(s), vec![]); assert_eq!(h.decode(&b, &mut o), b.len()); o.iter().map(|h| format!("{}: {}", h.name, h.value)).collect() }
    #[test] fn integers() {
        assert_eq!(prefix_int(&[0x0a], 5), Some((10, 1))); assert_eq!(prefix_int(&[0x1f, 0x9a, 0x0a], 5), Some((1337, 3)));
        assert_eq!(prefix_int(&[0x1f, 0x9a], 5), None); assert_eq!(prefix_int(&[0xff; 20], 7), None);
    }
    #[test] fn huffman_strings() {
        assert_eq!(huffman(&hex("f1e3 c2e5 f23a 6ba0 ab90 f4ff")).unwrap(), b"www.example.com");
        assert_eq!(huffman(&hex("d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff")).unwrap(), b"Mon, 21 Oct 2013 20:13:21 GMT");
        assert_eq!(huffman(&[]).unwrap(), b""); assert!(huffman(&[0xff; 4]).is_none()); assert!(huffman(&[0x00]).is_none());
    }
    // RFC 7541 appendix C.4: three requests on one connection, Huffman coded.
    #[test] fn requests() {
        let mut h = Hpack::default();
        assert_eq!(dec(&mut h, "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"), [":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com"]);
        assert_eq!(dec(&mut h, "8286 84be 5886 a8eb 1064 9cbf")[3..], [":authority: www.example.com", "cache-control: no-cache"]);
        assert_eq!(dec(&mut h, "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")[2..], [":path: /index.html", ":authority: www.example.com", "custom-key: custom-value"]);
        assert_eq!((h.size, h.table.len()), (164, 3));
    }
    // RFC 7541 appendix C.5: responses with a 256-byte table, forcing eviction.
    #[test] fn eviction() {
        let mut h = Hpack { max: 256, ..Default::default() };
        dec(&mut h, "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
        assert_eq!(h.size, 222);
        assert_eq!(dec(&mut h, "4803 3330 37c1 c0bf"), [":status: 307", "cache-control: private", "date: Mon, 21 Oct 2013 20:13:21 GMT", "location: https://www.example.com"]);
        assert_eq!((h.size, h.table.len()), (222, 4));
    }
    #[test] fn truncated_and_resize() {
        let mut h = Hpack::default(); let mut o = vec![];
        assert_eq!(h.decode(&hex("82 410b 6578"), &mut o), 1);
        assert_eq!(h.decode(&hex("20"), &mut o), 1); assert_eq!(h.max, 0);
    }
}
