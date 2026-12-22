//! HTTP/1.x (RFC 9110/9112) and SSDP.
use super::media::{base64, by_type, param, sub_named};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Pdu, Val};
use std::collections::VecDeque;
use std::io::Read;

fields! {
    HTTP = proto("http", "Hypertext Transfer Protocol", "HTTP");
    SSDP = proto("ssdp", "Simple Service Discovery Protocol", "SSDP");
    REQUEST = boolean("http.request", "Request").flag("True", "False");
    RESPONSE = boolean("http.response", "Response").flag("True", "False");
    NOTIFICATION = boolean("http.notification", "Notification").flag("True", "False");
    REQ_LINE = string("http.request.line", "Request line");
    RSP_LINE = string("http.response.line", "Response line");
    METHOD = string("http.request.method", "Request Method");
    URI = string("http.request.uri", "Request URI");
    URI_PATH = string("http.request.uri.path", "Request URI Path");
    URI_SEG = string("http.request.uri.path.segment", "Request URI Path Segment");
    URI_QUERY = string("http.request.uri.query", "Request URI Query");
    URI_PARAM = string("http.request.uri.query.parameter", "Request URI Query Parameter");
    REQ_VER = string("http.request.version", "Request Version");
    RSP_VER = string("http.response.version", "Response Version");
    FULL_URI = string("http.request.full_uri", "Full request URI");
    CODE = uint("http.response.code", "Status Code");
    CODE_DESC = string("http.response.code.desc", "Status Code Description");
    PHRASE = string("http.response.phrase", "Response Phrase");
    H_AUTH = string("http.authorization", "Authorization");
    AUTHBASIC = string("http.authbasic", "Credentials");
    H_PAUTHN = string("http.proxy_authenticate", "Proxy-Authenticate");
    H_PAUTH = string("http.proxy_authorization", "Proxy-Authorization");
    PC_HOST = string("http.proxy_connect_host", "Proxy-Connect-Hostname");
    PC_PORT = uint("http.proxy_connect_port", "Proxy-Connect-Port");
    H_WWW = string("http.www_authenticate", "WWW-Authenticate");
    H_CT = string("http.content_type", "Content-Type");
    H_CL = string("http.content_length_header", "Content-Length");
    CLEN = uint("http.content_length", "Content length");
    H_CE = string("http.content_encoding", "Content-Encoding");
    H_TE = string("http.transfer_encoding", "Transfer-Encoding");
    H_UPGRADE = string("http.upgrade", "Upgrade");
    H_UA = string("http.user_agent", "User-Agent");
    H_HOST = string("http.host", "Host");
    H_RANGE = string("http.range", "Range");
    H_CRANGE = string("http.content_range", "Content-Range");
    H_CONN = string("http.connection", "Connection");
    H_COOKIE = string("http.cookie", "Cookie");
    COOKIE_PAIR = string("http.cookie_pair", "Cookie pair");
    H_ACCEPT = string("http.accept", "Accept");
    H_REFERER = string("http.referer", "Referer");
    H_ALANG = string("http.accept_language", "Accept-Language");
    H_AENC = string("http.accept_encoding", "Accept Encoding");
    H_DATE = string("http.date", "Date");
    H_CC = string("http.cache_control", "Cache-Control");
    H_SERVER = string("http.server", "Server");
    H_LOC = string("http.location", "Location");
    H_WSA = string("http.sec_websocket_accept", "Sec-WebSocket-Accept");
    H_WSE = string("http.sec_websocket_extensions", "Sec-WebSocket-Extensions");
    H_WSK = string("http.sec_websocket_key", "Sec-WebSocket-Key");
    H_WSP = string("http.sec_websocket_protocol", "Sec-WebSocket-Protocol");
    H_WSV = string("http.sec_websocket_version", "Sec-WebSocket-Version");
    H_SETC = string("http.set_cookie", "Set-Cookie");
    H_LM = string("http.last_modified", "Last-Modified");
    H_XFF = string("http.x_forwarded_for", "X-Forwarded-For");
    H_H2S = string("http.http2_settings", "HTTP2-Settings");
    REQ_IN = framenum("http.request_in", "Request in frame");
    RSP_IN = framenum("http.response_in", "Response in frame");
    TIME = duration("http.time", "Time since request");
    TRAILER = string("http.chunked_trailer_part", "trailer-part");
    CH_SIZE = uint("http.chunk_size", "Chunk size").units("octets");
    CH_DATA = bytes("http.chunk_data", "Chunk data");
    CH_BOUND = bytes("http.chunk_boundary", "Chunk boundary");
    FILE_DATA = bytes("http.file_data", "File Data");
    TE_AND_CL = none("http.te_and_length", "The Content-Length and Transfer-Encoding header must not be set together");
    LEAD_CRLF = none("http.leading_crlf", "Leading CRLF previous message in the stream may have extra CRLF");
    BAD_NAME = none("http.bad_header_name", "Illegal characters found in header name");
    BAD_ENC = none("http.decompression_failed", "Decompression failed");
}
static HEADERS: &[(&str, &Field)] = &[("host", &H_HOST), ("user-agent", &H_UA), ("accept", &H_ACCEPT), ("accept-language", &H_ALANG), ("accept-encoding", &H_AENC), ("connection", &H_CONN), ("cookie", &H_COOKIE), ("referer", &H_REFERER),
    ("content-type", &H_CT), ("content-length", &H_CL), ("content-encoding", &H_CE), ("transfer-encoding", &H_TE), ("server", &H_SERVER), ("date", &H_DATE), ("cache-control", &H_CC), ("set-cookie", &H_SETC), ("last-modified", &H_LM),
    ("location", &H_LOC), ("authorization", &H_AUTH), ("proxy-authorization", &H_PAUTH), ("www-authenticate", &H_WWW), ("proxy-authenticate", &H_PAUTHN), ("proxy-connect-hostname", &PC_HOST), ("upgrade", &H_UPGRADE), ("range", &H_RANGE), ("content-range", &H_CRANGE),
    ("x-forwarded-for", &H_XFF), ("http2-settings", &H_H2S), ("sec-websocket-accept", &H_WSA), ("sec-websocket-extensions", &H_WSE), ("sec-websocket-key", &H_WSK), ("sec-websocket-protocol", &H_WSP), ("sec-websocket-version", &H_WSV)];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&HTTP, http).on(&[On(Tcp, 80), On(Tcp, 8080), On(Tcp, 8000), On(Tcp, 3128), On(Tcp, 3132), On(Tcp, 5985), On(Tcp, 8088), On(Tcp, 8888), On(Tcp, 11371), On(Tcp, 1900), On(Tcp, 2869), On(Tcp, 2710), On(Sctp, 80), HeurTcp]).heur(is_http).decoder(|| Box::new(Http::default())),
    Dissector::new(&SSDP, ssdp).on(&[On(Udp, 1900), HeurUdp]).heur(is_ssdp),
] };

// Private keys for facts the decoder passes to the dissector; never shown.
pub static K_NO: Field = none("", "");
pub static K_REQ: Field = none("", "");
static K_FRAME: Field = none("", "");
static K_TIME: Field = none("", "");
static K_URI: Field = none("", "");
static K_HOST: Field = none("", "");
static K_CONNECT: Field = none("", "");
/// Content type of a chunked body delivered piecemeal.
static K_STREAM: Field = none("", "");
static K_BODY: Field = none("", "");
static K_MORE: Field = none("", "");
static K_TUNNEL: Field = none("", "");

/// Value a decoder attached to the current message under `k`.
pub fn kv<'a>(cx: &Cx<'a>, k: &'static Field) -> Option<&'a Val> { cx.pdu?.meta.as_deref()?.kv.iter().find(|x| std::ptr::eq(x.0, k)).map(|x| &x.1) }
pub fn kv_u(cx: &Cx, k: &'static Field) -> Option<u64> { match kv(cx, k)? { Val::U(v) => Some(*v), _ => None } }
pub fn kv_s<'a>(cx: &Cx<'a>, k: &'static Field) -> Option<&'a str> { match kv(cx, k)? { Val::S(v) => Some(v), _ => None } }
pub fn kv_y<'a>(cx: &Cx<'a>, k: &'static Field) -> Option<&'a [u8]> { match kv(cx, k)? { Val::Y(v) => Some(v), _ => None } }
/// Frame of the next message after the current one carrying `k == v`, looking inside decrypted ones too.
pub fn find_later(cx: &Cx, k: &'static Field, v: u64) -> Option<u32> {
    fn has(p: &Pdu, k: &'static Field, v: u64, d: u8) -> bool {
        p.meta.as_ref().is_some_and(|m| m.kv.iter().any(|x| std::ptr::eq(x.0, k) && matches!(x.1, Val::U(u) if u == v)) || d < 3 && m.inner.iter().any(|i| has(&i.pdu, k, v, d + 1)))
    }
    let s = &cx.stream?.pdus;
    let mut i = s.partition_point(|p| p.pkt < cx.pkt);
    if let Some(me) = cx.pdu.and_then(|m| s[i..].iter().take_while(|p| p.pkt == cx.pkt).position(|p| std::ptr::eq(p, m))) { i += me + 1; }
    s[i..].iter().take(8192).find(|p| has(p, k, v, 0)).map(|p| p.pkt)
}
pub fn wants(cx: &Cx, f: &'static Field) -> bool { cx.mode == Mode::Full || cx.mode == Mode::Filter && cx.interest.is_none_or(|i| i.iter().any(|g| std::ptr::eq(*g, f))) }

pub fn status_text(c: u64) -> Option<&'static str> {
    Some(match c { 100 => "Continue", 101 => "Switching Protocols", 102 => "Processing", 103 => "Early Hints", 200 => "OK", 201 => "Created", 202 => "Accepted", 203 => "Non-authoritative Information", 204 => "No Content", 205 => "Reset Content", 206 => "Partial Content", 207 => "Multi-Status", 208 => "Already Reported", 226 => "IM Used",
        300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Found", 303 => "See Other", 304 => "Not Modified", 305 => "Use Proxy", 307 => "Temporary Redirect", 308 => "Permanent Redirect", 400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        406 => "Not Acceptable", 407 => "Proxy Authentication Required", 408 => "Request Time-out", 409 => "Conflict", 410 => "Gone", 411 => "Length Required", 412 => "Precondition Failed", 413 => "Request Entity Too Large", 414 => "Request-URI Too Long", 415 => "Unsupported Media Type", 416 => "Requested Range Not Satisfiable", 417 => "Expectation Failed", 418 => "I'm a teapot",
        421 => "Misdirected Request", 422 => "Unprocessable Entity", 423 => "Locked", 424 => "Failed Dependency", 425 => "Too Early", 426 => "Upgrade Required", 428 => "Precondition Required", 429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Time-out", 505 => "HTTP Version not supported", 506 => "Variant Also Negotiates", 507 => "Insufficient Storage", 508 => "Loop Detected", 510 => "Not Extended", 511 => "Network Authentication Required",
        100..=199 => "Informational - Others", 200..=299 => "Success - Others", 300..=399 => "Redirection - Others", 400..=499 => "Client Error - Others", 500..=599 => "Server Error - Others", _ => return None })
}

// --- message syntax ---
static METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "SUBSCRIBE", "UNSUBSCRIBE", "NOTIFY", "M-SEARCH", "MERGE", "CHECKOUT", "RPC_IN_DATA", "RPC_OUT_DATA", "SSTP_DUPLEX_POST"];
fn is_version(v: &[u8]) -> bool { v.starts_with(b"HTTP/") && v.get(5).is_some_and(u8::is_ascii_digit) }
fn skip_crlf(d: &[u8]) -> usize { d.iter().take(16).take_while(|c| matches!(c, b'\r' | b'\n')).count() }
/// Whether `d` starts with a (possibly still incomplete) request or status line.
fn is_start(d: &[u8]) -> bool {
    if d.starts_with(b"HTTP/") { return is_version(d) && d.iter().take(9).skip(6).any(|c| *c == b' ' || *c == b'.'); }
    let Some(sp) = d.iter().take(33).position(|c| *c == b' ') else { return false };
    let m = &d[..sp];
    if m.is_empty() || !m.iter().all(|c| c.is_ascii_uppercase() || matches!(c, b'-' | b'_')) || m == b"PRI" { return false; }
    match memchr::memchr(b'\n', d) {
        Some(e) => { let l = d[..e].trim_ascii_end(); l.rsplit(|c| *c == b' ').next().is_some_and(is_version) }
        None => METHODS.iter().any(|x| x.as_bytes() == m) && d[sp + 1..].iter().take(256).all(|c| *c >= 0x20),
    }
}
fn is_http(d: &[u8]) -> bool { is_start(&d[skip_crlf(d)..]) }
fn is_ssdp(d: &[u8]) -> bool { is_start(d) && (d.starts_with(b"NOTIFY * ") || d.starts_with(b"M-SEARCH * ") || d.starts_with(b"HTTP/1.")) }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Body { Len(u64), Chunked, Close }
#[derive(Debug)]
struct Head { end: usize, req: bool, code: u16, method: Box<str>, uri: Box<str>, host: Box<str>, upgrade: String, cl: Option<u64>, chunked: bool, ct: Box<str>, deflate: bool }
/// `Err(true)` when more bytes are needed.
fn parse_head(d: &[u8]) -> Result<Head, bool> {
    let s = skip_crlf(d);
    if !is_start(&d[s..]) { return Err(d.len() - s < 9 && (b"HTTP/1.1 ".starts_with(&d[s..]) || d[s..].iter().all(|c| c.is_ascii_uppercase()))); }
    let mut h = Head { end: 0, req: !d[s..].starts_with(b"HTTP/"), code: 0, method: "".into(), uri: "".into(), host: "".into(), upgrade: String::new(), cl: None, chunked: false, ct: "".into(), deflate: false };
    let mut o = s;
    loop {
        let Some(e) = memchr::memchr(b'\n', &d[o..]).map(|i| o + i + 1) else { return Err(d.len() < 1 << 20) };
        let l = d[o..e].trim_ascii_end();
        if o == s {
            let t = String::from_utf8_lossy(l);
            let mut w = t.splitn(2, ' ');
            let (a, b) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
            if h.req { h.method = a.into(); h.uri = b.rsplit_once(' ').map_or(b, |x| x.0).trim().into(); } else { h.code = b.trim_start().split(' ').next().unwrap_or("").parse().unwrap_or(0); }
        } else if l.is_empty() { h.end = e; return Ok(h); }
        else if let Some(c) = memchr::memchr(b':', l) {
            let v = || String::from_utf8_lossy(&l[c + 1..]).trim().to_string();
            match l[..c].trim_ascii().to_ascii_lowercase().as_slice() {
                b"host" => h.host = v().into(), b"upgrade" => h.upgrade = v().to_ascii_lowercase(), b"content-length" => h.cl = v().parse().ok(),
                b"transfer-encoding" => h.chunked = has_token(&v(), "chunked"), b"content-type" => h.ct = v().to_ascii_lowercase().into(), b"sec-websocket-extensions" => h.deflate |= v().contains("permessage-deflate"), _ => {}
            }
        }
        o = e;
    }
}
/// Leading digits: what is shown for a malformed length, which framing ignores.
fn lead_num(v: &str) -> Option<u64> { v[..v.bytes().take_while(u8::is_ascii_digit).count()].parse().ok() }
fn has_token(v: &str, t: &str) -> bool { v.split(',').any(|x| x.trim().eq_ignore_ascii_case(t)) }
/// Size line at `o`: (chunk length, offset after the line). `Err(true)` when incomplete.
fn chunk_line(d: &[u8], o: usize) -> Result<(usize, usize), bool> {
    let Some(e) = memchr::memchr(b'\n', &d[o..]).map(|i| o + i) else { return Err(d.len() - o < 4096) };
    let l = d[o..e].split(|c| *c == b';').next().unwrap_or(&[]).trim_ascii();
    let n = std::str::from_utf8(l).ok().and_then(|s| usize::from_str_radix(s, 16).ok()).filter(|n| *n < 1 << 40).ok_or(false)?;
    Ok((n, e + 1))
}
/// Advances `o` over complete chunks. `Ok` is the end of the body, `Err(0)` malformed, `Err(n)` needs `n` bytes.
fn scan_chunks(d: &[u8], o: &mut usize) -> Result<usize, usize> {
    loop {
        let (n, p) = match chunk_line(d, *o) { Ok(x) => x, Err(true) => return Err(d.len() + 1), Err(false) => return Err(0) };
        if n > 0 {
            if d.len() < p + n + 1 { return Err(p + n + 2); }
            let e = p + n + if d[p + n] == b'\r' { 2 } else { 1 };
            if d.len() < e { return Err(e); }
            if d[e - 1] != b'\n' { return Err(0); }
            *o = e; continue;
        }
        // Trailer section up to a blank line.
        let mut t = p;
        loop {
            let Some(e) = memchr::memchr(b'\n', &d[t..]).map(|i| t + i + 1) else { return Err(d.len() + 1) };
            if d[t..e].trim_ascii().is_empty() { return Ok(e); }
            t = e;
        }
    }
}

// --- framing and request matching ---
struct Req { no: u64, pkt: u32, ts: i64, method: Box<str>, uri: Box<str>, host: Box<str>, upgrade: String }
#[derive(Default)]
struct Half { mark: [u8; 8], seen: usize, head: Option<(Head, Body)>, scan: usize, skip: u64, answered: bool, stream: Option<Streamed> }
/// A gRPC body arriving in chunks: messages are shown as they complete rather than at the end.
struct Streamed { ct: Box<str>, uri: Box<str>, buf: Vec<u8> }
impl Streamed {
    /// Takes the chunks in `d`, attaching the gRPC messages they finish.
    fn add(&mut self, d: &[u8], last: bool, cx: &mut FrameCx) {
        let mut o = 0;
        while let Ok((n @ 1.., p)) = chunk_line(d, o) { let Some(c) = d.get(p..p + n) else { break }; self.buf.extend_from_slice(c); o = p + n; while o < d.len() && matches!(d[o], b'\r' | b'\n') { o += 1; } }
        let n = if last { self.buf.len() } else { super::http2::grpc_whole(&self.buf, self.ct.starts_with("application/grpc-web-text")).0 };
        cx.meta.kv.extend([(&K_STREAM, Val::S(self.ct.clone())), (&K_BODY, Val::Y(self.buf.drain(..n).collect()))]);
    }
}
#[derive(Default)]
pub struct Http { h: [Half; 2], reqs: VecDeque<Req>, no: u64, tunnel: Option<Box<str>> }
/// Larger bodies are shown in pieces rather than buffered whole.
const MAX_BODY: usize = 32 << 20;

impl Http {
    fn body(&self, h: &Head) -> Body {
        let r = self.reqs.front();
        if !h.req && (matches!(h.code, 100..=199 | 204 | 304) || r.is_some_and(|r| &*r.method == "HEAD" || &*r.method == "CONNECT" && h.code / 100 == 2)) { return Body::Len(0); }
        if h.chunked { return Body::Chunked; }
        match h.cl { Some(n) => Body::Len(n), None if h.req => Body::Len(0), None => Body::Close }
    }
    /// More of a streamed chunked body: whatever chunks are complete make one message.
    fn piece(&mut self, d: usize, data: &[u8], cx: &mut FrameCx) -> Frame {
        let mut o = 0;
        let r = scan_chunks(data, &mut o);
        let n = match r { Ok(e) => e, Err(0) => data.len(), Err(_) if o > 0 => o, Err(n) => return Frame::Need(if n > data.len() + 1 { n } else { 0 }) };
        let last = matches!(r, Ok(_) | Err(0));
        if let Some(s) = &mut self.h[d].stream { s.add(&data[..n], last, cx); cx.meta.kv.extend([(&K_URI, Val::S(s.uri.clone())), (&K_MORE, Val::B(true))]); }
        if last { self.h[d].stream = None; }
        Frame::Pdu(n)
    }
    fn complete(&mut self, d: usize, cx: &mut FrameCx) {
        let st = std::mem::take(&mut self.h[d]);
        self.h[d].skip = st.skip;
        let Some((h, _)) = st.head else { return };
        if h.req {
            if st.answered { return; }
            self.no += 1;
            cx.meta.kv.push((&K_NO, Val::U(self.no)));
            if self.reqs.len() < 1024 { self.reqs.push_back(Req { no: self.no, pkt: cx.pkt, ts: cx.ts, method: h.method, uri: h.uri, host: h.host, upgrade: h.upgrade }); }
            return;
        }
        let Some(r) = self.reqs.front() else { self.h[1 - d].answered |= self.h[1 - d].head.is_some() && h.code >= 200; return };
        cx.meta.kv.extend([(&K_REQ, Val::U(r.no)), (&K_FRAME, Val::U(r.pkt as u64 + 1)), (&K_TIME, Val::D(cx.ts - r.ts)), (&K_URI, Val::S(r.uri.clone())), (&K_HOST, Val::S(r.host.clone()))]);
        if &*r.method == "CONNECT" { cx.meta.kv.push((&K_CONNECT, Val::B(true))); }
        let named = |n: &str| REG.by_name.get(n).copied();
        if h.code == 101 {
            let up = if h.upgrade.is_empty() { &r.upgrade } else { &h.upgrade };
            cx.switch = up.split(',').find_map(|u| match u.trim() { "websocket" => named("websocket").map(|w| if h.deflate { &super::websocket::DEFLATE } else { w }), "h2c" => named("http2"), u if u.starts_with("tls") => named("tls"), _ => None });
            if cx.switch.is_none() && !up.is_empty() { self.tunnel = Some("".into()); }
        } else if &*r.method == "CONNECT" && h.code / 100 == 2 {
            let port = r.uri.rsplit_once(':').and_then(|x| x.1.parse::<u32>().ok()).unwrap_or(443);
            cx.switch = if port % 1000 == 443 { named("tls") } else { REG.get(Tcp, port) };
            if cx.switch.is_none() { self.tunnel = Some(r.uri.clone()); }
        }
        if h.code == 101 || h.code >= 200 || h.code < 100 { self.reqs.pop_front(); }
    }
}
impl Decoder for Http {
    fn frame(&mut self, data: &[u8], cx: &mut FrameCx) -> Frame {
        if let Some(t) = &self.tunnel { cx.meta.kv.push((&K_TUNNEL, Val::S(t.clone()))); return Frame::Pdu(data.len()); }
        let d = cx.dir as usize & 1;
        if self.h[d].skip > 0 { let n = (data.len() as u64).min(self.h[d].skip); self.h[d].skip -= n; return Frame::Pdu(n as usize); }
        if self.h[d].stream.is_some() { return self.piece(d, data, cx); }
        let mut mark = [0; 8]; for (m, c) in mark.iter_mut().zip(data) { *m = *c; }
        let k = self.h[d].seen.min(8);
        // The engine dropped a partial message (gap in the capture): start over.
        if self.h[d].seen > data.len() || self.h[d].mark[..k] != mark[..k] { self.h[d] = Half::default(); }
        let before = self.h[d].seen;
        self.h[d].seen = data.len(); self.h[d].mark = mark;
        if self.h[d].head.is_none() {
            match parse_head(data) {
                Ok(h) => { let b = self.body(&h); self.h[d].scan = h.end; self.h[d].head = Some((h, b)); }
                Err(true) => return Frame::Need(0),
                Err(false) => {
                    self.h[d] = Half::default();
                    // Remains of an earlier body; a new response may follow in the same data.
                    let mut o = 1;
                    while let Some(i) = data.get(o..).and_then(|r| memchr::memmem::find(r, b"HTTP/1.")) { if data.get(o + i + 8) == Some(&b' ') && is_start(&data[o + i..]) { return Frame::Pdu(o + i); } o += i + 1; }
                    return Frame::Pdu(data.len());
                }
            }
        }
        let half = &mut self.h[d];
        let (h, body) = half.head.as_ref().unwrap();
        let n = match *body {
            Body::Len(l) if l > MAX_BODY as u64 => { let have = (data.len() - h.end) as u64; let take = have.min(l); half.skip = l - take; h.end + take as usize }
            Body::Len(l) => h.end + l as usize,
            Body::Chunked => match scan_chunks(data, &mut half.scan) {
                Ok(e) => e, Err(0) => data.len(),
                Err(_) if half.scan > h.end && h.ct.starts_with("application/grpc") => {
                    let (n, at, ct, uri) = (half.scan, h.end, h.ct.clone(), if h.req { h.uri.clone() } else { self.reqs.front().map_or("".into(), |r| r.uri.clone()) });
                    self.complete(d, cx);
                    let mut s = Streamed { ct, uri, buf: vec![] }; s.add(&data[at..n], false, cx); self.h[d].stream = Some(s);
                    return Frame::Pdu(n);
                }
                Err(_) if data.len() > MAX_BODY => { half.skip = u64::MAX; data.len() }
                Err(n) => return Frame::Need(if n > data.len() + 1 { n } else { 0 }),
            },
            Body::Close => {
                if data.len() == h.end && h.ct.is_empty() { h.end }
                else if before > h.end && before < data.len() && data[before..].starts_with(b"HTTP/1.") && is_start(&data[before..]) { before }
                else if data.len() > MAX_BODY { half.skip = u64::MAX; data.len() }
                else { return Frame::Need(if data.len() > 1 << 18 { data.len() + data.len() / 8 } else { 0 }) }
            }
        };
        if n > data.len() { return Frame::Need(n); }
        self.complete(d, cx);
        Frame::Pdu(n)
    }
    fn finish(&mut self, dir: u8) -> bool { let h = std::mem::take(&mut self.h[dir as usize & 1]); h.head.is_some() }
    fn finish_with(&mut self, dir: u8, cx: &mut FrameCx) -> bool {
        let d = dir as usize & 1;
        if self.h[d].head.is_none() { self.h[d] = Half::default(); return false; }
        self.complete(d, cx);
        true
    }
}

// --- content coding ---
fn read_some(mut r: impl Read) -> Option<Vec<u8>> {
    let (mut v, mut buf) = (vec![], [0; 16384]);
    // Keep whatever decoded before an error: bodies are often truncated.
    while let Ok(n) = r.read(&mut buf) { if n == 0 { return Some(v); } v.extend_from_slice(&buf[..n]); if v.len() > 64 << 20 { break; } }
    (!v.is_empty()).then_some(v)
}
/// Undoes a Content-Encoding list. `None` if a coding is unknown or its data is bad.
pub fn decode_body(enc: &str, d: &[u8]) -> Option<Vec<u8>> {
    let mut v = None;
    for e in enc.rsplit(',') {
        let d = v.as_deref().unwrap_or(d);
        v = Some(match e.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => read_some(flate2::read::MultiGzDecoder::new(d))?,
            "deflate" | "x-deflate" => read_some(flate2::read::ZlibDecoder::new(d)).or_else(|| read_some(flate2::read::DeflateDecoder::new(d)))?,
            "br" => read_some(brotli_decompressor::Decompressor::new(d, 4096))?,
            "zstd" => read_some(zstd::stream::read::Decoder::new(d).ok()?)?,
            "identity" | "" => d.to_vec(),
            _ => return None,
        });
    }
    v
}

// --- dissection ---
pub fn full_uri(cx: &Cx, host: &str, uri: &str, connect: bool) -> Option<String> {
    if connect || uri.contains("://") { return Some(uri.to_string()); }
    if host.is_empty() || uri == "*" { return None; }
    let tls = cx.layers.iter().any(|l| l.name == "tls");
    Some(format!("http{}://{host}{uri}", if tls { "s" } else { "" }))
}
fn http<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { message(cx, b, &HTTP) }
fn ssdp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { message(cx, b, &SSDP) }

/// Adds a string node whose label is the whole header line.
fn line_node<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, e: usize, v: &'a str, line: &str) -> N {
    let n = cx.add(f, b, o, e - o, Value::S(v)); label!(cx, n, "{}", escape(line)); n
}
fn uri_nodes<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, uri: &'a str) {
    let (path, query) = match uri.split_once('?') { Some((p, q)) => (p, Some(q)), None => (uri, None) };
    if query.is_none() && !path.contains(';') { return; }
    cx.open();
    cx.add(&URI_PATH, b, o, path.len(), Value::S(path));
    if path.contains(';') { let mut p = o; for s in path.split(';') { cx.add(&URI_SEG, b, p, s.len(), Value::S(s)); p += s.len() + 1; } }
    if let Some(q) = query {
        let mut p = o + path.len() + 1;
        cx.add(&URI_QUERY, b, p, q.len(), Value::S(q));
        cx.open();
        for s in q.split(['&', ';']) { if !s.is_empty() { cx.add(&URI_PARAM, b, p, s.len(), Value::S(s)); } p += s.len() + 1; }
        cx.close();
    }
    cx.close();
}
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, proto: &'static Field) -> R {
    let lead = skip_crlf(b.d);
    let end = |o: usize| b.find(o, b'\n').map_or(b.len(), |i| i + 1);
    let streamed = kv_s(cx, &K_STREAM).zip(kv_y(cx, &K_BODY));
    if let (Some((ct, msgs)), true) = (streamed, kv(cx, &K_MORE).is_some()) {
        let top = cx.layer(proto, b, b.len());
        info!(cx, "Chunk Stream ");
        let body = chunks(cx, b, top);
        if body.is_empty() { return Ok(()); }
        let n = cx.add(&FILE_DATA, body, 0, body.len(), Value::Y(body.d)); label!(cx, n, "File Data: {} bytes", body.len());
        if !msgs.is_empty() { let m = if msgs == body.d { body } else { cx.source("Reassembled body", msgs) }; super::http2::grpc_body(cx, m, &super::media::essence(ct), kv_s(cx, &K_URI).unwrap_or(""), if cx.dir == 0 { "Request" } else { "Response" }, None); }
        return Ok(());
    }
    if !is_start(&b.d[lead..]) || kv(cx, &K_TUNNEL).is_some() {
        let tunnel = kv_s(cx, &K_TUNNEL);
        if tunnel == Some("") { cx.data(b); return Ok(()); } // upgraded to something we do not know
        cx.layer(proto, b, b.len());
        if let Some(t) = tunnel {
            cx.protocol = "TCP";
            if let Some((h, p)) = t.rsplit_once(':') { cx.gen(&PC_HOST, Value::S(h)); if let Ok(p) = p.parse::<u16>() { cx.gen(&PC_PORT, Value::U(p as u64)); } }
            cx.data(b);
            return Ok(());
        }
        info!(cx, "Continuation");
        let n = cx.add(&FILE_DATA, b, 0, b.len(), Value::Y(b.d)); label!(cx, n, "File Data: {} bytes", b.len());
        cx.data(b);
        return Ok(());
    }
    let top = cx.layer(proto, b, b.len());
    if lead > 0 { cx.add(&LEAD_CRLF, b, 0, lead, Value::None); }
    let e = end(lead);
    let line = cx.utf8(&b.d[lead..e]);
    let first = line.trim_end_matches(['\r', '\n']);
    info!(cx, "{} ", escape(first));
    text!(cx, b, lead, e - lead, "{}", escape(line));
    cx.open();
    let req = !first.starts_with("HTTP/");
    let (w0, rest) = first.split_once(' ').unwrap_or((first, ""));
    let (mut method, mut uri, mut code) = ("", "", 0);
    if req {
        method = w0;
        let (u, ver) = rest.rsplit_once(' ').unwrap_or((rest, ""));
        uri = u;
        cx.add(&METHOD, b, lead, method.len(), Value::S(method));
        let uo = lead + method.len() + 1;
        cx.add(&URI, b, uo, uri.len(), Value::S(uri));
        uri_nodes(cx, b, uo, uri);
        cx.add(&REQ_VER, b, uo + uri.len() + 1, ver.len(), Value::S(ver));
    } else {
        cx.add(&RSP_VER, b, lead, w0.len(), Value::S(w0));
        let (c, ph) = rest.split_once(' ').map_or((rest, None), |x| (x.0, Some(x.1)));
        code = c.parse::<u64>().unwrap_or(0);
        let co = lead + w0.len() + 1;
        let n = cx.add(&CODE, b, co, c.len(), Value::U(code)); label!(cx, n, "Status Code: {code}");
        let d: &'a str = match status_text(code) { Some(d) => d, None => bump_fmt!(cx, "Unknown ({code})") }; cx.gen(&CODE_DESC, Value::S(d));
        if let Some(ph) = ph { cx.add(&PHRASE, b, co + c.len() + 1, ph.len(), Value::S(ph)); }
    }
    cx.close();
    let (mut te, mut ct, mut ce, mut host, mut chunked, mut cl) = ("", "", "", "", false, None);
    let mut o = e;
    while o < b.len() {
        let mut e = end(o);
        if matches!(&b.d[o..e], b"\r\n" | b"\n") { text!(cx, b, o, e - o, "\\r\\n"); o = e; break; }
        while matches!(b.d.get(e), Some(b' ' | b'\t')) { e = end(e); } // obsolete line folding
        let l = cx.utf8(&b.d[o..e]);
        let (k, v) = l.split_once(':').map_or((l.trim_end(), ""), |(k, v)| (k, v.trim()));
        let f = HEADERS.iter().find(|h| h.0.eq_ignore_ascii_case(k)).map(|h| h.1);
        let whole = cx.add(if req { &REQ_LINE } else { &RSP_LINE }, b, o, e - o, Value::S(l)); cx.hide(whole);
        match f { Some(f) => { line_node(cx, f, b, o, e, v, l); } None => { text!(cx, b, o, e - o, "{}", escape(l)); } }
        cx.open();
        if k.is_empty() || !k.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)) { cx.add(&BAD_NAME, b, o, k.len(), Value::None); }
        if let Some(f) = f {
            if std::ptr::eq(f, &H_HOST) { host = v; }
            else if std::ptr::eq(f, &H_CT) { ct = v; }
            else if std::ptr::eq(f, &H_CE) { ce = v; }
            else if std::ptr::eq(f, &H_TE) { te = v; chunked = has_token(v, "chunked"); }
            else if std::ptr::eq(f, &H_CL) { cl = lead_num(v); if let Some(n) = cl { cx.gen(&CLEN, Value::U(n)); } }
            else if std::ptr::eq(f, &H_COOKIE) {
                let base = o + (l.find(v).unwrap_or(0)); let mut p = 0;
                for c in v.split(';') { let t = c.trim(); if !t.is_empty() { cx.add(&COOKIE_PAIR, b, base + p, c.len(), Value::S(t)); } p += c.len() + 1; }
            } else if std::ptr::eq(f, &H_H2S) { if let Some(d) = base64(v.as_bytes()).filter(|d| !d.is_empty()) { let s = cx.source_vec("HTTP2-Settings", &d); let _ = super::http2::settings(cx, s); }
            } else if std::ptr::eq(f, &H_AUTH) || std::ptr::eq(f, &H_PAUTH) || std::ptr::eq(f, &H_WWW) || std::ptr::eq(f, &H_PAUTHN) { auth(cx, b, o, e, v); }
        }
        cx.close();
        o = e;
    }
    if chunked && cl.is_some() { cx.add(&TE_AND_CL, b, 0, 0, Value::None); }
    let ssdp = std::ptr::eq(proto, &SSDP);
    let note = req && matches!(method, "NOTIFY" | "SUBSCRIBE" | "UNSUBSCRIBE");
    let n = cx.gen(if note { &NOTIFICATION } else if req { &REQUEST } else { &RESPONSE }, Value::B(true)); cx.hide(n);
    if req {
        if method == "CONNECT" { if let Some((h, p)) = uri.rsplit_once(':') { cx.gen(&PC_HOST, Value::S(h)); if let Ok(p) = p.parse::<u16>() { cx.gen(&PC_PORT, Value::U(p as u64)); } } }
        if let Some(u) = wants(cx, &FULL_URI).then(|| full_uri(cx, host, uri, method == "CONNECT")).flatten() { let u = cx.arena.alloc_str(&u); cx.gen(&FULL_URI, Value::S(u)); }
        if wants(cx, &RSP_IN) { if let Some(p) = kv_u(cx, &K_NO).and_then(|n| find_later(cx, &K_REQ, n)) { cx.gen(&RSP_IN, Value::U(p as u64 + 1)); } }
    } else if let Some(fr) = kv_u(cx, &K_FRAME) {
        cx.gen(&REQ_IN, Value::U(fr));
        if let Some(Val::D(t)) = kv(cx, &K_TIME) { cx.gen(&TIME, Value::D(*t)); }
        let (h, u) = (kv_s(cx, &K_HOST).unwrap_or(""), kv_s(cx, &K_URI).unwrap_or(""));
        cx.gen(&URI, Value::S(u));
        if let Some(u) = wants(cx, &FULL_URI).then(|| full_uri(cx, h, u, kv(cx, &K_CONNECT).is_some())).flatten() { let u = cx.arena.alloc_str(&u); cx.gen(&FULL_URI, Value::S(u)); }
    }
    let _ = code;
    let mut body = b.at(o);
    if body.is_empty() { return Ok(()); }
    if ssdp { cx.data(body); return Ok(()); }
    if chunked { body = chunks(cx, body, top); }
    // Other transfer codings are applied before chunking.
    let te = te.split(',').map(str::trim).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("chunked") && !t.eq_ignore_ascii_case("identity")).collect::<Vec<_>>().join(",");
    if !te.is_empty() && !body.is_empty() { if let Some(v) = decode_body(&te, body.d) { body = cx.source_vec("Transfer-decoded entity body", &v); } }
    if !ce.is_empty() && !ce.eq_ignore_ascii_case("identity") && !body.is_empty() {
        match decode_body(ce, body.d) {
            Some(v) => { let n = text!(cx, body, 0, body.len(), "Content-encoded entity body ({ce}): {} bytes -> {} bytes", body.len(), v.len()); let _ = n; body = cx.source_vec("Uncompressed entity body", &v); }
            None => {
                text!(cx, body, 0, body.len(), "Content-encoded entity body ({ce}): {} bytes", body.len());
                if ce.split(',').all(|e| matches!(e.trim().to_ascii_lowercase().as_str(), "gzip" | "x-gzip" | "deflate" | "x-deflate" | "zstd" | "br")) { cx.add(&BAD_ENC, body, 0, 0, Value::None); }
                cx.data(body); return Ok(());
            }
        }
    }
    let n = cx.add(&FILE_DATA, body, 0, body.len(), Value::Y(body.d)); label!(cx, n, "File Data: {} bytes", body.len());
    if ct.trim_start().get(..16).is_some_and(|t| t.eq_ignore_ascii_case("application/grpc")) {
        if let Some((_, m)) = streamed { if m.is_empty() { return Ok(()); } if m != body.d { body = cx.source("Reassembled body", m); } }
        let u = if req { uri } else { kv_s(cx, &K_URI).unwrap_or("") }; super::http2::grpc_body(cx, body, &super::media::essence(ct), u, if req { "Request" } else { "Response" }, None); }
    else { by_type(cx, ct, body, 0); }
    Ok(())
}
fn auth<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, e: usize, v: &str) {
    let (scheme, cred) = v.split_once(' ').unwrap_or((v, ""));
    if scheme.eq_ignore_ascii_case("basic") {
        if let Some(d) = base64(cred.as_bytes()).filter(|d| !d.is_empty() && param(v, "realm").is_none()) { cx.add_str(&AUTHBASIC, b, o, e - o, &String::from_utf8_lossy(&d)); }
    } else if scheme.eq_ignore_ascii_case("ntlm") || scheme.eq_ignore_ascii_case("negotiate") {
        let Some(d) = base64(cred.as_bytes()).filter(|d| d.len() > 8) else { return };
        let s = cx.source_vec("NTLMSSP / GSSAPI Data", &d);
        let old = cx.info.clone();
        if sub_named(cx, if d.starts_with(b"NTLMSSP\0") { "ntlmssp" } else { "gss-api" }, s) && cx.info != old && !cx.info.starts_with(&old) { cx.info = format!("{old}, {}", cx.info.trim_start_matches([',', ' '])); }
    }
}
/// Shows the chunked framing and returns the joined payload.
fn chunks<'a>(cx: &mut Cx<'a>, b: Buf<'a>, top: N) -> Buf<'a> {
    let (mut o, mut out, mut k) = (0, vec![], 0);
    text!(cx, b, 0, b.len(), "HTTP chunked response");
    cx.open();
    while let Ok((n, p)) = chunk_line(b.d, o) {
        k += 1;
        let avail = n.min(b.len() - p);
        if n == 0 { text!(cx, b, o, p - o, "End of chunked encoding"); } else { text!(cx, b, o, p - o + avail, "Data chunk ({n} octets)"); }
        cx.open();
        cx.add(&CH_SIZE, b, o, p - o, Value::U(n as u64));
        if n > 0 { cx.add(&CH_DATA, b, p, avail, Value::Y(&b.d[p..p + avail])); out.extend_from_slice(&b.d[p..p + avail]); }
        o = p + avail;
        if n > 0 {
            let l = if b.d[o..].starts_with(b"\r\n") { 2 } else { b.d[o..].starts_with(b"\n") as usize };
            if l > 0 { cx.add(&CH_BOUND, b, o, l, Value::Y(&b.d[o..o + l])); }
            o += l;
            cx.close();
            if l == 0 { break; }
            continue;
        }
        cx.close();
        let s = o;
        while o < b.len() {
            let e = b.find(o, b'\n').map_or(b.len(), |i| i + 1);
            if b.d[o..e].trim_ascii().is_empty() { break; }
            o = e;
        }
        if o > s { let l = cx.utf8(&b.d[s..o]); let n = cx.add(&TRAILER, b, s, o - s, Value::S(l)); label!(cx, n, "trailer-part: {}", escape(l)); }
        if o < b.len() { text!(cx, b, o, b.len() - o, "\\r\\n"); }
        break;
    }
    cx.close();
    append!(cx, top, ", has {k} chunk{} (including last chunk)", if k == 1 { "" } else { "s" });
    cx.source_vec("De-chunked entity body", &out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{stream::Meta, tls_keys::KeyLog};
    fn run(h: &mut Http, dir: u8, d: &[u8]) -> (Frame, Meta, Option<&'static str>) {
        let k = KeyLog::default();
        let mut cx = FrameCx { dir, pkt: 0, ts: 0, datagram: false, ports: (1, 80), keys: &k, meta: Meta::default(), switch: None };
        let f = h.frame(d, &mut cx); let s = cx.switch.map(|d| d.name()); (f, cx.meta, s)
    }
    #[test] fn framing() {
        let mut h = Http::default();
        let r = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(run(&mut h, 0, &r[..20]).0, Frame::Need(0));
        assert_eq!(run(&mut h, 0, &r[..r.len() - 3]).0, Frame::Need(r.len()));
        assert_eq!(run(&mut h, 0, r).0, Frame::Pdu(r.len()));
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\nT: v\r\n\r\nHTTP/1.1 ";
        assert!(matches!(run(&mut h, 1, &c[..55]).0, Frame::Need(_)));
        let (f, m, _) = run(&mut h, 1, c);
        assert_eq!(f, Frame::Pdu(c.len() - 9));
        assert!(m.kv.iter().any(|x| std::ptr::eq(x.0, &K_REQ)));
    }
    #[test] fn bodiless_and_close() {
        let mut h = Http::default();
        let q = b"HEAD / HTTP/1.1\r\n\r\n"; assert_eq!(run(&mut h, 0, q).0, Frame::Pdu(q.len()));
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"; assert_eq!(run(&mut h, 1, r).0, Frame::Pdu(r.len()));
        let r = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n"; assert_eq!(run(&mut h, 1, r).0, Frame::Pdu(r.len()));
        assert_eq!(run(&mut h, 1, b"HTTP/1.0 200 OK\r\nContent-Type: a/b\r\n\r\nabc").0, Frame::Need(0));
        assert!(h.finish(1)); assert!(!h.finish(1));
    }
    #[test] fn upgrade() {
        let mut h = Http::default();
        run(&mut h, 0, b"GET /c HTTP/1.1\r\nUpgrade: websocket\r\n\r\n");
        assert_eq!(run(&mut h, 1, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n\r\n").2, Some("websocket"));
        // Without an Upgrade header the connection stays HTTP.
        let mut h = Http::default();
        run(&mut h, 0, b"GET /s HTTP/1.1\r\n\r\n"); run(&mut h, 1, b"HTTP/1.1 101 X\r\n\r\n");
        assert!(h.tunnel.is_none());
    }
    #[test] fn starts() {
        assert!(is_http(b"GET / HTTP/1.1\r\n") && is_http(b"GET /partial") && is_http(b"HTTP/1.1 200 OK\r\n"));
        assert!(!is_http(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") && !is_http(b"HELO x\r\n") && !is_http(b""));
    }
}
