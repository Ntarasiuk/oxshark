//! TLS record layer with passive decryption from logged secrets (RFC 5246, RFC 8446).
use super::crypt::{old_keys, suite, New, Old, Suite};
use super::tls_hs::{self as hs, Ctx, Hf};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;
use crate::tls_keys::KeyLog;

fields! {
    TLS = proto("tls", "Transport Layer Security", "TLS");
    REC = none("tls.record", "Record Layer");
    CTYPE = uint("tls.record.content_type", "Content Type").vals(CONTENT);
    OPAQUE = uint("tls.record.opaque_type", "Opaque Type").vals(CONTENT);
    RVER = hex("tls.record.version", "Version", 4).vals_fn(hs::version);
    RLEN = uint("tls.record.length", "Length");
    RSEQ = uint("tls.record.sequence_number", "Sequence Number");
    APP = bytes("tls.app_data", "Encrypted Application Data");
    APP_PROTO = string("tls.app_data_proto", "Application Data Protocol");
    CCS = none("tls.change_cipher_spec", "Change Cipher Spec Message");
    ALERT = none("tls.alert_message", "Alert Message");
    LEVEL = uint("tls.alert_message.level", "Level").vals(LEVELS);
    DESC = uint("tls.alert_message.desc", "Description").vals(super::tls_tables::ALERTS);
    HB = none("tls.heartbeat_message", "Heartbeat Message");
    HB_TYPE = uint("tls.heartbeat_message.type", "Type").vals(&[(1, "Request"), (2, "Response")]);
    HB_LEN = uint("tls.heartbeat_message.payload_length", "Payload Length");
    HB_PAY = bytes("tls.heartbeat_message.payload", "Payload");
    HB_PAD = bytes("tls.heartbeat_message.padding", "Padding and HMAC");
    FRAGS = none("tls.handshake.fragments", "Reassembled Handshake Fragments");
    FRAG = framenum("tls.handshake.fragment", "Frame");
    FRAG_N = uint("tls.handshake.fragment.count", "Handshake Fragment count");
}
pub const HF: Hf = Hf(&hs::TLS);
pub const CONTENT: &[(u64, &str)] = &[(20, "Change Cipher Spec"), (21, "Alert"), (22, "Handshake"), (23, "Application Data"), (24, "Heartbeat"), (25, "Connection ID"), (26, "ACK")];
pub const LEVELS: &[(u64, &str)] = &[(1, "Warning"), (2, "Fatal")];

pub static MODULE: Module = Module { fields: &ALL, dissectors: &[
    Dissector::new(&TLS, tls).on(&[On(Tcp, 443), On(Tcp, 8443), On(Tcp, 993), On(Tcp, 995), On(Tcp, 465), On(Tcp, 636), On(Tcp, 853), On(Tcp, 5061), On(Tcp, 989), On(Tcp, 990), On(Tcp, 992), HeurTcp]).heur(is_tls).decoder(|| Box::<Dec>::default()),
] };
static ALL: [&Field; FIELDS.len() + hs::TLS_REFS.len()] = concat(FIELDS, &hs::TLS_REFS);
/// Joins two field lists at compile time.
pub const fn concat<const N: usize>(a: &[&'static Field], b: &[&'static Field]) -> [&'static Field; N] {
    let mut r = [a[0]; N];
    let mut i = 0;
    while i < a.len() { r[i] = a[i]; i += 1; }
    while i < N { r[i] = b[i - a.len()]; i += 1; }
    r
}

pub fn is_tls(d: &[u8]) -> bool {
    d.len() >= 3 && (20..=24).contains(&d[0]) && (d[1] == 3 && d[2] <= 4 || d[1] == 1 && d[2] == 1)
        && (d.len() < 5 || { let n = u16::from_be_bytes([d[3], d[4]]) as usize; (1..=MAX_REC).contains(&n) && (d[0] != 20 || n == 1) })
}
const MAX_REC: usize = 16384 + 2048;

// Notes a decoder leaves for the dissector; never shown, so not registered.
macro_rules! notes { ($($id:ident)*) => { $(pub static $id: Field = none(stringify!($id), "");)* }; }
pub(crate) use notes;
notes! { M_VER M_NEG M_SUITE M_ENC M_PLAIN M_TYPE M_SEQ M_LEAD M_MSG M_FRAG M_KIND M_APP M_PART M_JUNK M_LOW }
/// Reads a decoder's notes back.
#[derive(Clone, Copy)]
pub struct Notes<'a>(pub &'a [(&'static Field, Val)]);
impl<'a> Notes<'a> {
    pub fn of(m: Option<&'a Meta>) -> Self { Notes(m.map_or(&[], |m| &m.kv)) }
    pub fn get(&self, f: &'static Field) -> Option<&'a Val> { self.0.iter().find(|k| std::ptr::eq(k.0, f)).map(|k| &k.1) }
    pub fn num(&self, f: &'static Field) -> Option<u64> { match self.get(f)? { Val::U(v) => Some(*v), _ => None } }
    pub fn bytes(&self, f: &'static Field) -> Option<&'a [u8]> { match self.get(f)? { Val::Y(v) => Some(v), _ => None } }
    pub fn text(&self, f: &'static Field) -> Option<&'a str> { match self.get(f)? { Val::S(v) => Some(v), _ => None } }
}
impl Meta { pub fn note(&mut self, f: &'static Field, v: Val) { self.kv.push((f, v)); } }

/// Connection facts learned from the handshake.
#[derive(Default)]
pub struct Sess { pub cr: [u8; 32], pub sr: [u8; 32], /** Folded by [`hs::norm`]. */ pub ver: u16, pub suite: u16, pub client: u8, pub etm: bool, pub early: bool, /** Records authenticate their header (since TLS 1.3 draft 25). */ pub aad: bool, pub alpn: Option<Box<str>>, /** First protocol the client offered. */ pub offer: Option<Box<str>>, seen: bool }
impl Sess {
    /// Applies a hello; returns its facts.
    pub fn hello(&mut self, dir: u8, t: u8, d: &[u8], dtls: bool) -> Option<hs::HelloFacts> {
        let f = hs::facts(t, d, dtls).ok()?;
        if t == 1 { self.offer = f.alpn.clone(); self.cr = f.random; self.client = dir; self.etm = f.etm; self.early = f.early; self.seen = true; }
        else {
            if !self.seen { self.client = 1 - dir; self.seen = true; }
            self.ver = hs::norm(f.ver); self.aad = !matches!(f.ver, 0x7f00..=0x7f18); self.suite = f.suite;
            if !f.hrr { self.sr = f.random; self.etm &= f.etm; }
            if f.alpn.is_some() { self.alpn = f.alpn.clone(); }
        }
        Some(f)
    }
    pub fn suite(&self) -> Option<Suite> { suite(self.suite) }
    /// Read keys for (client, server) of a TLS <= 1.2 connection.
    pub fn old_keys(&self, keys: &KeyLog) -> Option<[Old; 2]> { old_keys(self.ver, self.suite()?, self.etm, keys.get(&self.cr, "CLIENT_RANDOM")?, &self.cr, &self.sr) }
    pub fn new_keys(&self, keys: &KeyLog, label: &'static str, prefix: &'static str) -> Option<New> { New::new(self.suite()?, keys.get(&self.cr, label)?, prefix) }
    /// Candidate 0-RTT keys: the suite belongs to an earlier connection, so try all that fit the secret.
    pub fn early_keys(&self, keys: &KeyLog, prefix: &'static str) -> Vec<New> {
        let Some(s) = keys.get(&self.cr, "CLIENT_EARLY_TRAFFIC_SECRET") else { return vec![] };
        [0x1301, 0x1303, 0x1302, 0x1304].iter().filter_map(|i| New::new(suite(*i)?, s, prefix)).collect()
    }
}

/// Splits a decrypted byte stream into the messages of an inner protocol.
#[derive(Default)]
pub struct Sub { src: &'static str, proto: Option<&'static Dissector>, dec: Option<Box<dyn Decoder>>, pend: [Vec<u8>; 2], need: [usize; 2] }
const SUB_MAX: usize = 16 << 20;
/// The cleartext port of a protocol's TLS port.
fn clear_port(p: u16) -> u16 { match p { 443 | 8443 | 4433 => 80, 993 => 143, 995 => 110, 465 => 25, 636 => 389, 853 => 53, 5061 => 5060, 989 => 20, 990 => 21, 992 => 23, p => p } }
impl Sub {
    /// Splits for a protocol known beforehand; `src` names the resulting data.
    pub fn of(proto: &str, src: &'static str) -> Sub { let mut s = Sub { src, ..Default::default() }; if let Some(p) = REG.by_name.get(proto) { s.set(p); } s }
    pub fn name(&self) -> Option<&'static str> { self.proto.map(|p| p.proto.label) }
    fn set(&mut self, p: &'static Dissector) { self.proto = Some(p); self.dec = p.decoder.map(|d| d()); }
    fn choose(&mut self, d: &[u8], alpn: Option<&str>, ports: (u16, u16)) {
        let named = match alpn { Some("h2") => Some("http2"), Some("http/1.1" | "http/1.0") => Some("http"), Some("imap") => Some("imap"), Some("pop3") => Some("pop"), Some("dot") => Some("dns"), Some("ftp") => Some("ftp"), Some("mqtt") => Some("mqtt"), Some("postgresql") => Some("pgsql"), _ => None };
        if let Some(n) = named { if let Some(p) = REG.by_name.get(n) { self.set(p); } return; }
        let not_tls = |p: &&'static Dissector| p.name() != "tls" || is_tls(d);
        if let Some(p) = REG.pick(Kind::Tcp, clear_port(ports.0), clear_port(ports.1), d).filter(not_tls).or_else(|| REG.get(Tcp, 80).filter(|p| p.heur.is_some_and(|h| h(d)))) { self.set(p); }
    }
    /// Feeds plaintext; complete messages are attached to `cx.meta.inner`. Returns whether any bytes are left waiting.
    pub fn feed(&mut self, data: &[u8], alpn: Option<&str>, cx: &mut FrameCx) -> bool {
        if self.proto.is_none() { self.choose(data, alpn, cx.ports); }
        let d = cx.dir as usize & 1;
        let mut buf = std::mem::take(&mut self.pend[d]);
        buf.extend_from_slice(data);
        if self.need[d] > buf.len() && buf.len() < SUB_MAX { self.pend[d] = buf; return true; }
        self.need[d] = 0;
        let mut o = 0;
        while o < buf.len() {
            let rest = &buf[o..];
            let p = self.proto;
            let mut c = FrameCx { dir: cx.dir, pkt: cx.pkt, ts: cx.ts, datagram: false, ports: cx.ports, keys: cx.keys, meta: Meta::default(), switch: None };
            let r = match (&mut self.dec, p.and_then(|p| p.frame)) { (Some(x), _) => x.frame(rest, &mut c), (None, Some(f)) => f(rest), _ => Frame::Pdu(rest.len()) };
            let (n, p) = match r {
                Frame::Pdu(n) if n > 0 && n <= rest.len() => (n, p),
                Frame::Need(n) | Frame::Pdu(n) if n <= SUB_MAX && rest.len() < SUB_MAX => { self.need[d] = n; self.pend[d] = rest.to_vec(); return true; }
                _ => (rest.len(), None),
            };
            emit(cx, self.src, p, &rest[..n], c.meta);
            if let Some(s) = c.switch { self.set(s); }
            o += n;
        }
        false
    }
    /// The stream ended: hand out a message that only the end delimits.
    pub fn finish(&mut self, cx: &mut FrameCx) {
        let d = cx.dir as usize & 1;
        if self.pend[d].is_empty() { return; }
        let mut c = FrameCx { dir: cx.dir, pkt: cx.pkt, ts: cx.ts, datagram: false, ports: cx.ports, keys: cx.keys, meta: Meta::default(), switch: None };
        if self.dec.as_mut().is_some_and(|x| x.finish_with(cx.dir, &mut c)) { let b = std::mem::take(&mut self.pend[d]); let m = c.meta; emit(cx, self.src, self.proto, &b, m); }
    }
}
fn emit(cx: &mut FrameCx, src: &'static str, proto: Option<&'static Dissector>, d: &[u8], m: Meta) {
    let meta = (!(m.kv.is_empty() && m.headers.is_empty() && m.inner.is_empty())).then(|| Box::new(m));
    cx.meta.inner.push(Inner { proto, name: if src.is_empty() { "Decrypted TLS" } else { src }, pdu: Pdu { pkt: cx.pkt, off: 0, len: d.len() as u32, segs: None, meta, dir: cx.dir, proto }, data: d.into() });
}
/// Name of the protocol inside, when it has to be guessed.
pub fn app_name(alpn: Option<&str>, ports: (u16, u16)) -> Option<&'static str> {
    match alpn { Some("h2") => return Some("HyperText Transfer Protocol 2"), Some("http/1.1" | "http/1.0") => return Some("Hypertext Transfer Protocol"), _ => {} }
    [ports.0.min(ports.1), ports.0.max(ports.1)].iter().find_map(|p| match p { 443 | 4433 | 8443 => Some("Hypertext Transfer Protocol"), _ => REG.get(Tcp, clear_port(*p) as u32).filter(|_| clear_port(*p) != *p).map(|d| d.proto.label) })
}

/// Read state of one direction.
#[derive(Default)]
struct Side { enc: bool, old: Option<Old>, pending: Option<Old>, new: Option<New>, early: Vec<New>, app: bool, hs: HsBuf }
/// Joins handshake messages split over records or CRYPTO frames.
#[derive(Default)]
pub struct HsBuf { buf: Vec<u8>, pkts: Vec<u32> }
impl HsBuf {
    pub fn is_empty(&self) -> bool { self.buf.is_empty() }
    /// Adds `d` and returns the messages it completes; pieces are noted for the dissector.
    pub fn feed(&mut self, d: &[u8], pkt: u32, meta: &mut Meta) -> Vec<Vec<u8>> {
        let (mut v, mut o) = (vec![], 0);
        if !self.buf.is_empty() {
            let mut buf = std::mem::take(&mut self.buf);
            let mut take = |buf: &mut Vec<u8>, n: usize| { let k = n.saturating_sub(buf.len()).min(d.len() - o); buf.extend_from_slice(&d[o..o + k]); o += k; buf.len() >= n };
            let done = take(&mut buf, 4) && { let n = 4 + u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize; take(&mut buf, n) };
            meta.note(&M_LEAD, Val::U(o as u64));
            meta.note(&M_KIND, Val::U(buf[0] as u64));
            self.pkts.push(pkt);
            if !done { self.buf = buf; return v; }
            for p in std::mem::take(&mut self.pkts) { meta.note(&M_FRAG, Val::U(p as u64 + 1)); }
            meta.note(&M_MSG, Val::Y(buf.clone().into()));
            v.push(buf);
        }
        while let Some(m) = split(&d[o..]) { v.push(m.to_vec()); o += m.len(); }
        if o < d.len() { self.buf = d[o..].to_vec(); self.pkts = vec![pkt]; }
        v
    }
}
#[derive(Default)]
struct Dec { s: Sess, side: [Side; 2], sub: Sub }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 5 { return if (20..=24).contains(&d[0]) && d.get(1).is_none_or(|v| matches!(v, 1 | 3)) { Frame::Need(5) } else { self.junk(d, cx) }; }
        // Under encryption a ChangeCipherSpec is longer than its one byte.
        if !is_tls(d) && !(d[0] == 20 && is_tls(&[&[22], &d[1..5]].concat()) && self.side[cx.dir as usize & 1].enc) { return self.junk(d, cx); }
        let n = 5 + u16::from_be_bytes([d[3], d[4]]) as usize;
        if d.len() < n { return Frame::Need(n); }
        self.record(&d[..5], &d[5..n], cx);
        Frame::Pdu(n)
    }
}
impl Dec {
    /// Bytes that are no record: skipped once the connection is known to be TLS.
    fn junk(&self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if !self.s.seen { return Frame::Reject; }
        cx.meta.note(&M_VER, Val::U(self.s.ver.max(0x0301) as u64)); cx.meta.note(&M_JUNK, Val::B(true));
        Frame::Pdu(d.len())
    }
    fn record(&mut self, hdr: &[u8], d: &[u8], cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let (mut typ, wire) = (hdr[0], u16::from_be_bytes([hdr[1], hdr[2]]));
        cx.meta.note(&M_VER, Val::U(if self.s.ver != 0 { self.s.ver } else if typ == 23 && self.s.early && cx.dir == self.s.client { 0x0304 } else { wire } as u64));
        let v13 = self.s.ver == 0x0304;
        let side = &mut self.side[di];
        let mut plain: Option<Vec<u8>> = None;
        let mut enc = false;
        if typ == 23 && (v13 || !side.early.is_empty()) {
            enc = true;
            let mut hit = None;
            if let Some(i) = side.early.iter().position(|k| { hit = k.open(k.seq, hdr, d); hit.is_some() }) { side.early.swap(0, i); side.early.truncate(1); side.early[0].seq += 1; cx.meta.note(&M_SEQ, Val::U(side.early[0].seq - 1)); }
            else if let Some(k) = &mut side.new { hit = k.open(k.seq, if self.s.aad { hdr } else { &[] }, d); if hit.is_some() { k.seq += 1; cx.meta.note(&M_SEQ, Val::U(k.seq - 1)); } }
            if let Some((t, p)) = hit { typ = t; cx.meta.note(&M_TYPE, Val::U(t as u64)); plain = Some(p); }
        } else if side.enc && !v13 && !(typ == 21 && d.len() == 2) {
            enc = true;
            if let Some(k) = &mut side.old { plain = k.open(k.seq, typ, wire, d); if plain.is_some() { cx.meta.note(&M_SEQ, Val::U(k.seq)); } k.seq += 1; }
        } else if typ == 23 { enc = true; }
        let ok = plain.is_some() || !enc;
        // Sessions stitched together or with a NULL cipher: messages that parse exactly are clear.
        if typ == 22 && !ok && whole(d) { enc = false; }
        let ok = plain.is_some() || !enc;
        let body = plain.as_deref().unwrap_or(d);
        match typ {
            20 if !v13 => { side.enc = true; side.old = side.pending.take(); side.hs = HsBuf::default(); }
            21 if !enc && d.len() != 2 => enc = true,
            21 if ok && body.len() == 2 && body[1] == 0 => self.sub.finish(cx),
            22 if ok => if !self.handshake(body, cx) { enc = true; },
            23 => {
                let part = ok && !body.is_empty() && self.sub.feed(body, self.s.alpn.as_deref(), cx);
                if part && cx.meta.inner.is_empty() { cx.meta.note(&M_PART, Val::B(true)); }
                if let Some(n) = self.sub.name().filter(|_| ok).or_else(|| app_name(self.s.alpn.as_deref(), cx.ports)) { cx.meta.note(&M_APP, Val::S(n.into())); }
            }
            _ => {}
        }
        if enc && plain.is_none() { cx.meta.note(&M_ENC, Val::B(true)); }
        if typ != 23 || v13 { cx.meta.note(&M_NEG, Val::U(self.s.ver as u64)); cx.meta.note(&M_SUITE, Val::U(self.s.suite as u64)); }
        if let Some(p) = plain { if typ != 23 { cx.meta.note(&M_PLAIN, Val::Y(p.into())); } }
    }
    /// Consumes handshake bytes, joining messages split over records. False when they look encrypted.
    fn handshake(&mut self, d: &[u8], cx: &mut FrameCx) -> bool {
        let di = cx.dir as usize & 1;
        if self.side[di].hs.is_empty() && d.len() >= 4 && (!hs::HS_TYPES.iter().any(|t| t.0 == d[0] as u64) || d[1] > 1) { return false; }
        for m in self.side[di].hs.feed(d, cx.pkt, &mut cx.meta) { self.message(m[0], &m[4..], cx); }
        true
    }
    fn message(&mut self, t: u8, d: &[u8], cx: &mut FrameCx) {
        const P: &str = "tls13 ";
        let di = cx.dir as usize & 1;
        match t {
            1 => {
                let Some(f) = self.s.hello(cx.dir, 1, d, false) else { return };
                if f.low != 0 { cx.meta.note(&M_LOW, Val::U(f.low as u64)); }
                if self.s.early { self.side[di].early = self.s.early_keys(cx.keys, P); }
            }
            2 => {
                let Some(f) = self.s.hello(cx.dir, 2, d, false) else { return };
                let (c, s) = (self.s.client as usize & 1, 1 - (self.s.client as usize & 1));
                if f.hrr { self.side[c].early.clear(); return; }
                if self.s.ver == 0x0304 {
                    self.side[c].new = self.s.new_keys(cx.keys, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", P);
                    self.side[s].new = self.s.new_keys(cx.keys, "SERVER_HANDSHAKE_TRAFFIC_SECRET", P);
                } else if let Some([a, b]) = self.s.old_keys(cx.keys) { self.side[c].pending = Some(a); self.side[s].pending = Some(b); }
            }
            5 => self.side[di].early.clear(),
            8 => if let Some(a) = hs::ee_facts(d).alpn { self.s.alpn = Some(a); },
            20 if self.s.ver == 0x0304 && !self.side[di].app => {
                let l = if cx.dir == self.s.client { "CLIENT_TRAFFIC_SECRET_0" } else { "SERVER_TRAFFIC_SECRET_0" };
                self.side[di].new = self.s.new_keys(cx.keys, l, P); self.side[di].app = true;
            }
            24 if self.s.ver == 0x0304 => { let k = self.side[di].new.as_ref().and_then(New::next); self.side[di].new = k; }
            _ => {}
        }
    }
}
/// Whether `d` is exactly a run of known handshake messages.
fn whole(mut d: &[u8]) -> bool {
    while let Some(m) = split(d) { if !hs::HS_TYPES.iter().any(|t| t.0 == m[0] as u64) { return false; } d = &d[m.len()..]; if d.is_empty() { return true; } }
    false
}
/// The complete handshake message at the front of `d`, if there is one.
pub fn split(d: &[u8]) -> Option<&[u8]> { if d.len() < 4 { return None; } d.get(..4 + u32::from_be_bytes([0, d[1], d[2], d[3]]) as usize) }

pub fn ver_label(v: u64) -> &'static str { match v { 0x0300 => "SSLv3", 0x0301 => "TLSv1", 0x0302 => "TLSv1.1", 0x0303 => "TLSv1.2", 0x0304 => "TLSv1.3", 0x0101 => "TLCP", _ => "TLS" } }

fn tls<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    let typ = b.u8(0)?;
    if m.get(&M_JUNK).is_some() { cx.layer(&TLS, b, b.len()); cx.protocol = ver_label(m.num(&M_VER).unwrap_or(0)); text!(cx, b, 0, b.len(), "Ignored Unknown Record"); info!(cx, "Ignored Unknown Record"); return Ok(()); }
    let len = b.be16(3)? as usize;
    // Records that share a segment share one layer.
    let join = cx.layers.last().is_some_and(|l| std::ptr::eq(*l, &TLS)) && cx.pdu.zip(cx.stream).is_some_and(|(p, s)| {
        let v = s.pdus_for(cx.pkt);
        v.iter().position(|x| std::ptr::eq(x, p)).is_some_and(|i| i > 0 && p.segs.is_none() && v[i - 1].segs.is_none())
    });
    if join {
        cx.depth = 1;
        if let Some(n) = cx.nodes.iter_mut().rev().find(|n| std::ptr::eq(n.field, &TLS)) { n.len = (b.base + b.len() as u32).saturating_sub(n.off); }
    } else { cx.layer(&TLS, b, b.len()); }
    let ver = m.num(&M_VER).unwrap_or(b.be16(1)? as u64);
    let neg = m.num(&M_NEG).unwrap_or(0) as u16;
    let vl = ver_label(ver);
    // A ClientHello is listed under the oldest version it supports.
    cx.protocol = m.num(&M_LOW).map_or(vl, ver_label);
    let rec = cx.add(&REC, b, 0, 5 + len, Value::None);
    cx.open();
    let inner = m.num(&M_TYPE);
    cx.be(if inner.is_some() || (typ == 23 && ver == 0x0304) { &OPAQUE } else { &CTYPE }, b, 0, 1)?;
    cx.be(&RVER, b, 1, 2)?;
    cx.be(&RLEN, b, 3, 2)?;
    if let Some(t) = inner { cx.gen(&CTYPE, Value::U(t)); }
    if let Some(s) = m.num(&M_SEQ) { cx.gen(&RSEQ, Value::U(s)); }
    let d = b.sub(5, len);
    let enc = m.get(&M_ENC).is_some();
    let p = match m.bytes(&M_PLAIN) { Some(p) => cx.source("Decrypted TLS", p), None => d };
    match inner.unwrap_or(typ as u64) {
        20 => { cx.add(&CCS, d, 0, d.len(), Value::None); label!(cx, rec, "{vl} Record Layer: Change Cipher Spec Protocol: Change Cipher Spec"); info!(cx, "Change Cipher Spec"); }
        21 if enc => { let n = cx.add(&ALERT, d, 0, d.len(), Value::None); label!(cx, n, "Alert Message: Encrypted Alert"); label!(cx, rec, "{vl} Record Layer: Encrypted Alert"); info!(cx, "Encrypted Alert"); }
        21 => {
            let s = alert(cx, [&ALERT, &LEVEL, &DESC], p)?;
            label!(cx, rec, "{vl} Record Layer: {s}"); info!(cx, "{s}");
        }
        22 if enc => { let n = cx.add(HF.f(hs::HS), d, 0, d.len(), Value::None); label!(cx, n, "Handshake Protocol: Encrypted Handshake Message"); label!(cx, rec, "{vl} Record Layer: Handshake Protocol: Encrypted Handshake Message"); info!(cx, "Encrypted Handshake Message"); }
        22 => {
            // A ClientHello learns the version from the answer further down the stream.
            let neg = if neg != 0 { neg } else { cx.stream.zip(cx.pdu).map_or(0, |(s, p)| {
                let i = s.pdus.partition_point(|x| x.pkt < cx.pkt);
                s.pdus[i..].iter().filter(|x| x.dir != p.dir).take(8).find_map(|x| Notes::of(x.meta.as_deref()).num(&M_NEG).filter(|v| *v != 0)).unwrap_or(0) as u16
            }) };
            let c = Ctx { ver: neg, suite: m.num(&M_SUITE).unwrap_or(0) as u16, proto: 't' };
            handshake(cx, m, p, c, rec, vl)?;
        }
        23 => {
            cx.add(&APP, d, 0, d.len(), Value::Y(d.d));
            let app = m.text(&M_APP);
            if let Some(a) = app { cx.gen(&APP_PROTO, Value::S(a)); }
            label!(cx, rec, "{vl} Record Layer: Application Data Protocol: {}", app.unwrap_or("Application Data"));
            if m.get(&M_PART).is_some() { info!(cx, "[TLS segment of a reassembled PDU]"); } else { info!(cx, "Application Data"); }
        }
        24 if enc => { label!(cx, rec, "{vl} Record Layer: Encrypted Heartbeat"); info!(cx, "Encrypted Heartbeat"); }
        24 => { let s = heartbeat(cx, [&HB, &HB_TYPE, &HB_LEN, &HB_PAY, &HB_PAD], p)?; label!(cx, rec, "{vl} Record Layer: {s}"); info!(cx, "{s}"); }
        _ => label!(cx, rec, "{vl} Record Layer: Unknown"),
    }
    cx.close();
    Ok(())
}
/// Alert body; returns its one-line summary.
pub fn alert<'a>(cx: &mut Cx<'a>, f: [&'static Field; 3], b: Buf<'a>) -> R<String> {
    cx.add(f[0], b, 0, b.len(), Value::None); cx.open();
    let (l, d) = (cx.be(f[1], b, 0, 1)?, cx.be(f[2], b, 1, 1)?);
    cx.close();
    Ok(format!("Alert (Level: {}, Description: {})", f[1].lookup(l).unwrap_or("Unknown"), f[2].lookup(d).unwrap_or("Unknown")))
}
pub fn heartbeat<'a>(cx: &mut Cx<'a>, f: [&'static Field; 5], b: Buf<'a>) -> R<String> {
    cx.add(f[0], b, 0, b.len(), Value::None); cx.open();
    let t = cx.be(f[1], b, 0, 1)?;
    if !matches!(t, 1 | 2) { cx.close(); return Ok("Encrypted Heartbeat".into()); }
    let n = cx.be(f[2], b, 1, 2)? as usize;
    let k = n.min(b.len().saturating_sub(3));
    cx.bytes(f[3], b, 3, k)?;
    if b.len() > 3 + k { cx.bytes(f[4], b, 3 + k, b.len() - 3 - k)?; }
    cx.close();
    Ok(format!("Heartbeat {}", f[1].lookup(t).unwrap_or("Unknown")))
}
/// All handshake messages of a record, including pieces of split ones.
pub fn handshake<'a>(cx: &mut Cx<'a>, m: Notes<'a>, b: Buf<'a>, c: Ctx, rec: N, vl: &str) -> R {
    let mut names: Vec<String> = vec![];
    let mut whole = 0;
    if cx.wants_info() { cx.info.clear(); }
    let mut o = 0;
    let mut one = |cx: &mut Cx<'a>, x: Buf<'a>| -> R {
        let nm = hs::name(x.u8(0)?, &x.d[4..]);
        info_add!(cx, "{}{nm}", if whole > 0 { ", " } else { "" });
        whole += 1;
        let depth = cx.depth;
        if hs::message(cx, HF, x.sub(0, 4), x.at(4), c).is_err() { cx.depth = depth; cx.expert(Sev::Error, "Malformed", "Handshake message is truncated"); }
        Ok(())
    };
    if let Some(l) = m.num(&M_LEAD) {
        o = (l as usize).min(b.len());
        let msg = m.bytes(&M_MSG);
        let nm = msg.map_or_else(|| hs::name(m.num(&M_KIND).unwrap_or(0) as u8, &[]), |x| hs::name(x[0], &x[4..]));
        let n = cx.add(HF.f(hs::HS), b, 0, o, Value::None);
        label!(cx, n, "Handshake Protocol: {nm} ({}fragment)", if msg.is_some() { "last " } else { "" });
        if let Some(x) = msg {
            let k = m.0.iter().filter(|e| std::ptr::eq(e.0, &M_FRAG)).count();
            let n = cx.gen(&FRAGS, Value::None);
            label!(cx, n, "{k} Reassembled Handshake Fragments ({} bytes)", x.len());
            cx.open();
            for (f, v) in m.0 { if let (true, Val::U(v)) = (std::ptr::eq(*f, &M_FRAG), v) { cx.gen(&FRAG, Value::U(*v)); } }
            cx.gen(&FRAG_N, Value::U(k as u64));
            cx.close();
            let x = cx.source("Reassembled TLS Handshake", x);
            one(cx, x)?;
            names.push(nm.into());
        } else { names.push(format!("{nm} (fragment)")); }
    }
    while let Some(x) = split(&b.d[o..]) {
        let x = b.sub(o, x.len());
        names.push(hs::name(x.d[0], &x.d[4..]).into());
        one(cx, x)?;
        o += x.len();
    }
    if o < b.len() {
        let nm = hs::name(b.d[o], b.d.get(o + 4..).unwrap_or(&[]));
        let n = cx.add(HF.f(hs::HS), b, o, b.len() - o, Value::None);
        label!(cx, n, "Handshake Protocol: {nm} (fragment)");
        names.push(format!("{nm} (fragment)"));
    }
    if whole == 0 { if let Some(n) = names.first() { info!(cx, "[{} Fragment]", n.trim_end_matches(" (fragment)")); } }
    label!(cx, rec, "{vl} Record Layer: Handshake Protocol: {}", if names.len() == 1 { names[0].as_str() } else { "Multiple Handshake Messages" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::unhex;
    #[test]
    fn heuristics_and_garbage() {
        assert!(is_tls(&[22, 3, 1, 0, 200]));
        assert!(!is_tls(b"GET / HTTP/1.1"));
        let keys = KeyLog::default();
        let mut d = Dec::default();
        for t in 20..=24u8 { for n in 1..40usize { for fill in [0u8, 1, 2, 22, 255] {
            let mut r = vec![t, 3, 3, 0, n as u8]; r.extend(vec![fill; n]);
            let mut cx = FrameCx { dir: fill & 1, pkt: 0, ts: 0, datagram: false, ports: (1, 443), keys: &keys, meta: Meta::default(), switch: None };
            let f = d.frame(&r, &mut cx); assert!(f == Frame::Pdu(5 + n) || t == 20 && f == Frame::Reject);
        } } }
    }
    #[test]
    fn rfc8448_simple_handshake() {
        // RFC 8448 section 3: ServerHello, then the client's application data with its logged secret.
        let sh = unhex("160303005a020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304").unwrap();
        let rec = unhex("1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21694915e4").unwrap();
        let mut keys = KeyLog::default();
        let z = "00".repeat(32);
        keys.parse(&format!("CLIENT_TRAFFIC_SECRET_0 {z} 9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5\n"));
        let mut d = Dec::default();
        let mut cx = FrameCx { dir: 1, pkt: 0, ts: 0, datagram: false, ports: (443, 5), keys: &keys, meta: Meta::default(), switch: None };
        assert_eq!(d.frame(&sh, &mut cx), Frame::Pdu(sh.len()));
        assert_eq!((d.s.ver, d.s.suite), (0x0304, 0x1301));
        d.message(20, &[0; 32], &mut FrameCx { dir: 0, pkt: 0, ts: 0, datagram: false, ports: (5, 443), keys: &keys, meta: Meta::default(), switch: None });
        let mut cx = FrameCx { dir: 0, pkt: 1, ts: 0, datagram: false, ports: (5, 443), keys: &keys, meta: Meta::default(), switch: None };
        d.frame(&rec, &mut cx);
        assert_eq!(&*cx.meta.inner[0].data, (0u8..50).collect::<Vec<_>>());
    }
}
