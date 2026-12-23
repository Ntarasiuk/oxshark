//! Dissection context: bounds-checked buffers, the flat field tree and the dissector registry.
use crate::field::{bytes, none, proto, string, uint, Field, Ty, Value};
use crate::session::Tables;
use crate::stream::{Decoder, Frame, Pdu, Stream};
use bumpalo::Bump;
use hashbrown::HashMap;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Formats into the packet arena.
#[macro_export] macro_rules! bump_fmt { ($cx:expr, $($a:tt)*) => { $crate::dissect::intern($cx.arena, format_args!($($a)*)) }; }
pub fn intern<'a>(b: &'a Bump, a: std::fmt::Arguments) -> &'a str { if let Some(s) = a.as_str() { return s; } bumpalo::format!(in b, "{}", a).into_bump_str() }
/// Sets the info column (only formats when wanted).
#[macro_export] macro_rules! info { ($cx:expr, $($a:tt)*) => { if $cx.wants_info() { use std::fmt::Write as _; $cx.info.clear(); let _ = write!($cx.info, $($a)*); } }; }
/// Appends to the info column.
#[macro_export] macro_rules! info_add { ($cx:expr, $($a:tt)*) => { if $cx.wants_info() { use std::fmt::Write as _; let _ = write!($cx.info, $($a)*); } }; }
/// Free-form text node covering `len` bytes; evaluates to its node index.
#[macro_export] macro_rules! text { ($cx:expr, $b:expr, $o:expr, $l:expr, $($a:tt)*) => {{ let n = $cx.add(&$crate::dissect::TEXT, $b, $o, $l, $crate::field::Value::None); if n != $crate::dissect::NOP && $cx.full() { let s = $crate::bump_fmt!($cx, $($a)*); $cx.set_text(n, s); } n }}; }
#[macro_export] macro_rules! label { ($cx:expr, $n:expr, $($a:tt)*) => { if $n != $crate::dissect::NOP && $cx.full() { let s = $crate::bump_fmt!($cx, $($a)*); $cx.set_text($n, s); } }; }
#[macro_export] macro_rules! append { ($cx:expr, $n:expr, $($a:tt)*) => { if $n != $crate::dissect::NOP && $cx.full() { let s = $crate::bump_fmt!($cx, $($a)*); $cx.append_text($n, s); } }; }

/// Returned when a dissector reads past the end of its buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short;
pub type R<T = ()> = Result<T, Short>;

/// A slice of packet data that remembers which source it came from and where.
#[derive(Clone, Copy)]
pub struct Buf<'a> {
    pub d: &'a [u8],
    pub src: u8,
    pub base: u32,
}

macro_rules! rd {
    ($($n:ident $t:ty, $sz:expr, $f:ident;)*) => { $(
        #[inline] pub fn $n(&self, o: usize) -> R<$t> {
            match self.d.get(o..).and_then(|s| s.first_chunk::<$sz>()) { Some(a) => Ok(<$t>::$f(*a)), None => Err(Short) }
        })* };
}

impl<'a> Buf<'a> {
    pub fn new(d: &'a [u8]) -> Self { Buf { d, src: 0, base: 0 } }
    #[inline] pub fn len(&self) -> usize { self.d.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.d.is_empty() }
    rd! { u8 u8, 1, from_be_bytes; be16 u16, 2, from_be_bytes; be32 u32, 4, from_be_bytes; be64 u64, 8, from_be_bytes;
          le16 u16, 2, from_le_bytes; le32 u32, 4, from_le_bytes; le64 u64, 8, from_le_bytes; }
    pub fn be24(&self, o: usize) -> R<u32> { Ok(self.be(o, 3)? as u32) }
    /// Big-endian unsigned integer of 1..=8 bytes.
    #[inline] pub fn be(&self, o: usize, n: usize) -> R<u64> {
        Ok(self.bytes(o, n)?.iter().fold(0u64, |a, b| a << 8 | *b as u64))
    }
    #[inline] pub fn le(&self, o: usize, n: usize) -> R<u64> {
        Ok(self.bytes(o, n)?.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64))
    }
    #[inline] pub fn bytes(&self, o: usize, n: usize) -> R<&'a [u8]> {
        self.d.get(o..o.checked_add(n).ok_or(Short)?).ok_or(Short)
    }
    pub fn arr<const N: usize>(&self, o: usize) -> R<[u8; N]> { Ok(self.bytes(o, N)?.try_into().unwrap()) }
    /// Remainder from `o` (empty if past the end).
    #[inline] pub fn at(&self, o: usize) -> Buf<'a> {
        let o = o.min(self.d.len());
        Buf { d: &self.d[o..], src: self.src, base: self.base + o as u32 }
    }
    /// Sub-buffer clamped to the available data.
    #[inline] pub fn sub(&self, o: usize, n: usize) -> Buf<'a> {
        let mut b = self.at(o);
        b.d = &b.d[..n.min(b.d.len())];
        b
    }
    /// Offset of the first byte equal to `c` at or after `o`.
    pub fn find(&self, o: usize, c: u8) -> Option<usize> { memchr::memchr(c, self.d.get(o..)?).map(|i| i + o) }
}

pub const GENERATED: u8 = 1;
pub const HIDDEN: u8 = 2;
pub const EXPERT: u8 = 4;

#[derive(Clone, Copy)]
pub struct Node<'a> {
    pub field: &'static Field,
    pub val: Value<'a>,
    /// Label override; when unset the label is derived from field + value.
    pub text: Option<&'a str>,
    /// Bit mask within `len` bytes, for bitfields.
    pub mask: u64,
    pub off: u32,
    pub len: u32,
    pub depth: u8,
    pub src: u8,
    pub flags: u8,
    /// 1-based occurrence of the enclosing protocol (the `#n` filter operator).
    pub layer: u8,
}

impl<'a> Node<'a> {
    pub fn label(&self) -> Cow<'a, str> {
        let base: Cow<'a, str> = if let Some(t) = self.text { Cow::Borrowed(t) }
            else if matches!(self.field.ty, Ty::Proto) || self.val.is_none() { Cow::Borrowed(self.field.label) }
            else { Cow::Owned(format!("{}: {}", self.field.label, self.val.pretty(self.field))) };
        if self.mask != 0 {
            let bits = if self.field.width > 0 { self.field.width as usize } else { (self.len.clamp(1, 8) * 8) as usize };
            let v = self.val.as_u64().unwrap_or(0) << self.mask.trailing_zeros();
            let mut s = String::with_capacity(bits * 5 / 4 + 3 + base.len());
            for i in (0..bits).rev() {
                s.push(if self.mask >> i & 1 == 0 { '.' } else if v >> i & 1 == 1 { '1' } else { '0' });
                if i % 4 == 0 && i != 0 { s.push(' '); }
            }
            s.push_str(" = ");
            s.push_str(&base);
            return Cow::Owned(s);
        }
        if self.flags & GENERATED != 0 { return Cow::Owned(format!("[{base}]")); }
        base
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
pub enum Addr { #[default] None, Mac([u8; 6]), V4([u8; 4]), V6([u8; 16]), Text(&'static str), Num(u32) }
impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Addr::None => Ok(()),
            Addr::Mac(m) => f.pad(&crate::field::mac_str(m)),
            Addr::V4(a) => std::net::Ipv4Addr::from(*a).fmt(f),
            Addr::V6(a) => std::net::Ipv6Addr::from(*a).fmt(f),
            Addr::Text(t) => f.pad(t),
            Addr::Num(n) => f.pad(&n.to_string()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum Kind { Tcp, Udp, Sctp }

/// Transport-layer facts recorded during indexing.
#[derive(Clone, Copy, Debug)]
pub struct FlowRec {
    pub kind: Kind,
    pub src: Addr, pub dst: Addr, pub sport: u16, pub dport: u16,
    pub seq: u32, pub ack: u32, pub win: u16, pub flags: u16,
    pub wscale: Option<u8>,
    pub pay_src: u8, pub pay_off: u32, pub pay_len: u32,
    /// Payload length on the wire, which exceeds `pay_len` for sliced captures.
    pub wire_len: u32,
}
/// A ping; `id` is identifier and sequence number.
#[derive(Clone, Copy, Debug)]
pub struct Echo { pub reply: bool, pub src: Addr, pub dst: Addr, pub id: u32 }
#[derive(Clone, Copy, Debug)]
pub struct FragRec { pub src: Addr, pub dst: Addr, pub id: u32, pub proto: u8, pub off: u32, pub more: bool, pub frame_off: u32, pub len: u32 }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Everything: tree, labels, columns.
    Full,
    /// Info/address columns only, no tree.
    Columns,
    /// Values only (display filters, field extraction); no label formatting.
    Filter,
    /// Stop after transport headers, recording only `flows`/`frag`.
    Index,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub enum Sev { Chat, Note, Warn, Error }
impl Sev { pub fn name(self) -> &'static str { match self { Sev::Chat => "Chat", Sev::Note => "Note", Sev::Warn => "Warning", Sev::Error => "Error" } } }

pub struct ExpertItem { pub sev: Sev, pub group: &'static str, pub proto: &'static str, pub msg: String }

/// Index of a node returned by the `add_*` family; `NOP` when nothing was stored.
pub type N = usize;
pub const NOP: N = usize::MAX;

/// Protocols whose inner messages are not all decoded here. Remove a name once its dissector is complete.
pub const OUTLINE: &[&str] = &["dcerpc", "smb", "smb2", "nfs", "nvme", "nvme-tcp", "rdp", "t125", "telnet", "usb", "usbms", "l2tp", "dccp", "s7comm", "opcua", "kip", "cemi", "amqp", "bacnet", "bacapp", "enip", "cip", "cipio", "cipcm", "bthci_cmd", "bthci_evt", "btatt"];

pub struct Cx<'a> {
    pub arena: &'a Bump,
    pub t: &'a Tables,
    pub mode: Mode,
    /// When set, only these fields are stored.
    pub interest: Option<&'a [&'static Field]>,
    /// Do not descend past the transport layer.
    pub stop_l4: bool,
    pub pkt: u32,
    pub nodes: Vec<Node<'a>>,
    pub sources: Vec<(&'static str, &'a [u8])>,
    pub depth: u8,
    pub layers: Vec<&'static Field>,
    layer_no: u8,
    pub info: String,
    pub protocol: &'static str,
    pub src: Addr, pub dst: Addr,
    pub sport: Option<u16>, pub dport: Option<u16>,
    pub flows: [Option<FlowRec>; 2],
    pub nflow: usize,
    pub frag: Option<FragRec>,
    /// Ping seen while indexing.
    pub echo: Option<Box<Echo>>,
    pub experts: Vec<ExpertItem>,
    /// Stream and PDU the current application dissector is running for.
    pub stream: Option<&'a Stream>,
    pub pdu: Option<&'a Pdu>,
    /// 0 when the sender opened the stream.
    pub dir: u8,
    calls: u8,
}

fields! {
    TEXT = none("_ws.text", "Text");
    MALFORMED = proto("_ws.malformed", "Malformed Packet", "");
    SHORT = proto("_ws.short", "Packet size limited during capture", "");
    EXP = none("_ws.expert", "Expert Info");
    EXP_MSG = string("_ws.expert.message", "Message");
    EXP_SEV = string("_ws.expert.severity", "Severity level");
    EXP_GRP = string("_ws.expert.group", "Group");
    DATA = proto("data", "Data", "");
    DATA_DATA = bytes("data.data", "Data");
    DATA_LEN = uint("data.len", "Length");
}

impl<'a> Cx<'a> {
    pub fn new(arena: &'a Bump, t: &'a Tables, mode: Mode) -> Self {
        Cx {
            arena, t, mode, interest: None, stop_l4: false, pkt: 0, nodes: Vec::new(), sources: Vec::new(), depth: 0,
            layers: Vec::new(), layer_no: 1, info: String::new(), protocol: "", src: Addr::None, dst: Addr::None,
            sport: None, dport: None, flows: [None; 2], nflow: 0, frag: None, echo: None, experts: Vec::new(), stream: None, pdu: None, dir: 0, calls: 0,
        }
    }
    pub fn reset(&mut self) {
        self.nodes.clear(); self.sources.clear(); self.depth = 0; self.layers.clear(); self.layer_no = 1; self.info.clear();
        self.protocol = ""; self.src = Addr::None; self.dst = Addr::None; self.sport = None; self.dport = None;
        self.flows = [None; 2]; self.nflow = 0; self.frag = None; self.echo = None; self.experts.clear(); self.stream = None; self.pdu = None; self.dir = 0; self.calls = 0;
    }
    /// True when formatted text (labels, info column) is wanted.
    #[inline] pub fn full(&self) -> bool { matches!(self.mode, Mode::Full) }
    #[inline] pub fn wants_info(&self) -> bool { matches!(self.mode, Mode::Full | Mode::Columns) }

    #[inline]
    pub fn add(&mut self, field: &'static Field, b: Buf<'a>, off: usize, len: usize, val: Value<'a>) -> N {
        match self.mode { Mode::Full => {}, Mode::Filter => {
            if let Some(i) = self.interest { if !i.iter().any(|f| std::ptr::eq(*f, field)) { return NOP; } }
        }, _ => return NOP }
        let off = off.min(b.d.len());
        self.nodes.push(Node {
            field, val, text: None, mask: 0, off: b.base + off as u32, len: len.min(b.d.len() - off) as u32,
            depth: self.depth, src: b.src, flags: 0, layer: self.layer_no,
        });
        self.nodes.len() - 1
    }
    /// Starts a protocol layer at the tree root and sets the Protocol column.
    pub fn layer(&mut self, p: &'static Field, b: Buf<'a>, len: usize) -> N {
        if !p.short.is_empty() { self.protocol = p.short; }
        if self.mode == Mode::Index { return NOP; }
        self.layer_no = (1 + self.layers.iter().filter(|x| std::ptr::eq(**x, p)).count()).min(255) as u8;
        self.layers.push(p);
        self.depth = 0;
        let n = self.add(p, b, 0, len, Value::None);
        self.depth = 1;
        n
    }
    /// Subsequent nodes become children of the last one added.
    #[inline] pub fn open(&mut self) { self.depth = self.depth.saturating_add(1); }
    #[inline] pub fn close(&mut self) { self.depth = self.depth.saturating_sub(1); }

    // --- readers that add a node and return the value ---
    #[inline] pub fn be(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<u64> {
        let v = b.be(o, n)?; self.add(f, b, o, n, num(f, v)); Ok(v)
    }
    #[inline] pub fn le(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<u64> {
        let v = b.le(o, n)?; self.add(f, b, o, n, num(f, v)); Ok(v)
    }
    /// Integer in the given byte order.
    pub fn num(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize, le: bool) -> R<u64> {
        if le { self.le(f, b, o, n) } else { self.be(f, b, o, n) }
    }
    /// Signed two's-complement big-endian integer.
    pub fn be_i(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<i64> {
        let v = (b.be(o, n)? << (64 - n * 8)) as i64 >> (64 - n * 8); self.add(f, b, o, n, Value::I(v)); Ok(v)
    }
    pub fn le_i(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<i64> {
        let v = (b.le(o, n)? << (64 - n * 8)) as i64 >> (64 - n * 8); self.add(f, b, o, n, Value::I(v)); Ok(v)
    }
    /// Masked bits of an `n`-byte big-endian integer, shifted down.
    #[inline] pub fn bits(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize, mask: u64) -> R<u64> {
        let v = b.be(o, n)?; Ok(self.bits_of(f, b, o, n, mask, v))
    }
    pub fn bits_le(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize, mask: u64) -> R<u64> {
        let v = b.le(o, n)?; Ok(self.bits_of(f, b, o, n, mask, v))
    }
    pub fn bits_of(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize, mask: u64, raw: u64) -> u64 {
        let v = (raw & mask) >> mask.trailing_zeros();
        let i = self.add(f, b, o, n, num(f, v));
        if i != NOP { self.nodes[i].mask = mask; }
        v
    }
    /// A run of single-bit (or multi-bit) flags read from one integer.
    pub fn flags(&mut self, b: Buf<'a>, o: usize, n: usize, list: &[(&'static Field, u64)]) -> R {
        let v = b.be(o, n)?;
        if self.mode != Mode::Index { for (f, m) in list { self.bits_of(f, b, o, n, *m, v); } }
        Ok(())
    }
    pub fn flags_le(&mut self, b: Buf<'a>, o: usize, n: usize, list: &[(&'static Field, u64)]) -> R {
        let v = b.le(o, n)?;
        if self.mode != Mode::Index { for (f, m) in list { self.bits_of(f, b, o, n, *m, v); } }
        Ok(())
    }
    pub fn bytes(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<&'a [u8]> {
        let v = b.bytes(o, n)?; self.add(f, b, o, n, Value::Y(v)); Ok(v)
    }
    /// Text of exactly `n` bytes, trailing NULs trimmed, invalid UTF-8 replaced.
    pub fn str(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<&'a str> {
        let v = b.bytes(o, n)?;
        if self.mode == Mode::Index { return Ok(""); }
        let end = v.iter().position(|c| *c == 0).unwrap_or(v.len());
        let s = self.utf8(&v[..end]); self.add(f, b, o, n, Value::S(s)); Ok(s)
    }
    /// NUL-terminated string; returns the text and bytes consumed including the NUL.
    pub fn cstr(&mut self, f: &'static Field, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> {
        let e = b.find(o, 0).ok_or(Short)?;
        let s = self.utf8(&b.d[o..e]); self.add(f, b, o, e + 1 - o, Value::S(s)); Ok((s, e + 1 - o))
    }
    /// UTF-16LE text of `n` bytes.
    pub fn utf16(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<&'a str> {
        let v = b.bytes(o, n)?;
        let s: String = char::decode_utf16(v.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0)).map(|c| c.unwrap_or('\u{fffd}')).collect();
        let s = self.arena.alloc_str(&s); self.add(f, b, o, n, Value::S(s)); Ok(s)
    }
    pub fn ip4(&mut self, f: &'static Field, b: Buf<'a>, o: usize) -> R<[u8; 4]> { let v = b.arr(o)?; self.add(f, b, o, 4, Value::Ip4(v)); Ok(v) }
    pub fn ip6(&mut self, f: &'static Field, b: Buf<'a>, o: usize) -> R<[u8; 16]> { let v = b.arr(o)?; self.add(f, b, o, 16, Value::Ip6(v)); Ok(v) }
    pub fn mac(&mut self, f: &'static Field, b: Buf<'a>, o: usize) -> R<[u8; 6]> { let v = b.arr(o)?; self.add(f, b, o, 6, Value::Mac(v)); Ok(v) }

    // --- nodes with computed values ---
    /// Generated (bracketed) node, not backed by specific bytes.
    pub fn gen(&mut self, f: &'static Field, v: Value<'a>) -> N {
        let n = self.add(f, Buf { d: &[], src: 0, base: 0 }, 0, 0, v); self.flag(n, GENERATED); n
    }
    /// String value computed at run time and copied into the arena.
    pub fn add_str(&mut self, f: &'static Field, b: Buf<'a>, o: usize, n: usize, s: &str) -> N {
        if self.mode == Mode::Index { return NOP; }
        let s = self.arena.alloc_str(s); self.add(f, b, o, n, Value::S(s))
    }
    #[inline] pub fn flag(&mut self, n: N, fl: u8) { if n != NOP { self.nodes[n].flags |= fl; } }
    pub fn hide(&mut self, n: N) { self.flag(n, HIDDEN) }
    pub fn set_len(&mut self, n: N, len: usize) { if n != NOP { self.nodes[n].len = len as u32; } }
    /// Replaces a node's label. Prefer the `label!`/`append!` macros, which skip formatting when unused.
    pub fn set_text(&mut self, n: N, a: &'a str) { if n != NOP { self.nodes[n].text = Some(a); } }
    pub fn append_text(&mut self, n: N, a: &str) {
        if n != NOP && self.full() {
            let nd = &self.nodes[n];
            let cur = match nd.text { Some(t) => Cow::Borrowed(t), None if nd.val.is_none() => Cow::Borrowed(nd.field.label),
                None => Cow::Owned(format!("{}: {}", nd.field.label, nd.val.pretty(nd.field))) };
            self.nodes[n].text = Some(bumpalo::format!(in self.arena, "{}{}", cur, a).into_bump_str());
        }
    }
    /// Lossy UTF-8 view of packet bytes.
    pub fn utf8(&self, v: &'a [u8]) -> &'a str {
        match std::str::from_utf8(v) { Ok(s) => s, Err(_) => self.arena.alloc_str(&String::from_utf8_lossy(v)) }
    }
    pub fn expert(&mut self, sev: Sev, group: &'static str, msg: &str) {
        if matches!(self.mode, Mode::Index | Mode::Columns) { return; }
        let n = self.add(&EXP, Buf::new(&[]), 0, 0, Value::None);
        label!(self, n, "Expert Info ({}/{}): {}", sev.name(), group, msg);
        self.flag(n, GENERATED | EXPERT);
        self.open();
        let m = self.arena.alloc_str(msg);
        let a = self.gen(&EXP_MSG, Value::S(m)); let b = self.gen(&EXP_SEV, Value::S(sev.name())); let c = self.gen(&EXP_GRP, Value::S(group));
        self.flag(a, EXPERT); self.flag(b, EXPERT); self.flag(c, EXPERT);
        self.close();
        self.experts.push(ExpertItem { sev, group, proto: self.protocol, msg: msg.to_string() });
    }
    /// Registers derived bytes (reassembled, decrypted, decompressed) as a new hex view.
    pub fn source(&mut self, name: &'static str, d: &'a [u8]) -> Buf<'a> {
        self.sources.push((name, d));
        Buf { d, src: (self.sources.len() - 1).min(255) as u8, base: 0 }
    }
    pub fn source_vec(&mut self, name: &'static str, v: &[u8]) -> Buf<'a> { let d = self.arena.alloc_slice_copy(v); self.source(name, d) }

    /// Runs a dissector, containing any malformed-packet error to its own layer.
    pub fn call(&mut self, f: DissectFn, b: Buf<'a>) {
        if self.calls >= 60 { return; }
        self.calls += 1;
        let (d, l) = (self.depth, self.layer_no);
        // A bug in one dissector must not take the application down. Debug builds still panic, so tests see it.
        let r = if cfg!(debug_assertions) { f(self, b) } else {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self, b))).unwrap_or(Err(Short))
        };
        if r.is_err() && self.mode != Mode::Index {
            self.depth = 0;
            let (cap, len) = self.t.lens(self.pkt);
            if cap < len {
                self.add(&SHORT, b, 0, 0, Value::None);
            } else {
                let name = self.layers.last().map_or("", |x| if x.short.is_empty() { x.name } else { x.short });
                let n = self.add(&MALFORMED, b, 0, 0, Value::None);
                label!(self, n, "[Malformed Packet: {name}]");
                self.depth = 1;
                self.expert(Sev::Error, "Malformed", "Malformed Packet (Exception occurred)");
                if self.wants_info() { self.info.push_str("[Malformed Packet]"); }
            }
        }
        self.depth = d; self.layer_no = l;
    }
    /// Whether Wireshark may know more: payload was left undecoded, decoding failed, or a protocol
    /// is present whose dissector covers only its outer message (see [`OUTLINE`]).
    pub fn partial(&self) -> bool {
        matches!(self.protocol, "" | "SCTP" | "Exported PDU") || self.layers.iter().any(|l| l.name == "data" || OUTLINE.contains(&l.name)) || self.info.contains("[Malformed Packet]") // Nodes are not kept in every mode.
    }
    /// Bytes a node covers.
    pub fn bytes_of(&self, n: &Node<'a>) -> &'a [u8] { self.sources.get(n.src as usize).and_then(|s| s.1.get(n.off as usize..n.off as usize + n.len as usize)).unwrap_or(&[]) }
    pub fn data(&mut self, b: Buf<'a>) {
        if b.is_empty() || self.mode == Mode::Index { return; }
        let n = self.layer(&DATA, b, b.len());
        append!(self, n, " ({} bytes)", b.len());
        self.add(&DATA_DATA, b, 0, b.len(), Value::Y(b.d));
        self.gen(&DATA_LEN, Value::U(b.len() as u64));
    }
    /// Dispatches by registry table, falling back to raw data.
    pub fn dispatch(&mut self, table: Table, key: u32, b: Buf<'a>) -> bool {
        match REG.get(table, key) { Some(d) => { self.call(d.run, b); true } None => { self.data(b); false } }
    }
    /// Calls a dissector by filter name if it is registered.
    pub fn call_named(&mut self, name: &str, b: Buf<'a>) -> bool {
        match REG.by_name.get(name) { Some(d) => { self.call(d.run, b); true } None => false }
    }
    pub fn node(&self, f: &'static Field) -> Option<&Node<'a>> { self.nodes.iter().find(|n| std::ptr::eq(n.field, f)) }
}

#[inline] fn num(f: &Field, v: u64) -> Value<'static> {
    match f.ty { Ty::Bool => Value::B(v != 0), Ty::Int => Value::I(v as i64), _ => Value::U(v) }
}

pub type DissectFn = for<'a> fn(&mut Cx<'a>, Buf<'a>) -> R;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Table { Eth, Ip, Udp, Tcp, Sctp, SctpPpid, Dlt, Ppp, Llc, /** Wi-Fi/OUI etc. keyed by (oui<<16|pid) low bits */ Snap, Usb, BtL2cap }
#[derive(Clone, Copy)]
pub enum Bind { On(Table, u32), Range(Table, u32, u32), HeurTcp, HeurUdp }

/// A registered protocol dissector.
pub struct Dissector {
    pub proto: &'static Field,
    pub run: DissectFn,
    pub binds: &'static [Bind],
    /// Content check. Used for heuristic binds, and to reject wrong traffic on a well-known port.
    pub heur: Option<fn(&[u8]) -> bool>,
    /// Message framing over TCP. Without it every segment is one message.
    pub frame: Option<fn(&[u8]) -> Frame>,
    /// Stateful framing (decryption, header compression, request matching).
    pub decoder: Option<fn() -> Box<dyn Decoder>>,
    /// Carries further IP layers, so indexing must descend into it.
    pub tunnel: bool,
}
impl Dissector {
    pub const fn new(proto: &'static Field, run: DissectFn) -> Self {
        Dissector { proto, run, binds: &[], heur: None, frame: None, decoder: None, tunnel: false }
    }
    pub const fn on(mut self, b: &'static [Bind]) -> Self { self.binds = b; self }
    pub const fn heur(mut self, f: fn(&[u8]) -> bool) -> Self { self.heur = Some(f); self }
    pub const fn frame(mut self, f: fn(&[u8]) -> Frame) -> Self { self.frame = Some(f); self }
    pub const fn decoder(mut self, f: fn() -> Box<dyn Decoder>) -> Self { self.decoder = Some(f); self }
    pub const fn tunnel(mut self) -> Self { self.tunnel = true; self }
    pub fn name(&self) -> &'static str { self.proto.name }
}

/// One source file's worth of protocols.
pub struct Module { pub fields: &'static [&'static Field], pub dissectors: &'static [Dissector] }

pub struct Registry {
    maps: HashMap<(Table, u32), &'static Dissector>,
    tcp: Box<[Option<&'static Dissector>]>,
    udp: Box<[Option<&'static Dissector>]>,
    pub heur_tcp: Vec<&'static Dissector>,
    pub heur_udp: Vec<&'static Dissector>,
    pub by_name: HashMap<&'static str, &'static Dissector>,
    /// Every field reachable by each name or alias.
    pub fields: HashMap<&'static str, Vec<&'static Field>>,
    pub all_fields: Vec<&'static Field>,
    pub dissectors: Vec<&'static Dissector>,
}
pub static REG: LazyLock<Registry> = LazyLock::new(|| {
    let mut r = Registry { maps: HashMap::new(), tcp: vec![None; 65536].into(), udp: vec![None; 65536].into(), heur_tcp: vec![], heur_udp: vec![],
        by_name: HashMap::new(), fields: HashMap::new(), all_fields: vec![], dissectors: vec![] };
    let own = [FIELDS];
    for f in own.iter().copied().chain(crate::proto::MODULES.iter().map(|m| m.fields)).flatten() {
        r.all_fields.push(f);
        for n in std::iter::once(&f.name).chain(f.alias) { r.fields.entry(n).or_default().push(f); }
    }
    for d in crate::proto::MODULES.iter().flat_map(|m| m.dissectors) {
        r.dissectors.push(d);
        r.by_name.entry(d.proto.name).or_insert(d);
        for b in d.binds {
            match *b {
                Bind::On(t, k) => r.bind(t, k, d),
                Bind::Range(t, a, z) => for k in a..=z { r.bind(t, k, d) },
                Bind::HeurTcp => r.heur_tcp.push(d),
                Bind::HeurUdp => r.heur_udp.push(d),
            }
        }
    }
    r
});
impl Registry {
    fn bind(&mut self, t: Table, k: u32, d: &'static Dissector) {
        match t {
            Table::Tcp => { self.tcp[k as usize & 0xffff].get_or_insert(d); }
            Table::Udp => { self.udp[k as usize & 0xffff].get_or_insert(d); }
            _ => { self.maps.entry((t, k)).or_insert(d); }
        }
    }
    #[inline] pub fn get(&self, t: Table, k: u32) -> Option<&'static Dissector> {
        match t { Table::Tcp => self.tcp[k as usize & 0xffff], Table::Udp => self.udp[k as usize & 0xffff], _ => self.maps.get(&(t, k)).copied() }
    }
    /// Chooses the application protocol for a new stream.
    pub fn pick(&self, kind: Kind, sport: u16, dport: u16, data: &[u8]) -> Option<&'static Dissector> {
        let t = match kind { Kind::Tcp => Table::Tcp, Kind::Udp => Table::Udp, Kind::Sctp => Table::Sctp };
        // Lower port first: it is more likely the service.
        let (lo, hi) = (sport.min(dport), sport.max(dport));
        for p in [lo, hi] {
            if let Some(d) = self.get(t, p as u32) { if d.heur.is_none_or(|h| h(data)) { return Some(d); } }
        }
        let h = match kind { Kind::Tcp => &self.heur_tcp, Kind::Udp => &self.heur_udp, Kind::Sctp => return None };
        h.iter().copied().find(|d| d.heur.is_some_and(|h| h(data)))
    }
}
