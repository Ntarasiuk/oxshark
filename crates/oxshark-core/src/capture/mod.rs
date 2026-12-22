//! Capture file reading and writing: pcap, pcapng, snoop, with transparent gzip/zstd/lz4.
pub mod writer;
#[cfg(feature = "live")]
pub mod live;

use anyhow::{bail, Context, Result};
use hashbrown::HashMap;
use std::io::Read;
use std::path::Path;

/// Backing bytes for packets.
pub enum Chunk { Map(memmap2::Mmap), Vec(Vec<u8>) }
impl std::ops::Deref for Chunk { type Target = [u8]; fn deref(&self) -> &[u8] { match self { Chunk::Map(m) => m, Chunk::Vec(v) => v } } }

#[derive(Clone, Copy, Debug)]
pub struct PktMeta { pub ts: i64, pub off: u64, pub cap: u32, pub len: u32, pub iface: u16, pub chunk: u16 }

/// Interface numbers (and link types) from here up mark pcapng records that are not packets but, as in Wireshark, still take a frame number.
pub const RECORD: u16 = 0xfff0;
pub const CUSTOM: u16 = 0xfff1;
pub const EVENT: u16 = 0xfff2;
pub const JOURNAL: u16 = 0xfff3;

#[derive(Clone, Debug, Default)]
pub struct Iface { pub link: u16, pub snaplen: u32, pub name: String, pub desc: String, pub filter: String, pub os: String, pub tsres: TsRes, pub drops: Option<u64> }
/// Timestamp units per second and offset in seconds.
#[derive(Clone, Copy, Debug)]
pub struct TsRes { pub per_sec: u64, pub offset: i64 }
impl Default for TsRes { fn default() -> Self { TsRes { per_sec: 1_000_000, offset: 0 } } }
impl TsRes {
    fn ns(&self, v: u64) -> i64 {
        let sub = v % self.per_sec;
        ((v / self.per_sec) as i64).wrapping_add(self.offset).wrapping_mul(1_000_000_000).wrapping_add((sub as u128 * 1_000_000_000 / self.per_sec as u128) as i64)
    }
}

#[derive(Clone, Debug, Default)]
pub struct FileInfo { pub path: String, pub format: &'static str, pub size: u64, pub compression: &'static str, pub hardware: String, pub os: String, pub app: String, pub comments: Vec<String> }

/// Side information found in the file while parsing.
#[derive(Default)]
pub struct Side { pub ifaces: Vec<Iface>, pub comments: HashMap<u32, Vec<String>>, pub names: Vec<(Vec<u8>, String)>, pub secrets: Vec<String>, pub info: FileInfo }

enum Fmt { Pcap { le: bool, nano: bool, modified: bool }, Ng { le: bool, base: usize }, Snoop }
/// Incremental parser: call [`Parser::next`] until it returns fewer than `max` packets.
pub struct Parser { fmt: Fmt, pos: usize }

fn u16e(d: &[u8], o: usize, le: bool) -> Option<u16> { let a = *d.get(o..)?.first_chunk()?; Some(if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) }) }
fn u32e(d: &[u8], o: usize, le: bool) -> Option<u32> { let a = *d.get(o..)?.first_chunk()?; Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }) }
const MAX_PACKET: u32 = 256 << 20;

impl Parser {
    pub fn new(d: &[u8], side: &mut Side) -> Result<Parser> {
        let Some(m) = u32e(d, 0, false) else { bail!("file is too short to be a capture") };
        let (le, nano, modified) = match m {
            0xa1b2c3d4 => (false, false, false), 0xd4c3b2a1 => (true, false, false),
            0xa1b23c4d => (false, true, false), 0x4d3cb2a1 => (true, true, false),
            0xa1b2cd34 => (false, false, true), 0x34cdb2a1 => (true, false, true),
            0x0a0d0d0a => { side.info.format = "pcapng"; return Ok(Parser { fmt: Fmt::Ng { le: true, base: 0 }, pos: 0 }); }
            0x736e6f6f if d.get(..8) == Some(b"snoop\0\0\0") => {
                side.info.format = "snoop";
                let link = match u32e(d, 12, false).unwrap_or(4) { 0 | 4 => 1, 8 => 100, 9 => 0, x => x as u16 };
                side.ifaces.push(Iface { link, ..Default::default() });
                return Ok(Parser { fmt: Fmt::Snoop, pos: 16 });
            }
            _ => bail!("unrecognized capture format (magic 0x{m:08x})"),
        };
        if d.len() < 24 { bail!("truncated pcap header"); }
        side.info.format = if nano { "pcap (nanosecond)" } else { "pcap" };
        let link = (u32e(d, 20, le).unwrap() & 0xffff) as u16;
        side.ifaces.push(Iface { link, snaplen: u32e(d, 16, le).unwrap(), tsres: TsRes { per_sec: if nano { 1_000_000_000 } else { 1_000_000 }, offset: 0 }, ..Default::default() });
        Ok(Parser { fmt: Fmt::Pcap { le, nano, modified }, pos: 24 })
    }

    pub fn progress(&self) -> usize { self.pos }

    pub fn next(&mut self, d: &[u8], chunk: u16, out: &mut Vec<PktMeta>, max: usize, first_no: u32, side: &mut Side) {
        let start = out.len();
        match self.fmt {
            Fmt::Pcap { le, nano, modified } => {
                let hl = if modified { 24 } else { 16 };
                while out.len() - start < max {
                    let p = self.pos;
                    if p + hl > d.len() { break; }
                    let g = |o| u32e(d, p + o, le).unwrap();
                    let (cap, len) = (g(8), g(12));
                    if cap > MAX_PACKET || p + hl + cap as usize > d.len() { break; }
                    out.push(PktMeta { ts: g(0) as i64 * 1_000_000_000 + g(4) as i64 * if nano { 1 } else { 1000 }, off: (p + hl) as u64, cap, len: len.max(cap), iface: 0, chunk });
                    self.pos = p + hl + cap as usize;
                }
            }
            Fmt::Snoop => while out.len() - start < max {
                let p = self.pos;
                let (Some(len), Some(cap), Some(rec), Some(s), Some(us)) = (u32e(d, p, false), u32e(d, p + 4, false), u32e(d, p + 8, false), u32e(d, p + 16, false), u32e(d, p + 20, false)) else { break };
                if rec < 24 || p + 24 + cap as usize > d.len() { break; }
                out.push(PktMeta { ts: s as i64 * 1_000_000_000 + us as i64 * 1000, off: (p + 24) as u64, cap, len: len.max(cap), iface: 0, chunk });
                self.pos = p + rec as usize;
            },
            Fmt::Ng { .. } => self.next_ng(d, chunk, out, start, max, first_no, side),
        }
    }

    fn next_ng(&mut self, d: &[u8], chunk: u16, out: &mut Vec<PktMeta>, start: usize, max: usize, first_no: u32, side: &mut Side) {
        let Fmt::Ng { le, base } = &mut self.fmt else { return };
        while out.len() - start < max {
            let p = self.pos;
            let Some(ty) = u32e(d, p, false) else { break };
            if ty == 0x0a0d0d0a {
                match u32e(d, p + 8, false) { Some(0x1a2b3c4d) => *le = false, Some(0x4d3c2b1a) => *le = true, _ => break }
                *base = side.ifaces.len();
            }
            let ty = if *le { ty.swap_bytes() } else { ty };
            let Some(bl) = u32e(d, p + 4, *le) else { break };
            let bl = bl as usize;
            if bl < 12 || p + bl > d.len() { break; }
            let body = &d[p + 8..p + bl - 4];
            let bo = p + 8;
            let no = first_no + (out.len() - start) as u32;
            match ty {
                0x0a0d0d0a => opts(body, 16, *le, |c, v| match c {
                    1 => side.info.comments.push(lossy(v)), 2 => side.info.hardware = lossy(v), 3 => side.info.os = lossy(v), 4 => side.info.app = lossy(v), _ => {}
                }),
                1 => {
                    let mut i = Iface { link: u16e(body, 0, *le).unwrap_or(1), snaplen: u32e(body, 4, *le).unwrap_or(0), ..Default::default() };
                    opts(body, 8, *le, |c, v| match c {
                        2 => i.name = lossy(v), 3 => i.desc = lossy(v), 12 => i.os = lossy(v),
                        11 => i.filter = lossy(v.get(1..).unwrap_or(&[])),
                        9 if !v.is_empty() => { let e = (v[0] & 0x7f) as u32; i.tsres.per_sec = if v[0] & 0x80 != 0 { 1u64.checked_shl(e) } else { 10u64.checked_pow(e) }.unwrap_or(1_000_000).max(1); }
                        14 if v.len() == 8 => { let a = v.try_into().unwrap(); i.tsres.offset = if *le { i64::from_le_bytes(a) } else { i64::from_be_bytes(a) }; }
                        _ => {}
                    });
                    side.ifaces.push(i);
                }
                6 | 2 if body.len() >= 20 => {
                    let g = |o| u32e(body, o, *le).unwrap();
                    let ifc = if ty == 6 { g(0) as usize } else { u16e(body, 0, *le).unwrap() as usize } + *base;
                    let (cap, len) = (g(12), g(16));
                    if 20 + cap as usize <= body.len() {
                        let res = side.ifaces.get(ifc).map(|i| i.tsres).unwrap_or_default();
                        out.push(PktMeta { ts: res.ns((g(4) as u64) << 32 | g(8) as u64), off: (bo + 20) as u64, cap, len: len.max(cap), iface: ifc as u16, chunk });
                        opts(body, 20 + (cap as usize + 3 & !3), *le, |c, v| if c == 1 { side.comments.entry(no).or_default().push(lossy(v)); });
                    }
                }
                3 if body.len() >= 4 => {
                    let len = u32e(body, 0, *le).unwrap();
                    let snap = side.ifaces.get(*base).map_or(0, |i| i.snaplen);
                    let cap = len.min((body.len() - 4) as u32).min(if snap == 0 { u32::MAX } else { snap });
                    out.push(PktMeta { ts: 0, off: (bo + 4) as u64, cap, len, iface: *base as u16, chunk });
                }
                4 => {
                    let mut o = 0;
                    while let (Some(t), Some(l)) = (u16e(body, o, *le), u16e(body, o + 2, *le)) {
                        if t == 0 { break; }
                        let l = l as usize;
                        let Some(v) = body.get(o + 4..o + 4 + l) else { break };
                        let al = if t == 1 { 4 } else { 16 };
                        if t <= 2 && l > al { for n in v[al..].split(|c| *c == 0).filter(|n| !n.is_empty()) { side.names.push((v[..al].to_vec(), lossy(n))); } }
                        o += 4 + (l + 3 & !3);
                    }
                }
                5 => {
                    let ifc = u32e(body, 0, *le).unwrap_or(0) as usize + *base;
                    opts(body, 12, *le, |c, v| if c == 5 && v.len() == 8 { let a = v.try_into().unwrap(); if let Some(i) = side.ifaces.get_mut(ifc) { i.drops = Some(if *le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) }); } });
                }
                10 if body.len() >= 8 => {
                    let n = u32e(body, 4, *le).unwrap() as usize;
                    if u32e(body, 0, *le) == Some(0x544c534b) { if let Some(v) = body.get(8..8 + n) { side.secrets.push(lossy(v)); } }
                }
                // Custom blocks carry no time; they borrow a neighbour's so that statistics stay sane.
                0xbad | 0x4000_0bad if body.len() >= 4 => { let n = body.len() as u32 - 4; let ts = out.last().map_or(0, |m| m.ts); out.push(PktMeta { ts, off: bo as u64 + 4, cap: n, len: n, iface: CUSTOM, chunk }); }
                9 => {
                    let n = body.iter().rposition(|c| *c != 0).map_or(0, |p| p + 1);
                    let us = body.split(|c| *c == b'\n').find_map(|l| l.strip_prefix(b"__REALTIME_TIMESTAMP=")).and_then(|v| std::str::from_utf8(v).ok()?.trim().parse::<i64>().ok()).unwrap_or(0);
                    out.push(PktMeta { ts: us.wrapping_mul(1000), off: bo as u64, cap: n as u32, len: n as u32, iface: JOURNAL, chunk });
                }
                0x204 | 0x208 | 0x216 | 0x217 | 0x221 | 0x222 => {
                    let h = if matches!(ty, 0x208 | 0x217 | 0x222) { 6 } else { 2 };
                    let head = h + if ty < 0x210 { 22 } else { 26 };
                    if let (Some(a), Some(b), Some(n)) = (u32e(body, h, *le), u32e(body, h + 4, *le), u32e(body, h + 16, *le)) {
                        let ts = if *le { (b as u64) << 32 | a as u64 } else { (a as u64) << 32 | b as u64 };
                        let n = (n as usize).saturating_sub(head - h).min(body.len().saturating_sub(head));
                        out.push(PktMeta { ts: ts as i64, off: (bo + head.min(body.len())) as u64, cap: n as u32, len: n as u32, iface: EVENT, chunk });
                    }
                }
                _ => {}
            }
            if let [.., m] = &out[start..] { if m.iface < RECORD && m.ts != 0 { let ts = m.ts; for m in out[start..].iter_mut().take_while(|m| m.iface == CUSTOM && m.ts == 0) { m.ts = ts; } } }
            self.pos = p + (bl + 3 & !3);
        }
    }
}
fn lossy(v: &[u8]) -> String { String::from_utf8_lossy(v).trim_end_matches('\0').to_string() }
fn opts(b: &[u8], mut o: usize, le: bool, mut f: impl FnMut(u16, &[u8])) {
    while let (Some(c), Some(l)) = (u16e(b, o, le), u16e(b, o + 2, le)) {
        if c == 0 { break; }
        let Some(v) = b.get(o + 4..o + 4 + l as usize) else { break };
        f(c, v);
        o += 4 + (l as usize + 3 & !3);
    }
}

/// Opens a capture, decompressing or converting it first when needed.
pub fn open(path: &Path) -> Result<(Chunk, FileInfo)> {
    let mut info = FileInfo { path: path.display().to_string(), ..Default::default() };
    if path.as_os_str() == "-" {
        let mut v = vec![]; std::io::stdin().read_to_end(&mut v)?;
        info.size = v.len() as u64;
        return Ok((Chunk::Vec(v), info));
    }
    let f = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let md = f.metadata()?;
    if md.is_dir() { bail!("{} is a directory", path.display()); }
    info.size = md.len();
    if md.len() == 0 { bail!("{} is empty", path.display()); }
    // SAFETY: the map is read-only; a concurrent truncation by another process is the accepted mmap caveat.
    let map = unsafe { memmap2::Mmap::map(&f)? };
    let mut v = vec![];
    match map.get(..4) {
        Some([0x1f, 0x8b, ..]) => { info.compression = "gzip"; let _ = flate2::read::MultiGzDecoder::new(&map[..]).read_to_end(&mut v); }
        Some([0x28, 0xb5, 0x2f, 0xfd]) => { info.compression = "zstd"; let _ = zstd::stream::read::Decoder::new(&map[..])?.read_to_end(&mut v); }
        Some([0x04, 0x22, 0x4d, 0x18]) => { info.compression = "lz4"; let _ = lz4_flex::frame::FrameDecoder::new(&map[..]).read_to_end(&mut v); }
        _ => {
            if known_magic(&map) { return Ok((Chunk::Map(map), info)); }
            return Ok((Chunk::Vec(convert(path)?), info));
        }
    }
    if v.is_empty() { bail!("could not decompress {}", path.display()); }
    if !known_magic(&v) { v = convert(path)?; }
    Ok((Chunk::Vec(v), info))
}
fn known_magic(d: &[u8]) -> bool {
    matches!(u32e(d, 0, false), Some(0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1 | 0xa1b2cd34 | 0x34cdb2a1 | 0x0a0d0d0a)) || d.starts_with(b"snoop\0\0\0")
}
/// Any other format Wireshark's file library knows is converted through `editcap`, if installed.
fn convert(path: &Path) -> Result<Vec<u8>> {
    let Some(editcap) = crate::compat::tool("editcap") else { bail!("unrecognized capture format (install Wireshark's editcap to open rarer formats)") };
    let out = crate::helper::output(std::process::Command::new(editcap).args(["-F", "pcapng"]).arg(path).arg("-"), crate::helper::patience(Some(path))).context("unrecognized capture format")?;
    if out.is_empty() { bail!("unrecognized capture format"); }
    Ok(out)
}

pub fn link_name(l: u16) -> &'static str {
    match l { 0 => "NULL/Loopback", 1 => "Ethernet", 6 => "Token Ring", 9 => "PPP", 12 | 14 | 101 => "Raw IP", 50 => "PPP HDLC", 51 => "PPPoE", 104 => "Cisco HDLC", 105 => "IEEE 802.11 Wireless LAN", 107 => "Frame Relay", 108 => "OpenBSD loopback", 113 => "Linux cooked-mode capture v1", 127 => "IEEE 802.11 plus radiotap", 187 => "Bluetooth H4", 189 => "USB Linux", 195 => "IEEE 802.15.4", 201 => "Bluetooth H4 with phdr", 220 => "USB Linux mmapped", 227 => "SocketCAN", 228 => "Raw IPv4", 229 => "Raw IPv6", 249 => "USBPcap", 251 => "Bluetooth LE", 276 => "Linux cooked-mode capture v2", _ => "Other" }
}
