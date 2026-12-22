//! Follow a conversation: its payload bytes in order, by direction.
use crate::dissect::*;
use crate::session::Tables;
use crate::stream::{Inner, Pdu, Stream};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct Piece { pub dir: u8, pub pkt: u32, pub ts: i64, pub data: Vec<u8> }

pub fn stream(t: &Tables, kind: Kind, num: u32) -> Option<&Stream> { t.streams.iter().find(|s| s.kind == kind && s.num == num) }

/// Raw transport payload with retransmissions removed and gaps noted.
pub fn raw(t: &Tables, s: &Stream) -> Vec<Piece> {
    let mut out: Vec<Piece> = vec![];
    let mut next = [None::<u32>; 2];
    let mut held: [BTreeMap<u32, (u32, Vec<u8>)>; 2] = Default::default();
    for &i in &s.pkts {
        let Some((f, data)) = t.with(i, Mode::Index, |cx| cx.flows.iter().flatten().find(|f| f.kind == s.kind && s.dir_of(f.src, f.sport) < 2 && ((f.src, f.sport) == s.a || (f.src, f.sport) == s.b))
            .map(|f| (*f, cx.sources[f.pay_src as usize].1.get(f.pay_off as usize..(f.pay_off + f.pay_len) as usize).unwrap_or(&[]).to_vec()))) else { continue };
        let d = s.dir_of(f.src, f.sport); let k = d as usize; let ts = t.pkts[i as usize].ts;
        if s.kind != Kind::Tcp { if !data.is_empty() { out.push(Piece { dir: d, pkt: i, ts, data }); } continue; }
        if f.flags & 2 != 0 { next[k] = Some(f.seq.wrapping_add(1)); }
        if data.is_empty() { continue; }
        let n = next[k].get_or_insert(f.seq);
        held[k].insert(f.seq.wrapping_sub(*n).wrapping_add(1 << 31), (i, data));
        // Keys are offsets from `next`, biased so slightly older data sorts first.
        loop {
            let Some((&o, _)) = held[k].iter().next() else { break };
            let rel = o as i64 - (1i64 << 31);
            if rel > 0 { if held[k].len() < 256 { break; }
                out.push(Piece { dir: d, pkt: i, ts, data: format!("[{rel} bytes missing in capture file]").into_bytes() });
                shift(&mut held[k], rel); next[k] = next[k].map(|x| x.wrapping_add(rel as u32)); continue; }
            let (p, b) = held[k].remove(&o).unwrap();
            let skip = (-rel) as usize;
            if skip >= b.len() { continue; }
            let adv = (b.len() - skip) as i64;
            push(&mut out, Piece { dir: d, pkt: p, ts, data: b[skip..].to_vec() });
            shift(&mut held[k], adv); next[k] = next[k].map(|x| x.wrapping_add(adv as u32));
        }
    }
    for k in 0..2 { while let Some((o, (p, b))) = held[k].pop_first() {
        let rel = o as i64 - (1i64 << 31);
        if rel > 0 { out.push(Piece { dir: k as u8, pkt: p, ts: t.pkts[p as usize].ts, data: format!("[{rel} bytes missing in capture file]").into_bytes() }); }
        let skip = (-rel).max(0) as usize;
        if skip < b.len() { shift(&mut held[k], rel + b.len() as i64); out.push(Piece { dir: k as u8, pkt: p, ts: t.pkts[p as usize].ts, data: b[skip..].to_vec() }); }
    } }
    out
}
fn push(o: &mut Vec<Piece>, p: Piece) { o.push(p); }
fn shift(m: &mut BTreeMap<u32, (u32, Vec<u8>)>, by: i64) { if by != 0 { *m = std::mem::take(m).into_iter().map(|(k, v)| ((k as i64 - by).clamp(0, u32::MAX as i64) as u32, v)).collect(); } }

/// Decrypted application data (TLS, DTLS, QUIC): the innermost decoded messages.
pub fn decrypted(t: &Tables, s: &Stream) -> Vec<Piece> {
    fn walk(i: &Inner, p: &Pdu, t: &Tables, out: &mut Vec<Piece>) {
        out.push(Piece { dir: p.dir, pkt: p.pkt, ts: t.pkts[p.pkt as usize].ts, data: i.data.to_vec() });
    }
    let mut out = vec![];
    for p in &s.pdus { for i in p.meta.iter().flat_map(|m| &m.inner) { if i.proto.is_none_or(|p| p.name() != "tls") { walk(i, p, t, &mut out); } } }
    out
}
/// HTTP messages with bodies de-chunked and decompressed.
pub fn http(t: &Tables, s: &Stream) -> Vec<Piece> {
    let names = ["http.request.line", "http.response.line", "http.request.method", "http.response.version", "http.file_data"];
    let _ = names;
    let mut out = vec![];
    for &i in &s.pkts {
        t.with(i, Mode::Full, |cx| {
            let dir = s.an_for(i).map_or(0, |a| a.dir);
            let mut d = vec![];
            for n in &cx.nodes {
                if n.field.name == "http" { if let Some(src) = cx.sources.get(n.src as usize) { let b = &src.1[n.off as usize..((n.off + n.len) as usize).min(src.1.len())]; let e = memchr::memmem::find(b, b"\r\n\r\n").map_or(b.len(), |e| e + 4); d.extend_from_slice(&b[..e]); } }
                if n.field.name == "http.file_data" { if let crate::field::Value::Y(b) = n.val { d.extend_from_slice(b); } else if let crate::field::Value::S(b) = n.val { d.extend_from_slice(b.as_bytes()); } }
            }
            if !d.is_empty() { out.push(Piece { dir, pkt: i, ts: t.pkts[i as usize].ts, data: d }); }
        });
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Show { Ascii, Utf8, Hex, CArray, Raw, Yaml }
pub fn render(p: &[Piece], show: Show) -> String {
    let mut s = String::new(); let mut off = [0usize; 2]; let mut n = [0usize; 2];
    if show == Show::Yaml { s += "packets:\n"; }
    for x in p {
        let k = x.dir as usize & 1;
        match show {
            Show::Ascii => s.extend(x.data.iter().map(|b| if (32..127).contains(b) || matches!(b, b'\n' | b'\r') { *b as char } else { '.' })),
            Show::Utf8 => { let t = String::from_utf8_lossy(&x.data); s.extend(t.chars().map(|c| if c.is_control() && !matches!(c, '\n' | '\r' | '\t') || c == '\u{fffd}' { '.' } else { c })); }
            Show::Raw => { if k == 1 { s.push('\t'); } s += &crate::field::hexstr(&x.data); s.push('\n'); }
            Show::Hex => for (i, c) in x.data.chunks(16).enumerate() {
                let hex = |c: &[u8]| c.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "); let asc = |c: &[u8]| c.iter().map(|b| if (32..127).contains(b) { *b as char } else { '.' }).collect::<String>();
                let (l, r) = c.split_at(c.len().min(8));
                let l = format!("{}{:08X}  {:<23}  {:<23}  {}{}{}\n", if k == 1 { "\t" } else { "" }, off[k] + i * 16, hex(l), hex(r), asc(l), if r.is_empty() { "" } else { " " }, asc(r));
                s += l.trim_end(); s.push('\n');
            },
            Show::CArray => { s += &format!("char peer{k}_{}[] = {{ /* Packet {} */\n", n[k], x.pkt + 1); for c in x.data.chunks(8) { s += &c.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", "); s += ",\n"; } s += "};\n"; }
            Show::Yaml => { s += &format!("  - packet: {}\n    peer: {k}\n    timestamp: {}.{:09}\n    data: !!binary |\n", x.pkt + 1, x.ts.div_euclid(1_000_000_000), x.ts.rem_euclid(1_000_000_000)); for c in x.data.chunks(57) { s += "      "; s += &base64(c); s.push('\n'); } }
        }
        off[k] += x.data.len(); n[k] += 1;
    }
    s
}
fn base64(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in d.chunks(3) { let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; for i in 0..4 { o.push(if i <= c.len() { T[(v >> (18 - 6 * i) & 63) as usize] as char } else { '=' }); } }
    o
}
