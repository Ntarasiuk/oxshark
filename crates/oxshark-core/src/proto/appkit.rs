//! Helpers shared by the application-protocol dissectors: request/response matching, line reading, durations.
use crate::dissect::*;
use crate::field::{Field, Value};
use crate::stream::{Frame, FrameCx, Val};
use hashbrown::HashMap;

/// One outstanding (or answered) request.
#[derive(Clone, Copy)]
pub struct Req { pub pkt: u32, pub ts: i64, pub resp: Option<u32> }
/// Pairs requests with responses by transaction key.
#[derive(Default)]
pub struct Matcher { pub map: HashMap<u64, Req> }
impl Matcher {
    /// Records a request; returns the original when this is a repeat of an unanswered one.
    pub fn request(&mut self, key: u64, cx: &FrameCx) -> Option<Req> {
        if let Some(r) = self.map.get(&key) { if r.resp.is_none() { return Some(*r); } }
        if self.map.len() > 1 << 16 { self.map.clear(); }
        self.map.insert(key, Req { pkt: cx.pkt, ts: cx.ts, resp: None });
        None
    }
    /// Records a response; attaches `to` (request frame) and `time` to it. Returns the request as it was before.
    pub fn response(&mut self, key: u64, cx: &mut FrameCx, to: &'static Field, time: Option<&'static Field>) -> Option<Req> {
        let r = self.map.get_mut(&key)?;
        let old = *r;
        r.resp.get_or_insert(cx.pkt);
        cx.meta.kv.push((to, Val::U(old.pkt as u64 + 1)));
        if let Some(t) = time { cx.meta.kv.push((t, Val::D(cx.ts - old.ts))); }
        cx.meta.headers.push(("key".into(), key.to_string().into()));
        Some(old)
    }
}
impl<'a> Cx<'a> {
    /// Frame number of the response to request `key` in this packet, found through the response's `to` field.
    pub fn response_frame(&self, key: u64, to: &'static Field) -> Option<u32> {
        let s = self.stream?;
        let k = s.pdus.partition_point(|p| p.pkt < self.pkt);
        let me = Some(self.pkt as u64 + 1);
        s.pdus[k..].iter().take(4096).find(|p| p.meta.as_ref().is_some_and(|m| {
            m.kv.iter().any(|(f, v)| std::ptr::eq(*f, to) && matches!(v, Val::U(x) if Some(*x) == me)) && m.headers.iter().any(|h| &*h.0 == "key" && h.1.parse() == Ok(key))
        })).map(|p| p.pkt + 1)
    }
    /// Adds the generated "response in" field if the response was captured.
    pub fn link_response(&mut self, key: u64, to: &'static Field, resp_in: &'static Field) {
        if self.mode == Mode::Columns { return; }
        if let Some(f) = self.response_frame(key, to) { self.gen(resp_in, Value::U(f as u64)); }
    }
    pub fn meta_u64(&self, f: &'static Field) -> Option<u64> {
        self.pdu?.meta.as_ref()?.kv.iter().find_map(|(k, v)| match v { Val::U(x) if std::ptr::eq(*k, f) => Some(*x), _ => None })
    }
    /// Runs `f` for a packet quoted inside another one, leaving the columns and addresses as they were.
    pub fn quoted(&mut self, f: impl FnOnce(&mut Self)) {
        let save = (self.src, self.dst, self.protocol, self.info.clone(), self.sport, self.dport, self.nflow);
        let (d, s, p) = (self.depth, self.stream.take(), self.pdu.take());
        f(self);
        (self.src, self.dst, self.protocol, self.info, self.sport, self.dport, self.nflow) = save;
        (self.depth, self.stream, self.pdu) = (d, s, p);
    }
    pub fn over(&self, names: &[&str]) -> bool { self.layers.last().is_some_and(|l| names.contains(&l.name)) }
}

/// "3 days, 11 hours, 20 minutes"
pub fn span(s: u64) -> String {
    if s == 0 { return "0 seconds".into(); }
    let mut v = vec![];
    for (n, u) in [(s / 86400, "day"), (s / 3600 % 24, "hour"), (s / 60 % 60, "minute"), (s % 60, "second")] {
        if n > 0 { v.push(format!("{n} {u}{}", if n == 1 { "" } else { "s" })); }
    }
    v.join(", ")
}
/// Line at `o`: (text length without the line ending, length with it). An unterminated tail counts as a line.
pub fn line(d: &[u8], o: usize) -> (usize, usize) {
    let r = &d[o.min(d.len())..];
    match memchr::memchr(b'\n', r) {
        Some(i) => (if i > 0 && r[i - 1] == b'\r' { i - 1 } else { i }, i + 1),
        None => (if r.last() == Some(&b'\r') { r.len() - 1 } else { r.len() }, r.len()),
    }
}
/// TCP framing for line-oriented protocols: everything up to the last newline is one message.
pub fn frame_lines(d: &[u8]) -> Frame {
    match memchr::memrchr(b'\n', d) { Some(i) => Frame::Pdu(i + 1), None if d.len() > 65536 => Frame::Pdu(d.len()), None => Frame::Need(0) }
}
/// Share of printable ASCII is total (CR, LF and TAB allowed).
pub fn is_text(d: &[u8]) -> bool { !d.is_empty() && d.iter().take(256).all(|c| matches!(c, 0x20..=0x7e | b'\r' | b'\n' | b'\t')) }
pub fn starts_ci(d: &[u8], p: &str) -> bool { d.len() >= p.len() && d[..p.len()].eq_ignore_ascii_case(p.as_bytes()) }
/// IANA protocol numbers that turn up inside application protocols.
pub fn ip_proto(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "IPv6 Hop-by-Hop Option", 1 => "ICMP", 2 => "IGMP", 4 => "IPIP", 6 => "TCP", 17 => "UDP", 41 => "IPv6", 47 => "Generic Routing Encapsulation", 50 => "Encap Security Payload", 51 => "Authentication Header", 58 => "ICMPv6", 89 => "OSPF IGP", 132 => "SCTP", _ => return None })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn spans() { assert_eq!(span(300000), "3 days, 11 hours, 20 minutes"); assert_eq!(span(3600), "1 hour"); assert_eq!(span(0), "0 seconds"); }
    #[test] fn lines() { assert_eq!(line(b"ab\r\ncd", 0), (2, 4)); assert_eq!(line(b"ab\r\ncd", 4), (2, 2)); assert_eq!(line(b"", 9), (0, 0)); }
}
