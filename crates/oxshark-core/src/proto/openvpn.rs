//! OpenVPN control and data channel headers (openvpn.net security overview, openvpn-rfc draft).
use super::tls::{Notes, Sub};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;
use std::collections::BTreeMap;

fields! {
    VPN = proto("openvpn", "OpenVPN Protocol", "OpenVPN");
    PLEN = uint("openvpn.plen", "Packet Length");
    TYPE = hex("openvpn.type", "Type", 2);
    OPCODE = hex("openvpn.opcode", "Opcode", 2).vals(OPS);
    KEYID = uint("openvpn.keyid", "Key ID");
    PEER = uint("openvpn.peerid", "Peer ID");
    SID = uint("openvpn.sessionid", "Session ID");
    HMAC = bytes("openvpn.hmac", "HMAC");
    REPLAY = uint("openvpn.pid", "Replay-Packet-ID");
    NTIME = time("openvpn.net_time", "Net Time");
    ALEN = uint("openvpn.mpidarraylength", "Message Packet-ID Array Length");
    ACKED = uint("openvpn.mpidarrayelement", "Message Packet-ID Array Element");
    RSID = uint("openvpn.rsessionid", "Remote Session ID");
    MPID = uint("openvpn.mpid", "Message Packet-ID");
    DATA = bytes("openvpn.data", "Data");
    WKC = bytes("openvpn.wkc", "Wrapped client key");
    WKC_LEN = uint("openvpn.wkc_len", "Wrapped client key length");
    SEGMENT = bytes("openvpn.fragment_bytes", "Fragment bytes");
    FRAGS = none("openvpn.fragments", "Message fragments");
    FRAG = framenum("openvpn.fragment", "Message fragment");
    FRAG_N = uint("openvpn.fragment.count", "Message fragment count");
    RE_IN = framenum("openvpn.reassembled.in", "Reassembled message in frame");
    RE_LEN = uint("openvpn.reassembled.length", "Reassembled message length");
}
const OPS: &[(u64, &str)] = &[(1, "P_CONTROL_HARD_RESET_CLIENT_V1"), (2, "P_CONTROL_HARD_RESET_SERVER_V1"), (3, "P_CONTROL_SOFT_RESET_V1"), (4, "P_CONTROL_V1"), (5, "P_ACK_V1"), (6, "P_DATA_V1"),
    (7, "P_CONTROL_HARD_RESET_CLIENT_V2"), (8, "P_CONTROL_HARD_RESET_SERVER_V2"), (9, "P_DATA_V2"), (10, "P_CONTROL_HARD_RESET_CLIENT_V3"), (11, "P_CONTROL_WKC_V1")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&VPN, vpn).on(&[On(Udp, 1194), On(Tcp, 1194)]).decoder(|| Box::<Dec>::default())] };

super::tls::notes! { M_AT M_SEG M_PART }

/// How a control packet is protected.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Wrap { Plain, /** tls-auth with this HMAC size. */ Auth(usize), /** tls-crypt: everything after the HMAC is encrypted. */ Crypt }
/// Offsets inside a control packet starting at the opcode byte.
struct Ctl { wrap: Wrap, acks: usize, n: usize, pay: usize }
fn ctl(d: &[u8]) -> Option<Ctl> {
    let op = *d.first()? >> 3;
    if d.len() < 10 { return None; }
    let u32_at = |o: usize| Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?));
    // Unix time as sent with a replay counter: 2001 to 2060.
    let stamp = |o: usize| u32_at(o).is_some_and(|c| c < 1 << 28) && u32_at(o + 4).is_some_and(|t| (0x3a00_0000..0xaa00_0000).contains(&t));
    let rest = |wrap: Wrap, acks: usize| {
        let n = *d.get(acks)? as usize;
        let pay = acks + 1 + 4 * n + if n > 0 { 8 } else { 0 } + if op == 5 { 0 } else { 4 };
        (n <= 8 && pay <= d.len()).then_some(Ctl { wrap, acks, n, pay })
    };
    if op >= 10 { return Some(Ctl { wrap: Wrap::Crypt, acks: 49, n: 0, pay: 49 }); }
    let bare = |c: &Ctl| op == 4 || c.pay == d.len();
    for h in [20, 32, 64] { if stamp(9 + h) { if let Some(c) = rest(Wrap::Auth(h), 17 + h).filter(bare) { return Some(c); } } }
    if let Some(c) = rest(Wrap::Plain, 9).filter(bare) { return Some(c); }
    if stamp(9) && d.len() >= 49 { return Some(Ctl { wrap: Wrap::Crypt, acks: 49, n: 0, pay: 49 }); }
    rest(Wrap::Plain, 9)
}

/// The TLS session of one key ID.
#[derive(Default)]
struct Key { sub: Option<Sub>, next: [Option<u32>; 2], wait: [BTreeMap<u32, Vec<u8>>; 2], parts: [Vec<(u32, u32)>; 2] }
#[derive(Default)]
struct Dec { keys: [Key; 8] }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let (at, n) = if cx.datagram { (0, d.len()) } else {
            if d.len() < 2 { return Frame::Need(2); }
            let n = u16::from_be_bytes([d[0], d[1]]) as usize;
            if n == 0 || d.get(2).is_some_and(|b| !(1..=11).contains(&(b >> 3))) { return Frame::Reject; }
            if d.len() < 2 + n { return Frame::Need(2 + n); }
            (2, 2 + n)
        };
        let p = &d[at..n];
        cx.meta.note(&M_AT, Val::U(at as u64));
        if let Some(b) = p.first() { self.control(b >> 3, b & 7, p, cx); }
        Frame::Pdu(n)
    }
}
impl Dec {
    fn control(&mut self, op: u8, id: u8, p: &[u8], cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        match op { 1 | 7 | 10 => self.keys = Default::default(), 3 if self.keys[id as usize].next[di].is_some() => self.keys[id as usize] = Key::default(), _ => {} }
        if op != 4 { return; }
        let Some(c) = ctl(p).filter(|c| c.wrap != Wrap::Crypt && c.pay < p.len()) else { return };
        let k = &mut self.keys[id as usize];
        let seq = u32::from_be_bytes([p[c.pay - 4], p[c.pay - 3], p[c.pay - 2], p[c.pay - 1]]);
        let next = *k.next[di].get_or_insert(seq);
        if seq < next || seq - next > 64 { return; }
        k.wait[di].insert(seq, p[c.pay..].to_vec());
        let sub = k.sub.get_or_insert_with(|| Sub::of("tls", "Reassembled OpenVPN"));
        let mut open = false;
        while let Some(d) = k.wait[di].remove(k.next[di].as_ref().unwrap_or(&0)) {
            k.next[di] = k.next[di].map(|n| n.wrapping_add(1));
            k.parts[di].push((cx.pkt, d.len() as u32));
            open = sub.feed(&d, None, cx);
        }
        if open { cx.meta.note(&M_SEG, Val::B(true)); }
        if cx.meta.inner.is_empty() { return; }
        let parts = std::mem::take(&mut k.parts[di]);
        if parts.len() > 1 { for (p, n) in parts { cx.meta.note(&M_PART, Val::Y([p.to_be_bytes(), n.to_be_bytes()].concat().into())); } }
    }
}

fn vpn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    let at = m.num(&M_AT).unwrap_or(0) as usize;
    let p = b.at(at);
    let v = p.u8(0)?;
    let op = (v >> 3) as u64;
    let l = cx.layer(&VPN, b, b.len());
    let name = OPCODE.lookup(op).unwrap_or("Unknown");
    append!(cx, l, ", Opcode: {name}, Key ID: {}", v & 7);
    info!(cx, "MessageType: {}", if OPCODE.lookup(op).is_some() { name } else { "Unknown Messagetype" });
    if at > 0 { cx.be(&PLEN, b, 0, 2)?; }
    cx.be(&TYPE, p, 0, 1)?;
    if cx.full() { let i = cx.nodes.len() - 1; label!(cx, i, "Type: {v:#04x} [opcode/key_id]"); }
    cx.open(); cx.bits(&OPCODE, p, 0, 1, 0xf8)?; cx.bits(&KEYID, p, 0, 1, 7)?; cx.close();
    let raw = |cx: &mut Cx<'a>, o: usize, n: usize| { text!(cx, p, o, n, "Data ({n} bytes)"); cx.open(); let r = cx.bytes(&DATA, p, o, n); cx.close(); r.map(|_| ()) };
    let replay = |cx: &mut Cx<'a>, o: usize| -> R { cx.be(&REPLAY, p, o, 4)?; let t = p.be32(o + 4)?; cx.add(&NTIME, p, o + 4, 4, Value::T(t as i64 * 1_000_000_000)); Ok(()) };
    if !(1..=11).contains(&op) || op == 6 || op == 9 {
        let mut o = 1;
        if op == 9 { cx.be(&PEER, p, 1, 3)?; o = 4; }
        return raw(cx, o, p.len() - o);
    }
    cx.be(&SID, p, 1, 8)?;
    let Some(c) = ctl(p.d) else { return raw(cx, 9, p.len().saturating_sub(9)) };
    match c.wrap {
        Wrap::Crypt => {
            replay(cx, 9)?;
            cx.bytes(&HMAC, p, 17, 32)?;
            let mut end = p.len();
            if end <= 49 { return Ok(()); }
            // A wrapped client key trails the packet and ends in its own length.
            let mut wkc = 0;
            if op >= 10 { wkc = p.be16(end - 2)? as usize; if wkc < 2 || wkc > end - 49 { wkc = 0; } end -= wkc; }
            raw(cx, 49, end - 49)?;
            if wkc > 0 { text!(cx, p, end, wkc, "Wrapped client key ({wkc} bytes)"); cx.open(); cx.bytes(&WKC, p, end, wkc - 2)?; cx.be(&WKC_LEN, p, end + wkc - 2, 2)?; cx.close(); }
            return Ok(());
        }
        Wrap::Auth(h) => { cx.bytes(&HMAC, p, 9, h)?; replay(cx, 9 + h)?; }
        Wrap::Plain => {}
    }
    cx.be(&ALEN, p, c.acks, 1)?;
    let mut o = c.acks + 1;
    if c.n > 0 {
        text!(cx, p, o, 4 * c.n, "Packet-ID Array"); cx.open();
        for i in 0..c.n { cx.be(&ACKED, p, o + 4 * i, 4)?; }
        cx.close();
        o += 4 * c.n;
        cx.be(&RSID, p, o, 8)?; o += 8;
    }
    if op == 5 { return Ok(()); }
    cx.be(&MPID, p, o, 4)?; o += 4;
    let n = p.len() - o;
    let parts: Vec<(u64, usize)> = m.0.iter().filter(|e| std::ptr::eq(e.0, &M_PART)).filter_map(|e| match &e.1 { Val::Y(y) => Some((u32::from_be_bytes(y[..4].try_into().ok()?) as u64 + 1, u32::from_be_bytes(y[4..8].try_into().ok()?) as usize)), _ => None }).collect();
    if n > 0 && (m.get(&M_SEG).is_some() || !parts.is_empty()) {
        if !parts.is_empty() { let k = cx.pkt as u64 + 1; cx.gen(&RE_IN, Value::U(k)); }
        cx.bytes(&SEGMENT, p, o, n)?;
        if cx.full() { let i = cx.nodes.len() - 1; label!(cx, i, "OpenVPN Message Segment data ({n} bytes)"); }
        if parts.is_empty() { info!(cx, "[OpenVPN Message segment of a reassembled PDU] "); }
    } else if n > 0 && cx.pdu.is_none_or(|p| p.meta.as_ref().is_none_or(|m| m.inner.is_empty())) { raw(cx, o, n)?; }
    if !parts.is_empty() {
        let total: usize = parts.iter().map(|p| p.1).sum();
        let k = cx.gen(&FRAGS, Value::None);
        label!(cx, k, "{} Message fragments ({total} bytes): {}", parts.len(), parts.iter().map(|p| format!("#{}({})", p.0, p.1)).collect::<Vec<_>>().join(", "));
        cx.open();
        let mut a = 0;
        for (f, n) in &parts { let k = cx.gen(&FRAG, Value::U(*f)); label!(cx, k, "Frame: {f}, payload: {a}-{} ({n} bytes)", (a + n).saturating_sub(1)); a += n; }
        cx.gen(&FRAG_N, Value::U(parts.len() as u64)); cx.gen(&RE_LEN, Value::U(total as u64));
        cx.close();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::unhex;
    #[test]
    fn layouts() {
        let w = |s: &str| ctl(&unhex(s).unwrap()).map(|c| (c.wrap, c.n, c.pay));
        assert_eq!(w("3811223344556677880000000000"), Some((Wrap::Plain, 0, 14)));
        assert_eq!(w("281122334455667788010000000099aabbccddeeff01"), Some((Wrap::Plain, 1, 22)));
        assert_eq!(w("38112233445566778931383f464d545b626871767f848d929ba3aaadb4000000016553f1010000000000"), Some((Wrap::Auth(20), 0, 42)));
        for n in 0..90 { for f in [0u8, 1, 255] { for op in 0..=255u8 { let mut d = vec![f; n]; if n > 0 { d[0] = op; } ctl(&d); } } }
    }
}
