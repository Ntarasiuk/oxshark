//! WireGuard message headers (wireguard.com/protocol).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;

fields! {
    WG = proto("wg", "WireGuard Protocol", "WireGuard");
    TYPE = uint("wg.type", "Type").vals(TYPES);
    RSVD = bytes("wg.reserved", "Reserved");
    SENDER = hex("wg.sender", "Sender", 8);
    RECEIVER = hex("wg.receiver", "Receiver", 8);
    EPHEMERAL = string("wg.ephemeral", "Ephemeral");
    STATIC = none("wg.encrypted_static", "Encrypted Static");
    STAMP = none("wg.encrypted_timestamp", "Encrypted Timestamp");
    EMPTY = none("wg.encrypted_empty", "Encrypted Empty");
    MAC1 = bytes("wg.mac1", "mac1");
    MAC2 = bytes("wg.mac2", "mac2");
    NONCE = bytes("wg.nonce", "Nonce");
    COOKIE = bytes("wg.encrypted_cookie", "Encrypted Cookie");
    COUNTER = uint("wg.counter", "Counter");
    PACKET = none("wg.encrypted_packet", "Encrypted Packet");
    RESP_IN = framenum("wg.response_in", "Response in Frame");
    RESP_TO = framenum("wg.response_to", "Response to Frame");
}
const TYPES: &[(u64, &str)] = &[(1, "Handshake Initiation"), (2, "Handshake Response"), (3, "Cookie Reply"), (4, "Transport Data")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&WG, wg).on(&[On(Udp, 51820), HeurUdp]).heur(is_wg).decoder(|| Box::<Dec>::default())] };

/// Each type has one exact size; reserved bytes are only trusted to be zero by the heuristic.
fn size_ok(t: u8, n: usize) -> bool { match t { 1 => n == 148, 2 => n == 92, 3 => n == 64, 4 => n >= 32, _ => false } }
fn is_wg(d: &[u8]) -> bool { d.len() >= 32 && size_ok(d[0], d.len()) && d[1..4] == [0; 3] }

/// Pairs handshake messages by the initiator's index.
#[derive(Default)]
struct Dec { init: Vec<(u32, u32)> }
super::tls::notes! { M_SEEN }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.is_empty() || !size_ok(d[0], d.len()) { return Frame::Reject; }
        let id = |o: usize| u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
        cx.meta.note(&M_SEEN, Val::B(true));
        match d[0] {
            1 => { if self.init.len() >= 256 { self.init.remove(0); } self.init.push((id(4), cx.pkt)); }
            2 | 3 => { let r = id(if d[0] == 2 { 8 } else { 4 }); if let Some(p) = self.init.iter().rev().find(|x| x.0 == r) { cx.meta.note(&RESP_TO, Val::U(p.1 as u64 + 1)); } }
            _ => {}
        }
        Frame::Pdu(d.len())
    }
}
fn base64(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 { s.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }); }
    }
    s
}
fn wg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?;
    if !size_ok(t, b.len()) { cx.data(b); return Ok(()); }
    let notes = super::tls::Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    cx.layer(&WG, b, b.len());
    cx.be(&TYPE, b, 0, 1)?;
    cx.bytes(&RSVD, b, 1, 3)?;
    let name = TYPE.lookup(t as u64).unwrap_or("");
    let key = |cx: &mut Cx<'a>, o: usize| -> R { let k = base64(b.bytes(o, 32)?); cx.add_str(&EPHEMERAL, b, o, 32, &k); Ok(()) };
    match t {
        1 => {
            let s = cx.le(&SENDER, b, 4, 4)?;
            info!(cx, "{name}, sender=0x{s:08X}");
            key(cx, 8)?;
            cx.add(&STATIC, b, 40, 48, Value::None);
            cx.add(&STAMP, b, 88, 28, Value::None);
            cx.bytes(&MAC1, b, 116, 16)?; cx.bytes(&MAC2, b, 132, 16)?;
            // The answer lies ahead in the conversation.
            if let Some(s) = cx.stream {
                let i = s.pdus.partition_point(|p| p.pkt <= cx.pkt);
                let me = cx.pkt as u64 + 1;
                if let Some(p) = s.pdus[i..].iter().find(|p| super::tls::Notes::of(p.meta.as_deref()).num(&RESP_TO) == Some(me)) { cx.gen(&RESP_IN, Value::U(p.pkt as u64 + 1)); }
            }
        }
        2 => {
            let (s, r) = (cx.le(&SENDER, b, 4, 4)?, cx.le(&RECEIVER, b, 8, 4)?);
            info!(cx, "{name}, sender=0x{s:08X}, receiver=0x{r:08X}");
            key(cx, 12)?;
            cx.add(&EMPTY, b, 44, 16, Value::None);
            cx.bytes(&MAC1, b, 60, 16)?; cx.bytes(&MAC2, b, 76, 16)?;
        }
        3 => {
            let r = cx.le(&RECEIVER, b, 4, 4)?;
            info!(cx, "{name}, receiver=0x{r:08X}");
            cx.bytes(&NONCE, b, 8, 24)?; cx.bytes(&COOKIE, b, 32, 32)?;
        }
        _ => {
            let (r, c) = (cx.le(&RECEIVER, b, 4, 4)?, cx.le(&COUNTER, b, 8, 8)?);
            cx.add(&PACKET, b, 16, b.len() - 16, Value::None);
            let n = b.len() - 32;
            if n == 0 { info!(cx, "Keepalive, receiver=0x{r:08X}, counter={c}"); cx.expert(Sev::Chat, "Sequence", "This is a Keepalive message"); }
            else { info!(cx, "{name}, receiver=0x{r:08X}, counter={c}, datalen={n}"); }
        }
    }
    if let Some(p) = notes.num(&RESP_TO) { cx.gen(&RESP_TO, Value::U(p)); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_rfc4648() {
        for (a, b) in [("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] { assert_eq!(base64(a.as_bytes()), b); }
    }
    #[test]
    fn sizes() { assert!(is_wg(&[&[2, 0, 0, 0][..], &[7; 88]].concat())); assert!(!is_wg(&[1; 148])); assert!(!is_wg(&[4, 0])); }
}
