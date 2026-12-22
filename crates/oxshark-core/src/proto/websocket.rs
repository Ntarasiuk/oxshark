//! WebSocket (RFC 6455) with permessage-deflate (RFC 7692).
use super::http::{kv, kv_s, kv_u, kv_y};
use super::media::text_lines;
use crate::dissect::*;
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use flate2::{Decompress, FlushDecompress};

const OPS: &[(u64, &str)] = &[(0, "Continuation"), (1, "Text"), (2, "Binary"), (8, "Connection Close"), (9, "Ping"), (10, "Pong")];
fields! {
    WS = proto("websocket", "WebSocket", "WebSocket");
    FIN = boolean("websocket.fin", "Fin").flag("True", "False");
    RSV = hex("websocket.rsv", "Reserved", 2);
    PMC = boolean("websocket.pmc", "Per-Message Compressed").flag("True", "False");
    OPCODE = uint("websocket.opcode", "Opcode").vals(OPS);
    MASK = boolean("websocket.mask", "Mask").flag("True", "False");
    LEN = uint("websocket.payload_length", "Payload length");
    LEN16 = uint("websocket.payload_length_ext_16", "Extended Payload length (16 bits)");
    LEN64 = uint("websocket.payload_length_ext_64", "Extended Payload length (64 bits)");
    KEY = bytes("websocket.masking_key", "Masking-Key");
    MASKED = bytes("websocket.masked_payload", "Masked payload");
    PAYLOAD = bytes("websocket.payload", "Payload");
    TEXT_ = string("websocket.payload.text", "Text");
    CLOSE = bytes("websocket.payload.close", "Close");
    CLOSE_CODE = uint("websocket.payload.close.status_code", "Status code").vals(&[(1000, "Normal Closure"), (1001, "Going Away"), (1002, "Protocol error"), (1003, "Unsupported Data"), (1005, "No Status Rcvd"), (1006, "Abnormal Closure"), (1007, "Invalid frame payload data"), (1008, "Policy Violation"), (1009, "Message Too Big"), (1010, "Mandatory Ext."), (1011, "Internal Error"), (1012, "Service Restart"), (1013, "Try Again Later"), (1014, "Bad Gateway"), (1015, "TLS handshake")]);
    CLOSE_WHY = string("websocket.payload.close.reason", "Reason");
    PING = bytes("websocket.payload.ping", "Ping");
    PONG = bytes("websocket.payload.pong", "Pong");
    UNKNOWN = bytes("websocket.payload.unknown", "Unknown");
    FRAGS = none("websocket.fragments", "Reassembled websocket Fragments");
    FRAG = framenum("websocket.fragment", "Websocket Fragment");
    FRAG_N = uint("websocket.fragment.count", "Fragment count");
    REASM_LEN = uint("websocket.reassembled.length", "Reassembled websocket Payload length");
    BAD_ZIP = none("websocket.decompression.failed.expert", "Decompression failed");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&WS, websocket).decoder(|| Box::new(Ws::default()))] };
/// WebSocket once permessage-deflate has been negotiated.
pub static DEFLATE: Dissector = Dissector::new(&WS, websocket).decoder(|| Box::new(Ws { pmc: true, ..Default::default() }));

/// (header length, payload length) once the header is complete.
fn header(d: &[u8]) -> Result<(usize, u64), usize> {
    if d.len() < 2 { return Err(2); }
    let ext = match d[1] & 0x7f { 126 => 2, 127 => 8, _ => 0 };
    let h = 2 + ext + if d[1] & 0x80 != 0 { 4 } else { 0 };
    if d.len() < h { return Err(h); }
    Ok((h, if ext == 0 { d[1] as u64 & 0x7f } else { d[2..2 + ext].iter().fold(0, |a, b| a << 8 | *b as u64) }))
}
fn unmask(d: &[u8], h: usize) -> Vec<u8> {
    let p = &d[h..];
    if d[1] & 0x80 == 0 { return p.to_vec(); }
    let k = &d[h - 4..h];
    p.iter().enumerate().map(|(i, c)| c ^ k[i & 3]).collect()
}

static K_OP: Field = none("", "");
static K_DATA: Field = none("", "");
static K_FRAGS: Field = none("", "");
static K_BAD: Field = none("", "");
static K_LEN: Field = none("", "");
static K_PMC: Field = none("", "");
/// Info text of the HTTP/2 frame carrying this message.
pub static K_OUTER: Field = none("", "");
const MAX_MSG: usize = 16 << 20;
#[derive(Default)]
struct Dir { op: u8, zip: bool, buf: Vec<u8>, frags: Vec<(u32, u32)>, inf: Option<Decompress>, dead: bool }
/// Joins fragmented messages and keeps each direction's compression window.
#[derive(Default)]
pub struct Ws { dirs: [Dir; 2], pub pmc: bool }
impl Dir {
    fn inflate(&mut self, d: &[u8]) -> Option<Vec<u8>> {
        if self.dead { return None; }
        let z = self.inf.get_or_insert_with(|| Decompress::new(false));
        let mut out = Vec::with_capacity((d.len() * 4).clamp(1024, 1 << 20));
        for src in [d, &[0, 0, 0xff, 0xff]] {
            let mut i = 0;
            loop {
                if out.len() == out.capacity() { if out.len() >= MAX_MSG { self.dead = true; return Some(out); } out.reserve(out.len()); }
                let (a, b) = (z.total_in(), z.total_out());
                let st = z.decompress_vec(&src[i..], &mut out, FlushDecompress::Sync);
                i += (z.total_in() - a) as usize;
                match st {
                    // A sender may end a message with a final block; the next one starts a new stream.
                    Ok(flate2::Status::StreamEnd) => { *z = Decompress::new(false); return Some(out); }
                    Ok(_) if i >= src.len() && out.len() < out.capacity() => break,
                    Ok(_) if z.total_in() == a && z.total_out() == b && out.len() < out.capacity() => break,
                    Ok(_) => {}
                    Err(_) => { self.dead = true; return None; }
                }
            }
        }
        Some(out)
    }
}
impl Decoder for Ws {
    fn frame(&mut self, data: &[u8], cx: &mut FrameCx) -> Frame {
        let (h, l) = match header(data) { Ok(x) => x, Err(n) => return Frame::Need(n) };
        if l > 1 << 30 { return Frame::Reject; }
        let n = h + l as usize;
        if data.len() < n { return Frame::Need(n); }
        let (fin, op, zip) = (data[0] & 0x80 != 0, data[0] & 15, data[0] & 0x40 != 0);
        self.pmc |= zip;
        if self.pmc { cx.meta.kv.push((&K_PMC, Val::B(true))); }
        if op >= 3 { return Frame::Pdu(n); }
        let d = &mut self.dirs[cx.dir as usize & 1];
        // A whole message inside a fragmented one is a violation; leave the outer one be.
        if fin && op != 0 && !zip { return Frame::Pdu(n); }
        if op != 0 { d.op = op; d.zip = zip; d.buf.clear(); d.frags.clear(); }
        if fin && d.frags.is_empty() && !d.zip { if op == 0 { cx.meta.kv.push((&K_OP, Val::U(d.op as u64))); } return Frame::Pdu(n); }
        if d.buf.len() + l as usize <= MAX_MSG { d.buf.extend(unmask(&data[..n], h)); }
        d.frags.push((cx.pkt, l as u32));
        if !fin { return Frame::Pdu(n); }
        let msg = std::mem::take(&mut d.buf); let frags = std::mem::take(&mut d.frags);
        cx.meta.kv.push((&K_OP, Val::U(d.op as u64)));
        if frags.len() > 1 { cx.meta.kv.extend([(&K_FRAGS, Val::Y(frags.iter().flat_map(|x| [x.0.to_be_bytes(), x.1.to_be_bytes()]).flatten().collect())), (&K_LEN, Val::U(msg.len() as u64))]); }
        if d.zip { match d.inflate(&msg) { Some(v) => cx.meta.kv.push((&K_DATA, Val::Y(v.into()))), None => cx.meta.kv.push((&K_BAD, Val::B(true))) } }
        else { cx.meta.kv.push((&K_DATA, Val::Y(msg.into()))); }
        Frame::Pdu(n)
    }
}

fn websocket<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (b0, b1) = (b.u8(0)?, b.u8(1)?);
    let (h, len) = header(b.d).map_err(|_| Short)?;
    let (fin, op, masked) = (b0 & 0x80 != 0, (b0 & 15) as u64, b1 & 0x80 != 0);
    let (old, outer) = (cx.protocol, kv_s(cx, &K_OUTER));
    cx.layer(&WS, b, b.len());
    if outer.is_some() { cx.protocol = old; }
    info!(cx, "{}{}WebSocket {}{} {}", outer.unwrap_or(""), if outer.is_some() { ", " } else { "" }, OPCODE.lookup(op).unwrap_or("Unknown Opcode"), if fin { " [FIN]" } else { "[FRAGMENT] " }, if masked { "[MASKED]" } else { "" });
    cx.bits(&FIN, b, 0, 1, 0x80)?; cx.bits(&RSV, b, 0, 1, 0x70)?;
    if kv(cx, &K_PMC).is_some() { cx.bits(&PMC, b, 0, 1, 0x40)?; }
    cx.bits(&OPCODE, b, 0, 1, 15)?; cx.bits(&MASK, b, 1, 1, 0x80)?; cx.bits(&LEN, b, 1, 1, 0x7f)?;
    match b1 & 0x7f { 126 => { cx.be(&LEN16, b, 2, 2)?; } 127 => { cx.be(&LEN64, b, 2, 8)?; } _ => {} }
    if masked { cx.bytes(&KEY, b, h - 4, 4)?; }
    let p = b.sub(h, usize::try_from(len).unwrap_or(usize::MAX));
    if p.is_empty() && kv(cx, &K_DATA).is_none() { return Ok(()); }
    let mut d = p;
    if masked {
        let n = cx.add(&MASKED, p, 0, p.len(), Value::Y(p.d)); label!(cx, n, "Masked payload");
        let v = unmask(b.sub(0, h + p.len()).d, h); d = cx.source_vec("Unmasked data", &v);
    }
    let n = cx.add(&PAYLOAD, d, 0, d.len(), Value::Y(d.d)); label!(cx, n, "Payload");
    if op < 8 && !fin { return Ok(()); }
    if let Some(v) = kv_y(cx, &K_DATA) { d = cx.source(if kv(cx, &K_FRAGS).is_some() { "Reassembled websocket message" } else { "Decompressed payload" }, v); }
    cx.open();
    let what = if op == 0 { kv_u(cx, &K_OP).unwrap_or(0) } else { op };
    match what {
        1 => { let s = cx.utf8(d.d); cx.add(&TEXT_, d, 0, d.len(), Value::S(s)); }
        2 => {}
        8 => {
            cx.add(&CLOSE, d, 0, d.len(), Value::Y(d.d)); cx.open();
            if d.len() >= 2 { cx.be(&CLOSE_CODE, d, 0, 2)?; if d.len() > 2 { cx.str(&CLOSE_WHY, d, 2, d.len() - 2)?; } }
            cx.close();
        }
        9 => { cx.add(&PING, d, 0, d.len(), Value::Y(d.d)); }
        10 => { cx.add(&PONG, d, 0, d.len(), Value::Y(d.d)); }
        _ => { cx.add(&UNKNOWN, d, 0, d.len(), Value::Y(d.d)); }
    }
    cx.close();
    if let Some(f) = kv_y(cx, &K_FRAGS) {
        let n = cx.gen(&FRAGS, Value::None); label!(cx, n, "{} Reassembled websocket Fragments", f.len() / 8);
        cx.open();
        for c in f.chunks_exact(8) { let (k, l) = (u32::from_be_bytes([c[0], c[1], c[2], c[3]]), u32::from_be_bytes([c[4], c[5], c[6], c[7]])); let n = cx.gen(&FRAG, Value::U(k as u64 + 1)); label!(cx, n, "Frame: {}, payload: {l} bytes", k + 1); }
        cx.gen(&FRAG_N, Value::U(f.len() as u64 / 8)); if let Some(l) = kv_u(cx, &K_LEN) { cx.gen(&REASM_LEN, Value::U(l)); }
        cx.close();
    }
    if kv(cx, &K_BAD).is_some() { cx.add(&BAD_ZIP, d, 0, 0, Value::None); cx.data(d); return Ok(()); }
    match what { 1 => text_lines(cx, d, ""), 2 => cx.data(d), _ => {} }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{stream::Meta, tls_keys::KeyLog};
    fn run(w: &mut Ws, d: &[u8]) -> (Frame, Option<Vec<u8>>) {
        let k = KeyLog::default();
        let mut cx = FrameCx { dir: 0, pkt: 0, ts: 0, datagram: false, ports: (1, 80), keys: &k, meta: Meta::default(), switch: None };
        let f = w.frame(d, &mut cx);
        (f, cx.meta.kv.into_iter().find_map(|x| match x { (k, Val::Y(v)) if std::ptr::eq(k, &K_DATA) => Some(v.into_vec()), _ => None }))
    }
    // Examples from RFC 6455 section 5.7 and RFC 7692 section 7.2.3.
    #[test] fn fragments_and_mask() {
        let mut w = Ws::default();
        assert_eq!(unmask(&[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58], 6), b"Hello");
        assert_eq!(run(&mut w, &[0x01, 0x03, 0x48, 0x65, 0x6c]), (Frame::Pdu(5), None));
        assert_eq!(run(&mut w, &[0x89, 0x00]).0, Frame::Pdu(2));
        assert_eq!(run(&mut w, &[0x80, 0x02, 0x6c, 0x6f]), (Frame::Pdu(4), Some(b"Hello".to_vec())));
        assert_eq!(run(&mut w, &[0x82, 0x7e, 0x01]).0, Frame::Need(4));
        assert_eq!(run(&mut w, &[0x82, 0x7e, 0x01, 0x00]).0, Frame::Need(260));
    }
    #[test] fn deflate_with_context() {
        let mut w = Ws::default();
        assert_eq!(run(&mut w, &[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]).1.unwrap(), b"Hello");
        assert_eq!(run(&mut w, &[0xc1, 0x05, 0xf2, 0x00, 0x11, 0x00, 0x00]).1.unwrap(), b"Hello");
    }
}
