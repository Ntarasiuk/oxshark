//! DTLS 1.0-1.3 with passive decryption from logged secrets (RFC 6347, RFC 9146, RFC 9147).
use super::crypt::{hp_mask, Enc, New, Old};
use super::tls::{alert, concat, heartbeat, Notes, Sess, CONTENT, LEVELS};
use super::tls_hs::{self as hs, Ctx, Hf};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;

fields! {
    DTLS = proto("dtls", "Datagram Transport Layer Security", "DTLS");
    REC = none("dtls.record", "Record Layer");
    CTYPE = uint("dtls.record.content_type", "Content Type").vals(CONTENT);
    SPECIAL = uint("dtls.record.special_type", "Special Type").vals(CONTENT);
    RVER = hex("dtls.record.version", "Version", 4).vals_fn(hs::version);
    EPOCH = uint("dtls.record.epoch", "Epoch");
    RSEQ = uint("dtls.record.sequence_number", "Sequence Number");
    SUFFIX = uint("dtls.record.sequence_suffix", "Sequence Number suffix");
    SUFFIX_DEC = uint("dtls.record.sequence_suffix_dec", "Sequence Number suffix (decrypted)");
    CID = bytes("dtls.record.connection_id", "Connection ID");
    RLEN = uint("dtls.record.length", "Length");
    UNI = hex("dtls.unified_header.bitmask", "Unified header bitmask", 2);
    U_FIXED = hex("dtls.unified_header.fixed", "Fixed bits", 2);
    U_CID = boolean("dtls.unified_header.cid_present", "CID field").flag("Present", "Not Present");
    U_SEQ = boolean("dtls.unified_header.seq_size", "Sequence number size").flag("16 bits", "8 bits");
    U_LEN = boolean("dtls.unified_header.length", "Length field").flag("Present", "Not Present");
    U_EPOCH = uint("dtls.unified_header.epoch_bits", "Epoch lowest-order bits");
    APP = bytes("dtls.app_data", "Encrypted Application Data");
    APP_PROTO = string("dtls.app_data_proto", "Application Data Protocol");
    ENC = bytes("dtls.enc_content", "Encrypted Record Content");
    CCS = none("dtls.change_cipher_spec", "Change Cipher Spec Message");
    ALERT = none("dtls.alert_message", "Alert Message");
    LEVEL = uint("dtls.alert_message.level", "Level").vals(LEVELS);
    DESC = uint("dtls.alert_message.desc", "Description").vals(super::tls_tables::ALERTS);
    HB = none("dtls.heartbeat_message", "Heartbeat Message");
    HB_TYPE = uint("dtls.heartbeat_message.type", "Type").vals(&[(1, "Request"), (2, "Response")]);
    HB_LEN = uint("dtls.heartbeat_message.payload_length", "Payload Length");
    HB_PAY = bytes("dtls.heartbeat_message.payload", "Payload");
    HB_PAD = bytes("dtls.heartbeat_message.padding", "Padding and HMAC");
    ACK = none("dtls.ack_message", "Acknowledgement Message");
    ACK_LEN = uint("dtls.ack.record_numbers_length", "Record Numbers Length");
    ACK_NUMS = none("dtls.ack.record_numbers", "Record Numbers");
    FRAGS = none("dtls.fragments", "Message fragments");
    FRAG = framenum("dtls.fragment", "Message fragment");
    FRAG_OVER = boolean("dtls.fragment.overlap", "Message fragment overlap");
    FRAG_N = uint("dtls.fragment.count", "Message fragment count");
    RE_LEN = uint("dtls.reassembled.length", "Reassembled DTLS length");
}
const HF: Hf = Hf(&hs::DTLS);
const P: &str = "dtls13";

pub static MODULE: Module = Module { fields: &ALL, dissectors: &[Dissector::new(&DTLS, dtls).on(&[On(Udp, 5684), HeurUdp]).heur(is_dtls).decoder(|| Box::<Dec>::default())] };
static ALL: [&Field; FIELDS.len() + hs::DTLS_REFS.len()] = concat(FIELDS, &hs::DTLS_REFS);

fn known(v: u16) -> bool { matches!(v, 0xfeff | 0xfefd | 0xfefc | 0x0100) }
/// Whether the datagram starts with a complete classic record.
pub fn is_dtls(d: &[u8]) -> bool {
    let mut o = 0;
    while o < d.len() { match hdr(&d[o..], 0) { Some(h) if !h.uni || o > 0 => o += h.end, _ => return false } }
    o > 0
}
/// Length of the connection ID of a type 25 record, preferring `cl` and else what makes the records add up.
fn cid_len(d: &[u8], cl: usize) -> Option<usize> {
    let fits = |k: usize, strict: bool| {
        let n = 13 + k + u16::from_be_bytes([*d.get(11 + k)?, *d.get(12 + k)?]) as usize;
        (n <= d.len() && (!strict || d.get(n..n + 3).map_or(n == d.len(), |r| r == &d[..3]))).then_some(k)
    };
    if cl > 0 { if let Some(k) = fits(cl, false) { return Some(k); } }
    (0..=32).find_map(|k| fits(k, true))
}

/// One record's framing. `cl` is the connection ID length in this direction.
#[derive(Clone, Copy)]
struct Hdr { typ: u8, uni: bool, ver: u16, epoch: u16, seq: u64, cid: (usize, usize), len_at: Option<usize>, body: usize, end: usize }
fn hdr(d: &[u8], cl: usize) -> Option<Hdr> {
    let n16 = |o: usize| Some(u16::from_be_bytes([*d.get(o)?, *d.get(o + 1)?]));
    let t = *d.first()?;
    if t >> 5 == 1 {
        let cid = (1, if t & 16 != 0 { cl } else { 0 });
        let o = 1 + cid.1;
        let (seq, mut o) = if t & 8 != 0 { (n16(o)? as u64, o + 2) } else { (*d.get(o)? as u64, o + 1) };
        let len_at = (t & 4 != 0).then_some(o);
        let end = match len_at { Some(at) => { o += 2; o + n16(at)? as usize } None => d.len() };
        return (end <= d.len() && o < end).then_some(Hdr { typ: 23, uni: true, ver: 0xfefd, epoch: (t & 3) as u16, seq, cid, len_at, body: o, end });
    }
    if !(20..=26).contains(&t) || !known(n16(1)?) { return None; }
    let cid = (11, if t == 25 { cid_len(d, cl)? } else { 0 });
    let at = 11 + cid.1;
    let end = at + 2 + n16(at)? as usize;
    (end <= d.len()).then_some(Hdr { typ: t, uni: false, ver: n16(1)?, epoch: n16(3)?, seq: (n16(5)? as u64) << 32 | (n16(7)? as u64) << 16 | n16(9)? as u64, cid, len_at: Some(at), body: at + 2, end })
}

super::tls::notes! { M_REC M_VER M_NEG M_SUITE M_PLAIN M_TYPE M_ENC M_SUFFIX M_CIDLEN M_HOFF M_FRAG M_MSG M_APP }

/// A handshake message being joined: pieces as (packet, offset, length).
struct Join { seq: u16, typ: u8, buf: Vec<u8>, have: Vec<bool>, parts: Vec<(u32, u32, u32)> }
struct Epoch { n: u64, key: New, sn: Vec<u8>, next: u64 }
impl Epoch {
    fn new(n: u64, key: New) -> Epoch { let sn = key.hash.expand_label(&key.secret, key.prefix, "sn", key.klen); Epoch { n, key, sn, next: 0 } }
}
#[derive(Default)]
struct Side { old: Vec<(u16, Old)>, new: Vec<Epoch>, join: Vec<Join>, cid: usize }
#[derive(Default)]
struct Dec { s: Sess, side: [Side; 2], label: u16, seen: bool }

impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let di = cx.dir as usize & 1;
        let mut o = 0;
        while o < d.len() {
            // A unified header means something only inside a known connection.
            if o == 0 && !self.seen && d[0] >> 5 == 1 { return Frame::Reject; }
            let Some(h) = hdr(&d[o..], self.side[di].cid) else { break };
            self.seen = true;
            if h.typ == 25 && self.label == 0 { self.label = h.ver; }
            cx.meta.note(&M_REC, Val::U(o as u64));
            cx.meta.note(&M_CIDLEN, Val::U(self.side[di].cid as u64));
            self.record(&h, &d[o..o + h.end], cx);
            o += h.end;
        }
        if o == 0 { return Frame::Reject; }
        // Trailing bytes take the label of the connection.
        if o < d.len() { cx.meta.note(&M_REC, Val::U(o as u64)); cx.meta.note(&M_VER, Val::U(self.label as u64)); }
        Frame::Pdu(d.len())
    }
}
impl Dec {
    fn record(&mut self, h: &Hdr, r: &[u8], cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let (hd, d) = r.split_at(h.body);
        let mut typ = h.typ;
        let mut plain = None;
        let clear = !h.uni && h.epoch == 0 && typ != 25 && typ != 23;
        if h.uni {
            if let Some((t, p, sfx)) = self.open13(h, hd, d, di) { typ = t; plain = Some(p); cx.meta.note(&M_SUFFIX, Val::U(sfx)); }
        } else if !clear {
            let seq = (h.epoch as u64) << 48 | h.seq;
            if let Some((_, k)) = self.side[di].old.iter_mut().find(|k| k.0 == h.epoch) {
                plain = if typ == 25 {
                    // RFC 9146 section 5: the real type trails the plaintext.
                    let cid = &hd[h.cid.0..h.cid.0 + h.cid.1];
                    let pre = [&[0xff; 8][..], &[25, h.cid.1 as u8, 25], &hd[1..11], cid].concat();
                    k.open_with(seq, &pre, d).and_then(|mut v| { while v.last() == Some(&0) { v.pop(); } typ = v.pop()?; Some(v) })
                } else { k.open(seq, typ, h.ver, d) };
            } else if let Some(s) = self.s.suite().filter(|s| s.enc == Enc::Null && s.usable() && typ != 25) {
                // Nothing is hidden by a NULL cipher, only a MAC follows.
                plain = d.len().checked_sub(s.mac.len()).map(|n| d[..n].to_vec());
            }
        }
        if typ != h.typ || h.uni { if plain.is_some() { cx.meta.note(&M_TYPE, Val::U(typ as u64)); } }
        if plain.is_none() && !clear { cx.meta.note(&M_ENC, Val::B(true)); }
        let ok = plain.is_some() || clear;
        let body = plain.as_deref().unwrap_or(d);
        match typ {
            22 if ok => self.handshake(body, h, cx),
            23 if ok => {
                let proto = inner(self.s.alpn.as_deref(), cx.ports, body);
                cx.meta.inner.push(Inner { proto, name: "Decrypted DTLS", pdu: Pdu { pkt: cx.pkt, off: 0, len: body.len() as u32, segs: None, meta: None, dir: cx.dir, proto }, data: body.into() });
                if let Some(p) = proto { cx.meta.note(&M_APP, Val::S(p.proto.label.into())); }
            }
            _ => {}
        }
        if typ == 23 && !ok { if let Some(p) = by_port(self.s.alpn.as_deref(), cx.ports) { cx.meta.note(&M_APP, Val::S(p.proto.label.into())); } }
        cx.meta.note(&M_VER, Val::U(self.label as u64));
        cx.meta.note(&M_NEG, Val::U(self.s.ver as u64)); cx.meta.note(&M_SUITE, Val::U(self.s.suite as u64));
        if let (Some(p), true) = (plain, typ != 23) { cx.meta.note(&M_PLAIN, Val::Y(p.into())); }
    }
    /// Opens a DTLS 1.3 record; returns type, plaintext and the unmasked sequence suffix.
    fn open13(&mut self, h: &Hdr, hd: &[u8], d: &[u8], di: usize) -> Option<(u8, Vec<u8>, u64)> {
        let sample: [u8; 16] = d.get(..16)?.try_into().ok()?;
        let side = &mut self.side[di];
        let wide = hd[0] & 8 != 0;
        let at = h.cid.0 + h.cid.1;
        let attempt = |e: &mut Epoch| {
            let m = hp_mask(e.key.enc, &e.sn, &sample);
            let mut aad = hd.to_vec();
            aad[at] ^= m[0];
            if wide { aad[at + 1] ^= m[1]; }
            let (sfx, win) = if wide { (u16::from_be_bytes([aad[at], aad[at + 1]]) as u64, 1u64 << 16) } else { (aad[at] as u64, 1 << 8) };
            // The number closest to the next expected one (RFC 9147 section 4.2.2).
            let mut seq = e.next & !(win - 1) | sfx;
            if seq + win / 2 < e.next { seq += win; } else if seq > e.next + win / 2 && seq >= win { seq -= win; }
            let (t, p) = e.key.open(seq, &aad, d)?;
            e.next = e.next.max(seq + 1);
            Some((t, p, sfx))
        };

        for e in side.new.iter_mut().rev().filter(|e| e.n & 3 == h.epoch as u64) { if let Some(r) = attempt(e) { return Some(r); } }
        // The peer may have moved on to updated keys.
        let last = side.new.last().filter(|e| e.n >= 3)?;
        if (last.n + 1) & 3 != h.epoch as u64 { return None; }
        let mut e = Epoch::new(last.n + 1, last.key.next()?);
        let r = attempt(&mut e)?;
        side.new.push(e);
        if side.new.len() > 8 { side.new.remove(0); }
        Some(r)
    }
    fn handshake(&mut self, d: &[u8], h: &Hdr, cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let mut o = 0;
        while let Some((t, len, seq, fo, fl)) = msg(&d[o..]) {
            let b = &d[o + 12..o + 12 + fl];
            if fl == len { self.message(t, b, h.epoch, h.ver, cx); }
            else if let Some(j) = self.join(di, cx.pkt, t, len, seq, fo, b) {
                cx.meta.note(&M_HOFF, Val::U(o as u64));
                for (p, a, n) in &j.parts { cx.meta.note(&M_FRAG, Val::Y([p.to_be_bytes(), a.to_be_bytes(), n.to_be_bytes()].concat().into())); }
                cx.meta.note(&M_MSG, Val::Y(j.buf.clone().into()));
                self.message(t, &j.buf, h.epoch, h.ver, cx);
            }
            o += 12 + fl;
        }
    }
    fn join(&mut self, di: usize, pkt: u32, typ: u8, len: usize, seq: u16, off: usize, b: &[u8]) -> Option<Join> {
        let v = &mut self.side[di].join;
        let i = match v.iter().position(|j| j.seq == seq && j.typ == typ && j.buf.len() == len) {
            Some(i) => i,
            None => {
                if v.len() >= 16 { v.remove(0); }
                // Real messages stay far below this; a forged length must not cost memory.
                if len > 1 << 18 { return None; }
                v.push(Join { seq, typ, buf: vec![0; len], have: vec![false; len], parts: vec![] }); v.len() - 1
            }
        };
        let j = &mut v[i];
        j.buf.get_mut(off..off + b.len())?.copy_from_slice(b);
        j.have[off..off + b.len()].fill(true);
        j.parts.push((pkt, off as u32, b.len() as u32));
        if j.have.iter().all(|x| *x) { Some(v.swap_remove(i)) } else { None }
    }
    fn message(&mut self, t: u8, d: &[u8], epoch: u16, wire: u16, cx: &mut FrameCx) {
        match t {
            1 => {
                let Some(f) = self.s.hello(cx.dir, 1, d, true) else { return };
                let c = cx.dir as usize & 1;
                if offers13(d) { self.label = 0xfefc; } else if epoch == 0 && self.s.ver != 0 { self.label = 0; self.s.ver = 0; }
                self.side[1 - c].cid = f.cid.unwrap_or(0) as usize;
                if self.s.early { self.side[c].new = self.s.early_keys(cx.keys, P).into_iter().map(|k| Epoch::new(1, k)).collect(); }
            }
            2 => {
                let Some(f) = self.s.hello(cx.dir, 2, d, true) else { return };
                self.label = f.ver;
                if f.hrr { return; }
                let (c, s) = (self.s.client as usize & 1, 1 - (self.s.client as usize & 1));
                self.side[c].cid = f.cid.unwrap_or(0) as usize;
                if f.cid.is_none() { self.side[s].cid = 0; }
                if self.s.ver == 0x0304 {
                    for (i, a, b) in [(c, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0"), (s, "SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0")] {
                        self.side[i].new.retain(|e| e.n == 1);
                        for (n, l) in [(2, a), (3, b)] { if let Some(k) = self.s.new_keys(cx.keys, l, P) { self.side[i].new.push(Epoch::new(n, k)); } }
                    }
                } else if let Some([a, b]) = self.s.old_keys(cx.keys) {
                    for (i, k) in [(c, a), (s, b)] { self.side[i].old.retain(|e| e.0 != epoch + 1 && e.0 >= epoch); self.side[i].old.push((epoch.wrapping_add(1), k)); }
                }
            }
            3 => self.label = wire,
            8 => if let Some(a) = hs::ee_facts(d).alpn { self.s.alpn = Some(a); },
            _ => {}
        }
    }
}
/// Whether the highest version a ClientHello offers is DTLS 1.3.
fn offers13(d: &[u8]) -> bool { hs::offered(d) == Some(0xfefc) }
/// A handshake fragment header with its data present: type, message length, sequence, offset, fragment length.
fn msg(d: &[u8]) -> Option<(u8, usize, u16, usize, usize)> {
    if d.len() < 12 { return None; }
    let n = |o: usize| u32::from_be_bytes([0, d[o], d[o + 1], d[o + 2]]) as usize;
    let (len, fo, fl) = (n(1), n(6), n(9));
    (fo + fl <= len && 12 + fl <= d.len()).then_some((d[0], len, u16::from_be_bytes([d[4], d[5]]), fo, fl))
}
fn by_port(alpn: Option<&str>, ports: (u16, u16)) -> Option<&'static Dissector> {
    let by = |n: &str| REG.by_name.get(n).copied();
    if let Some("coap" | "co") = alpn { return by("coap"); }
    let has = |p: u16| ports.0 == p || ports.1 == p;
    if has(5684) { by("coap") } else if has(853) { by("dns") } else if has(5061) { by("sip") } else if has(2083) { by("radius") } else if has(10161) || has(10162) { by("snmp") } else if has(5247) || has(5246) { by("capwap") } else { None }
}
fn inner(alpn: Option<&str>, ports: (u16, u16), d: &[u8]) -> Option<&'static Dissector> {
    by_port(alpn, ports).or_else(|| REG.pick(Kind::Udp, ports.0, ports.1, d).filter(|p| p.name() != "dtls"))
}

fn ver_label(v: u64) -> &'static str { match v { 0xfeff => "DTLSv1.0", 0xfefd => "DTLSv1.2", 0xfefc | 0x0304 => "DTLSv1.3", 0x0100 => "DTLS 1.0 (OpenSSL pre 0.9.8f)", _ => "DTLS" } }

fn dtls<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    if m.0.is_empty() && !is_dtls(b.d) {
        // Other protocols that share the port with DTLS (RFC 7983).
        let n = match b.u8(0)? { 0..=3 => "stun", 128..=191 if matches!(b.u8(1)?, 192..=223) => "rtcp", 128..=191 => "rtp", _ => "" };
        if let Some(d) = REG.by_name.get(n).copied().filter(|d| d.heur.is_none_or(|h| h(b.d))) { cx.call(d.run, b); } else { cx.data(b); }
        return Ok(());
    }
    cx.layer(&DTLS, b, b.len());
    cx.protocol = "DTLS";
    if cx.wants_info() { cx.info.clear(); }
    let (mut o, mut k) = (0, 0);
    while o < b.len() {
        // The notes of this record: up to the next one's start.
        let mut r = Notes(&[]);
        if let Some(i) = m.0[k.min(m.0.len())..].iter().position(|e| std::ptr::eq(e.0, &M_REC)) {
            let s = k + i + 1;
            let e = m.0[s..].iter().position(|e| std::ptr::eq(e.0, &M_REC)).map_or(m.0.len(), |x| s + x);
            r = Notes(&m.0[s..e]); k = e;
        }
        let cl = r.num(&M_CIDLEN).unwrap_or(0) as usize;
        let sep = if o > 0 { ", " } else { "" };
        let vl = r.num(&M_VER).map(ver_label);
        let Some(h) = hdr(&b.d[o..], cl) else {
            text!(cx, b, o, b.len() - o, "{} Record Layer: unrecognized content type {:#04x}", vl.unwrap_or("DTLS"), b.u8(o)?);
            info_add!(cx, "{sep}Continuation Data");
            break;
        };
        // Without a followed connection the record's own version has to do.
        let vl = vl.unwrap_or_else(|| ver_label(h.ver as u64));
        cx.protocol = vl;
        info_add!(cx, "{sep}");
        record(cx, b.sub(o, h.end), &h, r, vl)?;
        o += h.end;
    }
    Ok(())
}
fn record<'a>(cx: &mut Cx<'a>, b: Buf<'a>, h: &Hdr, m: Notes<'a>, vl: &str) -> R {
    let rec = cx.add(&REC, b, 0, b.len(), Value::None);
    let depth = cx.depth;
    cx.open();
    let len = h.end - h.body;
    let inner = m.num(&M_TYPE);
    let enc = match m.0.is_empty() { true => h.uni || h.epoch > 0 || h.typ == 25, false => m.get(&M_ENC).is_some() };
    if h.uni {
        let v = b.u8(0)? as u64;
        let n = cx.be(&UNI, b, 0, 1)?;
        let i = cx.nodes.len().wrapping_sub(1);
        if cx.full() { label!(cx, i, "Unified header bitmask: {n:#04x}, CID field: {}, Sequence number size: {} bits, Length field: {}", if v & 16 != 0 { "Present" } else { "Not Present" }, if v & 8 != 0 { 16 } else { 8 }, if v & 4 != 0 { "Present" } else { "Not Present" }); }
        cx.open();
        for (f, k) in [(&U_FIXED, 0xe0), (&U_CID, 0x10), (&U_SEQ, 8), (&U_LEN, 4), (&U_EPOCH, 3)] { cx.bits(f, b, 0, 1, k)?; }
        cx.close();
        if h.cid.1 > 0 { cx.bytes(&CID, b, h.cid.0, h.cid.1)?; }
        let s = h.cid.0 + h.cid.1;
        cx.be(&SUFFIX, b, s, if v & 8 != 0 { 2 } else { 1 })?;
        match h.len_at { Some(o) => { cx.be(&RLEN, b, o, 2)?; } None => { cx.gen(&RLEN, Value::U(len as u64)); } }
        if let Some(s) = m.num(&M_SUFFIX) { cx.gen(&SUFFIX_DEC, Value::U(s)); }
    } else {
        cx.be(if h.typ == 25 { &SPECIAL } else { &CTYPE }, b, 0, 1)?;
        cx.be(&RVER, b, 1, 2)?;
        cx.be(&EPOCH, b, 3, 2)?;
        cx.be(&RSEQ, b, 5, 6)?;
        if h.cid.1 > 0 { cx.bytes(&CID, b, h.cid.0, h.cid.1)?; }
        cx.be(&RLEN, b, h.len_at.unwrap_or(11), 2)?;
        if let Some(t) = inner { cx.gen(&CTYPE, Value::U(t)); }
    }
    let d = b.sub(h.body, len);
    let p = match m.bytes(&M_PLAIN) { Some(p) => cx.source("Decrypted DTLS", p), None => d };
    match inner.unwrap_or(h.typ as u64) {
        _ if h.uni && enc => { cx.bytes(&ENC, d, 0, len)?; label!(cx, rec, "{vl} Record Layer: Encrypted Data"); info_add!(cx, "Encrypted Data"); }
        25 => { cx.bytes(&ENC, d, 0, len)?; label!(cx, rec, "{vl} Record Layer: Connection ID"); info_add!(cx, "Connection ID"); }
        20 => { cx.add(&CCS, d, 0, len, Value::None); label!(cx, rec, "{vl} Record Layer: Change Cipher Spec Protocol: Change Cipher Spec"); info_add!(cx, "Change Cipher Spec"); }
        21 if enc => { let n = cx.add(&ALERT, d, 0, len, Value::None); label!(cx, n, "Alert Message: Encrypted Alert"); label!(cx, rec, "{vl} Record Layer: Encrypted Alert"); info_add!(cx, "Encrypted Alert"); }
        21 => { let s = alert(cx, [&ALERT, &LEVEL, &DESC], p)?; label!(cx, rec, "{vl} Record Layer: {s}"); info_add!(cx, "{s}"); }
        22 if enc => { let n = cx.add(HF.f(hs::HS), d, 0, len, Value::None); label!(cx, n, "Handshake Protocol: Encrypted Handshake Message"); label!(cx, rec, "{vl} Record Layer: Handshake Protocol: Encrypted Handshake Message"); info_add!(cx, "Encrypted Handshake Message"); }
        22 => {
            // A ClientHello learns the version from the answer further down the stream.
            let ver = m.num(&M_NEG).filter(|v| *v != 0).or_else(|| { let (s, p) = (cx.stream?, cx.pdu?); let i = s.pdus.partition_point(|x| x.pkt < cx.pkt); s.pdus[i..].iter().filter(|x| x.dir != p.dir).take(8).find_map(|x| Notes::of(x.meta.as_deref()).num(&M_NEG).filter(|v| *v != 0)) });
            let c = Ctx { ver: ver.unwrap_or(0) as u16, suite: m.num(&M_SUITE).unwrap_or(0) as u16, proto: 'd' };
            handshake(cx, m, p, c, rec, vl)?;
        }
        23 => {
            cx.add(&APP, d, 0, len, Value::Y(d.d));
            let app = m.text(&M_APP);
            if let Some(a) = app { cx.gen(&APP_PROTO, Value::S(a)); }
            label!(cx, rec, "{vl} Record Layer: Application Data Protocol: {}", app.unwrap_or("Application Data"));
            info_add!(cx, "Application Data");
        }
        24 if enc => { cx.add(&HB, d, 0, len, Value::None); label!(cx, rec, "{vl} Record Layer: Encrypted Heartbeat"); info_add!(cx, "Encrypted Heartbeat"); }
        24 => { let s = heartbeat(cx, [&HB, &HB_TYPE, &HB_LEN, &HB_PAY, &HB_PAD], p)?; label!(cx, rec, "{vl} Record Layer: {s}"); info_add!(cx, "{s}"); }
        26 => {
            cx.add(&ACK, p, 0, p.len(), Value::None); cx.open();
            let l = cx.be(&ACK_LEN, p, 0, 2)? as usize;
            let l = l.min(p.len() - 2);
            let k = cx.add(&ACK_NUMS, p, 2, l, Value::None);
            label!(cx, k, "Record Numbers ({} record number{})", l / 16, if l / 16 == 1 { "" } else { "s" });
            cx.open();
            for i in 0..l / 16 { cx.be(&EPOCH, p, 2 + i * 16, 8)?; cx.be(&RSEQ, p, 10 + i * 16, 8)?; }
            cx.close(); cx.close();

            label!(cx, rec, "{vl} Record Layer: Acknowledgement"); info_add!(cx, "Acknowledgement");
        }
        t => label!(cx, rec, "{vl} Record Layer: Unknown ({t})"),
    }
    cx.depth = depth;
    Ok(())
}
fn handshake<'a>(cx: &mut Cx<'a>, m: Notes<'a>, b: Buf<'a>, c: Ctx, rec: N, vl: &str) -> R {
    let (mut o, mut k, mut title) = (0, 0, String::new());
    while o < b.len() {
        let sep = if k > 0 { ", " } else { "" };
        let Some((t, len, _, _, fl)) = msg(&b.d[o..]) else {
            let n = cx.add(HF.f(hs::HS), b, o, b.len() - o, Value::None);
            label!(cx, n, "Handshake Protocol: Encrypted Handshake Message");
            info_add!(cx, "{sep}Encrypted Handshake Message");
            title = "Encrypted Handshake Message".into(); k += 1;
            break;
        };
        let (hd, body) = (b.sub(o, 12), b.sub(o + 12, fl));
        // Joined messages were noted by their offset in the record.
        let joined = m.0.iter().position(|e| std::ptr::eq(e.0, &M_HOFF) && matches!(e.1, Val::U(v) if v == o as u64)).map(|i| Notes(&m.0[i + 1..]));
        let whole = match joined { Some(j) => j.bytes(&M_MSG).map(|x| cx.source("Reassembled DTLS", x)), None => (fl == len).then_some(body) };
        let nm = hs::name(t, whole.map_or(&[], |w| w.d));
        let sfx = if joined.is_some() { " (Reassembled)" } else if fl < len { " (Fragment)" } else { "" };
        info_add!(cx, "{sep}{nm}{sfx}");
        let depth = cx.depth;
        let at = cx.nodes.len();
        match whole {
            Some(w) => if hs::message(cx, HF, hd, w, c).is_err() { cx.depth = depth; cx.expert(Sev::Error, "Malformed", "Handshake message is truncated"); },
            None => { cx.add(HF.f(hs::HS), b, o, 12 + fl, Value::None); cx.open(); hs::header(cx, HF, hd)?; cx.close(); }
        }
        if !sfx.is_empty() && cx.full() { label!(cx, at, "Handshake Protocol: {nm}{sfx}"); }
        if let (Some(j), Some(w)) = (joined, whole) {
            let parts: Vec<(u64, usize, usize)> = j.0.iter().take_while(|e| std::ptr::eq(e.0, &M_FRAG)).filter_map(|e| match &e.1 { Val::Y(y) if y.len() == 12 => { let g = |i: usize| u32::from_be_bytes([y[i], y[i + 1], y[i + 2], y[i + 3]]) as usize; Some((g(0) as u64 + 1, g(4), g(8))) } _ => None }).collect();
            let n = cx.gen(&FRAGS, Value::None);
            label!(cx, n, "{} Message fragments ({} bytes): {}", parts.len(), w.len(), parts.iter().map(|p| format!("#{}({})", p.0, p.2)).collect::<Vec<_>>().join(", "));
            cx.open();
            for (i, (p, a, l)) in parts.iter().enumerate() {
                let n = cx.gen(&FRAG, Value::U(*p));
                label!(cx, n, "Frame: {p}, payload: {a}-{} ({l} bytes)", (a + l).saturating_sub(1));
                if parts[..i].iter().any(|q| q.1 < a + l && *a < q.1 + q.2) { cx.open(); cx.gen(&FRAG_OVER, Value::B(true)); cx.close(); }
            }
            cx.gen(&FRAG_N, Value::U(parts.len() as u64));
            cx.gen(&RE_LEN, Value::U(w.len() as u64));
            cx.close();
        }
        title = format!("{nm}{sfx}"); k += 1;
        o += 12 + fl;
    }
    label!(cx, rec, "{vl} Record Layer: Handshake Protocol: {}", if k == 1 { title.as_str() } else { "Multiple Handshake Messages" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::KeyLog;
    fn run(d: &mut Dec, p: &[u8], dir: u8) -> (Frame, Meta) {
        let keys = KeyLog::default();
        let mut cx = FrameCx { dir, pkt: 0, ts: 0, datagram: true, ports: (1, 5684), keys: &keys, meta: Meta::default(), switch: None };
        let f = d.frame(p, &mut cx);
        (f, cx.meta)
    }
    fn frag(len: u8, off: u8, b: &[u8]) -> Vec<u8> {
        let n = b.len() as u8;
        [&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, off, 0, 12 + n, 14, 0, 0, len, 0, 3, 0, 0, off, 0, 0, n][..], b].concat()
    }
    #[test]
    fn joins_fragments_out_of_order() {
        let mut d = Dec::default();
        assert!(Notes::of(Some(&run(&mut d, &frag(6, 4, &[5, 6]), 1).1)).bytes(&M_MSG).is_none());
        assert!(Notes::of(Some(&run(&mut d, &frag(6, 0, &[1, 2, 3]), 1).1)).bytes(&M_MSG).is_none());
        let m = run(&mut d, &frag(6, 2, &[3, 4, 5]), 1).1;
        assert_eq!(Notes::of(Some(&m)).bytes(&M_MSG), Some(&[1, 2, 3, 4, 5, 6][..]));
    }
    #[test]
    fn garbage() {
        let mut d = Dec::default();
        for t in 0..=255u8 { for n in 0..40usize { for fill in [0u8, 1, 22, 255] {
            let mut p = vec![t, 0xfe, 0xfd]; p.extend(vec![fill; n]);
            run(&mut d, &p, fill & 1);
            p.splice(3.., [&[0, 0, 0, 0, 0, 0, 0, 0, 0, n as u8][..], &vec![fill; n]].concat());
            run(&mut d, &p, fill & 1);
        } } }
        assert!(!is_dtls(&[22, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    }
    #[test]
    fn unified_header() {
        let h = hdr(&[0x3e, 0xcc, 0, 3, 0, 2, 9, 9], 1).unwrap();
        assert_eq!((h.epoch, h.seq, h.cid, h.body, h.end), (2, 3, (1, 1), 6, 8));
        assert!(hdr(&[0x2e, 0, 3, 0, 9, 1], 0).is_none());
    }
}
