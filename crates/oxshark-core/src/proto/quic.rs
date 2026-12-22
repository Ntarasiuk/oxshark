//! QUIC (RFC 9000, 9001, 9369) with passive decryption: Initial packets from their
//! connection ID, everything else from logged TLS secrets.
use super::crypt::{hp_mask, xor_nonce, Aead, Enc, Hash, Suite};
use super::http3::{self, Reasm, H3};
use super::tls::{self, notes, HsBuf, Notes, Sess};
use super::tls_hs::{ee_facts, varint, Ctx};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;
use std::fmt::Write;

fields! {
    QUIC = proto("quic", "QUIC IETF", "QUIC");
    PLEN = uint("quic.packet_length", "Packet Length");
    FORM = uint("quic.header_form", "Header Form").vals(&[(0, "Short Header"), (1, "Long Header")]);
    FIXED = boolean("quic.fixed_bit", "Fixed Bit").flag("True", "False");
    SPIN = boolean("quic.spin_bit", "Spin Bit").flag("True", "False");
    LTYPE = uint("quic.long.packet_type", "Packet Type").vals(&[(0, "Initial"), (1, "0-RTT"), (2, "Handshake"), (3, "Retry")]);
    LTYPE2 = uint("quic.long.packet_type_v2", "Packet Type").vals(&[(0, "Retry"), (1, "Initial"), (2, "0-RTT"), (3, "Handshake")]);
    LRES = uint("quic.long.reserved", "Reserved");
    SRES = uint("quic.short.reserved", "Reserved");
    KPHASE = boolean("quic.key_phase", "Key Phase Bit").flag("True", "False");
    PNLEN = uint("quic.packet_number_length", "Packet Number Length").vals(&[(0, "1 bytes"), (1, "2 bytes"), (2, "3 bytes"), (3, "4 bytes")]);
    VERSION = hex("quic.version", "Version", 8).vals_fn(ver_name);
    SUPPORTED = hex("quic.supported_version", "Supported Version", 8).vals_fn(ver_name);
    UNUSED = hex("quic.vn.unused", "Unused", 2);
    DCIL = uint("quic.dcil", "Destination Connection ID Length");
    DCID = bytes("quic.dcid", "Destination Connection ID");
    SCIL = uint("quic.scil", "Source Connection ID Length");
    SCID = bytes("quic.scid", "Source Connection ID");
    TOKLEN = uint("quic.token_length", "Token Length");
    TOKEN = bytes("quic.token", "Token");
    LENGTH = uint("quic.length", "Length");
    PN = uint("quic.packet_number", "Packet Number");
    PAYLOAD = bytes("quic.payload", "Payload");
    PROTECTED = bytes("quic.protected_payload", "Protected Payload");
    REMAINING = bytes("quic.remaining_payload", "Remaining Payload");
    ODCIL = uint("quic.odcil", "Original Destination Connection ID Length");
    ODCID = bytes("quic.odcid", "Original Destination Connection ID");
    RTOKEN = bytes("quic.retry_token", "Retry Token");
    RTAG = bytes("quic.retry_integrity_tag", "Retry Integrity Tag");
    SHORT = none("quic.short", "QUIC Short Header");
    FRAME = none("quic.frame", "Frame");
    FTYPE = hex("quic.frame_type", "Frame Type", 16).vals_fn(frame_name);
    PADLEN = uint("quic.padding_length", "Padding Length");
    ACK_L = uint("quic.ack.largest_acknowledged", "Largest Acknowledged");
    ACK_D = uint("quic.ack.ack_delay", "ACK Delay");
    ACK_C = uint("quic.ack.ack_range_count", "ACK Range Count");
    ACK_F = uint("quic.ack.first_ack_range", "First ACK Range");
    ACK_G = uint("quic.ack.gap", "Gap");
    ACK_R = uint("quic.ack.ack_range", "ACK Range");
    ACK_E0 = uint("quic.ack.ect0_count", "ECT(0) Count");
    ACK_E1 = uint("quic.ack.ect1_count", "ECT(1) Count");
    ACK_CE = uint("quic.ack.ecn_ce_count", "ECN-CE Count");
    RS_ID = uint("quic.rsts.stream_id", "Stream ID");
    RS_ERR = uint("quic.rsts.application_error_code", "Application Error code");
    RS_FIN = uint("quic.rsts.final_size", "Final Size");
    SS_ID = uint("quic.ss.stream_id", "Stream ID");
    SS_ERR = uint("quic.ss.application_error_code", "Application Error code");
    C_OFF = uint("quic.crypto.offset", "Offset");
    C_LEN = uint("quic.crypto.length", "Length");
    C_DATA = none("quic.crypto.crypto_data", "Crypto Data");
    NT_LEN = uint("quic.nt.length", "(Token) Length");
    NT_TOK = bytes("quic.nt.token", "Token");
    ST_FIN = boolean("quic.stream.fin", "Fin").flag("True", "False");
    ST_LENB = boolean("quic.stream.len", "Len(gth)").flag("True", "False");
    ST_OFFB = boolean("quic.stream.off", "Off(set)").flag("True", "False");
    ST_ID = uint("quic.stream.stream_id", "Stream ID");
    ST_INI = uint("quic.stream.initiator", "Stream initiator").vals(&[(0, "Client-initiated"), (1, "Server-initiated")]);
    ST_DIR = uint("quic.stream.direction", "Stream direction").vals(&[(0, "Bidirectional"), (1, "Unidirectional")]);
    ST_OFF = uint("quic.stream.offset", "Offset");
    ST_LEN = uint("quic.stream.length", "Length");
    ST_DATA = bytes("quic.stream_data", "Stream Data");
    MD = uint("quic.md.maximum_data", "Maximum Data");
    MSD_ID = uint("quic.msd.stream_id", "Stream ID");
    MSD = uint("quic.msd.maximum_stream_data", "Maximum Stream Data");
    MS = uint("quic.ms.max_streams", "Max Streams");
    SB = uint("quic.sb.stream_data_limit", "Stream Data Limit");
    SDB_ID = uint("quic.sdb.stream_id", "Stream ID");
    SIB = uint("quic.sib.stream_limit", "Stream Limit");
    NC_SEQ = uint("quic.nci.sequence", "Sequence");
    NC_RET = uint("quic.nci.retire_prior_to", "Retire Prior To");
    NC_LEN = uint("quic.nci.connection_id.length", "Connection ID Length");
    NC_CID = bytes("quic.nci.connection_id", "Connection ID");
    NC_TOK = bytes("quic.nci.stateless_reset_token", "Stateless Reset Token");
    RC_SEQ = uint("quic.rci.sequence", "Sequence");
    P_CHAL = bytes("quic.path_challenge.data", "Data");
    P_RESP = bytes("quic.path_response.data", "Data");
    CC_ERR = uint("quic.cc.error_code", "Error code").vals_fn(transport_error);
    CC_APP = uint("quic.cc.error_code.app", "Application Error code");
    CC_TLS = uint("quic.cc.error_code.tls_alert", "TLS Alert Description").vals(super::tls_tables::ALERTS);
    CC_FT = uint("quic.cc.frame_type", "Frame Type");
    CC_RLEN = uint("quic.cc.reason_phrase.length", "Reason phrase Length");
    CC_REASON = string("quic.cc.reason_phrase", "Reason phrase");
    DG_LEN = uint("quic.dg.length", "Datagram Length");
    DG = bytes("quic.dg", "Datagram");
    AF_SEQ = uint("quic.af.sequence_number", "Sequence Number");
    AF_THR = uint("quic.af.ack_eliciting_threshold", "Ack-Eliciting Threshold");
    AF_MAX = uint("quic.af.request_max_ack_delay", "Request Max Ack Delay");
    AF_REO = uint("quic.af.reordering_threshold", "Reordering Threshold");
    TS = uint("quic.ts", "Time Stamp");
    OA_SEQ = uint("quic.oa.seq_num", "Sequence Number");
    OA_IP4 = ipv4("quic.oa.ipv4", "IPv4");
    OA_IP6 = ipv6("quic.oa.ipv6", "IPv6");
    OA_PORT = uint("quic.oa.port", "Port");
    FR_S = none("quic.fragments", "Reassembled QUIC STREAM Data Fragments");
    FR = framenum("quic.fragment", "Frame");
    FR_N = uint("quic.fragment.count", "Fragment count");
    FR_LEN = uint("quic.reassembled.length", "Reassembled QUIC STREAM Data length");
    FR_DATA = bytes("quic.reassembled.data", "Reassembled QUIC STREAM Data");
    CFR_S = none("quic.crypto.fragments", "Reassembled QUIC CRYPTO Data Fragments");
    CFR = framenum("quic.crypto.fragment", "Frame");
    CFR_N = uint("quic.crypto.fragment.count", "Fragment count");
    GQUIC = proto("gquic", "GQUIC (Google Quick UDP Internet Connections)", "GQUIC");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&QUIC, quic).on(&[On(Udp, 443), HeurUdp]).heur(is_quic).decoder(|| Box::<Dec>::default()),
    Dissector::new(&GQUIC, gquic).on(&[HeurUdp]).heur(is_gquic),
] };

pub fn ver_name(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "Version Negotiation", 1 => "1", V2 => "2", 0xff000016 => "draft-22", 0xff000017 => "draft-23", 0xff000018 => "draft-24", 0xff000019 => "draft-25", 0xff00001a => "draft-26", 0xff00001b => "draft-27", 0xff00001c => "draft-28",
        0xff00001d => "draft-29", 0xff00001e => "draft-30", 0xff00001f => "draft-31", 0xff000020 => "draft-32", 0xff000021 => "draft-33", 0xff000022 => "draft-34",
        0xfaceb001 => "Facebook mvfst (draft-22)", 0xfaceb002 => "Facebook mvfst (draft-27)", 0xfaceb003 => "Facebook mvfst", 0xfaceb00e => "Facebook mvfst (Experimental)", 0xfaceb014 => "Facebook mvfst (Experimental)",
        0x51303433 => "Google Q043", 0x51303434 => "Google Q044", 0x51303436 => "Google Q046", 0x51303530 => "Google Q050", 0x54303530 => "Google T050", 0x54303531 => "Google T051", _ => return None,
    })
}
const V2: u64 = 0x6b3343cf;
fn forcing(v: u32) -> bool { v & 0x0f0f_0f0f == 0x0a0a_0a0a }
fn transport_error(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "NO_ERROR", 1 => "INTERNAL_ERROR", 2 => "CONNECTION_REFUSED", 3 => "FLOW_CONTROL_ERROR", 4 => "STREAM_LIMIT_ERROR", 5 => "STREAM_STATE_ERROR", 6 => "FINAL_SIZE_ERROR", 7 => "FRAME_ENCODING_ERROR", 8 => "TRANSPORT_PARAMETER_ERROR",
        9 => "CONNECTION_ID_LIMIT_ERROR", 10 => "PROTOCOL_VIOLATION", 11 => "INVALID_TOKEN", 12 => "APPLICATION_ERROR", 13 => "CRYPTO_BUFFER_EXCEEDED", 14 => "KEY_UPDATE_ERROR", 15 => "AEAD_LIMIT_REACHED", 16 => "NO_VIABLE_PATH", 17 => "VERSION_NEGOTIATION_ERROR",
        0x100..=0x1ff => "CRYPTO_ERROR", _ => return None,
    })
}
fn frame_name(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "PADDING", 1 => "PING", 2 => "ACK", 3 => "ACK_ECN", 4 => "RESET_STREAM", 5 => "STOP_SENDING", 6 => "CRYPTO", 7 => "NEW_TOKEN", 8..=15 => "STREAM", 16 => "MAX_DATA", 17 => "MAX_STREAM_DATA", 18 => "MAX_STREAMS (BIDI)", 19 => "MAX_STREAMS (UNI)",
        20 => "DATA_BLOCKED", 21 => "STREAM_DATA_BLOCKED", 22 => "STREAMS_BLOCKED (BIDI)", 23 => "STREAMS_BLOCKED (UNI)", 24 => "NEW_CONNECTION_ID", 25 => "RETIRE_CONNECTION_ID", 26 => "PATH_CHALLENGE", 27 => "PATH_RESPONSE",
        28 => "CONNECTION_CLOSE (Transport)", 29 => "CONNECTION_CLOSE (Application)", 30 => "HANDSHAKE_DONE", 31 => "IMMEDIATE_ACK", 0x30 | 0x31 => "DATAGRAM", 0xac => "IMMEDIATE_ACK (draft05)", 0xaf => "ACK_FREQUENCY", 0x2f5 => "TIME_STAMP",
        0x9f81a6 => "OBSERVED_ADDRESS (IPv4)", 0x9f81a7 => "OBSERVED_ADDRESS (IPv6)", _ => return None,
    })
}
/// Abbreviation used in the packet list.
fn frame_abbr(v: u64) -> &'static str {
    match v {
        0 => "PADDING", 1 => "PING", 2 => "ACK", 3 => "ACK_ECN", 4 => "RS", 5 => "SS", 6 => "CRYPTO", 7 => "NT", 8..=15 => "STREAM", 16 => "MD", 17 => "MSD", 18 | 19 => "MS", 20 => "DB", 21 => "SDB", 22 | 23 => "SB", 24 => "NCI", 25 => "RC", 26 => "PC", 27 => "PR",
        28 | 29 => "CC", 30 => "DONE", 31 | 0xac => "IA", 0x30 | 0x31 => "DG", 0xaf => "AF", 0x2f5 => "TS", 0x9f81a6 | 0x9f81a7 => "OA", _ => "",
    }
}

fn is_quic(d: &[u8]) -> bool {
    if d.len() < 7 || d[0] & 0x80 == 0 { return false; }
    let v = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
    if d[0] & 0x40 == 0 && v != 0 && !forcing(v) { return false; }
    let Ok(h) = Hdr::long(d, 0) else { return false };
    if h.dcid.1 > 20 || h.scid.1 > 20 { return false; }
    // An unknown version alone is weak evidence, so connection IDs must be plausible too.
    if v == 0 { let n = d.len() - h.pn; return n >= 4 && n % 4 == 0 && h.dcid.1 + h.scid.1 >= 8; }
    if forcing(v) { return h.dcid.1 >= 8 && d.len() >= 1200; }
    ver_name(v as u64).is_some() && v >> 24 != b'Q' as u32 || v == 0x51303530
}
/// Google QUIC Q0xx with a public header: connection ID and version flags, then "Q0nn".
fn is_gquic(d: &[u8]) -> bool {
    let q = |o: usize| d.get(o..o + 4).is_some_and(|v| v[0] == b'Q' && v[1..].iter().all(u8::is_ascii_digit));
    d.len() >= 14 && (d[0] & 0xc9 == 0x09 && q(9) || d[0] & 0xc0 == 0xc0 && q(1))
}
fn gquic<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&GQUIC, b, b.len()); info!(cx, "Google QUIC"); cx.data(b.at(0)); Ok(()) }

/// Offsets of a long header. For Initial, 0-RTT and Handshake `pn..end` is the protected part.
#[derive(Clone, Copy, Debug)]
struct Hdr { /** 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry, 4 version negotiation, 5 forced negotiation. */ ty: u8, ver: u32, dcid: (usize, usize), scid: (usize, usize), token: (usize, usize), /** Offset and size of Length. */ len: (usize, usize), pn: usize, end: usize }
impl Hdr {
    fn long(d: &[u8], s: usize) -> R<Hdr> {
        let b = Buf::new(&d[s..]);
        let (f, ver) = (b.u8(0)?, b.be32(1)?);
        let dl = b.u8(5)? as usize; let sl = b.u8(6 + dl)? as usize;
        b.bytes(7 + dl, sl)?;
        let mut o = 7 + dl + sl;
        let mut h = Hdr { ty: 4, ver, dcid: (s + 6, dl), scid: (s + 7 + dl, sl), token: (0, 0), len: (0, 0), pn: s + o, end: d.len() };
        if ver == 0 { return Ok(h); }
        if forcing(ver) || ver_name(ver as u64).is_none() { h.ty = 5; return Ok(h); }
        h.ty = f >> 4 & 3;
        if ver as u64 == V2 { h.ty = (h.ty + 3) & 3; }
        if h.ty == 3 { return Ok(h); }
        if h.ty == 0 { let (n, k) = varint(b.d, o)?; b.bytes(o + k, n as usize)?; h.token = (s + o + k, n as usize); o += k + n as usize; }
        let (n, k) = varint(b.d, o)?;
        h.len = (s + o, k);
        h.pn = s + o + k;
        h.end = h.pn.saturating_add(n as usize).min(d.len());
        Ok(h)
    }
}

/// Packet protection keys of one direction and epoch.
struct Keys { secret: Vec<u8>, s: Suite, aead: Aead, iv: Vec<u8>, hp: Vec<u8>, v2: bool }
impl Keys {
    fn new(s: Suite, secret: &[u8], v2: bool) -> Option<Keys> {
        if !s.usable() || secret.len() != s.hash.len() || !matches!(s.enc, Enc::Gcm | Enc::Ccm | Enc::ChaCha) { return None; }
        let l = |n: &str, k| s.hash.expand_label(secret, "tls13 ", &format!("quic{} {n}", if v2 { "v2" } else { "" }), k);
        Some(Keys { secret: secret.to_vec(), aead: Aead::new(s.enc, &l("key", s.key))?, iv: l("iv", 12), hp: l("hp", s.key), s, v2 })
    }
    /// Keys after a key update; header protection stays.
    fn next(&self) -> Option<Keys> {
        let sec = self.s.hash.expand_label(&self.secret, "tls13 ", if self.v2 { "quicv2 ku" } else { "quic ku" }, self.s.hash.len());
        let mut k = Keys::new(self.s, &sec, self.v2)?;
        k.hp.clone_from(&self.hp);
        Some(k)
    }
    /// Removes header protection: (first byte, packet number, its size).
    fn unmask(&self, p: &[u8], pn: usize, largest: Option<u64>) -> Option<(u8, u64, usize)> {
        let m = hp_mask(self.s.enc, &self.hp, p.get(pn + 4..pn + 20)?.try_into().ok()?);
        let f = p[0] ^ m[0] & if p[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let n = (f & 3) as usize + 1;
        let t = p[pn..pn + n].iter().zip(&m[1..]).fold(0u64, |a, (x, y)| a << 8 | (x ^ y) as u64);
        Some((f, full_pn(largest, t, n as u32 * 8), n))
    }
    fn open(&self, p: &[u8], pn: usize, (f, num, n): (u8, u64, usize)) -> Option<Vec<u8>> {
        let mut aad = p[..pn + n].to_vec();
        aad[0] = f;
        for (i, x) in aad[pn..].iter_mut().enumerate() { *x = (num >> (8 * (n - 1 - i))) as u8; }
        self.aead.open(&xor_nonce(&self.iv, num), &aad, &p[pn + n..])
    }
}
/// RFC 9000 appendix A.3.
fn full_pn(largest: Option<u64>, t: u64, bits: u32) -> u64 {
    let Some(l) = largest else { return t };
    let (exp, win) = (l + 1, 1u64 << bits);
    let c = exp & !(win - 1) | t;
    if c + win / 2 <= exp && c < (1 << 62) - win { c + win } else if c > exp + win / 2 && c >= win { c - win } else { c }
}
/// Client and server Initial keys (RFC 9001 section 5.2, RFC 9369 section 3.3.1).
fn initial_keys(ver: u32, dcid: &[u8]) -> Option<[Keys; 2]> {
    let salt: [u8; 20] = match ver {
        1 | 0xff000021 | 0xff000022 => [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a],
        0x6b3343cf => [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9],
        0xff00001d..=0xff000020 => [0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99],
        0xff000017..=0xff00001c | 0xfaceb002 => [0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02],
        _ => return None,
    };
    let p = Hash::Sha256.hmac(&salt, &[dcid]);
    let s = super::crypt::suite(0x1301)?;
    let k = |l| Keys::new(s, &Hash::Sha256.expand_label(&p, "tls13 ", l, 32), ver as u64 == V2);
    Some([k("client in")?, k("server in")?])
}

// Notes: one group per packet, starting with Q_PKT.
notes! { Q_PKT Q_FIRST Q_PN Q_PLAIN Q_CIDL Q_WHY Q_CRYPTO Q_CDATA Q_STREAM Q_SUITE Q_PAD Q_CLIENT }
/// Reassembly part, packet index in the upper half and size in the lower.
pub static N_FRAG: Field = none("N_FRAG", "");

#[derive(Default)]
struct Space { largest: [Option<u64>; 2], keys: [Option<Keys>; 2], crypto: [Reasm; 2], hs: [HsBuf; 2] }
#[derive(Default)]
struct Conn { ver: u32, odcid: Vec<u8>, /** IDs each side chose, i.e. destinations of packets to it. */ cids: [Vec<Vec<u8>>; 2], sp: [Space; 3], early: Vec<Keys>, sess: Sess, phase: [bool; 2], prev: [Option<Keys>; 2], h3: H3 }
#[derive(Default)]
struct Dec { conns: Vec<Conn> }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let mut o = 0;
        let id = Hdr::long(d, 0).map(|h| h.dcid);
        let same = |x: (usize, usize)| id.is_ok_and(|i| d[i.0..i.0 + i.1] == d[x.0..x.0 + x.1]);
        while o < d.len() {
            let long = d[o] & 0x80 != 0;
            // Zeros or random bytes may pad a datagram after its last packet.
            if o > 0 && (d[o] & 0x40 == 0 || !long && !self.short_known(&d[o..], cx.dir) || long && Hdr::long(d, o).map_or(true, |h| h.ty > 3 || !same(h.dcid))) { cx.meta.note(&Q_PAD, Val::U(o as u64)); break; }
            cx.meta.note(&Q_PKT, Val::U(o as u64));
            let e = if long { let Ok(h) = Hdr::long(d, o) else { break }; self.long(d, o, h, cx); h.end } else { self.short(&d[o..], cx); d.len() };
            if e <= o { break; }
            o = e;
        }
        Frame::Pdu(d.len())
    }
}
impl Dec {
    fn short_known(&self, p: &[u8], dir: u8) -> bool { self.find_short(p, dir).is_some_and(|(i, n)| n > 0 || self.conns[i].cids[1 - (dir as usize & 1)].iter().any(|c| c.is_empty())) }
    fn find_short(&self, p: &[u8], dir: u8) -> Option<(usize, usize)> {
        let t = 1 - (dir as usize & 1);
        let mut best: Option<(usize, usize)> = None;
        for (i, c) in self.conns.iter().enumerate().rev() { for id in &c.cids[t] { if p[1..].starts_with(id) && best.is_none_or(|b| id.len() > b.1) { best = Some((i, id.len())); } } }
        best
    }
    fn find_long(&self, dcid: &[u8], scid: &[u8], dir: u8) -> Option<usize> {
        let di = dir as usize & 1;
        self.conns.iter().rposition(|c| (c.cids[1 - di].iter().any(|x| x == dcid) && !dcid.is_empty()) || dir == c.sess.client && c.odcid == dcid)
            .or_else(|| self.conns.iter().rposition(|c| dcid.is_empty() && c.cids[1 - di].iter().any(|x| x.is_empty()) && (c.cids[di].iter().any(|x| x == scid) || c.cids[di].is_empty() || dir != c.sess.client)))
    }
    fn long(&mut self, d: &[u8], o: usize, h: Hdr, cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let (dcid, scid) = (&d[h.dcid.0..h.dcid.0 + h.dcid.1], &d[h.scid.0..h.scid.0 + h.scid.1]);
        let i = self.find_long(dcid, scid, cx.dir);
        if h.ty > 3 { return; }
        let i = match i {
            Some(i) => i,
            None if h.ty == 0 && cx.dir == self.conns.last().map_or(cx.dir, |c| c.sess.client) || self.conns.is_empty() => {
                if self.conns.len() >= 256 { self.conns.remove(0); }
                let mut c = Conn { ver: h.ver, ..Default::default() };
                c.sess.client = if h.ty == 3 { 1 - cx.dir } else { cx.dir };
                if h.ty == 0 { c.odcid = dcid.to_vec(); if let Some([a, b]) = initial_keys(h.ver, dcid) { c.sp[0].keys[di] = Some(a); c.sp[0].keys[1 - di] = Some(b); } }
                self.conns.push(c);
                self.conns.len() - 1
            }
            None => return,
        };
        let c = &mut self.conns[i];
        if c.cids[di].len() < 64 && !c.cids[di].iter().any(|x| x == scid) { c.cids[di].push(scid.to_vec()); }
        cx.meta.note(&Q_CLIENT, Val::B(cx.dir == c.sess.client));
        if h.ty == 3 { return; }
        let p = &d[o..h.end];
        let pn = h.pn - o;
        let sp = h.ty as usize;
        let si = match sp { 0 => 0, 1 => 2, _ => 1 };
        // A server may pick another version (RFC 9368), and a Retry changes the ID keys derive from.
        let mut got = None;
        if sp == 1 {
            for (k, key) in c.early.iter().enumerate() { if let Some(u) = key.unmask(p, pn, c.sp[2].largest[di]) { if let Some(v) = key.open(p, pn, u) { got = Some((u, Some(v))); c.early.swap(0, k); c.early.truncate(1); break; } } }
        } else {
            if let Some(k) = &c.sp[si].keys[di] { got = k.unmask(p, pn, c.sp[si].largest[di]).map(|u| (u, k.open(p, pn, u))); }
            if sp == 0 && !matches!(got, Some((_, Some(_)))) {
                let id = if cx.dir == c.sess.client { dcid.to_vec() } else { c.odcid.clone() };
                if let Some(ks) = initial_keys(h.ver, &id) {
                    let k = &ks[(cx.dir != c.sess.client) as usize];
                    if let Some((u, Some(v))) = k.unmask(p, pn, None).map(|u| (u, k.open(p, pn, u))) {
                        got = Some((u, Some(v)));
                        let cl = c.sess.client as usize & 1;
                        let [a, b] = ks;
                        if c.odcid != id { c.sp[0] = Space::default(); c.odcid = id; }
                        c.ver = h.ver;
                        c.sp[0].keys[cl] = Some(a); c.sp[0].keys[1 - cl] = Some(b);
                    }
                }
            }
        }
        let Some((u, plain)) = got else { cx.meta.note(&Q_WHY, Val::U(if sp == 1 { 3 } else { 2 })); return };
        cx.meta.note(&Q_FIRST, Val::U(u.0 as u64)); cx.meta.note(&Q_PN, Val::U(u.1));
        let Some(v) = plain else { cx.meta.note(&Q_WHY, Val::U(1)); return };
        c.sp[si].largest[di] = c.sp[si].largest[di].max(Some(u.1));
        c.frames(&v, si, cx);
        cx.meta.note(&Q_PLAIN, Val::Y(v.into()));
    }
    fn short(&mut self, p: &[u8], cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let Some((i, n)) = self.find_short(p, cx.dir) else { cx.meta.note(&Q_WHY, Val::U(4)); return };
        cx.meta.note(&Q_CIDL, Val::U(n as u64));
        let c = &mut self.conns[i];
        cx.meta.note(&Q_CLIENT, Val::B(cx.dir == c.sess.client));
        let pn = 1 + n;
        let largest = c.sp[2].largest[di];
        let Some(k) = &c.sp[2].keys[di] else { cx.meta.note(&Q_WHY, Val::U(4)); return };
        let Some(u) = k.unmask(p, pn, largest) else { cx.meta.note(&Q_WHY, Val::U(5)); return };
        cx.meta.note(&Q_FIRST, Val::U(u.0 as u64)); cx.meta.note(&Q_PN, Val::U(u.1));
        let ph = u.0 & 4 != 0;
        let mut v = None;
        if ph == c.phase[di] { v = k.open(p, pn, u); }
        else if let Some(nk) = k.next() {
            v = nk.open(p, pn, u);
            if v.is_some() { c.phase[di] = ph; c.prev[di] = c.sp[2].keys[di].replace(nk); }
            else if let Some(o) = &c.prev[di] { v = o.open(p, pn, u); }
        }
        let Some(v) = v else { cx.meta.note(&Q_WHY, Val::U(1)); return };
        c.sp[2].largest[di] = largest.max(Some(u.1));
        c.frames(&v, 2, cx);
        cx.meta.note(&Q_PLAIN, Val::Y(v.into()));
    }
}
impl Conn {
    fn frames(&mut self, d: &[u8], si: usize, cx: &mut FrameCx) {
        let di = cx.dir as usize & 1;
        let (mut o, mut idx) = (0, 0u64);
        while let Ok((_, f, e)) = walk(d, o) {
            match f {
                Fr::Crypto(off, a, n) => {
                    cx.meta.note(&Q_CRYPTO, Val::U(idx));
                    let (v, parts) = self.sp[si].crypto[di].add(off, &d[a..a + n], cx.pkt);
                    if !v.is_empty() {
                        if parts.len() > 1 { for (p, n) in parts { cx.meta.note(&N_FRAG, Val::U((p as u64) << 32 | n as u64)); } }
                        let msgs = self.sp[si].hs[di].feed(&v, cx.pkt, &mut cx.meta);
                        for m in msgs { self.message(&m, cx); }
                        cx.meta.note(&Q_SUITE, Val::U(self.sess.suite as u64));
                        cx.meta.note(&Q_CDATA, Val::Y(v.into()));
                    }
                }
                Fr::Stream(id, off, a, n) => if self.sess.alpn.as_deref().or(self.sess.offer.as_deref()).is_some_and(|a| a == "h3" || a.starts_with("h3-")) {
                    cx.meta.note(&Q_STREAM, Val::U(idx));
                    self.h3.feed(cx.dir, id, off, &d[a..a + n], cx.pkt, &mut cx.meta);
                },
                Fr::Cid(a, n) => if self.cids[di].len() < 64 && !self.cids[di].iter().any(|x| x == &d[a..a + n]) { self.cids[di].push(d[a..a + n].to_vec()); },
                _ => {}
            }
            idx += 1;
            o = e;
            if o >= d.len() { break; }
        }
    }
    fn message(&mut self, m: &[u8], cx: &mut FrameCx) {
        let v2 = self.ver as u64 == V2;
        match m[0] {
            1 => if self.sess.hello(cx.dir, 1, &m[4..], false).is_some() && self.sess.early {
                if let Some(s) = cx.keys.get(&self.sess.cr, "CLIENT_EARLY_TRAFFIC_SECRET") { self.early = [0x1301, 0x1303, 0x1302, 0x1304].iter().filter_map(|i| Keys::new(super::crypt::suite(*i)?, s, v2)).collect(); }
            },
            2 => {
                if self.sess.hello(cx.dir, 2, &m[4..], false).is_none_or(|f| f.hrr) { return; }
                let c = self.sess.client as usize & 1;
                let k = |l| Keys::new(self.sess.suite()?, cx.keys.get(&self.sess.cr, l)?, v2);
                let (a, b, x, y) = (k("CLIENT_HANDSHAKE_TRAFFIC_SECRET"), k("SERVER_HANDSHAKE_TRAFFIC_SECRET"), k("CLIENT_TRAFFIC_SECRET_0"), k("SERVER_TRAFFIC_SECRET_0"));
                self.sp[1].keys[c] = a; self.sp[1].keys[1 - c] = b; self.sp[2].keys[c] = x; self.sp[2].keys[1 - c] = y;
            }
            8 => if let Some(a) = ee_facts(&m[4..]).alpn { self.sess.alpn = Some(a); },
            _ => {}
        }
    }
}

/// What the decoder needs from a frame; offsets are into the packet payload.
enum Fr { Pad, Crypto(u64, usize, usize), Stream(u64, u64, usize, usize), Cid(usize, usize), Other }
/// Steps over one frame: type, details, end offset.
fn walk(d: &[u8], o: usize) -> R<(u64, Fr, usize)> {
    let (t, k) = varint(d, o)?;
    let mut p = o + k;
    let mut v = || -> R<u64> { let (x, k) = varint(d, p)?; p += k; Ok(x) };
    let mut f = Fr::Other;
    let mut skip = 0u64;
    match t {
        0 => { let n = d[o..].iter().take_while(|b| **b == 0).count(); return Ok((0, Fr::Pad, o + n)); }
        1 | 30 | 31 | 0xac => {}
        2 | 3 => { v()?; v()?; let n = v()?; v()?; for _ in 0..n { v()?; v()?; } if t == 3 { v()?; v()?; v()?; } }
        4 => { v()?; v()?; v()?; }
        5 | 17 | 21 => { v()?; v()?; }
        16 | 18 | 19 | 20 | 22 | 23 | 25 | 0x2f5 => { v()?; }
        6 => { let (a, n) = (v()?, v()?); f = Fr::Crypto(a, p, n as usize); skip = n; }
        7 => skip = v()?,
        8..=15 => { let id = v()?; let off = if t & 4 != 0 { v()? } else { 0 }; let n = if t & 2 != 0 { v()? } else { (d.len() - p) as u64 }; f = Fr::Stream(id, off, p, n as usize); skip = n; }
        24 => { v()?; v()?; let n = *d.get(p).ok_or(Short)? as usize; f = Fr::Cid(p + 1, n); skip = 17 + n as u64; }
        26 | 27 => skip = 8,
        28 => { v()?; v()?; skip = v()?; }
        29 => { v()?; skip = v()?; }
        0x30 => skip = (d.len() - p) as u64,
        0x31 => skip = v()?,
        0xaf => { v()?; v()?; v()?; v()?; }
        0x9f81a6 => { v()?; skip = 6; }
        0x9f81a7 => { v()?; skip = 18; }
        _ => return Err(Short),
    }
    let e = p.checked_add(skip as usize).filter(|e| *e <= d.len()).ok_or(Short)?;
    Ok((t, f, e))
}

/// Reassembly nodes shared by CRYPTO and STREAM data.
pub fn fragments<'a>(cx: &mut Cx<'a>, m: Notes<'a>, crypto: bool, b: Buf<'a>) {
    let v: Vec<u64> = m.0.iter().filter(|k| std::ptr::eq(k.0, &N_FRAG)).filter_map(|k| if let Val::U(x) = k.1 { Some(x) } else { None }).collect();
    if v.is_empty() { return; }
    let n = cx.gen(if crypto { &CFR_S } else { &FR_S }, Value::None);
    if cx.full() {
        let mut s = String::new();
        for (i, x) in v.iter().enumerate() { let _ = write!(s, "{}#{}({})", if i > 0 { ", " } else { "" }, (x >> 32) + 1, x & 0xffff_ffff); }
        label!(cx, n, "{} Reassembled QUIC {} Data Fragments ({} bytes): {s}", v.len(), if crypto { "CRYPTO" } else { "STREAM" }, b.len());
    }
    cx.open();
    let mut o = 0;
    for x in &v {
        let l = x & 0xffff_ffff;
        let i = cx.gen(if crypto { &CFR } else { &FR }, Value::U((x >> 32) + 1));
        label!(cx, i, "Frame: {}, payload: {o}-{} ({l} bytes)", (x >> 32) + 1, (o + l).saturating_sub(1));
        o += l;
    }
    cx.gen(if crypto { &CFR_N } else { &FR_N }, Value::U(v.len() as u64));
    if !crypto { cx.gen(&FR_LEN, Value::U(b.len() as u64)); cx.gen(&FR_DATA, Value::Y(b.d)); }
    cx.close();
}

fn quic<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let all: &'a [(&'static Field, Val)] = cx.pdu.and_then(|p| p.meta.as_deref()).map_or(&[], |m| &m.kv);
    let is = |k: &(&'static Field, Val), f: &'static Field| std::ptr::eq(k.0, f);
    let mut o = 0;
    let mut i = 0;
    while o < b.len() {
        // This packet's notes run up to the next packet's.
        while i < all.len() && !is(&all[i], &Q_PKT) { i += 1; }
        let e = all.get(i + 1..).and_then(|x| x.iter().position(|k| is(k, &Q_PKT))).map_or(all.len(), |n| i + 1 + n);
        let m = Notes(all.get(i..e).unwrap_or(&[]));
        i = e;
        let end = if b.d[o] & 0x80 != 0 { Hdr::long(b.d, o).map_or(b.len(), |h| h.end) } else { b.len() };
        cx.depth = 0;
        let p = b.sub(o, end - o);
        let l = cx.layer(&QUIC, p, p.len());
        packet(cx, p, m)?;
        cx.depth = 1;
        o = end;
        if m.num(&Q_PAD).is_some_and(|x| x as usize == o) { cx.set_len(l, b.len() - o + p.len()); cx.expert(Sev::Note, "Protocol", "(Random) padding data appended to the datagram"); break; }
    }
    Ok(())
}
fn packet<'a>(cx: &mut Cx<'a>, b: Buf<'a>, m: Notes<'a>) -> R {
    let mut info = String::new();
    cx.gen(&PLEN, Value::U(b.len() as u64));
    let r = if b.u8(0)? & 0x80 != 0 { long(cx, b, m, &mut info) } else { short(cx, b, m, &mut info) };
    info!(cx, "{info}");
    r
}
fn cid(cx: &mut Cx, i: &mut String, n: &str, d: &[u8]) { if cx.wants_info() && !d.is_empty() { let _ = write!(i, ", {n}={}", hexstr(d)); } }
/// Header bits as they are without header protection.
fn clear_bits<'a>(cx: &mut Cx<'a>, b: Buf<'a>, first: u64, l: &[(&'static Field, u64)]) {
    for (f, m) in l { let n = cx.nodes.len(); cx.bits_of(f, b, 0, 1, *m, first); if n < cx.nodes.len() { cx.flag(n, GENERATED); } }
}
fn long<'a>(cx: &mut Cx<'a>, b: Buf<'a>, m: Notes<'a>, info: &mut String) -> R {
    let h = Hdr::long(b.d, 0)?;
    cx.bits(&FORM, b, 0, 1, 0x80)?;
    let v2 = h.ver as u64 == V2;
    let first = m.num(&Q_FIRST);
    if h.ty > 3 { cx.bits(&UNUSED, b, 0, 1, 0x7f)?; }
    else {
        if h.ty != 3 { cx.bits(&FIXED, b, 0, 1, 0x40)?; }
        cx.bits(if v2 { &LTYPE2 } else { &LTYPE }, b, 0, 1, 0x30)?;
        if let Some(f) = first { clear_bits(cx, b, f, &[(&LRES, 0x0c), (&PNLEN, 3)]); }
    }
    let n = cx.nodes.len();
    cx.be(&VERSION, b, 1, 4)?;
    if h.ty == 5 && cx.full() && n < cx.nodes.len() { append!(cx, n, " (Forcing Version Negotiation)"); }
    cx.be(&DCIL, b, 5, 1)?; if h.dcid.1 > 0 { cx.bytes(&DCID, b, h.dcid.0, h.dcid.1)?; }
    cx.be(&SCIL, b, h.scid.0 - 1, 1)?; if h.scid.1 > 0 { cx.bytes(&SCID, b, h.scid.0, h.scid.1)?; }
    info.push_str(match h.ty { 0 => "Initial", 1 => "0-RTT", 2 => "Handshake", 3 => "Retry", 4 => "Version Negotiation", _ => "Forcing Version Negotiation" });
    cid(cx, info, "DCID", &b.d[h.dcid.0..h.dcid.0 + h.dcid.1]); cid(cx, info, "SCID", &b.d[h.scid.0..h.scid.0 + h.scid.1]);
    let mut o = h.pn;
    match h.ty {
        4 => { while o < b.len() { let k = cx.nodes.len(); let v = cx.be(&SUPPORTED, b, o, 4)?; if forcing(v as u32) && k < cx.nodes.len() { append!(cx, k, " (GREASE)"); } o += 4; } return Ok(()); }
        5 => { if o < b.len() { cx.expert(Sev::Note, "Protocol", "Data appended after a Forcing VN can't be decrypted"); cx.bytes(&PAYLOAD, b, o, b.len() - o)?; } return Ok(()); }
        3 => {
            if h.ver & 0xff00_0000 == 0xff00_0000 && h.ver < 0xff000019 { let n = cx.be(&ODCIL, b, o, 1)? as usize; cx.bytes(&ODCID, b, o + 1, n)?; o += 1 + n; cx.bytes(&RTOKEN, b, o, b.len() - o)?; return Ok(()); }
            let n = b.len().checked_sub(o + 16).ok_or(Short)?;
            cx.bytes(&RTOKEN, b, o, n)?; cx.bytes(&RTAG, b, o + n, 16)?;
            return Ok(());
        }
        0 => { let (t, n) = h.token; let k = h.scid.0 + h.scid.1; cx.add(&TOKLEN, b, k, t - k, Value::U(n as u64)); if n > 0 { cx.bytes(&TOKEN, b, t, n)?; } }
        _ => {}
    }
    let (l, _) = varint(b.d, h.len.0)?;
    cx.add(&LENGTH, b, h.len.0, h.len.1, Value::U(l));
    let n = if let (Some(f), Some(p)) = (first, m.num(&Q_PN)) { let n = (f & 3) as usize + 1; let i = cx.add(&PN, b, o, n, Value::U(p)); cx.flag(i, GENERATED); let _ = write!(info, ", PKN: {p}"); n } else { 0 };
    if n > 0 { cx.bytes(&PAYLOAD, b, o + n, b.len().saturating_sub(o + n))?; }
    payload(cx, b.at(o), m, info)
}
fn short<'a>(cx: &mut Cx<'a>, b: Buf<'a>, m: Notes<'a>, info: &mut String) -> R {
    let first = m.num(&Q_FIRST);
    let n = m.num(&Q_CIDL).unwrap_or(0) as usize;
    let id = b.bytes(1, n)?;
    let t = cx.add(&SHORT, b, 0, b.len(), Value::None);
    let pn = m.num(&Q_PN);
    if cx.full() { if n > 0 { append!(cx, t, " DCID={}", hexstr(id)); } if let Some(p) = pn { append!(cx, t, " PKN={p}"); } }
    cx.open();
    cx.bits(&FORM, b, 0, 1, 0x80)?; cx.bits(&FIXED, b, 0, 1, 0x40)?; cx.bits(&SPIN, b, 0, 1, 0x20)?;
    if let Some(f) = first { clear_bits(cx, b, f, &[(&SRES, 0x18), (&KPHASE, 4), (&PNLEN, 3)]); }
    if n > 0 { cx.bytes(&DCID, b, 1, n)?; }
    let _ = write!(info, "Protected Payload (KP{})", first.map_or(0, |f| f >> 2 & 1));
    cid(cx, info, "DCID", id);
    let mut o = 1 + n;
    if let (Some(p), Some(f)) = (pn, first) { let k = (f & 3) as usize + 1; let i = cx.add(&PN, b, o, k, Value::U(p)); cx.flag(i, GENERATED); let _ = write!(info, ", PKN: {p}"); o += k; cx.bytes(&PROTECTED, b, o, b.len().saturating_sub(o))?; }
    cx.close();
    payload(cx, b.at(o), m, info)
}
/// Decrypted frames, or why there are none.
fn payload<'a>(cx: &mut Cx<'a>, rest: Buf<'a>, m: Notes<'a>, info: &mut String) -> R {
    let Some(p) = m.bytes(&Q_PLAIN) else {
        match m.num(&Q_WHY) {
            Some(1) => { cx.expert(Sev::Warn, "Decryption", "Decryption failed: Decryption (checktag) failed: Checksum error"); return Ok(()); }
            Some(3) => cx.expert(Sev::Warn, "Decryption", "Failed to create decryption context: Secrets are not available"),
            Some(4) => cx.expert(Sev::Warn, "Decryption", "Failed to create decryption context: Missing TLS handshake, unsupported ciphers or padding"),
            Some(5) => cx.expert(Sev::Warn, "Decryption", "Failed to decrypt packet number"),
            _ => cx.expert(Sev::Warn, "Decryption", "Failed to create decryption context: Unable to retrieve cipher information"),
        }
        if !rest.is_empty() { cx.bytes(&REMAINING, rest, 0, rest.len())?; }
        return Ok(());
    };
    let d = cx.source("Decrypted QUIC", p);
    let (mut o, mut idx) = (0, 0u64);
    let mut later: Vec<(Notes<'a>, u64, usize)> = vec![];
    let mut parts: Vec<String> = vec![];
    let is = |k: &(&'static Field, Val), f: &'static Field| std::ptr::eq(k.0, f);
    while o < d.len() {
        let Ok((t, f, e)) = walk(d.d, o) else {
            let (t, k) = varint(d.d, o)?;
            let n = cx.add(&FRAME, d, o, d.len() - o, Value::None); label!(cx, n, "Unknown");
            cx.open(); cx.add(&FTYPE, d, o, k, Value::U(t)); cx.expert(Sev::Note, "Undecoded", "Unknown Frame Type"); cx.close();
            break;
        };
        // Notes the decoder left for this frame.
        let nt = m.0.iter().position(|k| (is(k, &Q_CRYPTO) || is(k, &Q_STREAM)) && matches!(k.1, Val::U(x) if x == idx)).map_or(Notes(&[]), |a| {
            let n = m.0[a + 1..].iter().position(|k| is(k, &Q_CRYPTO) || is(k, &Q_STREAM) || is(k, &Q_PLAIN)).unwrap_or(m.0.len() - a - 1);
            Notes(&m.0[a..a + 1 + n])
        });
        let b = d.sub(o, e - o);
        let mut s = frame_abbr(t).to_string();
        if let 4 | 5 | 8..=15 | 17 | 21 = t { let (_, k) = varint(b.d, 0)?; let _ = write!(s, "({})", varint(b.d, k)?.0); }
        parts.push(s);
        let depth = cx.depth;
        frame(cx, b, t, &f, nt, m)?;
        cx.depth = depth;
        if let Fr::Stream(id, ..) = f { if nt.get(&http3::N_DATA).is_some() { later.push((nt, id, parts.len() - 1)); } }
        o = e; idx += 1;
    }
    // HTTP/3 goes into its own layer and takes over the summary from its first message on.
    if !later.is_empty() {
        let depth = std::mem::replace(&mut cx.depth, 0);
        let whole = cx.source("Reassembled QUIC stream", later[0].0.bytes(&http3::N_DATA).unwrap_or(&[]));
        let len = whole.len();
        cx.layer(&http3::HTTP3, whole, len);
        let mut out: Vec<String> = vec![];
        let mut next = 0;
        for (nt, id, at) in later {
            cx.depth = 1;
            let s = http3::stream(cx, nt, id, false);
            if s.is_empty() { continue; }
            if !out.is_empty() { out.extend_from_slice(&parts[next..=at]); }
            out.push(s); next = at + 1;
        }
        cx.depth = depth;
        if !out.is_empty() { out.extend_from_slice(&parts[next..]); parts = out; info.clear(); }
    }
    for s in parts.iter().filter(|s| !s.is_empty()) { if !info.is_empty() { info.push_str(", "); } info.push_str(s); }
    Ok(())
}
/// Adds consecutive varints under the given fields; returns the next offset.
fn vars<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, fs: &[&'static Field]) -> R<usize> { for f in fs { let (v, k) = varint(b.d, o)?; cx.add(f, b, o, k, Value::U(v)); o += k; } Ok(o) }
fn frame<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u64, f: &Fr, nt: Notes<'a>, _m: Notes<'a>) -> R {
    let n = cx.add(&FRAME, b, 0, b.len(), Value::None);
    let nm = frame_name(t).unwrap_or("Unknown");
    label!(cx, n, "{nm}");
    cx.open();
    let (_, mut o) = varint(b.d, 0)?;
    cx.add(&FTYPE, b, 0, o, Value::U(t));
    match t {
        0 => { cx.gen(&PADLEN, Value::U(b.len() as u64)); label!(cx, n, "PADDING Length: {}", b.len()); }
        2 | 3 => {
            let (c, _) = { let (_, k) = varint(b.d, o)?; let (_, k2) = varint(b.d, o + k)?; varint(b.d, o + k + k2)? };
            o = vars(cx, b, o, &[&ACK_L, &ACK_D, &ACK_C, &ACK_F])?;
            for _ in 0..c { o = vars(cx, b, o, &[&ACK_G, &ACK_R])?; }
            if t == 3 { vars(cx, b, o, &[&ACK_E0, &ACK_E1, &ACK_CE])?; }
        }
        4 | 5 => {
            let (id, k) = varint(b.d, o)?; let (e, _) = varint(b.d, o + k)?;
            if t == 4 { vars(cx, b, o, &[&RS_ID, &RS_ERR, &RS_FIN])?; } else { vars(cx, b, o, &[&SS_ID, &SS_ERR])?; }
            label!(cx, n, "{nm} id={id} Error code: {e:#x}");
        }
        6 => {
            o = vars(cx, b, o, &[&C_OFF, &C_LEN])?;
            cx.add(&C_DATA, b, o, b.len() - o, Value::None);
            if let Some(y) = nt.bytes(&Q_CDATA) {
                let y = cx.source("Reassembled QUIC CRYPTO", y);
                fragments(cx, nt, true, y);
                if cx.mode != Mode::Columns {
                    let r = cx.add(&tls::TLS, y, 0, y.len(), Value::None);
                    cx.open();
                    let keep = std::mem::take(&mut cx.info);
                    tls::handshake(cx, nt, y, Ctx { ver: 0x0304, suite: nt.num(&Q_SUITE).unwrap_or(0) as u16, proto: 'q' }, r, "TLSv1.3")?;
                    cx.info = keep;
                }
            }
        }
        7 => { o = vars(cx, b, o, &[&NT_LEN])?; cx.bytes(&NT_TOK, b, o, b.len() - o)?; }
        8..=15 => {
            cx.open(); cx.bits(&ST_FIN, b, 0, 1, 1)?; cx.bits(&ST_LENB, b, 0, 1, 2)?; cx.bits(&ST_OFFB, b, 0, 1, 4)?; cx.close();
            let Fr::Stream(id, off, _, l) = *f else { return Ok(()) };
            let (_, k) = varint(b.d, o)?;
            cx.add(&ST_ID, b, o, k, Value::U(id));
            cx.open(); cx.bits_of(&ST_INI, b, o, k, 1, id); cx.bits_of(&ST_DIR, b, o, k, 2, id); cx.close();
            o += k;
            if t & 4 != 0 { o = vars(cx, b, o, &[&ST_OFF])?; }
            if t & 2 != 0 { o = vars(cx, b, o, &[&ST_LEN])?; }
            cx.bytes(&ST_DATA, b, o, l)?;
            label!(cx, n, "STREAM id={id} fin={} off={off} len={l} dir={} origin={}", t & 1, ST_DIR.lookup(id >> 1 & 1).unwrap_or(""), ST_INI.lookup(id & 1).unwrap_or(""));
        }
        16 => { vars(cx, b, o, &[&MD])?; }
        17 => { label!(cx, n, "{nm} id={}", varint(b.d, o)?.0); vars(cx, b, o, &[&MSD_ID, &MSD])?; }
        18 | 19 => { vars(cx, b, o, &[&MS])?; }
        20 => { vars(cx, b, o, &[&SB])?; }
        21 => { label!(cx, n, "{nm} id={}", varint(b.d, o)?.0); vars(cx, b, o, &[&SDB_ID, &SB])?; }
        22 | 23 => { vars(cx, b, o, &[&SIB])?; }
        24 => { o = vars(cx, b, o, &[&NC_SEQ, &NC_RET])?; let k = cx.be(&NC_LEN, b, o, 1)? as usize; cx.bytes(&NC_CID, b, o + 1, k)?; cx.bytes(&NC_TOK, b, o + 1 + k, 16)?; }
        25 => { vars(cx, b, o, &[&RC_SEQ])?; }
        26 => { cx.bytes(&P_CHAL, b, o, 8)?; }
        27 => { cx.bytes(&P_RESP, b, o, 8)?; }
        28 | 29 => {
            let (e, _) = varint(b.d, o)?;
            o = vars(cx, b, o, &[if t == 28 { &CC_ERR } else { &CC_APP }])?;
            let en = if t == 28 { transport_error(e) } else { None };
            match en { Some(s) => label!(cx, n, "{nm} Error code: {s}"), None => label!(cx, n, "{nm} Error code: {e:#x}") }
            if t == 28 {
                if e >> 8 == 1 { cx.add(&CC_TLS, b, o - 1, 1, Value::U(e & 0xff)); append!(cx, n, " ({})", CC_TLS.lookup(e & 0xff).unwrap_or("Unknown")); }
                o = vars(cx, b, o, &[&CC_FT])?;
            }
            o = vars(cx, b, o, &[&CC_RLEN])?;
            if o < b.len() { cx.str(&CC_REASON, b, o, b.len() - o)?; }
        }
        0x30 | 0x31 => { if t == 0x31 { o = vars(cx, b, o, &[&DG_LEN])?; } cx.bytes(&DG, b, o, b.len() - o)?; }
        0xaf => { vars(cx, b, o, &[&AF_SEQ, &AF_THR, &AF_MAX, &AF_REO])?; }
        0x2f5 => { vars(cx, b, o, &[&TS])?; }
        0x9f81a6 => { o = vars(cx, b, o, &[&OA_SEQ])?; cx.ip4(&OA_IP4, b, o)?; cx.be(&OA_PORT, b, o + 4, 2)?; }
        0x9f81a7 => { o = vars(cx, b, o, &[&OA_SEQ])?; cx.ip6(&OA_IP6, b, o)?; cx.be(&OA_PORT, b, o + 16, 2)?; }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::{unhex, KeyLog};
    fn h(s: &str) -> Vec<u8> { unhex(&s.replace([' ', '\n'], "")).unwrap() }
    #[test]
    fn rfc9001_initial_keys() {
        // RFC 9001 appendix A.1.
        let [c, s] = initial_keys(1, &h("8394c8f03e515708")).unwrap();
        assert_eq!(c.secret, h("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
        assert_eq!((c.iv, c.hp), (h("fa044b2f42a3fd3b46fb255c"), h("9f50449e04a0e810283a1e9933adedd2")));
        assert_eq!((s.iv, s.hp), (h("0ac1493ca1905853b0bba03e"), h("c206b8d9b9f0f37644430b490eeaa314")));
        // RFC 9369 appendix A.1.
        let [c, _] = initial_keys(V2 as u32, &h("8394c8f03e515708")).unwrap();
        assert_eq!((c.iv, c.hp), (h("91f73e2351d8fa91660e909f"), h("45b95e15235d6f45a6b19cbcb0294ba9")));
    }
    #[test]
    fn rfc9001_server_initial() {
        // RFC 9001 appendix A.3.
        let p = h("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
        let [_, k] = initial_keys(1, &h("8394c8f03e515708")).unwrap();
        let hd = Hdr::long(&p, 0).unwrap();
        let u = k.unmask(&p, hd.pn, None).unwrap();
        assert_eq!((u.0, u.1, u.2), (0xc1, 1, 2));
        let v = k.open(&p, hd.pn, u).unwrap();
        assert!(v.starts_with(&h("02000000000600405a020000560303eefce7f7b37ba1d163")));
    }
    #[test]
    fn rfc9001_chacha_short() {
        // RFC 9001 appendix A.5.
        let k = Keys::new(super::super::crypt::suite(0x1303).unwrap(), &h("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"), false).unwrap();
        assert_eq!(k.hp, h("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"));
        let p = h("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
        let u = k.unmask(&p, 1, Some(654360563)).unwrap();
        assert_eq!((u.0, u.1, u.2), (0x42, 654360564, 3));
        assert_eq!(k.open(&p, 1, u).unwrap(), [1]);
        assert!(k.next().is_some());
    }
    #[test]
    fn packet_numbers() { assert_eq!(full_pn(Some(0xa82f30ea), 0x9b32, 16), 0xa82f9b32); assert_eq!(full_pn(None, 7, 8), 7); }
    #[test]
    fn garbage() {
        let keys = KeyLog::default();
        let mut d = Dec::default();
        let mut x = 1u32;
        for n in 0..3000usize {
            let mut p: Vec<u8> = (0..n % 97).map(|_| { x = x.wrapping_mul(1103515245).wrapping_add(12345); (x >> 16) as u8 }).collect();
            if n % 2 == 0 && p.len() > 5 { p[0] |= 0xc0; p[1..5].copy_from_slice(&[0, 0, 0, 1]); p[5] &= 7; }
            let _ = is_quic(&p);
            let _ = walk(&p, 0);
            let mut cx = FrameCx { dir: (x & 1) as u8, pkt: 0, ts: 0, datagram: true, ports: (1, 443), keys: &keys, meta: Meta::default(), switch: None };
            d.frame(&p, &mut cx);
        }
    }
}
