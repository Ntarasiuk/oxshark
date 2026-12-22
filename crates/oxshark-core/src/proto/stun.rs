//! STUN/TURN (RFC 5389, 8489, 8656, 5780, 8445) and classic STUN (RFC 3489).
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

const COOKIE: u32 = 0x2112_a442;
const METHOD: &[(u64, &str)] = &[(1, "Binding"), (2, "SharedSecret"), (3, "Allocate"), (4, "Refresh"), (6, "Send"), (7, "Data"), (8, "CreatePermission"), (9, "Channel-Bind"), (10, "Connect"), (11, "ConnectionBind"), (12, "ConnectionAttempt"), (0x80, "GooglePing")];
const FAM: &[(u64, &str)] = &[(1, "IPv4"), (2, "IPv6")];
const CLASS: &[(u64, &str)] = &[(0, "Request"), (1, "Indication"), (0x10, "Success Response"), (0x11, "Error Response")];
fields! {
    STUN = proto("stun", "Session Traversal Utilities for NAT", "STUN");
    CHAN = hex("stun.channel", "Channel Number", 4);
    TCPL = uint("stun.tcp_frame_length", "TCP Frame Length");
    TYPE = hex("stun.type", "Message Type", 4);
    T_C = hex("stun.type.class", "Message Class", 4).vals(CLASS);
    T_M = hex("stun.type.method", "Message Method", 4).vals(METHOD);
    T_A = hex("stun.type.method-assignment", "Message Method Assignment", 4).vals(&[(0, "IETF Review"), (1, "Designated Expert")]);
    LEN = uint("stun.length", "Message Length");
    MAGIC = bytes("stun.cookie", "Message Cookie");
    ID = bytes("stun.id", "Message Transaction ID");
    ATTRS = none("stun.attributes", "Attributes");
    ATTR = hex("stun.attribute", "Attribute Type", 4).vals_fn(attr);
    RIN = framenum("stun.response-in", "Response In");
    RTO = framenum("stun.response-to", "Request In");
    TIME = duration("stun.time", "Time");
    DUP = framenum("stun.reqduplicate", "Duplicated original message in");
    NETV = uint("stun.network_version", "STUN Network Version").vals(&[(1, "MS-TURN"), (2, "RFC-3489"), (3, "RFC-5389/8489")]);
    A_T = hex("stun.att.type", "Attribute Type", 4).vals_fn(attr);
    A_C = hex("stun.att.type.comprehension", "Attribute Type Comprehension", 4).vals(&[(0, "Required"), (1, "Optional")]);
    A_A = hex("stun.att.type.assignment", "Attribute Type Assignment", 4).vals(&[(0, "IETF Review"), (1, "Designated Expert")]);
    A_L = uint("stun.att.length", "Attribute Length");
    F = hex("stun.att.family", "Protocol Family", 2).vals(FAM);
    IP4 = ipv4("stun.att.ipv4", "IP");
    IP6 = ipv6("stun.att.ipv6", "IP");
    PORT = uint("stun.att.port", "Port");
    USER = string("stun.att.username", "Username");
    PASS = bytes("stun.att.password", "Password");
    PAD = uint("stun.att.padding", "Padding");
    HMAC = bytes("stun.att.hmac", "HMAC-SHA1");
    CRC = hex("stun.att.crc32", "CRC-32", 8);
    CRCS = uint("stun.att.crc32.status", "CRC-32 Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    E_C = uint("stun.att.error.class", "Error Class");
    E_N = uint("stun.att.error", "Error Code");
    E_R = string("stun.att.error.reason", "Error Reason Phrase");
    REALM = string("stun.att.realm", "Realm");
    NONCE = string("stun.att.nonce", "Nonce");
    UNK = hex("stun.att.unknown", "Unknown Attribute", 4);
    X4 = bytes("stun.att.ipv4-xord", "IP (XOR-d)");
    X6 = bytes("stun.att.ipv6-xord", "IP (XOR-d)");
    XP = bytes("stun.att.port-xord", "Port (XOR-d)");
    I_T = uint("stun.att.icmp.type", "ICMP type");
    I_C = uint("stun.att.icmp.code", "ICMP code");
    SOFT = string("stun.att.software", "Software");
    PRIO = uint("stun.att.priority", "Priority");
    TIE = bytes("stun.att.tie-breaker", "Tie breaker");
    LIFE = uint("stun.att.lifetime", "Lifetime");
    C_I = boolean("stun.att.change-ip", "Change IP");
    C_P = boolean("stun.att.change-port", "Change Port");
    ALG = uint("stun.att.pw_alg", "Password Algorithm").vals(&[(0, "Reserved"), (1, "MD5"), (2, "SHA-256")]);
    ALGL = uint("stun.att.pw_alg_len", "Password Algorithm Length");
    ALGD = bytes("stun.att.pw_alg_data", "Password Algorithm Data");
    EVEN = uint("stun.att.even-port.reserve-next", "Reserve next").vals(&[(0, "Do not reserve next port"), (1, "Reserve next port number")]);
    CACHE = uint("stun.att.cache-timeout", "Cache timeout");
    TOKEN = bytes("stun.att.token", "Token");
    VALUE = bytes("stun.value", "Value");
    RES = bytes("stun.att.reserved", "Reserved");
    TRANS = hex("stun.att.transp", "Transport", 2).vals_fn(ip_proto);
    CNUM = hex("stun.att.channelnum", "Channel-Number", 4);
    COOK = hex("stun.att.magic_cookie", "Magic Cookie", 8);
    BW = uint("stun.port.bandwidth", "Bandwidth");
    MSV = uint("stun.att.ms.version", "MS Version");
    GNI = uint("stun.att.google.network_id", "Google Network ID");
    GNC = uint("stun.att.google.network_cost", "Google Network Cost");
    OLD = proto("classicstun", "Simple Traversal of UDP Through NAT", "CLASSIC-STUN");
    O_T = hex("classicstun.type", "Message Type", 4).vals(OTYPE);
    O_L = hex("classicstun.length", "Message Length", 4);
    O_ID = bytes("classicstun.id", "Message Transaction ID");
    O_AT = none("classicstun.att", "Attributes");
    O_IN = framenum("classicstun.response_in", "Response In");
    O_TO = framenum("classicstun.response_to", "Request In");
    O_TM = duration("classicstun.time", "Time");
    O_A = hex("classicstun.att.type", "Attribute Type", 4).vals(OATT);
    O_AL = uint("classicstun.att.length", "Attribute Length");
    O_V = bytes("classicstun.att.value", "Value");
    O_F = hex("classicstun.att.family", "Protocol Family", 4).vals(FAM);
    O_4 = ipv4("classicstun.att.ipv4", "IP");
    O_6 = ipv6("classicstun.att.ipv6", "IP");
    O_P = uint("classicstun.att.port", "Port");
    O_CI = boolean("classicstun.att.change.ip", "Change IP");
    O_CP = boolean("classicstun.att.change.port", "Change Port");
    O_U = hex("classicstun.att.unknown", "Unknown Attribute", 4);
    O_EC = uint("classicstun.att.error.class", "Error Class");
    O_EN = uint("classicstun.att.error", "Error Code");
    O_ER = string("classicstun.att.error.reason", "Error Reason Phase");
    O_X4 = ipv4("classicstun.att.ipv4-xord", "IP (XOR-d)");
    O_X6 = ipv6("classicstun.att.ipv6-xord", "IP (XOR-d)");
    O_XP = uint("classicstun.att.port-xord", "Port (XOR-d)");
    O_S = string("classicstun.att.server", "Server version");
    O_LT = uint("classicstun.att.lifetime", "Lifetime");
    O_MC = hex("classicstun.att.magic.cookie", "Magic Cookie", 8);
    O_BW = uint("classicstun.att.bandwidth", "Bandwidth");
    O_D = bytes("classicstun.att.data", "Data");
}
const OTYPE: &[(u64, &str)] = &[(1, "Binding Request"), (0x101, "Binding Response"), (0x111, "Binding Error Response"), (2, "Shared Secret Request"), (0x102, "Shared Secret Response"), (0x112, "Shared Secret Error Response"), (0x1112, "Shared Secret Error Response"), (3, "Allocate Request"), (0x103, "Allocate Response"), (0x113, "Allocate Error Response"), (4, "Send Request"), (0x104, "Send Response"), (0x114, "Send Error Response"), (0x115, "Data Indication"), (6, "Set Active Destination Request"), (0x106, "Set Active Destination Response"), (0x116, "Set Active Destination Error Response")];
const OATT: &[(u64, &str)] = &[(1, "MAPPED-ADDRESS"), (2, "RESPONSE-ADDRESS"), (3, "CHANGE-REQUEST"), (4, "SOURCE-ADDRESS"), (5, "CHANGED-ADDRESS"), (6, "USERNAME"), (7, "PASSWORD"), (8, "MESSAGE-INTEGRITY"), (9, "ERROR-CODE"), (0xb, "REFLECTED-FROM"), (0xd, "LIFETIME"), (0xe, "ALTERNATE_SERVER"), (0xf, "MAGIC_COOKIE"), (0x10, "BANDWIDTH"), (0x11, "DESTINATION_ADDRESS"), (0x12, "REMOTE_ADDRESS"), (0x13, "DATA"), (0x14, "NONCE"), (0x15, "REALM"), (0x16, "REQUESTED_ADDRESS_TYPE"), (0x8020, "XOR_MAPPED_ADDRESS"), (0x8021, "XOR_ONLY"), (0x8022, "SERVER")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&STUN, stun).on(&[On(Udp, 3478), On(Tcp, 3478), HeurUdp, HeurTcp]).heur(ok).decoder(|| Box::new(Dec::default())),
    Dissector::new(&OLD, classic).on(&[HeurUdp]).heur(classic_ok).decoder(|| Box::new(Old::default())),
] };
fn attr(v: u64) -> Option<&'static str> {
    Some(match v {
        1 => "MAPPED-ADDRESS", 2 => "RESPONSE_ADDRESS", 3 => "CHANGE_REQUEST", 4 => "SOURCE_ADDRESS", 5 => "CHANGED_ADDRESS", 6 => "USERNAME", 7 => "PASSWORD", 8 => "MESSAGE-INTEGRITY", 9 => "ERROR-CODE", 0xa => "UNKNOWN-ATTRIBUTES", 0xb => "REFLECTED-FROM", 0xc => "CHANNEL-NUMBER", 0xd => "LIFETIME", 0xf => "MAGIC-COOKIE", 0x10 => "BANDWIDTH", 0x11 => "DESTINATION-ADDRESS", 0x12 => "XOR-PEER-ADDRESS", 0x13 => "DATA", 0x14 => "REALM", 0x15 => "NONCE", 0x16 => "XOR-RELAYED-ADDRESS", 0x17 => "REQUESTED-ADDRESS-FAMILY", 0x18 => "EVEN-PORT", 0x19 => "REQUESTED-TRANSPORT", 0x1a => "DONT-FRAGMENT", 0x1b => "ACCESS-TOKEN", 0x1c => "MESSAGE-INTEGRITY-SHA256", 0x1d => "PASSWORD-ALGORITHM", 0x1e => "USERHASH", 0x20 => "XOR-MAPPED-ADDRESS", 0x22 => "RESERVATION-TOKEN", 0x24 => "PRIORITY", 0x25 => "USE-CANDIDATE", 0x26 => "PADDING", 0x27 => "XOR-RESPONSE-TARGET", 0x28 => "XOR-REFELECTED-FROM", 0x2a => "CONNECTION-ID", 0x30 => "LEGACY-ICMP",
        0x8000 => "ADDITIONAL-ADDRESS-FAMILY", 0x8001 => "ADDRESS-ERROR-CODE", 0x8002 => "PASSWORD-ALGORITHMS", 0x8003 => "ALTERNATE-DOMAIN", 0x8004 => "ICMP", 0x8022 => "SOFTWARE", 0x8023 => "ALTERNATE-SERVER", 0x8025 => "TRANSACTION-TRANSMIT-COUNTER", 0x8027 => "CACHE-TIMEOUT", 0x8028 => "FINGERPRINT", 0x8029 => "ICE-CONTROLLED", 0x802a => "ICE-CONTROLLING", 0x802b => "RESPONSE-ORIGIN", 0x802c => "OTHER-ADDRESS", 0x802d => "ECN-CHECK-STUN", 0x802e => "THIRD-PARTY-AUTHORIZATION", 0x8030 => "MOBILITY-TICKET", 0xc000 => "CISCO-STUN-FLOWDATA", 0xc001 => "ENF-FLOW-DESCRIPTION", 0xc002 => "ENF-NETWORK-STATUS", 0xc057 => "GOOG-NETWORK-INFO", 0xc058 => "GOOG-LAST-ICE-CHECK-RECEIVED", 0xc059 => "GOOG-MISC-INFO", _ => return None,
    })
}
fn w(d: &[u8], o: usize) -> usize { u16::from_be_bytes([d[o], d[o + 1]]) as usize }
fn has_cookie(d: &[u8]) -> bool { d.len() >= 20 && d[0] & 0xc0 == 0 && w(d, 2) % 4 == 0 && d[4..8] == COOKIE.to_be_bytes() }
fn ok(d: &[u8]) -> bool {
    has_cookie(d) && w(d, 2) + 20 <= d.len()
        || d.len() >= 22 && has_cookie(&d[2..]) && w(d, 0) == w(d, 4) + 20
}
/// Data on a bound channel; only believed on flows already carrying STUN or on the STUN port.
fn is_chan(d: &[u8]) -> bool { d.len() >= 4 && (0x40..0x50).contains(&d[0]) && { let l = w(d, 2) + 4; l <= d.len() && d.len() - l < 4 } }
fn class(t: u16) -> u8 { ((t >> 4) & 1 | (t >> 4) & 0x10) as u8 }
fn method(t: u16) -> u16 { t & 0xf | (t & 0xe0) >> 1 | (t & 0x3e00) >> 2 }
/// Folds a transaction id into a map key.
fn key(d: &[u8]) -> u64 { d.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)) >> 1 }
#[derive(Default)]
struct Dec { m: Matcher }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 4 { return Frame::Need(4); }
        if is_chan(d) || !cx.datagram && (0x40..0x50).contains(&d[0]) { let n = w(d, 2) + 4; let n = if cx.datagram { d.len() } else { n.next_multiple_of(4) }; return if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }; }
        if d.len() < 20 { return if d[0] & 0xc0 == 0 && !cx.datagram { Frame::Need(20) } else { Frame::Reject }; }
        let (o, n) = if has_cookie(d) { (0, 20 + w(d, 2)) } else if d.len() >= 22 && has_cookie(&d[2..]) { (2, 2 + w(d, 0)) } else { return Frame::Reject };
        if d.len() < n { return if cx.datagram { Frame::Reject } else { Frame::Need(n) }; }
        let k = key(&d[o + 8..o + 20]); let c = class(w(d, o) as u16);
        if c == 0 { if let Some(r) = self.m.request(k, cx) { cx.meta.kv.push((&DUP, Val::U(r.pkt as u64 + 1))); } }
        else if c >= 0x10 { if let Some(Req { resp: Some(p), .. }) = self.m.response(k, cx, &RTO, Some(&TIME)) { cx.meta.kv.insert(0, (&DUP, Val::U(p as u64 + 1))); } }
        Frame::Pdu(n)
    }
}
fn addr(a: &[u8]) -> String { match a.len() { 4 => std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]).to_string(), _ => { let mut x = [0; 16]; x[..a.len().min(16)].copy_from_slice(&a[..a.len().min(16)]); std::net::Ipv6Addr::from(x).to_string() } } }
fn stun<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = if has_cookie(b.d) { 20 + w(b.d, 2) } else { b.len() };
    if n >= b.len() || !ok(b.sub(n, b.len() - n).d) { return message(cx, b); }
    let d = cx.depth; message(cx, b.sub(0, n))?; cx.depth = d;
    stun(cx, b.at(n))
}
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.u8(0)? & 0xc0 == 0x40 { return channel(cx, b); }
    if cx.pdu.is_none() && !ok(b.d) { cx.data(b); return Ok(()); }
    let n = cx.layer(&STUN, b, b.len());
    let mut b = b;
    if !has_cookie(b.d) && b.len() >= 22 { cx.be(&TCPL, b, 0, 2)?; b = b.at(2); }
    let t = b.be16(0)?; let len = b.be16(2)? as usize;
    let (c, m) = (class(t), method(t));
    let name = format!("{} {}", T_M.lookup(m as u64).unwrap_or("Unknown"), T_C.lookup(c as u64).unwrap_or(""));
    info!(cx, "{name}");
    let k = key(b.bytes(8, 12)?);
    if c == 0 { cx.link_response(k, &RTO, &RIN); }
    cx.add_meta();
    let x = cx.add(&TYPE, b, 0, 2, Value::U(t as u64)); label!(cx, x, "Message Type: 0x{t:04x} ({name})");
    cx.open();
    for (f, v, mask) in [(&T_C, c as u64, 0x110), (&T_M, m as u64, 0x3eef), (&T_A, (m >> 11) as u64, 0x2000)] { let x = cx.add(f, b, 0, 2, Value::U(v)); if x != NOP { cx.nodes[x].mask = mask; } }
    cx.close();
    cx.be(&LEN, b, 2, 2)?; cx.bytes(&MAGIC, b, 4, 4)?; cx.bytes(&ID, b, 8, 12)?; cx.gen(&NETV, Value::U(3));
    let _ = n;
    if len == 0 { return Ok(()); }
    cx.add(&ATTRS, b, 20, len, Value::None); cx.open();
    let end = (20 + len).min(b.len()); let mut o = 20;
    while o < end {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        let pad = l.next_multiple_of(4) - l;
        let x = cx.add(&ATTR, b, o, 4 + l + pad, Value::U(t as u64)); label!(cx, x, "{}", attr(t as u64).unwrap_or("Unknown"));
        cx.open();
        cx.be(&A_T, b, o, 2)?; cx.open(); cx.flags(b, o, 2, &[(&A_C, 0x8000), (&A_A, 0x4000)])?; cx.close(); cx.be(&A_L, b, o + 2, 2)?;
        b.bytes(o + 4, l)?;
        let d = cx.depth;
        if one(cx, b, t, b.sub(o + 4, l), o, x).is_err() { cx.depth = d; cx.expert(Sev::Error, "Malformed", "Attribute is too short"); }
        if pad > 0 { cx.add(&PAD, b, o + 4 + l, pad, Value::U(pad as u64)); }
        cx.close(); o += 4 + l + pad;
    }
    cx.close();
    Ok(())
}
fn one<'a>(cx: &mut Cx<'a>, msg: Buf<'a>, t: u16, v: Buf<'a>, at: usize, n: N) -> R {
    let l = v.len(); let name = attr(t as u64).unwrap_or("Unknown");
    match t {
        1 | 2 | 4 | 5 | 0xb | 0x11 | 0x8023 | 0x802b | 0x802c => {
            cx.bytes(&RES, v, 0, 1)?; let f = cx.be(&F, v, 1, 1)?; let p = cx.be(&PORT, v, 2, 2)?;
            let a = match f { 1 => { cx.ip4(&IP4, v, 4)?; v.bytes(4, 4)? } 2 => { cx.ip6(&IP6, v, 4)?; v.bytes(4, 16)? } _ => return Ok(()) };
            let a = addr(a);
            if matches!(t, 2 | 4 | 5 | 0xb) { append!(cx, n, " (Deprecated)"); }
            if t != 0x11 { append!(cx, n, ": {a}:{p}"); } if matches!(t, 1 | 0x8023 | 0x802b | 0x802c) { info_add!(cx, " {name}: {a}:{p}"); }
        }
        0x12 | 0x16 | 0x20 | 0x27 | 0x28 => {
            cx.bytes(&RES, v, 0, 1)?; let f = cx.be(&F, v, 1, 1)?; cx.bytes(&XP, v, 2, 2)?;
            let p = v.be16(2)? ^ 0x2112; cx.gen(&PORT, Value::U(p as u64));
            let k = if f == 1 { 4 } else if f == 2 { 16 } else { return Ok(()) };
            cx.bytes(if f == 1 { &X4 } else { &X6 }, v, 4, k)?;
            let mut a = v.bytes(4, k)?.to_vec(); for (x, y) in a.iter_mut().zip(msg.bytes(4, 16)?) { *x ^= y; }
            if k == 4 { cx.gen(&IP4, Value::Ip4([a[0], a[1], a[2], a[3]])); } else { let mut x = [0; 16]; x.copy_from_slice(&a); cx.gen(&IP6, Value::Ip6(x)); }
            let a = addr(&a); append!(cx, n, ": {a}:{p}"); info_add!(cx, " {name}: {a}:{p}");
        }
        3 => {
            let f = v.be32(0)?; cx.flags(v, 0, 4, &[(&C_I, 4), (&C_P, 2)])?;
            match f & 6 { 6 => info_add!(cx, ", Change IP and Port"), 4 => info_add!(cx, ", Change IP"), 2 => info_add!(cx, ", Change Port"), _ => {} }
        }
        6 => { let s = cx.str(&USER, v, 0, l)?; append!(cx, n, ": {s}"); info_add!(cx, " user: {s}"); }
        7 => { cx.bytes(&PASS, v, 0, l)?; }
        8 => { cx.bytes(&HMAC, v, 0, l)?; }
        9 => {
            cx.bytes(&RES, v, 0, 2)?; let c = cx.bits(&E_C, v, 2, 1, 7)?; let e = cx.be(&E_N, v, 3, 1)?; let code = c * 100 + e;
            let s = match code { 274 => "Disable Candidate", 275 => "Disable Candidate Pair", 300 => "Try Alternate", 400 => "Bad Request", 401 => "Unauthenticated", 403 => "Forbidden", 405 => "Mobility Forbidden", 420 => "Unknown Attribute", 437 => "Allocation Mismatch", 438 => "Stale Nonce", 440 => "Address Family not Supported", 441 => "Wrong Credentials", 442 => "Unsupported Transport Protocol", 443 => "Peer Address Family Mismatch", 446 => "Connection Already Exists", 447 => "Connection Timeout or Failure", 481 => "Connection does not exist", 486 => "Allocation Quota Reached", 487 => "Role Conflict", 500 => "Server Error", 508 => "Insufficient Capacity", _ => "*Unknown error code*" };
            append!(cx, n, " {code} ({s})"); info_add!(cx, " error-code: {code} ({s})");
            if l > 4 { let r = cx.str(&E_R, v, 4, l - 4)?; append!(cx, n, ": {r}"); info_add!(cx, " {r}"); }
        }
        0xa => for o in (0..l).step_by(2) { cx.be(&UNK, v, o, 2)?; },
        0xc => { let c = cx.be(&CNUM, v, 0, 2)?; cx.bytes(&RES, v, 2, 2)?; append!(cx, n, ": 0x{c:x}"); info_add!(cx, " ChannelNumber=0x{c:x}"); }
        0xd => { let x = cx.be(&LIFE, v, 0, 4)?; append!(cx, n, " {x}"); info_add!(cx, " lifetime: {x}"); }
        0xf => { cx.be(&COOK, v, 0, 4)?; }
        0x10 => { let x = cx.be(&BW, v, 0, 4)?; append!(cx, n, " {x}"); info_add!(cx, " bandwidth: {x}"); }
        0x13 => if l > 0 { cx.bytes(&VALUE, v, 0, l)?; inner(cx, v); },
        0x14 => { let s = cx.str(&REALM, v, 0, l)?; append!(cx, n, ": {s}"); info_add!(cx, " realm: {s}"); }
        0x15 => { let s = cx.str(&NONCE, v, 0, l)?; append!(cx, n, ": {s}"); info_add!(cx, " with nonce"); }
        0x17 => { cx.be(&F, v, 0, 1)?; if l > 1 { cx.bytes(&RES, v, 1, l - 1)?; } }
        0x18 => { cx.bits(&EVEN, v, 0, 1, 0x80)?; }
        0x19 => { let p = cx.be(&TRANS, v, 0, 1)?; if l > 1 { cx.bytes(&RES, v, 1, l - 1)?; } let s = ip_proto(p).unwrap_or("Unknown"); append!(cx, n, ": {s}"); info_add!(cx, " {s}"); }
        0x1d | 0x8002 => { let mut o = 0; while o + 4 <= l { cx.be(&ALG, v, o, 2)?; let k = cx.be(&ALGL, v, o + 2, 2)? as usize; if k > 0 { cx.bytes(&ALGD, v, o + 4, k)?; } o += 4 + k.next_multiple_of(4); } }
        0x1a | 0x25 => {}
        0x22 => { cx.bytes(&TOKEN, v, 0, l)?; }
        0x24 => { cx.be(&PRIO, v, 0, 4)?; }
        0x26 => { cx.add(&PAD, v, 0, l, Value::U(l as u64)); }
        0x30 | 0x8004 => { cx.be(&I_T, v, 0, 1)?; cx.be(&I_C, v, 1, 1)?; }
        0x8022 => { cx.str(&SOFT, v, 0, l)?; }
        0x8027 => { cx.be(&CACHE, v, 0, 4)?; }
        0x8008 => { cx.be(&MSV, v, 0, 4)?; }
        0x8028 => {
            let c = v.be32(0)?;
            let mut h = flate2::Crc::new(); h.update(msg.bytes(0, at)?); let want = h.sum() ^ 0x5354_554e;
            let x = cx.add(&CRC, v, 0, 4, Value::U(c as u64)); label!(cx, x, "CRC-32: 0x{c:08x} [{}]", if c == want { "correct".to_string() } else { format!("incorrect, should be 0x{want:08x}") });
            cx.gen(&CRCS, Value::U((c == want) as u64));
        }
        0x8029 | 0x802a => { cx.bytes(&TIE, v, 0, l)?; }
        0xc057 => { cx.be(&GNI, v, 0, 2)?; cx.be(&GNC, v, 2, 2)?; }
        _ => if l > 0 { cx.bytes(&VALUE, v, 0, l)?; },
    }
    Ok(())
}
/// Relayed payload: only recognised by content.
fn inner<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    let (d, s, p) = (cx.depth, cx.stream.take(), cx.pdu.take());
    match REG.heur_udp.iter().find(|x| !std::ptr::eq(x.proto, &STUN) && x.heur.is_some_and(|h| h(b.d))) {
        Some(x) if !cx.layers.iter().filter(|l| std::ptr::eq(**l, &STUN)).count() > 4 => { let keep = std::mem::take(&mut cx.info); cx.call(x.run, b); if cx.info.is_empty() { cx.info = keep; } }
        _ => { let p = cx.protocol; cx.data(b); cx.protocol = p; }
    }
    (cx.depth, cx.stream, cx.pdu) = (d, s, p);
}
fn channel<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&STUN, b, 4); append!(cx, n, ", TURN ChannelData Message");
    info!(cx, "ChannelData TURN Message");
    cx.be(&CHAN, b, 0, 2)?; let l = cx.be(&LEN, b, 2, 2)? as usize;
    if l > 0 { b.bytes(4, l)?; inner(cx, b.sub(4, l)); }
    Ok(())
}

/// No cookie to rely on, so the type must be known and the attributes must tile the message exactly.
fn classic_ok(d: &[u8]) -> bool {
    if d.len() < 20 || has_cookie(d) || w(d, 2) + 20 != d.len() || O_T.lookup(w(d, 0) as u64).is_none() { return false; }
    let mut o = 20;
    while o < d.len() { if o + 4 > d.len() { return false; } o += 4 + w(d, o + 2).next_multiple_of(4); }
    true
}
#[derive(Default)]
struct Old { m: Matcher }
impl Decoder for Old {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 20 { return Frame::Reject; }
        let k = key(&d[4..20]);
        if d[0] & 1 == 0 && d[1] & 0x10 == 0 { self.m.request(k, cx); } else { self.m.response(k, cx, &O_TO, Some(&O_TM)); }
        Frame::Pdu(d.len())
    }
}
fn classic<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if !classic_ok(b.d) { cx.data(b); return Ok(()); }
    cx.layer(&OLD, b, b.len());
    let t = b.be16(0)? as u64;
    info!(cx, "Message: {}", O_T.lookup(t).unwrap_or("Unknown"));
    if t < 0x100 { cx.link_response(key(b.bytes(4, 16)?), &O_TO, &O_IN); }
    cx.add_meta();
    cx.be(&O_T, b, 0, 2)?; let len = cx.be(&O_L, b, 2, 2)? as usize; cx.bytes(&O_ID, b, 4, 16)?;
    if len == 0 { return Ok(()); }
    cx.add(&O_AT, b, 20, len, Value::None); cx.open();
    let mut o = 20;
    while o + 4 <= b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        text!(cx, b, o, 4 + l, "Attribute: {}", O_A.lookup(t as u64).map_or_else(|| format!("Unknown (0x{t:04x})"), String::from));
        cx.open(); cx.be(&O_A, b, o, 2)?; cx.be(&O_AL, b, o + 2, 2)?; b.bytes(o + 4, l)?; let v = b.sub(o + 4, l);
        match t {
            1 | 2 | 4 | 5 | 0xb | 0xe | 0x11 | 0x12 if l >= 8 => { let f = cx.be(&O_F, v, 1, 1)?; cx.be(&O_P, v, 2, 2)?; if f == 1 { cx.ip4(&O_4, v, 4)?; } else if f == 2 && l >= 20 { cx.ip6(&O_6, v, 4)?; } }
            3 if l >= 4 => { cx.flags(v, 0, 4, &[(&O_CI, 4), (&O_CP, 2)])?; }
            9 if l >= 4 => { cx.bits(&O_EC, v, 2, 1, 7)?; cx.be(&O_EN, v, 3, 1)?; if l > 4 { cx.str(&O_ER, v, 4, l - 4)?; } }
            0xa => for i in (0..l).step_by(2) { cx.be(&O_U, v, i, 2)?; },
            0xd if l >= 4 => { cx.be(&O_LT, v, 0, 4)?; } 0xf if l >= 4 => { cx.be(&O_MC, v, 0, 4)?; } 0x10 if l >= 4 => { cx.be(&O_BW, v, 0, 4)?; }
            0x13 => { cx.bytes(&O_D, v, 0, l)?; }
            0x16 if l >= 2 => { cx.be(&O_F, v, 0, 2)?; }
            0x8020 if l >= 8 => {
                let f = cx.be(&O_F, v, 1, 1)?; let p = cx.be(&O_XP, v, 2, 2)? as u16; let id = b.bytes(4, 16)?;
                cx.gen(&O_P, Value::U((p ^ u16::from_be_bytes([id[0], id[1]])) as u64));
                if f == 1 { let mut a = cx.ip4(&O_X4, v, 4)?; for i in 0..4 { a[i] ^= id[i]; } cx.gen(&O_4, Value::Ip4(a)); }
                else if f == 2 && l >= 20 { let mut a = cx.ip6(&O_X6, v, 4)?; for i in 0..16 { a[i] ^= id[i]; } cx.gen(&O_6, Value::Ip6(a)); }
            }
            0x8022 => { cx.str(&O_S, v, 0, l)?; }
            _ => if l > 0 { cx.bytes(&O_V, v, 0, l)?; },
        }
        cx.close(); o += 4 + l;
    }
    cx.close();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn type_bits() { assert_eq!((class(0x0101), method(0x0101)), (0x10, 1)); assert_eq!((class(0x0016), method(0x0016)), (1, 6)); assert_eq!((class(0x0113), method(0x0113)), (0x11, 3)); assert_eq!(method(0x0200), 0x80); }
    #[test] fn heur() { let mut m = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]; m.extend([7; 12]); assert!(ok(&m) && !classic_ok(&m)); m[4] = 0; assert!(!ok(&m) && classic_ok(&m)); m[3] = 4; assert!(!classic_ok(&m)); }
}
