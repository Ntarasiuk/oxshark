//! NTP (RFC 5905) with extension fields, control messages (mode 6) and private messages (mode 7).
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const LI: &[(u64, &str)] = &[(0, "no warning"), (1, "last minute of the day has 61 seconds"), (2, "last minute of the day has 59 seconds"), (3, "unknown (clock unsynchronized)")];
const MODES: &[(u64, &str)] = &[(0, "reserved"), (1, "symmetric active"), (2, "symmetric passive"), (3, "client"), (4, "server"), (5, "broadcast"), (6, "reserved for NTP control message"), (7, "reserved for private use")];
const CTRL_OPS: &[(u64, &str)] = &[(0, "UNSPEC"), (1, "read status"), (2, "read variables"), (3, "write variables"), (4, "read clock variables"), (5, "write clock variables"), (6, "set trap address/port"), (7, "trap response"), (8, "runtime configuration"), (9, "export configuration"), (10, "retrieve remote address stats"), (11, "retrieve ordered list"), (12, "request client-specific nonce"), (31, "unset trap address/port")];
fn vn(v: u64) -> Option<&'static str> { Some(match v { 1 => "NTP Version 1", 2 => "NTP Version 2", 3 => "NTP Version 3", 4 => "NTP Version 4", _ => "reserved" }) }
fn ext_type(v: u64) -> Option<&'static str> { Some(match v { 0x104 => "Unique Identifier", 0x204 => "NTS Cookie", 0x304 => "NTS Cookie Placeholder", 0x404 => "NTS Authenticator and Encrypted Extension Fields", 0x2005 => "Checksum Complement", 0x4005 => "MAC", _ => return None }) }
const REQS: &[(u64, &str)] = &[(0, "PEER_LIST"), (1, "PEER_LIST_SUM"), (2, "PEER_INFO"), (3, "PEER_STATS"), (4, "SYS_INFO"), (5, "SYS_STATS"), (6, "IO_STATS"), (7, "MEM_STATS"), (8, "LOOP_INFO"), (9, "TIMER_STATS"), (10, "CONFIG"), (11, "UNCONFIG"), (12, "SET_SYS_FLAG"), (13, "CLR_SYS_FLAG"), (14, "MONITOR"), (15, "NOMONITOR"), (16, "GET_RESTRICT"),
    (17, "RESADDFLAGS"), (18, "RESSUBFLAGS"), (19, "UNRESTRICT"), (20, "MON_GETLIST"), (21, "RESET_STATS"), (22, "RESET_PEER"), (23, "REREAD_KEYS"), (24, "DO_DIRTY_HACK"), (25, "DONT_DIRTY_HACK"), (26, "TRUSTKEY"), (27, "UNTRUSTKEY"), (28, "AUTHINFO"), (29, "TRAPS"), (30, "ADD_TRAP"), (31, "CLR_TRAP"), (32, "REQUEST_KEY"), (33, "CONTROL_KEY"),
    (34, "GET_CTLSTATS"), (35, "GET_LEAPINFO"), (36, "GET_CLOCKINFO"), (37, "SET_CLKFUDGE"), (38, "GET_KERNEL"), (39, "GET_CLKBUGINFO"), (41, "SET_PRECISION"), (42, "MON_GETLIST_1"), (43, "HOSTNAME_ASSOCID"), (44, "IF_STATS"), (45, "IF_RELOAD")];
fields! {
    NTP = proto("ntp", "Network Time Protocol", "NTP");
    FLAGS = hex("ntp.flags", "Flags", 2);
    F_LI = uint("ntp.flags.li", "Leap Indicator").vals(LI);
    F_VN = uint("ntp.flags.vn", "Version number").vals_fn(vn);
    F_MODE = uint("ntp.flags.mode", "Mode").vals(MODES);
    RESP_IN = framenum("ntp.response_in", "Response In");
    REQ_IN = framenum("ntp.request_in", "Request In");
    DELTA = duration("ntp.delta_time", "Delta Time");
    STRATUM = uint("ntp.stratum", "Peer Clock Stratum");
    PPOLL = int("ntp.ppoll", "Peer Polling Interval");
    PREC = int("ntp.precision", "Peer Clock Precision");
    RDELAY = uint("ntp.rootdelay", "Root Delay");
    RDISP = uint("ntp.rootdispersion", "Root Dispersion");
    REFID = bytes("ntp.refid", "Reference ID");
    REFT = time("ntp.reftime", "Reference Timestamp");
    ORG = time("ntp.org", "Origin Timestamp");
    REC = time("ntp.rec", "Receive Timestamp");
    XMT = time("ntp.xmt", "Transmit Timestamp");
    KEYID = bytes("ntp.keyid", "Key ID");
    MAC = bytes("ntp.mac", "Message Authentication Code");
    EXT = none("ntp.ext", "Extension");
    E_TYPE = hex("ntp.ext.type", "Field Type", 4).vals_fn(ext_type);
    E_LEN = uint("ntp.ext.length", "Length");
    E_VAL = bytes("ntp.ext.value", "Value");
    PAD = bytes("ntp.padding", "Padding");
    E_NTS = none("ntp.ext.nts", "Network Time Security");
    N_NL = uint("ntp.nts.nonce.length", "Nonce Length");
    N_CL = uint("ntp.nts.ciphertext.length", "Ciphertext Length");
    N_N = bytes("ntp.nts.nonce", "Nonce");
    N_C = bytes("ntp.nts.ciphertext", "Ciphertext");
    C_FL = hex("ntp.ctrl.flags2", "Flags 2", 2);
    C_R = boolean("ntp.ctrl.flags2.r", "Response bit").flag("Response", "Request");
    C_E = uint("ntp.ctrl.flags2.error", "Error bit");
    C_M = uint("ntp.ctrl.flags2.more", "More bit");
    C_OP = uint("ntp.ctrl.flags2.opcode", "Opcode").vals(CTRL_OPS);
    C_SEQ = uint("ntp.ctrl.sequence", "Sequence");
    C_ST = hex("ntp.ctrl.status", "Status", 4);
    C_ERR = uint("ntp.ctrl.err_status", "Error Status Word").vals(&[(0, "unspecified"), (1, "authentication failure"), (2, "invalid message length or format"), (3, "invalid opcode"), (4, "unknown association identifier"), (5, "unknown variable name"), (6, "invalid variable value"), (7, "administratively prohibited")]);
    S_LI = uint("ntp.ctrl.sys_status.li", "Leap Indicator").vals(LI);
    S_CLK = uint("ntp.ctrl.sys_status.clksrc", "Clock Source");
    S_CNT = uint("ntp.ctrl.sys_status.count", "System Event Counter");
    S_CODE = uint("ntp.ctrl.sys_status.code", "System Event Code");
    P_CFG = boolean("ntp.ctrl.peer_status.config", "Peer Status: configured");
    P_AE = boolean("ntp.ctrl.peer_status.authenable", "Peer Status: authentication enabled");
    P_AU = boolean("ntp.ctrl.peer_status.authentic", "Peer Status: authentication okay");
    P_RE = boolean("ntp.ctrl.peer_status.reach", "Peer Status: reachability okay");
    P_BC = boolean("ntp.ctrl.peer_status.bcast", "Peer Status broadcast association");
    P_SEL = uint("ntp.ctrl.peer_status.selection", "Peer Selection");
    P_CNT = uint("ntp.ctrl.peer_status.count", "Peer Event Counter");
    P_CODE = uint("ntp.ctrl.peer_status.code", "Peer Event Code");
    K_ST = uint("ntp.ctrl.clock_status.status", "Clock Status");
    K_CODE = uint("ntp.ctrl.clock_status.code", "Clock Event Code");
    C_ID = uint("ntp.ctrl.associd", "AssociationID");
    C_OFF = uint("ntp.ctrl.offset", "Offset");
    C_CNT = uint("ntp.ctrl.count", "Count");
    C_DATA = none("ntp.ctrl.data", "Data");
    C_TRAP = string("ntp.ctrl.trapmsg", "Trap message");
    C_CONF = string("ntp.ctrl.configuration", "Configuration");
    C_MRU = string("ntp.ctrl.mru", "MRU");
    C_ORD = string("ntp.ctrl.ordlist", "Ordered List");
    C_NONCE = string("ntp.ctrl.nonce", "Nonce");
    V_R = boolean("ntp.priv.flags.r", "Response bit").flag("Response", "Request");
    V_M = uint("ntp.priv.flags.more", "More bit");
    V_AS = uint("ntp.priv.auth_seq", "Auth, sequence");
    V_A = uint("ntp.priv.auth", "Auth bit");
    V_S = uint("ntp.priv.seq", "Sequence number");
    V_I = uint("ntp.priv.impl", "Implementation").vals(&[(0, "UNIV"), (2, "XNTPD_OLD (pre-IPv6)"), (3, "XNTPD")]);
    V_C = uint("ntp.priv.reqcode", "Request code").vals(REQS);
    V_E = hex("ntp.priv.err", "Err", 2);
    V_N = uint("ntp.priv.numitems", "Number of data items");
    V_RES = hex("ntp.priv.reserved", "Reserved", 2);
    V_SZ = uint("ntp.priv.itemsize", "Size of data item");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&NTP, ntp).on(&[On(Udp, 123), On(Tcp, 123)]).decoder(|| Box::new(NtpDec::default())),
] };

/// A server copies the client's transmit timestamp into its origin timestamp.
#[derive(Default)]
struct NtpDec { m: Matcher }
fn stamp(d: &[u8], o: usize) -> u64 { d.get(o..o + 8).map_or(0, |x| u64::from_be_bytes(x.try_into().unwrap())) }
impl Decoder for NtpDec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() >= 48 {
            match d[0] & 7 { 3 => { self.m.request(stamp(d, 40), cx); } 4 => { self.m.response(stamp(d, 24), cx, &REQ_IN, Some(&DELTA)); } _ => {} }
        }
        Frame::Pdu(d.len())
    }
}

/// 64-bit NTP timestamp to Unix nanoseconds; era 1 is assumed for values without the top bit (RFC 4330 section 3).
pub fn ntp_time(v: u64) -> i64 {
    if v == 0 { return NO_TIME; }
    let s = (v >> 32) as i64;
    let s = if s & 0x8000_0000 != 0 { s - 2_208_988_800 } else { s + (1i64 << 32) - 2_208_988_800 };
    s * 1_000_000_000 + (((v & 0xffff_ffff) as u128 * 1_000_000_000) >> 32) as i64
}

fn ntp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&NTP, b, b.len());
    let f = cx.be(&FLAGS, b, 0, 1)?;
    let (v, m) = (vn(f >> 3 & 7).unwrap_or(""), F_MODE.lookup(f & 7).unwrap_or(""));
    let m = match f & 7 { 6 => "control", 7 => "private", _ => m };
    info!(cx, "{v}, {m}");
    append!(cx, n, " ({v}, {m})");
    cx.open(); if f & 7 == 7 { cx.flags(b, 0, 1, &[(&V_R, 0x80), (&V_M, 0x40), (&F_VN, 0x38), (&F_MODE, 7)])?; } else { cx.flags(b, 0, 1, &[(&F_LI, 0xc0), (&F_VN, 0x38), (&F_MODE, 7)])?; } cx.close();
    match f & 7 { 6 => return ctrl(cx, b), 7 => return private(cx, b), _ => {} }
    if f & 7 == 3 && b.len() >= 48 { cx.link_response(b.be64(40)?, &REQ_IN, &RESP_IN); }
    cx.add_meta();
    let st = cx.be(&STRATUM, b, 1, 1)?;
    cx.be_i(&PPOLL, b, 2, 1)?; cx.be_i(&PREC, b, 3, 1)?;
    for (o, f) in [(4, &RDELAY), (8, &RDISP)] { let v = cx.be(f, b, o, 4)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{}: {:.6} seconds", f.label, v as f64 / 65536.0); } }
    let r = cx.bytes(&REFID, b, 12, 4)?;
    if cx.full() {
        let k = cx.nodes.len() - 1;
        if r == [0; 4] { label!(cx, k, "Reference ID: NULL"); }
        else if st <= 1 { label!(cx, k, "Reference ID: {}", String::from_utf8_lossy(r).trim_end_matches('\0')); }
        else { label!(cx, k, "Reference ID: {}", std::net::Ipv4Addr::from([r[0], r[1], r[2], r[3]])); }
    }
    for (o, f) in [(16, &REFT), (24, &ORG), (32, &REC), (40, &XMT)] { let v = b.be64(o)?; cx.add(f, b, o, 8, Value::T(ntp_time(v))); }
    let mut o = 48;
    // What follows is extension fields, then an optional MAC (key ID plus 16 or 20 byte digest).
    let mut nts = false;
    while o < b.len() {
        let left = b.len() - o;
        if left < 4 { break; } // Stray bytes, which Wireshark ignores too.
        let (t, l) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
        // Key identifiers in use are small, so a zero upper half means a MAC.
        let ext = t != 0 && l >= 16 && l % 4 == 0 && l <= left;
        if f >> 3 & 7 != 4 || !ext && (left < 16 || matches!(left, 20 | 24 | 36 | 52 | 68 | 72)) { break; }
        if l < 4 || l > left || l % 4 != 0 {
            cx.add(&EXT, b, o, left, Value::None); cx.open(); cx.be(&E_TYPE, b, o, 2)?; cx.be(&E_LEN, b, o + 2, 2)?; cx.close();
            cx.expert(Sev::Warn, "Protocol", "Invalid extension length"); return Ok(());
        }
        cx.add(&EXT, b, o, l, Value::None);
        cx.open(); cx.be(&E_TYPE, b, o, 2)?; cx.be(&E_LEN, b, o + 2, 2)?;
        if l > 4 { cx.bytes(&E_VAL, b, o + 4, l - 4)?; }
        if t == 0x404 && l >= 8 {
            nts = true;
            let x = b.sub(o + 4, l - 4);
            cx.add(&E_NTS, x, 0, x.len(), Value::None); cx.open();
            let (n, c) = (cx.be(&N_NL, x, 0, 2)? as usize, cx.be(&N_CL, x, 2, 2)? as usize);
            cx.bytes(&N_N, x, 4, n)?; cx.bytes(&N_C, x, 4 + n + 3 & !3, c)?;
            cx.close();
        }
        cx.close();
        o += l;
    }
    if nts { info_add!(cx, ", NTS"); }
    if b.len() >= o + 4 { cx.bytes(&KEYID, b, o, 4)?; if b.len() > o + 4 { cx.bytes(&MAC, b, o + 4, b.len() - o - 4)?; } }
    Ok(())
}

fn ctrl<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { control(cx, b) }
fn peer_status<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { cx.flags(b, o, 2, &[(&P_CFG, 0x8000), (&P_AE, 0x4000), (&P_AU, 0x2000), (&P_RE, 0x1000), (&P_BC, 0x800), (&P_SEL, 0x700), (&P_CNT, 0xf0), (&P_CODE, 0xf)]) }
fn control<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = cx.be(&C_FL, b, 1, 1)?; let op = f & 31;
    cx.open(); cx.flags(b, 1, 1, &[(&C_R, 0x80), (&C_E, 0x40), (&C_M, 0x20), (&C_OP, 0x1f)])?; cx.close();
    cx.be(&C_SEQ, b, 2, 2)?; cx.be(&C_ST, b, 4, 2)?;
    let id = b.be16(6)?;
    let resp = f & 0x80 != 0;
    if resp {
        cx.open();
        if f & 0x40 != 0 { cx.bits(&C_ERR, b, 4, 2, 0xff00)?; }
        else if matches!(op, 1 | 2 | 3 | 7) && id == 0 { cx.flags(b, 4, 2, &[(&S_LI, 0xc000), (&S_CLK, 0x3f00), (&S_CNT, 0xf0), (&S_CODE, 0xf)])?; }
        else if matches!(op, 1 | 2 | 3 | 7) { peer_status(cx, b, 4)?; }
        else if matches!(op, 4 | 5) { cx.flags(b, 4, 2, &[(&K_ST, 0xff00), (&K_CODE, 0xff)])?; }
        cx.close();
    }
    cx.be(&C_ID, b, 6, 2)?; cx.be(&C_OFF, b, 8, 2)?; let n = cx.be(&C_CNT, b, 10, 2)? as usize;
    if n > 0 {
        cx.add(&C_DATA, b, 12, n, Value::None);
        let d = b.bytes(12, n)?;
        cx.open();
        let f = match op { 7 => Some(&C_TRAP), 8 | 9 => Some(&C_CONF), 10 => Some(&C_MRU), 11 => Some(&C_ORD), 12 => Some(&C_NONCE), _ => None };
        match f {
            // Association list: ID and status of every peer.
            _ if op == 1 && id == 0 && resp => for o in (12..12 + n / 4 * 4).step_by(4) { cx.be(&C_ID, b, o, 2)?; cx.be(&C_ST, b, o + 2, 2)?; cx.open(); peer_status(cx, b, o + 2)?; cx.close(); },
            Some(f) => { cx.str(f, b, 12, n)?; }
            None if cx.full() => { let mut o = 12; for i in d.split(|c| *c == b',') { let t = String::from_utf8_lossy(i); let t = t.trim(); if !t.is_empty() { text!(cx, b, o, i.len(), "{}", escape(t)); } o += i.len() + 1; } }
            _ => {}
        }
        cx.close();
    }
    let e = 12 + n; let p = (e + 3 & !3).min(b.len());
    if p > e { cx.bytes(&PAD, b, e, p - e)?; }
    if b.len() >= p + 8 { text!(cx, b, p, b.len() - p, "Authenticator"); cx.open(); cx.bytes(&KEYID, b, p, 4)?; cx.bytes(&MAC, b, p + 4, b.len() - p - 4)?; cx.close(); }
    Ok(())
}
fn private<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.be(&V_AS, b, 1, 1)?; cx.open(); cx.bits(&V_A, b, 1, 1, 0x80)?; cx.bits(&V_S, b, 1, 1, 0x7f)?; cx.close();
    cx.be(&V_I, b, 2, 1)?; let c = cx.be(&V_C, b, 3, 1)?;
    info_add!(cx, ", {}", if b.u8(0)? & 0x80 != 0 { "Response" } else { "Request" }); match V_C.lookup(c) { Some(s) => info_add!(cx, ", {s}"), None => {} }
    cx.bits(&V_E, b, 4, 1, 0xf0)?; cx.bits(&V_N, b, 4, 2, 0xfff)?; cx.bits(&V_RES, b, 6, 1, 0xf0)?; cx.bits(&V_SZ, b, 6, 2, 0xfff)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn eras() { assert_eq!(ntp_time(2_208_988_800 << 32), 0); assert_eq!(ntp_time(1 << 63 | 1 << 31) % 1_000_000_000, -500_000_000); assert!(ntp_time(1) > 0); }
}
