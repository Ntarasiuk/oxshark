//! TACACS, XTACACS (RFC 1492) and TACACS+ (RFC 8907).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};
const METHODS: &[(u64, &str)] = &[(0, "NOT_SET"), (1, "NONE"), (2, "KRB5"), (3, "LINE"), (4, "ENABLE"), (5, "LOCAL"), (6, "TACACSPLUS"), (8, "GUEST"), (0x10, "RADIUS"), (0x11, "KRB4"), (0x20, "RCMD")];
fields! {
    TAC = proto("tacacs", "TACACS", "TACACS");
    V = hex("tacacs.version", "Version", 2).vals(&[(0, "TACACS"), (0x80, "XTACACS")]);
    T = uint("tacacs.type", "Type").vals(&[(1, "Login"), (2, "Response"), (3, "Change"), (4, "Follow"), (5, "Connect"), (6, "Superuser"), (7, "Logout"), (8, "Reload"), (9, "SLIP on"), (10, "SLIP off"), (11, "SLIP Addr")]);
    NONCE = hex("tacacs.nonce", "Nonce", 4);
    UL = uint("tacacs.userlen", "Username length");
    PL = uint("tacacs.passlen", "Password length");
    RSP = uint("tacacs.response", "Response").vals(&[(0, "this is not a response"), (1, "accepted"), (2, "rejected")]);
    RSN = uint("tacacs.reason", "Reason").vals(&[(0, "none"), (1, "expiring"), (2, "password"), (3, "denied"), (4, "quit"), (5, "idle"), (6, "drop"), (7, "bad")]);
    R1 = hex("tacacs.result1", "Result 1", 8);
    DA = ipv4("tacacs.destaddr", "Destination address");
    DP = uint("tacacs.destport", "Destination port");
    LINE = uint("tacacs.line", "Line");
    R2 = hex("tacacs.result2", "Result 2", 8);
    R3 = hex("tacacs.result3", "Result 3", 4);
    USER = string("tacacs.username", "Username");
    PASS = string("tacacs.password", "Password");
    PLUS = proto("tacplus", "TACACS+", "TACACS+");
    P_RSP = boolean("tacplus.response", "Response").flag("True", "False");
    P_REQ = boolean("tacplus.request", "Request").flag("True", "False");
    P_MA = uint("tacplus.majvers", "Major version").vals(&[(192, "TACACS+")]);
    P_MI = uint("tacplus.minvers", "Minor version");
    P_T = uint("tacplus.type", "Type").vals(&[(1, "Authentication"), (2, "Authorization"), (3, "Accounting")]);
    P_S = uint("tacplus.seqno", "Sequence number");
    P_F = hex("tacplus.flags", "Flags", 2);
    P_FU = boolean("tacplus.flags.unencrypted", "Unencrypted");
    P_FS = boolean("tacplus.flags.singleconn", "Single Connection");
    P_ID = uint("tacplus.session_id", "Session ID");
    P_L = uint("tacplus.packet_len", "Packet length");
    P_ACT = uint("tacplus.authen_action", "Action").vals(&[(1, "Inbound Login"), (2, "Change password request"), (3, "Send password request"), (4, "Outbound Request (SENDAUTH)")]);
    P_PRIV = uint("tacplus.privilege_level", "Privilege Level");
    P_AT = uint("tacplus.authentication_type", "Authentication type").vals(&[(1, "ASCII"), (2, "PAP"), (3, "CHAP"), (4, "ARAP"), (5, "MSCHAP"), (6, "MSCHAPv2")]);
    P_SV = uint("tacplus.service", "Service").vals(&[(0, "TAC_PLUS_AUTHEN_SVC_NONE"), (1, "Login"), (2, "ENABLE"), (3, "PPP"), (4, "ARAP"), (5, "PT"), (6, "RCMD"), (7, "X25"), (8, "NASI"), (9, "FwProxy")]);
    P_UL = uint("tacplus.user_len", "User len");
    P_U = string("tacplus.user", "User");
    P_PL = uint("tacplus.port_len", "Port len");
    P_P = string("tacplus.port", "Port");
    P_RL = uint("tacplus.address_len", "Remaddr len");
    P_R = string("tacplus.remote_address", "Remote Address");
    P_DA = uint("tacplus.ascii_length", "ASCII Data Length");
    P_DP = uint("tacplus.password_length", "Password Length");
    P_DC = uint("tacplus.chap_data_length", "CHAP Data Length");
    P_DM = uint("tacplus.mschap_data_length", "MSCHAP Data Length");
    P_DR = uint("tacplus.arap_data_length", "ARAP Data Length");
    P_DL = uint("tacplus.data_length", "Data");
    P_PW = string("tacplus.auth_password", "Password");
    P_CI = uint("tacplus.chap.id", "ID");
    P_CC = string("tacplus.chap.challenge", "Challenge");
    P_CR = string("tacplus.chap.response", "Response");
    P_MI2 = uint("tacplus.mschap.id", "ID");
    P_MC = string("tacplus.mschap.challenge", "Challenge");
    P_MR = string("tacplus.mschap.response", "Response");
    P_AN = string("tacplus.arap.nas_challenge", "Nas Challenge");
    P_AR = string("tacplus.arap.remote_challenge", "Remote Challenge");
    P_AS = string("tacplus.arap.remote_response", "Remote Response");
    P_D = bytes("tacplus.data", "Data");
    C_F = hex("tacplus.body_authen_req_cont.flags", "Flags", 2);
    C_UL = uint("tacplus.body_authen_req_cont.user_length", "User length");
    C_DL = uint("tacplus.body_authen_req_cont.data_length", "Data length");
    C_U = string("tacplus.body_authen_req_cont.user", "User");
    A_ST = hex("tacplus.body_authen_rep.status", "Status", 2).vals(&[(1, "Authentication Passed"), (2, "Authentication Failed"), (3, "Send Data"), (4, "Send Username"), (5, "Send Password"), (6, "Restart Authentication Sequence"), (7, "Unrecoverable Error"), (0x21, "Use Alternate Server")]);
    A_F = hex("tacplus.body_authen_rep.flags", "Flags", 2);
    A_ML = uint("tacplus.body_authen_rep.server_msg_len", "Server message length");
    A_M = string("tacplus.body_authen_rep.server_msg", "Server message");
    A_DL = uint("tacplus.body_authen_rep_server.data_len", "Data length");
    Z_M = hex("tacplus.body_author_req.auth_method", "Auth Method", 2).vals(METHODS);
    Z_C = uint("tacplus.body_author_req.arg_count", "Arg count");
    Z_S = hex("tacplus.body_author_rep.auth_status", "Auth Status", 2).vals(&[(1, "PASS_ADD"), (2, "PASS_REPL"), (0x10, "FAIL"), (0x11, "ERROR"), (0x21, "FOLLOW")]);
    Z_ML = uint("tacplus.body_author_rep_server.msg_len", "Server Msg length");
    Z_DL = uint("tacplus.body_author_rep_server.data_len", "Data length");
    Z_RC = uint("tacplus.body_author_rep.arg_count", "Arg count");
    X_F = hex("tacplus.acct.flags", "Flags", 2);
    X_1 = boolean("tacplus.acct.flags.more", "More");
    X_2 = boolean("tacplus.acct.flags.start", "Start");
    X_4 = boolean("tacplus.acct.flags.stop", "Stop");
    X_8 = boolean("tacplus.acct.flags.watchdog", "Watchdog");
    X_M = hex("tacplus.acct.auth_method", "Auth Method", 2).vals(METHODS);
    X_C = uint("tacplus.acct.arg_count", "Arg count");
    X_S = hex("tacplus.body_acct.status", "Status", 2).vals(&[(1, "Success"), (2, "Error"), (0x21, "Follow")]);
    X_ML = uint("tacplus.body_acct.msg_len", "Server Msg length");
    X_DL = uint("tacplus.body_acct.data_len", "Data length");
    X_SM = string("tacplus.body_acct.server_msg", "Server message");
    X_D = string("tacplus.body_acct.data", "Data");
    G_L = uint("tacplus.arg_length", "Length");
    G_V = string("tacplus.arg_value", "Value");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&TAC, tacacs).on(&[On(Udp, 49)]), Dissector::new(&PLUS, plus).on(&[On(Tcp, 49)]).decoder(|| Box::new(Dec))] };
struct Dec;
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], _: &mut FrameCx) -> Frame {
        if d.first().is_some_and(|v| v >> 4 != 12) { return Frame::Reject; }
        if d.len() < 12 { return Frame::Need(12); }
        let n = 12 + u32::from_be_bytes([d[8], d[9], d[10], d[11]]) as usize;
        if n > 1 << 18 { Frame::Reject } else if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }
    }
}
fn tacacs<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TAC, b, b.len()); cx.info.clear();
    let v = b.u8(0)?;
    if v != 0 { cx.protocol = "XTACACS"; let k = cx.nodes.len() as N; if k > 0 && cx.full() { label!(cx, k - 1, "XTACACS"); } }
    let t = b.u8(1)? as u64;
    match T.lookup(t) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown (0x{t:02x})") }
    cx.be(&V, b, 0, 1)?; cx.be(&T, b, 1, 1)?; cx.be(&NONCE, b, 2, 2)?;
    if v == 0 && t == 2 { cx.be(&RSP, b, 4, 1)?; cx.be(&RSN, b, 5, 1)?; return Ok(()); }
    let (u, p) = (cx.be(&UL, b, 4, 1)? as usize, cx.be(&PL, b, 5, 1)? as usize);
    let mut o = 6;
    if v != 0 { cx.be(&RSP, b, 6, 1)?; cx.be(&RSN, b, 7, 1)?; cx.be(&R1, b, 8, 4)?; cx.ip4(&DA, b, 12)?; cx.be(&DP, b, 16, 2)?; cx.be(&LINE, b, 18, 2)?; cx.be(&R2, b, 20, 4)?; cx.be(&R3, b, 24, 2)?; o = 26; }
    if v == 0 || t != 2 { cx.str(&USER, b, o, u)?; cx.str(&PASS, b, o + u, p)?; }
    Ok(())
}
fn plus<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&PLUS, b, b.len());
    let (t, seq, fl) = (b.u8(1)?, b.u8(2)?, b.u8(3)?);
    let req = seq & 1 == 1;
    match P_T.lookup(t as u64) { Some(s) => info!(cx, "{}: {s}", if req { "Q" } else { "R" }), None => info!(cx, "{}: Unknown (0x{t:02x})", if req { "Q" } else { "R" }) }
    let k = cx.gen(if req { &P_REQ } else { &P_RSP }, Value::B(true)); cx.hide(k);
    let v = b.u8(0)? as u64 & 0xf0; cx.add(&P_MA, b, 0, 1, Value::U(v)); cx.bits(&P_MI, b, 0, 1, 0x0f)?; cx.be(&P_T, b, 1, 1)?; cx.be(&P_S, b, 2, 1)?;
    let k = cx.add(&P_F, b, 3, 1, Value::U(fl as u64)); label!(cx, k, "Flags: 0x{fl:02x} ({} payload, {})", if fl & 1 != 0 { "Unencrypted" } else { "Encrypted" }, if fl & 4 != 0 { "Single connection" } else { "Multiple Connections" });
    cx.open(); cx.flags(b, 3, 1, &[(&P_FU, 1), (&P_FS, 4)])?; cx.close();
    cx.be(&P_ID, b, 4, 4)?; let l = cx.be(&P_L, b, 8, 4)? as usize;
    if l == 0 { return Ok(()); }
    let b = b.at(12); let l = l.min(b.len());
    if fl & 1 == 0 { text!(cx, b, 0, l, "Encrypted {}", if req { "Request" } else { "Reply" }); return Ok(()); }
    text!(cx, b, 0, l, "{}", if req { "Request" } else { "Reply" });
    cx.open(); let d = cx.depth; let r = body(cx, b.sub(0, l), t, seq, req); cx.depth = d; cx.close();
    if r.is_err() { cx.expert(Sev::Error, "Malformed", "Bogus data"); }
    Ok(())
}
/// Privilege, authentication type, service, then the lengths of user, port and remote address.
fn who<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, mut p: usize) -> R<usize> {
    for (i, lf, f) in [(0, &P_UL, &P_U), (1, &P_PL, &P_P), (2, &P_RL, &P_R)] { let l = cx.be(lf, b, o + i, 1)? as usize; if l > 0 { cx.str(f, b, p, l)?; p += l; } }
    Ok(p)
}
fn args<'a>(cx: &mut Cx<'a>, b: Buf<'a>, lens: usize, n: usize, mut p: usize) -> R {
    for i in 0..n {
        let l = b.u8(lens + i)? as usize;
        let k = cx.add(&G_L, b, lens + i, 1, Value::U(l as u64)); label!(cx, k, "Arg[{i}] length: {l}");
        let s = cx.utf8(b.bytes(p, l)?); let k = cx.add(&G_V, b, p, l, Value::S(s)); label!(cx, k, "Arg[{i}] value: {s}");
        p += l;
    }
    Ok(())
}
fn body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, seq: u8, req: bool) -> R {
    match (t, req) {
        (1, true) if seq == 1 => {
            cx.be(&P_ACT, b, 0, 1)?; cx.be(&P_PRIV, b, 1, 1)?; let at = cx.be(&P_AT, b, 2, 1)?; cx.be(&P_SV, b, 3, 1)?;
            let p = who(cx, b, 4, 8)?;
            let l = cx.be(match at { 1 => &P_DA, 2 => &P_DP, 3 => &P_DC, 4 => &P_DR, 5 | 6 => &P_DM, _ => &P_DL }, b, 7, 1)? as usize;
            if l == 0 { return Ok(()); }
            match at {
                2 => { cx.str(&P_PW, b, p, l)?; }
                3 | 5 | 6 => {
                    let rl = if at == 3 { 16 } else { 49 }; if l <= rl { return Err(Short); }
                    text!(cx, b, p, l, "{} Data", if at == 3 { "CHAP" } else { "MSCHAP" }); cx.open();
                    let (i, c, r) = if at == 3 { (&P_CI, &P_CC, &P_CR) } else { (&P_MI2, &P_MC, &P_MR) };
                    cx.be(i, b, p, 1)?; if l - 1 > rl { cx.str(c, b, p + 1, l - 1 - rl)?; } cstr(cx, r, b, p + l - rl, rl)?; cx.close();
                }
                4 => { text!(cx, b, p, l, "ARAP Data"); cx.open(); for (i, f) in [&P_AN, &P_AR, &P_AS].into_iter().enumerate() { cstr(cx, f, b, p + 8 * i, 8)?; } cx.close(); }
                _ => { cx.bytes(&P_D, b, p, l)?; }
            }
        }
        (1, true) => {
            let f = b.u8(4)?; let k = cx.add(&C_F, b, 4, 1, Value::U(f as u64)); label!(cx, k, "Flags: 0x{f:02x}{}", if f & 1 != 0 { "(Abort)" } else { "" });
            let u = cx.be(&C_UL, b, 0, 2)? as usize; if u > 0 { cx.str(&C_U, b, 5, u)?; }
            let l = cx.be(&C_DL, b, 2, 2)? as usize; if l > 0 { cx.bytes(&P_D, b, 5 + u, l)?; }
        }
        (1, false) => {
            cx.be(&A_ST, b, 0, 1)?; let f = b.u8(1)?; let k = cx.add(&A_F, b, 1, 1, Value::U(f as u64)); label!(cx, k, "Flags: 0x{f:02x}{}", if f & 1 != 0 { "(NoEcho)" } else { "" });
            let m = cx.be(&A_ML, b, 2, 2)? as usize; if m > 0 { cx.str(&A_M, b, 6, m)?; }
            let l = cx.be(&A_DL, b, 4, 2)? as usize; if l > 0 { cx.bytes(&P_D, b, 6 + m, l)?; }
        }
        (2, true) => { cx.be(&Z_M, b, 0, 1)?; cx.be(&P_PRIV, b, 1, 1)?; cx.be(&P_AT, b, 2, 1)?; cx.be(&P_SV, b, 3, 1)?; let n = b.u8(7)? as usize; let p = who(cx, b, 4, 8 + n)?; cx.be(&Z_C, b, 7, 1)?; args(cx, b, 8, n, p)?; }
        (2, false) => { cx.be(&Z_S, b, 0, 1)?; let m = cx.be(&Z_ML, b, 2, 2)? as usize; let l = cx.be(&Z_DL, b, 4, 2)? as usize; let n = cx.be(&Z_RC, b, 1, 1)? as usize; args(cx, b, 6, n, 6 + n + m + l)?; }
        (3, true) => {
            cx.be(&X_F, b, 0, 1)?; cx.open(); cx.flags(b, 0, 1, &[(&X_1, 1), (&X_2, 2), (&X_4, 4), (&X_8, 8)])?; cx.close();
            cx.be(&X_M, b, 1, 1)?; cx.be(&P_PRIV, b, 2, 1)?; cx.be(&P_AT, b, 3, 1)?; cx.be(&P_SV, b, 4, 1)?; let n = b.u8(8)? as usize; let p = who(cx, b, 5, 9 + n)?; cx.be(&X_C, b, 8, 1)?; args(cx, b, 9, n, p)?;
        }
        (3, false) => { cx.be(&X_S, b, 4, 1)?; let m = cx.be(&X_ML, b, 0, 2)? as usize; if m > 0 { cx.str(&X_SM, b, 5, m)?; } let l = cx.be(&X_DL, b, 2, 2)? as usize; if l > 0 { cx.str(&X_D, b, 5 + m, l)?; } }
        _ => return Err(Short),
    }
    Ok(())
}
/// Fixed-size string that stops at the first NUL.
fn cstr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, l: usize) -> R { let d = b.bytes(o, l)?; let e = d.iter().position(|c| *c == 0).unwrap_or(l); let s = cx.utf8(&d[..e]); cx.add(f, b, o, l, Value::S(s)); Ok(()) }
