//! Line-based and terminal protocols: Telnet, FTP, NNTP and IRC.
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

fields! {
    TELNET = proto("telnet", "Telnet", "TELNET");
    T_CMD = uint("telnet.cmd", "Command").vals(CMDS);
    T_SUB = uint("telnet.subcmd", "Subcommand");
    T_DATA = string("telnet.data", "Data");
    T_OPT = bytes("telnet.option_data", "Option data");
    T_STR = string("telnet.string_subopt.value", "Value");
    T_W = uint("telnet.naws_subopt.width", "Width");
    T_H = uint("telnet.naws_subopt.height", "Height");
    T_RFC = uint("telnet.rfc_subopt.cmd", "Command").vals(&[(0, "OFF"), (1, "ON"), (2, "RESTART-ANY"), (3, "RESTART-XON")]);
    T_TLS = uint("telnet.starttls", "Follows");
    T_AC = uint("telnet.auth.cmd", "Auth Cmd").vals(&[(0, "IS"), (1, "SEND"), (2, "REPLY"), (3, "NAME")]);
    T_AT = uint("telnet.auth.type", "Auth Type").vals(&[(0, "NULL"), (1, "Kerberos v4"), (2, "Kerberos v5"), (3, "SPX"), (4, "MINK"), (5, "SRP"), (6, "RSA"), (7, "SSL"), (10, "LOKI"), (11, "SSA"), (12, "KEA_SJ"), (13, "KEA_SJ_INTEG"), (14, "DSS"), (15, "NTLM")]);
    T_AN = string("telnet.auth.name", "Name");
    T_AE = uint("telnet.auth.mod.enc", "Encrypt").vals(&[(0, "Off"), (1, "Telnet Options"), (2, "After Exchange"), (3, "Reserved")]);
    T_AF = boolean("telnet.auth.mod.cred_fwd", "Cred Fwd").flag("Client WILL forward auth creds", "Client will NOT forward auth creds");
    T_AH = boolean("telnet.auth.mod.how", "How").flag("Mutual authentication", "One Way authentication");
    T_AW = boolean("telnet.auth.mod.who", "Who").flag("Server to Client", "Client to Server");
    T_AD = bytes("telnet.auth.data", "Authentication data");
    T_EC = uint("telnet.enc.cmd", "Enc Cmd").vals(&[(0, "IS"), (1, "SUPPORT"), (2, "REPLY"), (3, "START"), (4, "END"), (5, "REQUEST-START"), (6, "REQUEST-END"), (7, "ENC_KEYID"), (8, "DEC_KEYID")]);
    T_ET = uint("telnet.enc.type", "Enc Type").vals(&[(0, "NULL"), (1, "DES_CFB64"), (2, "DES_OFB64"), (3, "DES3_CFB64"), (4, "DES3_OFB64"), (8, "CAST5_40_CFB64"), (9, "CAST5_40_OFB64"), (10, "CAST128_CFB64"), (11, "CAST128_OFB64")]);
    T_ED = bytes("telnet.enc.type_data", "Type-specific data");
    T_EK = bytes("telnet.enc.key_id", "Key ID");
    T_CS = string("telnet.comport_subopt.signature", "Signature");
    T_CB = uint("telnet.comport_subopt.baud_rate", "Baud Rate");
    T_CD = uint("telnet.comport_subopt.data_size", "Data Size");
    T_CP = uint("telnet.comport_subopt.parity", "Parity").vals(&[(0, "Request"), (1, "None"), (2, "Odd"), (3, "Even"), (4, "Mark"), (5, "Space")]);
    T_CT = uint("telnet.comport_subopt.stop", "Stop Bits").vals(&[(0, "Request"), (1, "1"), (2, "2"), (3, "1.5")]);
    T_CC = uint("telnet.comport_subopt.control", "Control").vals(&[(0, "Output Flow Control Request"), (1, "Output Flow: None"), (2, "Output Flow: XON/XOFF"), (3, "Output Flow: CTS/RTS"), (4, "Break Request"), (5, "Break: ON"), (6, "Break: OFF"), (7, "DTR Request"), (8, "DTR: ON"), (9, "DTR: OFF"), (10, "RTS Request"), (11, "RTS: ON"), (12, "RTS: OFF"), (13, "Input Flow Control Request"), (14, "Input Flow: None"), (15, "Input Flow: XON/XOFF"), (16, "Input Flow: CTS/RTS"), (17, "Output Flow: DCD"), (18, "Input Flow: DTR"), (19, "Output Flow: DSR")]);
    T_CL = string("telnet.comport_subopt.linestate", "Linestate");
    T_CLM = string("telnet.comport_subopt.set_linestate_mask", "Set Linestate Mask");
    T_CM = string("telnet.comport_subopt.modemstate", "Modemstate");
    T_CMM = string("telnet.comport_subopt.set_modemstate_mask", "Set Modemstate Mask");
    T_CFS = none("telnet.comport_subopt.flow_control_suspend", "Flow Control Suspend");
    T_CFR = none("telnet.comport_subopt.flow_control_resume", "Flow Control Resume");
    T_CPU = uint("telnet.comport_subopt.purge", "Purge").vals(&[(1, "Purge RX"), (2, "Purge TX"), (3, "Purge RX/TX")]);
    T_SD = bytes("telnet.subcommand_data", "Subcommand data");
    FTP = proto("ftp", "File Transfer Protocol (FTP)", "FTP");
    F_REQ = boolean("ftp.request", "Request");
    F_RSP = boolean("ftp.response", "Response");
    F_CMD = string("ftp.request.command", "Request command");
    F_ARG = string("ftp.request.arg", "Request arg");
    F_CODE = uint("ftp.response.code", "Response code").vals(FTPC);
    F_RARG = string("ftp.response.arg", "Response arg");
    F_PIP = ipv4("ftp.passive.ip", "Passive IP address");
    F_PP = uint("ftp.passive.port", "Passive port");
    F_PNAT = boolean("ftp.passive.nat", "Passive IP NAT");
    F_AIP = ipv4("ftp.active.cip", "Active IP address");
    F_AP = uint("ftp.active.port", "Active port");
    F_ANAT = boolean("ftp.active.nat", "Active IP NAT");
    F_EAF = uint("ftp.eprt.af", "Extended active address family").vals(&[(1, "IPv4"), (2, "IPv6")]);
    F_EIP = ipv4("ftp.eprt.ip", "Extended active IP address");
    F_EIP6 = ipv6("ftp.eprt.ipv6", "Extended active IPv6 address");
    F_EP = uint("ftp.eprt.port", "Extended active port");
    F_SIP = ipv4("ftp.epsv.ip", "Extended passive IPv4 address");
    F_SIP6 = ipv6("ftp.epsv.ipv6", "Extended passive IPv6 address");
    F_SP = uint("ftp.epsv.port", "Extended passive port");
    FTPD = proto("ftp-data", "FTP Data", "FTP-DATA");
    NNTP = proto("nntp", "Network News Transfer Protocol", "NNTP");
    N_REQ = boolean("nntp.request", "Request");
    N_RSP = boolean("nntp.response", "Response");
    IRC = proto("irc", "Internet Relay Chat", "IRC");
    I_RQ = string("irc.request", "Request");
    I_RS = string("irc.response", "Response");
    I_QP = string("irc.request.prefix", "Prefix");
    I_QC = string("irc.request.command", "Command");
    I_QA = string("irc.request.command_parameter", "Parameter");
    I_QT = string("irc.request.trailer", "Trailer");
    I_SP = string("irc.response.prefix", "Prefix");
    I_SC = string("irc.response.command", "Command");
    I_SN = uint("irc.response.num_command", "Command");
    I_SA = string("irc.response.command_parameter", "Parameter");
    I_ST = string("irc.response.trailer", "Trailer");
    I_CC = string("irc.ctcp.command", "Command");
    I_CP = string("irc.ctcp.parameters", "Parameters");
}
const CMDS: &[(u64, &str)] = &[(236, "End of File"), (237, "Suspend Current Process"), (238, "Abort Process"), (239, "End of Record"), (240, "Suboption End"), (241, "No Operation"), (242, "Data Mark"), (243, "Break"), (244, "Interrupt Process"), (245, "Abort Output"), (246, "Are You There?"), (247, "Escape Character"), (248, "Erase Line"), (249, "Go Ahead"), (250, "Suboption"), (251, "Will"), (252, "Won't"), (253, "Do"), (254, "Don't")];
/// RFC 959, 2228, 2428, 4217 reply codes.
const FTPC: &[(u64, &str)] = &[(110, "Restart marker reply"), (120, "Service ready in nnn minutes"), (125, "Data connection already open; transfer starting"), (150, "File status okay; about to open data connection"), (200, "Command okay"), (202, "Command not implemented, superfluous at this site"), (211, "System status, or system help reply"), (212, "Directory status"), (213, "File status"), (214, "Help message"), (215, "NAME system type"), (220, "Service ready for new user"), (221, "Service closing control connection"), (225, "Data connection open; no transfer in progress"), (226, "Closing data connection"), (227, "Entering Passive Mode"), (228, "Entering Long Passive Mode"), (229, "Entering Extended Passive Mode"), (230, "User logged in, proceed"), (232, "User logged in, authorized by security data exchange"), (234, "Security data exchange complete"), (235, "Security data exchange completed successfully"), (250, "Requested file action okay, completed"), (257, "\"PATHNAME\" created"), (331, "User name okay, need password"), (332, "Need account for login"), (334, "Requested security mechanism is ok"), (335, "Security data is acceptable, more is required"), (336, "Username okay, need password"), (350, "Requested file action pending further information"), (421, "Service not available, closing control connection"), (425, "Can't open data connection"), (426, "Connection closed; transfer aborted"), (430, "Invalid username or password"), (431, "Need some unavailable resource to process security"), (434, "Requested host unavailable"), (450, "Requested file action not taken"), (451, "Requested action aborted: local error in processing"), (452, "Requested action not taken. Insufficient storage space in system"), (500, "Syntax error, command unrecognized"), (501, "Syntax error in parameters or arguments"), (502, "Command not implemented"), (503, "Bad sequence of commands"), (504, "Command not implemented for that parameter"), (522, "Network protocol not supported"), (530, "Not logged in"), (532, "Need account for storing files"), (533, "Command protection level denied for policy reasons"), (534, "Request denied for policy reasons"), (535, "Failed security check"), (536, "Data protection level not supported by security mechanism"), (537, "Command protection level not supported by security mechanism"), (550, "Requested action not taken: File unavailable"), (551, "Requested action aborted: page type unknown"), (552, "Requested file action aborted: Exceeded storage allocation"), (553, "Requested action not taken: File name not allowed"), (631, "Integrity protected reply"), (632, "Confidentiality and integrity protected reply"), (633, "Confidentiality protected reply")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&TELNET, telnet).on(&[On(Tcp, 23), On(Tcp, 2323)]).frame(telnet_frame),
    Dissector::new(&FTP, ftp).on(&[On(Tcp, 21)]).heur(plain).decoder(|| Box::new(Upgrade { ask: ftp_auth, ok: "234", on: false, whole: false, side: Side::default() })),
    Dissector::new(&FTPD, ftp_data).on(&[On(Tcp, 20)]),
    Dissector::new(&NNTP, nntp).on(&[On(Tcp, 119)]).heur(plain).decoder(|| Box::new(Upgrade { ask: |l| starts_ci(l, "STARTTLS"), ok: "382", on: false, whole: true, side: Side::default() })),
    Dissector::new(&IRC, irc).on(&[On(Tcp, 6667), On(Tcp, 57000)]).heur(plain).frame(frame_lines),
] };
/// Which direction is the client. Servers of these protocols speak first, and a capture may start mid-connection.
#[derive(Default)]
pub struct Side(Option<u8>);
impl Side { pub fn client(&mut self, cx: &FrameCx, server_text: bool) -> bool { *self.0.get_or_insert(if server_text { 1 - cx.dir } else { cx.dir }) == cx.dir } }
/// Does the line open with a three-digit reply code?
pub fn coded(l: &[u8]) -> bool { l.len() >= 3 && l[..3].iter().all(u8::is_ascii_digit) && !l.get(3).is_some_and(u8::is_ascii_alphanumeric) }
/// Rejects binary traffic on a text port.
pub fn plain(d: &[u8]) -> bool { d.iter().take(4).all(|c| *c >= 0x20 && *c != 0x7f || matches!(c, b'\r' | b'\n' | b'\t')) }
fn ftp_auth(l: &[u8]) -> bool { starts_ci(l, "AUTH TLS") || starts_ci(l, "AUTH SSL") }
/// Line framing (or none, for `whole`) with a switch to TLS once the server agrees to it.
struct Upgrade { ask: fn(&[u8]) -> bool, ok: &'static str, on: bool, whole: bool, side: Side }
impl Decoder for Upgrade {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let f = if self.whole { Frame::Pdu(d.len()) } else { frame_lines(d) }; let Frame::Pdu(n) = f else { return f };
        if self.side.client(cx, coded(d)) { let s = d[..n - 1].iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1); self.on = (self.ask)(&d[s..n]); }
        else if self.on { self.on = false; if starts_ci(d, self.ok) { cx.switch = REG.by_name.get("tls").copied(); } }
        f
    }
}

const OPTS: &[&str] = &["Binary Transmission", "Echo", "Reconnection", "Suppress Go Ahead", "Approx Message Size Negotiation", "Status", "Timing Mark", "Remote Controlled Trans and Echo", "Output Line Width", "Output Page Size", "Output Carriage-Return Disposition", "Output Horizontal Tab Stops", "Output Horizontal Tab Disposition", "Output Formfeed Disposition", "Output Vertical Tabstops", "Output Vertical Tab Disposition", "Output Linefeed Disposition", "Extended ASCII", "Logout", "Byte Macro", "Data Entry Terminal", "SUPDUP", "SUPDUP Output", "Send Location", "Terminal Type", "End of Record", "TACACS User Identification", "Output Marking", "Terminal Location Number", "Telnet 3270 Regime", "X.3 PAD", "Negotiate About Window Size", "Terminal Speed", "Remote Flow Control", "Linemode", "X Display Location", "Environment Option", "Authentication Option", "Encryption Option", "New Environment Option", "TN3270E", "XAUTH", "CHARSET", "Remote Serial Port", "COM Port Control", "Suppress Local Echo", "Start TLS", "KERMIT", "SEND-URL", "FORWARD_X"];
fn opt(o: u8) -> &'static str { OPTS.get(o as usize).copied().unwrap_or(match o { 232 => "VMware Virtual Serial Port Proxy", _ => "<unknown option>" }) }
/// End of the command starting at the IAC at `o`, or `None` when it is cut short.
fn iac_end(d: &[u8], o: usize) -> Option<usize> {
    match *d.get(o + 1)? {
        251..=254 => (o + 3 <= d.len()).then_some(o + 3),
        250 => { let mut i = o + 2; loop { i += memchr::memchr(255, d.get(i..)?)?; match *d.get(i + 1)? { 240 => return Some(i + 2), 255 => i += 2, _ => return Some(i) } } }
        _ => Some(o + 2),
    }
}
fn telnet_frame(d: &[u8]) -> Frame {
    let mut o = 0;
    while let Some(i) = memchr::memchr(255, &d[o..]) {
        match iac_end(d, o + i) { Some(e) => o = e, None if d.len() - o - i > 4096 => break, None => return Frame::Need(0) }
    }
    Frame::Pdu(d.len())
}
fn telnet<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TELNET, b, b.len());
    let mut items: Vec<String> = vec![]; let mut o = 0;
    while o < b.len() {
        if b.d[o] == 255 && b.d.get(o + 1) != Some(&255) && o + 1 < b.len() {
            let c = b.u8(o + 1)?; let e = iac_end(b.d, o).unwrap_or(b.len()); let v = b.sub(o, e - o);
            let mut t = String::from(T_CMD.lookup(c as u64).unwrap_or("<unknown option>"));
            if c >= 250 && e > o + 2 { t = format!("{t} {}", opt(b.u8(o + 2)?)); }
            text!(cx, v, 0, e - o, "{t}"); cx.open(); cx.be(&T_CMD, v, 1, 1)?;
            if c >= 250 && e > o + 2 {
                let k = cx.add(&T_SUB, v, 2, 1, Value::U(b.u8(o + 2)? as u64)); label!(cx, k, "Subcommand: {}", opt(b.u8(o + 2)?));
                if c == 250 {
                    let tail = if b.d[..e].ends_with(&[255, 240]) { 2 } else { 0 };
                    let body = v.sub(3, (e - o).saturating_sub(3 + tail)); let d = cx.depth; cx.open();
                    if subopt(cx, body, b.u8(o + 2)?).is_err() { cx.expert(Sev::Warn, "Malformed", "Bogus suboption data"); }
                    cx.depth = d; cx.close();
                    if tail > 0 { text!(cx, b, e - 2, 2, "Suboption End"); cx.open(); cx.be(&T_CMD, b, e - 1, 1)?; cx.close(); }
                    cx.open();
                }
            }
            cx.close(); items.push(t); o = e;
        } else {
            let s = o;
            loop { match memchr::memchr(255, &b.d[o..]) { Some(i) if b.d.get(o + i + 1) == Some(&255) => o += i + 2, Some(0) if o == s => { o += 1; break } Some(i) => { o += i; break } None => { o = b.len(); break } } }
            let mut p = s; while p < o { let mut n = line(&b.d[..o], p).1; if let Some(i) = memchr::memmem::find(&b.d[p..p + n], b"\r\0") { n = i + 2; } cx.str(&T_DATA, b, p, n)?; p += n; }
            items.push(format!("{} byte{} data", o - s, if o - s == 1 { "" } else { "s" }));
        }
    }
    if items.len() > 5 { items.truncate(5); items.push("\u{2026}".into()); }
    info!(cx, "{}", items.join(", "));
    Ok(())
}
fn subopt<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: u8) -> R {
    let l = b.len(); if l == 0 { return Ok(()); }
    match o {
        24 | 35 => match b.u8(0)? { 0 => { text!(cx, b, 0, 1, "Here's my {}", opt(o)); if l > 1 { cx.str(&T_STR, b, 1, l - 1)?; } } 1 => { text!(cx, b, 0, 1, "Send your {}", opt(o)); cx.open(); cx.be(&T_SUB, b, 0, 1)?; cx.close(); } _ => { cx.bytes(&T_SD, b, 1, l - 1)?; } },
        31 if l >= 4 => { cx.be(&T_W, b, 0, 2)?; cx.be(&T_H, b, 2, 2)?; }
        31 => cx.expert(Sev::Warn, "Protocol", "Suboption parameter length should be 4"),
        33 => { cx.be(&T_RFC, b, 0, 1)?; }
        46 => { cx.be(&T_TLS, b, 0, 1)?; }
        37 => {
            let c = cx.be(&T_AC, b, 0, 1)?;
            match c {
                3 => { cx.str(&T_AN, b, 1, l - 1)?; }
                1 => for i in (1..l.saturating_sub(1)).step_by(2) { pair(cx, b, i)?; },
                _ => { pair(cx, b, 1)?; if l > 3 { cx.bytes(&T_AD, b, 3, l - 3)?; } }
            }
        }
        38 => match cx.be(&T_EC, b, 0, 1)? { 0 | 2 => { cx.be(&T_ET, b, 1, 1)?; if l > 2 { cx.bytes(&T_ED, b, 2, l - 2)?; } } 1 => for i in 1..l { cx.be(&T_ET, b, i, 1)?; }, 3 | 5 | 7 | 8 if l > 1 => { cx.bytes(&T_EK, b, 1, l - 1)?; } _ => {} },
        44 => return comport(cx, b),
        _ => {
            let v = if b.d.windows(2).any(|w| w == [255, 255]) { let mut v = b.d.to_vec(); let mut i = 0; while i + 1 < v.len() { if v[i] == 255 && v[i + 1] == 255 { v.remove(i); } i += 1; } &*cx.arena.alloc_slice_copy(&v) } else { b.d };
            cx.add(&T_OPT, b, 0, l, Value::Y(v));
        }
    }
    Ok(())
}
/// Names of the bits set in `v`, lowest first.
fn bits_text(v: u8, n: &[&'static str; 8]) -> String { (0..8).filter(|i| v >> i & 1 == 1).map(|i| n[i]).collect::<Vec<_>>().join(", ") }
/// RFC 2217. Commands from the access server are those from the client plus 100.
fn comport<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let c = b.u8(0)?; let l = b.len(); let (who, k) = if c >= 100 { ("Server", c - 100) } else { ("Client", c) };
    let short = |cx: &mut Cx<'a>, need: usize, what: &str| { let bad = l != need + 1; if bad { cx.expert(Sev::Warn, "Protocol", &format!("{who} <Invalid {what}>")); } bad };
    let num = |cx: &mut Cx<'a>, f: &'static Field, t: &str| -> R { let v = b.u8(1)? as u64; let n = cx.add(f, b, 1, 1, Value::U(v)); label!(cx, n, "{}: {who} {t}{}", f.label, f.lookup(v).unwrap_or("<invalid>")); Ok(()) };
    match k {
        0 => { if l == 1 { text!(cx, b, 0, 1, "{who} Requests Signature"); } else { let n = cx.add(&T_CS, b, 1, l - 1, Value::S("")); let s = cx.utf8(&b.d[1..]); if n != NOP { cx.nodes[n].val = Value::S(s); } label!(cx, n, "{who} Signature: {s}"); } }
        1 => if !short(cx, 4, "Baud Rate Packet") { let v = b.be32(1)?; let n = cx.add(&T_CB, b, 1, 4, Value::U(v as u64)); label!(cx, n, "{who} {}", if v == 0 { "Requests Baud Rate".into() } else { format!("Baud Rate: {v}") }); },
        2 => if !short(cx, 1, "Data Size Packet") { let v = b.u8(1)?; let n = cx.add(&T_CD, b, 1, 1, Value::U(v as u64)); label!(cx, n, "Data Size: {who} Data Size: {}", match v { 0 => "Request".into(), 5..=8 => v.to_string(), _ => "<invalid>".into() }); },
        3 => if !short(cx, 1, "Parity Packet") { num(cx, &T_CP, "Parity: ")?; },
        4 => if !short(cx, 1, "Stop Packet") { num(cx, &T_CT, "Stop: ")?; },
        5 => if !short(cx, 1, "Control Packet") { num(cx, &T_CC, "Stop: ")?; },
        6 | 10 => if !short(cx, 1, if k == 6 { "Linestate Packet" } else { "Linestate Mask" }) {
            let s = bits_text(b.u8(1)?, &["Data Ready", "Overrun Error", "Parity Error", "Framing Error", "Break Detected", "Transfer Holding Register Empty", "Transfer Shift Register Empty", "Timeout Error"]);
            let (f, t) = if k == 6 { (&T_CL, "Linestate") } else { (&T_CLM, "Set Linestate Mask") }; let s = cx.arena.alloc_str(&s); let n = cx.add(f, b, 1, 1, Value::S(s)); label!(cx, n, "{who} {t}: {s}");
        },
        7 | 11 => if !short(cx, 1, if k == 7 { "Modemstate Packet" } else { "Modemstate Mask" }) {
            let s = bits_text(b.u8(1)?, &["DCTS", "DDSR", "TERI", "DDCD", "CTS", "DSR", "RI", "DCD"]);
            let (f, t) = if k == 7 { (&T_CM, "Modemstate") } else { (&T_CMM, "Set Modemstate Mask") }; let s = cx.arena.alloc_str(&s); let n = cx.add(f, b, 1, 1, Value::S(s)); label!(cx, n, "{who} {t}: {s}");
        },
        8 | 9 => { let (f, t) = if k == 8 { (&T_CFS, "Suspend") } else { (&T_CFR, "Resume") }; let n = cx.add(f, b, 0, 1, Value::None); label!(cx, n, "{who} Flow Control {t}"); }
        12 => if !short(cx, 1, "Purge Packet") { let v = b.u8(1)? as u64; let n = cx.add(&T_CPU, b, 1, 1, Value::U(v)); label!(cx, n, "Purge: {who} {}", T_CPU.lookup(v).unwrap_or("<Purge invalid>")); },
        _ => cx.expert(Sev::Warn, "Protocol", &format!("Invalid COM Port Control subcommand {c}")),
    }
    Ok(())
}
fn pair<'a>(cx: &mut Cx<'a>, b: Buf<'a>, i: usize) -> R {
    cx.be(&T_AT, b, i, 1)?;
    let m = b.u8(i + 1)?; let n = cx.add(&T_AE, b, i + 1, 1, Value::U((m >> 2 & 1 | m >> 3 & 2) as u64)); if n != NOP { cx.nodes[n].mask = 0x14; }
    cx.flags(b, i + 1, 1, &[(&T_AF, 8), (&T_AH, 2), (&T_AW, 1)])
}

/// Splits a line into its first word and the rest.
pub fn word(l: &[u8]) -> (usize, usize) { let e = l.iter().position(|c| *c == b' ').unwrap_or(l.len()); let mut p = e; while l.get(p) == Some(&b' ') { p += 1; } (e, p) }
fn is_server(cx: &Cx, port: u16) -> bool { match (cx.sport, cx.dport) { (Some(s), _) if s == port => true, (_, Some(d)) if d == port => false, _ => cx.pdu.is_some_and(|p| p.dir == 1) } }
/// The first `h1,h2,h3,h4,p1,p2` in a reply.
fn find_pair(t: &str) -> Option<([u8; 4], u16)> {
    let d = t.as_bytes();
    (0..d.len()).filter(|i| d[*i].is_ascii_digit() && (*i == 0 || !d[*i - 1].is_ascii_digit())).find_map(|i| {
        let mut e = i; let mut c = 0; while e < d.len() && (d[e].is_ascii_digit() || d[e] == b',' && c < 5) { c += (d[e] == b',') as u8; e += 1; }
        port_pair(&t[i..e])
    })
}
fn port_pair(v: &str) -> Option<([u8; 4], u16)> {
    let n: Vec<u8> = v.trim().split(',').map(|x| x.trim().parse().ok()).collect::<Option<_>>()?;
    (n.len() == 6).then(|| ([n[0], n[1], n[2], n[3]], u16::from_be_bytes([n[4], n[5]])))
}
fn own(a: Addr) -> Option<[u8; 4]> { match a { Addr::V4(x) => Some(x), _ => None } }
fn ftp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = is_server(cx, 21);
    cx.layer(&FTP, b, b.len());
    let (n, _) = line(b.d, 0); let first = cx.utf8(&b.d[..n]);
    info!(cx, "{}: {first}", if srv { "Response" } else { "Request" });
    cx.gen(&F_REQ, Value::B(!srv)); cx.gen(&F_RSP, Value::B(srv));
    let mut o = 0;
    while o < b.len() {
        let (n, full) = line(b.d, o); let l = b.sub(o, n);
        let s = cx.utf8(b.bytes(o, full)?); text!(cx, b, o, full, "{}", s.escape_debug()); cx.open();
        // Only the first line of a reply carries its code; the rest is text.
        if srv && o > 0 {} else if srv {
            let code = l.d.len() >= 3 && l.d[..3].iter().all(u8::is_ascii_digit) && !l.d.get(3).is_some_and(u8::is_ascii_digit);
            let p = if code {
                let c = (l.d[0] - b'0') as u64 * 100 + (l.d[1] - b'0') as u64 * 10 + (l.d[2] - b'0') as u64; cx.add(&F_CODE, l, 0, 3, Value::U(c)); 4.min(n)
            } else { 0 };
            if n > p { cx.str(&F_RARG, l, p, n - p)?; }
            let a = &s[..]; let arg = || { let i = a.find('(')?; Some(&a[i + 1..a[i..].find(')')? + i]) };
            if code && a.starts_with("227") {
                if let Some((ip, port)) = find_pair(a.get(3..).unwrap_or("")) { cx.add(&F_PIP, l, p, n - p, Value::Ip4(ip)); cx.add(&F_PP, l, p, n - p, Value::U(port as u64)); if own(cx.src).is_some_and(|x| x != ip) { cx.gen(&F_PNAT, Value::B(true)); } }
            } else if code && a.starts_with("229") {
                if let Some(port) = arg().and_then(|t| { let d = t.chars().next()?; t.split(d).filter(|x| !x.is_empty()).last()?.parse::<u16>().ok() }) {
                    match cx.src { Addr::V4(x) => { cx.add(&F_SIP, l, p, 0, Value::Ip4(x)); } Addr::V6(x) => { cx.add(&F_SIP6, l, p, 0, Value::Ip6(x)); } _ => {} }
                    cx.add(&F_SP, l, p, n - p, Value::U(port as u64));
                }
            }
        } else {
            let (e, p) = word(l.d); if e > 0 { cx.str(&F_CMD, l, 0, e)?; } if p < n { cx.str(&F_ARG, l, p, n - p)?; }
            let a = cx.utf8(&l.d[p..]);
            if l.d[..e].eq_ignore_ascii_case(b"PORT") {
                if let Some((ip, port)) = port_pair(a) { cx.add(&F_AIP, l, p, n - p, Value::Ip4(ip)); cx.add(&F_AP, l, p, n - p, Value::U(port as u64)); if own(cx.src).is_some_and(|x| x != ip) { cx.gen(&F_ANAT, Value::B(true)); } }
            } else if l.d[..e].eq_ignore_ascii_case(b"EPRT") {
                let v: Vec<&str> = a.chars().next().map(|d| a.split(d).collect()).unwrap_or_default();
                if let [_, af, ip, port, ..] = v[..] {
                    if let Ok(af) = af.parse::<u64>() { cx.add(&F_EAF, l, p, n - p, Value::U(af)); }
                    match ip.parse() { Ok(std::net::IpAddr::V4(x)) => { cx.add(&F_EIP, l, p, n - p, Value::Ip4(x.octets())); } Ok(std::net::IpAddr::V6(x)) => { cx.add(&F_EIP6, l, p, n - p, Value::Ip6(x.octets())); } _ => {} }
                    if let Ok(x) = port.parse::<u16>() { cx.add(&F_EP, l, p, n - p, Value::U(x as u64)); }
                }
            }
        }
        cx.close(); o += full;
    }
    Ok(())
}
fn ftp_data<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&FTPD, b, b.len()); append!(cx, n, " ({} bytes data)", b.len());
    info!(cx, "FTP Data: {} bytes", b.len());
    Ok(())
}
fn nntp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = is_server(cx, 119);
    cx.layer(&NNTP, b, b.len());
    let first = cx.utf8(&b.d[..line(b.d, 0).0]);
    info!(cx, "{}: {first}", if srv { "Response" } else { "Request" });
    cx.gen(if srv { &N_RSP } else { &N_REQ }, Value::B(true));
    let mut o = 0;
    while o < b.len() { let n = line(b.d, o).1; let s = cx.utf8(b.bytes(o, n)?); text!(cx, b, o, n, "{}", s.escape_debug()); o += n; }
    Ok(())
}

fn irc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = is_server(cx, 6667);
    cx.layer(&IRC, b, b.len());
    info!(cx, "{}", if srv { "Response" } else { "Request" });
    let mut o = 0;
    while o < b.len() {
        let (n, full) = line(b.d, o); let l = b.sub(o, n); o += full;
        if n == 0 { continue; }
        cx.str(if srv { &I_RS } else { &I_RQ }, l, 0, n)?; cx.open();
        let mut p = 0;
        if l.d[0] == b':' { let (e, r) = word(l.d); if e > 1 { cx.str(if srv { &I_SP } else { &I_QP }, l, 1, e - 1)?; } p = r; }
        let (e, r) = word(&l.d[p..]);
        if e == 0 { cx.expert(Sev::Warn, "Malformed", "Message has no command"); cx.close(); continue; }
        let cmd = cx.str(if srv { &I_SC } else { &I_QC }, l, p, e)?; info_add!(cx, " ({cmd})");
        if srv && e == 3 { if let Ok(v) = cmd.parse::<u64>() { cx.add(&I_SN, l, p, e, Value::U(v)); } }
        p += r;
        // Middle parameters run up to the first " :", which starts the trailer.
        let tr = if l.d.get(p) == Some(&b':') { Some(p) } else { l.d[p..].windows(2).position(|w| w == b" :").map(|i| p + i + 1) };
        let stop = tr.unwrap_or(n);
        if l.d[p..stop].iter().any(|c| *c != b' ') {
            text!(cx, l, p, stop - p, "Command parameters"); cx.open();
            while p < stop { let (e, r) = word(&l.d[p..stop]); if e > 0 { cx.str(if srv { &I_SA } else { &I_QA }, l, p, e)?; } p += r.max(1); }
            cx.close();
        }
        if let Some(t) = tr {
            cx.str(if srv { &I_ST } else { &I_QT }, l, t + 1, n - t - 1)?;
            let mut q = t + 1;
            while let Some(s) = l.find(q, 1) {
                let Some(e) = l.find(s + 1, 1) else { cx.expert(Sev::Warn, "Malformed", "Missing ending tag delimiter (0x01)"); break };
                if cmd != "PRIVMSG" && cmd != "NOTICE" { break; }
                let c = l.sub(s + 1, e - s - 1); let (w, r) = word(c.d);
                if w > 0 { cx.str(&I_CC, c, 0, w)?; if r < c.len() { cx.str(&I_CP, c, r, c.len() - r)?; } }
                q = e + 1;
            }
        }
        cx.close();
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn telnet_commands() {
        assert_eq!(iac_end(&[255, 251, 1], 0), Some(3)); assert_eq!(iac_end(&[255, 251], 0), None);
        assert_eq!(iac_end(&[255, 250, 24, 255, 255, 1, 255, 240], 0), Some(8)); assert_eq!(iac_end(&[255, 250, 24, 1], 0), None);
        assert!(matches!(telnet_frame(&[65, 255, 250, 24]), Frame::Need(0)) && matches!(telnet_frame(b"abc"), Frame::Pdu(3)));
    }
    #[test] fn ports() { assert_eq!(port_pair("192,0,2,1,200,10"), Some(([192, 0, 2, 1], 51210))); assert_eq!(port_pair("1,2,3"), None); assert_eq!(find_pair(" 7,x,192,0,2,2,31,64"), Some(([192, 0, 2, 2], 8000))); }
}
