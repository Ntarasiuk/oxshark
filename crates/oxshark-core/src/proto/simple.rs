//! Small services: echo, discard, daytime, time, whois, finger, gopher, TFTP and syslog.
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const TFTP_OPS: &[(u64, &str)] = &[(1, "Read Request"), (2, "Write Request"), (3, "Data Packet"), (4, "Acknowledgement"), (5, "Error Code"), (6, "Option Acknowledgement"), (255, "Information (MSDP)")];
const FACILITY: &[(u64, &str)] = &[(0, "KERN - kernel messages"), (1, "USER - random user-level messages"), (2, "MAIL - mail system"), (3, "DAEMON - system daemons"), (4, "AUTH - security/authorization messages"), (5, "SYSLOG - messages generated internally by syslogd"), (6, "LPR - line printer subsystem"), (7, "NEWS - network news subsystem"),
    (8, "UUCP - UUCP subsystem"), (9, "CRON - clock daemon"), (10, "AUTHPRIV - security/authorization messages (private)"), (11, "FTP - ftp daemon"), (12, "NTP - ntp subsystem"), (13, "LOGAUDIT - log audit"), (14, "LOGALERT - log alert"), (15, "CRON - clock daemon"),
    (16, "LOCAL0 - reserved for local use"), (17, "LOCAL1 - reserved for local use"), (18, "LOCAL2 - reserved for local use"), (19, "LOCAL3 - reserved for local use"), (20, "LOCAL4 - reserved for local use"), (21, "LOCAL5 - reserved for local use"), (22, "LOCAL6 - reserved for local use"), (23, "LOCAL7 - reserved for local use")];
const LEVEL: &[(u64, &str)] = &[(0, "EMERG - system is unusable"), (1, "ALERT - action must be taken immediately"), (2, "CRIT - critical conditions"), (3, "ERR - error conditions"), (4, "WARNING - warning conditions"), (5, "NOTICE - normal but significant condition"), (6, "INFO - informational"), (7, "DEBUG - debug-level messages")];
fields! {
    ECHO = proto("echo", "Echo", "ECHO");
    ECHO_REQ = boolean("echo.request", "Echo request").flag("True", "False");
    ECHO_RSP = boolean("echo.response", "Echo response").flag("True", "False");
    ECHO_DATA = bytes("echo.data", "Echo data");
    DISCARD = proto("discard", "Discard Protocol", "DISCARD");
    DIS_DATA = bytes("discard.data", "Data");
    DIS_LEN = uint("discard.len", "Reported Length");
    DAYTIME = proto("daytime", "Daytime Protocol", "DAYTIME");
    DAY_RR = boolean("daytime.response_request", "Type").flag("Response", "Request");
    DAY_S = string("daytime.string", "Daytime");
    TIME = proto("time", "Time Protocol", "TIME");
    TIME_R = boolean("time.response", "Type").flag("Response", "Request");
    TIME_T = uint("time.time", "Time");
    WHOIS = proto("whois", "WHOIS", "WHOIS");
    WH_Q = string("whois.query", "Query");
    WH_A = string("whois.answer", "Answer");
    WH_IN = framenum("whois.answer_in", "Answer In");
    WH_TO = framenum("whois.answer_to", "Query In");
    WH_T = duration("whois.response_time", "Response Time");
    FINGER = proto("finger", "FINGER", "FINGER");
    FI_Q = string("finger.query", "Query");
    FI_R = string("finger.response", "Response");
    FI_IN = framenum("finger.response_in", "Response In");
    FI_TO = framenum("finger.response_to", "Request In");
    FI_T = duration("finger.response_time", "Response Time");
    GOPHER = proto("gopher", "Gopher", "Gopher");
    GO_REQ = string("gopher.request", "Gopher client request");
    GO_DIR = string("gopher.directory", "Directory item");
    GO_T = string("gopher.directory.type", "Type");
    GO_N = string("gopher.directory.name", "Name");
    GO_S = string("gopher.directory.selector", "Selector");
    GO_H = string("gopher.directory.host", "Host");
    GO_P = string("gopher.directory.port", "Port");
    GO_U = string("gopher.unknown", "Unknown Gopher transaction data");
    TFTP = proto("tftp", "Trivial File Transfer Protocol", "TFTP");
    TF_OP = uint("tftp.opcode", "Opcode").vals(TFTP_OPS);
    TF_SRC = string("tftp.source_file", "Source File");
    TF_DST = string("tftp.destination_file", "Destination File");
    TF_TYPE = string("tftp.type", "Type");
    TF_BLK = uint("tftp.block", "Block");
    TF_FULL = uint("tftp.block.full", "Full Block Number");
    TF_ERR = uint("tftp.error.code", "Error code").vals(&[(0, "Not defined"), (1, "File not found"), (2, "Access violation"), (3, "Disk full or allocation exceeded"), (4, "Illegal TFTP Operation"), (5, "Unknown transfer ID"), (6, "File already exists"), (7, "No such user"), (8, "Option negotiation failed")]);
    TF_MSG = string("tftp.error.message", "Error message");
    TF_ON = string("tftp.option.name", "Option name");
    TF_OV = string("tftp.option.value", "Option value");
    TF_DATA = bytes("tftp.data", "Data");
    SYSLOG = proto("syslog", "Syslog message", "Syslog");
    SY_F = uint("syslog.facility", "Facility").vals(FACILITY);
    SY_L = uint("syslog.level", "Level").vals(LEVEL);
    SY_V = string("syslog.version", "Version");
    SY_TS = time("syslog.timestamp", "Timestamp");
    SY_TO = string("syslog.timestamp_rfc3164", "Timestamp (RFC3164)");
    SY_H = string("syslog.hostname", "Hostname");
    SY_A = string("syslog.appname", "App Name");
    SY_P = string("syslog.procid", "Process ID");
    SY_I = string("syslog.msgid", "Message ID");
    SY_BOM = hex("syslog.msgid.bom", "BOM", 6);
    SY_SD = none("syslog.sd", "Structured Data");
    SY_E = none("syslog.sd.element", "Element");
    SY_EN = string("syslog.sd.element.name", "Element Name");
    SY_PR = none("syslog.sd.param", "Parameter");
    SY_PN = string("syslog.sd.param.name", "Parameter Name");
    SY_PV = string("syslog.sd.param.value", "Parameter Value");
    SY_M = string("syslog.msg", "Message");
    SY_LEN = string("syslog.msglen", "Message Length");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&ECHO, echo).on(&[On(Udp, 7), On(Tcp, 7)]),
    Dissector::new(&DISCARD, discard).on(&[On(Udp, 9), On(Tcp, 9)]),
    Dissector::new(&DAYTIME, daytime).on(&[On(Udp, 13), On(Tcp, 13)]),
    Dissector::new(&TIME, time_p).on(&[On(Udp, 37), On(Tcp, 37)]),
    Dissector::new(&WHOIS, whois).on(&[On(Tcp, 43)]).decoder(|| Box::new(AskOnce::default())),
    Dissector::new(&FINGER, finger).on(&[On(Tcp, 79)]).decoder(|| Box::new(AskOnce::default())),
    Dissector::new(&GOPHER, gopher).on(&[On(Tcp, 70)]),
    Dissector::new(&TFTP, tftp).on(&[On(Udp, 69), HeurUdp]).heur(is_tftp).decoder(|| Box::new(TftpDec::default())),
    Dissector::new(&SYSLOG, syslog).on(&[On(Udp, 514), On(Tcp, 601)]).frame(syslog_frame),
] };
fn from_server(cx: &Cx, port: u16) -> bool { cx.sport == Some(port) && cx.dport != Some(port) }

fn echo<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ECHO, b, b.len());
    let req = cx.dport == Some(7);
    info!(cx, "{}", if req { "Request" } else { "Response" });
    cx.gen(if req { &ECHO_REQ } else { &ECHO_RSP }, Value::B(true));
    cx.bytes(&ECHO_DATA, b, 0, b.len())?;
    Ok(())
}
fn discard<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&DISCARD, b, b.len());
    info!(cx, "Discard");
    cx.bytes(&DIS_DATA, b, 0, b.len())?;
    cx.gen(&DIS_LEN, Value::U(b.len() as u64));
    Ok(())
}
fn daytime<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&DAYTIME, b, b.len());
    let r = cx.sport == Some(13);
    info!(cx, "DAYTIME {}", if r { "Response" } else { "Request" });
    cx.gen(&DAY_RR, Value::B(r));
    if r { cx.str(&DAY_S, b, 0, b.len())?; }
    Ok(())
}
fn time_p<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TIME, b, b.len());
    let r = cx.sport == Some(37);
    info!(cx, "TIME {}", if r { "Response" } else { "Request" });
    cx.gen(&TIME_R, Value::B(r));
    if r { let v = cx.be(&TIME_T, b, 0, 4)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{}", fmt_time_utc((v as i64 - 2_208_988_800) * 1_000_000_000)); } }
    Ok(())
}

/// One request line, then everything the server sends until it closes.
#[derive(Default)]
struct AskOnce { asked: bool }
impl Decoder for AskOnce {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if cx.dir == 1 { return Frame::Need(0); }
        match memchr::memchr(b'\n', d) { Some(i) => { self.asked = true; Frame::Pdu(if self.asked { i + 1 } else { d.len() }) } None => Frame::Need(0) }
    }
    fn finish(&mut self, _: u8) -> bool { true }
}
/// The first message of the given direction in this stream.
fn first_pdu<'a>(cx: &Cx<'a>, dir: u8) -> Option<u32> { cx.stream?.pdus.iter().take(64).find(|p| p.dir == dir).map(|p| p.pkt) }
fn ask_links(cx: &mut Cx, server: bool, f: [&'static Field; 3]) {
    if server {
        let Some(q) = first_pdu(cx, 0) else { return };
        cx.gen(f[1], Value::U(q as u64 + 1));
        let d = cx.t.pkts[cx.pkt as usize].ts - cx.t.pkts[q as usize].ts; cx.gen(f[2], Value::D(d));
    } else if let Some(p) = first_pdu(cx, 1) { cx.gen(f[0], Value::U(p as u64 + 1)); }
}
/// Adds one string node per line.
pub fn add_lines<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() { let (_, n) = line(b.d, o); cx.str(f, b, o, n)?; o += n; }
    Ok(())
}
fn whois<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = from_server(cx, 43);
    let n = cx.layer(&WHOIS, b, b.len());
    append!(cx, n, ": {}", if srv { "Answer" } else { "Query" });
    if cx.wants_info() {
        let q = if srv { cx.stream.and_then(|s| s.pdus.iter().take(64).find(|p| p.dir == 0)).map(|p| cx.t.pdu_bytes(p)).unwrap_or_default() } else { b.d.to_vec() };
        info!(cx, "{}: {}", if srv { "Answer" } else { "Query" }, String::from_utf8_lossy(&q[..line(&q, 0).0]));
    }
    ask_links(cx, srv, [&WH_IN, &WH_TO, &WH_T]);
    if srv { add_lines(cx, &WH_A, b) } else { cx.str(&WH_Q, b, 0, b.len()).map(|_| ()) }
}
fn finger<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = from_server(cx, 79);
    let n = cx.layer(&FINGER, b, b.len());
    append!(cx, n, ": {}", if srv { "Response" } else { "Query" });
    info!(cx, "{}", if srv { "Response" } else { "Query" });
    cx.str(if srv { &FI_R } else { &FI_Q }, b, 0, b.len())?;
    ask_links(cx, srv, [&FI_IN, &FI_TO, &FI_T]);
    Ok(())
}

fn go_type(c: u8) -> &'static str {
    match c { b'0' => "Text file", b'1' => "Gopher menu", b'2' => "CSO phone book server", b'3' => "Error", b'4' => "BinHexed Macintosh file", b'5' => "DOS binary archive", b'6' => "UNIX uuencoded file", b'7' => "Index-search server", b'8' => "Telnet session", b'9' => "Binary file", b'+' => "Redundant server", b'T' => "TN3270 session", b'g' => "GIF file", b'I' => "Image file", b'h' => "HTML file", b'i' => "Informational text", b's' => "Sound file", _ => "Unknown" }
}
fn gopher<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let srv = from_server(cx, 70);
    let n = cx.layer(&GOPHER, b, b.len());
    if !srv {
        let (l, _) = line(b.d, 0);
        let s = if l == 0 { "[Directory list]" } else { cx.utf8(&b.d[..l]) };
        append!(cx, n, " request: {}", escape(s));
        info!(cx, "Request: {}", escape(s));
        cx.add(&GO_REQ, b, 0, l, Value::S(s));
        return Ok(());
    }
    info!(cx, "Response");
    let mut o = 0;
    let mut dir = false;
    while o < b.len() {
        let (l, n) = line(b.d, o);
        let t = &b.d[o..o + l];
        let p: Vec<&[u8]> = t.splitn(4, |c| *c == b'\t').collect();
        if p.len() < 4 || p[0].is_empty() || !p[3].first().is_some_and(|c| c.is_ascii_digit()) { break; }
        dir = true;
        let nm = cx.utf8(&p[0][1..]);
        cx.add(&GO_DIR, b, o + 1, p[0].len() - 1, Value::S(nm)); cx.open();
        let c = p[0][0];
        let k = cx.add_str(&GO_T, b, o, 1, &format!("'{}'", c as char)); label!(cx, k, "Type: {} ('{}')", go_type(c), c as char);
        cx.add(&GO_N, b, o + 1, p[0].len() - 1, Value::S(nm));
        let mut q = o + p[0].len() + 1;
        for (f, v) in [(&GO_S, p[1]), (&GO_H, p[2]), (&GO_P, p[3].split(|c| *c == b'\t').next().unwrap_or(&[]))] { let s = cx.utf8(v); cx.add(f, b, q, v.len(), Value::S(s)); q += v.len() + 1; }
        cx.close();
        o += n;
    }
    append!(cx, n, " response: {}", if dir { "[Directory list]" } else { "[Unknown]" });
    if !dir { cx.str(&GO_U, b, o, b.len() - o)?; }
    Ok(())
}

/// Transfers move to a fresh server port, so recognise the first packet sent from there.
fn is_tftp(d: &[u8]) -> bool {
    if d.len() < 4 || d[0] != 0 { return false; }
    let strs = |o: usize| -> Vec<&[u8]> { d[o..].split(|c| *c == 0).collect() };
    match d[1] {
        1 | 2 => { let s = strs(2); s.len() >= 3 && !s[0].is_empty() && is_text(s[0]) && ["octet", "netascii", "mail"].iter().any(|m| s[1].eq_ignore_ascii_case(m.as_bytes())) }
        3 => (5..=516).contains(&d.len()) && d[2..4] == [0, 1],
        4 => d == [0, 4, 0, 0],
        5 => d.len() > 5 && d[2] == 0 && d[3] <= 8 && d.last() == Some(&0) && is_text(&d[4..d.len() - 1]),
        6 => { let s = strs(2); s.len() >= 3 && ["blksize", "tsize", "timeout", "windowsize", "msftwindow", "utimeout", "multicast"].iter().any(|m| s[0].eq_ignore_ascii_case(m.as_bytes())) && s[1].iter().all(|c| c.is_ascii_digit()) }
        _ => false,
    }
}
fn tftp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TFTP, b, b.len());
    let op = cx.be(&TF_OP, b, 0, 2)?;
    match TF_OP.lookup(op) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown (0x{op:04x})") }
    match op {
        1 | 2 => {
            let (f, l) = cx.cstr(if op == 1 { &TF_SRC } else { &TF_DST }, b, 2)?;
            let (t, m) = cx.cstr(&TF_TYPE, b, 2 + l)?;
            info_add!(cx, ", File: {f}, Transfer type: {t}");
            tftp_opts(cx, b, 2 + l + m)?;
        }
        3 | 4 => {
            let k = cx.be(&TF_BLK, b, 2, 2)?;
            let k = cx.meta_u64(&TF_FULL).unwrap_or(k);
            if op == 3 { cx.add_meta(); }
            info_add!(cx, ", Block: {k}");
            if op == 3 {
                // The block size may have been negotiated; learn it from the first block of this conversation.
                if b.len() - 4 < block_size(cx) { info_add!(cx, " (last)"); }
                if b.len() > 4 { cx.data(b.at(4)); }
            }
        }
        5 => { let e = cx.be(&TF_ERR, b, 2, 2)?; let (m, _) = cx.cstr(&TF_MSG, b, 4)?; info_add!(cx, ", Code: {}, Message: {m}", TF_ERR.lookup(e).map_or_else(|| format!("Unknown ({e})"), String::from)); cx.expert(Sev::Warn, "Response", "TFTP ERROR packet"); }
        6 | 255 => tftp_opts(cx, b, 2)?,
        _ => { if b.len() > 2 { cx.bytes(&TF_DATA, b, 2, b.len() - 2)?; } }
    }
    Ok(())
}
fn block_size(cx: &Cx) -> usize {
    cx.pdu.and_then(|p| p.meta.as_ref()).and_then(|m| m.headers.iter().find(|h| &*h.0 == "blksize")).and_then(|h| h.1.parse().ok()).unwrap_or(512)
}
/// Remembers a block size negotiated in the option acknowledgement.
#[derive(Default)]
struct TftpDec { blk: Option<Box<str>>, full: u64 }
impl Decoder for TftpDec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.starts_with(&[0, 6]) {
            let v: Vec<&[u8]> = d[2..].split(|c| *c == 0).collect();
            self.blk = v.chunks_exact(2).find(|o| o[0].eq_ignore_ascii_case(b"blksize")).and_then(|o| std::str::from_utf8(o[1]).ok()).map(Into::into);
        } else if d.starts_with(&[0, 3]) && d.len() >= 4 {
            // Block numbers wrap at 16 bits; continue counting.
            let n = u16::from_be_bytes([d[2], d[3]]);
            self.full = self.full.wrapping_add_signed(n.wrapping_sub(self.full as u16) as i16 as i64);
            if self.full >> 48 != 0 { self.full = n as u64; }
            cx.meta.kv.push((&TF_FULL, crate::stream::Val::U(self.full)));
            if let Some(b) = &self.blk { cx.meta.headers.push(("blksize".into(), b.clone())); }
        }
        Frame::Pdu(d.len())
    }
}
fn tftp_opts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o < b.len() {
        let e = b.find(o, 0).ok_or(Short)?; let z = b.find(e + 1, 0).ok_or(Short)?;
        let (n, v) = (cx.utf8(&b.d[o..e]), cx.utf8(&b.d[e + 1..z]));
        text!(cx, b, o, z + 1 - o, "Option: {n} = {v}");
        info_add!(cx, ", {n}={v}");
        cx.open(); cx.cstr(&TF_ON, b, o)?; cx.cstr(&TF_OV, b, e + 1)?; cx.close();
        o = z + 1;
    }
    Ok(())
}

/// Octet counting or newline termination (RFC 6587).
fn syslog_frame(d: &[u8]) -> Frame {
    if d[0].is_ascii_digit() {
        let Some(i) = d.iter().take(8).position(|c| !c.is_ascii_digit()) else { return Frame::Need(0) };
        if d[i] == b' ' { let n = std::str::from_utf8(&d[..i]).unwrap().parse::<usize>().unwrap_or(0) + i + 1; return if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }; }
    }
    if d[0] != b'<' { return Frame::Reject; }
    match memchr::memchr2(b'\n', 0, d) { Some(i) => Frame::Pdu(i + 1), None => Frame::Need(0) }
}
/// RFC 3339 timestamp to Unix nanoseconds.
pub fn rfc3339(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| s.get(a..b).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<u32>().ok());
    let c = s.as_bytes();
    if c.len() < 20 || c[4] != b'-' || c[7] != b'-' || c[10] != b'T' || c[13] != b':' || c[16] != b':' { return None; }
    let mut t = from_civil(n(0, 4)? as i64, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let mut o = 19;
    if c[o] == b'.' { let e = c[o + 1..].iter().position(|x| !x.is_ascii_digit())? + o + 1; let f = &s[o + 1..e.min(o + 10)]; t += f.parse::<i64>().ok()? * 10i64.pow(9 - f.len() as u32); o = e; }
    match *c.get(o)? { b'Z' if c.len() == o + 1 => Some(t), z @ (b'+' | b'-') if c.len() == o + 6 && c[o + 3] == b':' => { let x = (n(o + 1, o + 3)? * 60 + n(o + 4, o + 6)?) as i64 * 60_000_000_000; Some(if z == b'+' { t - x } else { t + x }) } _ => None }
}
fn syslog<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut p = 0;
    let n = cx.layer(&SYSLOG, b, b.len());
    if cx.stream.is_some_and(|s| s.kind == Kind::Tcp) && b.u8(0)?.is_ascii_digit() { let e = b.find(0, b' ').ok_or(Short)?; cx.str(&SY_LEN, b, 0, e)?; p = e + 1; }
    let pri = if b.d.get(p) == Some(&b'<') {
        let e = b.d[p + 1..].iter().take(5).position(|c| !c.is_ascii_digit()).unwrap_or(0);
        let v = Some(b.d[p + 1..p + 1 + e].iter().fold(0, |v, c| v * 10 + (c - b'0') as u64) & 0x3ff);
        if let Some(v) = v { for (f, m) in [(&SY_F, 0x3f8), (&SY_L, 7)] { let k = cx.add(f, b, p, e + 2, Value::U((v & m) >> m.trailing_zeros())); if k != NOP { cx.nodes[k].mask = m; cx.nodes[k].len = 2; } } p += e + 1; if b.d.get(p) == Some(&b'>') { p += 1; } }
        v
    } else { None };
    let end = b.len() - b.d[p.min(b.len())..].iter().rev().take_while(|c| matches!(c, 0 | b'\n' | b'\r')).count();
    if cx.wants_info() {
        let m = b.d[p..].split(|c| *c == 0).next().unwrap_or(&[]);
        let s = String::from_utf8_lossy(m).replace('\u{feff}', "\\uFEFF");
        let s = escape(&s);
        let t = pri.map(|v| { let w = |f: &Field, x| f.lookup(x).unwrap_or("UNKNOWN").split(" - ").next().unwrap_or(""); format!("{}.{}: ", w(&SY_F, v >> 3), w(&SY_L, v & 7)) });
        info!(cx, "{}{s}", t.as_deref().unwrap_or(""));
        append!(cx, n, ": {}{s}", t.as_deref().unwrap_or("(unknown): "));
    }
    let word = |o: usize| b.d[o.min(end)..end].iter().position(|c| *c == b' ').map(|i| i + o);
    let is5424 = pri.is_some() && b.d.get(p).is_some_and(|c| c.is_ascii_digit()) && b.d.get(p + 1) == Some(&b' ');
    if is5424 {
        cx.str(&SY_V, b, p, 1)?; p += 2;
        for (i, f) in [&SY_TS, &SY_H, &SY_A, &SY_P, &SY_I].into_iter().enumerate() {
            let Some(e) = word(p) else { return Ok(()) };
            if i == 0 { if let Some(t) = std::str::from_utf8(&b.d[p..e]).ok().and_then(|s| if s == "-" { Some(0) } else { rfc3339(s) }) { cx.add(f, b, p, e - p, Value::T(t)); } }
            else if e > p { cx.str(f, b, p, e - p)?; }
            p = e + 1;
        }
        if b.d.get(p) == Some(&b'-') { let k = cx.add(&SY_SD, b, p, 1, Value::None); append!(cx, k, ": -"); p += 1; }
        else if b.d.get(p) == Some(&b'[') && b.d[p..end].contains(&b']') { p = structured(cx, b.sub(0, end), p)?; }
        else { if p < end { cx.str(&SY_M, b, p, end - p)?; } return Ok(()); }
        if b.d.get(p) == Some(&b' ') { p += 1; }
        if b.d[p.min(end)..end].starts_with(b"\xef\xbb\xbf") { cx.be(&SY_BOM, b, p, 3)?; p += 3; }
        if p < end { cx.str(&SY_M, b, p, end - p)?; }
        return Ok(());
    }
    // BSD style: "Mmm dd hh:mm:ss host tag: text".
    let t = b.d.get(p..p + 16).unwrap_or(&[]);
    if t.len() == 16 && t[3] == b' ' && t[6] == b' ' && t[9] == b':' && t[12] == b':' && t[15] == b' ' {
        cx.str(&SY_TO, b, p, 15)?; p += 16;
        if let Some(e) = word(p) { cx.str(&SY_H, b, p, e - p)?; p = e + 1; }
        if let Some(i) = b.d[p.min(end)..end].iter().take(33).position(|c| matches!(c, b' ' | b':' | b'[')) { cx.str(&SY_P, b, p, i)?; p += i + 1; }
    }
    if p < end { cx.str(&SY_M, b, p, end - p)?; }
    Ok(())
}
/// `[id name="value" ...]...`; returns the offset after it.
fn structured<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: usize) -> R<usize> {
    let sd = cx.add(&SY_SD, b, p, 0, Value::None);
    cx.open();
    let (mut o, mut cnt) = (p, 0);
    while b.d.get(o) == Some(&b'[') {
        let s = o + 1;
        let e = s + b.d[s..].iter().position(|c| matches!(c, b' ' | b']')).unwrap_or(b.len() - s);
        let id = cx.utf8(&b.d[s..e]);
        let el = cx.add(&SY_E, b, o, 0, Value::None);
        cx.open(); cx.str(&SY_EN, b, s, e - s)?;
        o = e;
        let mut np = 0;
        while b.d.get(o) == Some(&b' ') {
            o += 1;
            let Some(q) = b.d[o..].iter().position(|c| matches!(c, b'=' | b']' | b' ')).map(|i| i + o) else { break };
            if b.d[q] != b'=' || b.d.get(q + 1) != Some(&b'"') { o = b.find(o, b']').unwrap_or(b.len()); break; }
            let mut z = q + 2;
            while z < b.len() && b.d[z] != b'"' { z += if b.d[z] == b'\\' { 2 } else { 1 }; }
            if z >= b.len() { o = b.len(); break; }
            let nm = cx.utf8(&b.d[o..q]);
            let k = cx.add(&SY_PR, b, o, z + 1 - o, Value::None); append!(cx, k, " ({nm})");
            cx.open(); cx.str(&SY_PN, b, o, q - o)?; cx.str(&SY_PV, b, q + 2, z - q - 2)?; cx.close();
            np += 1; o = z + 1;
        }
        if b.d.get(o) == Some(&b']') { o += 1; }
        append!(cx, el, " ({id}) ({np} parameter{})", if np == 1 { "" } else { "s" });
        cx.close(); cnt += 1;
    }
    cx.close();
    append!(cx, sd, " ({cnt} element{})", if cnt == 1 { "" } else { "s" });
    Ok(o)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn stamps() {
        assert_eq!(rfc3339("1970-01-01T00:00:01.5Z"), Some(1_500_000_000));
        assert_eq!(rfc3339("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(rfc3339("1970-01-01T01:00:00."), None);
    }
    #[test] fn tftp_strict() { assert!(is_tftp(b"\0\x01a\0octet\0") && !is_tftp(b"\0\x01a") && !is_tftp(b"\0\x03\0\x02x")); }
}
