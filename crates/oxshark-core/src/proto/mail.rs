//! Mail: SMTP (RFC 5321), POP3 (RFC 1939), IMAP (RFC 9051) and the message headers they carry (RFC 5322).
use super::appkit::*;
use super::text::{coded, plain, word, Side};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

fields! {
    SMTP = proto("smtp", "Simple Mail Transfer Protocol", "SMTP");
    S_REQ = boolean("smtp.req", "Request");
    S_RSP = boolean("smtp.rsp", "Response");
    S_LINE = string("smtp.command_line", "Command Line");
    S_CMD = string("smtp.req.command", "Command");
    S_PAR = string("smtp.req.parameter", "Request parameter");
    S_RES = string("smtp.response", "Response");
    S_CODE = uint("smtp.response.code", "Response code").vals(CODES);
    S_RP = string("smtp.rsp.parameter", "Response parameter");
    S_USER = string("smtp.auth.username", "Username");
    S_PASS = string("smtp.auth.password", "Password");
    S_BOTH = string("smtp.auth.username_password", "Username/Password");
    S_EOM = none("smtp.eom", "EOM");
    S_LEN = uint("smtp.data.reassembled.length", "Reassembled DATA length");
    POP = proto("pop", "Post Office Protocol", "POP");
    P_RSP = string("pop.response", "Response");
    P_IND = string("pop.response.indicator", "Response indicator");
    P_DESC = string("pop.response.description", "Response description");
    P_DATA = string("pop.response.data", "Data");
    P_REQ = string("pop.request", "Request");
    P_CMD = string("pop.request.command", "Request command");
    P_PAR = string("pop.request.parameter", "Request parameter");
    P_LEN = uint("pop.data.reassembled.length", "Reassembled DATA length");
    IMAP = proto("imap", "Internet Message Access Protocol", "IMAP");
    M_ISR = boolean("imap.isrequest", "Request");
    M_LINE = string("imap.line", "Line");
    M_REQ = string("imap.request", "Request");
    M_RQT = string("imap.request_tag", "Request Tag");
    M_RSP = string("imap.response", "Response");
    M_RST = string("imap.response_tag", "Response Tag");
    M_RQC = string("imap.request.command", "Request Command");
    M_RSC = string("imap.response.command", "Response Command");
    M_ST = string("imap.response.status", "Response Status");
    M_TAG = string("imap.tag", "Tag");
    M_CMD = string("imap.command", "Command");
    M_FOLD = string("imap.request.folder", "Request Folder");
    M_UID = boolean("imap.request.command.uid", "Request isUID");
    M_USER = string("imap.request.username", "Request Username");
    M_PASS = string("imap.request.password", "Request Password");
    M_IN = framenum("imap.response_in", "Response In");
    M_TO = framenum("imap.response_to", "Request In");
    M_TIME = duration("imap.time", "Response Time");
    IMF = proto("imf", "Internet Message Format", "IMF");
    H_TEXT = none("imf.message_text", "Message-Text");
    H_EXT = string("imf.extension", "Unknown-Extension");
    H_ET = string("imf.extension.type", "Type");
    H_EV = string("imf.extension.value", "Value");
    H_ADDR = string("imf.address", "Address");
    H_NAME = string("imf.display_name", "Display-Name");
    H_AL = string("imf.address_list.item", "Item");
    H_ML = string("imf.mailbox_list.item", "Item");
    H_CT = string("imf.content.type", "Content-Type");
    H_CTT = string("imf.content.type.type", "Type");
    H_CTP = string("imf.content.type.parameters", "Parameters");
    H_DATE = string("imf.date", "Date"); H_FROM = string("imf.from", "From"); H_SENDER = string("imf.sender", "Sender"); H_REPLY = string("imf.reply_to", "Reply-To");
    H_TO = string("imf.to", "To"); H_CC = string("imf.cc", "Cc"); H_BCC = string("imf.bcc", "Bcc"); H_ID = string("imf.message_id", "Message-ID");
    H_IRT = string("imf.in_reply_to", "In-Reply-To"); H_REFS = string("imf.references", "References"); H_SUBJ = string("imf.subject", "Subject");
    H_COMM = string("imf.comments", "Comments"); H_UA = string("imf.user_agent", "User-Agent"); H_KEY = string("imf.keywords", "Keywords");
    H_RP = string("imf.return_path", "Return-Path"); H_RCV = string("imf.received", "Received"); H_CTE = string("imf.content.transfer_encoding", "Content-Transfer-Encoding");
    H_CID = string("imf.content.id", "Content-ID"); H_CD = string("imf.content.description", "Content-Description"); H_MIME = string("imf.mime_version", "MIME-Version");
    H_RDATE = string("imf.resent.date", "Resent-Date"); H_RFROM = string("imf.resent.from", "Resent-From"); H_RTO = string("imf.resent.to", "Resent-To"); H_RCC = string("imf.resent.cc", "Resent-Cc"); H_RID = string("imf.resent.message_id", "Resent-Message-ID");
    H_IMP = string("imf.importance", "Importance"); H_PRI = string("imf.priority", "Priority"); H_LANG = string("imf.content_language", "Content-Language"); H_DLV = string("imf.delivered_to", "Delivered-To");
    H_MAILER = string("imf.ext.mailer", "X-Mailer"); H_MOLE = string("imf.ext.mimeole", "X-MimeOLE"); H_UIDL = string("imf.ext.uidl", "X-UIDL"); H_VIR = string("imf.ext.virus_scanned", "X-Virus-Scanned"); H_ORIG = string("imf.ext.original-to", "X-Original-To");
    H_RSND = string("imf.resent.sender", "Resent-Sender"); H_RBCC = string("imf.resent.bcc", "Resent-Bcc"); H_AFWD = string("imf.autoforwarded", "Autoforwarded"); H_CONV = string("imf.conversion", "Conversion"); H_CONL = string("imf.conversion_with_loss", "Conversion-With-Loss");
    H_DD = string("imf.delivery_date", "Delivery-Date"); H_DEFD = string("imf.deferred_delivery", "Deferred-Delivery"); H_INC = string("imf.incomplete_copy", "Incomplete-Copy"); H_LDT = string("imf.latest_delivery_time", "Latest-Delivery-Time"); H_MT = string("imf.message_type", "Message-Type");
    H_ORA = string("imf.originator_return_address", "Originator-Return-Address"); H_SUP = string("imf.supersedes", "Supersedes"); H_DLX = string("imf.dl_expansion_history", "DL-Expansion-History"); H_XDI = string("imf.discarded_x400_ipms_extensions", "Discarded-X400-IPMS-Extensions"); H_XDM = string("imf.discarded_x400_mts_extensions", "Discarded-X400-MTS-Extensions");
    H_XCI = string("imf.x400_content_identifier", "X400-Content-Identifier"); H_XCT = string("imf.x400_content_type", "X400-Content-Type"); H_XMI = string("imf.x400_mts_identifier", "X400-MTS-Identifier"); H_XO = string("imf.x400_originator", "X400-Originator"); H_XR = string("imf.x400_received", "X400-Received"); H_XRC = string("imf.x400_recipients", "X400-Recipients");
    H_EXPD = string("imf.ext.expiry-date", "Expiry-Date"); H_TNEF = string("imf.ext.tnef-correlator", "X-MS-TNEF-Correlator"); H_AW = string("imf.ext.authentication_warning", "X-Authentication-Warning"); H_OEI = string("imf.original_encoded_information_types", "Original-Encoded-Information-Types");
    H_TIDX = string("imf.thread-index", "Thread-Index"); H_LINES = string("imf.lines", "Lines"); H_PREC = string("imf.precedence", "Precedence"); H_SENS = string("imf.sensitivity", "Sensitivity"); H_EXP = string("imf.expires", "Expires"); H_RBY = string("imf.reply_by", "Reply-By"); H_AUTOS = string("imf.autosubmitted", "Autosubmitted");
}
/// RFC 5321, 4954 and 3207 reply codes.
const CODES: &[(u64, &str)] = &[(211, "System status, or system help reply"), (214, "Help message"), (220, "<domain> Service ready"), (221, "<domain> Service closing transmission channel"), (235, "Authentication successful"), (250, "Requested mail action okay, completed"), (251, "User not local; will forward to <forward-path>"), (252, "Cannot VRFY user, but will accept message and attempt delivery"), (334, "AUTH input"), (354, "Start mail input; end with <CRLF>.<CRLF>"), (421, "<domain> Service not available, closing transmission channel"), (432, "A password transition is needed"), (450, "Requested mail action not taken: mailbox unavailable"), (451, "Requested action aborted: local error in processing"), (452, "Requested action not taken: insufficient system storage"), (454, "Temporary authentication failed"), (455, "Server unable to accommodate parameters"), (500, "Syntax error, command unrecognized"), (501, "Syntax error in parameters or arguments"), (502, "Command not implemented"), (503, "Bad sequence of commands"), (504, "Command parameter not implemented"), (530, "Authentication required"), (534, "Authentication mechanism is too weak"), (535, "Authentication credentials invalid"), (538, "Encryption required for requested authentication mechanism"), (550, "Requested action not taken: mailbox unavailable"), (551, "User not local; please try <forward-path>"), (552, "Requested mail action aborted: exceeded storage allocation"), (553, "Requested action not taken: mailbox name not allowed"), (554, "Transaction failed"), (555, "MAIL FROM/RCPT TO parameters not recognized or not implemented")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&SMTP, smtp).on(&[On(Tcp, 25), On(Tcp, 587)]).heur(plain).decoder(|| Box::new(Smtp { st: St::Cmd, tls: false, sent: false, side: Side::default() })),
    Dissector::new(&POP, pop).on(&[On(Tcp, 110)]).heur(plain).decoder(|| Box::new(Pop::default())),
    Dissector::new(&IMAP, imap).on(&[On(Tcp, 143)]).heur(plain).decoder(|| Box::new(Imap::default())),
    Dissector::new(&IMF, imf),
] };
fn tag(cx: &Cx) -> &'static str {
    match cx.pdu.and_then(|p| p.meta.as_ref()).and_then(|m| m.headers.first()).map(|h| &*h.0) { Some("mail") => "mail", Some("chunk") => "chunk", Some("user") => "user", Some("pass") => "pass", Some("both") => "both", Some("sasl") => "sasl", _ => "" }
}
/// Length of a dot-terminated block, terminator included.
fn block(d: &[u8]) -> Option<usize> {
    for (p, n) in [(&b".\r\n"[..], 3), (b".\n", 2)] { if d.starts_with(p) { return Some(n); } }
    let a = memchr::memmem::find(d, b"\r\n.\r\n").map(|i| i + 5); let b = memchr::memmem::find(d, b"\n.\n").map(|i| i + 3);
    match (a, b) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) }
}

#[derive(Clone, Copy, PartialEq)]
enum St { Cmd, Data, Chunk(usize), User, Pass, Both, Sasl }
/// `sent`: message bytes already seen, so a server reply no longer cancels DATA.
struct Smtp { st: St, tls: bool, sent: bool, side: Side }
impl Smtp {
    /// State after a client command line.
    fn command(&mut self, l: &[u8]) -> St {
        let (e, p) = word(l); let a = l[p..].trim_ascii();
        self.tls = l[..e].eq_ignore_ascii_case(b"STARTTLS");
        if l[..e].eq_ignore_ascii_case(b"DATA") { self.sent = false; St::Data }
        else if l[..e].eq_ignore_ascii_case(b"BDAT") { match std::str::from_utf8(&a[..word(a).0]).ok().and_then(|n| n.parse().ok()) { Some(n) if n > 0 => St::Chunk(n), _ => St::Cmd } }
        else if l[..e].eq_ignore_ascii_case(b"AUTH") {
            let (m, i) = word(a); let more = i < a.len(); let m = &a[..m];
            if m.eq_ignore_ascii_case(b"LOGIN") { if more { St::Pass } else { St::User } } else if more && m.eq_ignore_ascii_case(b"PLAIN") { St::Cmd } else if m.eq_ignore_ascii_case(b"PLAIN") { St::Both } else { St::Sasl }
        } else { St::Cmd }
    }
}
impl Decoder for Smtp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let client = self.side.client(cx, coded(d));
        let all = match frame_lines(d) { Frame::Pdu(n) => n, f => if client && matches!(self.st, St::Chunk(_)) { 0 } else { return f } };
        if !client {
            // Only the last reply matters: it answers the last command.
            let s = d[..all.saturating_sub(1)].iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1); let c = &d[s..all];
            if self.tls { self.tls = false; if c.starts_with(b"220") { cx.switch = REG.by_name.get("tls").copied(); } }
            match self.st { St::Data if !self.sent && !c.starts_with(b"354") && c[0] >= b'4' => self.st = St::Cmd, St::User | St::Pass | St::Both | St::Sasl if !c.starts_with(b"334") => self.st = St::Cmd, _ => {} }
            return Frame::Pdu(all);
        }
        let mut mark = |s: &str| cx.meta.headers.push((s.into(), "".into()));
        match self.st {
            St::Data => { self.sent = true; match block(d) { Some(n) => { mark("mail"); self.st = St::Cmd; Frame::Pdu(n) } None => Frame::Need(0) } }
            St::Chunk(n) => if d.len() < n { Frame::Need(n) } else { mark("chunk"); self.st = St::Cmd; Frame::Pdu(n) },
            St::User | St::Pass | St::Both | St::Sasl => {
                let (m, next) = match self.st { St::User => ("user", St::Pass), St::Pass => ("pass", St::Cmd), St::Both => ("both", St::Cmd), s => ("sasl", s) };
                mark(m); self.st = next; Frame::Pdu(line(d, 0).1)
            }
            St::Cmd => {
                let mut o = 0;
                while o < all { let (n, full) = line(&d[..all], o); let s = self.command(&d[o..o + n]); o += full; if s != St::Cmd { self.st = s; break; } }
                Frame::Pdu(o)
            }
        }
    }
}
fn server(cx: &Cx, ports: &[u16]) -> bool {
    if cx.sport.is_some_and(|p| ports.contains(&p)) { return true; } if cx.dport.is_some_and(|p| ports.contains(&p)) { return false; }
    cx.pdu.is_some_and(|p| p.dir == 1)
}
/// Hands a message to the header dissector, keeping the mail protocol in front.
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    let d = cx.depth; cx.depth = 0; let p = cx.protocol; cx.call_named("imf", b); cx.depth = d;
    cx.protocol = match p { "SMTP" => "SMTP/IMF", "POP" => "POP/IMF", "IMAP" => "IMAP/IMF", p => p };
}
fn smtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SMTP, b, b.len());
    if server(cx, &[25, 587]) { return replies(cx, b); }
    let t = tag(cx); let l = b.len();
    match t {
        "mail" => {
            let dot = if b.d.ends_with(b"\r\n") { 3 } else { 2 }.min(l);
            cx.gen(&S_LEN, Value::U((l - dot) as u64)); cx.add(&S_EOM, b, l - dot, dot, Value::None);
            cx.info.clear(); if l > dot { message(cx, b.sub(0, l - dot)); } info_add!(cx, " | .");
            return Ok(());
        }
        "chunk" => { cx.gen(&S_LEN, Value::U(l as u64)); cx.info.clear(); if b.d.windows(2).any(|w| w == b": ") { message(cx, b); } else { info!(cx, "C: DATA fragment, {l} bytes"); } return Ok(()); }
        "user" | "pass" | "both" | "sasl" => {
            cx.gen(&S_REQ, Value::B(true)); let (n, _) = line(b.d, 0); let s = cx.utf8(&b.d[..n]);
            match t { "user" => { cx.str(&S_USER, b, 0, n)?; info!(cx, "C: User: {s}"); } "pass" => { cx.str(&S_PASS, b, 0, n)?; info!(cx, "C: Pass: {s}"); } "both" => { cx.str(&S_BOTH, b, 0, n)?; info!(cx, "C: {s}"); } _ => { cx.str(&S_LINE, b, 0, l)?; info!(cx, "C: {s}"); } }
            return Ok(());
        }
        _ => {}
    }
    info!(cx, "C: ");
    let mut o = 0;
    while o < l {
        let (n, full) = line(b.d, o); let p = b.sub(o, full);
        cx.gen(&S_REQ, Value::B(true)); cx.str(&S_LINE, p, 0, full)?; cx.open();
        let (e, a) = word(&p.d[..n]);
        if e > 0 { cx.str(&S_CMD, p, 0, e)?; } if a < n { cx.str(&S_PAR, p, a, n - a)?; }
        let s = cx.utf8(&p.d[..n]); if o > 0 { info_add!(cx, " | "); }
        let mut shown = false;
        if p.d[..e].eq_ignore_ascii_case(b"AUTH") {
            let (m, i) = word(&p.d[a..n]); let i = a + i;
            if i < n { if p.d[a..a + m].eq_ignore_ascii_case(b"LOGIN") { let u = cx.str(&S_USER, p, i, n - i)?; info_add!(cx, "AUTH LOGIN User: {u}"); shown = true; } else if p.d[a..a + m].eq_ignore_ascii_case(b"PLAIN") { cx.str(&S_BOTH, p, i, n - i)?; } }
        }
        if !shown { info_add!(cx, "{s}"); }
        cx.close(); o += full;
    }
    Ok(())
}
fn replies<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, "S: "); cx.gen(&S_RSP, Value::B(true));
    let (mut o, mut more) = (0, false);
    while o < b.len() {
        let (n, full) = line(b.d, o); let p = b.sub(o, full);
        let code = (n >= 3 && p.d[..3].iter().all(u8::is_ascii_digit)).then(|| p.d[..3].iter().fold(0u64, |a, c| a * 10 + (c - b'0') as u64));
        let s = cx.utf8(&p.d[..n]); if o > 0 { info_add!(cx, " | "); }
        info_add!(cx, "{}", if more { s.get(4..).unwrap_or("") } else { s });
        if !more { cx.str(&S_RES, p, 0, full)?; cx.open(); if let Some(c) = code { cx.add(&S_CODE, p, 0, 3, Value::U(c)); } } else { cx.open(); }
        if code.is_some() && n > 4 { cx.str(&S_RP, p, 4, n - 4)?; }
        cx.close(); more = code.is_some() && p.d.get(3) == Some(&b'-'); o += full;
    }
    Ok(())
}

/// Lines the server still owes for the last command.
#[derive(Default)]
struct Pop { cmd: Vec<u8>, body: bool, size: usize, side: Side }
impl Decoder for Pop {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let client = self.side.client(cx, d.starts_with(b"+") || d.starts_with(b"-"));
        if !client && self.body { return match block(d).or((self.size > 0 && d.len() == self.size).then_some(d.len())) { Some(n) => { self.body = false; cx.meta.headers.push(("mail".into(), "".into())); Frame::Pdu(n) } None => Frame::Need(0) }; }
        let f = frame_lines(d); let Frame::Pdu(n) = f else { return f };
        if client { let (e, _) = word(&d[..line(d, 0).0]); self.cmd = d[..e.min(8)].to_ascii_uppercase(); self.body = false; return f; }
        if d.starts_with(b"+OK") {
            if self.cmd == b"STLS" { cx.switch = REG.by_name.get("tls").copied(); }
            if self.cmd == b"RETR" || self.cmd == b"TOP" { self.cmd.clear(); self.body = true; self.size = if d.windows(6).take(40).any(|w| w == b"octets") { std::str::from_utf8(&d[4..]).ok().and_then(|s| s.split(' ').next()?.parse().ok()).unwrap_or(0) } else { 0 }; return Frame::Pdu(line(d, 0).1); }
        }
        Frame::Pdu(n)
    }
}
fn pop<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&POP, b, b.len());
    let srv = server(cx, &[110]);
    if tag(cx) == "mail" {
        let dot = if b.d.ends_with(b"\n.\r\n") || b.d == b".\r\n" { 3 } else if b.d.ends_with(b"\n.\n") { 2 } else { 0 }; let l = b.len() - dot;
        cx.gen(&P_LEN, Value::U(l as u64)); cx.info.clear(); if l > 0 { message(cx, b.sub(0, l)); } return Ok(());
    }
    let first = cx.utf8(&b.d[..line(b.d, 0).0]); info!(cx, "{}: {first}", if srv { "S" } else { "C" });
    let mut o = 0;
    while o < b.len() {
        let (n, full) = line(b.d, o); let p = b.sub(o, full);
        if srv && !p.d.starts_with(b"+") && !p.d.starts_with(b"-") { cx.str(&P_DATA, p, 0, full)?; }
        else {
            cx.str(if srv { &P_RSP } else { &P_REQ }, p, 0, full)?; cx.open(); let (e, a) = word(&p.d[..n]);
            if e > 0 { cx.str(if srv { &P_IND } else { &P_CMD }, p, 0, e)?; } if a < n { cx.str(if srv { &P_DESC } else { &P_PAR }, p, a, n - a)?; } cx.close();
        }
        o += full;
    }
    Ok(())
}

fn hash(d: &[u8]) -> u64 { d.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)) >> 1 }
/// Size of the literal announced at the end of a line, as in `{76}`.
fn literal(l: &[u8]) -> Option<usize> { let l = l.strip_suffix(b"}")?; let l = l.strip_suffix(b"+").unwrap_or(l); let i = l.iter().rposition(|c| *c == b'{')?; std::str::from_utf8(&l[i + 1..]).ok()?.parse().ok() }
/// A tagged line, as opposed to `*` and `+` ones.
fn tagged(l: &[u8]) -> bool { !l.is_empty() && !matches!(l[0], b'*' | b'+') }
#[derive(Default)]
struct Imap { m: Matcher, tls: bool, lit: usize, side: Side }
impl Decoder for Imap {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let mut o = 0; let client = self.side.client(cx, d.starts_with(b"* ") || d.starts_with(b"+ "));
        // Client literals are sent after the server's go-ahead, so they arrive on their own.
        if client && self.lit > 0 { if d.len() < self.lit { return Frame::Need(self.lit); } o = std::mem::take(&mut self.lit); }
        while let Some(i) = memchr::memchr(b'\n', &d[o..]) {
            let l = d[o..o + i].strip_suffix(b"\r").unwrap_or(&d[o..o + i]); o += i + 1;
            if let Some(n) = literal(l).filter(|n| *n < 64 << 20) {
                if client { self.lit = n; if d.len() < o + n { break; } self.lit = 0; } else if d.len() < o + n { return Frame::Need(o + n); }
                o += n; if !client && memchr::memchr(b'\n', &d[o..]).is_none() { return Frame::Need(0); }
            }
            if !tagged(l) { continue; }
            let (e, p) = word(l); let k = hash(&l[..e]);
            if client { if p < l.len() { self.m.request(k, cx); self.tls = l[p..].trim_ascii().eq_ignore_ascii_case(b"STARTTLS"); } }
            else if self.m.response(k, cx, &M_TO, Some(&M_TIME)).is_some() && std::mem::take(&mut self.tls) && starts_ci(&l[p..], "OK") { cx.switch = REG.by_name.get("tls").copied(); }
        }
        if o > 0 { Frame::Pdu(o) } else if d.len() > 65536 { Frame::Pdu(d.len()) } else { Frame::Need(0) }
    }
}
fn imap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&IMAP, b, b.len());
    let srv = server(cx, &[143]);
    cx.gen(&M_ISR, Value::B(!srv));
    let mut shown = false; let mut o = 0; let mut linked = false; cx.info.clear(); let mut mail: Option<Buf<'a>> = None;
    while o < b.len() {
        let (n, full) = line(b.d, o); let p = b.sub(o, full); let l = &p.d[..n]; let first = o == 0; o += full;
        cx.str(&M_LINE, p, 0, full)?;
        let t = tagged(l); let lead = t && l != b")"; let s = cx.utf8(l);
        if first || lead && !shown { info!(cx, "{}: {s}", if srv { "Response" } else { "Request" }); shown = lead; }
        if let Some(k) = literal(l) {
            let k = k.min(b.len() - o); let v = b.sub(o, k); o += k;
            if k > 0 && l.windows(5).any(|w| w.eq_ignore_ascii_case(b"BODY[") || w.eq_ignore_ascii_case(b"RFC82")) { mail = Some(v); } else if k > 0 { cx.str(&M_LINE, v, 0, k)?; }
        }
        if !t { continue; }
        cx.open();
        cx.str(if srv { &M_RSP } else { &M_REQ }, p, 0, n)?;
        let (e, a) = word(l); cx.str(if srv { &M_RST } else { &M_RQT }, p, 0, e)?; cx.str(&M_TAG, p, 0, e)?;
        if a < n {
            let w = |o: usize| { let (e, p) = word(&l[o..n]); (o, e, o + p) };
            let (c, cl, mut q) = w(a);
            if srv {
                cx.str(&M_ST, p, c, cl)?;
                if q < n { let (c, cl, _) = w(q); cx.str(&M_RSC, p, c, cl)?; cx.str(&M_CMD, p, c, cl)?; }
                if !linked { cx.add_meta(); linked = true; }
            } else {
                let (mut c2, mut l2) = (c, cl);
                if l[c..c + cl].eq_ignore_ascii_case(b"UID") && q < n { cx.gen(&M_UID, Value::B(true)); (c2, l2, q) = w(q); } else if l[c..c + cl].eq_ignore_ascii_case(b"UID") { cx.gen(&M_UID, Value::B(true)); (c2, l2) = (c, 0); }
                let v = l[c2..c2 + l2].to_ascii_uppercase();
                if l2 > 0 { cx.str(&M_RQC, p, c2, l2)?; cx.str(&M_CMD, p, c, cl)?; }
                match &v[..] {
                    b"LOGIN" if q < n => {
                        let arg = |o: usize| if l.get(o) == Some(&b'"') { let e = l[o + 1..].iter().position(|c| *c == b'"').map_or(n, |i| o + 1 + i); (o + 1, e, (e + 2).min(n)) } else { let (o, e, r) = w(o); (o, o + e, r) };
                        let (s, e, r) = arg(q); cx.str(&M_USER, p, s, e - s)?; if r < n { let (s, e, _) = arg(r); cx.str(&M_PASS, p, s, e - s)?; }
                    }
                    b"SELECT" | b"EXAMINE" | b"CREATE" | b"DELETE" | b"RENAME" | b"SUBSCRIBE" | b"UNSUBSCRIBE" | b"STATUS" | b"APPEND" | b"SEARCH" if q < n => { let (s, e, _) = w(q); cx.str(&M_FOLD, p, s, e)?; }
                    b"COPY" | b"MOVE" if q < n => { let (_, _, r) = w(q); if r < n { let (s, e, _) = w(r); cx.str(&M_FOLD, p, s, e)?; } }
                    _ => {}
                }
            }
        }
        if !srv { cx.link_response(hash(&l[..e]), &M_TO, &M_IN); }
        cx.close();
    }
    if let Some(m) = mail { cx.info.clear(); message(cx, m); }
    Ok(())
}

static HEADERS: &[&Field] = &[&H_DATE, &H_FROM, &H_SENDER, &H_REPLY, &H_TO, &H_CC, &H_BCC, &H_ID, &H_IRT, &H_REFS, &H_SUBJ, &H_COMM, &H_UA, &H_KEY, &H_RP, &H_RCV, &H_CTE, &H_CID, &H_CD, &H_MIME, &H_RDATE, &H_RFROM, &H_RTO, &H_RCC, &H_RID, &H_IMP, &H_PRI, &H_LANG, &H_DLV, &H_MAILER, &H_MOLE, &H_UIDL, &H_VIR, &H_ORIG, &H_TIDX, &H_LINES, &H_PREC, &H_SENS, &H_EXP, &H_RBY, &H_AUTOS, &H_RSND, &H_RBCC, &H_AFWD, &H_CONV, &H_CONL, &H_DD, &H_DEFD, &H_INC, &H_LDT, &H_MT, &H_ORA, &H_SUP, &H_DLX, &H_XDI, &H_XDM, &H_XCI, &H_XCT, &H_XMI, &H_XO, &H_XR, &H_XRC, &H_EXPD, &H_TNEF, &H_AW, &H_OEI, &H_CT];
fn mailbox<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    match (b.find(0, b'<'), b.d.iter().rposition(|c| *c == b'>')) {
        (Some(a), Some(z)) if z > a => { let n = b.d[..a].trim_ascii_end().len(); if n > 0 { cx.str(&H_NAME, b, 0, n)?; } cx.str(&H_ADDR, b, a + 1, z - a - 1)?; }
        _ => { cx.str(&H_ADDR, b, 0, b.len())?; }
    }
    Ok(())
}
fn imf<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&IMF, b, b.len());
    let mut items: Vec<String> = vec![]; let mut o = 0; let mut ctype = None;
    while o < b.len() {
        let (n, mut full) = line(b.d, o); if n == 0 { o += full; items.push(String::new()); break; }
        let Some(c) = b.d[o..o + n].iter().position(|c| *c == b':').filter(|c| !b.d[o..o + c].contains(&b' ')) else { break };
        // Folded lines belong to the header above them.
        while matches!(b.d.get(o + full), Some(b' ' | b'\t')) { full += line(b.d, o + full).1; }
        let raw = &b.d[o..o + full]; let end = raw.strip_suffix(b"\r\n").or(raw.strip_suffix(b"\n")).unwrap_or(raw).len();
        let mut v = c + 1; while v < end && matches!(raw[v], b' ' | b'\t') { v += 1; }
        let h = b.sub(o, full); let val = cx.utf8(&raw[v..end]); let name = &raw[..c];
        match HEADERS.iter().find(|f| f.label.as_bytes().eq_ignore_ascii_case(name)) {
            Some(f) => {
                cx.add(f, h, 0, full, Value::S(val));
                match f.name {
                    "imf.from" => items.push(format!("from: {}", escape(val))), "imf.subject" => items.push(format!("subject: {}", escape(val))),
                    "imf.content.type" => { let (t, p) = val.split_once(';').unwrap_or((val, "")); cx.open(); cx.str(&H_CTT, h, v, t.len().min(end - v))?; if !p.is_empty() { cx.add(&H_CTP, h, v + t.len(), p.len(), Value::S(p.trim_ascii().trim_end_matches(';'))); } cx.close(); ctype = Some(t.trim_ascii()); }
                    _ => {}
                }
                let list = matches!(f.name, "imf.from" | "imf.to" | "imf.cc" | "imf.bcc" | "imf.reply_to" | "imf.resent.from" | "imf.resent.to" | "imf.resent.cc" | "imf.ext.original-to");
                if list { cx.open(); let mut p = v; while p < end { let e = b.d[o + p..o + end].iter().position(|c| *c == b',').map_or(full, |i| p + i); while p < e && matches!(h.d[p], b' ' | b'\t' | b'\r' | b'\n') { p += 1; } cx.str(if f.name == "imf.from" { &H_ML } else { &H_AL }, h, p, e - p)?; cx.open(); mailbox(cx, h.sub(p, e - p))?; cx.close(); p = e + 1; } cx.close(); }
                else if matches!(f.name, "imf.sender" | "imf.delivered_to") { cx.open(); mailbox(cx, h.sub(v, end - v))?; cx.close(); }
            }
            None => { cx.str(&H_EXT, h, 0, end)?; cx.open(); cx.str(&H_ET, h, 0, c)?; cx.str(&H_EV, h, v, end - v)?; cx.close(); }
        }
        o += full;
    }
    if let Some(t) = ctype.filter(|_| o < b.len()) {
        // The nested part speaks for the whole message, as mail clients show it.
        let v = b.sub(o, b.len() - o);
        if t.eq_ignore_ascii_case("message/rfc822") { info_add!(cx, "{}, ", items.join(", ")); let i = cx.info.clone(); cx.call_named("imf", v); let own = std::mem::replace(&mut cx.info, i); if !own.starts_with(cx.info.as_str()) { cx.info.push_str(&own); } else { cx.info = own; } return Ok(()); }
        text!(cx, v, 0, v.len(), "{}: {t}", if starts_ci(t.as_bytes(), "text/") { "Line-based text data" } else { "Media type" }); cx.open();
        if starts_ci(t.as_bytes(), "text/") { let mut p = 0; while p < v.len() { let (n, full) = line(v.d, p); let s = cx.utf8(&v.d[p..p + n]); text!(cx, v, p, full, "{s}"); p += full; } }
        cx.close(); o = b.len();
    }
    if o < b.len() {
        cx.add(&H_TEXT, b, o, b.len() - o, Value::None); cx.open();
        while o < b.len() { let (n, full) = line(b.d, o); let s = cx.utf8(&b.d[o..o + n]); text!(cx, b, o, full, "{s}"); if items.len() < 12 && ctype.is_none() { items.push(format!("{s}  ")); } o += full; }
        cx.close();
    }
    info_add!(cx, "{}", items.join(", ")); if let Some(t) = ctype { info_add!(cx, " ({t})"); }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn blocks() { assert_eq!(block(b"a\r\n.\r\nQUIT\r\n"), Some(6)); assert_eq!(block(b".\r\nx"), Some(3)); assert_eq!(block(b"a\r\n..\r\n"), None); }
    #[test] fn literals() { assert_eq!(literal(b"* 1 FETCH (BODY[] {76}"), Some(76)); assert_eq!(literal(b"a APPEND x {5+}"), Some(5)); assert_eq!(literal(b"{x}"), None); }
    #[test] fn smtp_states() {
        let mut s = Smtp { st: St::Cmd, tls: false, sent: false, side: Side::default() };
        assert!(s.command(b"data") == St::Data && s.command(b"BDAT 7 LAST") == St::Chunk(7) && s.command(b"AUTH LOGIN") == St::User && s.command(b"AUTH PLAIN eA==") == St::Cmd && s.command(b"NOOP") == St::Cmd);
    }
}
