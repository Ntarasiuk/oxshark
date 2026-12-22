//! MGCP (RFC 3435, 3660), RTSP (RFC 2326) and MSRP (RFC 4975).
use super::appkit::*;
use super::sip::{body, words};
use super::text::word;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use hashbrown::HashMap;

fn verb_name(v: &str) -> &'static str { match v { "EPCF" => "EndpointConfiguration", "CRCX" => "CreateConnection", "MDCX" => "ModifyConnection", "DLCX" => "DeleteConnection", "RQNT" => "NotificationRequest", "NTFY" => "Notify", "AUEP" => "AuditEndpoint", "AUCX" => "AuditConnection", "RSIP" => "RestartInProgress", "MESG" => "Message", _ => "*Experimental*" } }
/// RFC 3435 section 2.4.
fn code_name(c: u64) -> Option<&'static str> {
    Some(match c {
        0 => "Response Acknowledgement", 100 => "The transaction is currently being executed. An actual completion message will follow on later.", 101 => "The transaction has been queued for execution. An actual completion message will follow later.",
        200 => "The requested transaction was executed normally.", 250 => "The connection was deleted.",
        400 => "The transaction could not be executed, due to a transient error.", 401 => "The phone is already off hook.", 402 => "The phone is already on hook.", 403 => "The transaction could not be executed, because the endpoint does not have sufficient resources at this time.", 404 => "Insufficient bandwidth at this time.", 405 => "The transaction could not be executed, because the endpoint is \"restarting\".",
        406 => "Transaction time-out. The transaction did not complete in a reasonable period of time and has been aborted.", 407 => "Transaction aborted. The transaction was aborted by some external action, e.g., a ModifyConnection command aborted by a DeleteConnection command.", 409 => "The transaction could not be executed because of internal overload.", 410 => "No endpoint available. A valid \"any of\" wildcard was used, however there was no endpoint available to satisfy the request.",
        500 => "The transaction could not be executed, because the endpoint is unknown.", 501 => "The transaction could not be executed, because the endpoint is not ready.", 502 => "The transaction could not be executed, because the endpoint does not have sufficient resources.", 503 => "\"All of\" wildcard too complicated.", 504 => "Unknown or unsupported command.", 505 => "Unsupported RemoteConnectionDescriptor.",
        506 => "The transaction could not be executed, due to a protocol error, such as unable to satisfy both LocalConnectionOptions and RemoteConnectionDescriptor.", 507 => "Unsupported functionality.", 508 => "Unknown or unsupported quarantine handling.", 509 => "Error in RemoteConnectionDescriptor.", 510 => "The transaction could not be executed, because some unspecified protocol error was detected.", 511 => "The transaction could not be executed, because the command contained an unrecognized extension.",
        512 => "The transaction could not be executed, because the gateway is not equipped to detect one of the requested events.", 513 => "The transaction could not be executed, because the gateway is not equipped to generate one of the requested signals.", 514 => "The transaction could not be executed, because the gateway cannot send the specified announcement.", 515 => "The transaction refers to an incorrect connection-id.", 516 => "The transaction refers to an unknown call-id.", 517 => "Unsupported or invalid mode.", 518 => "Unsupported or unknown package.", 519 => "Endpoint does not have a digit map.", 520 => "The transaction could not be executed, because the endpoint is \"restarting\".",
        521 => "Endpoint redirected to another Call Agent.", 522 => "No such event or signal.", 523 => "Unknown action or illegal combination of actions.", 524 => "Internal inconsistency in LocalConnectionOptions.", 525 => "Unknown extension in LocalConnectionOptions.", 526 => "Insufficient bandwidth.", 527 => "Missing RemoteConnectionDescriptor.", 528 => "Incompatible protocol version.", 529 => "Internal hardware failure.", 530 => "CAS signaling protocol error.", 531 => "Failure of a grouping of trunks (e.g. facility failure).",
        532 => "Unsupported value(s) in LocalConnectionOptions.", 533 => "Response too large.", 534 => "Codec negotiation failure.", 535 => "Packetization period not supported.", 536 => "Unknown or unsupported RestartMethod.", 537 => "Unknown or unsupported digit map extension.", 538 => "Event/signal parameter error (e.g., missing, erroneous, unsupported, unknown, etc.).", 539 => "Invalid or unsupported command parameter.", 540 => "Per endpoint connection limit exceeded.", 541 => "Invalid or unsupported LocalConnectionOptions.",
        _ => return None,
    })
}
fields! {
    MGCP = proto("mgcp", "Media Gateway Control Protocol", "MGCP");
    G_REQ = boolean("mgcp.req", "Request").flag("True", "False"); G_RSP = boolean("mgcp.rsp", "Response").flag("True", "False");
    G_RQF = framenum("mgcp.reqframe", "Request Frame"); G_RSF = framenum("mgcp.rspframe", "Response Frame"); G_TIME = duration("mgcp.time", "Time from request");
    G_VERB = string("mgcp.req.verb", "Verb"); G_EP = string("mgcp.req.endpoint", "Endpoint"); G_TID = string("mgcp.transid", "Transaction ID"); G_VER = string("mgcp.version", "Version"); G_CODE = uint("mgcp.rsp.rspcode", "Response Code").vals_fn(code_name); G_STR = string("mgcp.rsp.rspstring", "Response String");
    G_PAR = none("mgcp.params", "Parameters"); G_INV = string("mgcp.param.invalid", "Invalid Parameter"); G_UNK = string("mgcp.unknown_parameter", "Unknown parameter"); G_MAL = string("mgcp.rsp.malformed_parameter", "Malformed parameter"); G_CNT = uint("mgcp.messagecount", "MGCP Message Count");
    G_DUP = uint("mgcp.dup", "Duplicate Message"); G_QD = uint("mgcp.req.dup", "Duplicate Request"); G_QF = framenum("mgcp.req.dup.frame", "Original Request Frame"); G_SD = uint("mgcp.rsp.dup", "Duplicate Response"); G_SF = framenum("mgcp.rsp.dup.frame", "Original Response Frame");
    G_XC = string("mgcp.param.extensioncritical", "Extension Parameter (critical)"); G_XN = string("mgcp.param.extension", "Extension Parameter (non-critical)"); G_PX = string("mgcp.param.connectionparam.x", "Vendor Extension");
    G_L = string("mgcp.param.localconnectionoptions", "LocalConnectionOptions (L)"); G_P = string("mgcp.param.connectionparam", "ConnectionParameters (P)"); G_LV = string("mgcp.param.localvoicemetrics", "LocalVoiceMetrics (XRM/LVM)"); G_RV = string("mgcp.param.remotevoicemetrics", "RemoteVoiceMetrics (XRM/RVM)");
    RTSP = proto("rtsp", "Real Time Streaming Protocol", "RTSP");
    R_REQ = string("rtsp.request", "Request"); R_RSP = string("rtsp.response", "Response"); R_IN = framenum("rtsp.response_in", "Response in frame"); R_TO = framenum("rtsp.response_to", "Response to frame");
    R_METH = string("rtsp.method", "Method"); R_URL = string("rtsp.url", "URL"); R_STAT = uint("rtsp.status", "Status"); R_MAGIC = hex("rtsp.magic", "Magic", 2); R_CH = hex("rtsp.channel", "Channel", 2); R_LEN = uint("rtsp.length", "Length"); R_DATA = bytes("rtsp.data", "Data");
    H_CT = string("rtsp.content-type", "Content-type"); H_CL = uint("rtsp.content-length", "Content-length"); H_SE = string("rtsp.session", "Session"); H_TR = string("rtsp.transport", "Transport"); H_RDT = uint("rtsp.rdt-feature-level", "RDTFeatureLevel"); H_SQ = uint("rtsp.cseq", "CSeq"); H_CB = string("rtsp.content-base", "Content-Base"); H_LO = string("rtsp.content-location", "Content-Location"); H_X = string("rtsp.X_Vig_Msisdn", "X-Vig-Msisdn");
    MSRP = proto("msrp", "Message Session Relay Protocol", "MSRP");
    M_REQ = string("msrp.request.line", "Request Line"); M_RSP = string("msrp.response.line", "Response Line"); M_TID = string("msrp.transaction.id", "Transaction Id"); M_METH = string("msrp.method", "Method"); M_CODE = uint("msrp.status.code", "Status code"); M_HDR = string("msrp.hdr", "Header"); M_MSG = none("msrp.msg.hdr", "Message Header"); M_END = string("msrp.end.line", "End Line"); M_FLG = string("msrp.cnt.flg", "Continuation-flag"); M_DATA = string("msrp.data", "Data");
    MH_F = string("msrp.from.path", "From Path"); MH_T = string("msrp.to.path", "To Path"); MH_I = string("msrp.messageid", "Message ID"); MH_S = string("msrp.success.report", "Success Report"); MH_R = string("msrp.failure.report", "Failure Report"); MH_B = string("msrp.byte.range", "Byte Range"); MH_ST = string("msrp.status", "Status"); MH_CT = string("msrp.content.type", "Content-Type"); MH_CI = string("msrp.content.id", "Content-ID"); MH_CD = string("msrp.content.description", "Content-Description"); MH_CS = string("msrp.content.disposition", "Content-Disposition"); MH_U = string("msrp.use.path", "Use-Path"); MH_W = string("msrp.www.authenticate", "WWW-Authenticate"); MH_A = string("msrp.authorization", "Authorization"); MH_AI = string("msrp.authentication.info", "Authentication-Info");
}
macro_rules! named { ($t:ident $all:ident $n:literal: $($k:literal $s:literal $l:literal $f:ident;)*) => {
    static $t: [(&str, Field); $n] = [$(($k, $f(concat!("mgcp.param.", $s), $l))),*];
    static $all: [&Field; $n] = { let mut a = [&$t[0].1; $n]; let mut i = 0; while i < $n { a[i] = &$t[i].1; i += 1; } a };
}; }
named! { PARAMS PF 26:
    "K" "rspack" "ResponseAck (K)" string; "B" "bearerinfo" "BearerInformation (B)" string; "C" "callid" "CallId (C)" string; "I" "connectionid" "ConnectionIdentifier (I)" string; "I2" "secondconnectionid" "SecondConnectionID (I2)" string; "N" "notifiedentity" "NotifiedEntity (N)" string; "X" "requestid" "RequestIdentifier (X)" string;
    "M" "connectionmode" "ConnectionMode (M)" string; "R" "reqevents" "RequestedEvents (R)" string; "S" "signalreq" "SignalRequests (S)" string; "RM" "restartmethod" "RestartMethod (RM)" string; "RD" "restartdelay" "RestartDelay (RD)" string; "D" "digitmap" "DigitMap (D)" string; "O" "observedevents" "ObservedEvents (O)" string; "E" "reasoncode" "ReasonCode (E)" string; "ES" "eventstates" "EventStates (ES)" string;
    "Z" "specificendpointid" "SpecificEndpointID (Z)" string; "Z2" "secondendpointid" "SecondEndpointID (Z2)" string; "F" "reqinfo" "RequestedInfo (F)" string; "Q" "quarantinehandling" "QuarantineHandling (Q)" string; "T" "detectedevents" "DetectedEvents (T)" string; "A" "capabilities" "Capabilities (A)" string; "MD" "maxmgcpdatagram" "MaxMGCPDatagram (MD)" string; "PL" "packagelist" "PackageList (PL)" string; "DQ-RI" "resourceid" "ResourceIdentifier (DQ-RI)" string; "X-OSMUX" "x_osmux" "X-Osmux" string;
}
named! { LOCAL LF 25:
    "p" "localconnectionoptions.p" "Packetization period (p)" uint; "a" "localconnectionoptions.a" "Codecs (a)" string; "s" "localconnectionoptions.s" "Silence Suppression (s)" string; "e" "localconnectionoptions.e" "Echo Cancellation (e)" string; "sc-rtp" "localconnectionoptions.scrtp" "RTP ciphersuite (sc-rtp)" string; "sc-rtcp" "localconnectionoptions.scrtcp" "RTCP ciphersuite (sc-rtcp)" string; "b" "localconnectionoptions.b" "Bandwidth (b)" string;
    "es-ccd" "localconnectionoptions.esccd" "Content Destination (es-ccd)" string; "es-cci" "localconnectionoptions.escci" "Content Identifier (es-cci)" string; "dq-gi" "localconnectionoptions.dqgi" "D-QoS GateID (dq-gi)" string; "dq-rd" "localconnectionoptions.dqrd" "D-QoS Reserve Destination (dq-rd)" string; "dq-ri" "localconnectionoptions.dqri" "D-QoS Resource ID (dq-ri)" string; "dq-rr" "localconnectionoptions.dqrr" "D-QoS Resource Reservation (dq-rr)" string; "k" "localconnectionoptions.k" "Encryption Key (k)" string; "gc" "localconnectionoptions.gc" "Gain Control (gc)" uint;
    "fmtp" "localconnectionoptions.fmtp" "Media Format (fmtp)" string; "nt" "localconnectionoptions.nt" "Network Type (nt)" string; "o-fmtp" "localconnectionoptions.ofmtp" "Optional Media Format (o-fmtp)" string; "r" "localconnectionoptions.r" "Resource Reservation (r)" string; "t" "localconnectionoptions.t" "Type of Service (r)" string; "r-cnf" "localconnectionoptions.rcnf" "Reservation Confirmation (r-cnf)" string; "r-dir" "localconnectionoptions.rdir" "Reservation Direction (r-dir)" string; "r-sh" "localconnectionoptions.rsh" "Resource Sharing (r-sh)" string; "mp" "localconnectionoptions.mp" "Multiple Packetization period (mp)" string;
    "fxr/fx" "localconnectionoptions.fxr" "FXR (fxr/fx)" string;
}
named! { STATS SF 11:
    "PS" "connectionparam.ps" "Packets sent (PS)" uint; "OS" "connectionparam.os" "Octets sent (OS)" uint; "PR" "connectionparam.pr" "Packets received (PR)" uint; "OR" "connectionparam.or" "Octets received (OR)" uint; "PL" "connectionparam.pl" "Packets lost (PL)" uint; "JI" "connectionparam.ji" "Jitter (JI)" uint; "LA" "connectionparam.la" "Latency (LA)" uint;
    "PC/RPS" "connectionparam.pcrps" "Remote Packets sent (PC/RPS)" uint; "PC/ROS" "connectionparam.pcros" "Remote Octets sent (PC/ROS)" uint; "PC/RPL" "connectionparam.pcrpl" "Remote Packets lost (PC/RPL)" uint; "PC/RJI" "connectionparam.pcrji" "Remote Jitter (PC/RJI)" uint;
}
named! { VOICE VF 23:
    "NLR" "voicemetrics.nlr" "Network packet loss rate(NLR)" string; "JDR" "voicemetrics.jdr" "Jitter buffer discard rate(JDR)" string; "BLD" "voicemetrics.bld" "Burst loss density(BLD)" string; "GLD" "voicemetrics.gld" "Gap loss density(GLD)" string; "BD" "voicemetrics.bd" "Burst duration(BD)" string; "GD" "voicemetrics.gd" "Gap duration(GD)" string; "RTD" "voicemetrics.rtd" "Round trip network delay(RTD)" string; "ESD" "voicemetrics.esd" "End system delay(ESD)" string;
    "SL" "voicemetrics.sl" "Signal level(SL)" string; "NL" "voicemetrics.nl" "Noise level(NL)" string; "RERL" "voicemetrics.rerl" "Residual echo return loss(RERL)" string; "GMN" "voicemetrics.gmn" "Minimum gap threshold(GMN)" string; "NSR" "voicemetrics.nsr" "R factor(NSR)" string; "XSR" "voicemetrics.xsr" "External R factor(XSR)" string; "MLQ" "voicemetrics.mlq" "Estimated MOS-LQ(MLQ)" string; "MCQ" "voicemetrics.mcq" "Estimated MOS-CQ(MCQ)" string;
    "PLC" "voicemetrics.plc" "Packet loss concealment type(PLC)" string; "JBA" "voicemetrics.jba" "Jitter Buffer Adaptive(JBA)" string; "JBR" "voicemetrics.jbr" "Jitter Buffer Rate(JBR)" string; "JBN" "voicemetrics.jbn" "Nominal jitter buffer delay(JBN)" string; "JBM" "voicemetrics.jbm" "Maximum jitter buffer delay(JBM)" string; "JBS" "voicemetrics.jbs" "Absolute maximum jitter buffer delay(JBS)" string; "IAJ" "voicemetrics.iaj" "Inter-arrival Jitter(IAJ)" string;
}
pub static P1: Module = Module { fields: &PF, dissectors: &[] };
pub static P2: Module = Module { fields: &LF, dissectors: &[] };
pub static P3: Module = Module { fields: &SF, dissectors: &[] };
pub static P4: Module = Module { fields: &VF, dissectors: &[] };
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&MGCP, mgcp).on(&[On(Udp, 2427), On(Udp, 2727), On(Tcp, 2427), On(Tcp, 2727)]).decoder(|| Box::new(Mgcp::default())),
    Dissector::new(&RTSP, rtsp).on(&[On(Tcp, 554), On(Tcp, 8554), HeurTcp]).heur(is_rtsp).decoder(|| Box::new(Rtsp::default())),
    Dissector::new(&MSRP, msrp).on(&[HeurTcp]).heur(is_msrp).frame(msrp_frame),
] };
fn num(d: &[u8]) -> Option<u64> { std::str::from_utf8(d).ok()?.trim().parse().ok() }

/// Splits off the message kind: `Some(true)` for a request, `Some(false)` for a response.
fn mgcp_kind(d: &[u8]) -> Option<bool> {
    if d.len() < 5 { return None; }
    if d[..4].iter().all(u8::is_ascii_alphanumeric) && d[0].is_ascii_alphabetic() && d[4] == b' ' { let l = &d[..line(d, 0).0]; return (verb_name(std::str::from_utf8(&d[..4]).unwrap_or("")) != "*Experimental*" || memchr::memmem::find(l, b"MGCP ").is_some()).then_some(true); }
    (d[..3].iter().all(u8::is_ascii_digit) && matches!(d[3], b' ')).then_some(false)
}
fn tid(d: &[u8]) -> &[u8] { let l = &d[..line(d, 0).0]; let p = word(l).1; &l[p..p + word(&l[p..]).0] }
struct Call { pkt: u32, ts: i64, dups: u64, rsp: Option<u32>, rdups: u64 }
#[derive(Default)]
struct Mgcp { m: HashMap<u64, Call> }
fn key(id: &[u8]) -> u64 { id.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)) }
impl Decoder for Mgcp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let id = key(tid(d)); if self.m.len() > 1 << 16 { self.m.clear(); }
        match mgcp_kind(d) {
            Some(true) => match self.m.get_mut(&id) {
                Some(c) => { c.dups += 1; for (f, v) in [(&G_DUP, c.dups + 1), (&G_QD, c.dups + 1), (&G_QF, c.pkt as u64 + 1)] { cx.meta.kv.push((f, Val::U(v))); } }
                None => { self.m.insert(id, Call { pkt: cx.pkt, ts: cx.ts, dups: 0, rsp: None, rdups: 0 }); }
            },
            Some(false) => if let Some(c) = self.m.get_mut(&id) {
                cx.meta.kv.push((&G_RQF, Val::U(c.pkt as u64 + 1))); cx.meta.kv.push((&G_TIME, Val::D(cx.ts - c.ts))); cx.meta.headers.push(("key".into(), id.to_string().into()));
                match c.rsp { Some(p) => { c.rdups += 1; for (f, v) in [(&G_DUP, c.rdups + 1), (&G_SD, c.rdups + 1), (&G_SF, p as u64 + 1)] { cx.meta.kv.push((f, Val::U(v))); } } None => c.rsp = Some(cx.pkt) }
            },
            None => {}
        }
        Frame::Pdu(d.len())
    }
}
fn mgcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if mgcp_kind(b.d).is_none() { cx.data(b); return Ok(()); }
    cx.info.clear(); let base = cx.depth; let (mut o, mut count) = (0, 0);
    while o < b.len() && mgcp_kind(&b.d[o..]).is_some() {
        // A line holding only a dot separates messages.
        let mut e = o; let next = loop { if e >= b.len() { break b.len(); } let (n, f) = line(b.d, e); if n == 1 && b.d[e] == b'.' { break e + f; } e += f; };
        cx.depth = base; count += 1; message(cx, b.sub(o, e - o), count)?; o = next;
    }
    cx.gen(&G_CNT, Value::U(count));
    Ok(())
}
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, count: u64) -> R {
    cx.layer(&MGCP, b, b.len()); let req = mgcp_kind(b.d) == Some(true); let (n, full) = line(b.d, 0); let w = words(b.d, 0, n); let id = tid(b.d); let first = cx.utf8(&b.d[..n]); let mut dup = None;
    if req {
        let v = cx.str(&G_VERB, b, 0, 4)?; let k = cx.last(); label!(cx, k, "{v} ({})", verb_name(&v.to_ascii_uppercase())); if let Some((p, l)) = w.get(1) { cx.str(&G_TID, b, *p, *l)?; } if let Some((p, l)) = w.get(2) { cx.str(&G_EP, b, *p, *l)?; }
        if let Some((p, _)) = w.get(3) { let e = w.get(4).map_or(n, |x| x.0 + x.1); cx.str(&G_VER, b, *p, e - p)?; } cx.gen(&G_REQ, Value::B(true));
        if count == 1 { let k0 = cx.nodes.len(); cx.link_response(key(id), &G_RQF, &G_RSF); if cx.nodes.len() > k0 { let k = cx.last(); if let Value::U(f) = cx.nodes[k].val { label!(cx, k, "The response to this request is in frame {f}"); } } dup = cx.meta_u64(&G_QD).map(|d| ("Request", d)); }
    } else {
        if let Some(c) = num(&b.d[..3]) { cx.add(&G_CODE, b, 0, 3, Value::U(c)); } if let Some((p, l)) = w.get(1) { cx.str(&G_TID, b, *p, *l)?; } if let Some((p, _)) = w.get(2) { cx.str(&G_STR, b, *p, n - p)?; } cx.gen(&G_RSP, Value::B(true));
        if count == 1 { dup = cx.meta_u64(&G_SD).map(|d| ("Response", d)); }
    }
    if count == 1 { let k0 = cx.nodes.len(); cx.add_meta(); for k in k0..cx.nodes.len() { if std::ptr::eq(cx.nodes[k].field, &G_RQF) { if let Value::U(f) = cx.nodes[k].val { label!(cx, k, "This is a response to a request in frame {f}"); } } } }
    if count == 1 { info_add!(cx, "{first}"); } if let Some((k, d)) = dup { info_add!(cx, ", Duplicate {k} {d}"); }
    let mut o = full; let mut end = b.len(); let mut rest = end; { let mut p = full; while p < b.len() { let (n, f) = line(b.d, p); if n == 0 { end = p; rest = p + f; break; } p += f; } }
    if end > o {
        cx.add(&G_PAR, b, o, end - o, Value::None); cx.open(); let d = cx.depth;
        while o < end { let (n, f) = line(b.d, o); if param(cx, b.sub(o, n)).is_err() { cx.expert(Sev::Warn, "Malformed", "Parameter is cut short"); } cx.depth = d; o += f; }
        cx.close();
    }
    if rest < b.len() { let i = cx.info.clone(); cx.call_named("sdp", b.at(rest)); cx.info = i; cx.protocol = "MGCP/SDP"; }
    Ok(())
}
fn param<'a>(cx: &mut Cx<'a>, l: Buf<'a>) -> R {
    let Some(c) = l.d.iter().position(|c| *c == b':') else { cx.str(&G_INV, l, 0, l.len())?; return Ok(()) };
    let name = cx.utf8(&l.d[..c]).trim().to_ascii_uppercase(); let v = c + 1 + l.d[c + 1..].iter().take_while(|c| **c == b' ').count();
    let (f, list, sep, eq): (&'static Field, &'static [(&str, Field)], u8, u8) = match &name[..] {
        "L" => (&G_L, &LOCAL, b',', b':'), "P" => (&G_P, &STATS, b',', b'='), "XRM/LVM" => (&G_LV, &VOICE, b',', b'='), "XRM/RVM" => (&G_RV, &VOICE, b',', b'='),
        n => match PARAMS.iter().find(|p| p.0 == n && !(n == "DQ-RI" && l.d[0] == b'd')) {
            Some(p) => { cx.str(&p.1, l, v, l.len() - v)?; return Ok(()); }
            None => { cx.str(if n.starts_with("X+") { &G_XC } else if n.starts_with("X-") { &G_XN } else { &G_INV }, l, 0, l.len())?; return Ok(()); }
        },
    };
    cx.str(f, l, 0, l.len())?; cx.open(); let mut p = v;
    for part in l.d[v..].split(|x| *x == sep) {
        let q = p + part.iter().take_while(|c| **c == b' ').count(); let e = p + part.len();
        match part.iter().position(|x| *x == eq) {
            Some(i) => {
                let k = cx.utf8(part[..i].trim_ascii()); let x = p + i + 1;
                match list.iter().find(|t| t.0.split('/').any(|n| list.len() == 25 && n.eq_ignore_ascii_case(k)) || t.0.eq_ignore_ascii_case(k)) {
                    Some(t) if t.1.ty == Ty::Uint => match num(&l.d[x..e]) { Some(n) => { cx.add(&t.1, l, q, e - q, Value::U(n)); } None => { cx.str(&G_MAL, l, p, e - p)?; } },
                    Some(t) => { cx.str(&t.1, l, x, e - x)?; }
                    None if list.len() == 11 && k.len() > 2 && k[..2].eq_ignore_ascii_case("x-") => { cx.str(&G_PX, l, x, e - x)?; }
                    None => { cx.str(&G_UNK, l, p, e - p)?; }
                }
            }
            None => if e > p { cx.str(&G_MAL, l, p, e - p)?; },
        }
        p = e + 1;
    }
    cx.close(); Ok(())
}

const METHODS: &[&str] = &["DESCRIBE", "ANNOUNCE", "GET_PARAMETER", "OPTIONS", "PAUSE", "PLAY", "RECORD", "REDIRECT", "SETUP", "SET_PARAMETER", "TEARDOWN"];
fn is_rtsp(d: &[u8]) -> bool { d.starts_with(b"RTSP/") || (d.len() > 8 && METHODS.iter().any(|m| starts_ci(d, m) && d.get(m.len()) == Some(&b' ')) && { let l = &d[..line(d, 0).0.min(8192)]; l.len() == d.len() && memchr::memmem::find(l, b" rtsp").is_some() || memchr::memmem::find(l, b" RTSP/").is_some() }) || d.len() > 4 && d[0] == b'$' && d[1] < 32 && d[4] >> 6 == 2 }
fn field<'a>(h: &'a [u8], name: &str) -> Option<&'a [u8]> { let mut o = 0; while o < h.len() { let (n, f) = line(h, o); let l = &h[o..o + n]; if starts_ci(l, name) && l.get(name.len()) == Some(&b':') { return Some(l[name.len() + 1..].trim_ascii()); } o += f; } None }
/// End of the headers, including the blank line.
fn head_end(d: &[u8]) -> Option<usize> { let mut o = 0; while o < d.len() { let (n, f) = line(d, o); if f == n { return None; } o += f; if n == 0 { return Some(o); } } None }
#[derive(Default)]
struct Rtsp { m: Matcher, urls: HashMap<u64, Box<str>> }
impl Decoder for Rtsp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.is_empty() { return Frame::Need(1); }
        if d[0] == b'$' { if d.len() < 4 { return Frame::Need(4); } let n = 4 + u16::from_be_bytes([d[2], d[3]]) as usize; return if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }; }
        let nl = d.iter().take_while(|c| matches!(c, b'\r' | b'\n')).count(); if nl > 0 { return Frame::Pdu(nl); }
        if d.len() >= 16 && !is_rtsp(d) { return Frame::Reject; }
        let Some(h) = head_end(d) else { return if d.len() > 1 << 16 { Frame::Reject } else { Frame::Need(0) } };
        let n = h + field(&d[..h], "Content-Length").and_then(num).unwrap_or(0).min(1 << 26) as usize; if d.len() < n { return Frame::Need(n); }
        if let Some(q) = field(&d[..h], "CSeq").and_then(num) {
            if d.starts_with(b"RTSP/") { if let Some(u) = self.urls.get(&q) { cx.meta.kv.push((&R_URL, Val::S(u.clone()))); } self.m.response(q, cx, &R_TO, None); }
            else { self.m.request(q, cx); let l = &d[..line(d, 0).0]; let p = word(l).1; let u = &l[p..p + word(&l[p..]).0]; if self.urls.len() > 4096 { self.urls.clear(); } self.urls.insert(q, String::from_utf8_lossy(u).into()); }
        }
        Frame::Pdu(n)
    }
}
fn rtsp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.d.first() == Some(&b'$') {
        let n = b.be16(2)? as usize; cx.layer(&RTSP, b, 4); let k = cx.last(); label!(cx, k, "RTSP Interleaved Frame, Channel: 0x{:02x}, {n} bytes", b.u8(1)?);
        cx.be(&R_MAGIC, b, 0, 1)?; let c = cx.be(&R_CH, b, 1, 1)?; cx.be(&R_LEN, b, 2, 2)?; let v = b.sub(4, n.min(b.len() - 4)); if v.d.first().is_none_or(|x| x >> 6 != 2) || !cx.call_named(if c & 1 == 0 { "rtp" } else { "rtcp" }, v) { cx.bytes(&R_DATA, v, 0, v.len())?; }
        return Ok(());
    }
    if !is_rtsp(b.d) { cx.data(b); return Ok(()); }
    let top = cx.layer(&RTSP, b, b.len()); let _ = top; let (n, f) = line(b.d, 0); let l = &b.d[..n]; let s = cx.utf8(l); let h = head_end(b.d).unwrap_or(b.len()); let seq = field(&b.d[..h], "CSeq").and_then(num);
    if l.starts_with(b"RTSP/") {
        info!(cx, "Reply: {s}"); let e = cx.utf8(&b.d[..f]).escape_debug().to_string(); cx.add_str(&R_RSP, b, 0, f, &e); cx.open(); let p = word(l).1; if let Some(c) = num(&l[p..p + word(&l[p..]).0]) { cx.add(&R_STAT, b, p, 3, Value::U(c)); } cx.add_meta(); cx.close();
    } else {
        info!(cx, "{s}"); let e = cx.utf8(&b.d[..f]).escape_debug().to_string(); cx.add_str(&R_REQ, b, 0, f, &e); cx.open(); let (e, p) = word(l); cx.str(&R_METH, b, 0, e)?; cx.str(&R_URL, b, p, word(&l[p..]).0)?; if let Some(q) = seq { cx.link_response(q, &R_TO, &R_IN); } cx.close();
    }
    let mut o = f; let mut ctype = "";
    while o < h {
        let (n, f) = line(b.d, o); let l = &b.d[o..o + n]; let c = l.iter().position(|c| *c == b':').unwrap_or(n); let t = cx.utf8(&l[(c + 1).min(n)..]).trim();
        let fld = match &cx.utf8(&l[..c]).to_ascii_lowercase()[..] { "content-type" => { ctype = t; &H_CT } "content-length" => &H_CL, "session" => &H_SE, "transport" => &H_TR, "rdtfeaturelevel" => &H_RDT, "cseq" => &H_SQ, "content-base" => &H_CB, "content-location" => &H_LO, "x-vig-msisdn" => &H_X, _ => &TEXT };
        match fld.ty { Ty::Str => { cx.add(fld, b, o, f, Value::S(t)); } Ty::Uint if t.parse::<u64>().is_ok() => { cx.add(fld, b, o, f, Value::U(t.parse().unwrap_or(0))); } _ => { let s = cx.utf8(&b.d[o..o + f]); text!(cx, b, o, f, "{}", s.escape_debug()); } }
        o += f;
    }
    if b.len() > h { body(cx, b.at(h), ctype); }
    Ok(())
}

fn is_msrp(d: &[u8]) -> bool { d.starts_with(b"MSRP ") && { let l = &d[..line(d, 0).0.min(256)]; let (n, p) = word(&l[5..]); (4..=32).contains(&n) && l.len() > 5 + p && (l[5 + p].is_ascii_uppercase() || l[5 + p].is_ascii_digit()) } }
/// Offset and length of the end line of the message at the start of `d`.
fn msrp_end(d: &[u8]) -> Option<(usize, usize)> {
    let l = &d[..line(d, 0).0]; let l = l.get(5..)?; let mut e = b"\n-------".to_vec(); e.extend(&l[..word(l).0]);
    let mut o = 0; while let Some(i) = memchr::memmem::find(&d[o..], &e) { let s = o + i + 1; let c = d.get(s + e.len() - 1)?; if matches!(c, b'$' | b'+' | b'#') { let (n, f) = line(d, s); return (f > n).then_some((s, f)); } o = s; }
    None
}
fn msrp_frame(d: &[u8]) -> Frame { if d.len() >= 16 && !is_msrp(d) { return Frame::Reject; } match msrp_end(d) { Some((o, f)) => Frame::Pdu(o + f), None if d.len() > 1 << 20 => Frame::Reject, None => Frame::Need(0) } }
fn msrp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if !is_msrp(b.d) { cx.data(b); return Ok(()); }
    cx.layer(&MSRP, b, b.len()); let (n, f) = line(b.d, 0); let l = &b.d[..n]; let w = words(b.d, 0, n); let (tp, tl) = w.get(1).copied().ok_or(Short)?; let (mp, ml) = w.get(2).copied().ok_or(Short)?; let rsp = l[mp].is_ascii_digit(); let rest = cx.utf8(&l[mp..]);
    info!(cx, "{}: {rest} ", if rsp { "Response" } else { "Request" });
    cx.str(if rsp { &M_RSP } else { &M_REQ }, b, 0, n)?; cx.open(); cx.str(&M_TID, b, tp, tl)?; if rsp { if let Some(c) = num(&l[mp..mp + ml]) { cx.add(&M_CODE, b, mp, ml, Value::U(c)); } } else { cx.str(&M_METH, b, mp, ml)?; } cx.close();
    let end = msrp_end(b.d).unwrap_or((b.len(), 0)); let mut o = f; let mut ctype = ""; let k = cx.add(&M_MSG, b, o, 0, Value::None); cx.open(); let mut blank = false;
    while o < end.0 {
        let (n, f) = line(b.d, o); if n == 0 { o += f; blank = true; break; } let l = &b.d[o..o + n]; let c = l.iter().position(|c| *c == b':').unwrap_or(n); let v = (c + 1 + l[(c + 1).min(n)..].iter().take_while(|c| **c == b' ').count()).min(n); let t = cx.utf8(&l[v..]);
        cx.str(&M_HDR, b, o, n)?; let k = cx.last(); label!(cx, k, "{}", cx.utf8(l)); cx.open();
        let fld = match &cx.utf8(&l[..c]).to_ascii_lowercase()[..] { "from-path" => &MH_F, "to-path" => &MH_T, "message-id" => &MH_I, "success-report" => &MH_S, "failure-report" => &MH_R, "byte-range" => &MH_B, "status" => &MH_ST, "content-type" => { ctype = t; &MH_CT } "content-id" => &MH_CI, "content-description" => &MH_CD, "content-disposition" => &MH_CS, "use-path" => &MH_U, "www-authenticate" => &MH_W, "authorization" => &MH_A, "authentication-info" => &MH_AI, _ => &TEXT };
        if fld.ty == Ty::Str { cx.str(fld, b, o + v, n - v)?; } cx.close(); o += f;
    }
    cx.set_len(k, o - f); cx.close();
    if blank && end.0 > o { let n = end.0 - o; let n = if b.d[o..o + n].ends_with(b"\r\n") { n - 2 } else { n }; if n > 0 { if ctype.is_empty() { cx.str(&M_DATA, b, o, n)?; } else { body(cx, b.sub(o, n), ctype); } } }
    if end.1 > 0 { let n = line(b.d, end.0).0; cx.str(&M_END, b, end.0, n)?; cx.open(); cx.str(&M_TID, b, end.0 + 7, n.saturating_sub(8))?; cx.str(&M_FLG, b, end.0 + n - 1, 1)?; cx.close(); }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn msrp_message() { let m = b"MSRP a786hjs2 SEND\r\nTo-Path: x\r\n\r\nhi\r\n-------a786hjs2$\r\nMSRP"; assert_eq!(msrp_frame(m), Frame::Pdu(m.len() - 4)); assert_eq!(msrp_frame(&m[..40]), Frame::Need(0)); }
    #[test] fn kinds() { assert_eq!(mgcp_kind(b"CRCX 1 a@b MGCP 1.0\r\n"), Some(true)); assert_eq!(mgcp_kind(b"200 1 OK"), Some(false)); assert_eq!(mgcp_kind(b"\0\0\0\0\0"), None); }
}
