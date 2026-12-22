//! SNMP v1, v2c and v3 (RFC 1157, 1901, 3411-3417).
use super::{appkit::*, ber::*};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const PDUS: &[(u64, &str)] = &[(0, "get-request"), (1, "get-next-request"), (2, "get-response"), (3, "set-request"), (4, "trap"), (5, "getBulkRequest"), (6, "informRequest"), (7, "snmpV2-trap"), (8, "report")];
const ERRS: &[(u64, &str)] = &[(0, "noError"), (1, "tooBig"), (2, "noSuchName"), (3, "badValue"), (4, "readOnly"), (5, "genErr"), (6, "noAccess"), (7, "wrongType"), (8, "wrongLength"), (9, "wrongEncoding"), (10, "wrongValue"), (11, "noCreation"), (12, "inconsistentValue"), (13, "resourceUnavailable"), (14, "commitFailed"), (15, "undoFailed"), (16, "authorizationError"), (17, "notWritable"), (18, "inconsistentName")];
fields! {
    SNMP = proto("snmp", "Simple Network Management Protocol", "SNMP");
    VER = int("snmp.version", "version").vals(&[(0, "version-1"), (1, "v2c"), (2, "v2u"), (3, "snmpv3")]);
    COMM = string("snmp.community", "community");
    DATA = uint("snmp.data", "data").vals(PDUS);
    P0 = none("snmp.get_request_element", "get-request");
    P1 = none("snmp.get_next_request_element", "get-next-request");
    P2 = none("snmp.get_response_element", "get-response");
    P3 = none("snmp.set_request_element", "set-request");
    P4 = none("snmp.trap_element", "trap");
    P5 = none("snmp.getBulkRequest_element", "getBulkRequest");
    P6 = none("snmp.informRequest_element", "informRequest");
    P7 = none("snmp.snmpV2_trap_element", "snmpV2-trap");
    P8 = none("snmp.report_element", "report");
    REQID = int("snmp.request_id", "request-id");
    ERR = int("snmp.error_status", "error-status").vals(ERRS);
    ERRI = int("snmp.error_index", "error-index");
    NONREP = uint("snmp.non_repeaters", "non-repeaters");
    MAXREP = uint("snmp.max_repetitions", "max-repetitions");
    VBS = uint("snmp.variable_bindings", "variable-bindings");
    NAME = string("snmp.name", "Object Name");
    V_INT = int("snmp.value.int", "Value (Integer32)");
    V_OCT = bytes("snmp.value.octets", "Value (OctetString)");
    V_STR = string("snmp.var-bind_str", "Variable-binding-string");
    V_NULL = none("snmp.value.null", "Value (Null)");
    V_OID = string("snmp.value.oid", "Value (OID)");
    V_IP = ipv4("snmp.value.ipv4", "Value (IpAddress)");
    V_IP6 = ipv6("snmp.value.ipv6", "Value (IpAddress)");
    V_ADDR = bytes("snmp.value.addr", "Value (IpAddress)");
    V_CNT = uint("snmp.value.counter", "Value (Counter32)");
    V_G32 = int("snmp.value.g32", "Value (Gauge32)");
    V_U32 = int("snmp.value.u32", "Value (Unsigned32)");
    V_TT = uint("snmp.value.timeticks", "Value (Timeticks)");
    V_OPQ = bytes("snmp.value.opaque", "Value (Opaque)");
    V_UNK = bytes("snmp.value.unk", "Value (Unknown)");
    V_NSO = none("snmp.noSuchObject", "noSuchObject");
    V_NSI = none("snmp.noSuchInstance", "noSuchInstance");
    V_EOM = none("snmp.endOfMibView", "endOfMibView");
    ENT = string("snmp.enterprise", "enterprise");
    AGENT = ipv4("snmp.agent_addr", "agent-addr");
    GEN = int("snmp.generic_trap", "generic-trap").vals(&[(0, "coldStart"), (1, "warmStart"), (2, "linkDown"), (3, "linkUp"), (4, "authenticationFailure"), (5, "egpNeighborLoss"), (6, "enterpriseSpecific")]);
    SPEC = int("snmp.specific_trap", "specific-trap");
    STAMP = uint("snmp.time_stamp", "time-stamp");
    MVER = int("snmp.msgVersion", "msgVersion").vals(&[(0, "version-1"), (1, "v2c"), (2, "v2u"), (3, "snmpv3")]);
    GLOB = none("snmp.msgGlobalData_element", "msgGlobalData");
    MID = uint("snmp.msgID", "msgID");
    MMAX = uint("snmp.msgMaxSize", "msgMaxSize");
    MFL = bytes("snmp.msgFlags", "msgFlags");
    F_REP = boolean("snmp.v3.flags.report", "Reportable");
    F_CRY = boolean("snmp.v3.flags.crypt", "Encrypted");
    F_AUT = boolean("snmp.v3.flags.auth", "Authenticated");
    MSEC = uint("snmp.msgSecurityModel", "msgSecurityModel").vals(&[(0, "Any"), (1, "V1"), (2, "V2C"), (3, "USM"), (4, "TSM")]);
    SPAR = bytes("snmp.msgSecurityParameters", "msgSecurityParameters");
    AEID = bytes("snmp.msgAuthoritativeEngineID", "msgAuthoritativeEngineID");
    ABOO = uint("snmp.msgAuthoritativeEngineBoots", "msgAuthoritativeEngineBoots");
    ATIM = uint("snmp.msgAuthoritativeEngineTime", "msgAuthoritativeEngineTime");
    USER = string("snmp.msgUserName", "msgUserName");
    AUTHP = bytes("snmp.msgAuthenticationParameters", "msgAuthenticationParameters");
    PRIVP = bytes("snmp.msgPrivacyParameters", "msgPrivacyParameters");
    MDATA = uint("snmp.msgData", "msgData").vals(&[(0, "plaintext"), (1, "encryptedPDU")]);
    PLAIN = none("snmp.plaintext_element", "plaintext");
    ENC = bytes("snmp.encryptedPDU", "encryptedPDU");
    CEID = bytes("snmp.contextEngineID", "contextEngineID");
    CNAME = string("snmp.contextName", "contextName");
    E_CONF = boolean("snmp.engineid.conform", "Engine ID Conformance").flag("RFC3411 (SNMPv3)", "RFC1910 (Non-SNMPv3)");
    E_ENT = uint("snmp.engineid.enterprise", "Engine Enterprise ID");
    E_FMT = uint("snmp.engineid.format", "Engine ID Format").vals(&[(1, "IPv4 address"), (2, "IPv6 address"), (3, "MAC address"), (4, "Text, administratively assigned"), (5, "Octets, administratively assigned")]);
    E_IP4 = ipv4("snmp.engineid.ipv4", "Engine ID Data: IPv4 address");
    E_IP6 = ipv6("snmp.engineid.ipv6", "Engine ID Data: IPv6 address");
    E_MAC = mac("snmp.engineid.mac", "Engine ID Data: MAC address");
    E_TXT = string("snmp.engineid.text", "Engine ID Data: Text");
    E_DATA = bytes("snmp.engineid.data", "Engine ID Data");
    E_TIME = time("snmp.engineid.time", "Engine ID Data: Creation Time");
    E_TRAIL = bytes("snmp.agentid_trailer", "AgentID Trailer");
    RESP_IN = framenum("snmp.response_in", "Response In");
    RESP_TO = framenum("snmp.response_to", "Response To");
    TIME = duration("snmp.time", "Time");
}
static PDU_EL: [&Field; 9] = [&P0, &P1, &P2, &P3, &P4, &P5, &P6, &P7, &P8];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&SNMP, snmp).on(&[On(Udp, 161), On(Udp, 162), On(Tcp, 161), On(Tcp, 162), On(Eth, 0x814c)]).decoder(|| Box::new(Dec::default())),
] };

#[derive(Default)]
struct Dec { m: Matcher }
/// PDU type and request ID, when readable.
fn peek(d: &[u8]) -> Option<(u8, u64)> {
    let m = want(d, 0, 0x30).ok()?;
    let v = tlv(&d[..m.stop], m.body).ok()?;
    let mut o = v.end;
    if ival(d, v) == 3 {
        for _ in 0..2 { o = tlv(d, o).ok()?.end; }
        let p = want(d, o, 0x30).ok()?;
        o = tlv(d, tlv(d, p.body).ok()?.end).ok()?.end;
    } else { o = tlv(d, o).ok()?.end; }
    let p = tlv(d, o).ok()?;
    let id = want(d, p.body, 2).ok()?;
    (p.id & 0xe0 == 0xa0).then_some((p.id & 31, ival(d, id) as u32 as u64))
}
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let n = if cx.datagram { d.len() } else { match frame(d) { Frame::Pdu(n) => n, f => return f } };
        match peek(&d[..n]) {
            Some((0 | 1 | 3 | 5 | 6, id)) => { self.m.request(id, cx); }
            Some((2 | 8, id)) => { self.m.response(id, cx, &RESP_TO, Some(&TIME)); }
            _ => {}
        }
        Frame::Pdu(n)
    }
}

/// Dotted OID with its root named.
pub fn iso(o: &str) -> String { match o.strip_prefix("1.") { Some(r) => format!("iso.{r}"), None => o.into() } }

fn snmp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SNMP, b, b.len());
    let m = want(b.d, 0, 0x30)?;
    let b = b.sub(0, m.stop);
    let v = want(b.d, m.body, 2)?;
    let ver = ival(b.d, v);
    if ver == 3 { cx.asn_int(&MVER, b, v); v3(cx, b, v.end)?; }
    else {
        cx.asn_int(&VER, b, v);
        let c = want(b.d, v.end, 4)?;
        cx.asn_str(&COMM, b, c);
        pdu(cx, b, tlv(b.d, c.end)?)?;
    }
    if let Some((0 | 1 | 3 | 5 | 6, id)) = peek(b.d) { cx.link_response(id, &RESP_TO, &RESP_IN); }
    cx.add_meta();
    Ok(())
}

fn v3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let g = want(b.d, o, 0x30)?;
    cx.add(&GLOB, b, g.off, g.full(), Value::None);
    cx.open();
    let t = want(b.d, g.body, 2)?; cx.asn_uint(&MID, b, t);
    let t = want(b.d, t.end, 2)?; cx.asn_uint(&MMAX, b, t);
    let t = want(b.d, t.end, 4)?; cx.asn_bytes(&MFL, b, t);
    if t.len() > 0 { cx.open(); cx.flags(b, t.body, 1, &[(&F_REP, 4), (&F_CRY, 2), (&F_AUT, 1)])?; cx.close(); }
    let t = want(b.d, t.end, 2)?; let model = cx.asn_uint(&MSEC, b, t);
    cx.close();
    let s = want(b.d, g.end, 4)?;
    if model == 3 {
        let u = want(b.d, s.body, 0x30)?;
        let t = want(b.d, u.body, 4)?; cx.asn_bytes(&AEID, b, t); engine(cx, b.sub(t.body, t.len()))?;
        let t = want(b.d, t.end, 2)?; cx.asn_uint(&ABOO, b, t);
        let t = want(b.d, t.end, 2)?; cx.asn_uint(&ATIM, b, t);
        let t = want(b.d, t.end, 4)?; cx.asn_str(&USER, b, t);
        let t = want(b.d, t.end, 4)?; cx.asn_bytes(&AUTHP, b, t);
        let t = want(b.d, t.end, 4)?; cx.asn_bytes(&PRIVP, b, t);
    } else { cx.asn_bytes(&SPAR, b, s); }
    let p = tlv(b.d, s.end)?;
    cx.add(&MDATA, b, p.off, p.full(), Value::U((p.id == 4) as u64));
    cx.open();
    if p.id == 4 { info!(cx, "encryptedPDU: privKey Unknown"); cx.asn_bytes(&ENC, b, p); }
    else {
        cx.add(&PLAIN, b, p.off, p.full(), Value::None); cx.open();
        let t = want(b.d, p.body, 4)?; cx.asn_bytes(&CEID, b, t); engine(cx, b.sub(t.body, t.len()))?;
        let t = want(b.d, t.end, 4)?; cx.asn_str(&CNAME, b, t);
        pdu(cx, b, tlv(b.d, t.end)?)?;
        cx.close();
    }
    cx.close();
    Ok(())
}
/// SnmpEngineID contents (RFC 3411 section 5).
fn engine<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() < 5 { return Ok(()); }
    cx.open();
    let rfc3411 = cx.bits(&E_CONF, b, 0, 1, 0x80)? != 0;
    let e = b.be32(0)? & 0x7fff_ffff;
    cx.add(&E_ENT, b, 0, 4, Value::U(e as u64));
    if rfc3411 {
        let f = b.u8(4)?;
        let k = cx.add(&E_FMT, b, 4, 1, Value::U(f as u64));
        if f >= 128 { label!(cx, k, "Engine ID Format: {} ({f})", if f == 128 && e == 8072 { "Reserved/Enterprise-specific: Net-SNMP Random" } else { "Reserved/Enterprise-specific" }); }
        let n = b.len() - 5;
        match f {
            1 if n == 4 => { cx.ip4(&E_IP4, b, 5)?; }
            2 if n == 16 => { cx.ip6(&E_IP6, b, 5)?; }
            3 if n >= 6 => { cx.mac(&E_MAC, b, 5)?; if n > 6 { cx.bytes(&E_TRAIL, b, 11, n - 6)?; } }
            4 if n > 0 => { cx.str(&E_TXT, b, 5, n)?; }
            128 if e == 8072 && n == 8 => { cx.bytes(&E_DATA, b, 5, 4)?; let t = b.le32(9)?; cx.add(&E_TIME, b, 9, 4, Value::T(t as i64 * 1_000_000_000)); }
            _ if n > 0 => { cx.bytes(&E_DATA, b, 5, n)?; }
            _ => {}
        }
    } else { cx.bytes(&E_DATA, b, 4, b.len() - 4)?; }
    cx.close();
    Ok(())
}
fn pdu<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: Tlv) -> R {
    let k = (p.id & 31) as u64;
    if p.id & 0xe0 != 0xa0 || k > 8 { return Err(Short); }
    cx.add(&DATA, b, p.off, p.full(), Value::U(k));
    info!(cx, "{}", PDUS[k as usize].1);
    cx.open();
    cx.add(PDU_EL[k as usize], b, p.off, p.full(), Value::None);
    cx.open();
    let b = b.sub(0, p.stop);
    let vb = if k == 4 {
        let t = want(b.d, p.body, 6)?; let o = cx.asn_oid(&ENT, b, t); info_add!(cx, " {}", iso(&o));
        if cx.full() { let n = cx.nodes.len() - 1; append!(cx, n, " ({})", iso(&o)); }
        let t = tlv(b.d, t.end)?; if t.len() == 4 { cx.ip4(&AGENT, b, t.body)?; }
        let t = want(b.d, t.end, 2)?; cx.asn_int(&GEN, b, t);
        let t = want(b.d, t.end, 2)?; cx.asn_int(&SPEC, b, t);
        let t = tlv(b.d, t.end)?; cx.asn_uint(&STAMP, b, t);
        t.end
    } else {
        let t = want(b.d, p.body, 2)?; cx.asn_int(&REQID, b, t);
        let t = want(b.d, t.end, 2)?; if k == 5 { cx.asn_uint(&NONREP, b, t); } else { let e = cx.asn_int(&ERR, b, t); if e != 0 { cx.expert(Sev::Note, "Response", ERR.lookup(e as u64).unwrap_or("Unknown error")); } }
        let t = want(b.d, t.end, 2)?; if k == 5 { cx.asn_uint(&MAXREP, b, t); } else { cx.asn_int(&ERRI, b, t); }
        t.end
    };
    let vb = want(b.d, vb, 0x30)?;
    cx.asn_count(&VBS, b, vb);
    cx.open();
    let mut o = vb.body;
    while o < vb.stop { let t = want(&b.d[..vb.stop], o, 0x30)?; varbind(cx, b, t)?; o = t.end; }
    cx.close(); cx.close(); cx.close();
    Ok(())
}
fn varbind<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R {
    let n = want(b.d, t.body, 6)?;
    let v = tlv(&b.d[..t.stop], n.end)?;
    let name = oid(&b.d[n.body..n.stop]);
    info_add!(cx, " {name}");
    let k = text!(cx, b, t.off, t.full(), "{name}: ");
    cx.open();
    let c = cx.add_str(&NAME, b, n.body, n.len(), &name); append!(cx, c, " ({})", iso(&name));
    let raw = &b.d[v.body..v.stop];
    let mut shown = None;
    match v.id {
        2 => { let x = cx.asn_int(&V_INT, b, v); shown = Some(x.to_string()); }
        4 => {
            let c = cx.asn_bytes(&V_OCT, b, v);
            if is_text(raw) || raw.len() > 1 && raw.last() == Some(&0) && is_text(&raw[..raw.len() - 1]) { let s = cx.utf8(raw); label!(cx, c, "Value (OctetString): \"{}\"", escape(s)); cx.open(); cx.asn_str(&V_STR, b, v); cx.close(); shown = Some(format!("\"{}\"", escape(s))); }
            else { shown = Some(hexstr(raw)); }
        }
        5 => { cx.add(&V_NULL, b, v.off, v.full(), Value::None); shown = Some("Value (Null)".into()); }
        6 => { let o = cx.asn_oid(&V_OID, b, v); let s = format!("{o} ({})", iso(&o)); if cx.full() { let c = cx.nodes.len() - 1; label!(cx, c, "Value (OID): {s}"); } shown = Some(s); }
        0x40 => match raw.len() { 4 => { let a = cx.ip4(&V_IP, b, v.body)?; shown = Some(std::net::Ipv4Addr::from(a).to_string()); } 16 => { let a = cx.ip6(&V_IP6, b, v.body)?; shown = Some(std::net::Ipv6Addr::from(a).to_string()); } _ => { cx.asn_bytes(&V_ADDR, b, v); } },
        0x41 | 0x46 => { let x = cx.asn_uint(&V_CNT, b, v); if v.id == 0x46 && cx.full() { let c = cx.nodes.len() - 1; label!(cx, c, "Value (Counter64): {x}"); } shown = Some(x.to_string()); }
        0x42 | 0x47 => { let x = ival(b.d, v) as u32 as i64; cx.add(if v.id == 0x42 { &V_G32 } else { &V_U32 }, b, v.body, v.len(), Value::I(x)); shown = Some(x.to_string()); }
        0x43 => { let x = cx.asn_uint(&V_TT, b, v); shown = Some(x.to_string()); }
        0x44 => { cx.asn_bytes(&V_OPQ, b, v); shown = Some(hexstr(raw)); }
        0x80..=0x82 => { let f = [&V_NSO, &V_NSI, &V_EOM][(v.id & 3) as usize]; cx.add(f, b, v.off, v.full(), Value::None); cx.expert(Sev::Note, "Response", f.label); shown = Some(f.label.into()); }
        _ => { cx.asn_bytes(&V_UNK, b, v); }
    }
    append!(cx, k, "{}", shown.as_deref().unwrap_or("Unknown value"));
    cx.close();
    Ok(())
}
