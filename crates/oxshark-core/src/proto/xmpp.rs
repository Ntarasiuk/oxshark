//! XMPP (RFC 6120, 6121) with the common extensions: a small XML reader and a table of known elements.
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const fn tf(n: &'static str, l: &'static str) -> Field { boolean(n, l).flag("True", "False") }
fields! {
    XMPP = proto("xmpp", "XMPP Protocol", "XMPP");
    OUT = tf("xmpp.out", "Out"); IN = tf("xmpp.in", "In"); HVER = string("xmpp.xml_header_version", "XML HEADER VER"); RESP_IN = framenum("xmpp.response_in", "Response In"); RESP_TO = framenum("xmpp.response_to", "Request In"); JSESS = string("xmpp.jingle_session", "JINGLE SESSION");
    XMLNS = string("xmpp.xmlns", "xmlns"); CDATA = string("xmpp.cdata", "CDATA"); ATTR = string("xmpp.attribute", "attribute"); UNK = string("xmpp.unknown", "Unknown element"); BADPKT = none("xmpp.packet_unknown", "Unknown packet"); SEND = none("xmpp.stream_end", "STREAM END");
    ID = string("xmpp.id", "id"); TYPE = string("xmpp.type", "type"); FROM = string("xmpp.from", "from"); TO = string("xmpp.to", "to");
    IQ = none("xmpp.iq", "IQ"); PRES = none("xmpp.presence", "PRESENCE"); MSG = none("xmpp.message", "MESSAGE"); STREAM = none("xmpp.stream", "STREAM"); FEAT = none("xmpp.features", "FEATURES"); AUTH = none("xmpp.auth", "AUTH"); CHAL = none("xmpp.challenge", "CHALLENGE"); RSP = none("xmpp.response", "RESPONSE"); SUCC = none("xmpp.success", "SUCCESS"); FAIL = none("xmpp.failure", "FAILURE"); FTEXT = string("xmpp.failure_text", "TEXT"); START = none("xmpp.starttls", "STARTTLS"); PROC = none("xmpp.proceed", "PROCEED");
    QUERY = none("xmpp.query", "QUERY"); QNODE = string("xmpp.query.node", "node"); ITEM = none("xmpp.query.item", "ITEM"); I_JID = string("xmpp.query.item.jid", "jid"); I_NAME = string("xmpp.query.item.name", "name"); I_SUB = string("xmpp.query.item.subscription", "subscription"); I_ASK = string("xmpp.query.item.ask", "ask"); I_GRP = string("xmpp.query.item.group", "GROUP"); I_APP = string("xmpp.query.item.approved", "approved"); I_NODE = string("xmpp.query.item.node", "node");
    IDENT = none("xmpp.query.identity", "IDENTITY"); D_CAT = string("xmpp.query.identity.category", "category"); D_TYPE = string("xmpp.query.identity.type", "type"); D_NAME = string("xmpp.query.identity.name", "name"); D_LANG = string("xmpp.query.identity.lang", "lang"); FEATURE = string("xmpp.query.feature", "FEATURE");
    ERR = none("xmpp.error", "ERROR"); E_CODE = string("xmpp.error.code", "code"); E_TYPE = string("xmpp.error.type", "type"); E_COND = string("xmpp.error.condition", "CONDITION"); E_TEXT = string("xmpp.error.text", "TEXT");
    BIND = none("xmpp.iq.bind", "BIND"); B_JID = string("xmpp.iq.bind.jid", "jid"); B_RES = string("xmpp.iq.bind.resource", "resource"); SESS = none("xmpp.iq.session", "SESSION"); VCARD = none("xmpp.vcard", "VCARD"); VCUP = none("xmpp.vcard-update", "X VCARD-UPDATE"); PING = none("xmpp.ping", "PING"); SERV = none("xmpp.services", "SERVICES");
    SHOW = string("xmpp.presence.show", "SHOW"); STATUS = none("xmpp.presence.status", "STATUS"); CAPS = none("xmpp.presence.caps", "CAPS"); DELAY = none("xmpp.delay", "DELAY");
    CHAT = string("xmpp.message.chatstate", "CHATSTATE"); THREAD = none("xmpp.message.thread", "THREAD"); T_PAR = string("xmpp.message.thread.parent", "parent"); BODY = none("xmpp.message.body", "BODY"); SUBJ = none("xmpp.message.subject", "SUBJECT"); XDATA = none("xmpp.x-data", "X-DATA"); XFIELD = none("xmpp.x-data.field", "FIELD"); XVAL = none("xmpp.x-data.field.value", "VALUE"); GSESS = none("xmpp.gtalk.session", "GTALK-SESSION"); G_TYPE = string("xmpp.gtalk.session.type", "type");
    JING = none("xmpp.jingle", "JINGLE"); J_ACT = string("xmpp.jingle.action", "action"); J_SID = string("xmpp.jingle.sid", "sid"); J_INI = string("xmpp.jingle.initiator", "initiator"); J_RES = string("xmpp.jingle.responder", "responder"); J_CON = none("xmpp.jingle.content", "CONTENT"); C_CRE = string("xmpp.jingle.content.creator", "creator"); C_NAME = string("xmpp.jingle.content.name", "name"); C_DIS = string("xmpp.jingle.content.disposition", "disposition"); C_SEN = string("xmpp.jingle.content.senders", "senders");
    J_DES = none("xmpp.jingle.content.description", "DESCRIPTION"); DE_MED = string("xmpp.jingle.content.description.media", "media"); DE_SSR = string("xmpp.jingle.content.description.ssrc", "ssrc"); J_PAY = none("xmpp.jingle.content.description.payload-type", "PAYLOAD-TYPE"); P_ID = string("xmpp.jingle.content.description.payload-type.id", "id"); P_CH = string("xmpp.jingle.content.description.payload-type.channels", "channels"); P_CL = string("xmpp.jingle.content.description.payload-type.clockrate", "clockrate"); P_MX = string("xmpp.jingle.content.description.payload-type.maxptime", "maxptime"); P_NM = string("xmpp.jingle.content.description.payload-type.name", "name"); P_PT = string("xmpp.jingle.content.description.payload-type.ptime", "ptime");
    J_PAR = none("xmpp.jingle.content.description.payload-type.parameter", "PARAMETER"); PA_N = string("xmpp.jingle.content.description.payload-type.parameter.name", "name"); PA_V = string("xmpp.jingle.content.description.payload-type.parameter.value", "value"); J_TRA = none("xmpp.jingle.content.transport", "TRANSPORT"); T_UF = string("xmpp.jingle.content.transport.ufrag", "ufrag"); T_PW = string("xmpp.jingle.content.transport.pwd", "pwd"); J_CAN = none("xmpp.jingle.content.transport.candidate", "CANDIDATE"); J_REA = none("xmpp.jingle.reason", "REASON"); R_CON = string("xmpp.jingle.reason.condition", "CONDITION"); R_TXT = string("xmpp.jingle.reason.text", "TEXT"); J_INF = string("xmpp.jingle.rtp_info", "RTP-INFO");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&XMPP, xmpp).on(&[On(Tcp, 5222), On(Tcp, 5269), HeurTcp]).heur(is_xmpp).decoder(|| Box::new(Dec::default()))] };

/// A known element: its name, parent (empty for any), field, attributes shown in the label, and fields for attributes.
struct El { name: &'static str, parent: &'static str, f: &'static Field, show: &'static [&'static str], attrs: &'static [(&'static str, &'static Field)] }
const fn el(name: &'static str, parent: &'static str, f: &'static Field, show: &'static [&'static str], attrs: &'static [(&'static str, &'static Field)]) -> El { El { name, parent, f, show, attrs } }
const STANZA: &[(&str, &Field)] = &[("id", &ID), ("type", &TYPE), ("from", &FROM), ("to", &TO)];
static ELS: &[El] = &[
    el("iq", "", &IQ, &["id", "type"], STANZA), el("presence", "", &PRES, &["id", "type"], STANZA), el("message", "", &MSG, &["id", "type"], STANZA), el("stream:stream", "", &STREAM, &["xmlns", "xmlns:stream"], &[]), el("stream:features", "", &FEAT, &[], &[]), el("auth", "", &AUTH, &["xmlns", "mechanism"], &[]), el("challenge", "", &CHAL, &["xmlns"], &[]), el("response", "", &RSP, &["xmlns"], &[]), el("success", "", &SUCC, &["xmlns"], &[]), el("failure", "", &FAIL, &["xmlns", "condition"], &[]), el("starttls", "", &START, &["xmlns"], &[]), el("proceed", "", &PROC, &["xmlns"], &[]),
    el("query", "", &QUERY, &["xmlns", "node"], &[("node", &QNODE)]), el("item", "query", &ITEM, &["jid", "name", "subscription"], &[("jid", &I_JID), ("name", &I_NAME), ("subscription", &I_SUB), ("ask", &I_ASK), ("approved", &I_APP), ("node", &I_NODE)]), el("identity", "query", &IDENT, &["category", "name", "type"], &[("category", &D_CAT), ("name", &D_NAME), ("type", &D_TYPE), ("xml:lang", &D_LANG)]),
    el("error", "", &ERR, &["type", "code", "condition"], &[("type", &E_TYPE), ("code", &E_CODE)]), el("bind", "iq", &BIND, &["xmlns", "resource", "jid"], &[]), el("session", "iq", &SESS, &["xmlns"], &[]), el("vCard", "", &VCARD, &["xmlns"], &[]), el("ping", "", &PING, &["xmlns"], &[]), el("services", "", &SERV, &["xmlns"], &[]),
    el("status", "presence", &STATUS, &["xml:lang", "value"], &[]), el("c", "presence", &CAPS, &["hash", "node"], &[]), el("delay", "", &DELAY, &["from", "stamp", "value"], &[]), el("thread", "message", &THREAD, &["parent", "value"], &[("parent", &T_PAR)]), el("body", "message", &BODY, &["xml:lang", "value"], &[]), el("subject", "message", &SUBJ, &["xml:lang", "value"], &[]),
    el("field", "x", &XFIELD, &["type", "var"], &[]), el("value", "field", &XVAL, &["value"], &[]),
    el("jingle", "", &JING, &["action"], &[("action", &J_ACT), ("sid", &J_SID), ("initiator", &J_INI), ("responder", &J_RES)]), el("content", "jingle", &J_CON, &["name"], &[("creator", &C_CRE), ("name", &C_NAME), ("disposition", &C_DIS), ("senders", &C_SEN)]), el("description", "content", &J_DES, &["xmlns", "media", "ssrc"], &[("media", &DE_MED), ("ssrc", &DE_SSR)]), el("payload-type", "description", &J_PAY, &["id", "name"], &[("id", &P_ID), ("channels", &P_CH), ("clockrate", &P_CL), ("maxptime", &P_MX), ("name", &P_NM), ("ptime", &P_PT)]),
    el("parameter", "payload-type", &J_PAR, &["name", "value"], &[("name", &PA_N), ("value", &PA_V)]), el("transport", "content", &J_TRA, &["xmlns", "ufrag"], &[("pwd", &T_PW), ("ufrag", &T_UF)]), el("candidate", "transport", &J_CAN, &["ip", "priority", "protocol", "type"], &[]), el("reason", "jingle", &J_REA, &["condition"], &[]),
];
/// Elements whose text is the whole value.
static TEXTS: &[(&str, &str, &Field)] = &[("jid", "bind", &B_JID), ("resource", "bind", &B_RES), ("text", "error", &E_TEXT), ("text", "failure", &FTEXT), ("text", "reason", &R_TXT), ("show", "presence", &SHOW), ("group", "item", &I_GRP)];
const CHATS: &[&str] = &["active", "composing", "gone", "inactive", "paused"];

fn is_xmpp(d: &[u8]) -> bool {
    let d = d.trim_ascii_start();
    [&b"<stream:"[..], b"<iq ", b"<presence", b"<message ", b"</stream:stream", b"<auth ", b"<starttls ", b"<proceed ", b"<success", b"<challenge ", b"<failure "].iter().any(|p| d.starts_with(p)) || d.starts_with(b"<?xml") && memchr::memmem::find(&d[..d.len().min(512)], b"<stream:stream").is_some()
}
/// End of the markup starting at `<` in `o`, one past its `>`.
fn tag_end(d: &[u8], o: usize) -> Option<usize> {
    let r = &d[o..]; let until = |s: &[u8]| memchr::memmem::find(r, s).map(|i| o + i + s.len());
    if r.starts_with(b"<!--") { return until(b"-->"); } if r.starts_with(b"<![CDATA[") { return until(b"]]>"); } if r.starts_with(b"<?") { return until(b"?>"); }
    let mut q = 0u8; for (i, c) in r.iter().enumerate() { match c { b'"' | b'\'' if q == 0 => q = *c, c if *c == q => q = 0, b'>' if q == 0 => return Some(o + i + 1), _ => {} } } None
}
/// Length of the first complete stanza, or `None` if more data is needed.
fn stanza(d: &[u8]) -> Option<usize> {
    let mut o = 0; let mut depth = 0usize; let mut text = false;
    while o < d.len() {
        if d[o] != b'<' { let n = memchr::memchr(b'<', &d[o..]).unwrap_or(d.len() - o); if depth == 0 && !d[o..o + n].trim_ascii().is_empty() { text = true; } o += n; if text || depth == 0 && o == d.len() { return Some(o); } continue; }
        let e = tag_end(d, o)?; let t = &d[o..e];
        if t.starts_with(b"<stream:stream") || t.starts_with(b"</stream:stream") { return Some(e); }
        if t.starts_with(b"</") { depth = depth.saturating_sub(1); if depth == 0 { return Some(e); } }
        else if t.starts_with(b"<!") { if depth == 0 { return Some(e); } }
        else if !t.starts_with(b"<?") { if t.ends_with(b"/>") { if depth == 0 { return Some(e); } } else { depth += 1; } }
        o = e;
    }
    None
}
#[derive(Default)]
struct Dec { m: Matcher, asked: bool }
fn hash(b: &[u8]) -> u64 { b.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)) }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() >= 8 && !d.trim_ascii_start().is_empty() && d.trim_ascii_start()[0] != b'<' && d.contains(&0) { return Frame::Reject; }
        let Some(n) = stanza(d) else { return if d.len() > 1 << 20 { Frame::Reject } else { Frame::Need(0) } }; let s = d[..n].trim_ascii_start();
        if s.starts_with(b"<starttls") { self.asked = true; } else if s.starts_with(b"<proceed") && self.asked { self.asked = false; cx.switch = REG.by_name.get("tls").copied(); }
        if s.starts_with(b"<iq") { let t = parse(&d[..n]); if let Some(q) = t.first() { let v = |k: &str| q.attr(d, k); if let Some(id) = v("id") { let k = hash(id); if matches!(v("type"), Some(b"result" | b"error")) { self.m.response(k, cx, &RESP_TO, None); } else { self.m.request(k, cx); } } } }
        Frame::Pdu(n)
    }
}
#[derive(Default)]
struct Node { name: (usize, usize), start: usize, end: usize, attrs: Vec<[usize; 4]>, text: (usize, usize), kids: Vec<usize> }
impl Node {
    fn name<'a>(&self, d: &'a [u8]) -> &'a [u8] { &d[self.name.0..self.name.0 + self.name.1] }
    fn attr<'a>(&self, d: &'a [u8], k: &str) -> Option<&'a [u8]> { self.attrs.iter().find(|a| &d[a[0]..a[0] + a[1]] == k.as_bytes()).map(|a| &d[a[2]..a[2] + a[3]]) }
}
/// Reads one stanza into a flat list; node 0 is the outer element.
fn parse(d: &[u8]) -> Vec<Node> {
    let mut v: Vec<Node> = vec![]; let mut st: Vec<usize> = vec![]; let mut o = 0;
    while o < d.len() && v.len() < 4096 {
        if d[o] != b'<' { let n = memchr::memchr(b'<', &d[o..]).unwrap_or(d.len() - o); if let Some(p) = st.last() { if v[*p].text.1 == 0 && !d[o..o + n].trim_ascii().is_empty() { v[*p].text = (o, n); } } o += n; continue; }
        let Some(e) = tag_end(d, o) else { break }; let t = &d[o..e];
        if t.starts_with(b"</") { if let Some(p) = st.pop() { v[p].end = e; if st.is_empty() { break; } } }
        else if !t.starts_with(b"<!") && !t.starts_with(b"<?") {
            let sp = |c: &u8| c.is_ascii_whitespace() || matches!(c, b'/' | b'>'); let mut p = o + 1; let n = d[p..e].iter().position(sp).unwrap_or(0); let mut k = Node { name: (p, n), start: o, end: e, ..Default::default() }; p += n;
            while p < e && k.attrs.len() < 256 {
                p += d[p..e].iter().take_while(|c| sp(c)).count(); let Some(q) = d[p..e].iter().position(|c| *c == b'=') else { break }; let nm = (p, d[p..p + q].trim_ascii_end().len()); p += q + 1; p += d[p..e].iter().take_while(|c| c.is_ascii_whitespace()).count();
                let c = d.get(p).copied().unwrap_or(0); if !matches!(c, b'"' | b'\'') { break; } let Some(l) = d[p + 1..e].iter().position(|x| *x == c) else { break }; k.attrs.push([nm.0, nm.1, p + 1, l]); p += l + 2;
            }
            let i = v.len(); v.push(k); if let Some(p) = st.last() { v[*p].kids.push(i); } if !t.ends_with(b"/>") { if st.len() >= 48 { break; } st.push(i); } else if st.is_empty() { break; }
        }
        o = e;
    }
    v
}
fn xmpp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let out = matches!(cx.dport, Some(5222 | 5269)) || !matches!(cx.sport, Some(5222 | 5269));
    cx.info.clear(); cx.layer(&XMPP, b, b.len());
    if b.d.trim_ascii().is_empty() { info!(cx, "Whitespace Keepalive"); return Ok(()); }
    if !b.d.trim_ascii_start().starts_with(b"<") && b.d.contains(&0) { cx.data(b); return Ok(()); }
    if REG.by_name.contains_key("xml") { cx.call_named("xml", b); cx.info.clear(); } cx.protocol = "XMPP/XML";
    cx.gen(if out { &OUT } else { &IN }, Value::B(true));
    let d = b.d; let t = parse(d);
    if let Some(i) = memchr::memmem::find(d, b"<?xml") { let e = tag_end(d, i).unwrap_or(d.len()); if let Some(v) = memchr::memmem::find(&d[i..e], b"version=") { let p = i + v + 9; if let Some(n) = d.get(p..e).and_then(|r| r.iter().position(|c| matches!(c, b'"' | b'\''))) { cx.str(&HVER, b, p, n)?; } } }
    let Some(q) = t.first() else { if memchr::memmem::find(d, b"</stream:stream").is_some() { cx.add(&SEND, b, 0, d.len(), Value::None); info!(cx, "STREAM END"); } else { info!(cx, "UNKNOWN PACKET "); } return Ok(()) };
    let name = cx.utf8(q.name(d)); let get = |n: &Node, k: &str| n.attr(d, k).map(|v| std::str::from_utf8(v).unwrap_or("")); let ty = get(q, "type").unwrap_or("");
    match name {
        "iq" | "presence" | "message" => {
            if name == "iq" { info!(cx, "IQ({ty}) "); } else { info!(cx, "{} ", name.to_ascii_uppercase()); }
            for k in q.kids.iter().map(|k| &t[*k]) { let ns = get(k, "xmlns").unwrap_or(""); match k.name(d) {
                b"query" => info_add!(cx, "QUERY({}) ", ns.strip_prefix("http://jabber.org/protocol/").unwrap_or(ns)), b"jingle" => info_add!(cx, "JINGLE({}) ", get(k, "action").unwrap_or("")), b"session" if get(k, "type").is_some() => info_add!(cx, "GTALK-SESSION({}) ", get(k, "type").unwrap_or("")),
                n @ (b"open" | b"close" | b"data") if ns == "http://jabber.org/protocol/ibb" => info_add!(cx, "IBB-{} ", cx.utf8(n).to_ascii_uppercase()),
                n @ (b"si" | b"mailbox" | b"new-mail" | b"bind" | b"session" | b"vCard" | b"ping" | b"services") if name == "iq" => info_add!(cx, "{} ", cx.utf8(n).to_ascii_uppercase()), _ => {} } }
            if let Some(a) = get(q, if out { "to" } else { "from" }) { info_add!(cx, "{} {a} ", if out { '>' } else { '<' }); }
        }
        "stream:stream" => { info!(cx, "STREAM "); if let Some(a) = get(q, if out { "to" } else { "from" }) { info_add!(cx, "{} {a} ", if out { '>' } else { '<' }); } }
        "stream:features" => info!(cx, "FEATURES "), "auth" | "challenge" | "response" | "success" => info!(cx, "{}", name.to_ascii_uppercase()), "failure" | "starttls" | "proceed" => info!(cx, "{} ", name.to_ascii_uppercase()),
        _ => { info!(cx, "UNKNOWN PACKET "); let k = cx.add(&BADPKT, b, 0, d.len(), Value::None); label!(cx, k, "Unknown packet: {name}"); return Ok(()); }
    }
    element(cx, b, &t, 0, "")?;
    if let Some(s) = q.kids.iter().find(|k| t[**k].name(d) == b"jingle").and_then(|k| get(&t[*k], "sid")) { cx.gen(&JSESS, Value::S(s)); }
    if name == "iq" { cx.add_meta(); if !matches!(ty, "result" | "error") { if let Some(id) = q.attr(d, "id") { cx.link_response(hash(id), &RESP_TO, &RESP_IN); } } }
    Ok(())
}
fn element<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: &[Node], i: usize, parent: &str) -> R {
    let d = b.d; let n = &t[i]; let name = cx.utf8(n.name(d)); let (s, len) = (n.start, n.end - n.start); let up = name.to_ascii_uppercase(); let ns = n.attr(d, "xmlns").unwrap_or(b"");
    let s_of = |k: usize| std::str::from_utf8(t[k].name(d)).unwrap_or("");
    if let Some(x) = TEXTS.iter().find(|x| x.0 == name && x.1 == parent) { let v = cx.utf8(&d[n.text.0..n.text.0 + n.text.1]); let k = cx.add(x.2, b, s, len, Value::S(v)); if std::ptr::eq(x.2, &FTEXT) { if let Some(l) = n.attr(d, "xml:lang") { label!(cx, k, "TEXT({}): {v}", cx.utf8(l)); } } return Ok(()); }
    if parent == "error" || parent == "reason" { cx.add(if parent == "error" { &E_COND } else { &R_CON }, b, s, len, Value::S(name)); return Ok(()); }
    if parent == "message" && CHATS.contains(&name) { cx.add(&CHAT, b, s, len, Value::S(name)); return Ok(()); }
    if parent == "query" && name == "feature" { let v = cx.utf8(n.attr(d, "var").unwrap_or(b"")); let k = cx.add(&FEATURE, b, s, len, Value::S(v)); label!(cx, k, "FEATURE [{v}]"); return Ok(()); }
    if parent == "jingle" && ns == b"urn:xmpp:jingle:apps:rtp:info:1" { cx.add(&J_INF, b, s, len, Value::S(name)); return Ok(()); }
    // Values shown in the label; some come from child elements or text.
    let e: Option<(&'static Field, &[&str], &[(&str, &'static Field)])> = match (name, ns) {
        ("x", b"jabber:x:data") => Some((&XDATA, &["type"], &[])), ("x", b"vcard-temp:x:update") => Some((&VCUP, &[], &[])), ("x", b"jabber:x:delay") => Some((&DELAY, &["from", "stamp", "value"], &[])), ("session", _) if n.attr(d, "type").is_some() => Some((&GSESS, &["type", "id"], &[("type", &G_TYPE)])),
        _ => ELS.iter().find(|x| x.name == name && (x.parent == parent || x.parent.is_empty() || x.parent == "x" && parent == "x")).filter(|x| !(parent == "stream:features" && !std::ptr::eq(x.f, &START))).map(|x| (x.f, x.show, x.attrs)),
    };
    let k; let shows: &[&str] = e.map_or(&["xmlns"], |x| x.1);
    match e { Some(x) => k = cx.add(x.0, b, s, len, Value::None), None if name == "mechanisms" => k = text!(cx, b, s, len, ""), None => k = cx.add(&UNK, b, s, len, Value::S(name)) }
    if cx.full() {
        let mut l = String::new();
        for a in shows {
            let v = n.attr(d, a).or_else(|| match *a { "value" if n.text.1 > 0 => Some(&d[n.text.0..n.text.0 + n.text.1]), "condition" => n.kids.iter().map(|k| &t[*k]).find(|k| k.name(d) != b"text").map(|k| k.name(d)), "jid" | "resource" if name == "bind" => n.kids.iter().map(|k| &t[*k]).find(|k| k.name(d) == a.as_bytes()).map(|k| &d[k.text.0..k.text.0 + k.text.1]), _ => None });
            if let Some(v) = v { l += &format!("{}{a}=\"{}\"", if l.is_empty() { "" } else { " " }, cx.utf8(v)); }
        }
        label!(cx, k, "{} [{l}]{}", e.map_or(&up[..], |x| x.0.label), if e.is_none() && name != "mechanisms" { " [UNKNOWN]" } else { "" });
    }
    cx.open();
    let known = e.map_or(&[][..], |x| x.2);
    for (a, f) in known { if let Some(x) = n.attrs.iter().find(|x| d[x[0]..x[0] + x[1]] == *a.as_bytes()) { cx.str(f, b, x[2], x[3])?; } }
    for x in &n.attrs {
        let a = cx.utf8(&d[x[0]..x[0] + x[1]]); if known.iter().any(|k| k.0 == a) || a.starts_with("xmlns:") { continue; }
        if a == "xmlns" { cx.str(&XMLNS, b, x[2], x[3])?; } else { let v = cx.str(&ATTR, b, x[2], x[3])?; let k = cx.last(); label!(cx, k, "{a}: {v}"); }
    }
    if n.text.1 > 0 {
        let v = cx.utf8(&d[n.text.0..n.text.0 + n.text.1]);
        if shows.contains(&"value") { let k = cx.add(&ATTR, b, n.text.0, n.text.1, Value::S(v)); label!(cx, k, "value: {v}"); } else if e.is_some() { cx.add(&CDATA, b, n.text.0, n.text.1, Value::S(v)); } else { text!(cx, b, n.text.0, n.text.1, "{v}"); }
    }
    for c in &n.kids {
        let c = *c;
        if name == "mechanisms" { let m = &t[c]; let v = cx.utf8(&d[m.text.0..m.text.0 + m.text.1]); let k = cx.add(&CDATA, b, m.start, m.end - m.start, Value::S(v)); label!(cx, k, "{}: {v}", s_of(c).to_ascii_uppercase()); } else { element(cx, b, t, c, name)?; }
    }
    cx.close(); Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn stanzas() { assert_eq!(stanza(b"<iq a='>'><q/></iq><x"), Some(19)); assert_eq!(stanza(b"<iq><q>"), None); assert_eq!(stanza(b"<?xml?><stream:stream a='b'>"), Some(28)); assert_eq!(stanza(b"  "), Some(2)); }
    #[test] fn tree() { let d = b"<iq id='7' type=\"get\"><q>hi</q><r/></iq>"; let t = parse(d); assert_eq!((t.len(), t[0].kids.len()), (3, 2)); assert_eq!(t[0].attr(d, "type"), Some(&b"get"[..])); parse(&b"<a".repeat(500)); parse(&b"<a>".repeat(500)); }
}
