//! Monitoring agents: Zabbix (trapper and agent protocol) and collectd (binary network protocol).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    ZBX = proto("zabbix", "Zabbix Protocol", "Zabbix");
    HDR = string("zabbix.header", "Header");
    FLAGS = hex("zabbix.flags", "Flags", 2);
    F_Z = boolean("zabbix.flags.zabbix", "Zabbix communications protocol").flag("Yes", "No");
    F_C = boolean("zabbix.flags.compressed", "Compressed").flag("Yes", "No");
    F_L = boolean("zabbix.flags.large_packet", "Large packet").flag("Yes", "No");
    F_R = uint("zabbix.flags.reserved", "Reserved bits");
    LEN = uint("zabbix.len", "Length");
    RES = uint("zabbix.reserved", "Reserved");
    ULEN = uint("zabbix.uncompressed_len", "Uncompressed length");
    LLEN = uint("zabbix.large.len", "Large length");
    LRES = uint("zabbix.large.reserved", "Large reserved");
    LULEN = uint("zabbix.large.uncompressed_len", "Large uncompressed length");
    DATA = string("zabbix.data", "Data");
    ERROR = string("zabbix.error", "Error message");
    TIME = duration("zabbix.time", "Response time");
    REQ = boolean("zabbix.request", "Zabbix protocol request").flag("Yes", "No");
    RESP = boolean("zabbix.response", "Zabbix protocol response").flag("Yes", "No");
    OKAY = boolean("zabbix.success", "Success").flag("Yes", "No");
    FAILED = boolean("zabbix.failed", "Failed").flag("Yes", "No");
    AGENT = boolean("zabbix.agent", "Zabbix agent connection").flag("Yes", "No");
    A_CMD = boolean("zabbix.agent.commands", "Zabbix agent commands").flag("Yes", "No");
    A_CFG = boolean("zabbix.agent.config", "Zabbix agent config").flag("Yes", "No");
    A_DATA = boolean("zabbix.agent.data", "Zabbix agent data").flag("Yes", "No");
    A_RED = boolean("zabbix.agent.redirection", "Agent redirection").flag("Yes", "No");
    A_PAS = boolean("zabbix.agent.passive", "Passive agent").flag("Yes", "No");
    A_NAME = string("zabbix.agent.name", "Agent name");
    A_HB = boolean("zabbix.agent.heartbeat", "Agent heartbeat").flag("Yes", "No");
    A_HBF = int("zabbix.agent.heartbeat_freq", "Agent heartbeat frequency");
    A_META = string("zabbix.agent.host_metadata", "Agent host metadata");
    A_IF = string("zabbix.agent.host_interface", "Agent host interface");
    A_IP4 = ipv4("zabbix.agent.listen_ipv4", "Agent listen IPv4");
    A_IP6 = ipv6("zabbix.agent.listen_ipv6", "Agent listen IPv6");
    A_PORT = uint("zabbix.agent.listen_port", "Agent listen port");
    A_VAR = int("zabbix.agent.variant", "Agent variant");
    PROXY = boolean("zabbix.proxy", "Proxy connection").flag("Yes", "No");
    P_NAME = string("zabbix.proxy.name", "Proxy name");
    P_HB = boolean("zabbix.proxy.heartbeat", "Proxy heartbeat").flag("Yes", "No");
    P_DATA = boolean("zabbix.proxy.data", "Proxy data").flag("Yes", "No");
    P_CFG = boolean("zabbix.proxy.config", "Proxy config").flag("Yes", "No");
    P_FULL = boolean("zabbix.proxy.full_sync", "Proxy config full sync").flag("Yes", "No");
    P_INC = boolean("zabbix.proxy.incremental_config", "Proxy incremental config").flag("Yes", "No");
    P_NOC = boolean("zabbix.proxy.no_config_changes", "Proxy no config changes").flag("Yes", "No");
    P_TASK = boolean("zabbix.proxy.tasks", "Proxy tasks").flag("Yes", "No");
    SENDER = boolean("zabbix.sender", "Sender connection").flag("Yes", "No");
    S_NAME = string("zabbix.sender.name", "Sender name");
    VERSION = string("zabbix.version", "Version");
    SESSION = string("zabbix.session", "Session");
    CREV = int("zabbix.config_revision", "Config revision");
    HREV = int("zabbix.hostmap_revision", "Hostmap revision");
    STATS = boolean("zabbix.stats", "Server/proxy internal metrics").flag("Yes", "No");
    FRONT = boolean("zabbix.frontend", "Zabbix frontend").flag("Yes", "No");
    FE_SYS = boolean("zabbix.frontend.sysinfo", "System information").flag("Yes", "No");
    FE_Q = boolean("zabbix.frontend.queueinfo", "Queue information").flag("Yes", "No");
    FE_HP = boolean("zabbix.frontend.historypush", "History push").flag("Yes", "No");
    FE_IT = boolean("zabbix.frontend.itemtest", "Item test").flag("Yes", "No");
    FE_MT = boolean("zabbix.frontend.mediatest", "Media test").flag("Yes", "No");
    FE_RT = boolean("zabbix.frontend.reporttest", "Report test").flag("Yes", "No");
    FE_EX = boolean("zabbix.frontend.expressioneval", "Expression evaluation").flag("Yes", "No");
    FE_SC = boolean("zabbix.frontend.scriptexec", "Script execution").flag("Yes", "No");
    COLLECTD = proto("collectd", "collectd network data", "collectd");
    C_T = hex("collectd.type", "Type", 4).vals(PART);
    C_L = uint("collectd.len", "Length");
    C_D = bytes("collectd.data", "Payload");
    C_HOST = string("collectd.data.host", "Host name");
    C_INT = duration("collectd.data.interval", "Interval");
    C_TIME = time("collectd.data.time", "Timestamp");
    C_PL = string("collectd.data.plugin", "Plugin");
    C_PLI = string("collectd.data.plugin.inst", "Plugin instance");
    C_TY = string("collectd.data.type", "Type");
    C_TYI = string("collectd.data.type.inst", "Type instance");
    C_N = uint("collectd.data.valcnt", "Value count");
    V_T = hex("collectd.val.type", "Value type", 2).vals(&[(0, "COUNTER"), (1, "GAUGE"), (2, "DERIVE"), (3, "ABSOLUTE")]);
    V_C = uint("collectd.val.counter", "Counter value");
    V_G = float("collectd.val.gauge", "Gauge value");
    V_D = int("collectd.val.derive", "Derive value");
    V_A = uint("collectd.val.absolute", "Absolute value");
    V_U = hex("collectd.val.unknown", "Value of unknown type", 16);
    C_SEV = hex("collectd.data.severity", "Severity", 16).vals(&[(1, "FAILURE"), (2, "WARNING"), (4, "OKAY")]);
    C_MSG = string("collectd.data.message", "Message");
    C_SIG = bytes("collectd.data.sighash", "Signature");
    C_SIGS = uint("collectd.data.sighash.status", "Signature").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    C_IV = bytes("collectd.data.initvec", "Init vector");
    C_UL = uint("collectd.data.username_length", "Username length");
    C_USER = string("collectd.data.username", "Username");
    C_ENC = bytes("collectd.data.encrypted", "Encrypted data");
}
const PART: &[(u64, &str)] = &[(0, "HOST"), (1, "TIME"), (2, "PLUGIN"), (3, "PLUGIN_INSTANCE"), (4, "TYPE"), (5, "TYPE_INSTANCE"), (6, "VALUES"), (7, "INTERVAL"), (8, "TIME_HR"), (9, "INTERVAL_HR"), (0x100, "MESSAGE"), (0x101, "SEVERITY"), (0x200, "SIGNATURE"), (0x210, "ENCRYPTED_DATA")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&ZBX, zabbix).on(&[On(Tcp, 10050), On(Tcp, 10051)]).heur(|d| d.starts_with(b"ZBXD")).decoder(|| Box::new(Dec::default())),
    Dissector::new(&COLLECTD, collectd).on(&[On(Udp, 25826)]).heur(parts_ok),
] };

/// Members of a JSON object with their raw values; nested values stay text.
fn members(s: &str) -> Vec<(&str, &str)> {
    let b = s.as_bytes(); let mut out = vec![];
    let ws = |mut i: usize| { while i < b.len() && b[i].is_ascii_whitespace() { i += 1; } i };
    let string = |i: usize| { let mut j = i + 1; while j < b.len() && b[j] != b'"' { j += if b[j] == b'\\' { 2 } else { 1 }; } (j < b.len()).then_some(j + 1) };
    let mut i = ws(0); if b.get(i) != Some(&b'{') { return out; } i = ws(i + 1);
    while b.get(i) == Some(&b'"') {
        let Some(e) = string(i) else { break }; let k = s.get(i + 1..e - 1).unwrap_or("");
        i = ws(e); if b.get(i) != Some(&b':') { break; } i = ws(i + 1);
        let v = i; let mut depth = 0;
        while i < b.len() {
            match b[i] { b'"' => { let Some(e) = string(i) else { return out }; i = e; continue; } b'{' | b'[' => depth += 1, b'}' | b']' if depth == 0 => break, b'}' | b']' => depth -= 1, b',' if depth == 0 => break, _ => {} }
            i += 1;
        }
        out.push((k, s.get(v..i).unwrap_or("").trim_end()));
        if b.get(i) != Some(&b',') { break; } i = ws(i + 1);
    }
    out
}
fn get<'s>(m: &[(&'s str, &'s str)], k: &str) -> Option<&'s str> { m.iter().find(|x| x.0 == k).map(|x| x.1) }
fn text<'s>(m: &[(&'s str, &'s str)], k: &str) -> Option<&'s str> { get(m, k)?.strip_prefix('"')?.strip_suffix('"') }
/// `host` of the first entry of `data`.
fn first_host<'s>(m: &[(&'s str, &'s str)]) -> Option<&'s str> { text(&members(get(m, "data")?.strip_prefix('[')?), "host") }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { None, Checks, Data, Beat, Passive, Stats, PData, PDataP, PCfg, PCfgP, PTask, PBeat, Sender, Front(u8) }
const FRONTS: &[(&str, &str, &Field)] = &[("status.get", "System information", &FE_SYS), ("queue.get", "Queue information", &FE_Q), ("history.push", "History push", &FE_HP), ("item.test", "Item test", &FE_IT), ("alert.send", "Media test", &FE_MT), ("report.test", "Report test", &FE_RT), ("expressions.evaluate", "Expression evaluation", &FE_EX), ("command", "Script execution", &FE_SC)];
fn classify(m: &[(&str, &str)]) -> (Kind, Option<String>) {
    let host = text(m, "host").map(String::from);
    let k = match text(m, "request").unwrap_or("") {
        "active checks" => Kind::Checks, "agent data" => return (Kind::Data, host.or_else(|| first_host(m).map(String::from))), "active check heartbeat" => Kind::Beat,
        "passive checks" => Kind::Passive, "zabbix.stats" => Kind::Stats,
        "proxy data" if host.is_none() => if m.len() == 1 { Kind::PDataP } else { Kind::None },
        "proxy data" | "host availability" | "history data" | "discovery data" | "auto registration" => Kind::PData,
        "proxy config" => if host.is_some() { Kind::PCfg } else { Kind::PCfgP },
        "proxy tasks" => Kind::PTask, "proxy heartbeat" => Kind::PBeat,
        "sender data" => return (Kind::Sender, first_host(m).map(String::from)),
        r => FRONTS.iter().position(|f| f.0 == r).map_or(Kind::None, |i| Kind::Front(i as u8)),
    };
    (k, host)
}
const LIMIT: usize = 1 << 20;
/// Header length, body length and whether the body is deflated.
fn head(d: &[u8]) -> Option<(usize, usize, bool)> {
    if d.len() < 13 || !d.starts_with(b"ZBXD") { return None; }
    let f = d[4];
    if f & 4 != 0 { return Some((21, u64::from_le_bytes(d.get(5..13)?.try_into().ok()?).try_into().ok()?, f & 2 != 0)); }
    Some((13, u32::from_le_bytes([d[5], d[6], d[7], d[8]]) as usize, f & 2 != 0))
}
fn inflate(d: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut v = vec![]; flate2::read::ZlibDecoder::new(d).take(LIMIT as u64).read_to_end(&mut v).ok()?; Some(v)
}
struct Dec { kind: Kind, name: Option<String>, ts: i64 }
impl Default for Dec { fn default() -> Self { Dec { kind: Kind::None, name: None, ts: 0 } } }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 13 { return if b"ZBXD".starts_with(&d[..d.len().min(4)]) { Frame::Need(13) } else { Frame::Reject }; }
        let Some((h, l, z)) = head(d) else { return Frame::Reject };
        // Larger than anything Zabbix sends: not worth holding.
        if l > 128 << 20 { return Frame::Reject; }
        if d.len() < h + l { return Frame::Need(h + l); }
        let body = &d[h..h + l]; let big; let body = if z { big = inflate(body).unwrap_or_default(); &big[..] } else { body };
        if let Ok(s) = std::str::from_utf8(body) {
            let m = members(s);
            if get(&m, "request").is_some() { (self.kind, self.name) = classify(&m); self.ts = cx.ts; }
            else if self.ts != 0 { cx.meta.kv.push((&TIME, Val::D(cx.ts - self.ts))); }
            else if cx.dir == 0 { self.ts = cx.ts; }
        }
        let k = match self.kind { Kind::None => 0, Kind::Checks => 1, Kind::Data => 2, Kind::Beat => 3, Kind::Passive => 4, Kind::Stats => 5, Kind::PData => 6, Kind::PDataP => 7, Kind::PCfg => 8, Kind::PCfgP => 9, Kind::PTask => 10, Kind::PBeat => 11, Kind::Sender => 12, Kind::Front(i) => 20 + i as u32 };
        cx.meta.headers.push((k.to_string().into(), self.name.as_deref().unwrap_or("\0").into()));
        Frame::Pdu(h + l)
    }
}
fn kind_of(k: u8) -> Kind { match k { 1 => Kind::Checks, 2 => Kind::Data, 3 => Kind::Beat, 4 => Kind::Passive, 5 => Kind::Stats, 6 => Kind::PData, 7 => Kind::PDataP, 8 => Kind::PCfg, 9 => Kind::PCfgP, 10 => Kind::PTask, 11 => Kind::PBeat, 12 => Kind::Sender, 20.. => Kind::Front(k - 20), _ => Kind::None } }
fn zabbix<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let top = cx.layer(&ZBX, b, b.len());
    let Some((h, l, z)) = head(b.d) else { return Err(Short) };
    let (kind, name) = cx.pdu.and_then(|p| p.meta.as_ref()).and_then(|m| m.headers.first()).map_or((Kind::None, None), |h| (kind_of(h.0.parse().unwrap_or(0)), (&*h.1 != "\0").then(|| h.1.to_string())));
    cx.str(&HDR, b, 0, 4)?;
    let f = b.u8(4)?; let n = cx.be(&FLAGS, b, 4, 1).map(|_| ())?; let _ = n;
    cx.open(); cx.bits(&F_R, b, 4, 1, 0xf8)?; cx.flags(b, 4, 1, &[(&F_L, 4), (&F_C, 2), (&F_Z, 1)])?; cx.close();
    if h == 21 { cx.le(&LLEN, b, 5, 8)?; cx.le(if z { &LULEN } else { &LRES }, b, 13, 8)?; } else { cx.le(&LEN, b, 5, 4)?; cx.le(if z { &ULEN } else { &RES }, b, 9, 4)?; }
    b.bytes(h, l)?;
    let mut d = b.sub(h, l);
    if z { match inflate(d.d) { Some(v) => d = cx.source_vec("Uncompressed data", &v), None => { cx.expert(Sev::Error, "Malformed", "Decompression failed"); } } }
    let s = cx.utf8(d.d); let m = members(s);
    let (sp, dp) = (cx.sport.unwrap_or(0), cx.dport.unwrap_or(0));
    let req = get(&m, "request").is_some(); let resp = text(&m, "response");
    let status = match resp { Some("success") => " (success)", Some(_) => " (failed)", None => "" };
    let who = name.as_deref().unwrap_or("<unknown>");
    let mut fl: Vec<&'static Field> = vec![];
    let mut isreq = req;
    let mut named: Option<&'static Field> = None;
    let text_ = match kind {
        Kind::Checks => { fl.extend([&AGENT, &A_CFG]); named = Some(&A_NAME); if req { format!("Agent request for active checks for \"{who}\"") } else if get(&m, "redirect").is_some() { fl.push(&A_RED); format!("Agent redirection for \"{who}\"") } else { format!("Server/proxy response for active checks for \"{who}\"{status}") } }
        Kind::Data => { fl.extend([&AGENT, &A_DATA]); named = Some(&A_NAME); if req { format!("Agent data from \"{who}\"") } else { format!("Server/proxy response for agent data for \"{who}\"{status}") } }
        Kind::Beat => { fl.extend([&AGENT, &A_HB]); named = Some(&A_NAME); if req { format!("Agent heartbeat from \"{who}\"") } else { "Protocol response".into() } }
        Kind::Passive => { fl.extend([&AGENT, &A_PAS]); if req { "Server/proxy request for passive agent checks".into() } else { "Agent response for passive checks".into() } }
        Kind::Stats => { fl.push(&STATS); format!("Server/proxy internal metrics {}", if req { "request" } else { "response" }) }
        Kind::PData => { fl.extend([&PROXY, &P_DATA]); named = Some(&P_NAME); if req { format!("Proxy data from \"{who}\"") } else { format!("Server response for active proxy data for \"{who}\"{status}") } }
        Kind::PDataP => { fl.extend([&PROXY, &P_DATA]); if req { "Proxy data request to passive proxy".into() } else if resp.is_some() { format!("Server response for passive proxy data{status}") } else { "Passive proxy data response".into() } }
        Kind::PCfg => { fl.extend([&PROXY, &P_CFG]); named = Some(&P_NAME); if req { format!("Request proxy config for \"{who}\"") } else if resp.is_some() { format!("Response for active proxy config request for \"{who}\"{status}") } else { format!("Server response for proxy config for \"{who}\"") } }
        Kind::PCfgP => { fl.extend([&PROXY, &P_CFG]); if req { "Proxy config request to passive proxy".into() } else if resp.is_some() { format!("Proxy response for passive proxy config{status}") } else if get(&m, "session").is_some() || get(&m, "version").is_some() { "Passive proxy response for config push".into() } else { "Passive proxy config".into() } }
        Kind::PTask => { fl.extend([&PROXY, &P_TASK]); if req { "Proxy tasks request to passive proxy".into() } else if resp.is_some() { format!("Server response for passive proxy tasks{status}") } else { "Passive proxy response for tasks request".into() } }
        Kind::PBeat => { fl.extend([&PROXY, &P_HB]); named = Some(&P_NAME); if req { format!("Proxy heartbeat from \"{}\"", name.as_deref().unwrap_or("(null)")) } else { format!("Server response for active proxy heartbeat for \"{who}\"{status}") } }
        Kind::Sender => { fl.push(&SENDER); named = Some(&S_NAME); if req { format!("Sender data from \"{who}\"") } else { format!("Server/proxy response for sender data for \"{who}\"{status}") } }
        Kind::Front(i) => { let f = FRONTS[(i as usize).min(FRONTS.len() - 1)]; fl.extend([&FRONT, f.2]); format!("{} {}", f.1, if req { "request" } else { "response" }) }
        // Plain item keys and values, told apart by the agent's port.
        _ if !req && resp.is_none() && (dp == 10050 || sp == 10050) => { fl.extend([&AGENT, &A_PAS]); isreq = dp == 10050; if isreq { "Server/proxy request for passive agent checks".into() } else { "Agent response for passive checks".into() } }
        _ => { isreq = req || matches!(dp, 10050 | 10051); format!("Protocol {}", if isreq { "request" } else { "response" }) }
    };
    let plain = text_.starts_with("Protocol ");
    label!(cx, top, "Zabbix {text_}, Len={l}");
    info!(cx, "Zabbix {text_}{}, Len={l} ({sp} \u{2192} {dp})", if plain { format!(", Flags=0x{f:02x}") } else { String::new() });
    for f in fl { cx.gen(f, Value::B(true)); }
    match resp { Some("success") => { cx.gen(&OKAY, Value::B(true)); } Some(_) => { cx.gen(&FAILED, Value::B(true)); } None => {} }
    if let (Some(f), Some(n)) = (named, &name) { let x = cx.add_str(f, d, 0, 0, n); if !req { cx.flag(x, GENERATED); append!(cx, x, " (from the request)"); } }
    if kind == Kind::Checks && get(&m, "commands").is_some() { cx.gen(&A_CMD, Value::B(true)); }
    if matches!(kind, Kind::PCfg | Kind::PCfgP) && !req && resp.is_none() {
        if get(&m, "full_sync").is_some_and(|v| v == "1") { cx.gen(&P_FULL, Value::B(true)); }
        else if let Some(v) = get(&m, "data") { cx.gen(if members(v).is_empty() && v.starts_with('{') { &P_NOC } else { &P_INC }, Value::B(true)); }
    }
    let num = |k: &str| get(&m, k).and_then(|v| v.trim_matches('"').parse::<i64>().ok());
    for (f, k) in [(&VERSION, "version"), (&SESSION, "session"), (&A_META, "host_metadata"), (&A_IF, "interface")] { if let Some(v) = text(&m, k) { cx.add_str(f, d, 0, 0, v); } }
    for (f, k) in [(&A_HBF, "heartbeat_freq"), (&A_VAR, "variant"), (&CREV, "config_revision"), (&HREV, "hostmap_revision")] { if let Some(v) = num(k) { cx.add(f, d, 0, 0, Value::I(v)); } }
    if kind == Kind::Checks {
        match text(&m, "ip").and_then(|v| v.parse().ok()) { Some(std::net::IpAddr::V4(a)) => { cx.add(&A_IP4, d, 0, 0, Value::Ip4(a.octets())); } Some(std::net::IpAddr::V6(a)) => { cx.add(&A_IP6, d, 0, 0, Value::Ip6(a.octets())); } None => {} }
        if let Some(v) = num("port").filter(|v| *v > 0) { cx.add(&A_PORT, d, 0, 0, Value::U(v as u16 as u64)); }
    }
    // An unsupported item answers with a marker, a NUL and the reason.
    let cut = d.d.iter().position(|c| *c == 0).unwrap_or(d.len());
    cx.str(&DATA, d, 0, cut)?;
    if cut + 1 < d.len() { cx.str(&ERROR, d, cut + 1, d.len() - cut - 1)?; }
    cx.gen(if isreq { &REQ } else { &RESP }, Value::B(true));
    if !isreq { cx.add_meta(); }
    Ok(())
}

fn parts_ok(d: &[u8]) -> bool {
    if d.len() < 4 { return false; }
    let (t, l) = (u16::from_be_bytes([d[0], d[1]]) as u64, u16::from_be_bytes([d[2], d[3]]) as usize);
    C_T.lookup(t).is_some() && l >= 4
}
/// High-resolution times count 2^-30 seconds.
fn hr(v: u64) -> i64 { (v >> 30) as i64 * 1_000_000_000 + ((v & 0x3fff_ffff) as i64 * 1_000_000_000 >> 30) }
#[derive(Default)]
struct State<'a> { host: Option<&'a str>, plugin: Option<&'a str>, pinst: Option<&'a str>, ty: Option<&'a str>, tinst: Option<&'a str>, time: i64, every: i64, sev: u64 }
fn collectd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&COLLECTD, b, b.len());
    info!(cx, "Host=");
    let mut st = State::default(); let mut plugins: Vec<&str> = vec![];
    let (mut vals, mut msgs, mut unk, mut o) = (0, 0, 0, 0); let mut err = false; let mut host = None;
    while o < b.len() {
        let (Ok(t), Ok(l)) = (b.be16(o), b.be16(o + 2)) else { cx.expert(Sev::Warn, "Malformed", "Garbage at end of packet"); break };
        let l = l as usize;
        if l < 4 || o + l > b.len() { cx.expert(Sev::Warn, "Malformed", "Invalid length"); err = true; break; }
        let p = b.sub(o, l); let d = cx.depth;
        let n = text!(cx, p, 0, l, "collectd {} segment", C_T.lookup(t as u64).unwrap_or("UNKNOWN")); cx.open();
        cx.be(&C_T, p, 0, 2)?; cx.be(&C_L, p, 2, 2)?;
        if part(cx, p, t, &mut st, n).is_err() { cx.expert(Sev::Warn, "Malformed", "Invalid length"); }
        cx.depth = d;
        match t { 0 => host = host.or(st.host), 2 => if let Some(p) = st.plugin { if !plugins.contains(&p) { plugins.push(p); } }, 6 => vals += 1, 0x100 => msgs += 1, _ if C_T.lookup(t as u64).is_none() => unk += 1, _ => {} }
        o += l;
    }
    let _ = err; let np = plugins.len();
    info_add!(cx, "{}, {vals:2} value{} for {np} plugin{} {msgs} message{}", host.unwrap_or("(null)"), if vals == 1 { " " } else { "s" }, if np == 1 { ", " } else { "s," }, if msgs == 1 { ", " } else { "s" });
    if unk > 0 { info_add!(cx, ", {unk} unknown"); }
    Ok(())
}
fn part<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u16, st: &mut State<'a>, n: N) -> R {
    let l = b.len() - 4;
    match t {
        0 | 2..=5 | 0x100 => {
            let f: &'static Field = match t { 0 => &C_HOST, 2 => &C_PL, 3 => &C_PLI, 4 => &C_TY, 5 => &C_TYI, _ => &C_MSG };
            let s = b.bytes(4, l)?; let s = cx.utf8(&s[..s.iter().position(|c| *c == 0).unwrap_or(l)]); cx.add(f, b, 4, l, Value::S(s)); append!(cx, n, ": \"{s}\"");
            let v = Some(s);
            match t { 0 => st.host = v, 2 => st.plugin = v, 3 => st.pinst = v, 4 => st.ty = v, 5 => st.tinst = v, _ => assembled(cx, st, Some(s)) }
        }
        1 | 7 | 8 | 9 => {
            let v = b.be64(4)?; let v = if t > 7 { hr(v) } else { (v as i64).wrapping_mul(1_000_000_000) };
            if matches!(t, 1 | 8) { st.time = v; cx.add(&C_TIME, b, 4, 8, Value::T(v)); } else { st.every = v; cx.add(&C_INT, b, 4, 8, Value::D(v)); }
        }
        6 => {
            let c = cx.be(&C_N, b, 4, 2)? as usize; let c = if l < 2 + c * 9 { (l - 2) / 9 } else { c };
            let s = if c == 1 { "" } else { "s" }; append!(cx, n, ": {c} value{s}"); text!(cx, b, 6, c * 9, "{c} value{s}"); cx.open();
            for i in 0..c {
                let o = 6 + c + i * 8; let t = b.u8(6 + i)?;
                let (f, v, name): (&'static Field, _, _) = match t { 0 => (&V_C, Value::U(b.be64(o)?), "Counter"), 1 => (&V_G, Value::F(f64::from_bits(b.le64(o)?)), "Gauge"), 2 => (&V_D, Value::I(b.be64(o)? as i64), "Derive"), 3 => (&V_A, Value::U(b.be64(o)?), "Absolute"), _ => (&V_U, Value::U(b.be64(o)?), "Unknown") };
                text!(cx, b, o, 8, "{name}"); cx.open(); cx.be(&V_T, b, 6 + i, 1)?; cx.add(f, b, o, 8, v); cx.close();
            }
            cx.close(); assembled(cx, st, None);
        }
        0x101 => { st.sev = cx.be(&C_SEV, b, 4, 8)?; append!(cx, n, ": {} ({})", C_SEV.lookup(st.sev).unwrap_or("UNKNOWN"), st.sev); }
        0x200 => { append!(cx, n, ": HMAC-SHA-256"); let x = cx.nodes.len(); cx.bytes(&C_SIG, b, 4, 32)?; if cx.full() { append!(cx, x, " [unverified]"); } cx.gen(&C_SIGS, Value::U(2)); cx.str(&C_USER, b, 36, l.checked_sub(32).ok_or(Short)?)?; }
        0x210 => { append!(cx, n, ": AES-256"); let u = cx.be(&C_UL, b, 4, 2)? as usize; cx.str(&C_USER, b, 6, u)?; cx.bytes(&C_IV, b, 6 + u, 16)?; cx.bytes(&C_ENC, b, 22 + u, l.checked_sub(18 + u).ok_or(Short)?)?; }
        _ => { append!(cx, n, ": {} bytes", l + 4); cx.expert(Sev::Note, "Undecoded", "Unknown part type. Cannot decode data."); cx.bytes(&C_D, b, 4, l)?; }
    }
    Ok(())
}
fn assembled<'a>(cx: &mut Cx<'a>, st: &State<'a>, msg: Option<&'a str>) {
    if !cx.full() && cx.mode == Mode::Columns { return; }
    let z = Buf::new(&[]); text!(cx, z, 0, 0, "[Assembled {}]", if msg.is_some() { "notification" } else { "metric" }); cx.open();
    cx.gen(&C_HOST, Value::S(st.host.unwrap_or("(null)")));
    if msg.is_none() { for (f, v) in [(&C_PL, st.plugin), (&C_PLI, st.pinst), (&C_TY, st.ty), (&C_TYI, st.tinst)] { if let Some(v) = v { cx.gen(f, Value::S(v)); } } }
    cx.gen(&C_TIME, Value::T(st.time));
    match msg { Some(m) => { cx.gen(&C_SEV, Value::U(st.sev)); cx.gen(&C_MSG, Value::S(m)); } None => { cx.gen(&C_INT, Value::D(st.every)); } }
    cx.close();
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn json_members() {
        let m = members(r#"{"request":"sender data", "data":[{"host":"h\"1","k":[1,{"a":2}]}],"n":3}"#);
        assert_eq!(m.len(), 3); assert_eq!(get(&m, "n"), Some("3")); assert_eq!(first_host(&m), Some("h\\\"1"));
        for s in ["", "{", "{\"a", "{\"a\":", "{\"a\\", "[1]", "{\"a\":\"\\"] { members(s); }
    }
    #[test] fn time_hr() { assert_eq!(hr(3 << 29), 1_500_000_000); }
}
