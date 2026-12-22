//! Statistics over a set of packets. Everything here is parallel and takes a packet list, so any filter applies.
use crate::dissect::*;
use crate::field::*;
use crate::session::Tables;
use crate::stream::an;
use hashbrown::HashMap;
use std::collections::BTreeMap;

fn field(n: &str) -> Vec<&'static Field> { REG.fields.get(n).cloned().unwrap_or_default() }

#[derive(Clone, Debug, Default)]
pub struct Hier { pub name: String, pub label: String, pub depth: usize, pub pkts: u64, pub bytes: u64, pub end_pkts: u64, pub end_bytes: u64 }
/// Protocol hierarchy, depth-first with the busiest protocols first.
pub fn hierarchy(t: &Tables, ids: &[u32]) -> Vec<Hier> {
    type M = HashMap<Vec<&'static str>, (u64, u64)>;
    let parts = t.scan(ids, Mode::Filter, Some(&[]), false, M::new, |m: &mut M, cx| {
        let k: Vec<&'static str> = cx.layers.iter().map(|l| l.name).filter(|n| !n.starts_with('_')).collect();
        let e = m.entry(k).or_default(); e.0 += 1; e.1 += t.lens(cx.pkt).1 as u64;
    });
    let mut tot: BTreeMap<Vec<&'static str>, Hier> = BTreeMap::new();
    for (k, (p, b)) in parts.into_iter().flatten() {
        for d in 1..=k.len() {
            let h = tot.entry(k[..d].to_vec()).or_insert_with(|| Hier { name: k[d - 1].into(), label: field(k[d - 1]).first().map_or(k[d - 1], |f| f.label).into(), depth: d - 1, ..Default::default() });
            h.pkts += p; h.bytes += b;
            if d == k.len() { h.end_pkts += p; h.end_bytes += b; }
        }
    }
    fn walk(tot: &BTreeMap<Vec<&'static str>, Hier>, pre: &[&'static str], out: &mut Vec<Hier>) {
        let mut kids: Vec<_> = tot.iter().filter(|(k, _)| k.len() == pre.len() + 1 && k.starts_with(pre)).collect();
        kids.sort_by_key(|(_, h)| std::cmp::Reverse(h.pkts));
        for (k, h) in kids { out.push(h.clone()); walk(tot, k, out); }
    }
    let mut out = vec![]; walk(&tot, &[], &mut out); out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level { Eth, Ip4, Ip6, Tcp, Udp, Sctp }
impl Level {
    pub const ALL: [Level; 6] = [Level::Eth, Level::Ip4, Level::Ip6, Level::Tcp, Level::Udp, Level::Sctp];
    pub fn name(self) -> &'static str { match self { Level::Eth => "Ethernet", Level::Ip4 => "IPv4", Level::Ip6 => "IPv6", Level::Tcp => "TCP", Level::Udp => "UDP", Level::Sctp => "SCTP" } }
    pub fn parse(s: &str) -> Option<Level> { Some(match s { "eth" => Level::Eth, "ip" => Level::Ip4, "ipv6" => Level::Ip6, "tcp" => Level::Tcp, "udp" => Level::Udp, "sctp" => Level::Sctp, _ => return None }) }
}
#[derive(Clone, Debug)]
pub struct Conv { pub a: Addr, pub b: Addr, pub pa: u16, pub pb: u16, pub pkts: [u64; 2], pub bytes: [u64; 2], pub start: i64, pub end: i64, pub stream: Option<u32>, pub app: &'static str }
impl Conv {
    pub fn total_bytes(&self) -> u64 { self.bytes[0] + self.bytes[1] }
    pub fn total_pkts(&self) -> u64 { self.pkts[0] + self.pkts[1] }
    pub fn duration(&self) -> f64 { (self.end - self.start) as f64 / 1e9 }
    pub fn filter(&self, l: Level) -> String {
        match l {
            Level::Eth => format!("eth.addr == {} && eth.addr == {}", self.a, self.b), Level::Ip4 => format!("ip.addr == {} && ip.addr == {}", self.a, self.b), Level::Ip6 => format!("ipv6.addr == {} && ipv6.addr == {}", self.a, self.b),
            Level::Tcp | Level::Udp | Level::Sctp => { let p = match l { Level::Tcp => "tcp", Level::Udp => "udp", _ => "sctp" };
                if let Some(s) = self.stream.filter(|_| l != Level::Sctp) { return format!("{p}.stream == {s}"); }
                let i = if matches!(self.a, Addr::V6(_)) { "ipv6" } else { "ip" };
                format!("{i}.addr == {} && {p}.port == {} && {i}.addr == {} && {p}.port == {}", self.a, self.pa, self.b, self.pb) }
        }
    }
}
/// Conversations at one layer. `all` means `ids` is the whole capture, which is answered from the stream table.
pub fn conversations(t: &Tables, ids: &[u32], l: Level) -> Vec<Conv> {
    if matches!(l, Level::Tcp | Level::Udp | Level::Sctp) {
        let kind = match l { Level::Tcp => Kind::Tcp, Level::Udp => Kind::Udp, _ => Kind::Sctp };
        let mk = |s: &crate::stream::Stream| Conv { a: s.a.0, b: s.b.0, pa: s.a.1, pb: s.b.1, pkts: s.packets, bytes: s.bytes, start: s.first, end: s.last, stream: Some(s.num), app: s.app_name() };
        if ids.len() == t.pkts.len() { return t.streams.iter().filter(|s| s.kind == kind).map(mk).collect(); }
        let mut m: BTreeMap<u32, Conv> = BTreeMap::new();
        for &i in ids { for n in 0..2 {
            let Some(id) = t.stream_id(i, n) else { continue };
            let s = &t.streams[id as usize];
            if s.kind != kind { continue; }
            let p = &t.pkts[i as usize];
            let c = m.entry(id).or_insert_with(|| Conv { pkts: [0; 2], bytes: [0; 2], start: p.ts, end: p.ts, ..mk(s) });
            // Direction needs the address; TCP has it recorded, UDP is looked up on demand.
            let d = s.an_for(i).map(|a| a.dir).unwrap_or_else(|| t.with(i, Mode::Index, |cx| cx.flows[n].map_or(0, |f| s.dir_of(f.src, f.sport)))) as usize;
            c.pkts[d] += 1; c.bytes[d] += p.len as u64; c.start = c.start.min(p.ts); c.end = c.end.max(p.ts);
        } }
        return m.into_values().collect();
    }
    let (s, d) = match l { Level::Eth => ("eth.src", "eth.dst"), Level::Ip4 => ("ip.src", "ip.dst"), _ => ("ipv6.src", "ipv6.dst") };
    let (s, d) = (field(s)[0], field(d)[0]);
    let want = [s, d];
    type M = HashMap<(Addr, Addr), Conv>;
    let addr = |n: Option<&Node>| match n.map(|n| n.val) { Some(Value::Mac(m)) => Addr::Mac(m), Some(Value::Ip4(a)) => Addr::V4(a), Some(Value::Ip6(a)) => Addr::V6(a), _ => Addr::None };
    let parts = t.scan(ids, Mode::Filter, Some(&want), true, M::new, |m: &mut M, cx| {
        let (a, b) = (addr(cx.node(s)), addr(cx.node(d)));
        if a == Addr::None { return; }
        let p = &t.pkts[cx.pkt as usize];
        let (k, dir) = if a <= b { ((a, b), 0) } else { ((b, a), 1) };
        let c = m.entry(k).or_insert_with(|| Conv { a: k.0, b: k.1, pa: 0, pb: 0, pkts: [0; 2], bytes: [0; 2], start: p.ts, end: p.ts, stream: None, app: "" });
        c.pkts[dir] += 1; c.bytes[dir] += p.len as u64; c.start = c.start.min(p.ts); c.end = c.end.max(p.ts);
    });
    let mut m = M::new();
    for (k, c) in parts.into_iter().flatten() {
        match m.entry(k) {
            hashbrown::hash_map::Entry::Vacant(e) => { e.insert(c); }
            hashbrown::hash_map::Entry::Occupied(mut e) => { let x = e.get_mut(); for i in 0..2 { x.pkts[i] += c.pkts[i]; x.bytes[i] += c.bytes[i]; } x.start = x.start.min(c.start); x.end = x.end.max(c.end); }
        }
    }
    let mut v: Vec<Conv> = m.into_values().collect();
    v.sort_by_key(|c| (c.start, c.a, c.b)); v
}

#[derive(Clone, Debug)]
pub struct Endpoint { pub addr: Addr, pub port: u16, pub tx_pkts: u64, pub tx_bytes: u64, pub rx_pkts: u64, pub rx_bytes: u64 }
pub fn endpoints(convs: &[Conv]) -> Vec<Endpoint> {
    let mut m: HashMap<(Addr, u16), Endpoint> = HashMap::new();
    for c in convs { for (d, a, p) in [(0, c.a, c.pa), (1, c.b, c.pb)] {
        let e = m.entry((a, p)).or_insert(Endpoint { addr: a, port: p, tx_pkts: 0, tx_bytes: 0, rx_pkts: 0, rx_bytes: 0 });
        e.tx_pkts += c.pkts[d]; e.tx_bytes += c.bytes[d]; e.rx_pkts += c.pkts[1 - d]; e.rx_bytes += c.bytes[1 - d];
    } }
    let mut v: Vec<Endpoint> = m.into_values().collect();
    v.sort_by_key(|e| (std::cmp::Reverse(e.tx_bytes + e.rx_bytes), e.addr, e.port)); v
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Agg { Packets, Bytes, Bits, Sum, Avg, Min, Max, Count }
/// Values per `interval` ns from the first packet of the capture. Field aggregates need `f`.
pub fn io_graph(t: &Tables, ids: &[u32], interval: i64, agg: Agg, f: Option<&str>) -> Vec<f64> {
    let t0 = t.first_ts();
    let interval = interval.max(1000);
    let slot = |ts: i64| ((ts - t0).max(0) / interval) as usize;
    let n = ids.iter().map(|i| slot(t.pkts[*i as usize].ts)).max().map_or(0, |m| m + 1).min(5_000_000);
    let mut v = vec![0.0; n];
    if matches!(agg, Agg::Packets | Agg::Bytes | Agg::Bits) || f.is_none() {
        for &i in ids { let p = &t.pkts[i as usize]; if let Some(x) = v.get_mut(slot(p.ts)) { *x += match agg { Agg::Bytes => p.len as f64, Agg::Bits => p.len as f64 * 8.0, _ => 1.0 }; } }
        return v;
    }
    let fs = field(f.unwrap());
    let mut cnt = vec![0u32; n];
    for (i, x) in t.scan(ids, Mode::Filter, Some(&fs), false, Vec::new, |o: &mut Vec<(u32, f64)>, cx| for n in &cx.nodes { o.push((cx.pkt, n.val.as_f64().unwrap_or(1.0))); }).into_iter().flatten() {
        let s = slot(t.pkts[i as usize].ts); if s >= n { continue; }
        v[s] = match agg { Agg::Min if cnt[s] > 0 => v[s].min(x), Agg::Max if cnt[s] > 0 => v[s].max(x), Agg::Min | Agg::Max => x, Agg::Count => v[s] + 1.0, _ => v[s] + x };
        cnt[s] += 1;
    }
    if agg == Agg::Avg { for (x, c) in v.iter_mut().zip(&cnt) { if *c > 0 { *x /= *c as f64; } } }
    v
}

#[derive(Clone, Debug, Default)]
pub struct FieldStat { pub value: String, pub count: u64, pub filter: String }
#[derive(Clone, Debug, Default)]
pub struct Numeric { pub n: u64, pub min: f64, pub max: f64, pub avg: f64, pub p50: f64, pub p95: f64, pub p99: f64 }
/// Distribution of any field's values, most frequent first, with percentiles for numeric fields.
pub fn top_values(t: &Tables, ids: &[u32], name: &str) -> (Vec<FieldStat>, Option<Numeric>) {
    let fs = field(name);
    type A = (HashMap<String, (u64, String)>, Vec<f64>);
    let parts = t.scan(ids, Mode::Filter, Some(&fs), false, A::default, |a: &mut A, cx| for n in &cx.nodes {
        let k = n.val.pretty(n.field);
        match a.0.get_mut(&k) { Some(e) => e.0 += 1, None => { a.0.insert(k, (1, crate::filter::for_node(n, None).unwrap_or_default())); } }
        if let Some(x) = n.val.as_f64() { a.1.push(x); }
    });
    let (mut m, mut nums) = A::default();
    for (h, v) in parts { for (k, (c, f)) in h { m.entry(k).or_insert((0, f)).0 += c; } nums.extend(v); }
    let mut v: Vec<FieldStat> = m.into_iter().map(|(value, (count, filter))| FieldStat { value, count, filter }).collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    nums.sort_by(f64::total_cmp);
    let q = |p: f64| nums[((nums.len() - 1) as f64 * p) as usize];
    let num = (!nums.is_empty()).then(|| Numeric { n: nums.len() as u64, min: nums[0], max: nums[nums.len() - 1], avg: nums.iter().sum::<f64>() / nums.len() as f64, p50: q(0.5), p95: q(0.95), p99: q(0.99) });
    (v, num)
}

/// Service response times: one row per operation of each request/response protocol.
#[derive(Clone, Debug)]
pub struct Srt { pub proto: &'static str, pub op: String, pub s: Numeric }
const SRT: [(&str, &str); 9] = [("http.time", "http.response.code"), ("http2.time", ""), ("dns.time", "dns.flags.rcode"), ("smb2.time", "smb2.cmd"), ("smb.time", "smb.cmd"), ("rpc.time", "rpc.procedure"), ("dcerpc.time", "dcerpc.opnum"), ("ldap.time", ""), ("diameter.resp_time", "diameter.cmd.code")];
pub fn response_times(t: &Tables, ids: &[u32]) -> Vec<Srt> {
    let defs: Vec<_> = SRT.iter().filter_map(|(a, b)| Some((*field(a).first()?, field(b).first().copied()))).collect();
    let want: Vec<&'static Field> = defs.iter().flat_map(|d| std::iter::once(d.0).chain(d.1)).collect();
    let mut m: BTreeMap<(&'static str, String), Vec<f64>> = BTreeMap::new();
    for (k, x) in t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<((&'static str, String), f64)>, cx| for (f, op) in &defs {
        for n in cx.nodes.iter().filter(|n| std::ptr::eq(n.field, *f)) { if let Some(x) = n.val.as_f64() { o.push(((f.name.split('.').next().unwrap(), op.and_then(|o| cx.node(o)).map_or("All".into(), |n| n.val.pretty(n.field))), x)); } }
    }).into_iter().flatten() { m.entry(k).or_default().push(x); }
    m.into_iter().map(|((proto, op), mut v)| { v.sort_by(f64::total_cmp); let q = |p: f64| v[((v.len() - 1) as f64 * p) as usize];
        Srt { proto, op, s: Numeric { n: v.len() as u64, min: v[0], max: v[v.len() - 1], avg: v.iter().sum::<f64>() / v.len() as f64, p50: q(0.5), p95: q(0.95), p99: q(0.99) } } }).collect()
}

#[derive(Clone, Debug)]
pub struct ExpertGroup { pub sev: Sev, pub group: &'static str, pub proto: &'static str, pub msg: String, pub pkts: Vec<u32> }
pub fn experts(t: &Tables, ids: &[u32]) -> Vec<ExpertGroup> {
    let mut m: BTreeMap<(std::cmp::Reverse<Sev>, &'static str, &'static str, String), Vec<u32>> = BTreeMap::new();
    for (i, s, g, p, msg) in t.scan(ids, Mode::Filter, Some(&[]), false, Vec::new, |o: &mut Vec<_>, cx| for e in &cx.experts { o.push((cx.pkt, e.sev, e.group, e.proto, e.msg.clone())); }).into_iter().flatten() {
        m.entry((std::cmp::Reverse(s), g, p, msg)).or_default().push(i);
    }
    m.into_iter().map(|((s, group, proto, msg), pkts)| ExpertGroup { sev: s.0, group, proto, msg, pkts }).collect()
}

pub fn packet_lengths(t: &Tables, ids: &[u32]) -> Vec<(String, u64, u64)> {
    let edges = [0u32, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120, u32::MAX];
    let mut v = vec![(0u64, 0u64); 10];
    for &i in ids { let l = t.pkts[i as usize].len; let k = edges.partition_point(|e| *e <= l).clamp(1, 10) - 1; v[k].0 += 1; v[k].1 += l as u64; }
    v.into_iter().enumerate().map(|(k, (c, b))| (if k == 9 { "5120+".into() } else { format!("{}-{}", edges[k], edges[k + 1] - 1) }, c, b)).collect()
}

/// Data behind the TCP stream graphs for one direction.
#[derive(Default, Clone, Debug)]
pub struct TcpGraph { /** (seconds, relative seq, len, is retransmission) */ pub segs: Vec<(f64, f64, f64, bool)>, pub acks: Vec<(f64, f64)>, pub rtt: Vec<(f64, f64)>, pub window: Vec<(f64, f64)>, pub in_flight: Vec<(f64, f64)>, pub throughput: Vec<(f64, f64)> }
pub fn tcp_graph(t: &Tables, stream: u32, dir: u8) -> Option<TcpGraph> {
    let s = t.streams.iter().find(|s| s.kind == Kind::Tcp && s.num == stream)?;
    let mut g = TcpGraph::default();
    let mut buckets: BTreeMap<i64, f64> = BTreeMap::new();
    let bucket = ((s.last - s.first) / 200).max(1_000_000);
    for (i, a) in s.pkts.iter().zip(&s.an) {
        let x = (t.pkts[*i as usize].ts - s.first) as f64 / 1e9;
        let Some(f) = t.with(*i, Mode::Index, |cx| cx.flows.iter().flatten().filter(|f| f.kind == Kind::Tcp).last().copied()) else { continue };
        if a.dir == dir {
            if f.wire_len > 0 { g.segs.push((x, f.seq.wrapping_sub(s.isn(dir).unwrap_or(0)) as f64, f.wire_len as f64, a.flags & (an::RETRANS | an::OOO) != 0)); *buckets.entry((t.pkts[*i as usize].ts - s.first) / bucket).or_default() += f.wire_len as f64; }
            if a.in_flight > 0 { g.in_flight.push((x, a.in_flight as f64)); }
        } else {
            if f.flags & 16 != 0 { g.acks.push((x, f.ack.wrapping_sub(s.isn(dir).unwrap_or(0)) as f64)); g.window.push((x, a.win as f64)); }
            if a.ack_rtt > 0 { g.rtt.push((x, a.ack_rtt as f64 / 1e6)); }
        }
    }
    g.throughput = buckets.into_iter().map(|(k, b)| (k as f64 * bucket as f64 / 1e9, b * 8.0 / (bucket as f64 / 1e9))).collect();
    Some(g)
}

#[derive(Clone, Debug)]
pub struct FlowEntry { pub pkt: u32, pub t: f64, pub from: usize, pub to: usize, pub ports: (u16, u16), pub proto: &'static str, pub info: String }
/// Message sequence chart: nodes in order of appearance plus arrows between them.
pub fn flow_graph(t: &Tables, ids: &[u32]) -> (Vec<Addr>, Vec<FlowEntry>) {
    let (mut nodes, mut out) = (vec![], vec![]);
    let mut idx = |a: Addr| nodes.iter().position(|x| *x == a).unwrap_or_else(|| { nodes.push(a); nodes.len() - 1 });
    for (i, s, d, sp, dp, proto, info) in t.scan(ids, Mode::Columns, None, false, Vec::new, |o: &mut Vec<_>, cx| o.push((cx.pkt, cx.src, cx.dst, cx.sport.unwrap_or(0), cx.dport.unwrap_or(0), cx.protocol, cx.info.clone()))).into_iter().flatten() {
        if s == Addr::None { continue; }
        out.push(FlowEntry { pkt: i, t: (t.pkts[i as usize].ts - t.first_ts()) as f64 / 1e9, from: idx(s), to: idx(d), ports: (sp, dp), proto, info });
    }
    (nodes, out)
}

#[derive(Clone, Debug)]
pub struct RtpStream { pub src: Addr, pub sport: u16, pub dst: Addr, pub dport: u16, pub ssrc: u32, pub payload: String, pub pkts: u64, pub lost: i64, pub max_delta: f64, pub mean_jitter: f64, pub max_jitter: f64, pub start: i64, pub end: i64, pub ids: Vec<u32> }
pub fn rtp_streams(t: &Tables, ids: &[u32]) -> Vec<RtpStream> {
    let f = |n: &str| field(n).first().copied();
    let (Some(ssrc), Some(seq), Some(ts), Some(pt)) = (f("rtp.ssrc"), f("rtp.seq"), f("rtp.timestamp"), f("rtp.p_type")) else { return vec![] };
    let want = [ssrc, seq, ts, pt];
    type Rec = (u32, (Addr, u16, Addr, u16, u32), u16, u32, u64, String);
    let recs: Vec<Rec> = t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<Rec>, cx| {
        let g = |f| cx.node(f).and_then(|n| n.val.as_u64());
        if let (Some(a), Some(b), Some(c), Some(d)) = (g(ssrc), g(seq), g(ts), g(pt)) { o.push((cx.pkt, (cx.src, cx.sport.unwrap_or(0), cx.dst, cx.dport.unwrap_or(0), a as u32), b as u16, c as u32, d, pt.lookup(d).unwrap_or("dynamic").into())); }
    }).concat();
    struct St { r: RtpStream, last_seq: u16, last_ts: u32, last_t: i64, jit: f64, sum: f64, first: u16, cycles: i64, rate: f64 }
    let mut m: HashMap<(Addr, u16, Addr, u16, u32), St> = HashMap::new();
    let mut order = vec![];
    for (i, k, sq, tsv, ptv, name) in recs {
        let now = t.pkts[i as usize].ts;
        let e = m.entry(k).or_insert_with(|| { order.push(k); St { r: RtpStream { src: k.0, sport: k.1, dst: k.2, dport: k.3, ssrc: k.4, payload: name, pkts: 0, lost: 0, max_delta: 0.0, mean_jitter: 0.0, max_jitter: 0.0, start: now, end: now, ids: vec![] }, last_seq: sq, last_ts: tsv, last_t: now, jit: 0.0, sum: 0.0, first: sq, cycles: 0, rate: match ptv { 0..=9 | 12 | 13 | 15 | 18 => 8000.0, 10 | 11 => 44100.0, 14 | 25..=34 => 90000.0, _ => 48000.0 } } });
        if e.r.pkts > 0 {
            let delta = (now - e.last_t) as f64 / 1e6;
            e.r.max_delta = e.r.max_delta.max(delta);
            let d = (delta - (tsv.wrapping_sub(e.last_ts) as i32) as f64 / e.rate * 1e3).abs();
            e.jit += (d - e.jit) / 16.0; e.sum += e.jit; e.r.max_jitter = e.r.max_jitter.max(e.jit);
            if sq < e.last_seq && e.last_seq - sq > 0x8000 { e.cycles += 65536; }
        }
        e.last_seq = sq; e.last_ts = tsv; e.last_t = now; e.r.end = now; e.r.pkts += 1; e.r.ids.push(i);
        e.r.lost = (e.cycles + sq as i64 - e.first as i64 + 1 - e.r.pkts as i64).max(0);
        e.r.mean_jitter = e.sum / (e.r.pkts.max(2) - 1) as f64;
    }
    order.into_iter().filter_map(|k| m.remove(&k)).map(|s| s.r).collect()
}

/// SIP calls grouped by Call-ID.
#[derive(Clone, Debug, Default)]
pub struct Call { pub id: String, pub from: String, pub to: String, pub start: i64, pub end: i64, pub state: &'static str, pub pkts: Vec<u32> }
pub fn sip_calls(t: &Tables, ids: &[u32]) -> Vec<Call> {
    let names = ["sip.Call-ID", "sip.From", "sip.To", "sip.Method", "sip.Status-Code", "sip.CSeq.method"];
    let fs: Vec<Option<&'static Field>> = names.iter().map(|n| field(n).first().copied()).collect();
    if fs[0].is_none() { return vec![]; }
    let want: Vec<&'static Field> = fs.iter().flatten().copied().collect();
    let mut out: Vec<Call> = vec![]; let mut ix: HashMap<String, usize> = HashMap::new();
    for (i, v) in t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<(u32, Vec<String>)>, cx| if cx.node(fs[0].unwrap()).is_some() { o.push((cx.pkt, fs.iter().map(|f| f.and_then(|f| cx.node(f)).map(|n| n.val.show(n.field).into_owned()).unwrap_or_default()).collect())); }).into_iter().flatten() {
        let ts = t.pkts[i as usize].ts;
        let k = match ix.get(&v[0]) { Some(k) => *k, None if v[3] == "INVITE" => { out.push(Call { id: v[0].clone(), from: v[1].clone(), to: v[2].clone(), start: ts, end: ts, state: "Call setup", pkts: vec![] }); ix.insert(v[0].clone(), out.len() - 1); out.len() - 1 } None => continue };
        let c = &mut out[k]; c.end = ts; c.pkts.push(i);
        match (v[3].as_str(), v[4].parse::<u32>().unwrap_or(0)) { ("BYE", _) => c.state = "Completed", ("CANCEL", _) => c.state = "Cancelled", (_, 180..=183) if c.state == "Call setup" => c.state = "Ringing", (_, 200..=299) if v[5] == "INVITE" => c.state = "In call", (_, 400..=699) if v[5] == "INVITE" && !matches!(v[4].as_str(), "401" | "407" | "487") => c.state = "Rejected", _ => {} }
    }
    out
}

/// Capture file properties, as (name, value) rows.
pub fn summary(t: &Tables) -> Vec<(String, String)> {
    let i = &t.side.info;
    let mut v: Vec<(String, String)> = vec![];
    let mut p = |k: &str, x: String| if !x.is_empty() { v.push((k.into(), x)) };
    p("File", i.path.clone()); p("Format", i.format.into()); p("Compression", i.compression.into()); p("File size", if i.size > 0 { format!("{} bytes", i.size) } else { String::new() });
    p("Hardware", i.hardware.clone()); p("OS", i.os.clone()); p("Capture application", i.app.clone());
    for c in &i.comments { p("Comment", c.clone()); }
    let n = t.pkts.len();
    p("Packets", n.to_string());
    let (bytes, cap): (u64, u64) = t.pkts.iter().fold((0, 0), |a, m| (a.0 + m.len as u64, a.1 + m.cap as u64));
    p("Data size", format!("{bytes} bytes")); if cap != bytes { p("Captured size", format!("{cap} bytes")); }
    if let (Some(a), Some(b)) = (t.pkts.iter().map(|m| m.ts).min(), t.pkts.iter().map(|m| m.ts).max()) {
        let d = (b - a) as f64 / 1e9;
        p("First packet", fmt_time_utc(a)); p("Last packet", fmt_time_utc(b)); p("Duration", format!("{d:.6} s"));
        if d > 0.0 { p("Average rate", format!("{:.1} packets/s, {:.0} bits/s", n as f64 / d, bytes as f64 * 8.0 / d)); }
        p("Average packet size", format!("{:.1} bytes", bytes as f64 / n as f64));
        p("Strict time order", if t.pkts.windows(2).all(|w| w[0].ts <= w[1].ts) { "yes" } else { "no" }.into());
    }
    for (k, f) in t.side.ifaces.iter().enumerate() {
        p(&format!("Interface {k}"), format!("{}{}, snaplen {}{}{}", if f.name.is_empty() { String::new() } else { format!("{}, ", f.name) }, crate::capture::link_name(f.link), f.snaplen, if f.filter.is_empty() { String::new() } else { format!(", filter \"{}\"", f.filter) }, f.drops.map_or(String::new(), |d| format!(", {d} dropped"))));
    }
    if !t.keys.is_empty() { p("TLS secrets", t.keys.len().to_string()); }
    v
}
