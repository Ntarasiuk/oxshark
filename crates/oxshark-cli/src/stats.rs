//! `-z` reports.
use anyhow::{bail, Context, Result};
use oxshark_core::{follow, stats::*, *};
use std::io::Write;

/// Prints one report. Returns false if oxshark has no native version of it.
pub fn run(s: &Session, ids: &[u32], z: &str, o: &mut impl Write) -> Result<bool> {
    let t = &s.t;
    let p: Vec<&str> = z.split(',').collect();
    // A trailing filter narrows the packets, as in tshark.
    let narrow = |k: usize| -> Result<Vec<u32>> { match p.get(k..).map(|r| r.join(",")).filter(|f| !f.is_empty()) { Some(f) => Ok(filter::compile(&f)?.map_or(ids.to_vec(), |f| f.run(t, ids))), None => Ok(ids.to_vec()) } };
    match (p[0], p.get(1).copied().unwrap_or("")) {
        ("io", "phs") => {
            writeln!(o, "Protocol Hierarchy")?;
            writeln!(o, "{:<44}{:>12}{:>9}{:>16}{:>12}", "", "packets", "%", "bytes", "end pkts")?;
            let h = hierarchy(t, &narrow(2)?); let tot = h.first().map_or(1, |h| h.pkts) as f64;
            for x in h { writeln!(o, "{:<44}{:>12}{:>9.2}{:>16}{:>12}", format!("{}{}", "  ".repeat(x.depth), x.name), x.pkts, x.pkts as f64 * 100.0 / tot, x.bytes, x.end_pkts)?; }
        }
        ("conv" | "endpoints" | "host", l) => {
            let Some(l) = Level::parse(l) else { return Ok(false) };
            let c = conversations(t, &narrow(2)?, l); let pt = |a: Addr, p: u16| if p > 0 { if matches!(a, Addr::V6(_)) { format!("[{a}]:{p}") } else { format!("{a}:{p}") } } else { a.to_string() };
            if p[0] == "conv" {
                let mut c = c; c.sort_by_key(|c| std::cmp::Reverse(c.total_bytes()));
                writeln!(o, "{} Conversations\n{:<44}   {:<44}{:>10}{:>12}{:>10}{:>12}{:>12}{:>14}{:>12}", l.name(), "A", "B", "pkts A→B", "bytes A→B", "pkts B→A", "bytes B→A", "total pkts", "rel start", "duration")?;
                for c in c { writeln!(o, "{:<44} ↔ {:<44}{:>10}{:>12}{:>10}{:>12}{:>12}{:>14.6}{:>12.4}", pt(c.a, c.pa), pt(c.b, c.pb), c.pkts[0], c.bytes[0], c.pkts[1], c.bytes[1], c.total_pkts(), (c.start - t.first_ts()) as f64 / 1e9, c.duration())?; }
            } else {
                writeln!(o, "{} Endpoints\n{:<48}{:>10}{:>14}{:>10}{:>14}{:>10}{:>14}", l.name(), "", "packets", "bytes", "tx pkts", "tx bytes", "rx pkts", "rx bytes")?;
                for e in endpoints(&c) { writeln!(o, "{:<48}{:>10}{:>14}{:>10}{:>14}{:>10}{:>14}", pt(e.addr, e.port), e.tx_pkts + e.rx_pkts, e.tx_bytes + e.rx_bytes, e.tx_pkts, e.tx_bytes, e.rx_pkts, e.rx_bytes)?; }
            }
        }
        ("io", "stat") => {
            let iv: f64 = p.get(2).context("io,stat needs an interval in seconds")?.parse()?;
            let cols: Vec<&str> = if p.len() > 3 { p[3..].to_vec() } else { vec![""] };
            let dur = ids.iter().map(|i| t.pkts[*i as usize].ts).max().unwrap_or(0) - t.first_ts();
            let ns = if iv <= 0.0 { dur + 1 } else { (iv * 1e9) as i64 };
            let mut data = vec![];
            for c in &cols {
                let agg = [("COUNT", Agg::Count), ("SUM", Agg::Sum), ("MIN", Agg::Min), ("MAX", Agg::Max), ("AVG", Agg::Avg)].iter().find_map(|(n, a)| c.strip_prefix(n).map(|r| (*a, r)));
                let (agg, fld, f) = match agg { Some((a, r)) => { let (fl, rest) = r.trim_start_matches('(').split_once(')').context("write AVG(field)filter")?; (Some(a), Some(fl), rest) } None => (None, None, *c) };
                let v = match filter::compile(f)? { Some(f) => f.run(t, ids), None => ids.to_vec() };
                match agg { Some(a) => data.push((c.to_string(), io_graph(t, &v, ns, a, fld), None)), None => data.push((c.to_string(), io_graph(t, &v, ns, Agg::Packets, None), Some(io_graph(t, &v, ns, Agg::Bytes, None)))) }
            }
            write!(o, "{:<24}", "interval")?; for (n, _, b) in &data { if b.is_some() { write!(o, "{:>12}{:>16}", "frames", "bytes")?; } else { write!(o, "{n:>28}")?; } } writeln!(o)?;
            for k in 0..data.iter().map(|d| d.1.len()).max().unwrap_or(0) {
                write!(o, "{:<24}", format!("{:.3} <> {:.3}", k as f64 * ns as f64 / 1e9, (k + 1) as f64 * ns as f64 / 1e9))?;
                for (_, v, b) in &data { let g = |v: &Vec<f64>| v.get(k).copied().unwrap_or(0.0); match b { Some(b) => write!(o, "{:>12}{:>16}", g(v), g(b))?, None => write!(o, "{:>28}", g(v))? } }
                writeln!(o)?;
            }
        }
        ("follow", proto) => {
            let show = match p.get(2).copied().unwrap_or("ascii") { "ascii" => follow::Show::Ascii, "utf-8" => follow::Show::Utf8, "hex" => follow::Show::Hex, "raw" => follow::Show::Raw, "yaml" => follow::Show::Yaml, x => bail!("unknown follow mode {x}") };
            let kind = match proto { "udp" => Kind::Udp, "tcp" | "tls" | "http" => Kind::Tcp, _ => return Ok(false) };
            let n: u32 = match p.get(3).and_then(|n| n.parse().ok()) { Some(n) => n, None => return Ok(false) };
            let st = follow::stream(t, kind, n).with_context(|| format!("no {proto} stream {n}"))?;
            let v = match proto { "tls" => follow::decrypted(t, st), "http" => follow::http(t, st), _ => follow::raw(t, st) };
            if show == follow::Show::Yaml {
                writeln!(o, "peers:")?; for (i, e) in [st.a, st.b].iter().enumerate() { writeln!(o, "  - peer: {i}\n    host: {}\n    port: {}", e.0, e.1)?; }
                write!(o, "{}", follow::render(&v, show))?; return Ok(true);
            }
            let node = |a: Addr| if matches!(a, Addr::V6(_)) { format!("[{a}]") } else { a.to_string() };
            writeln!(o, "\n===================================================================\nFollow: {proto},{}\nFilter: {}.stream eq {n}\nNode 0: {}:{}\nNode 1: {}:{}", p.get(2).unwrap_or(&"ascii"), if kind == Kind::Udp { "udp" } else { "tcp" }, node(st.a.0), st.a.1, node(st.b.0), st.b.1)?;
            if matches!(show, follow::Show::Ascii | follow::Show::Utf8) { for x in &v { writeln!(o, "{}{}\n{}", if x.dir == 1 { "\t" } else { "" }, x.data.len(), follow::render(std::slice::from_ref(x), show))?; } } else { write!(o, "{}", follow::render(&v, show))?; }
            writeln!(o, "===================================================================")?;
        }
        ("expert", _) => { let k = narrow(1).or_else(|_| narrow(2))?;
            for e in experts(t, &k) { writeln!(o, "{:<8} {:<12} {:<12} {:>8}  {}", e.sev.name(), e.group, e.proto, e.pkts.len(), e.msg)?; } }
        ("srt", "") => { writeln!(o, "{:<10}{:<36}{:>8}{:>12}{:>12}{:>12}{:>12}{:>12}", "protocol", "operation", "calls", "min ms", "avg ms", "p50 ms", "p95 ms", "max ms")?;
            for r in response_times(t, ids) { let s = r.s; writeln!(o, "{:<10}{:<36}{:>8}{:>12.3}{:>12.3}{:>12.3}{:>12.3}{:>12.3}", r.proto, r.op, s.n, s.min * 1e3, s.avg * 1e3, s.p50 * 1e3, s.p95 * 1e3, s.max * 1e3)?; } }
        ("top", f) if REG.fields.contains_key(f) => { let (v, n) = top_values(t, &narrow(2)?, f); let tot: u64 = v.iter().map(|x| x.count).sum();
            if let Some(n) = n { writeln!(o, "n={} min={} avg={:.6} p50={} p95={} p99={} max={}", n.n, n.min, n.avg, n.p50, n.p95, n.p99, n.max)?; }
            for x in v { writeln!(o, "{:>10} {:>6.2}%  {}", x.count, x.count as f64 * 100.0 / tot as f64, x.value)?; } }
        ("plen", "tree") => for (r, c, b) in packet_lengths(t, ids) { writeln!(o, "{r:<14}{c:>12}{b:>16}")?; },
        ("rtp", "streams") => for r in rtp_streams(t, ids) { writeln!(o, "{}:{} → {}:{} ssrc=0x{:08x} {} pkts={} lost={} max_delta={:.2}ms mean_jitter={:.2}ms max_jitter={:.2}ms", r.src, r.sport, r.dst, r.dport, r.ssrc, r.payload, r.pkts, r.lost, r.max_delta, r.mean_jitter, r.max_jitter)?; },
        ("sip", "calls") => for c in sip_calls(t, ids) { writeln!(o, "{:.3}s {:.3}s {} → {} {} ({} packets) {}", (c.start - t.first_ts()) as f64 / 1e9, (c.end - c.start) as f64 / 1e9, c.from, c.to, c.state, c.pkts.len(), c.id)?; },
        ("flow", _) => { let (n, f) = flow_graph(t, ids); for (i, a) in n.iter().enumerate() { writeln!(o, "Node {i}: {a}")?; } for e in f { writeln!(o, "{:>12.6}  {:>2} {} {:<2}  {:<8} {}", e.t, e.from, if e.from <= e.to { "→" } else { "←" }, e.to, e.proto, e.info)?; } }
        _ => return Ok(false),
    }
    Ok(true)
}
