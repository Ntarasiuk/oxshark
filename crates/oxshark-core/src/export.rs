//! Text renderings of packets: tree, JSON, NDJSON for Elasticsearch, PDML/PSML, CSV, C arrays.
use crate::dissect::*;
use crate::field::*;
use crate::session::Tables;
use crate::view::hexdump;
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fmt { Summary, Tree, Json, JsonRaw, Ek, Pdml, Psml, Csv, CArray, Hex, Tabs }
impl Fmt {
    pub fn parse(s: &str) -> Option<Fmt> { Some(match s { "text" => Fmt::Summary, "tree" => Fmt::Tree, "json" => Fmt::Json, "jsonraw" => Fmt::JsonRaw, "ek" => Fmt::Ek, "pdml" => Fmt::Pdml, "psml" => Fmt::Psml, "csv" => Fmt::Csv, "carray" => Fmt::CArray, "hex" => Fmt::Hex, "tabs" => Fmt::Tabs, _ => return None }) }
    pub fn mode(self) -> Mode { match self { Fmt::Summary | Fmt::Psml | Fmt::Csv | Fmt::Tabs => Mode::Columns, _ => Mode::Full } }
    pub fn header(self) -> &'static str {
        match self { Fmt::Json | Fmt::JsonRaw => "[\n", Fmt::Csv => "\"No.\",\"Time\",\"Source\",\"Destination\",\"Protocol\",\"Length\",\"Info\"\n",
            Fmt::Pdml => "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<pdml version=\"0\" creator=\"oxshark\">\n",
            Fmt::Psml => "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<psml version=\"0\" creator=\"oxshark\">\n<structure>\n<section>No.</section>\n<section>Time</section>\n<section>Source</section>\n<section>Destination</section>\n<section>Protocol</section>\n<section>Length</section>\n<section>Info</section>\n</structure>\n\n", _ => "" }
    }
    pub fn footer(self) -> &'static str { match self { Fmt::Json | Fmt::JsonRaw => "\n]\n", Fmt::Pdml => "</pdml>\n", Fmt::Psml => "</psml>\n", _ => "" } }
}
/// How the Time column is written.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TimeFmt { #[default] Relative, Absolute, AbsoluteDate, Utc, UtcDate, Epoch, Delta }
pub fn fmt_time(t: &Tables, i: u32, f: TimeFmt) -> String {
    let ts = t.pkts[i as usize].ts;
    if t.pkts[i as usize].iface == crate::capture::CUSTOM { return String::new(); }
    // As many digits as the capture recorded.
    let p = t.side.ifaces.get(t.pkts[i as usize].iface as usize).map_or(6, |f| if f.tsres.per_sec > 1_000_000 { 9 } else { 6 });
    let secs = |v: i64| { let a = v.unsigned_abs(); let s = if v < 0 { "-" } else { "" }; if p == 9 { format!("{s}{}.{:09}", a / 1_000_000_000, a % 1_000_000_000) } else { format!("{s}{}.{:06}", a / 1_000_000_000, a % 1_000_000_000 / 1000) } };
    let local = |f: &str| chrono::DateTime::from_timestamp_nanos(ts).with_timezone(&chrono::Local).format(f).to_string();
    match f {
        TimeFmt::Relative => secs(ts - t.first_ts()), TimeFmt::Delta => secs(if i > 0 { ts - t.pkts[i as usize - 1].ts } else { 0 }),
        TimeFmt::Absolute => local(if p == 9 { "%H:%M:%S%.9f" } else { "%H:%M:%S%.6f" }), TimeFmt::AbsoluteDate => local(if p == 9 { "%Y-%m-%d %H:%M:%S%.9f" } else { "%Y-%m-%d %H:%M:%S%.6f" }),
        TimeFmt::Utc => fmt_time_utc(ts)[11..20 + p].into(), TimeFmt::UtcDate => fmt_time_utc(ts)[..20 + p].replace('T', " "), TimeFmt::Epoch => fmt_dur(ts),
    }
}
pub fn jstr(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() { match c { '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"), c if (c as u32) < 32 => { let _ = write!(o, "\\u{:04x}", c as u32); } c => o.push(c) } }
    o.push('"');
}
fn xml(s: &str) -> String { let mut o = String::with_capacity(s.len()); for c in s.chars() { match c { '&' => o.push_str("&amp;"), '<' => o.push_str("&lt;"), '>' => o.push_str("&gt;"), '"' => o.push_str("&quot;"), c if (c as u32) < 32 => { let _ = write!(o, "\\x{:02x}", c as u32); } c => o.push(c) } } o }
fn shown(n: &Node) -> String { match n.val { Value::B(b) => (b as u8).to_string(), Value::Y(b) => mac_str(b), v => v.show(n.field).into_owned() } }

/// Appends packet `cx.pkt` in format `f`. `first` controls separators in array formats.
pub fn write(o: &mut String, t: &Tables, cx: &Cx, f: Fmt, tf: TimeFmt, first: bool) {
    let i = cx.pkt;
    let row = || [(i + 1).to_string(), fmt_time(t, i, tf), cx.src.to_string(), cx.dst.to_string(), cx.protocol.to_string(), t.lens(i).1.to_string(), cx.info.clone()];
    match f {
        Fmt::Summary => { let _ = writeln!(o, "{:5} {:>10} {:>12} → {:<12} {} {} {}", i + 1, fmt_time(t, i, tf), cx.src, cx.dst, cx.protocol, t.lens(i).1, escape(&cx.info)); }
        Fmt::Tabs => { let _ = writeln!(o, "{}", row().iter().map(|s| escape(s)).collect::<Vec<_>>().join("\t")); }
        Fmt::Csv => { let _ = writeln!(o, "{}", row().iter().map(|s| format!("\"{}\"", escape(s).replace('"', "\"\""))).collect::<Vec<_>>().join(",")); }
        Fmt::Psml => { o.push_str("<packet>\n"); for s in row() { let _ = writeln!(o, "<section>{}</section>", xml(&s)); } o.push_str("</packet>\n\n"); }
        Fmt::Tree => { for n in cx.nodes.iter().filter(|n| n.flags & HIDDEN == 0) { let _ = writeln!(o, "{:w$}{}", "", n.label(), w = n.depth as usize * 4); } o.push('\n'); }
        Fmt::Hex => { for (k, (n, d)) in cx.sources.iter().enumerate() { if cx.sources.len() > 1 { let _ = writeln!(o, "{n} ({} bytes):", d.len()); } let _ = k; o.push_str(&hexdump(d)); o.push('\n'); } }
        Fmt::CArray => { let _ = write!(o, "/* Frame ({} bytes) */\nstatic const unsigned char pkt{}[{}] = {{", cx.sources[0].1.len(), i + 1, cx.sources[0].1.len()); for (k, b) in cx.sources[0].1.iter().enumerate() { if k % 8 == 0 { o.push('\n'); } let _ = write!(o, "0x{b:02x}, "); } o.push_str("\n};\n\n"); }
        Fmt::Json | Fmt::JsonRaw => {
            if !first { o.push_str(",\n"); }
            let (y, m, d, ..) = civil(t.pkts[i as usize].ts);
            let _ = write!(o, "  {{\n    \"_index\": \"packets-{y:04}-{m:02}-{d:02}\",\n    \"_type\": \"doc\",\n    \"_score\": null,\n    \"_source\": {{\n      \"layers\": ");
            tree(o, cx, 0, 0, 3, f == Fmt::JsonRaw); o.push_str("\n    }\n  }");
        }
        Fmt::Ek => {
            let ts = t.pkts[i as usize].ts; let (y, m, d, ..) = civil(ts);
            let _ = write!(o, "{{\"index\":{{\"_index\":\"packets-{y:04}-{m:02}-{d:02}\"}}}}\n{{\"timestamp\":\"{}\",\"layers\":{{", ts / 1_000_000);
            let mut k = 0; let mut any = false;
            while k < cx.nodes.len() {
                let e = (k + 1..cx.nodes.len()).find(|j| cx.nodes[*j].depth == 0).unwrap_or(cx.nodes.len());
                let p = cx.nodes[k].field.name;
                if any { o.push(','); } any = true;
                jstr(o, &p.replace('.', "_")); o.push_str(":{");
                let mut seen: Vec<(&str, Vec<String>)> = vec![];
                for n in &cx.nodes[k + 1..e] { if n.field.name == "_ws.text" { continue; } match seen.iter_mut().find(|s| s.0 == n.field.name) { Some(s) => s.1.push(shown(n)), None => seen.push((n.field.name, vec![shown(n)])) } }
                for (j, (n, v)) in seen.iter().enumerate() {
                    if j > 0 { o.push(','); }
                    jstr(o, &format!("{}_{}", p.replace('.', "_"), n.replace('.', "_"))); o.push(':');
                    if v.len() == 1 { jstr(o, &v[0]); } else { o.push('['); for (q, x) in v.iter().enumerate() { if q > 0 { o.push(','); } jstr(o, x); } o.push(']'); }
                }
                o.push('}'); k = e;
            }
            o.push_str("}}\n");
        }
        Fmt::Pdml => {
            o.push_str("<packet>\n");
            let mut stack: Vec<(u8, bool)> = vec![];
            for (k, n) in cx.nodes.iter().enumerate() {
                while stack.last().is_some_and(|s| s.0 >= n.depth) { let s = stack.pop().unwrap(); let _ = writeln!(o, "{:w$}</{}>", "", if s.1 { "proto" } else { "field" }, w = s.0 as usize * 2 + 2); }
                let kids = cx.nodes.get(k + 1).is_some_and(|m| m.depth > n.depth);
                let proto = n.depth == 0;
                let _ = write!(o, "{:w$}<{} name=\"{}\" showname=\"{}\" size=\"{}\" pos=\"{}\"", "", if proto { "proto" } else { "field" }, if n.field.name == "_ws.text" { "" } else { n.field.name }, xml(&n.label()), n.len, n.off, w = n.depth as usize * 2 + 2);
                if !proto { let _ = write!(o, " show=\"{}\"", xml(&shown(n))); if n.len > 0 { if let Some(b) = cx.sources.get(n.src as usize).and_then(|s| s.1.get(n.off as usize..(n.off + n.len) as usize)) { let _ = write!(o, " value=\"{}\"", hexstr(b)); } } }
                if n.flags & HIDDEN != 0 { o.push_str(" hide=\"yes\""); }
                if kids { o.push_str(">\n"); stack.push((n.depth, proto)); } else { o.push_str("/>\n"); }
            }
            while let Some(s) = stack.pop() { let _ = writeln!(o, "{:w$}</{}>", "", if s.1 { "proto" } else { "field" }, w = s.0 as usize * 2 + 2); }
            o.push_str("</packet>\n\n");
        }
    }
}
/// Writes the siblings starting at `k` as one object; returns the index after them.
fn tree(o: &mut String, cx: &Cx, mut k: usize, depth: u8, ind: usize, raw: bool) -> usize {
    o.push_str("{\n");
    let pad = "  ".repeat(ind + 1);
    let mut first = true;
    while k < cx.nodes.len() && cx.nodes[k].depth >= depth {
        let n = &cx.nodes[k];
        let kids = cx.nodes.get(k + 1).is_some_and(|m| m.depth > n.depth);
        if !first { o.push_str(",\n"); } first = false;
        o.push_str(&pad);
        let text = n.field.name == "_ws.text";
        let name: std::borrow::Cow<str> = if text { n.label() } else { n.field.name.into() };
        if raw && !text { if let Some(b) = cx.sources.get(n.src as usize).and_then(|s| s.1.get(n.off as usize..(n.off + n.len) as usize)) { jstr(o, &format!("{name}_raw")); let _ = write!(o, ": [\"{}\", {}, {}, 0, 0],\n{pad}", hexstr(b), n.off, n.len); } }
        let val = depth > 0 && !text;
        if val { jstr(o, &name); o.push_str(": "); jstr(o, &shown(n)); }
        if kids { if val { o.push_str(",\n"); o.push_str(&pad); } jstr(o, &if val { format!("{name}_tree") } else { name.into_owned() }); o.push_str(": "); k = tree(o, cx, k + 1, n.depth + 1, ind + 1, raw); }
        else { if !val { jstr(o, &name); o.push_str(": \"\""); } k += 1; }
    }
    let _ = write!(o, "\n{}}}", "  ".repeat(ind));
    k
}
