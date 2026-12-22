//! `oxshark`: tshark-style command line on top of the oxshark engine.
use anyhow::{bail, Context, Result};
use clap::Parser;
use oxshark_core::{field::Field, *};
use std::io::Write;
use std::path::PathBuf;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(version, about = "A fast, Wireshark-compatible packet analyzer")]
struct Args {
    /// Capture file to read ("-" for stdin).
    #[arg(short = 'r', value_name = "FILE")]
    read: Option<PathBuf>,
    /// Display filter.
    #[arg(short = 'Y', value_name = "FILTER")]
    filter: Option<String>,
    /// Output format: text, fields.
    #[arg(short = 'T', value_name = "FORMAT")]
    format: Option<String>,
    /// Field to print with -T fields (repeatable).
    #[arg(short = 'e', value_name = "FIELD")]
    fields: Vec<String>,
    /// Field output options, e.g. header=y, separator=, aggregator=| occurrence=f quote=d.
    #[arg(short = 'E', value_name = "OPTION")]
    field_opts: Vec<String>,
    /// Print the full packet tree.
    #[arg(short = 'V')]
    verbose: bool,
    /// Stop after this many packets.
    #[arg(short = 'c', value_name = "COUNT")]
    count: Option<usize>,
    /// Decode-as rule, e.g. tcp.port==8888,http.
    #[arg(short = 'd', value_name = "RULE")]
    decode_as: Vec<String>,
    /// Preference, e.g. tls.keylog_file:keys.log.
    #[arg(short = 'o', value_name = "PREF:VALUE")]
    prefs: Vec<String>,
    /// List a registry and exit: fields, protocols.
    #[arg(short = 'G', value_name = "REPORT")]
    glossary: Option<String>,
    /// Ignored; names are never resolved unless asked for.
    #[arg(short = 'n')]
    numeric: bool,
    /// Second pass; oxshark always analyses the whole file first.
    #[arg(short = '2')]
    two_pass: bool,
}

fn main() {
    if let Err(e) = run() {
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) { return; }
        eprintln!("oxshark: {e:#}");
        std::process::exit(2);
    }
}

fn prefs(a: &Args) -> Result<Prefs> {
    let mut p = Prefs::default();
    for o in &a.prefs {
        let (k, v) = o.split_once(':').context("preferences look like name:value")?;
        let on = v.trim().eq_ignore_ascii_case("true");
        match k {
            "tls.keylog_file" | "ssl.keylog_file" => p.keylog = Some(v.trim().into()),
            "tcp.relative_sequence_numbers" => p.absolute_seq = !on,
            "tcp.check_checksum" | "udp.check_checksum" | "ip.check_checksum" => p.verify_checksums |= on,
            _ => eprintln!("oxshark: ignoring unknown preference {k}"),
        }
    }
    for d in &a.decode_as {
        let (sel, proto) = d.split_once(',').context("decode-as rules look like tcp.port==8888,http")?;
        let (t, port) = sel.split_once("==").context("decode-as rules look like tcp.port==8888,http")?;
        let kind = match t { "tcp.port" => Kind::Tcp, "udp.port" => Kind::Udp, "sctp.port" => Kind::Sctp, _ => bail!("decode-as supports tcp.port, udp.port and sctp.port, not {t}") };
        if !REG.by_name.contains_key(proto) { bail!("unknown protocol {proto}"); }
        p.decode_as.push(session::DecodeAs { kind, port: port.parse().context("bad port")?, proto: proto.into() });
    }
    Ok(p)
}

fn glossary(what: &str) -> Result<()> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    match what {
        "fields" => for f in &REG.all_fields { writeln!(out, "{}\t{}\t{}\t{}", f.name, f.label, f.type_name(), f.alias.join(","))?; },
        "protocols" => for f in REG.all_fields.iter().filter(|f| f.ty == Ty::Proto) { writeln!(out, "{}\t{}\t{}", f.label, f.short, f.name)?; },
        _ => bail!("known reports: fields, protocols"),
    }
    Ok(out.flush()?)
}

fn run() -> Result<()> {
    let a = Args::parse();
    if let Some(g) = &a.glossary { return glossary(g); }
    let path = a.read.clone().context("nothing to do: give a file with -r")?;
    let s = Session::load(&path, prefs(&a)?)?;
    let t = &s.t;
    let mut ids = t.all();
    if let Some(f) = &a.filter { if let Some(f) = filter::compile(f)? { ids = f.run(t, &ids); } }
    if let Some(c) = a.count { ids.truncate(c); }
    let mut out = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout().lock());
    if a.format.as_deref() == Some("fields") {
        let mut o = (("\t".to_string(), ",".to_string()), 'a', false, None);
        for e in &a.field_opts {
            let (k, v) = e.split_once('=').context("field options look like name=value")?;
            match k { "separator" => o.0 .0 = v.replace("/t", "\t").replace("/s", " "), "aggregator" => o.0 .1 = v.replace("/s", " "), "occurrence" => o.1 = v.chars().next().unwrap_or('a'), "header" => o.2 = v.starts_with('y'), "quote" => o.3 = match v { "d" => Some('"'), "s" => Some('\''), _ => None }, _ => bail!("unknown field option {k}") }
        }
        let groups: Vec<&Vec<&'static Field>> = a.fields.iter().map(|f| REG.fields.get(f.as_str()).with_context(|| format!("unknown field {f}"))).collect::<Result<_>>()?;
        let want: Vec<&'static Field> = groups.iter().flat_map(|g| g.iter().copied()).collect();
        if o.2 { writeln!(out, "{}", a.fields.join(&o.0 .0))?; }
        for ch in ids.chunks(1 << 16) {
            for part in t.scan(ch, Mode::Filter, Some(&want), false, String::new, |st: &mut String, cx| {
                for (i, g) in groups.iter().enumerate() {
                    if i > 0 { st.push_str(&o.0 .0); }
                    let vals: Vec<_> = cx.nodes.iter().filter(|n| g.iter().any(|f| std::ptr::eq(*f, n.field))).map(|n| match n.val {
                        Value::None => n.field.label.to_string(),
                        Value::Y([]) => "<MISSING>".into(),
                        Value::S(s) => field::escape(&s.replace('\\', "\\\\")),
                        v => field::escape(&v.show(n.field)),
                    }).collect();
                    let v = match o.1 { 'f' => vals.first().map(|s| s.to_string()).unwrap_or_default(), 'l' => vals.last().map(|s| s.to_string()).unwrap_or_default(), _ => vals.join(&o.0 .1) };
                    if let Some(q) = o.3 { if !v.is_empty() { st.push(q); st.push_str(&v); st.push(q); } } else { st.push_str(&v); }
                }
                st.push('\n');
            }) { out.write_all(part.as_bytes())?; }
        }
        return Ok(out.flush()?);
    }
    let first = t.first_ts();
    for ch in ids.chunks(1 << 14) {
        for part in t.scan(ch, if a.verbose { Mode::Full } else { Mode::Columns }, None, false, String::new, |st: &mut String, cx| {
            use std::fmt::Write;
            if a.verbose {
                for n in cx.nodes.iter().filter(|n| n.flags & dissect::HIDDEN == 0) { let _ = writeln!(st, "{:w$}{}", "", n.label(), w = n.depth as usize * 4); }
                st.push('\n');
            } else {
                let _ = writeln!(st, "{:5} {:11.6} {:>12} → {:<12} {} {} {}", cx.pkt + 1, (t.pkts[cx.pkt as usize].ts - first) as f64 / 1e9, cx.src, cx.dst, cx.protocol, t.lens(cx.pkt).1, cx.info);
            }
        }) { out.write_all(part.as_bytes())?; }
    }
    Ok(out.flush()?)
}
