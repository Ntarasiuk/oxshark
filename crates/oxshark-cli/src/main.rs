//! `oxshark`: capture, filter and analyse packets from the terminal. Options follow tshark.
mod stats;
mod tools;
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use oxshark_core::{export::*, field::Field, *};
use std::io::Write;
use std::path::{Path, PathBuf};

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Engine {
    /// Native, handing over to Wireshark's tools only for fields or taps oxshark lacks.
    Auto,
    /// Only the native engine.
    Native,
    /// Native, with every packet it cannot fully decode filled in by an installed Wireshark.
    Both,
    /// Run the same command with tshark.
    Wireshark,
}

#[derive(Parser)]
#[command(disable_version_flag = true, version, about = "A fast, Wireshark-compatible packet analyzer", args_conflicts_with_subcommands = true, disable_help_flag = true)]
struct Args {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[arg(short = 'h', long, action = clap::ArgAction::Help, global = true)]
    help: Option<bool>,
    /// Capture file to read ("-" for stdin). A bare argument works too.
    #[arg(short = 'r', value_name = "FILE")]
    read: Option<PathBuf>,
    #[arg(value_name = "FILE", hide = true)]
    file: Option<PathBuf>,
    /// Display filter.
    #[arg(short = 'Y', value_name = "FILTER")]
    filter: Option<String>,
    /// Read filter (same as -Y).
    #[arg(short = 'R', value_name = "FILTER")]
    read_filter: Option<String>,
    /// Write matching packets to a file; .gz and .zst compress.
    #[arg(short = 'w', value_name = "FILE")]
    write: Option<PathBuf>,
    /// File format for -w: pcapng, pcap, nsecpcap.
    #[arg(short = 'F', value_name = "TYPE")]
    file_type: Option<String>,
    /// Output format: text, tabs, fields, json, jsonraw, ek, pdml, psml, csv, carray.
    #[arg(short = 'T', value_name = "FORMAT")]
    format: Option<String>,
    /// Field to print with -T fields (repeatable).
    #[arg(short = 'e', value_name = "FIELD")]
    fields: Vec<String>,
    /// Field output options: header=y separator=, aggregator=| occurrence=f quote=d.
    #[arg(short = 'E', value_name = "OPTION")]
    field_opts: Vec<String>,
    /// Print the full packet tree.
    #[arg(short = 'V')]
    verbose: bool,
    /// Print the tree only for these protocols, comma separated.
    #[arg(short = 'O', value_name = "PROTOS")]
    only: Option<String>,
    /// Hex dump of each packet.
    #[arg(short = 'x')]
    hex: bool,
    /// Stop after this many packets.
    #[arg(short = 'c', value_name = "COUNT")]
    count: Option<usize>,
    /// Time format: r, a, ad, u, ud, e, d.
    #[arg(short = 't', value_name = "FORMAT", default_value = "r")]
    time: String,
    /// Statistic: io,phs | conv,tcp | endpoints,ip | io,stat,1 | follow,tcp,ascii,0 | expert | srt | top,FIELD | ...
    #[arg(short = 'z', value_name = "STAT")]
    stats: Vec<String>,
    /// Save transferred files: PROTOCOL,DIR (http, tftp).
    #[arg(long, value_name = "PROTO,DIR")]
    export_objects: Vec<String>,
    /// Decode-as rule, e.g. tcp.port==8888,http.
    #[arg(short = 'd', value_name = "RULE")]
    decode_as: Vec<String>,
    /// Preference, e.g. tls.keylog_file:keys.log.
    #[arg(short = 'o', value_name = "PREF:VALUE")]
    prefs: Vec<String>,
    /// Suppress packet output.
    #[arg(short = 'q')]
    quiet: bool,
    /// Do not resolve names (default).
    #[arg(short = 'n')]
    numeric: bool,
    /// Resolve names from hosts files and captured DNS.
    #[arg(short = 'N', value_name = "FLAGS")]
    resolve: Option<String>,
    /// Two-pass analysis. Always on; accepted for compatibility.
    #[arg(short = '2')]
    two_pass: bool,
    /// List a registry and exit: fields, protocols.
    #[arg(short = 'G', value_name = "REPORT")]
    glossary: Option<String>,
    #[arg(long, value_enum, default_value = "auto")]
    engine: Engine,

    /// Capture from this interface (repeatable).
    #[arg(short = 'i', value_name = "INTERFACE", help_heading = "Capture")]
    iface: Vec<String>,
    /// List interfaces.
    #[arg(short = 'D', help_heading = "Capture")]
    list: bool,
    /// Capture filter (BPF).
    #[arg(short = 'f', value_name = "BPF", help_heading = "Capture", default_value = "")]
    bpf: String,
    /// Bytes to keep of each packet.
    #[arg(short = 's', value_name = "LEN", help_heading = "Capture", default_value_t = 262144)]
    snaplen: i32,
    /// Kernel buffer in MiB.
    #[arg(short = 'B', value_name = "MIB", help_heading = "Capture", default_value_t = 16)]
    buffer: i32,
    /// Leave promiscuous mode off.
    #[arg(short = 'p', help_heading = "Capture")]
    no_promisc: bool,
    /// Monitor mode for Wi-Fi.
    #[arg(short = 'I', help_heading = "Capture")]
    monitor: bool,
    /// Stop condition: duration:SECS, filesize:KB, files:N, packets:N.
    #[arg(short = 'a', value_name = "COND", help_heading = "Capture")]
    autostop: Vec<String>,
    /// Ring buffer with -w: filesize:KB, duration:SECS, files:N, packets:N.
    #[arg(short = 'b', value_name = "COND", help_heading = "Capture")]
    ring: Vec<String>,
    /// Extra argument for an extcap interface (repeatable).
    #[arg(long, value_name = "ARG", help_heading = "Capture", allow_hyphen_values = true)]
    extcap_arg: Vec<String>,
    /// Print version.
    #[arg(long, action = clap::ArgAction::Version)]
    version: Option<bool>,
}
#[derive(Subcommand)]
enum Cmd {
    /// Capture file properties.
    Info { files: Vec<PathBuf>, #[arg(long)] json: bool },
    /// Copy a capture while changing it.
    Edit(tools::Edit),
    /// Turn a text hex dump into a capture.
    Import { file: PathBuf, #[arg(short = 'w', value_name = "FILE")] out: PathBuf, /** Link-layer type number; 1 is Ethernet. */ #[arg(short = 'l', default_value_t = 1)] link: u16, /** Wrap each packet in Ethernet, IPv4 and UDP headers with these ports. */ #[arg(long, value_name = "SRC,DST")] udp: Option<String> },
    /// Merge captures by timestamp.
    Merge { #[arg(short = 'w', value_name = "FILE")] out: PathBuf, files: Vec<PathBuf>, /** Append in argument order instead. */ #[arg(short = 'a')] append: bool },
}

fn main() {
    if let Err(e) = run() {
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) { return; }
        eprintln!("oxshark: {e:#}");
        std::process::exit(2);
    }
}

fn prefs(a: &Args) -> Result<Prefs> {
    let mut p = Prefs { keylog: std::env::var_os("SSLKEYLOGFILE").map(PathBuf::from).filter(|p| p.exists()), ..Default::default() };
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
        const HELP: &str = "decode-as rules look like tcp.port==8888,http";
        let (sel, proto) = d.split_once(',').context(HELP)?;
        let (t, port) = sel.split_once("==").context(HELP)?;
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

/// Replaces this process's work with the same tshark invocation.
fn hand_over(a: &Args, why: &str) -> Result<()> {
    if a.engine == Engine::Native { bail!("{why}"); }
    let Some(t) = compat::tool("tshark") else { bail!("{why} (installing Wireshark lets oxshark hand such requests to tshark)") };
    if !why.is_empty() { eprintln!("oxshark: {why}; using tshark for this one"); }
    let mut skip = false;
    let mut args: Vec<_> = std::env::args_os().skip(1).filter(|x| { let s = x.to_string_lossy(); if skip { skip = false; return false; } if s == "--engine" { skip = true; return false; } !s.starts_with("--engine=") }).collect();
    if let (None, Some(f)) = (&a.read, &a.file) { args.retain(|x| x != f.as_os_str()); args.splice(0..0, ["-r".into(), f.clone().into_os_string()]); }
    let mut c = std::process::Command::new(t);
    c.args(args);
    // Becoming tshark, rather than starting it, leaves nothing behind when we are killed.
    #[cfg(unix)] return Err(std::os::unix::process::CommandExt::exec(&mut c).into());
    #[cfg(not(unix))] std::process::exit(c.status()?.code().unwrap_or(1));
}

/// Packet-list columns that can be asked for like fields.
const COLS: [(&str, u8); 9] = [("number", b'n'), ("time", b't'), ("def_src", b's'), ("def_dst", b'd'), ("source", b's'), ("destination", b'd'), ("protocol", b'p'), ("length", b'L'), ("info", b'i')];

struct FieldOut { groups: Vec<Vec<&'static Field>>, /** Column code per group; 0 for a real field. */ cols: Vec<u8>, time: TimeFmt, sep: String, agg: String, occ: char, quote: Option<char>, header: bool }
impl FieldOut {
    fn new(a: &Args, time: TimeFmt) -> Result<FieldOut, String> {
        let mut o = FieldOut { groups: vec![], cols: vec![], time, sep: "\t".into(), agg: ",".into(), occ: 'a', quote: None, header: false };
        for f in &a.fields {
            let col = f.to_ascii_lowercase().strip_prefix("_ws.col.").and_then(|c| COLS.iter().find(|x| x.0 == c)).map_or(0, |x| x.1);
            o.groups.push(if col > 0 { vec![] } else { REG.fields.get(f.as_str()).cloned().ok_or_else(|| format!("no native field {f}"))? });
            o.cols.push(col);
        }
        for e in &a.field_opts {
            let Some((k, v)) = e.split_once('=') else { return Err("field options look like name=value".into()) };
            match k { "separator" => o.sep = v.replace("/t", "\t").replace("/s", " "), "aggregator" => o.agg = v.replace("/s", " "), "occurrence" => o.occ = v.chars().next().unwrap_or('a'), "header" => o.header = v.starts_with('y'),
                "quote" => o.quote = match v { "d" => Some('"'), "s" => Some('\''), _ => None }, _ => return Err(format!("unknown field option {k}")) }
        }
        Ok(o)
    }
    /// The cheapest dissection that yields every requested value.
    fn mode(&self) -> Mode {
        if self.groups.iter().flatten().any(|f| f.ty == Ty::Proto) { return Mode::Full; }
        match (self.cols.iter().any(|c| *c > 0), self.cols.contains(&0)) { (false, _) => Mode::Filter, (true, false) => Mode::Columns, _ => Mode::Full }
    }
    fn write(&self, st: &mut String, t: &Tables, cx: &Cx) {
        for (i, g) in self.groups.iter().enumerate() {
            if i > 0 { st.push_str(&self.sep); }
            let mut it = cx.nodes.iter().filter(|n| g.iter().any(|f| std::ptr::eq(*f, n.field))).map(|n| match n.val { Value::None => match n.field.ty { Ty::Proto => n.label().to_string(), _ if n.field.name.starts_with("tcp.options.") => cx.bytes_of(n).iter().map(|b| format!("{b:02x}")).collect(), _ => "1".into() }, Value::Y([]) => "<MISSING>".into(), Value::S(s) => field::escape(&s.replace('\\', "\\\\")), v => field::escape(&v.show(n.field)) });
            let v = if self.cols[i] > 0 { match self.cols[i] {
                b'n' => (cx.pkt + 1).to_string(), b't' => fmt_time(t, cx.pkt, self.time), b's' => cx.src.to_string(), b'd' => cx.dst.to_string(),
                b'p' => cx.protocol.to_string(), b'L' => t.lens(cx.pkt).1.to_string(), _ => field::escape(&cx.info.replace('\\', "\\\\")),
            } } else { match self.occ { 'f' => it.next().unwrap_or_default(), 'l' => it.last().unwrap_or_default(), _ => it.collect::<Vec<_>>().join(&self.agg) } };
            match self.quote { Some(q) if !v.is_empty() => { st.push(q); st.push_str(&v); st.push(q); } _ => st.push_str(&v) }
        }
        st.push('\n');
    }
}

/// Everything about printing packets, shared by file reading and live capture.
struct Printer { fields: Option<FieldOut>, fmt: Fmt, hex: bool, time: TimeFmt, only: Vec<String>, names: Option<names::Names>, first: bool, /** Trees decoded by Wireshark. */ trees: std::collections::HashMap<u32, String> }
impl Printer {
    fn emit(&mut self, t: &Tables, ids: &[u32], out: &mut impl Write) -> Result<()> {
        let mode = self.fields.as_ref().map_or(self.fmt.mode(), FieldOut::mode);
        let want: Option<Vec<&'static Field>> = self.fields.as_ref().filter(|_| mode == Mode::Filter).map(|f| f.groups.concat());
        for ch in ids.chunks(1 << 14) {
            let head = if self.first { ch.first().copied() } else { None };
            for part in t.scan(ch, mode, want.as_deref(), false, String::new, |st: &mut String, cx| {
                if let (None, Some(x)) = (&self.fields, self.trees.get(&cx.pkt)) { st.push_str(x); return; }
                if let Some(f) = &self.fields { f.write(st, t, cx); return; }
                if !self.only.is_empty() {
                    let mut open = false;
                    for n in cx.nodes.iter().filter(|n| n.flags & dissect::HIDDEN == 0) {
                        if n.depth == 0 { open = self.only.iter().any(|o| o == n.field.name); }
                        if n.depth == 0 || open { *st += &format!("{:w$}{}\n", "", n.label(), w = n.depth as usize * 4); }
                    }
                    st.push('\n'); return;
                }
                if let (Some(n), Fmt::Summary) = (&self.names, self.fmt) { *st += &format!("{:5} {:>10} {:>12} → {:<12} {} {} {}\n", cx.pkt + 1, fmt_time(t, cx.pkt, self.time), n.host(cx.src), n.host(cx.dst), cx.protocol, t.lens(cx.pkt).1, field::escape(&cx.info)); }
                else { export::write(st, t, cx, self.fmt, self.time, Some(cx.pkt) == head); }
                if self.hex { export::write(st, t, cx, Fmt::Hex, self.time, true); }
            }) { out.write_all(part.as_bytes())?; }
            self.first = false;
        }
        Ok(())
    }
}

/// Has Wireshark decode the packets the native engine left partly undecoded.
fn fill_in(s: &mut Session, ids: &[u32], path: &Path, pr: &mut Printer) -> Result<()> {
    let todo: Vec<u32> = s.t.scan(ids, Mode::Columns, None, false, Vec::new, |v: &mut Vec<u32>, cx| if cx.partial() { v.push(cx.pkt); }).concat();
    if todo.is_empty() { return Ok(()); }
    let mut w = compat::Sharkd::open(path, s.t.prefs.keylog.as_deref())?;
    if pr.fields.is_none() && pr.fmt == Fmt::Tree && pr.only.is_empty() {
        for i in todo {
            let mut o = String::new();
            for n in w.view(i)?.items { o += &format!("{:d$}{}\n", "", n.label, d = n.depth as usize * 4); }
            o.push('\n'); pr.trees.insert(i, o);
        }
        return Ok(());
    }
    let mut known: std::collections::HashMap<String, &'static str> = Default::default();
    for (i, p, x) in w.rows(&todo)? { let p = *known.entry(p).or_insert_with_key(|p| p.clone().leak()); s.t.rows.insert(i, (p, x)); }
    Ok(())
}

fn run() -> Result<()> {
    let mut a = Args::parse();
    compat::allow(a.engine != Engine::Native);
    match a.cmd.take() {
        Some(Cmd::Info { files, json }) => return tools::info(&files, json),
        Some(Cmd::Edit(e)) => return tools::edit(&e),
        Some(Cmd::Import { file, out, link, udp }) => return tools::import(&file, &out, link, udp.as_deref()),
        Some(Cmd::Merge { out, files, append }) => return tools::merge(&out, &files, append),
        None => {}
    }
    a.verbose |= a.only.is_some();
    if let Some(g) = &a.glossary { return glossary(g); }
    if a.list { for (i, d) in capture::live::devices()?.iter().enumerate() { println!("{}. {}{}{}", i + 1, d.name, if d.desc.is_empty() { String::new() } else { format!(" ({})", d.desc) }, if d.addrs.is_empty() { String::new() } else { format!("  {}", d.addrs.join(", ")) }); } return Ok(()); }
    if a.engine == Engine::Wireshark { return hand_over(&a, ""); }

    let time = match a.time.as_str() { "r" => TimeFmt::Relative, "a" => TimeFmt::Absolute, "ad" => TimeFmt::AbsoluteDate, "u" => TimeFmt::Utc, "ud" => TimeFmt::UtcDate, "e" => TimeFmt::Epoch, "d" => TimeFmt::Delta, x => bail!("unknown time format {x}") };
    let fields = if a.format.as_deref() == Some("fields") { match FieldOut::new(&a, time) { Ok(f) => Some(f), Err(e) => return hand_over(&a, &e) } } else { None };
    let fmt = match a.format.as_deref() { None | Some("text") if a.verbose => Fmt::Tree, None | Some("fields") => Fmt::Summary, Some(f) => Fmt::parse(f).with_context(|| format!("unknown output format {f}"))? };
    let mut pr = Printer { fields, fmt, hex: a.hex, time, only: a.only.iter().flat_map(|o| o.split(',').map(str::to_string)).collect(), names: a.resolve.is_some().then(names::Names::load), first: true, trees: Default::default() };

    let live = !a.iface.is_empty() || (a.read.is_none() && a.file.is_none());
    let text = [&a.read_filter, &a.filter].into_iter().flatten().map(|f| format!("({f})")).collect::<Vec<_>>().join(" && ");
    let filter = match filter::compile(&text) { Ok(f) => Ok(f), Err(e) if live => return Err(e.into()), Err(e) => Err(e) };
    if live { return tools::live(&a, prefs(&a)?, filter.unwrap(), &mut pr); }

    let path = a.read.clone().or(a.file.clone()).unwrap();
    let mut s = match Session::load(&path, prefs(&a)?) {
        Ok(s) => s,
        // Formats that cannot be converted to pcapng. A missing file stays our own error.
        Err(e) if a.engine != Engine::Native && path.is_file() && compat::tool("tshark").is_some() => return hand_over(&a, &format!("{e:#}")),
        Err(e) => return Err(e),
    };
    let t = &s.t;
    let mut ids = t.all();
    match filter {
        Ok(Some(f)) => ids = f.run(t, &ids),
        Ok(None) => {}
        // Not a native field: ask Wireshark which packets match, then carry on natively.
        Err(e) => match (a.engine, path.as_os_str() == "-") {
            (Engine::Auto | Engine::Both, false) if compat::Sharkd::available() => { ids = compat::Sharkd::open(&path, t.prefs.keylog.as_deref())?.filter(&text).map_err(|_| e)?; }
            _ => return Err(e.into()),
        },
    }
    if let Some(c) = a.count { ids.truncate(c); }
    if a.engine == Engine::Both {
        if path.as_os_str() == "-" { bail!("--engine both needs a file, not a pipe"); }
        if let Err(e) = fill_in(&mut s, &ids, &path, &mut pr) { eprintln!("oxshark: some packets are shown as decoded natively: {e:#}"); }
    }
    let t = &s.t;
    if let Some(n) = &mut pr.names { n.learn(t, &t.all()); }
    let mut out = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout().lock());
    for o in &a.export_objects {
        let (p, dir) = o.split_once(',').context("--export-objects takes PROTOCOL,DIRECTORY")?;
        let v = match p { "http" => objects::http(t, &ids), "tftp" => objects::tftp(t, &ids), _ => return hand_over(&a, &format!("no native object export for {p}")) };
        eprintln!("{} {p} objects saved to {dir}", objects::save_all(&v, Path::new(dir))?);
    }
    for z in &a.stats { if !stats::run(&s, &ids, z, &mut out)? { out.flush()?; return hand_over(&a, &format!("no native statistic \"{z}\"")); } }
    if let Some(w) = &a.write { tools::save(t, &ids, w, a.file_type.as_deref())?; }
    if (a.write.is_none() || a.verbose || a.format.is_some()) && !a.quiet {
        if let Some(f) = pr.fields.as_ref().filter(|f| f.header) { writeln!(out, "{}", a.fields.join(&f.sep))?; }
        if pr.fields.is_none() { out.write_all(fmt.header().as_bytes())?; }
        pr.emit(t, &ids, &mut out)?;
        if pr.fields.is_none() { out.write_all(fmt.footer().as_bytes())?; }
    }
    Ok(out.flush()?)
}
