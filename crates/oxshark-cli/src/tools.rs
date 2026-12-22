//! Live capture plus the info, edit and merge subcommands.
use crate::*;
use capture::{live, writer::*};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub fn save(t: &Tables, ids: &[u32], path: &Path, ty: Option<&str>) -> Result<()> {
    let f = match ty { Some(x) => Format::parse(x).with_context(|| format!("cannot write file type {x}"))?, None => Format::from_path(path) };
    capture::writer::save(t, ids, path, Some(f))
}

#[derive(Default, Clone, Copy)]
struct Limits { secs: Option<f64>, kb: Option<u64>, files: Option<u64>, pkts: Option<u64> }
fn limits(v: &[String]) -> Result<Limits> {
    let mut l = Limits::default();
    for x in v {
        let (k, n) = x.split_once(':').context("conditions look like filesize:1000")?;
        match k { "duration" | "interval" => l.secs = Some(n.parse()?), "filesize" => l.kb = Some(n.parse()?), "files" => l.files = Some(n.parse()?), "packets" => l.pkts = Some(n.parse()?), _ => bail!("unknown condition {k}") }
    }
    Ok(l)
}

/// Capture files in rotation: `name_00001_20260102150405.pcapng`, oldest deleted beyond `files`.
struct Ring { base: PathBuf, fmt: Format, ifaces: Vec<capture::Iface>, lim: Limits, w: Writer<Box<dyn Write>>, n: u64, pkts: u64, since: Instant, old: std::collections::VecDeque<PathBuf>, on: bool }
impl Ring {
    fn name(base: &Path, n: u64) -> PathBuf {
        let (st, ex) = (base.file_stem().unwrap_or_default().to_string_lossy(), base.extension().map_or("pcapng".into(), |e| e.to_string_lossy()));
        let (y, mo, d, h, mi, s, _) = field::civil(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as i64);
        base.with_file_name(format!("{st}_{n:05}_{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}.{ex}"))
    }
    fn new(base: &Path, fmt: Format, ifaces: &[capture::Iface], lim: Limits, on: bool) -> Result<Ring> {
        let p = if on { Self::name(base, 1) } else { base.to_path_buf() };
        Ok(Ring { w: Writer::new(create(&p)?, fmt, ifaces)?, base: base.into(), fmt, ifaces: ifaces.to_vec(), lim, n: 1, pkts: 0, since: Instant::now(), old: [p].into(), on })
    }
    fn packet(&mut self, m: &capture::PktMeta, d: &[u8]) -> Result<()> {
        let l = &self.lim;
        if self.on && self.pkts > 0 && (l.kb.is_some_and(|k| self.w.written >= k * 1000) || l.pkts.is_some_and(|p| self.pkts >= p) || l.secs.is_some_and(|s| self.since.elapsed().as_secs_f64() >= s)) {
            self.w.flush()?; self.n += 1; self.pkts = 0; self.since = Instant::now();
            let p = Self::name(&self.base, self.n);
            self.w = Writer::new(create(&p)?, self.fmt, &self.ifaces)?; self.old.push_back(p);
            if let Some(f) = l.files { while self.old.len() as u64 > f.max(1) { let _ = std::fs::remove_file(self.old.pop_front().unwrap()); } }
        }
        self.pkts += 1;
        self.w.packet(m.ts, m.iface, m.len, d, &[])
    }
}

pub fn live(a: &Args, prefs: Prefs, filter: Option<filter::Filter>, pr: &mut Printer) -> Result<()> {
    let devs = live::devices().context("cannot list interfaces")?;
    let names: Vec<String> = if a.iface.is_empty() { vec![live::default_device(&devs).context("no capture interfaces found")?.name.clone()] }
        else { a.iface.iter().map(|i| i.parse::<usize>().ok().and_then(|n| devs.get(n.wrapping_sub(1))).map_or(i.clone(), |d| d.name.clone())).collect() };
    let opts: Vec<live::Options> = names.iter().map(|n| live::Options { iface: n.clone(), filter: a.bpf.clone(), promisc: !a.no_promisc, monitor: a.monitor, snaplen: a.snaplen, buffer_mb: a.buffer,
        extcap: devs.iter().find(|d| &d.name == n).and_then(|d| d.extcap.clone()), extcap_args: a.extcap_arg.clone() }).collect();
    let cap = live::start(&opts).context("capture failed (on Linux grant cap_net_raw, on macOS install ChmodBPF or use sudo)")?;
    eprintln!("Capturing on {}", names.join(", "));
    static STOP: AtomicBool = AtomicBool::new(false);
    ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed))?;
    let (stop, ring) = (limits(&a.autostop)?, limits(&a.ring)?);
    let mut w = match &a.write { Some(p) => Some(Ring::new(p, match a.file_type.as_deref() { Some(x) => Format::parse(x).context("cannot write that file type")?, None => Format::from_path(p) }, &cap.ifaces, ring, !a.ring.is_empty())?), None => None };
    let show = (w.is_none() || a.verbose || a.format.is_some()) && !a.quiet;
    // Without anything to analyse, packets go straight to disk and memory stays flat.
    let analyse = show || filter.is_some() || !a.stats.is_empty();
    let mut s = Session::empty(prefs);
    s.t.side.ifaces = cap.ifaces.clone(); s.t.side.info.format = "pcapng";
    let (t0, mut n, mut bytes) = (Instant::now(), 0u64, 0u64);
    let mut out = std::io::stdout();
    if show && pr.fields.is_none() { write!(out, "{}", pr.fmt.header())?; }
    'cap: loop {
        if STOP.load(Ordering::Relaxed) || stop.secs.is_some_and(|x| t0.elapsed().as_secs_f64() >= x) { break; }
        if let Ok(e) = cap.errors.try_recv() { eprintln!("oxshark: {e}"); }
        let mut b = match cap.rx.recv_timeout(Duration::from_millis(100)) { Ok(b) => b, Err(std::sync::mpsc::RecvTimeoutError::Timeout) => { if !cap.running() { break; } continue } Err(_) => break };
        let left = [a.count.map(|c| c as u64), stop.pkts].into_iter().flatten().min().map_or(u64::MAX, |c| c - n);
        b.metas.truncate(left.min(usize::MAX as u64) as usize);
        let from = s.t.pkts.len();
        let mut ids: Vec<u32> = (0..b.metas.len() as u32).collect();
        if analyse {
            s.append(b.data.clone(), &b.metas);
            ids = (from as u32..s.t.pkts.len() as u32).collect();
            if let Some(f) = &filter { ids = f.run(&s.t, &ids); }
            if show { pr.emit(&s.t, &ids, &mut out)?; out.flush()?; }
        }
        n += if filter.is_some() { ids.len() } else { b.metas.len() } as u64;
        if let Some(w) = &mut w {
            for i in ids { let m = &b.metas[i as usize - if analyse { from } else { 0 }]; bytes += m.cap as u64; w.packet(m, &b.data[m.off as usize..(m.off + m.cap as u64) as usize])?; if stop.kb.is_some_and(|k| bytes >= k * 1000) || stop.files.is_some_and(|f| w.n > f) { break 'cap; } }
        }
        if left != u64::MAX && n >= [a.count.map(|c| c as u64), stop.pkts].into_iter().flatten().min().unwrap() { break; }
    }
    cap.stop();
    if let Some(w) = &mut w { w.w.flush()?; }
    if show && pr.fields.is_none() { write!(out, "{}", pr.fmt.footer())?; }
    for z in &a.stats { if !stats::run(&s, &s.t.all(), z, &mut out)? { eprintln!("oxshark: no native statistic \"{z}\""); } }
    let d = cap.dropped.load(Ordering::Relaxed);
    eprintln!("{n} packets captured{}", if d > 0 { format!(", {d} dropped") } else { String::new() });
    Ok(())
}

pub fn info(files: &[PathBuf], json: bool) -> Result<()> {
    if files.is_empty() { bail!("give at least one file"); }
    let mut all = vec![];
    for f in files {
        let s = Session::load(f, Prefs::default()).with_context(|| f.display().to_string())?;
        let v = oxshark_core::stats::summary(&s.t);
        if json { all.push(serde_json::Value::Object(v.into_iter().map(|(k, v)| (k.to_lowercase().replace(' ', "_"), v.into())).collect())); }
        else { for (k, v) in v { println!("{:22} {v}", format!("{k}:")); } if files.len() > 1 { println!(); } }
    }
    if json { println!("{}", serde_json::to_string_pretty(&all)?); }
    Ok(())
}

#[derive(clap::Args)]
pub struct Edit {
    input: PathBuf, output: PathBuf,
    /// Packets to act on, e.g. 1-10 25 100-. They are dropped unless --keep is given.
    ranges: Vec<String>,
    /// Keep the listed packets instead of dropping them.
    #[arg(short = 'r', long)] keep: bool,
    /// Keep only packets matching a display filter.
    #[arg(short = 'Y', value_name = "FILTER")] filter: Option<String>,
    /// Truncate packets to this many bytes.
    #[arg(short = 's', value_name = "LEN")] snaplen: Option<u32>,
    /// Remove N bytes from the start (or end, if negative) of each packet.
    #[arg(short = 'C', value_name = "N", allow_hyphen_values = true)] chop: Option<i64>,
    /// Shift timestamps by seconds.
    #[arg(short = 't', value_name = "SECONDS", allow_hyphen_values = true)] shift: Option<f64>,
    /// Drop duplicates seen within the last 5 packets.
    #[arg(short = 'd')] dedup: bool,
    /// Duplicate window in packets.
    #[arg(short = 'D', value_name = "N")] window: Option<usize>,
    /// Keep packets at or after this time (epoch or YYYY-MM-DD HH:MM:SS).
    #[arg(short = 'A', value_name = "TIME")] after: Option<String>,
    /// Keep packets before this time.
    #[arg(short = 'B', value_name = "TIME")] before: Option<String>,
    /// Start a new output file every N packets.
    #[arg(short = 'c', value_name = "N")] split: Option<usize>,
    /// Start a new output file every SECONDS.
    #[arg(short = 'i', value_name = "SECONDS")] interval: Option<f64>,
    /// Sort packets by time.
    #[arg(long)] sort: bool,
    /// Add a comment: NUMBER:TEXT.
    #[arg(short = 'a', value_name = "N:TEXT")] comment: Vec<String>,
    /// Embed a TLS key log so the file decrypts on its own (pcapng).
    #[arg(long, value_name = "FILE")] inject_keys: Option<PathBuf>,
    #[arg(short = 'F', value_name = "TYPE")] file_type: Option<String>,
}
fn in_ranges(r: &[(u32, u32)], n: u32) -> bool { r.iter().any(|(a, b)| n >= *a && n <= *b) }
pub fn edit(e: &Edit) -> Result<()> {
    let s = Session::load(&e.input, Prefs::default())?;
    let t = &s.t;
    let mut ids = t.all();
    if let Some(f) = &e.filter { if let Some(f) = filter::compile(f)? { ids = f.run(t, &ids); } }
    let r: Vec<(u32, u32)> = e.ranges.iter().map(|r| { let (a, b) = r.split_once('-').unwrap_or((r, r)); Ok((if a.is_empty() { 1 } else { a.parse()? }, if b.is_empty() { u32::MAX } else { b.parse()? })) }).collect::<Result<_>>().context("ranges look like 5, 1-10 or 100-")?;
    if !r.is_empty() { ids.retain(|i| in_ranges(&r, i + 1) == e.keep); }
    for (x, after) in [(&e.after, true), (&e.before, false)] { if let Some(x) = x {
        let f = filter::compile(&format!("frame.time {} \"{x}\"", if after { ">=" } else { "<" }))?.unwrap(); ids = f.run(t, &ids);
    } }
    let win = e.window.unwrap_or(if e.dedup { 5 } else { 0 });
    if win > 0 { let mut last: std::collections::VecDeque<&[u8]> = Default::default(); ids.retain(|i| { let d = t.frame(*i); if last.contains(&d) { return false; } last.push_back(d); if last.len() >= win.max(2) { last.pop_front(); } true }); }
    if e.sort { ids.sort_by_key(|i| t.pkts[*i as usize].ts); }
    let mut comments = t.side.comments.clone();
    for c in &e.comment { let (n, x) = c.split_once(':').context("comments look like 5:text")?; comments.entry(n.parse::<u32>()?.checked_sub(1).context("packets start at 1")?).or_default().push(x.into()); }
    let fmt = match e.file_type.as_deref() { Some(x) => Format::parse(x).context("cannot write that file type")?, None => Format::from_path(&e.output) };
    let shift = e.shift.map_or(0, |s| (s * 1e9) as i64);
    let split = e.split.is_some() || e.interval.is_some();
    let (mut k, mut n, mut start) = (0u32, 0usize, i64::MIN);
    let name = |k: u32| if split { let p = &e.output; p.with_file_name(format!("{}_{k:05}.{}", p.file_stem().unwrap_or_default().to_string_lossy(), p.extension().unwrap_or("pcapng".as_ref()).to_string_lossy())) } else { e.output.clone() };
    let open = |k: u32| -> Result<Writer<Box<dyn Write>>> { let mut w = Writer::new(create(&name(k))?, fmt, &t.side.ifaces)?; if let Some(f) = &e.inject_keys { w.secrets(&std::fs::read_to_string(f)?)?; } Ok(w) };
    let mut w = open(0)?;
    for &i in &ids {
        let m = &t.pkts[i as usize];
        if start == i64::MIN { start = m.ts; }
        if n > 0 && (e.split.is_some_and(|c| n >= c) || e.interval.is_some_and(|s| m.ts - start >= (s * 1e9) as i64)) { w.flush()?; k += 1; n = 0; start = m.ts; w = open(k)?; }
        if m.iface >= capture::RECORD { w.copy(t, i, 0)?; n += 1; continue; }
        let mut d = t.frame(i); let mut len = m.len;
        if let Some(c) = e.chop { let x = (c.unsigned_abs() as usize).min(d.len()); d = if c > 0 { &d[x..] } else { &d[..d.len() - x] }; len -= (x as u32).min(len); }
        if let Some(s) = e.snaplen { d = &d[..d.len().min(s as usize)]; }
        w.packet(m.ts + shift, m.iface, len, d, comments.get(&i).map_or(&[], |c| c))?; n += 1;
    }
    w.flush()?;
    eprintln!("{} of {} packets written to {} file{}", ids.len(), t.pkts.len(), k + 1, if k == 0 { "" } else { "s" });
    Ok(())
}
pub fn merge(out: &Path, files: &[PathBuf], append: bool) -> Result<()> {
    eprintln!("{} packets from {} files", capture::writer::merge(out, files, append)?, files.len());
    Ok(())
}

/// Reads `offset  hex bytes` lines as printed by `od -Ax -tx1`, `xxd -g1`, `hexdump -C` or `oxshark -x`.
pub fn import(file: &Path, out: &Path, link: u16, udp: Option<&str>) -> Result<()> {
    let text = std::fs::read_to_string(file)?;
    let mut pk: Vec<Vec<u8>> = vec![];
    for l in text.lines() {
        let Some((off, rest)) = l.trim_start().split_once(|c: char| c == ' ' || c == ':' || c == '\t') else { continue };
        let (true, Ok(off)) = (off.len() > 2, usize::from_str_radix(off, 16)) else { continue };
        // A wide gap starts the ASCII column; a double space after eight bytes is only a separator.
        let (mut row, mut gap) = (vec![], 0);
        for w in rest.split(' ') {
            if w.is_empty() { gap += 1; continue; }
            if !row.is_empty() && gap > (row.len() == 8) as usize || row.len() == 16 { break; }
            match (w.len(), u8::from_str_radix(w, 16)) { (2, Ok(b)) => row.push(b), _ => break }
            gap = 0;
        }
        if row.is_empty() { continue; }
        if off == 0 { pk.push(vec![]); }
        let Some(p) = pk.last_mut() else { continue };
        if off > p.len() { bail!("packet {}: bytes are missing before offset {off:x}", pk.len()); }
        p.truncate(off); p.extend(row);
    }
    pk.retain(|p| !p.is_empty());
    if pk.is_empty() { bail!("no packets found: each line needs a hex offset followed by hex bytes"); }
    if let Some(u) = udp {
        let (s, d) = u.split_once(',').context("ports look like 5000,53")?; let (s, d): (u16, u16) = (s.trim().parse()?, d.trim().parse()?);
        for p in &mut pk {
            let n = p.len() as u16; if p.len() > 65507 { bail!("packet too long for UDP"); }
            let mut h = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0]; h.extend((n + 28).to_be_bytes()); h.extend([0, 0, 0x40, 0, 64, 17, 0, 0, 10, 1, 1, 1, 10, 2, 2, 2]);
            let sum: u32 = h[14..34].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum(); let c = !((sum & 0xffff) + (sum >> 16)) as u16; h[24..26].copy_from_slice(&c.to_be_bytes());
            h.extend(s.to_be_bytes()); h.extend(d.to_be_bytes()); h.extend((n + 8).to_be_bytes()); h.extend([0, 0]); h.append(p); *p = h;
        }
    }
    let mut w = Writer::new(create(out)?, Format::from_path(out), &[capture::Iface { link: if udp.is_some() { 1 } else { link }, snaplen: 262144, ..Default::default() }])?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos() as i64;
    for (i, p) in pk.iter().enumerate() { w.packet(now + i as i64 * 1000, 0, p.len() as u32, p, &[])?; }
    w.flush()?;
    eprintln!("{} packets written", pk.len());
    Ok(())
}
