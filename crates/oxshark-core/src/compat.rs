//! Locating the optional Wireshark command-line tools.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static ALLOWED: AtomicBool = AtomicBool::new(true);
/// Turns every use of Wireshark's tools on or off for this process.
pub fn allow(on: bool) { ALLOWED.store(on, Ordering::Relaxed); }

/// Path of a Wireshark tool (`sharkd`, `editcap`, ...), or None when it is not installed or not allowed.
pub fn tool(name: &str) -> Option<PathBuf> {
    if !ALLOWED.load(Ordering::Relaxed) { return None; }
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let env = std::env::var_os("OXSHARK_WIRESHARK_DIR").map(PathBuf::from);
    let path = std::env::var_os("PATH").unwrap_or_default();
    env.into_iter().chain(std::env::split_paths(&path))
        .chain(["/Applications/Wireshark.app/Contents/MacOS", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "C:\\Program Files\\Wireshark"].map(PathBuf::from))
        .map(|d| d.join(&exe)).find(|p| p.is_file())
}

/// Client for `sharkd`, Wireshark's JSON-RPC daemon. It supplies dissection, filters and
/// statistics for anything the native engine does not cover. It runs as a separate process.
pub struct Sharkd { helper: Helper, input: ChildStdin, out: mpsc::Receiver<String>, wait: Duration, id: u64, pub version: String, /** Column numbers of Protocol and Info. */ cols: (u64, u64) }
use crate::dissect::Sev;
use crate::view::{Item, PacketView};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value as J};
use crate::helper::{self, Helper};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

impl Sharkd {
    pub fn available() -> bool { tool("sharkd").is_some() }
    pub fn start() -> Result<Sharkd> {
        let bin = tool("sharkd").context("Wireshark's sharkd is not installed")?;
        let mut helper = Helper::spawn(Command::new(bin).arg("-").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()))?;
        let (input, r) = (helper.child.stdin.take().unwrap(), BufReader::new(helper.child.stdout.take().unwrap()));
        let (tx, out) = mpsc::channel();
        std::thread::spawn(move || for l in r.lines() { let Ok(l) = l else { break }; if tx.send(l).is_err() { break; } });
        let mut s = Sharkd { helper, input, out, wait: helper::patience(None), id: 0, version: String::new(), cols: (0, 0) };
        let i = s.call("info", json!({}))?;
        s.version = i["version"].as_str().unwrap_or("").to_string();
        let col = |f: &str| i["columns"].as_array().and_then(|c| c.iter().position(|x| x["format"] == f)).unwrap_or(0) as u64;
        s.cols = (col("%p"), col("%i"));
        Ok(s)
    }
    pub fn open(file: &std::path::Path, keylog: Option<&std::path::Path>) -> Result<Sharkd> {
        let mut s = Sharkd::start()?;
        s.wait = helper::patience(Some(file));
        if let Some(k) = keylog { let _ = s.call("setconf", json!({"name": "tls.keylog_file", "value": k})); }
        s.call("load", json!({"file": std::path::absolute(file)?}))?;
        Ok(s)
    }
    pub fn call(&mut self, method: &str, params: J) -> Result<J> {
        self.id += 1;
        let mut req = json!({"jsonrpc": "2.0", "id": self.id, "method": method});
        if params.as_object().is_some_and(|o| !o.is_empty()) { req["params"] = params; }
        writeln!(self.input, "{req}").and_then(|_| self.input.flush()).context("sharkd is no longer running")?;
        let end = std::time::Instant::now() + self.wait;
        loop {
            let l = match self.out.recv_timeout(end.saturating_duration_since(std::time::Instant::now())) {
                Ok(l) => l,
                Err(mpsc::RecvTimeoutError::Timeout) => { self.helper.stop(); bail!("sharkd did not answer within {} s", self.wait.as_secs()) }
                Err(_) => bail!("sharkd crashed or outgrew its memory limit"),
            };
            let Ok(mut v) = serde_json::from_str::<J>(&l) else { continue };
            if v["id"] != self.id { continue; }
            if let Some(e) = v.get("error") { return Err(anyhow!("{}", e["message"].as_str().unwrap_or("sharkd error"))); }
            return Ok(v["result"].take());
        }
    }
    pub fn check(&mut self, filter: &str) -> Result<()> { self.call("check", json!({"filter": filter})).map(|_| ()) }
    pub fn filter(&mut self, filter: &str) -> Result<Vec<u32>> {
        let r = self.call("frames", json!({"filter": filter}))?;
        Ok(r.as_array().map(|a| a.iter().filter_map(|f| f["num"].as_u64()).map(|n| n as u32 - 1).collect()).unwrap_or_default())
    }
    /// Protocol and Info text of `n` consecutive frames.
    pub fn summaries(&mut self, from: u32, n: u32) -> Result<Vec<(String, String)>> {
        let mut p = json!({"limit": n, "column0": self.cols.0, "column1": self.cols.1});
        if from > 0 { p["skip"] = from.into(); } // Zero is rejected.
        let r = self.call("frames", p)?;
        let g = |x: &J, i: usize| x["c"][i].as_str().unwrap_or("").to_string();
        Ok(r.as_array().into_iter().flatten().map(|x| (g(x, 0), g(x, 1))).collect())
    }
    /// [`Sharkd::summaries`] for scattered packets, given in ascending order.
    pub fn rows(&mut self, ids: &[u32]) -> Result<Vec<(u32, String, String)>> {
        let mut o = Vec::with_capacity(ids.len());
        // Fetching a few unwanted rows is cheaper than another round trip.
        for run in ids.chunk_by(|a, b| b - a < 16) {
            let v = self.summaries(run[0], run[run.len() - 1] - run[0] + 1)?;
            let mut v: Vec<_> = v.into_iter().map(Some).collect();
            for &i in run { if let Some((p, x)) = v.get_mut((i - run[0]) as usize).and_then(Option::take) { o.push((i, p, x)); } }
        }
        Ok(o)
    }
    pub fn view(&mut self, i: u32) -> Result<PacketView> {
        let r = self.call("frame", json!({"frame": i + 1, "proto": true, "bytes": true}))?;
        let mut v = PacketView { engine: "Wireshark", ..Default::default() };
        v.sources.push(("Frame".into(), unbase64(r["bytes"].as_str().unwrap_or(""))));
        for d in r["ds"].as_array().into_iter().flatten() { v.sources.push((d["name"].as_str().unwrap_or("Data").into(), unbase64(d["bytes"].as_str().unwrap_or("")))); }
        fn walk(n: &J, depth: u8, v: &mut PacketView) {
            for x in n.as_array().into_iter().flatten() {
                let l = x["l"].as_str().unwrap_or("").to_string();
                v.items.push(Item {
                    value: l.split_once(": ").map_or(String::new(), |p| p.1.into()), label: l, depth, src: x["ds"].as_u64().unwrap_or(0) as usize,
                    off: x["h"][0].as_u64().unwrap_or(0) as usize, len: x["h"][1].as_u64().unwrap_or(0) as usize,
                    name: x["fn"].as_str().unwrap_or("").into(), filter: x["f"].as_str().map(Into::into),
                    sev: match x["s"].as_str() { Some("Error") => Some(Sev::Error), Some("Warning") => Some(Sev::Warn), Some("Note") => Some(Sev::Note), Some("Chat") => Some(Sev::Chat), _ => None }, desc: String::new(),
                });
                if depth < 200 { walk(&x["n"], depth + 1, v); }
            }
        }
        walk(&r["tree"], 0, &mut v);
        Ok(v)
    }
    pub fn tap(&mut self, tap: &str, filter: &str) -> Result<J> {
        let mut p = json!({"tap0": tap}); if !filter.is_empty() { p["filter"] = filter.into(); }
        Ok(self.call("tap", p)?["taps"][0].take())
    }
    /// Every statistic the installed Wireshark offers, as (menu name, tap).
    pub fn taps(&mut self) -> Result<Vec<(String, String)>> {
        let r = self.call("info", json!({}))?;
        let mut v = vec![];
        if let Some(o) = r.as_object() { for (group, a) in o { for x in a.as_array().into_iter().flatten() { if let (Some(n), Some(t)) = (x["name"].as_str(), x["tap"].as_str()) { v.push((format!("{}/{n}", match group.as_str() { "stats" => "Statistics", "convs" => "Conversations", "eo" => "Export objects", "srt" => "Service response time", "rtd" => "Response time delay", "seqa" => "Sequence", "taps" => "Other", "follow" => "Follow", g => g }), t.to_string())); } } } }
        v.sort(); Ok(v)
    }
}

pub fn unbase64(s: &str) -> Vec<u8> {
    let (mut o, mut acc, mut n) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for c in s.bytes() {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' | b'-' => 62, b'/' | b'_' => 63, _ => continue };
        acc = acc << 6 | v as u32; n += 6;
        if n >= 8 { n -= 8; o.push((acc >> n) as u8); acc &= (1 << n) - 1; }
    }
    o
}

/// Converts a capture format only Wireshark reads into pcapng, returning the temporary file.
pub fn convert(file: &std::path::Path) -> Result<PathBuf> {
    let bin = tool("editcap").context("this file format needs Wireshark's editcap, which is not installed")?;
    let out = std::env::temp_dir().join(format!("oxshark-{}-{}.pcapng", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
    std::fs::write(&out, helper::output(Command::new(bin).args(["-F", "pcapng"]).arg(file).arg("-"), helper::patience(Some(file)))?)?;
    Ok(out)
}
