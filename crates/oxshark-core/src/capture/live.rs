//! Live capture through libpcap/Npcap and Wireshark-compatible extcap helpers.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};

#[derive(Clone, Debug, Default)]
pub struct Device { pub name: String, pub desc: String, pub addrs: Vec<String>, pub up: bool, pub loopback: bool, pub extcap: Option<std::path::PathBuf> }

#[derive(Clone, Debug)]
pub struct Options { pub iface: String, pub filter: String, pub promisc: bool, pub monitor: bool, pub snaplen: i32, pub buffer_mb: i32, pub extcap: Option<std::path::PathBuf>, pub extcap_args: Vec<String> }
impl Default for Options { fn default() -> Self { Options { iface: String::new(), filter: String::new(), promisc: true, monitor: false, snaplen: 262144, buffer_mb: 16, extcap: None, extcap_args: vec![] } } }

/// A group of captured packets sharing one data buffer.
pub struct Batch { pub iface: u16, pub data: Vec<u8>, pub metas: Vec<PktMeta> }

pub struct Capture {
    pub ifaces: Vec<Iface>,
    pub rx: mpsc::Receiver<Batch>,
    pub errors: mpsc::Receiver<String>,
    stop: Arc<AtomicBool>,
    pub dropped: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

pub fn devices() -> Result<Vec<Device>> {
    let mut v: Vec<Device> = pcap::Device::list()?.into_iter().map(|d| Device {
        up: d.flags.is_up(), loopback: d.flags.is_loopback(), addrs: d.addresses.iter().map(|a| a.addr.to_string()).collect(),
        desc: d.desc.unwrap_or_default(), name: d.name, extcap: None,
    }).collect();
    for bin in extcap_bins() {
        let Ok(o) = std::process::Command::new(&bin).arg("--extcap-interfaces").output() else { continue };
        for l in String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.starts_with("interface")) {
            let g = |k: &str| l.split(&format!("{{{k}=")).nth(1).and_then(|s| s.split('}').next()).unwrap_or("").to_string();
            v.push(Device { name: g("value"), desc: g("display"), up: true, extcap: Some(bin.clone()), ..Default::default() });
        }
    }
    Ok(v)
}
/// The interface most likely to carry the user's traffic.
pub fn default_device(d: &[Device]) -> Option<&Device> {
    let routable = |d: &&Device| d.up && !d.loopback && d.addrs.iter().any(|a| a.parse::<std::net::Ipv4Addr>().is_ok_and(|a| !a.is_link_local() && !a.is_loopback()));
    d.iter().find(routable).or(d.first())
}
fn extcap_bins() -> Vec<std::path::PathBuf> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_default();
    [home.join(".config/oxshark/extcap"), home.join(".local/lib/wireshark/extcap"), "/Applications/Wireshark.app/Contents/MacOS/extcap".into(), "/usr/lib/wireshark/extcap".into(), "/usr/lib/x86_64-linux-gnu/wireshark/extcap".into()]
        .iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()
}
/// Checks a BPF capture filter without opening a device.
pub fn check_filter(f: &str) -> Result<(), String> {
    pcap::Capture::dead(pcap::Linktype::ETHERNET).and_then(|c| c.compile(f, true).map(|_| ())).map_err(|e| e.to_string())
}

pub fn start(opts: &[Options]) -> Result<Capture> {
    let (tx, rx) = mpsc::sync_channel::<Batch>(256);
    let (etx, errors) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicU64::new(0));
    let (mut ifaces, mut threads) = (vec![], vec![]);
    for (i, o) in opts.iter().enumerate() {
        let (tx, etx, stop, dropped, i) = (tx.clone(), etx.clone(), stop.clone(), dropped.clone(), i as u16);
        if let Some(bin) = &o.extcap { ifaces.push(start_extcap(bin, o, i, tx, etx, stop, &mut threads)?); continue; }
        #[cfg_attr(windows, allow(unused_mut))]
        let mut c = pcap::Capture::from_device(o.iface.as_str())?.promisc(o.promisc).snaplen(o.snaplen).buffer_size(o.buffer_mb << 20).timeout(50);
        #[cfg(not(windows))]
        { c = c.precision(pcap::Precision::Nano); }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        { c = c.rfmon(o.monitor); }
        // Not every platform can deliver nanosecond stamps.
        let (mut c, nano) = match c.open() {
            Ok(c) => (c, cfg!(not(windows))),
            Err(_) => { let c = pcap::Capture::from_device(o.iface.as_str())?.promisc(o.promisc).snaplen(o.snaplen).buffer_size(o.buffer_mb << 20).timeout(50); (c.open().with_context(|| format!("cannot capture on {}", o.iface))?, false) }
        };
        if !o.filter.is_empty() { c.filter(&o.filter, true).with_context(|| format!("capture filter {:?}", o.filter))?; }
        ifaces.push(Iface { link: c.get_datalink().0 as u16, snaplen: o.snaplen as u32, name: o.iface.clone(), filter: o.filter.clone(), tsres: TsRes { per_sec: 1_000_000_000, offset: 0 }, ..Default::default() });
        threads.push(std::thread::spawn(move || {
            let mut b = Batch { iface: i, data: vec![], metas: vec![] };
            let mut last = std::time::Instant::now();
            while !stop.load(Ordering::Relaxed) {
                match c.next_packet() {
                    Ok(p) => {
                        let sub = p.header.ts.tv_usec as i64 * if nano { 1 } else { 1000 };
                        b.metas.push(PktMeta { ts: p.header.ts.tv_sec as i64 * 1_000_000_000 + sub, off: b.data.len() as u64, cap: p.data.len() as u32, len: p.header.len, iface: i, chunk: 0 });
                        b.data.extend_from_slice(p.data);
                    }
                    Err(pcap::Error::TimeoutExpired) => {}
                    Err(pcap::Error::NoMorePackets) => break,
                    Err(e) => { let _ = etx.send(e.to_string()); break; }
                }
                if !b.metas.is_empty() && (last.elapsed().as_millis() >= 40 || b.data.len() > 4 << 20) {
                    if tx.send(std::mem::replace(&mut b, Batch { iface: i, data: vec![], metas: vec![] })).is_err() { return; }
                    last = std::time::Instant::now();
                    if let Ok(s) = c.stats() { dropped.store((s.dropped + s.if_dropped) as u64, Ordering::Relaxed); }
                }
            }
            if !b.metas.is_empty() { let _ = tx.send(b); }
        }));
    }
    Ok(Capture { ifaces, rx, errors, stop, dropped, threads })
}

#[cfg(unix)]
fn start_extcap(bin: &Path, o: &Options, i: u16, tx: mpsc::SyncSender<Batch>, etx: mpsc::Sender<String>, stop: Arc<AtomicBool>, threads: &mut Vec<std::thread::JoinHandle<()>>) -> Result<Iface> {
    let dir = std::env::temp_dir().join(format!("oxshark-extcap-{}-{i}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    if !std::process::Command::new("mkfifo").arg(&dir).status()?.success() { bail!("cannot create extcap fifo"); }
    let mut child = std::process::Command::new(bin).args(["--capture", "--extcap-interface", &o.iface, "--fifo"]).arg(&dir).args(&o.extcap_args)
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn()?;
    let link = std::process::Command::new(bin).args(["--extcap-interface", &o.iface, "--extcap-dlts"]).output().ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).split("{number=").nth(1).and_then(|s| s.split('}').next().and_then(|n| n.parse().ok()))).unwrap_or(1);
    threads.push(std::thread::spawn(move || {
        // Opening the read side blocks until the helper connects, so do it off the caller's thread.
        let (dtx, drx) = mpsc::channel::<Vec<u8>>();
        let d2 = dir.clone();
        std::thread::spawn(move || {
            let Ok(mut f) = std::fs::File::open(&d2) else { return };
            let mut b = vec![0; 1 << 16];
            while let Ok(n) = f.read(&mut b) { if n == 0 || dtx.send(b[..n].to_vec()).is_err() { break; } }
        });
        let (mut buf, mut side, mut p) = (Vec::new(), Side::default(), None::<Parser>);
        while !stop.load(Ordering::Relaxed) {
            match drx.recv_timeout(std::time::Duration::from_millis(100)) {
                Ok(d) => buf.extend(d), Err(mpsc::RecvTimeoutError::Timeout) => continue, Err(_) => break,
            }
            if p.is_none() && buf.len() >= 32 { match Parser::new(&buf, &mut side) { Ok(x) => p = Some(x), Err(e) => { let _ = etx.send(e.to_string()); break; } } }
            if let Some(ps) = &mut p {
                let mut metas = vec![];
                ps.next(&buf, 0, &mut metas, usize::MAX, 0, &mut side);
                if !metas.is_empty() {
                    for m in &mut metas { m.iface = i; }
                    let used = ps.pos; let rest = buf.split_off(used); ps.pos = 0;
                    if tx.send(Batch { iface: i, data: std::mem::replace(&mut buf, rest), metas }).is_err() { break; }
                }
            }
        }
        let _ = child.kill();
        if let Ok(o) = child.wait_with_output() { let e = String::from_utf8_lossy(&o.stderr); if !e.trim().is_empty() { let _ = etx.send(e.trim().to_string()); } }
        let _ = std::fs::remove_file(&dir);
    }));
    Ok(Iface { link, name: o.iface.clone(), ..Default::default() })
}
#[cfg(not(unix))]
fn start_extcap(_: &Path, _: &Options, _: u16, _: mpsc::SyncSender<Batch>, _: mpsc::Sender<String>, _: Arc<AtomicBool>, _: &mut Vec<std::thread::JoinHandle<()>>) -> Result<Iface> { bail!("extcap needs a Unix system") }

impl Capture {
    pub fn stop(&self) { self.stop.store(true, Ordering::Relaxed); }
    pub fn running(&self) -> bool { self.threads.iter().any(|t| !t.is_finished()) }
}
impl Drop for Capture { fn drop(&mut self) { self.stop(); } }
