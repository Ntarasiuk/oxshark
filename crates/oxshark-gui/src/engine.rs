//! Background work: loading, capture, filtering, statistics and the optional Wireshark helper process.
use eframe::egui;
use oxshark_core::{capture::live, compat::Sharkd, filter::Filter, view::PacketView, *};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex, RwLock};

pub struct Engine {
    pub s: RwLock<Session>,
    pub loading: AtomicBool,
    pub capturing: AtomicBool,
    pub stop: AtomicBool,
    /// Bumped whenever existing results may be stale.
    pub gen: AtomicU64,
    pub load_us: AtomicU64,
    pub dropped: AtomicU64,
    pub errors: Mutex<Vec<String>>,
    pub ctx: egui::Context,
}
impl Engine {
    pub fn new(ctx: &egui::Context, s: Session) -> Arc<Engine> {
        Arc::new(Engine { s: RwLock::new(s), loading: false.into(), capturing: false.into(), stop: false.into(), gen: 1.into(), load_us: 0.into(), dropped: 0.into(), errors: Default::default(), ctx: ctx.clone() })
    }
    pub fn error(&self, e: impl std::fmt::Display) { self.errors.lock().unwrap().push(e.to_string()); self.ctx.request_repaint(); }
    pub fn growing(&self) -> bool { self.loading.load(Relaxed) || self.capturing.load(Relaxed) }
    /// Opens a file and returns at once; packets appear while indexing continues.
    pub fn open(ctx: &egui::Context, path: PathBuf, prefs: Prefs) -> anyhow::Result<Arc<Engine>> {
        let t0 = std::time::Instant::now();
        let e = Engine::new(ctx, Session::open(&path, prefs)?);
        e.loading.store(true, Relaxed);
        let w = e.clone();
        std::thread::spawn(move || {
            while !w.stop.load(Relaxed) && w.s.write().unwrap().load_batch() { w.ctx.request_repaint(); std::thread::yield_now(); }
            w.load_us.store(t0.elapsed().as_micros() as u64, Relaxed);
            w.loading.store(false, Relaxed); w.gen.fetch_add(1, Relaxed); w.ctx.request_repaint();
        });
        Ok(e)
    }
    pub fn capture(ctx: &egui::Context, opts: &[live::Options], prefs: Prefs) -> anyhow::Result<Arc<Engine>> {
        let cap = live::start(opts)?;
        let mut s = Session::empty(prefs);
        s.t.side.ifaces = cap.ifaces.clone(); s.t.side.info.format = "pcapng";
        let e = Engine::new(ctx, s);
        e.capturing.store(true, Relaxed);
        let w = e.clone();
        std::thread::spawn(move || {
            while !w.stop.load(Relaxed) {
                if let Ok(x) = cap.errors.try_recv() { w.error(x); }
                match cap.rx.recv_timeout(std::time::Duration::from_millis(100)) {
                    Ok(b) => { w.s.write().unwrap().append(b.data, &b.metas); w.ctx.request_repaint(); }
                    Err(mpsc::RecvTimeoutError::Timeout) if cap.running() => {}
                    Err(_) => break,
                }
                w.dropped.store(cap.dropped.load(Relaxed), Relaxed);
            }
            w.capturing.store(false, Relaxed); w.gen.fetch_add(1, Relaxed); w.ctx.request_repaint();
        });
        Ok(e)
    }
}

/// Packets passing the display filter, filled in progressively by a worker.
#[derive(Default)]
pub struct View { pub ids: Mutex<Vec<u32>>, pub upto: AtomicU64, pub done: AtomicBool, pub cancel: AtomicBool, pub us: AtomicU64 }
impl View {
    pub fn start(e: &Arc<Engine>, f: Filter) -> Arc<View> {
        let v = Arc::new(View::default());
        let (e, w) = (e.clone(), v.clone());
        std::thread::spawn(move || {
            let mut busy = std::time::Duration::ZERO;
            while !w.cancel.load(Relaxed) {
                let from = w.upto.load(Relaxed) as u32;
                let grow = e.growing();
                let n = {
                    // Released between chunks so loading and painting are never starved.
                    let s = e.s.read().unwrap();
                    let to = (s.t.pkts.len() as u32).min(from + (1 << 17));
                    if to > from {
                        let t0 = std::time::Instant::now();
                        let hit = f.run(&s.t, &(from..to).collect::<Vec<_>>());
                        busy += t0.elapsed();
                        w.ids.lock().unwrap().extend(hit);
                    }
                    w.upto.store(to as u64, Relaxed); w.us.store(busy.as_micros() as u64, Relaxed);
                    to - from
                };
                e.ctx.request_repaint();
                if n == 0 { if !grow { break; } std::thread::sleep(std::time::Duration::from_millis(30)); }
            }
            w.done.store(true, Relaxed); e.ctx.request_repaint();
        });
        v
    }
}

/// A value computed off the UI thread.
pub struct Job<T> { rx: Option<mpsc::Receiver<T>>, pub val: Option<T> }
impl<T> Default for Job<T> { fn default() -> Self { Job { rx: None, val: None } } }
impl<T: Send + 'static> Job<T> {
    pub fn run(&mut self, ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) {
        let (tx, rx) = mpsc::channel(); let ctx = ctx.clone();
        std::thread::spawn(move || { let _ = tx.send(f()); ctx.request_repaint(); });
        self.rx = Some(rx);
    }
    /// True once, when a new value lands.
    pub fn poll(&mut self) -> bool {
        match self.rx.as_ref().map(|r| r.try_recv()) { Some(Ok(v)) => { self.val = Some(v); self.rx = None; true } Some(Err(mpsc::TryRecvError::Disconnected)) => { self.rx = None; false } _ => false }
    }
    pub fn busy(&self) -> bool { self.rx.is_some() }
}

pub enum Ask { View(u32), Rows(Vec<u32>), Filter(String), Tap(String, String), Taps }
pub enum Reply { View(u32, Box<PacketView>), Rows(Vec<(u32, String, String)>), Filter(String, Result<Vec<u32>, String>), Tap(Box<serde_json::Value>), Taps(Vec<(String, String)>), Fail(String) }
/// Owns a `sharkd` process on its own thread.
pub struct Deep { pub tx: mpsc::Sender<Ask>, pub rx: mpsc::Receiver<Reply> }
impl Deep {
    pub fn start(ctx: &egui::Context, file: PathBuf, keylog: Option<PathBuf>) -> Deep {
        let (tx, arx) = mpsc::channel::<Ask>(); let (rtx, rx) = mpsc::channel(); let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut s: Option<Sharkd> = None;
            while let Ok(mut a) = arx.recv() {
                // Only the newest packet request matters while the user is scrolling.
                let mut rest = vec![];
                while let Ok(n) = arx.try_recv() { if matches!((&a, &n), (Ask::View(_), Ask::View(_))) { a = n; } else { rest.push(n); } }
                for a in std::iter::once(a).chain(rest) {
                    if s.is_none() { match Sharkd::open(&file, keylog.as_deref()) { Ok(x) => s = Some(x), Err(e) => { let _ = rtx.send(Reply::Fail(e.to_string())); ctx.request_repaint(); continue; } } }
                    let d = s.as_mut().unwrap();
                    let r = match a {
                        Ask::View(i) => d.view(i).map(|v| Reply::View(i, Box::new(v))),
                        Ask::Rows(ids) => (|| {
                            let mut o = vec![];
                            for run in ids.chunk_by(|a, b| a + 1 == *b) { o.extend(d.summaries(run[0], run.len() as u32)?.into_iter().zip(run).map(|((p, i), id)| (*id, p, i))); }
                            Ok(Reply::Rows(o))
                        })(),
                        Ask::Filter(f) => { let r = d.filter(&f).map_err(|e| e.to_string()); Ok(Reply::Filter(f, r)) }
                        Ask::Tap(t, f) => d.tap(&t, &f).map(|v| Reply::Tap(Box::new(v))),
                        Ask::Taps => d.taps().map(Reply::Taps),
                    };
                    if let Err(e) = &r { if e.to_string().contains("exited") { s = None; } }
                    let _ = rtx.send(r.unwrap_or_else(|e| Reply::Fail(e.to_string()))); ctx.request_repaint();
                }
            }
        });
        Deep { tx, rx }
    }
}
