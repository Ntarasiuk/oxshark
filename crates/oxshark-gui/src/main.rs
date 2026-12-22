//! oxshark desktop app.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(clippy::type_complexity, clippy::too_many_arguments)]
mod detail; mod engine; mod grid; mod list; mod palette; mod settings; mod theme; mod tools;
use eframe::egui::{self, Key, KeyboardShortcut as Ks, Modifiers as Md, Ui};
use engine::*;
use oxshark_core::{capture::{live, writer}, color, compat, export, filter, names::Names, session::DecodeAs, view::PacketView, Kind, Mode, Prefs};
use settings::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering::Relaxed, Arc};
use theme::*;
use tools::Tool;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub enum Action {
    Goto(u32), Select(u32), Filter(String), Draft(String), Column(String, String), RemoveColumn(usize), Sort(usize), Open(PathBuf), Capture(Vec<live::Options>), Tool(Box<dyn Tool>),
    TopValues(String), GraphField(String), Colour(String), Error(String), Reindex, Colors, Comment(Option<u32>, String), Profile(String), NewProfile(String), Cmd(Cmd),
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Focus { #[default] List, Tree }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmd {
    Open, Merge, Save, SaveShown, SaveMarked, Close, Export(u8), Objects, Quit,
    Find, Goto, Mark, NextMark, PrevMark, MarkShown, UnmarkAll, Ignore, IgnoreShown, UnignoreAll, TimeRef, Comment, FileComment, Prefs, CopySummary, CopyTree, CopyHex,
    Dark, Colorize, Names, Time(u8), ZoomIn, ZoomOut, ZoomReset, SideBySide, Autoscroll, ColorRules, ExpandAll, CollapseAll,
    First, Last, NextInConv, PrevInConv, Back, Forward,
    CapOptions, CapToggle, CapRestart,
    FollowStream, FollowDecrypted, FollowHttp, ConvFilter, DecodeAs, Expert, Firewall, FocusFilter, ClearFilter,
    Props, Hierarchy, Conversations, Endpoints, Lengths, Io, Srt, Flow, TcpGraph, Counts, Taps, Rtp, Sip, Fields, Palette,
}
const C: Md = Md::COMMAND;
const CS: Md = Md { alt: false, ctrl: false, shift: true, mac_cmd: false, command: true };
const fn k(m: Md, k: Key) -> Option<Ks> { Some(Ks::new(m, k)) }
/// Every command, once: menus, shortcuts and the palette are generated from this.
pub const CMDS: &[(&str, &str, Cmd, Option<Ks>)] = &[
    ("File", "Open…", Cmd::Open, k(C, Key::O)), ("File", "Merge captures…", Cmd::Merge, None), ("File", "Save as…", Cmd::Save, k(C, Key::S)), ("File", "Save displayed packets…", Cmd::SaveShown, k(CS, Key::S)), ("File", "Save marked packets…", Cmd::SaveMarked, None),
    ("File", "Export objects…", Cmd::Objects, None), ("File", "Export as text…", Cmd::Export(0), None), ("File", "Export as JSON…", Cmd::Export(1), None), ("File", "Export as CSV…", Cmd::Export(2), None), ("File", "Export as PDML…", Cmd::Export(3), None), ("File", "Export as PSML…", Cmd::Export(4), None), ("File", "Export as Elasticsearch JSON…", Cmd::Export(5), None), ("File", "Export as C arrays…", Cmd::Export(6), None), ("File", "Close", Cmd::Close, k(C, Key::W)), ("File", "Quit", Cmd::Quit, k(C, Key::Q)),
    ("Edit", "Find packet…", Cmd::Find, k(C, Key::F)), ("Edit", "Copy summary", Cmd::CopySummary, k(CS, Key::C)), ("Edit", "Copy details", Cmd::CopyTree, None), ("Edit", "Copy hex dump", Cmd::CopyHex, None),
    ("Edit", "Mark or unmark packet", Cmd::Mark, k(C, Key::M)), ("Edit", "Mark displayed packets", Cmd::MarkShown, None), ("Edit", "Unmark all", Cmd::UnmarkAll, None), ("Edit", "Next mark", Cmd::NextMark, k(CS, Key::N)), ("Edit", "Previous mark", Cmd::PrevMark, k(CS, Key::B)),
    ("Edit", "Ignore or unignore packet", Cmd::Ignore, k(C, Key::D)), ("Edit", "Ignore displayed packets", Cmd::IgnoreShown, None), ("Edit", "Unignore all", Cmd::UnignoreAll, None), ("Edit", "Set or clear time reference", Cmd::TimeRef, k(C, Key::T)), ("Edit", "Comment on packet…", Cmd::Comment, None), ("Edit", "Comment on capture…", Cmd::FileComment, None), ("Edit", "Preferences…", Cmd::Prefs, k(C, Key::Comma)),
    ("View", "Command palette", Cmd::Palette, k(C, Key::K)), ("View", "Dark or light theme", Cmd::Dark, None), ("View", "Colour packet list", Cmd::Colorize, None), ("View", "Colour rules…", Cmd::ColorRules, None), ("View", "Show host names", Cmd::Names, None),
    ("View", "Time: since start", Cmd::Time(0), None), ("View", "Time: of day", Cmd::Time(1), None), ("View", "Time: date and time", Cmd::Time(2), None), ("View", "Time: UTC date and time", Cmd::Time(3), None), ("View", "Time: Unix epoch", Cmd::Time(4), None), ("View", "Time: since previous packet", Cmd::Time(5), None),
    ("View", "Details beside bytes, or stacked", Cmd::SideBySide, None), ("View", "Scroll during live capture", Cmd::Autoscroll, None), ("View", "Expand all details", Cmd::ExpandAll, None), ("View", "Collapse all details", Cmd::CollapseAll, None), ("View", "Zoom in", Cmd::ZoomIn, k(C, Key::Plus)), ("View", "Zoom out", Cmd::ZoomOut, k(C, Key::Minus)), ("View", "Reset zoom", Cmd::ZoomReset, k(C, Key::Num0)),
    ("Go", "Go to packet…", Cmd::Goto, k(C, Key::G)), ("Go", "First packet", Cmd::First, k(C, Key::ArrowUp)), ("Go", "Last packet", Cmd::Last, k(C, Key::ArrowDown)), ("Go", "Next in conversation", Cmd::NextInConv, k(C, Key::Period)), ("Go", "Previous in conversation", Cmd::PrevInConv, k(CS, Key::Period)), ("Go", "Back", Cmd::Back, k(C, Key::OpenBracket)), ("Go", "Forward", Cmd::Forward, k(C, Key::CloseBracket)),
    ("Capture", "Start or stop", Cmd::CapToggle, k(C, Key::E)), ("Capture", "Options…", Cmd::CapOptions, k(CS, Key::E)), ("Capture", "Restart", Cmd::CapRestart, k(C, Key::R)),
    ("Analyze", "Filter bar", Cmd::FocusFilter, k(C, Key::L)), ("Analyze", "Clear filter", Cmd::ClearFilter, k(CS, Key::L)), ("Analyze", "Filter to this conversation", Cmd::ConvFilter, None), ("Analyze", "Follow stream", Cmd::FollowStream, k(CS, Key::F)), ("Analyze", "Follow decrypted stream", Cmd::FollowDecrypted, None), ("Analyze", "Follow HTTP stream", Cmd::FollowHttp, None), ("Analyze", "Decode as…", Cmd::DecodeAs, None), ("Analyze", "Expert information", Cmd::Expert, None), ("Analyze", "Firewall rules…", Cmd::Firewall, None), ("Analyze", "Filter fields…", Cmd::Fields, None),
    ("Statistics", "Capture properties", Cmd::Props, None), ("Statistics", "Protocol hierarchy", Cmd::Hierarchy, None), ("Statistics", "Conversations", Cmd::Conversations, None), ("Statistics", "Endpoints", Cmd::Endpoints, None), ("Statistics", "Packet lengths", Cmd::Lengths, None), ("Statistics", "I/O graph", Cmd::Io, None), ("Statistics", "Service response time", Cmd::Srt, None), ("Statistics", "Flow graph", Cmd::Flow, None), ("Statistics", "TCP stream graphs", Cmd::TcpGraph, None), ("Statistics", "Count field values…", Cmd::Counts, None), ("Statistics", "All Wireshark statistics…", Cmd::Taps, None),
    ("Telephony", "VoIP calls", Cmd::Sip, None), ("Telephony", "RTP streams", Cmd::Rtp, None),
];

/// Above this many packets Wireshark's helper starts only when asked, as it must read the whole file.
const AUTO_DEEP: usize = 300_000;
pub struct Win { id: u64, open: bool, tool: Box<dyn Tool> }
#[derive(Default)]
struct Shot { out: Option<PathBuf>, select: Option<u32>, filter: Option<String>, cmds: Vec<String>, wait: f32, sent: bool, light: bool, since: Option<std::time::Instant>, ready: bool }

pub struct App {
    pub eng: Arc<Engine>, pub set: Settings, profile: String, pub names: Arc<Names>, learn: Job<Names>, pub rules: Vec<color::Rule>, pub rule_fields: Vec<&'static oxshark_core::Field>,
    pub view: Option<Arc<View>>, deep_ids: Option<Vec<u32>>, pub sort: Option<(usize, bool)>, sorted: Job<Vec<u32>>, pub filter: String, applied: String, ferr: Option<filter::FilterError>, fmsg: Option<String>, fpend: bool, comp: palette::Complete, focus_filter: bool,
    pub sel: Option<u32>, hist: Vec<u32>, hpos: usize, pub marked: BTreeSet<u32>, pub ignored: BTreeSet<u32>, pub timeref: BTreeSet<u32>,
    pub list: list::List, pub detail: detail::Detail, pub focus: Focus, pub stick: bool, wins: Vec<Win>, next: u64, pal: Option<palette::Palette>,
    file: Option<PathBuf>, deep_file: Option<PathBuf>, temp: Vec<PathBuf>, deep: Option<Deep>, taps: Vec<(String, String)>, last_cap: Vec<live::Options>, vdone: bool, total: usize, gen: u64, tick: std::time::Instant, devs: Job<Result<Vec<live::Device>, String>>, errors: Vec<String>, dirty: bool, quit: bool, started: bool, job: Job<Result<String, String>>, status: String, shot: Shot,
}

pub fn filter_menu(ui: &mut Ui, f: &str, act: &mut Vec<Action>) {
    ui.set_min_width(200.0);
    if ui.button("Filter to this").clicked() { act.push(Action::Filter(f.into())); ui.close(); }
    if ui.button("Filter this out").clicked() { act.push(Action::Filter(format!("!({f})"))); ui.close(); }
    ui.menu_button("Add to filter", |ui| for (l, op) in [("And", "&&"), ("Or", "||"), ("And not", "&& !")] { if ui.button(l).clicked() { act.push(Action::Filter(format!("\u{1}{op}\u{1}{f}"))); ui.close(); } });
    if ui.button("Put in filter bar").clicked() { act.push(Action::Draft(f.into())); ui.close(); }
}

impl App {
    fn new(cc: &eframe::CreationContext, args: Vec<String>) -> App {
        let (mut shot, mut open, mut a) = (Shot { wait: 0.8, ..Default::default() }, None, args.into_iter());
        while let Some(x) = a.next() { match x.as_str() { "--screenshot" => shot.out = a.next().map(Into::into), "--select" => shot.select = a.next().and_then(|v| v.parse().ok()), "--filter" => shot.filter = a.next(), "--run" => shot.cmds.extend(a.next()), "--wait" => shot.wait = a.next().and_then(|v| v.parse().ok()).unwrap_or(1.0), "--light" => shot.light = true, f if !f.starts_with('-') => open = Some(PathBuf::from(f)), _ => {} } }
        // Development screenshots must not depend on, or change, the user's settings.
        let mut set = if shot.out.is_some() { Settings::default() } else { Settings::load("") };
        if shot.light { set.dark = false; }
        fonts(&cc.egui_ctx); apply(&cc.egui_ctx, set.dark);
        let mut app = App { eng: Engine::new(&cc.egui_ctx, Default::default()), rules: vec![], rule_fields: vec![], names: Arc::new(Names::load()), learn: Job::default(), profile: String::new(), view: None, deep_ids: None, sort: None, sorted: Job::default(), filter: String::new(), applied: String::new(), ferr: None, fmsg: None, fpend: false, comp: Default::default(), focus_filter: false, sel: None, hist: vec![], hpos: 0, marked: Default::default(), ignored: Default::default(), timeref: Default::default(), list: Default::default(), detail: Default::default(), focus: Focus::List, stick: true, wins: vec![], next: 1, pal: None, file: None, deep_file: None, temp: vec![], deep: None, taps: vec![], last_cap: vec![], vdone: true, total: 0, gen: 0, tick: std::time::Instant::now(), devs: Job::default(), errors: vec![], dirty: false, quit: false, started: false, job: Job::default(), status: String::new(), shot, set };
        app.recolor();
        if let Some(p) = open { app.open(&cc.egui_ctx, &p); }
        app
    }
    fn recolor(&mut self) { self.rules = self.set.rules(); let mut f: Vec<&'static oxshark_core::Field> = vec![]; for r in self.rules.iter().filter(|r| r.on) { for x in r.compiled.iter().flat_map(|c| &c.fields) { if !f.iter().any(|y| std::ptr::eq(*y, *x)) { f.push(x); } } } self.rule_fields = f; self.list.cache.clear(); self.list.map_key = Default::default(); }
    fn prefs(&self) -> Prefs {
        Prefs { keylog: self.keylog(), absolute_seq: self.set.absolute_seq, verify_checksums: self.set.verify_checksums, decode_as: self.set.decode_as.iter().map(|d| DecodeAs { kind: match d.0.as_str() { "udp" => Kind::Udp, "sctp" => Kind::Sctp, _ => Kind::Tcp }, port: d.1, proto: d.2.clone() }).collect() }
    }
    fn keylog(&self) -> Option<PathBuf> { if self.set.keylog.is_empty() { std::env::var_os("SSLKEYLOGFILE").map(Into::into) } else { Some(self.set.keylog.clone().into()) } }
    fn reset(&mut self, e: Arc<Engine>) {
        self.eng.stop.store(true, Relaxed); if let Some(v) = &self.view { v.cancel.store(true, Relaxed); }
        self.eng = e; self.view = None; self.deep_ids = None; self.sort = None; self.sorted = Job::default(); self.sel = None; self.hist.clear(); self.hpos = 0; self.marked.clear(); self.ignored.clear(); self.timeref.clear(); self.detail = Default::default(); self.list = Default::default(); self.stick = true; self.deep = None; self.taps.clear(); self.total = 0; self.gen = 0; self.dirty = false; self.started = true; self.status.clear();
        self.file = None; self.deep_file = None; for t in self.temp.drain(..) { let _ = std::fs::remove_file(t); }
        for w in &mut self.wins { w.tool.stale(); }
        if !self.applied.is_empty() { self.apply_filter(); }
    }
    fn open(&mut self, ctx: &egui::Context, p: &Path) {
        let mut temp = None;
        compat::allow(self.set.deep != DeepMode::Never);
        let r = Engine::open(ctx, p.into(), self.prefs()).or_else(|e| { if compat::tool("editcap").is_none() { return Err(e); } let t = compat::convert(p).map_err(|x| anyhow::anyhow!("{e}. Wireshark could not convert it either: {x}"))?; temp = Some(t.clone()); Engine::open(ctx, t, self.prefs()) });
        match r {
            Err(e) => self.errors.push(format!("Could not open {}: {e}", p.display())),
            Ok(e) => {
                self.reset(e); self.deep_file = Some(temp.clone().unwrap_or(p.into())); self.temp.extend(temp); self.file = Some(p.into());
                let p = std::path::absolute(p).unwrap_or(p.into()); self.set.recent.retain(|x| *x != p); self.set.recent.insert(0, p.clone()); self.set.recent.truncate(12); self.store();
                ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!("{} · oxshark", p.file_name().unwrap_or_default().to_string_lossy())));
            }
        }
    }
    fn store(&self) { if self.shot.out.is_none() { self.set.save(&self.profile); } }
    fn capture(&mut self, ctx: &egui::Context, o: Vec<live::Options>) {
        match Engine::capture(ctx, &o, self.prefs()) {
            Ok(e) => { self.reset(e); self.last_cap = o; self.dirty = true; ctx.send_viewport_cmd(egui::ViewportCommand::Title("Live capture · oxshark".into())); }
            Err(e) => { let m = e.to_string(); let hint = if !m.to_lowercase().contains("permission") { "" } else if cfg!(target_os = "macos") { "\n\nmacOS restricts packet capture. Install Wireshark's ChmodBPF helper, or run: sudo chmod o+rw /dev/bpf*" } else if cfg!(target_os = "linux") { "\n\nGive oxshark capture rights: sudo setcap cap_net_raw,cap_net_admin=eip <path to oxshark-gui>" } else { "\n\nInstall Npcap and try again." }; self.errors.push(format!("Could not start the capture: {m}{hint}")); }
        }
        self.store();
    }
    pub fn shown(&self) -> usize { if let Some(s) = &self.sorted.val { s.len() } else if let Some(d) = &self.deep_ids { d.len() } else if let Some(v) = &self.view { v.ids.lock().unwrap().len() } else { self.total } }
    pub fn id_at(&self, k: usize) -> Option<u32> { if let Some(s) = &self.sorted.val { s.get(k).copied() } else if let Some(d) = &self.deep_ids { d.get(k).copied() } else if let Some(v) = &self.view { v.ids.lock().unwrap().get(k).copied() } else { (k < self.total).then_some(k as u32) } }
    /// Row of the nearest displayed packet at or after `id`.
    fn pos_of(&self, id: u32) -> Option<usize> {
        let near = |v: &[u32]| if v.is_empty() { None } else { Some(v.partition_point(|x| *x < id).min(v.len() - 1)) };
        if let Some(s) = &self.sorted.val { s.iter().position(|x| *x == id) } else if let Some(d) = &self.deep_ids { near(d) } else if let Some(v) = &self.view { near(&v.ids.lock().unwrap()) } else { (self.total > 0).then(|| (id as usize).min(self.total - 1)) }
    }
    pub fn sel_pos(&self) -> Option<usize> { self.pos_of(self.sel?) }
    fn shown_ids(&self) -> Option<Vec<u32>> { if let Some(d) = &self.deep_ids { Some(d.clone()) } else { self.view.as_ref().map(|v| v.ids.lock().unwrap().clone()) } }
    fn apply_filter(&mut self) {
        let f = self.filter.trim().to_string();
        if let Some(v) = self.view.take() { v.cancel.store(true, Relaxed); }
        self.deep_ids = None; self.sorted = Job::default(); self.fmsg = None; self.fpend = false; self.applied = f.clone(); self.comp.close(); self.vdone = false;
        if !f.is_empty() { self.set.history.retain(|h| *h != f); self.set.history.insert(0, f.clone()); self.set.history.truncate(40); }
        match filter::compile(&f) {
            Ok(None) => self.ferr = None,
            Ok(Some(c)) => { self.ferr = None; self.view = Some(View::start(&self.eng, c)); }
            // Unknown here may still be known to Wireshark.
            Err(e) => { if self.deep().is_some_and(|d| d.tx.send(Ask::Filter(f)).is_ok()) { self.ferr = None; self.fpend = true; self.deep_ids = Some(vec![]); } else { self.fmsg = Some(e.msg.clone()); self.ferr = Some(e); self.applied.clear(); } }
        }
        self.list.follow_sel = true; self.list.map_key = Default::default(); if let Some((c, d)) = self.sort { self.resort(c, d); }
    }
    fn deep(&mut self) -> Option<&Deep> {
        if self.set.deep == DeepMode::Never || self.eng.growing() || !compat_ok() { return None; }
        if self.deep.is_none() {
            if self.deep_file.is_none() && self.total > 0 {
                let p = std::env::temp_dir().join(format!("oxshark-live-{}-{}.pcapng", std::process::id(), self.next)); self.next += 1;
                let s = self.eng.s.read().unwrap(); if writer::save(&s.t, &s.t.all(), &p, None).is_ok() { self.temp.push(p.clone()); self.deep_file = Some(p); }
            }
            let d = Deep::start(&self.eng.ctx, self.deep_file.clone()?, self.keylog()); let _ = d.tx.send(Ask::Taps); self.deep = Some(d);
        }
        self.deep.as_ref()
    }
    /// Asks Wireshark to name packets the native engine could not, if that is cheap or already running.
    pub fn ask_rows(&mut self, ids: Vec<u32>) {
        if self.deep.is_none() && self.total > AUTO_DEEP { return; }
        if self.deep().is_some_and(|d| d.tx.send(Ask::Rows(ids.clone())).is_ok()) { self.list.deep.extend(ids.into_iter().map(|i| (i, None))); }
    }
    fn resort(&mut self, col: usize, desc: bool) {
        self.sort = Some((col, desc)); let Some(c) = self.set.columns.get(col) else { return };
        if c.field == "%n" && !desc { self.sort = None; self.sorted = Job::default(); return; }
        let (e, field, ids) = (self.eng.clone(), c.field.clone(), self.shown_ids());
        self.sorted.val = None;
        self.sorted.run(&self.eng.ctx, move || {
            #[derive(PartialEq, PartialOrd)] enum K { N(f64), S(String) }
            let s = e.s.read().unwrap(); let t = &s.t; let mut ids = ids.unwrap_or_else(|| t.all());
            match field.as_str() {
                "%n" => {} "%t" => ids.sort_by_key(|i| t.pkts[*i as usize].ts), "%L" => ids.sort_by_key(|i| t.lens(*i).1),
                f => {
                    let fs = oxshark_core::REG.fields.get(f).cloned().unwrap_or_default();
                    let mut v: Vec<(K, u32)> = t.scan(&ids, if f.starts_with('%') { Mode::Columns } else { Mode::Filter }, if f.starts_with('%') { None } else { Some(&fs) }, false, Vec::new, |v: &mut Vec<(K, u32)>, cx| { let k = match f {
                        "%s" => K::S(format!("{:?}", cx.src)), "%d" => K::S(format!("{:?}", cx.dst)), "%p" => K::S(cx.protocol.into()), "%i" => K::S(cx.info.clone()), "%sp" => K::N(cx.sport.unwrap_or(0) as f64), "%dp" => K::N(cx.dport.unwrap_or(0) as f64),
                        _ => match cx.nodes.iter().find(|n| fs.iter().any(|x| std::ptr::eq(*x, n.field))) { None => K::N(f64::NEG_INFINITY), Some(n) => n.val.as_f64().map_or_else(|| K::S(n.val.show(n.field).into_owned()), K::N) } }; v.push((k, cx.pkt)); }).into_iter().flatten().collect();
                    v.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1))); ids = v.into_iter().map(|x| x.1).collect();
                }
            }
            if desc { ids.reverse(); } ids
        });
    }
    fn select(&mut self, id: u32, track: bool) {
        if id as usize >= self.total { return; }
        if track && self.hist.last() != Some(&id) { self.hist.truncate(self.hpos + 1); self.hist.push(id); self.hpos = self.hist.len() - 1; }
        self.sel = Some(id); self.load_detail();
    }
    fn load_detail(&mut self) {
        let Some(id) = self.sel else { return }; let v = PacketView::native(&self.eng.s.read().unwrap().t, id); let part = v.partial;
        let same = self.detail.pkt == Some(id) && self.detail.v.engine == "Wireshark"; if same { return; }
        self.detail.set(id, v); self.detail.waiting = false;
        if (self.set.deep == DeepMode::Always || part && (self.deep.is_some() || self.total <= AUTO_DEEP)) && self.deep().is_some_and(|d| d.tx.send(Ask::View(id)).is_ok()) { self.detail.waiting = true; }
    }
    fn reindex(&mut self, ctx: &egui::Context) {
        let (e, p, ig) = (self.eng.clone(), self.prefs(), self.ignored.clone()); e.loading.store(true, Relaxed); let ctx = ctx.clone(); self.deep = None;
        std::thread::spawn(move || { { let mut s = e.s.write().unwrap(); s.t.ignored = ig.into_iter().collect(); s.reindex(p); } e.loading.store(false, Relaxed); e.gen.fetch_add(1, Relaxed); ctx.request_repaint(); });
        self.store();
    }
    fn tool(&mut self, t: Box<dyn Tool>) { let n = t.title(); if let Some(i) = self.wins.iter().position(|w| w.tool.title() == n) { self.wins.remove(i); } self.wins.push(Win { id: self.next, open: true, tool: t }); self.next += 1; }
    /// Transport stream of the selected packet.
    fn stream(&self) -> Option<(Kind, u32)> { let s = self.eng.s.read().unwrap(); let f = *s.t.flow.get(self.sel? as usize)?; if f == u32::MAX { return None; } let x = s.t.streams.get(f as usize)?; Some((x.kind, x.num)) }
    fn step_conv(&mut self, dir: i32) { let to = { let s = self.eng.s.read().unwrap(); self.sel.and_then(|i| { let f = *s.t.flow.get(i as usize)?; let p = &s.t.streams.get(f as usize)?.pkts; let k = p.binary_search(&i).ok()? as i64 + dir as i64; p.get(usize::try_from(k).ok()?).copied() }) }; if let Some(i) = to { self.select(i, true); self.list.follow_sel = true; } }
    fn save_as(&mut self, ids: Option<Vec<u32>>, whole: bool) {
        let Some(p) = rfd::FileDialog::new().add_filter("pcapng", &["pcapng"]).add_filter("pcap", &["pcap"]).add_filter("compressed pcapng", &["gz", "zst", "lz4"]).set_file_name("capture.pcapng").save_file() else { return };
        // Writing over the mapped source file would corrupt it mid-copy.
        if self.deep_file.as_ref().is_some_and(|f| f.canonicalize().ok() == p.canonicalize().ok() && p.exists()) { self.errors.push("Choose a different name: that file is open.".into()); return; }
        let e = self.eng.clone(); if whole { self.dirty = false; }
        self.job.run(&self.eng.ctx, move || { let s = e.s.read().unwrap(); let ids = ids.unwrap_or_else(|| s.t.all()); writer::save(&s.t, &ids, &p, None).map(|_| format!("Saved {} packets to {}", grid::group(ids.len() as u64), p.display())).map_err(|e| e.to_string()) });
    }
    fn export(&mut self, k: u8) {
        let (f, ext) = [(export::Fmt::Tree, "txt"), (export::Fmt::Json, "json"), (export::Fmt::Csv, "csv"), (export::Fmt::Pdml, "pdml"), (export::Fmt::Psml, "psml"), (export::Fmt::Ek, "ndjson"), (export::Fmt::CArray, "c")][k as usize];
        let Some(p) = rfd::FileDialog::new().set_file_name(format!("packets.{ext}")).save_file() else { return };
        let (e, ids) = (self.eng.clone(), self.shown_ids());
        self.job.run(&self.eng.ctx, move || (|| -> std::io::Result<String> {
            use std::io::Write; let s = e.s.read().unwrap(); let ids = ids.unwrap_or_else(|| s.t.all()); let mut w = std::io::BufWriter::new(std::fs::File::create(&p)?); w.write_all(f.header().as_bytes())?; let mut first = true;
            for c in ids.chunks(8192) { for o in s.t.scan(c, f.mode(), None, false, String::new, |o: &mut String, cx| export::write(o, &s.t, cx, f, Default::default(), cx.pkt == ids[0])) { w.write_all(o.as_bytes())?; } first = false; } let _ = first;
            w.write_all(f.footer().as_bytes())?; w.flush()?; Ok(format!("Exported {} packets to {}", grid::group(ids.len() as u64), p.display())) })().map_err(|e| e.to_string()));
    }
    fn copy(&self, ctx: &egui::Context, f: export::Fmt) { if let Some(i) = self.sel { let s = self.eng.s.read().unwrap(); let mut o = String::new(); s.t.with(i, f.mode(), |cx| export::write(&mut o, &s.t, cx, f, Default::default(), true)); ctx.copy_text(o); } }
    fn conv_filter(&self) -> Option<String> { let (k, n) = self.stream()?; Some(format!("{}.stream == {n}", match k { Kind::Udp => "udp", Kind::Sctp => "sctp", _ => "tcp" })) }

    fn cmd(&mut self, ctx: &egui::Context, c: Cmd, act: &mut Vec<Action>) {
        let toggle = |s: &mut BTreeSet<u32>, i: u32| if !s.remove(&i) { s.insert(i); };
        match c {
            Cmd::Open => if let Some(p) = rfd::FileDialog::new().pick_file() { act.push(Action::Open(p)); },
            Cmd::Merge => if let Some(v) = rfd::FileDialog::new().set_title("Choose captures to merge").pick_files().filter(|v| !v.is_empty()) { let mut v = v; if v.len() == 1 { if let Some(f) = &self.deep_file { v.push(f.clone()); } } if let Some(o) = rfd::FileDialog::new().set_title("Save merged capture").set_file_name("merged.pcapng").save_file() { match writer::merge(&o, &v, false) { Ok(_) => act.push(Action::Open(o)), Err(e) => self.errors.push(e.to_string()) } } },
            Cmd::Save => self.save_as(None, true), Cmd::SaveShown => { let v = self.shown_ids(); self.save_as(v, false) } Cmd::SaveMarked => { let v = self.marked.iter().copied().collect(); self.save_as(Some(v), false) }
            Cmd::Close => { self.reset(Engine::new(ctx, Default::default())); self.started = false; ctx.send_viewport_cmd(egui::ViewportCommand::Title("oxshark".into())); }
            Cmd::Export(k) => self.export(k), Cmd::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close), Cmd::Objects => self.tool(Box::new(tools::Objects::new())),
            Cmd::Find => { let f = self.sel.unwrap_or(0); self.tool(Box::new(tools::Find::new(f))) } Cmd::Goto => self.tool(Box::new(tools::Goto::new())), Cmd::Prefs => self.tool(Box::new(tools::Prefs::new())),
            Cmd::Mark => if let Some(i) = self.sel { toggle(&mut self.marked, i) }, Cmd::UnmarkAll => self.marked.clear(), Cmd::MarkShown => { let v = self.shown_ids().unwrap_or_else(|| (0..self.total as u32).collect()); self.marked.extend(v); }
            Cmd::NextMark => if let Some(i) = self.marked.range(self.sel.map_or(0, |s| s + 1)..).next().copied() { act.push(Action::Goto(i)) }, Cmd::PrevMark => if let Some(i) = self.marked.range(..self.sel.unwrap_or(u32::MAX)).next_back().copied() { act.push(Action::Goto(i)) },
            Cmd::Ignore => if let Some(i) = self.sel { toggle(&mut self.ignored, i); act.push(Action::Reindex) }, Cmd::IgnoreShown => if let Some(v) = self.shown_ids() { self.ignored.extend(v); act.push(Action::Reindex) }, Cmd::UnignoreAll => { self.ignored.clear(); act.push(Action::Reindex) }
            Cmd::TimeRef => if let Some(i) = self.sel { toggle(&mut self.timeref, i); self.list.cache.clear() },
            Cmd::Comment => if let Some(i) = self.sel { let t = self.eng.s.read().unwrap().t.side.comments.get(&i).map_or(String::new(), |c| c.join("\n")); self.tool(Box::new(tools::Note::new(Some(i), t))) },
            Cmd::FileComment => { let t = self.eng.s.read().unwrap().t.side.info.comments.join("\n"); self.tool(Box::new(tools::Note::new(None, t))) }
            Cmd::CopySummary => self.copy(ctx, export::Fmt::Summary), Cmd::CopyTree => ctx.copy_text(self.detail.v.text()), Cmd::CopyHex => self.copy(ctx, export::Fmt::Hex),
            Cmd::Dark => self.set.dark ^= true, Cmd::Colorize => { self.set.colorize ^= true; self.recolor() } Cmd::Names => { self.set.resolve ^= true; self.list.cache.clear() } Cmd::Time(t) => { self.set.time = t; self.list.cache.clear() }
            Cmd::ZoomIn => self.set.zoom = (self.set.zoom + 0.1).min(2.0), Cmd::ZoomOut => self.set.zoom = (self.set.zoom - 0.1).max(0.7), Cmd::ZoomReset => self.set.zoom = 1.0, Cmd::SideBySide => self.set.side_by_side ^= true, Cmd::Autoscroll => self.set.autoscroll ^= true,
            Cmd::ColorRules => self.tool(Box::new(tools::Colors::new())), Cmd::ExpandAll => self.detail.all(true), Cmd::CollapseAll => self.detail.all(false),
            Cmd::First => if let Some(i) = self.id_at(0) { act.push(Action::Goto(i)) }, Cmd::Last => if let Some(i) = self.id_at(self.shown().saturating_sub(1)) { act.push(Action::Goto(i)); self.stick = true; },
            Cmd::NextInConv => self.step_conv(1), Cmd::PrevInConv => self.step_conv(-1),
            Cmd::Back => if self.hpos > 0 { self.hpos -= 1; let i = self.hist[self.hpos]; self.select(i, false); self.list.follow_sel = true; }, Cmd::Forward => if self.hpos + 1 < self.hist.len() { self.hpos += 1; let i = self.hist[self.hpos]; self.select(i, false); self.list.follow_sel = true; },
            Cmd::CapOptions => self.tool(Box::new(tools::CaptureOpts::new())),
            Cmd::CapToggle => if self.eng.capturing.load(Relaxed) { self.eng.stop.store(true, Relaxed) } else if !self.last_cap.is_empty() { let o = self.last_cap.clone(); act.push(Action::Capture(o)) } else {
                match live::devices() { Err(e) => self.errors.push(e.to_string()), Ok(v) => { let pick: Vec<_> = v.iter().filter(|d| self.set.iface.contains(&d.name)).collect(); let pick = if pick.is_empty() { live::default_device(&v).into_iter().collect() } else { pick }; act.push(Action::Capture(pick.iter().map(|d| tools::options(&self.set, d, "")).collect())) } } },
            Cmd::CapRestart => if !self.last_cap.is_empty() { let o = self.last_cap.clone(); act.push(Action::Capture(o)) },
            Cmd::FollowStream | Cmd::FollowDecrypted | Cmd::FollowHttp => match self.stream() { Some((k, n)) => { let tls = { let s = self.eng.s.read().unwrap(); oxshark_core::follow::stream(&s.t, k, n).is_some_and(|x| !oxshark_core::follow::decrypted(&s.t, x).is_empty()) }; self.tool(Box::new(tools::Follow::new(k, n, match c { Cmd::FollowHttp => 2, Cmd::FollowDecrypted => 1, _ => tls as usize }))) } None => self.errors.push("Select a TCP, UDP or SCTP packet first.".into()) },
            Cmd::ConvFilter => if let Some(f) = self.conv_filter() { act.push(Action::Filter(f)) }, Cmd::FocusFilter => self.focus_filter = true, Cmd::ClearFilter => act.push(Action::Filter(String::new())),
            Cmd::DecodeAs => { let (t, p) = self.sel.map_or(("tcp", 0), |i| self.eng.s.read().unwrap().t.with(i, Mode::Columns, |cx| (cx.flows.iter().flatten().last().map_or("tcp", |f| match f.kind { Kind::Udp => "udp", Kind::Sctp => "sctp", _ => "tcp" }), cx.sport.unwrap_or(0).min(cx.dport.unwrap_or(0))))); self.tool(Box::new(tools::Decode::new(t, p))) }
            Cmd::Firewall => if let Some(i) = self.sel { let w = self.eng.s.read().unwrap().t.with(i, Mode::Columns, |cx| tools::Firewall::new((cx.src.to_string(), cx.sport.unwrap_or(0)), (cx.dst.to_string(), cx.dport.unwrap_or(0)), cx.flows.iter().flatten().last().map_or("tcp", |f| if f.kind == Kind::Udp { "udp" } else { "tcp" }).into())); self.tool(Box::new(w)) } else { self.errors.push("Select a packet first.".into()) },
            Cmd::Expert => self.tool(Box::new(tools::expert())), Cmd::Fields => self.tool(Box::new(tools::fields())), Cmd::Props => self.tool(Box::new(tools::properties())), Cmd::Hierarchy => self.tool(Box::new(tools::hierarchy())), Cmd::Conversations => self.tool(Box::new(tools::conversations())), Cmd::Endpoints => self.tool(Box::new(tools::endpoints())), Cmd::Lengths => self.tool(Box::new(tools::lengths())), Cmd::Io => self.tool(Box::new(tools::Io::new(None))), Cmd::Srt => self.tool(Box::new(tools::response_times())), Cmd::Flow => self.tool(Box::new(tools::Flow::new())),
            Cmd::TcpGraph => match self.stream() { Some((Kind::Tcp, n)) => self.tool(Box::new(tools::TcpG::new(n))), _ => self.tool(Box::new(tools::TcpG::new(0))) },
            Cmd::Counts => { let f = self.detail.sel.map_or("http.host".into(), |i| self.detail.v.items[i].name.clone()); self.tool(Box::new(tools::top_values(&f))) }
            Cmd::Taps => { self.deep(); self.tool(Box::new(tools::Taps::new())) } Cmd::Rtp => self.tool(Box::new(tools::rtp())), Cmd::Sip => self.tool(Box::new(tools::sip())), Cmd::Palette => self.pal = Some(Default::default()),
        }
    }
    fn act(&mut self, ctx: &egui::Context, a: Action, more: &mut Vec<Action>) {
        match a {
            Action::Goto(i) => { self.select(i, true); self.list.follow_sel = true; self.stick = false; } Action::Select(i) => self.select(i, true),
            Action::Filter(f) => { self.filter = match f.strip_prefix('\u{1}').and_then(|r| r.split_once('\u{1}')) { Some((op, x)) if !self.filter.trim().is_empty() => format!("({}) {op}({x})", self.filter.trim()), Some((op, x)) => if op.contains('!') { format!("!({x})") } else { x.into() }, None => f }; self.apply_filter(); }
            Action::Draft(f) => { self.filter = f; self.focus_filter = true; }
            Action::Column(t, f) => { let at = self.set.columns.len().saturating_sub(1); self.set.columns.insert(at, Column { title: t, field: f, width: 130.0 }); self.sort = None; self.sorted = Job::default(); self.list.cache.clear(); self.store(); } Action::RemoveColumn(i) => { self.set.columns.remove(i); self.sort = None; self.sorted = Job::default(); self.list.cache.clear(); self.store(); }
            Action::Sort(i) => { match self.sort { Some((c, false)) if c == i => self.resort(i, true), Some((c, true)) if c == i => { self.sort = None; self.sorted = Job::default(); } _ => self.resort(i, false) } self.list.map_key = Default::default(); self.list.follow_sel = true; }
            Action::Open(p) => self.open(ctx, &p), Action::Capture(o) => self.capture(ctx, o), Action::Tool(t) => self.tool(t), Action::TopValues(f) => self.tool(Box::new(tools::top_values(&f))), Action::GraphField(f) => self.tool(Box::new(tools::Io::new(Some(f)))),
            Action::Colour(f) => { let mut r = self.set.rules(); r.insert(0, color::Rule::new(&f, &f, [90, 58, 120], [240, 226, 252])); self.set.colors = color::save(&r); self.recolor(); self.tool(Box::new(tools::Colors::new())); }
            Action::Error(e) => self.errors.push(e), Action::Reindex => self.reindex(ctx), Action::Colors => { self.recolor(); self.store(); }
            Action::Comment(p, t) => { let v: Vec<String> = if t.is_empty() { vec![] } else { vec![t] }; let mut s = self.eng.s.write().unwrap(); match p { Some(i) => { if v.is_empty() { s.t.side.comments.remove(&i); } else { s.t.side.comments.insert(i, v); } } None => s.t.side.info.comments = v } drop(s); self.dirty = true; self.load_detail(); }
            Action::Profile(p) => { self.store(); self.set = Settings::load(&p); self.profile = p; self.recolor(); more.push(Action::Reindex); } Action::NewProfile(p) => { self.profile = p; self.store(); }
            Action::Cmd(c) => self.cmd(ctx, c, more),
        }
    }

    pub fn packet_menu(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        ui.set_min_width(230.0); let Some(i) = self.sel else { return };
        let (src, dst, proto) = self.eng.s.read().unwrap().t.with(i, Mode::Columns, |cx| (cx.src, cx.dst, cx.protocol));
        let af = |a: oxshark_core::Addr| { let f = match a { oxshark_core::Addr::V6(_) => "ipv6.addr", oxshark_core::Addr::V4(_) => "ip.addr", _ => "eth.addr" }; format!("{f} == {a}") };
        ui.menu_button(format!("Source {src}"), |ui| filter_menu(ui, &af(src), act)); ui.menu_button(format!("Destination {dst}"), |ui| filter_menu(ui, &af(dst), act)); let _ = proto;
        for (l, c) in [("Filter to this conversation", Cmd::ConvFilter), ("Follow stream", Cmd::FollowStream), ("TCP stream graphs", Cmd::TcpGraph), ("", Cmd::Open), (if self.marked.contains(&i) { "Unmark" } else { "Mark" }, Cmd::Mark), (if self.ignored.contains(&i) { "Stop ignoring" } else { "Ignore" }, Cmd::Ignore), ("Time reference", Cmd::TimeRef), ("Comment…", Cmd::Comment), ("", Cmd::Open), ("Decode as…", Cmd::DecodeAs), ("Firewall rules…", Cmd::Firewall), ("Copy summary", Cmd::CopySummary), ("Copy details", Cmd::CopyTree), ("Copy hex dump", Cmd::CopyHex)] {
            if l.is_empty() { ui.separator(); } else if ui.button(l).clicked() { act.push(Action::Cmd(c)); ui.close(); } }
    }

    fn poll(&mut self, ctx: &egui::Context, act: &mut Vec<Action>) {
        if let Ok(s) = self.eng.s.try_read() { self.total = s.t.pkts.len(); }
        self.errors.append(&mut self.eng.errors.lock().unwrap());
        if self.sorted.poll() { self.list.follow_sel = true; self.list.map_key = Default::default(); }
        if self.job.poll() { match self.job.val.take() { Some(Ok(s)) => self.status = s, Some(Err(e)) => self.errors.push(e), None => {} } }
        if self.learn.poll() { self.names = Arc::new(self.learn.val.take().unwrap()); self.list.cache.clear(); }
        let g = self.eng.gen.load(Relaxed);
        if g != self.gen && !self.eng.growing() { self.gen = g; self.list.cache.clear(); self.list.deep.clear(); for w in &mut self.wins { w.tool.stale(); } self.detail.pkt = None; self.load_detail(); if !self.applied.is_empty() && self.view.as_ref().is_none_or(|v| v.done.load(Relaxed)) { self.apply_filter(); }
            if self.started { let e = self.eng.clone(); self.learn.run(ctx, move || { let mut n = Names::load(); let s = e.s.read().unwrap(); n.learn(&s.t, &s.t.all()); n }); if self.sel.is_none() && self.total > 0 && !self.stick { act.push(Action::Select(0)); } } }
        // Rows may gain information (reassembly, responses) as later packets arrive.
        if self.eng.growing() && self.tick.elapsed().as_millis() > 1000 { self.tick = std::time::Instant::now(); self.list.cache.clear(); if self.detail.pkt.is_some() { self.load_detail(); } }
        let done = !self.fpend && self.view.as_ref().is_none_or(|v| v.done.load(Relaxed)); if done && !self.vdone { for w in &mut self.wins { w.tool.stale(); } } self.vdone = done;
        let mut got = vec![]; if let Some(d) = &self.deep { while let Ok(r) = d.rx.try_recv() { got.push(r); } }
        for r in got { match r {
            Reply::View(i, v) => { self.detail.waiting = false; if self.sel == Some(i) && !v.items.is_empty() { self.detail.set(i, *v); } }
            Reply::Rows(v) => for (i, p, x) in v { self.list.cache.remove(&i); self.list.deep.insert(i, Some((p, x))); },
            Reply::Filter(f, r) => if f == self.applied { self.fpend = false; match r { Ok(v) => { self.deep_ids = Some(v); self.list.follow_sel = true; if let Some((c, d)) = self.sort { self.resort(c, d); } } Err(m) => { self.deep_ids = None; self.fmsg = Some(m); self.applied.clear(); } } },
            Reply::Taps(v) => self.taps = v, Reply::Tap(v) => for w in &mut self.wins { w.tool.tap(&v); }, Reply::Fail(m) => { self.detail.waiting = false; self.status = format!("Wireshark helper: {m}"); }
        } }
        let drop: Vec<_> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect::<Vec<_>>()); for p in drop.into_iter().take(1) { act.push(Action::Open(p)); }
        let mut hit = vec![]; ctx.input_mut(|i| for (_, _, c, s) in CMDS { if let Some(s) = s { if i.consume_shortcut(s) { hit.push(*c); } } }); act.extend(hit.into_iter().map(Action::Cmd));
        if ctx.input(|i| i.viewport().close_requested()) && self.dirty && !self.quit && self.total > 0 { ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose); self.quit = true; }
    }

    fn top_ui(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        egui::MenuBar::new().ui(ui, |ui| {
            for m in ["File", "Edit", "View", "Go", "Capture", "Analyze", "Statistics", "Telephony"] { ui.menu_button(m, |ui| { ui.set_min_width(240.0);
                for (_, l, c, s) in CMDS.iter().filter(|x| x.0 == m) {
                    let on = match c { Cmd::Colorize => self.set.colorize, Cmd::Names => self.set.resolve, Cmd::Autoscroll => self.set.autoscroll, Cmd::Time(t) => self.set.time == *t, _ => false };
                    let mut b = egui::Button::new(*l).selected(on); if let Some(s) = s { b = b.shortcut_text(ui.ctx().format_shortcut(s)); } if ui.add(b).clicked() { act.push(Action::Cmd(*c)); ui.close(); }
                    if *c == Cmd::Open && !self.set.recent.is_empty() { ui.menu_button("Open recent", |ui| for r in &self.set.recent { if ui.button(r.file_name().unwrap_or_default().to_string_lossy()).on_hover_text(r.display().to_string()).clicked() { act.push(Action::Open(r.clone())); ui.close(); } }); }
                } }); }
        });
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            let p = pal(self.set.dark); let cap = self.eng.capturing.load(Relaxed);
            let b = if cap { egui::Button::new(egui::RichText::new("Stop").color(p.bg)).fill(p.bad) } else { egui::Button::new("Capture") };
            if ui.add(b).on_hover_text(if cap { "Stop capturing" } else { "Capture on your last interface, or the active one" }).clicked() { act.push(Action::Cmd(Cmd::CapToggle)); }
            if ui.button("Options").clicked() { act.push(Action::Cmd(Cmd::CapOptions)); } if ui.button("Open").clicked() { act.push(Action::Cmd(Cmd::Open)); }
            self.filter_ui(ui, act);
        });
        ui.add_space(3.0);
    }
    fn status_ui(&mut self, ui: &mut Ui) {
        let p = pal(self.set.dark);
        ui.horizontal(|ui| {
            let (n, t) = (self.shown() as u64, self.total as u64); let filt = self.view.is_some() || self.deep_ids.is_some();
            ui.label(if filt { format!("{} of {} packets ({:.1}%)", grid::group(n), grid::group(t), n as f64 * 100.0 / t.max(1) as f64) } else { format!("{} packets", grid::group(t)) });
            if !self.marked.is_empty() { ui.colored_label(p.accent, format!("{} marked", self.marked.len())); }
            if let Some(v) = &self.view { let us = v.us.load(Relaxed); ui.colored_label(p.muted, if v.done.load(Relaxed) { format!("filtered in {:.1} ms", us as f64 / 1e3) } else { "filtering…".into() }); }
            if self.fpend { ui.spinner(); ui.colored_label(p.muted, "Wireshark is filtering…"); }
            if self.eng.capturing.load(Relaxed) { ui.colored_label(p.ok, "● capturing"); let d = self.eng.dropped.load(Relaxed); if d > 0 { ui.colored_label(p.warn, format!("{} dropped", grid::group(d))); } }
            else if self.eng.loading.load(Relaxed) { let f = self.eng.s.try_read().map_or(0.0, |s| s.progress()); ui.add(egui::ProgressBar::new(f).desired_width(140.0).desired_height(10.0)); }
            else if self.eng.load_us.load(Relaxed) > 0 { ui.colored_label(p.muted, format!("loaded in {:.0} ms", self.eng.load_us.load(Relaxed) as f64 / 1e3)); }
            if self.job.busy() { ui.spinner(); }
            ui.colored_label(p.muted, &self.status);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let (Some(i), true) = (self.sel, self.detail.v.partial && !self.detail.waiting && self.set.deep != DeepMode::Never && compat_ok()) { if ui.small_button("Decode with Wireshark").clicked() && self.deep().is_some_and(|d| d.tx.send(Ask::View(i)).is_ok()) { self.detail.waiting = true; } }
                if self.detail.pkt.is_some() { ui.colored_label(p.muted, if self.detail.waiting { "asking Wireshark…" } else if self.detail.v.engine == "Wireshark" { "decoded by Wireshark" } else if self.detail.v.partial { "partly decoded" } else { "decoded by oxshark" }); }
                if let Some(i) = self.detail.sel.and_then(|s| self.detail.v.items.get(s)) { ui.label(egui::RichText::new(format!("{}  {} bytes", i.name, i.len)).font(mono(11.5))); }
                if !self.profile.is_empty() { ui.colored_label(p.muted, &self.profile); }
            });
        });
    }
    fn start_ui(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        let p = pal(self.set.dark); self.devs.poll(); if self.devs.val.is_none() && !self.devs.busy() { self.devs.run(ui.ctx(), || live::devices().map_err(|e| e.to_string())); }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| { let w = ui.available_width().min(880.0); ui.horizontal(|ui| { ui.add_space(((ui.available_width() - w) / 2.0).max(24.0)); ui.vertical(|ui| {
            ui.set_width(w - 40.0); ui.add_space(48.0); ui.label(egui::RichText::new("oxshark").font(prop(34.0))); ui.colored_label(p.muted, "Open a capture, drop one here, or start capturing."); ui.add_space(22.0);
            ui.columns(2, |c| {
                c[0].heading("Recent captures"); c[0].add_space(6.0); if self.set.recent.is_empty() { c[0].colored_label(p.muted, "Nothing opened yet."); }
                for r in &self.set.recent { let size = std::fs::metadata(r).map(|m| m.len()); let b = c[0].add_enabled(size.is_ok(), egui::Button::new(r.file_name().unwrap_or_default().to_string_lossy()).frame(false)).on_hover_text(r.display().to_string()); if b.clicked() { act.push(Action::Open(r.clone())); } }
                c[0].add_space(8.0); c[0].horizontal(|ui| if ui.button("Open a capture…").clicked() { act.push(Action::Cmd(Cmd::Open)); });
                c[1].heading("Capture from"); c[1].add_space(6.0);
                match &self.devs.val { None => { c[1].spinner(); } Some(Err(e)) => { c[1].colored_label(p.bad, e); } Some(Ok(v)) => { let best = live::default_device(v).map(|d| d.name.clone()); let mut v: Vec<_> = v.iter().filter(|d| d.up && (d.extcap.is_some() || d.addrs.iter().any(|a| a.contains('.')))).collect(); v.sort_by_key(|d| Some(&d.name) != best.as_ref());
                    for d in v { c[1].horizontal(|ui| { if ui.button(egui::RichText::new(&d.name).font(mono(12.5))).clicked() { self.set.iface = vec![d.name.clone()]; act.push(Action::Capture(vec![tools::options(&self.set, d, "")])); } ui.colored_label(p.muted, if d.desc.is_empty() { d.addrs.iter().find(|a| a.contains('.')).cloned().unwrap_or_default() } else { d.desc.clone() }); }); } } }
                c[1].add_space(8.0); c[1].horizontal(|ui| if ui.button("Capture options…").clicked() { act.push(Action::Cmd(Cmd::CapOptions)); });
            });
            ui.add_space(28.0); for (l, c) in [("Every command and field", Cmd::Palette), ("Filter bar", Cmd::FocusFilter), ("Find packet", Cmd::Find)] { if let Some(s) = CMDS.iter().find(|x| x.2 == c).and_then(|x| x.3) { ui.horizontal(|ui| { ui.label(egui::RichText::new(ui.ctx().format_shortcut(&s)).font(mono(12.0))); ui.colored_label(p.muted, l); }); } }
        }); }); });
    }
    fn shoot(&mut self, ctx: &egui::Context, act: &mut Vec<Action>) {
        if self.shot.out.is_none() || self.shot.sent { return; } ctx.request_repaint();
        if self.started && self.eng.loading.load(Relaxed) { return; }
        if !self.shot.ready { self.shot.ready = true; self.shot.since = Some(std::time::Instant::now());
            if let Some(f) = self.shot.filter.take() { act.push(Action::Filter(f)); } if let Some(i) = self.shot.select { act.push(Action::Goto(i.saturating_sub(1))); }
            for c in std::mem::take(&mut self.shot.cmds) { if let Some(x) = CMDS.iter().find(|x| format!("{:?}", x.2).eq_ignore_ascii_case(&c)) { act.push(Action::Cmd(x.2)); } } return; }
        if self.shot.since.is_some_and(|s| s.elapsed().as_secs_f32() > self.shot.wait) { self.shot.sent = true; let p = self.shot.out.clone().unwrap(); let c2 = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |i| { let b: Vec<u8> = i.pixels().iter().flat_map(|p| p.to_array()).collect(); if let Err(e) = image::save_buffer(&p, &b, i.resolution()[0] as u32, i.resolution()[1] as u32, image::ColorType::Rgba8) { eprintln!("{e}"); } c2.send_viewport_cmd(egui::ViewportCommand::Close); }))); }
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut Ui, _: &mut eframe::Frame) {
        let ctx = root.ctx().clone(); let mut act = vec![]; let (dark, zoom) = (self.set.dark, self.set.zoom);
        self.poll(&ctx, &mut act); self.shoot(&ctx, &mut act);
        if self.pal.is_some() { self.palette_ui(&ctx, &mut act); }
        egui::Panel::top("top").show(root, |ui| self.top_ui(ui, &mut act));
        if self.started {
            egui::Panel::bottom("status").show(root, |ui| self.status_ui(ui));
            let h = root.available_height(); let bare = egui::Frame::NONE;
            egui::Panel::bottom("detail").resizable(true).default_size(h * 0.45).min_size(80.0).frame(bare).show(root, |ui| {
                if self.set.side_by_side || ui.available_width() > 900.0 { egui::Panel::right("hex").resizable(true).default_size(560.0).min_size(200.0).frame(bare).show(ui, |ui| self.hex_ui(ui)); egui::CentralPanel::default().frame(bare).show(ui, |ui| self.tree_ui(ui, &mut act)); }
                else { egui::Panel::bottom("hexb").resizable(true).default_size(h * 0.18).min_size(60.0).frame(bare).show(ui, |ui| self.hex_ui(ui)); egui::CentralPanel::default().frame(bare).show(ui, |ui| self.tree_ui(ui, &mut act)); }
            });
            egui::CentralPanel::default().frame(bare).show(root, |ui| self.list_ui(ui, &mut act));
        } else { egui::CentralPanel::default().show(root, |ui| self.start_ui(ui, &mut act)); }

        // Tool windows borrow the rest of the app, so they are taken out while drawing.
        let mut wins = std::mem::take(&mut self.wins); let mut set = self.set.clone();
        { let shown = || self.shown_ids(); let p = pal(self.set.dark);
          for w in &mut wins { let mut open = w.open; let sz = w.tool.size();
            egui::Window::new(w.tool.title()).id(egui::Id::unique(("tool", w.id))).open(&mut open).default_size(sz).default_pos(egui::pos2(110.0 + (w.id % 6) as f32 * 26.0, 90.0 + (w.id % 6) as f32 * 26.0)).show(&ctx, |ui| { if sz[1] > 200.0 { ui.set_min_size(egui::vec2(260.0, 120.0)); }
                w.tool.ui(ui, &mut tools::Env { eng: &self.eng, p, act: &mut act, names: self.names.clone(), set: &mut set, shown: &shown, deep: self.deep.as_ref(), taps: &self.taps, ready: !self.fpend && !self.eng.loading.load(Relaxed) && self.view.as_ref().is_none_or(|v| v.done.load(Relaxed) || self.eng.growing()) }) });
            w.open = open && !w.tool.done(); } }
        if ctx.input(|i| i.key_pressed(Key::Escape)) && !self.comp.visible() && self.pal.is_none() { wins.pop(); }
        let edited = set.keylog != self.set.keylog || set.colors != self.set.colors || set.resolve != self.set.resolve; if set.resolve != self.set.resolve { self.list.cache.clear(); }
        self.set = set; wins.retain(|w| w.open); wins.append(&mut self.wins); self.wins = wins; if edited { self.store(); }

        if let Some(e) = self.errors.first().cloned() { egui::Modal::new(egui::Id::unique("err")).show(&ctx, |ui| { ui.set_max_width(460.0); ui.label(e); ui.add_space(8.0); if ui.button("OK").clicked() || ui.input(|i| i.key_pressed(Key::Enter) || i.key_pressed(Key::Escape)) { self.errors.remove(0); } }); }
        if self.quit { egui::Modal::new(egui::Id::unique("quit")).show(&ctx, |ui| { ui.label("This capture has unsaved changes."); ui.add_space(8.0); ui.horizontal(|ui| { if ui.button("Save…").clicked() { self.quit = false; act.push(Action::Cmd(Cmd::Save)); } if ui.button("Quit without saving").clicked() { self.dirty = false; ctx.send_viewport_cmd(egui::ViewportCommand::Close); } if ui.button("Cancel").clicked() { self.quit = false; } }); }); }
        while !act.is_empty() { for a in std::mem::take(&mut act) { self.act(&ctx, a, &mut act); } ctx.request_repaint(); }
        if self.set.dark != dark { apply(&ctx, self.set.dark); self.list.cache.clear(); self.store(); }
        if self.set.zoom != zoom || ctx.zoom_factor() != self.set.zoom { ctx.set_zoom_factor(self.set.zoom); }
    }
    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) { self.eng.stop.store(true, Relaxed); self.store(); for t in &self.temp { let _ = std::fs::remove_file(t); } }
}

fn compat_ok() -> bool { static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new(); *OK.get_or_init(compat::Sharkd::available) }

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") { println!("oxshark-gui {}", env!("CARGO_PKG_VERSION")); return Ok(()); }
    let o = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_inner_size([1360.0, 860.0]).with_min_inner_size([640.0, 420.0]).with_drag_and_drop(true).with_title("oxshark").with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).unwrap_or_default()), ..Default::default() };
    eframe::run_native("oxshark", o, Box::new(|cc| Ok(Box::new(App::new(cc, args)))))
}
