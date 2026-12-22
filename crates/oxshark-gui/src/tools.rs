//! Everything that opens in its own window.
use crate::{engine::*, grid::{f, group, Cell, Grid}, settings::*, theme::*, Action};
use eframe::egui::{self, Align2, Color32, Sense, Stroke, Ui};
use egui_plot::{Bar, BarChart, Legend, Line, Plot, PlotPoints, Points};
use oxshark_core::{capture::live, color::Rule, follow, names::Names, objects, stats::{self, Agg, Level}, Kind, Mode, Tables, REG};
use std::sync::Arc;

/// What a tool window may touch.
pub struct Env<'a> { pub eng: &'a Arc<Engine>, pub p: Palette, pub act: &'a mut Vec<Action>, pub names: Arc<Names>, pub set: &'a mut Settings, pub shown: &'a dyn Fn() -> Option<Vec<u32>>, pub deep: Option<&'a Deep>, pub taps: &'a [(String, String)], /** False while a filter is still running. */ pub ready: bool }
impl Env<'_> {
    /// Runs `g` over the displayed (or all) packets on a worker thread.
    fn job<T: Send + 'static>(&self, ctx: &egui::Context, j: &mut Job<T>, all: bool, g: impl FnOnce(&Tables, &[u32]) -> T + Send + 'static) {
        if !all && !self.ready { return ctx.request_repaint(); }
        let ids = if all { None } else { (self.shown)() }; let e = self.eng.clone();
        j.run(ctx, move || { let s = e.s.read().unwrap(); let ids = ids.unwrap_or_else(|| s.t.all()); g(&s.t, &ids) });
    }
}
pub trait Tool { fn title(&self) -> String; fn size(&self) -> [f32; 2] { [820.0, 520.0] } fn ui(&mut self, ui: &mut Ui, e: &mut Env); /** Called when the capture was re-indexed or replaced. */ fn stale(&mut self) {} /** Delivers the answer to a Wireshark tap request. */ fn tap(&mut self, _v: &serde_json::Value) {} fn done(&self) -> bool { false } }
fn spin(ui: &mut Ui) { ui.centered_and_justified(|ui| ui.spinner()); }

type Make = Arc<dyn Fn(&Tables, &[u32], usize, &str, &Names) -> Grid + Send + Sync>;
/// Any statistic that is a table, optionally split into tabs and taking one text parameter.
pub struct Table { title: String, tabs: Vec<String>, grids: Vec<Job<Grid>>, tab: usize, make: Make, param: Option<(&'static str, String)>, all: bool, note: &'static str, scoped: bool, extra: Option<Extra> }
type Extra = fn(&mut Ui, &Grid, &mut Env);
impl Table {
    pub fn new(title: &str, tabs: &[&str], make: impl Fn(&Tables, &[u32], usize, &str, &Names) -> Grid + Send + Sync + 'static) -> Table {
        let n = tabs.len().max(1);
        Table { title: title.into(), tabs: tabs.iter().map(|s| s.to_string()).collect(), grids: (0..n).map(|_| Job::default()).collect(), tab: 0, make: Arc::new(make), param: None, all: false, note: "", scoped: true, extra: None }
    }
    fn note(mut self, s: &'static str) -> Self { self.note = s; self }
    fn fixed(mut self) -> Self { self.scoped = false; self }
}
impl Tool for Table {
    fn title(&self) -> String { self.title.clone() }
    fn stale(&mut self) { for g in &mut self.grids { *g = Job::default(); } }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        ui.horizontal(|ui| {
            for (i, t) in self.tabs.iter().enumerate() { let n = self.grids[i].val.as_ref().map_or(String::new(), |g| format!(" · {}", group(g.rows.len() as u64))); if ui.selectable_label(self.tab == i, format!("{t}{n}")).clicked() { self.tab = i; } }
            if let Some((l, v)) = &mut self.param { ui.label(*l); if ui.add(egui::TextEdit::singleline(v).desired_width(220.0).font(mono(12.0))).lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { self.grids[self.tab] = Job::default(); } }
            if self.scoped { ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { if ui.button("Refresh").clicked() { self.grids[self.tab] = Job::default(); } if ui.checkbox(&mut self.all, "Ignore display filter").changed() { for g in &mut self.grids { *g = Job::default(); } } }); }
        });
        if !self.note.is_empty() { ui.colored_label(e.p.muted, self.note); }
        let j = &mut self.grids[self.tab]; j.poll();
        if j.val.is_none() {
            if !j.busy() { let (m, t, a, n) = (self.make.clone(), self.tab, self.param.as_ref().map_or(String::new(), |p| p.1.clone()), e.names.clone()); e.job(ui.ctx(), j, self.all, move |tb, ids| m(tb, ids, t, &a, &n)); }
            return spin(ui);
        }
        let g = j.val.as_mut().unwrap();
        if let Some(x) = self.extra { x(ui, g, e); }
        ui.push_id(self.tab, |ui| g.ui(ui, &e.p, e.act));
    }
}
fn host(n: &Names, a: oxshark_core::Addr) -> String { let h = n.host(a); let s = a.to_string(); if h == s { s } else { format!("{h} ({s})") } }
fn secs(t: &Tables, ts: i64) -> Cell { f((ts - t.first_ts()) as f64 / 1e9, 6) }
pub fn properties() -> Table { Table::new("Capture properties", &[], |t, _, _, _, _| { let mut g = Grid::new(&[("Property", 220.0), ("Value", 560.0)]); for (k, v) in stats::summary(t) { g.push(vec![k.into(), v.into()], String::new()); } g }).fixed() }
pub fn hierarchy() -> Table { Table::new("Protocol hierarchy", &[], |t, ids, _, _, _| {
    let mut g = Grid::new(&[("Protocol", 300.0), ("Packets", 90.0), ("% packets", 80.0), ("Bytes", 110.0), ("% bytes", 80.0), ("End packets", 90.0), ("End bytes", 110.0)]);
    let h = stats::hierarchy(t, ids); let (tp, tb) = (ids.len().max(1) as f64, h.iter().filter(|x| x.depth == 0).map(|x| x.bytes).sum::<u64>().max(1) as f64);
    for x in h { g.indent.push(x.depth); g.push(vec![x.label.into(), x.pkts.into(), f(x.pkts as f64 * 100.0 / tp, 1), x.bytes.into(), f(x.bytes as f64 * 100.0 / tb, 1), x.end_pkts.into(), x.end_bytes.into()], x.name); }
    g }) }
const LEVELS: [&str; 6] = ["Ethernet", "IPv4", "IPv6", "TCP", "UDP", "SCTP"];
pub fn conversations() -> Table { let mut w = Table::new("Conversations", &LEVELS, |t, ids, tab, _, n| {
    let l = Level::ALL[tab]; let ports = tab >= 3;
    let mut head = vec![("Address A", 210.0)]; if ports { head.push(("Port A", 60.0)); } head.push(("Address B", 210.0)); if ports { head.push(("Port B", 60.0)); head.push(("Protocol", 80.0)); }
    head.extend([("Packets", 75.0), ("Bytes", 95.0), ("A → B pkts", 80.0), ("A → B bytes", 95.0), ("B → A pkts", 80.0), ("B → A bytes", 95.0), ("Start", 90.0), ("Duration", 90.0), ("A → B bits/s", 95.0), ("B → A bits/s", 95.0)]);
    let mut g = Grid::new(&head); g.sort = Some((if ports { 6 } else { 3 }, true));
    for c in stats::conversations(t, ids, l) {
        let d = c.duration(); let bps = |b: u64| if d > 0.0 { ((b as f64 * 8.0 / d) as u64).into() } else { Cell::from("") };
        let mut r: Vec<Cell> = vec![host(n, c.a).into()]; let port = |p: u16| Cell { s: p.to_string(), n: Some(p as f64) };
        if ports { r.push(port(c.pa)); } r.push(host(n, c.b).into()); if ports { r.push(port(c.pb)); r.push(c.app.into()); }
        r.extend([c.total_pkts().into(), c.total_bytes().into(), c.pkts[0].into(), c.bytes[0].into(), c.pkts[1].into(), c.bytes[1].into(), secs(t, c.start), f(d, 4), bps(c.bytes[0]), bps(c.bytes[1])]);
        g.push(r, c.filter(l));
    }
    g }); w.tab = 1; w }
pub fn endpoints() -> Table { let mut w = Table::new("Endpoints", &LEVELS, |t, ids, tab, _, n| {
    let ports = tab >= 3; let mut head = vec![("Address", 260.0)]; if ports { head.push(("Port", 60.0)); }
    head.extend([("Packets", 80.0), ("Bytes", 100.0), ("Sent pkts", 80.0), ("Sent bytes", 100.0), ("Received pkts", 90.0), ("Received bytes", 100.0)]); if n.has_geo() { head.push(("Location", 200.0)); }
    let mut g = Grid::new(&head); g.sort = Some((if ports { 3 } else { 2 }, true));
    for x in stats::endpoints(&stats::conversations(t, ids, Level::ALL[tab])) {
        let mut r: Vec<Cell> = vec![host(n, x.addr).into()]; if ports { r.push(Cell { s: x.port.to_string(), n: Some(x.port as f64) }); }
        r.extend([(x.tx_pkts + x.rx_pkts).into(), (x.tx_bytes + x.rx_bytes).into(), x.tx_pkts.into(), x.tx_bytes.into(), x.rx_pkts.into(), x.rx_bytes.into()]);
        if n.has_geo() { r.push(n.geo(x.addr).unwrap_or_default().into()); }
        let field = ["eth.addr", "ip.addr", "ipv6.addr", "ip.addr", "ip.addr", "ip.addr"][tab]; let field = if tab >= 3 && matches!(x.addr, oxshark_core::Addr::V6(_)) { "ipv6.addr" } else { field };
        let mut fl = format!("{field} == {}", x.addr); if ports { fl += &format!(" && {}.port == {}", ["tcp", "udp", "sctp"][tab - 3], x.port); }
        g.push(r, fl);
    }
    g }); w.tab = 1; w }
pub fn lengths() -> Table { Table::new("Packet lengths", &[], |t, ids, _, _, _| { let mut g = Grid::new(&[("Range", 200.0), ("Packets", 110.0), ("Share %", 90.0), ("Average", 100.0)]); let n = ids.len().max(1) as f64;
    for (r, c, b) in stats::packet_lengths(t, ids) { let fl = r.split_once('-').map_or(String::new(), |(a, z)| format!("frame.len >= {} && frame.len <= {}", a.trim(), z.trim())); g.push(vec![r.into(), c.into(), f(c as f64 * 100.0 / n, 2), f(if c > 0 { b as f64 / c as f64 } else { 0.0 }, 1)], fl); } g }) }
pub fn response_times() -> Table { Table::new("Service response time", &[], |t, ids, _, _, _| { let mut g = Grid::new(&[("Protocol", 100.0), ("Operation", 260.0), ("Calls", 80.0), ("Min ms", 85.0), ("Median ms", 85.0), ("Mean ms", 85.0), ("95% ms", 85.0), ("99% ms", 85.0), ("Max ms", 85.0)]); g.sort = Some((2, true));
    for x in stats::response_times(t, ids) { let s = &x.s; g.push(vec![x.proto.into(), x.op.clone().into(), s.n.into(), f(s.min * 1e3, 3), f(s.p50 * 1e3, 3), f(s.avg * 1e3, 3), f(s.p95 * 1e3, 3), f(s.p99 * 1e3, 3), f(s.max * 1e3, 3)], x.proto.to_lowercase()); } g }).note("Time from each request to its response, for every protocol that pairs them.") }
pub fn expert() -> Table { Table::new("Expert information", &[], |t, ids, _, _, _| { let mut g = Grid::new(&[("Severity", 80.0), ("Protocol", 90.0), ("Group", 110.0), ("Summary", 420.0), ("Count", 70.0), ("First packet", 90.0)]);
    let mut v = stats::experts(t, ids); v.sort_by_key(|x| (std::cmp::Reverse(x.sev), std::cmp::Reverse(x.pkts.len())));
    for x in v { let first = x.pkts.first().copied().unwrap_or(0); g.gotos.push(first); g.push(vec![x.sev.name().into(), x.proto.into(), x.group.into(), x.msg.clone().into(), (x.pkts.len() as u64).into(), (first as u64 + 1).into()], format!("_ws.expert.message == \"{}\"", x.msg.replace('\\', "\\\\").replace('"', "\\\""))); } g }).note("Click a row to jump to its first packet; double-click to filter.") }
pub fn top_values(field: &str) -> Table { let mut w = Table::new("Value counts", &[], |t, ids, _, a, _| { let mut g = Grid::new(&[("Value", 420.0), ("Count", 90.0), ("Share %", 80.0)]); g.sort = Some((1, true));
    let (v, num) = stats::top_values(t, ids, a.trim()); let tot = v.iter().map(|x| x.count).sum::<u64>().max(1) as f64;
    if let Some(n) = num { g.push(vec![format!("min {:.3}   median {:.3}   mean {:.3}   95% {:.3}   max {:.3}", n.min, n.p50, n.avg, n.p95, n.max).into(), n.n.into(), f(100.0, 2)], String::new()); }
    for x in v { g.push(vec![x.value.into(), x.count.into(), f(x.count as f64 * 100.0 / tot, 2)], x.filter); } g }); w.param = Some(("Field", field.into())); w }
pub fn rtp() -> Table { let mut w = Table::new("RTP streams", &[], |t, ids, _, _, _| { let mut g = Grid::new(&[("Source", 170.0), ("Destination", 170.0), ("SSRC", 90.0), ("Payload", 110.0), ("Packets", 70.0), ("Lost", 60.0), ("Lost %", 60.0), ("Max delta ms", 95.0), ("Mean jitter ms", 100.0), ("Max jitter ms", 95.0), ("Duration s", 85.0)]);
    for x in stats::rtp_streams(t, ids) { g.gotos.push(x.ids.first().copied().unwrap_or(0)); let ip = if matches!(x.src, oxshark_core::Addr::V6(_)) { "ipv6" } else { "ip" };
        g.push(vec![format!("{}:{}", x.src, x.sport).into(), format!("{}:{}", x.dst, x.dport).into(), format!("0x{:08x}", x.ssrc).into(), x.payload.into(), x.pkts.into(), Cell { s: x.lost.to_string(), n: Some(x.lost as f64) }, f(x.lost.max(0) as f64 * 100.0 / (x.pkts as f64 + x.lost.max(0) as f64).max(1.0), 1), f(x.max_delta, 3), f(x.mean_jitter, 3), f(x.max_jitter, 3), f((x.end - x.start) as f64 / 1e9, 2)],
            format!("rtp.ssrc == 0x{:08x} && {ip}.src == {} && udp.srcport == {}", x.ssrc, x.src, x.sport)); } g }).note("G.711 streams can be saved as audio: select one, then Save as WAV.");
    w.extra = Some(|ui, g, e| { if ui.add_enabled(g.selected().is_some_and(|i| g.rows[i][3].s.contains("711")), egui::Button::new("Save as WAV…")).clicked() { if let (Some(i), Some(p)) = (g.selected(), rfd::FileDialog::new().set_file_name("stream.wav").save_file()) { let s = e.eng.s.read().unwrap(); if let Err(x) = wav(&s.t, &g.filters[i], g.rows[i][3].s.contains('A') || g.rows[i][3].s.to_lowercase().contains("pcma"), &p) { e.act.push(Action::Error(x.to_string())); } } } }); w }
fn wav(t: &Tables, filter: &str, alaw: bool, p: &std::path::Path) -> anyhow::Result<()> {
    let fl = oxshark_core::filter::compile(filter).ok().flatten().ok_or_else(|| anyhow::anyhow!("cannot select the stream"))?;
    let ids = fl.run(t, &t.all()); let mut pcm: Vec<i16> = vec![]; let mut first = None;
    let mu = |b: u8| { let b = !b; let v = ((((b & 15) as i32) << 3) + 0x84) << ((b >> 4) & 7); (if b & 128 != 0 { 0x84 - v } else { v - 0x84 }) as i16 };
    let al = |b: u8| { let b = b ^ 0x55; let (s, m) = ((b >> 4) & 7, ((b & 15) as i32) << 4); let v = if s == 0 { m + 8 } else { (m + 0x108) << (s - 1) }; (if b & 128 != 0 { v } else { -v }) as i16 };
    for i in ids { t.with(i, Mode::Full, |cx| {
        let get = |n: &str| cx.nodes.iter().find(|x| x.field.name == n);
        let (Some(ts), Some(pay)) = (get("rtp.timestamp").and_then(|n| n.val.as_u64()), get("rtp.payload")) else { return };
        let base = *first.get_or_insert(ts as u32);
        let at = (ts as u32).wrapping_sub(base) as usize; if at > 8000 * 3600 * 6 { return; }
        let d = &cx.sources[pay.src as usize].1[pay.off as usize..(pay.off + pay.len) as usize];
        if pcm.len() < at + d.len() { pcm.resize(at + d.len(), 0); }
        for (k, b) in d.iter().enumerate() { pcm[at + k] = if alaw { al(*b) } else { mu(*b) }; }
    }); }
    let n = pcm.len() as u32 * 2; let mut o = Vec::with_capacity(n as usize + 44);
    o.extend(b"RIFF"); o.extend((36 + n).to_le_bytes()); o.extend(b"WAVEfmt "); o.extend(16u32.to_le_bytes()); o.extend([1, 0, 1, 0]); o.extend(8000u32.to_le_bytes()); o.extend(16000u32.to_le_bytes()); o.extend([2, 0, 16, 0]); o.extend(b"data"); o.extend(n.to_le_bytes()); for s in pcm { o.extend(s.to_le_bytes()); }
    std::fs::write(p, o)?; Ok(())
}
pub fn sip() -> Table { Table::new("VoIP calls", &[], |t, ids, _, _, _| { let mut g = Grid::new(&[("Start", 90.0), ("Stop", 90.0), ("From", 220.0), ("To", 220.0), ("State", 100.0), ("Packets", 70.0), ("Call-ID", 260.0)]);
    for c in stats::sip_calls(t, ids) { g.gotos.push(c.pkts.first().copied().unwrap_or(0)); g.push(vec![secs(t, c.start), secs(t, c.end), c.from.into(), c.to.into(), c.state.into(), (c.pkts.len() as u64).into(), c.id.clone().into()], format!("sip.Call-ID == \"{}\"", c.id)); } g }) }
pub fn fields() -> Table { Table::new("Filter fields", &[], |_, _, _, _, _| { let mut g = Grid::new(&[("Field", 320.0), ("Description", 320.0), ("Type", 110.0)]);
    let mut v: Vec<_> = REG.fields.iter().filter(|(k, _)| !k.starts_with('_')).collect(); v.sort_by_key(|x| x.0);
    for (k, fs) in v { if let Some(x) = fs.first() { g.push(vec![(*k).into(), x.label.into(), format!("{:?}", x.ty).into()], k.to_string()); } } g }).fixed().note("Fields decoded natively. Other Wireshark fields also work in filters when Wireshark is installed.") }

pub struct Objects { job: Job<(Grid, Vec<objects::Object>)>, prev: Option<usize>, tex: Option<egui::TextureHandle> }
impl Objects { pub fn new() -> Self { Objects { job: Job::default(), prev: None, tex: None } } }
impl Tool for Objects {
    fn title(&self) -> String { "Export objects".into() }
    fn stale(&mut self) { *self = Objects::new(); }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        self.job.poll();
        if self.job.val.is_none() { if !self.job.busy() { e.job(ui.ctx(), &mut self.job, false, |t, ids| {
            let mut o = objects::http(t, ids); o.extend(objects::tftp(t, ids)); o.sort_by_key(|x| x.pkt);
            let mut g = Grid::new(&[("Packet", 70.0), ("Protocol", 70.0), ("Host", 180.0), ("Content type", 150.0), ("Size", 90.0), ("Name", 300.0)]);
            for x in &o { g.gotos.push(x.pkt); g.push(vec![(x.pkt as u64 + 1).into(), x.proto.into(), x.host.clone().into(), x.ctype.clone().into(), (x.data.len() as u64).into(), x.name.clone().into()], format!("frame.number == {}", x.pkt + 1)); }
            (g, o) }); } return spin(ui); }
        let (g, o) = self.job.val.as_mut().unwrap();
        ui.horizontal(|ui| {
            let sel = g.selected();
            if ui.add_enabled(sel.is_some(), egui::Button::new("Save…")).clicked() { let x = &o[sel.unwrap()]; if let Some(p) = rfd::FileDialog::new().set_file_name(objects::safe_name(&x.name)).save_file() { if let Err(m) = std::fs::write(p, &x.data) { e.act.push(Action::Error(m.to_string())); } } }
            if ui.add_enabled(!o.is_empty(), egui::Button::new("Save all…")).clicked() { if let Some(d) = rfd::FileDialog::new().pick_folder() { if let Err(m) = objects::save_all(o, &d) { e.act.push(Action::Error(m.to_string())); } } }
            ui.colored_label(e.p.muted, "Files are saved exactly as captured. Treat them as untrusted.");
        });
        if self.prev != g.selected() { self.prev = g.selected(); self.tex = self.prev.and_then(|i| image::load_from_memory(&o[i].data).ok()).map(|i| { let i = i.thumbnail(640, 640).to_rgba8(); ui.ctx().load_texture("obj", egui::ColorImage::from_rgba_unmultiplied([i.width() as usize, i.height() as usize], &i), Default::default()) }); }
        if let Some(i) = self.prev { egui::Panel::bottom("objprev").resizable(true).default_size(160.0).show(ui, |ui| match &self.tex {
            Some(t) => { ui.add(egui::Image::new(t).max_size(ui.available_size())); }
            None => { egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| ui.monospace(String::from_utf8_lossy(&o[i].data[..o[i].data.len().min(4096)]).to_string())); }
        }); }
        g.ui(ui, &e.p, e.act);
    }
}

pub struct Io { series: Vec<Series>, interval: usize, log: bool, secs: f64 }
struct Series { on: bool, name: String, filter: String, agg: Agg, field: String, bars: bool, job: Job<Result<Vec<f64>, String>> }
const STEPS: [(f64, &str); 9] = [(0.001, "1 ms"), (0.01, "10 ms"), (0.1, "100 ms"), (1.0, "1 s"), (10.0, "10 s"), (60.0, "1 min"), (600.0, "10 min"), (3600.0, "1 h"), (0.0, "Auto")];
pub const HUES: [Color32; 6] = [Color32::from_rgb(0x4f, 0x9d, 0xe8), Color32::from_rgb(0xe8, 0x83, 0x3a), Color32::from_rgb(0x3f, 0xb5, 0x7c), Color32::from_rgb(0xd6, 0x5c, 0x9e), Color32::from_rgb(0xc9, 0xa2, 0x27), Color32::from_rgb(0x9b, 0x7f, 0xe0)];
impl Io {
    pub fn new(field: Option<String>) -> Io {
        let s = |on, n: &str, fl: &str, agg, fd: &str| Series { on, name: n.into(), filter: fl.into(), agg, field: fd.into(), bars: false, job: Job::default() };
        let series = match field { Some(x) => vec![s(true, &x, "", Agg::Avg, &x)], None => vec![s(true, "All packets", "", Agg::Packets, ""), s(true, "TCP errors", "tcp.analysis.flags && !tcp.analysis.window_update", Agg::Packets, "")] };
        Io { series, interval: 8, log: false, secs: 1.0 }
    }
}
impl Tool for Io {
    fn title(&self) -> String { "I/O graph".into() }
    fn stale(&mut self) { for s in &mut self.series { s.job = Job::default(); } }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        if let Ok(s) = e.eng.s.try_read() { let d = s.t.pkts.last().map_or(0.0, |m| (m.ts - s.t.first_ts()) as f64 / 1e9); let was = self.secs; self.secs = if self.interval == 8 { STEPS[..8].iter().map(|x| x.0).find(|x| d / x <= 1200.0).unwrap_or(3600.0) } else { STEPS[self.interval].0.max(d / 2e6) }; if was != self.secs { for s in &mut self.series { s.job = Job::default(); } } }
        ui.horizontal(|ui| {
            egui::ComboBox::from_label("Interval").selected_text(STEPS[self.interval].1).show_ui(ui, |ui| for (i, x) in STEPS.iter().enumerate() { ui.selectable_value(&mut self.interval, i, x.1); });
            ui.checkbox(&mut self.log, "Log scale");
            if ui.button("Add series").clicked() { self.series.push(Series { on: true, name: format!("Series {}", self.series.len() + 1), filter: String::new(), agg: Agg::Packets, field: String::new(), bars: false, job: Job::default() }); }
            if ui.button("Copy as CSV").clicked() { let v: Vec<_> = self.series.iter().filter(|s| s.on).filter_map(|s| Some((s, s.job.val.as_ref()?.as_ref().ok()?))).collect(); let mut o = "time".to_string(); for (s, _) in &v { o += &format!(",\"{}\"", s.name.replace('"', "\"\"")); } o.push('\n'); for i in 0..v.iter().map(|x| x.1.len()).max().unwrap_or(0) { o += &format!("{}", i as f64 * self.secs); for (_, d) in &v { o += &format!(",{}", d.get(i).copied().unwrap_or(0.0)); } o.push('\n'); } ui.ctx().copy_text(o); }
        });
        let mut del = None;
        egui::Grid::new("ios").num_columns(7).show(ui, |ui| {
            for (i, s) in self.series.iter_mut().enumerate() {
                let mut ch = false;
                ui.checkbox(&mut s.on, ""); ui.colored_label(HUES[i % 6], "■"); ui.add_sized([130.0, 20.0], egui::TextEdit::singleline(&mut s.name));
                ch |= ui.add_sized([270.0, 20.0], egui::TextEdit::singleline(&mut s.filter).hint_text("Display filter").font(mono(12.0))).lost_focus();
                egui::ComboBox::from_id_salt(("agg", i)).selected_text(format!("{:?}", s.agg)).show_ui(ui, |ui| for a in [Agg::Packets, Agg::Bytes, Agg::Bits, Agg::Sum, Agg::Avg, Agg::Min, Agg::Max, Agg::Count] { ch |= ui.selectable_value(&mut s.agg, a, format!("{a:?}")).changed(); });
                let need = !matches!(s.agg, Agg::Packets | Agg::Bytes | Agg::Bits);
                ch |= ui.add_enabled_ui(need, |ui| ui.add_sized([140.0, 20.0], egui::TextEdit::singleline(&mut s.field).hint_text("Field").font(mono(12.0))).lost_focus()).inner;
                ui.horizontal(|ui| { ui.checkbox(&mut s.bars, "Bars"); if ui.button("Remove").clicked() { del = Some(i); } });
                ui.end_row();
                if ch { s.job = Job::default(); }
                s.job.poll();
                if s.on && s.job.val.is_none() && !s.job.busy() { let (fl, a, fd, st) = (s.filter.clone(), s.agg, s.field.trim().to_string(), (self.secs * 1e9) as i64); e.job(ui.ctx(), &mut s.job, true, move |t, all| {
                    let ids; let ids = match oxshark_core::filter::compile(&fl) { Ok(None) => all, Ok(Some(f)) => { ids = f.run(t, all); &ids } Err(x) => return Err(x.msg) };
                    Ok(stats::io_graph(t, ids, st, a, (!fd.is_empty()).then_some(fd.as_str()))) }); }
            }
        });
        if let Some(i) = del { self.series.remove(i); }
        for s in &self.series { if let Some(Err(m)) = &s.job.val { ui.colored_label(e.p.bad, format!("{}: {m}", s.name)); } }
        let log = self.log; let y = |v: f64| if log { v.max(0.0).ln_1p() / std::f64::consts::LN_10 } else { v };
        let r = Plot::new("io").grid_color(e.p.muted.gamma_multiply(0.35)).include_y(0.0).legend(Legend::default()).x_axis_label("Seconds").allow_scroll(false).y_axis_formatter(move |m, _| { let v = if log { 10f64.powf(m.value) - 1.0 } else { m.value }; if v >= 1e9 { format!("{:.1}G", v / 1e9) } else if v >= 1e6 { format!("{:.1}M", v / 1e6) } else if v >= 1e4 { format!("{:.0}k", v / 1e3) } else { format!("{v:.4}").trim_end_matches('0').trim_end_matches('.').into() } }).show(ui, |pu| {
            for (i, s) in self.series.iter().enumerate().filter(|s| s.1.on) { let Some(Ok(d)) = &s.job.val else { continue };
                if s.bars { pu.bar_chart(BarChart::new(&s.name, d.iter().enumerate().map(|(k, v)| Bar::new((k as f64 + 0.5) * self.secs, y(*v)).width(self.secs)).collect()).color(HUES[i % 6])); }
                else { pu.line(Line::new(&s.name, d.iter().enumerate().map(|(k, v)| [k as f64 * self.secs, y(*v)]).collect::<PlotPoints>()).color(HUES[i % 6]).width(1.5)); } }
            pu.response().clicked().then(|| pu.pointer_coordinate()).flatten()
        });
        if let Some(q) = r.inner { goto_time(e, q.x); }
    }
}
fn goto_time(e: &mut Env, x: f64) { let s = e.eng.s.read().unwrap(); let want = s.t.first_ts() + (x * 1e9) as i64; let i = s.t.pkts.partition_point(|m| m.ts < want).min(s.t.pkts.len().saturating_sub(1)); e.act.push(Action::Goto(i as u32)); }

pub struct TcpG { stream: u32, dir: u8, kind: usize, job: Job<Option<stats::TcpGraph>> }
impl TcpG { pub fn new(stream: u32) -> Self { TcpG { stream, dir: 0, kind: 0, job: Job::default() } } }
impl Tool for TcpG {
    fn title(&self) -> String { "TCP stream graphs".into() }
    fn stale(&mut self) { self.job = Job::default(); }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        ui.horizontal(|ui| {
            ui.label("Stream"); if ui.add(egui::DragValue::new(&mut self.stream)).changed() { self.job = Job::default(); }
            if ui.button(if self.dir == 0 { "Client → server" } else { "Server → client" }).on_hover_text("Switch direction").clicked() { self.dir ^= 1; self.job = Job::default(); }
            for (i, k) in ["Sequence", "Throughput", "Round-trip time", "Window"].iter().enumerate() { ui.selectable_value(&mut self.kind, i, *k); }
        });
        self.job.poll();
        if self.job.val.is_none() { if !self.job.busy() { let (s, d) = (self.stream, self.dir); e.job(ui.ctx(), &mut self.job, true, move |t, _| stats::tcp_graph(t, s, d)); } return spin(ui); }
        let Some(Some(g)) = &self.job.val else { ui.colored_label(e.p.muted, "No such stream."); return };
        let pts = |v: &[(f64, f64)]| v.iter().map(|p| [p.0, p.1]).collect::<PlotPoints>();
        let r = Plot::new(("tcpg", self.kind)).grid_color(e.p.muted.gamma_multiply(0.35)).legend(Legend::default()).x_axis_label("Seconds").y_axis_label(["Relative sequence number", "Bits per second", "Milliseconds", "Bytes"][self.kind]).allow_scroll(false).show(ui, |pu| {
            match self.kind {
                0 => {
                    for (re, n, c) in [(false, "Segments", HUES[0]), (true, "Retransmissions", Color32::from_rgb(0xe0, 0x4f, 0x4f))] { pu.points(Points::new(n, g.segs.iter().filter(|s| s.3 == re).map(|s| [s.0, s.1 + s.2]).collect::<PlotPoints>()).radius(2.0).color(c)); }
                    pu.line(Line::new("Acknowledged", pts(&g.acks)).color(HUES[2]).width(1.2));
                    let w: Vec<_> = g.acks.iter().filter_map(|a| { let k = g.window.partition_point(|w| w.0 <= a.0); (k > 0).then(|| (a.0, a.1 + g.window[k - 1].1)) }).collect(); pu.line(Line::new("Receive window", pts(&w)).color(HUES[4]).width(1.2));
                }
                1 => pu.line(Line::new("Throughput", g.throughput.iter().map(|p| [p.0, p.1]).collect::<PlotPoints>()).color(HUES[0])),
                2 => pu.points(Points::new("Round-trip time", g.rtt.iter().map(|p| [p.0, p.1 * 1e3]).collect::<PlotPoints>()).radius(2.0).color(HUES[0])),
                _ => { pu.line(Line::new("Receive window", pts(&g.window)).color(HUES[4])); pu.line(Line::new("Bytes in flight", pts(&g.in_flight)).color(HUES[0])); }
            }
            pu.response().clicked().then(|| pu.pointer_coordinate()).flatten()
        });
        if let Some(q) = r.inner { goto_time(e, q.x); }
    }
}

pub struct Follow { kind: Kind, stream: u32, mode: usize, show: usize, dir: usize, find: String, job: Job<(Vec<follow::Piece>, String)>, text: Vec<(u8, u32, String)> }
impl Follow { pub fn new(kind: Kind, stream: u32, mode: usize) -> Self { Follow { kind, stream, mode, show: 0, dir: 0, find: String::new(), job: Job::default(), text: vec![] } } }
fn printable(d: &[u8]) -> String { String::from_utf8_lossy(d).chars().map(|c| if c == '\n' || c == '\t' || !c.is_control() && c != '\u{fffd}' { c } else if c == '\r' { '\u{200b}' } else { '.' }).filter(|c| *c != '\u{200b}').collect() }
impl Tool for Follow {
    fn title(&self) -> String { "Follow stream".into() }
    fn stale(&mut self) { self.job = Job::default(); }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        let mut re = false;
        ui.horizontal(|ui| {
            for (i, n) in [if self.kind == Kind::Udp { "UDP" } else { "TCP" }, "Decrypted", "HTTP"].iter().enumerate() { re |= ui.selectable_value(&mut self.mode, i, *n).changed(); }
            ui.separator(); ui.label("Stream"); re |= ui.add(egui::DragValue::new(&mut self.stream)).changed();
            ui.separator(); for (i, n) in ["Text", "Hex dump", "C arrays", "Raw hex", "YAML"].iter().enumerate() { re |= ui.selectable_value(&mut self.show, i, *n).changed(); }
            ui.separator(); for (i, n) in ["Both", "Client", "Server"].iter().enumerate() { re |= ui.selectable_value(&mut self.dir, i, *n).changed(); }
        });
        if re { self.job = Job::default(); }
        if self.job.poll() {
            let (v, _) = self.job.val.as_ref().unwrap();
            use follow::Show::*;
            self.text = v.iter().filter(|p| self.dir == 0 || p.dir as usize + 1 == self.dir).map(|p| (p.dir, p.pkt, if self.show == 0 { printable(&p.data) } else { follow::render(std::slice::from_ref(p), [Ascii, Hex, CArray, Raw, Yaml][self.show]) })).flat_map(|(d, k, s)| s.lines().map(|l| (d, k, l.to_string())).collect::<Vec<_>>()).collect();
        }
        if self.job.val.is_none() { if !self.job.busy() { let (k, s, m) = (self.kind, self.stream, self.mode); e.job(ui.ctx(), &mut self.job, true, move |t, _| match follow::stream(t, k, s) {
            None => (vec![], "No such stream.".into()),
            Some(s) => { let v = match m { 0 => follow::raw(t, s), 1 => follow::decrypted(t, s), _ => follow::http(t, s) }; let n = |d| group(v.iter().filter(|p| p.dir == d).map(|p| p.data.len() as u64).sum()); let l = format!("{}:{} sent {} bytes, received {}", s.a.0, s.a.1, n(0), n(1)); (v, l) } }); } return spin(ui); }
        let (v, label) = self.job.val.as_ref().unwrap();
        ui.horizontal(|ui| {
            ui.colored_label(e.p.muted, label);
            ui.add(egui::TextEdit::singleline(&mut self.find).hint_text("Find").desired_width(160.0));
            if ui.button("Copy").clicked() { ui.ctx().copy_text(self.text.iter().map(|l| format!("{}\n", l.2)).collect()); }
            if ui.button("Save raw…").clicked() { if let Some(p) = rfd::FileDialog::new().set_file_name("stream.bin").save_file() { let b: Vec<u8> = v.iter().filter(|p| self.dir == 0 || p.dir as usize + 1 == self.dir).flat_map(|p| p.data.iter().copied()).collect(); if let Err(m) = std::fs::write(p, b) { e.act.push(Action::Error(m.to_string())); } } }
            if ui.button("Filter to stream").clicked() { e.act.push(Action::Filter(format!("{}.stream == {}", if self.kind == Kind::Udp { "udp" } else { "tcp" }, self.stream))); }
        });
        if v.is_empty() { ui.colored_label(e.p.muted, if self.mode == 1 { "Nothing was decrypted. Set a TLS key log file in Preferences." } else { "This stream carries no data." }); return; }
        let hits: Vec<usize> = if self.find.is_empty() { vec![] } else { let q = self.find.to_lowercase(); (0..self.text.len()).filter(|i| self.text[*i].2.to_lowercase().contains(&q)).collect() };
        if !self.find.is_empty() { ui.colored_label(e.p.muted, format!("{} matching lines", hits.len())); }
        let rows: Vec<usize> = if self.find.is_empty() { (0..self.text.len()).collect() } else { hits };
        egui::ScrollArea::both().auto_shrink([false, false]).show_rows(ui, 17.0, rows.len(), |ui, r| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for k in r { let (d, pkt, l) = &self.text[rows[k]]; let l: String = l.chars().take(4000).collect();
                if ui.add(egui::Label::new(egui::RichText::new(l).font(mono(12.0)).color(if *d == 0 { e.p.a } else { e.p.b })).extend().sense(Sense::click())).on_hover_text_at_pointer(format!("Packet {}", pkt + 1)).double_clicked() { e.act.push(Action::Goto(*pkt)); } }
        });
    }
}

pub struct Flow { job: Job<(Vec<oxshark_core::Addr>, Vec<stats::FlowEntry>)> }
impl Flow { pub fn new() -> Self { Flow { job: Job::default() } } }
impl Tool for Flow {
    fn title(&self) -> String { "Flow graph".into() }
    fn stale(&mut self) { self.job = Job::default(); }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        self.job.poll();
        if self.job.val.is_none() { if !self.job.busy() { e.job(ui.ctx(), &mut self.job, false, |t, ids| stats::flow_graph(t, &ids[..ids.len().min(20_000)])); } return spin(ui); }
        let (hosts, v) = self.job.val.as_ref().unwrap();
        ui.colored_label(e.p.muted, format!("{} packets between {} hosts. Uses the first 20,000 displayed packets; filter to narrow it.", group(v.len() as u64), hosts.len()));
        const W: f32 = 210.0; let x0 = 100.0; let total = x0 + hosts.len() as f32 * W + 360.0;
        egui::ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_min_width(total);
            let (h, _) = ui.allocate_exact_size(egui::vec2(total, 22.0), Sense::hover());
            for (i, a) in hosts.iter().enumerate() { ui.painter().text(egui::pos2(h.left() + x0 + i as f32 * W + W / 2.0, h.center().y), Align2::CENTER_CENTER, e.names.host(*a), mono(11.5), e.p.text); }
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 24.0, v.len(), |ui, r| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for k in r { let x = &v[k];
                    let (r, resp) = ui.allocate_exact_size(egui::vec2(total, 24.0), Sense::click());
                    if resp.hovered() { ui.painter().rect_filled(r, 0.0, e.p.raised); } if resp.clicked() { e.act.push(Action::Goto(x.pkt)); }
                    let pt = ui.painter(); let cx = |i: usize| r.left() + x0 + i as f32 * W + W / 2.0;
                    pt.text(r.left_center() + egui::vec2(6.0, 0.0), Align2::LEFT_CENTER, format!("{:.6}", x.t), mono(11.0), e.p.muted);
                    for i in 0..hosts.len() { pt.vline(cx(i), r.y_range(), Stroke::new(1.0, e.p.line)); }
                    let y = r.bottom() - 6.0; let c = HUES[x.from % 6];
                    if x.from != x.to { let (a, b) = (cx(x.from), cx(x.to)); let s = (b - a).signum() * 7.0; pt.hline(a.min(b)..=a.max(b), y, Stroke::new(1.3, c)); pt.add(egui::Shape::convex_polygon(vec![egui::pos2(b, y), egui::pos2(b - s, y - 3.5), egui::pos2(b - s, y + 3.5)], c, Stroke::NONE)); }
                    let mid = (cx(x.from) + cx(x.to)) / 2.0; pt.text(egui::pos2(mid, y - 2.0), Align2::CENTER_BOTTOM, format!("{} {} → {}", x.proto, x.ports.0, x.ports.1), mono(10.5), e.p.text);
                    let info: String = x.info.chars().take(120).collect(); pt.text(egui::pos2(r.left() + x0 + hosts.len() as f32 * W, r.center().y), Align2::LEFT_CENTER, info, prop(12.0), e.p.muted); }
            });
        });
    }
}

/// Wireshark's own statistics, computed by `sharkd` and shown as tables or charts.
pub struct Taps { pick: Option<String>, filter: String, find: String, grid: Option<Grid>, busy: bool }
impl Taps { pub fn new() -> Self { Taps { pick: None, filter: String::new(), find: String::new(), grid: None, busy: false } } }
/// Turns any tap result into rows: arrays of objects become columns, nested children are indented.
fn json_grid(v: &serde_json::Value) -> Grid {
    use serde_json::Value as J;
    fn best(v: &J) -> Option<&Vec<J>> { match v { J::Array(a) if a.first().is_some_and(|x| x.is_object()) => Some(a), J::Object(o) => ["convs", "hosts", "nodes", "streams", "stats", "groups", "tables", "protos", "details", "srt", "events", "iograph", "ch", "seq"].iter().find_map(|k| o.get(*k).and_then(best)).or_else(|| o.values().filter_map(best).max_by_key(|a| a.len())), J::Array(a) => a.iter().find_map(best), _ => None } }
    let mut g = Grid::default(); let Some(rows) = best(v) else { g.head = vec![("Result".into(), 700.0)]; g.push(vec![serde_json::to_string_pretty(v).unwrap_or_default().into()], String::new()); return g };
    let mut keys: Vec<String> = vec![]; fn collect(a: &[J], k: &mut Vec<String>) { for x in a.iter().take(400) { if let Some(o) = x.as_object() { for (n, v) in o { if v.is_array() || v.is_object() { continue; } if !k.contains(n) { k.push(n.clone()); } } } } }
    collect(rows, &mut keys);
    // The label column goes first so indentation shows the hierarchy.
    if let Some(i) = keys.iter().position(|k| matches!(k.as_str(), "name" | "proto" | "host" | "saddr" | "n")) { let k = keys.remove(i); keys.insert(0, k); }
    g.head = keys.iter().enumerate().map(|(i, k)| (k.clone(), if i == 0 { 260.0 } else { 110.0 })).collect();
    fn add(g: &mut Grid, a: &[J], keys: &[String], d: usize) { for x in a { if g.rows.len() > 200_000 { return; } g.indent.push(d); g.push(keys.iter().map(|k| match &x[k] { J::Null => "".into(), J::String(s) => s.as_str().into(), J::Number(n) => Cell { s: n.to_string(), n: n.as_f64() }, o => o.to_string().into() }).collect(), String::new()); if let Some(o) = x.as_object() { for v in o.values() { if let J::Array(c) = v { if c.first().is_some_and(|y| y.is_object()) { add(g, c, keys, d + 1); } } } } } }
    add(&mut g, rows, &keys, 0); g
}
impl Tool for Taps {
    fn title(&self) -> String { "Wireshark statistics".into() }
    fn tap(&mut self, v: &serde_json::Value) { if self.busy { self.busy = false; self.grid = Some(json_grid(v)); } }
    fn size(&self) -> [f32; 2] { [980.0, 560.0] }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        let Some(deep) = e.deep else { ui.label("These statistics come from Wireshark's sharkd program. Install Wireshark, open a saved capture, and they appear here."); return };
        egui::Panel::left("taps").default_size(300.0).show(ui, |ui| {
            ui.add(egui::TextEdit::singleline(&mut self.find).hint_text("Search statistics").desired_width(f32::INFINITY));
            if e.taps.is_empty() { spin(ui); return; }
            let q = self.find.to_lowercase();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| for (n, t) in e.taps.iter().filter(|t| t.0.to_lowercase().contains(&q)) { if ui.selectable_label(self.pick.as_ref() == Some(t), n).clicked() { self.pick = Some(t.clone()); self.grid = None; self.busy = true; let _ = deep.tx.send(Ask::Tap(t.clone(), self.filter.clone())); } });
        });
        ui.horizontal(|ui| { ui.label("Display filter"); if ui.add(egui::TextEdit::singleline(&mut self.filter).font(mono(12.0)).desired_width(300.0)).lost_focus() { if let Some(t) = &self.pick { self.grid = None; self.busy = true; let _ = deep.tx.send(Ask::Tap(t.clone(), self.filter.clone())); } } });
        match &mut self.grid { Some(g) => g.ui(ui, &e.p, e.act), None if self.busy => spin(ui), None => { ui.colored_label(e.p.muted, "Pick a statistic."); } }
    }
}

pub struct Colors { rules: Option<Vec<Rule>> }
impl Colors { pub fn new() -> Self { Colors { rules: None } } }
impl Tool for Colors {
    fn title(&self) -> String { "Colour rules".into() }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        let r = self.rules.get_or_insert_with(|| e.set.rules()); let mut ch = false; let (mut del, mut swap) = (None, None);
        ui.colored_label(e.p.muted, "The first matching rule wins. Files are compatible with Wireshark's colorfilters.");
        ui.horizontal(|ui| {
            if ui.button("Add rule").clicked() { r.insert(0, Rule::new("New rule", "", [40, 60, 90], [220, 230, 245])); }
            if ui.button("Import…").clicked() { if let Some(p) = rfd::FileDialog::new().pick_file() { match std::fs::read_to_string(p) { Ok(s) => { *r = oxshark_core::color::load(&s); ch = true; } Err(x) => e.act.push(Action::Error(x.to_string())) } } }
            if ui.button("Export…").clicked() { if let Some(p) = rfd::FileDialog::new().set_file_name("colorfilters").save_file() { let _ = std::fs::write(p, oxshark_core::color::save(r)); } }
            if ui.button("Restore defaults").clicked() { *r = oxshark_core::color::defaults(); ch = true; }
        });
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| egui::Grid::new("cr").num_columns(7).striped(true).show(ui, |ui| for i in 0..r.len() {
            let n = r.len(); let x = &mut r[i];
            ch |= ui.checkbox(&mut x.on, "").changed(); ch |= ui.add(egui::TextEdit::singleline(&mut x.name).desired_width(170.0)).changed();
            let bad = x.compiled.is_none() && !x.filter.is_empty();
            if ui.add(egui::TextEdit::singleline(&mut x.filter).font(mono(12.0)).desired_width(320.0).text_color_opt(bad.then_some(e.p.bad))).changed() { x.compile(); ch = true; }
            ch |= ui.color_edit_button_srgb(&mut x.bg).on_hover_text("Background").changed(); ch |= ui.color_edit_button_srgb(&mut x.fg).on_hover_text("Text").changed();
            let (b, t) = rule(e.set.dark, x.bg, x.fg); ui.label(egui::RichText::new(" Sample row ").background_color(b).color(t));
            ui.horizontal(|ui| { if ui.add_enabled(i > 0, egui::Button::new("Up")).clicked() { swap = Some((i, i - 1)); } if ui.add_enabled(i + 1 < n, egui::Button::new("Down")).clicked() { swap = Some((i, i + 1)); } if ui.button("Remove").clicked() { del = Some(i); } });
            ui.end_row();
        }));
        if let Some((a, b)) = swap { r.swap(a, b); ch = true; } if let Some(i) = del { r.remove(i); ch = true; }
        if ch { e.set.colors = oxshark_core::color::save(r); e.act.push(Action::Colors); }
    }
}

pub struct Decode { add: (String, u16, String) }
impl Decode { pub fn new(t: &str, port: u16) -> Self { Decode { add: (t.into(), port, String::new()) } } }
impl Tool for Decode {
    fn title(&self) -> String { "Decode as".into() } fn size(&self) -> [f32; 2] { [520.0, 340.0] }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        ui.colored_label(e.p.muted, "Force a protocol on a port when it runs somewhere unusual.");
        let mut del = None;
        for (i, d) in e.set.decode_as.iter().enumerate() { ui.horizontal(|ui| { ui.monospace(format!("{} port {} → {}", d.0, d.1, d.2)); if ui.button("Remove").clicked() { del = Some(i); } }); }
        if let Some(i) = del { e.set.decode_as.remove(i); e.act.push(Action::Reindex); }
        ui.separator();
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("dk").selected_text(&self.add.0).width(70.0).show_ui(ui, |ui| for k in ["tcp", "udp", "sctp"] { ui.selectable_value(&mut self.add.0, k.into(), k); });
            ui.add(egui::DragValue::new(&mut self.add.1)); ui.label("as");
            ui.add(egui::TextEdit::singleline(&mut self.add.2).hint_text("http").desired_width(120.0));
            let ok = REG.by_name.contains_key(self.add.2.trim());
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() { e.set.decode_as.retain(|d| (&d.0, d.1) != (&self.add.0, self.add.1)); e.set.decode_as.push((self.add.0.clone(), self.add.1, self.add.2.trim().into())); e.act.push(Action::Reindex); }
        });
        let q = self.add.2.trim().to_lowercase(); let mut v: Vec<_> = REG.by_name.keys().filter(|k| k.contains(q.as_str())).collect(); v.sort();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| ui.horizontal_wrapped(|ui| for k in v { if ui.selectable_label(self.add.2 == **k, k.to_string()).clicked() { self.add.2 = k.to_string(); } }));
    }
}

pub struct Prefs { was: String, profile: String }
impl Prefs { pub fn new() -> Self { Prefs { was: String::new(), profile: String::new() } } }
impl Tool for Prefs {
    fn title(&self) -> String { "Preferences".into() } fn size(&self) -> [f32; 2] { [600.0, 430.0] }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        let key = |s: &Settings| format!("{}|{}|{}", s.keylog, s.absolute_seq, s.verify_checksums);
        if self.was.is_empty() { self.was = key(e.set); }
        let s = &mut *e.set;
        egui::Grid::new("prefs").num_columns(2).spacing([16.0, 10.0]).show(ui, |ui| {
            ui.label("Appearance"); ui.horizontal(|ui| { ui.selectable_value(&mut s.dark, true, "Dark"); ui.selectable_value(&mut s.dark, false, "Light"); ui.add(egui::Slider::new(&mut s.zoom, 0.7..=2.0).text("Zoom")); }); ui.end_row();
            ui.label("TLS key log file"); ui.horizontal(|ui| { ui.add(egui::TextEdit::singleline(&mut s.keylog).hint_text("SSLKEYLOGFILE output").desired_width(300.0)); if ui.button("Choose…").clicked() { if let Some(p) = rfd::FileDialog::new().pick_file() { s.keylog = p.display().to_string(); } } }); ui.end_row();
            ui.label("TCP"); ui.checkbox(&mut s.absolute_seq, "Show absolute sequence numbers"); ui.end_row();
            ui.label("Checksums"); ui.checkbox(&mut s.verify_checksums, "Verify TCP, UDP and ICMP checksums"); ui.end_row();
            ui.label("Names"); ui.vertical(|ui| { ui.checkbox(&mut s.resolve, "Show host names learned from DNS in the capture and your hosts file"); ui.colored_label(e.p.muted, "oxshark never sends DNS lookups of its own."); }); ui.end_row();
            ui.label("Wireshark helper"); ui.vertical(|ui| { ui.horizontal(|ui| { ui.selectable_value(&mut s.deep, DeepMode::Auto, "When needed"); ui.selectable_value(&mut s.deep, DeepMode::Always, "Always"); ui.selectable_value(&mut s.deep, DeepMode::Never, "Never"); }); ui.colored_label(e.p.muted, if oxshark_core::compat::Sharkd::available() { "Wireshark is installed. It decodes protocols oxshark does not know yet." } else { "Wireshark was not found. Install it to decode protocols oxshark does not know yet." }); }); ui.end_row();
            ui.label("Live capture"); ui.checkbox(&mut s.autoscroll, "Scroll to new packets"); ui.end_row();
            ui.label("Profile"); ui.vertical(|ui| { ui.horizontal(|ui| { if ui.button("Default").clicked() { e.act.push(Action::Profile(String::new())); } for p in profiles() { if ui.button(&p).clicked() { e.act.push(Action::Profile(p)); } } }); ui.horizontal(|ui| { ui.add(egui::TextEdit::singleline(&mut self.profile).hint_text("New profile").desired_width(140.0)); let n = self.profile.trim(); if ui.add_enabled(!n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || " -_".contains(c)), egui::Button::new("Save as profile")).clicked() { e.act.push(Action::NewProfile(n.into())); } }); }); ui.end_row();
        });
        if self.was != key(e.set) && !ui.ctx().egui_wants_keyboard_input() { self.was = key(e.set); e.act.push(Action::Reindex); }
    }
}

pub struct CaptureOpts { devs: Job<Result<Vec<live::Device>, String>>, args: String, done: bool }
impl CaptureOpts { pub fn new() -> Self { CaptureOpts { devs: Job::default(), args: String::new(), done: false } } }
impl Tool for CaptureOpts {
    fn title(&self) -> String { "Capture options".into() } fn size(&self) -> [f32; 2] { [660.0, 460.0] } fn done(&self) -> bool { self.done }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        self.devs.poll();
        if self.devs.val.is_none() { if !self.devs.busy() { self.devs.run(ui.ctx(), || live::devices().map_err(|e| e.to_string())); } return spin(ui); }
        match self.devs.val.as_ref().unwrap() { Err(m) => { ui.colored_label(e.p.bad, m); } Ok(v) => { egui::ScrollArea::vertical().max_height(230.0).auto_shrink([false, false]).show(ui, |ui| for d in v {
            let mut on = e.set.iface.contains(&d.name);
            ui.horizontal(|ui| { if ui.checkbox(&mut on, egui::RichText::new(&d.name).font(mono(12.0))).changed() { e.set.iface.retain(|x| x != &d.name); if on { e.set.iface.push(d.name.clone()); } } ui.label(&d.desc); ui.colored_label(e.p.muted, d.addrs.join("  ")); if !d.up { ui.colored_label(e.p.muted, "down"); } });
        }); } }
        ui.separator();
        let bad = if e.set.bpf.trim().is_empty() { None } else { live::check_filter(&e.set.bpf).err() };
        egui::Grid::new("co").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
            ui.label("Capture filter"); ui.vertical(|ui| { ui.add(egui::TextEdit::singleline(&mut e.set.bpf).hint_text("host 10.0.0.1 and tcp port 443").font(mono(12.0)).desired_width(380.0)); if let Some(b) = &bad { ui.colored_label(e.p.bad, b); } }); ui.end_row();
            ui.label("Mode"); ui.horizontal(|ui| { ui.checkbox(&mut e.set.promisc, "Promiscuous"); ui.checkbox(&mut e.set.monitor, "Wi-Fi monitor mode"); }); ui.end_row();
            ui.label("Limits"); ui.horizontal(|ui| { ui.add(egui::DragValue::new(&mut e.set.snaplen).range(64..=262144).suffix(" bytes per packet")); ui.add(egui::DragValue::new(&mut e.set.buffer).range(1..=1024).suffix(" MB buffer")); }); ui.end_row();
            ui.label("Helper arguments"); ui.add(egui::TextEdit::singleline(&mut self.args).hint_text("--remote-host example (extcap interfaces only)").font(mono(12.0)).desired_width(380.0)); ui.end_row();
        });
        let ready = !e.set.iface.is_empty() && bad.is_none();
        if ui.add_enabled(ready, egui::Button::new("Start capture")).clicked() { let v = self.devs.val.as_ref().unwrap().as_ref().map_or(vec![], |v| v.iter().filter(|d| e.set.iface.contains(&d.name)).cloned().collect::<Vec<_>>()); e.act.push(Action::Capture(v.iter().map(|d| options(e.set, d, &self.args)).collect())); self.done = true; }
    }
}
pub fn options(s: &Settings, d: &live::Device, args: &str) -> live::Options { live::Options { iface: d.name.clone(), filter: s.bpf.clone(), promisc: s.promisc, monitor: s.monitor, snaplen: s.snaplen, buffer_mb: s.buffer, extcap: d.extcap.clone(), extcap_args: args.split_whitespace().map(Into::into).collect() } }

pub struct Find { text: String, kind: usize, case: bool, msg: String, job: Job<Option<u32>>, first: bool, from: u32 }
impl Find { pub fn new(from: u32) -> Self { Find { text: String::new(), kind: 0, case: false, msg: String::new(), job: Job::default(), first: true, from } } }
impl Tool for Find {
    fn title(&self) -> String { "Find packet".into() } fn size(&self) -> [f32; 2] { [560.0, 120.0] }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        ui.horizontal(|ui| { for (i, n) in ["Text in bytes", "Text in list", "Text in details", "Hex bytes", "Regular expression", "Display filter"].iter().enumerate() { ui.selectable_value(&mut self.kind, i, *n); } });
        let mut go = 0i64;
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut self.text).font(mono(12.0)).desired_width(300.0)); if std::mem::take(&mut self.first) { r.request_focus(); }
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { go = 1; r.request_focus(); }
            if ui.button("Previous").clicked() { go = -1; } if ui.button("Next").clicked() { go = 1; } ui.checkbox(&mut self.case, "Match case");
        });
        if self.job.busy() { ui.spinner(); }
        if self.job.poll() { match self.job.val.flatten() { Some(i) => { self.from = i; self.msg.clear(); e.act.push(Action::Goto(i)); } None => self.msg = "No more matches".into() } }
        if !self.msg.is_empty() { ui.colored_label(e.p.muted, &self.msg); }
        if go != 0 && !self.text.is_empty() {
            let (q, k, case, from) = (self.text.clone(), self.kind, self.case, self.from);
            enum M { S(regex::bytes::Regex), F(oxshark_core::filter::Filter) }
            let esc = |s: &str| regex::escape(s);
            let m = match k {
                3 => { let h: String = q.chars().filter(|c| c.is_ascii_hexdigit()).collect(); if h.len() % 2 != 0 || h.is_empty() { Err("Enter whole bytes, such as 47 45 54".to_string()) } else { regex::bytes::RegexBuilder::new(&(0..h.len()).step_by(2).map(|i| format!("\\x{}", &h[i..i + 2])).collect::<String>()).unicode(false).dot_matches_new_line(true).build().map(M::S).map_err(|e| e.to_string()) } }
                5 => oxshark_core::filter::compile(&q).map_err(|e| e.msg).and_then(|f| f.map(M::F).ok_or("Enter a filter".into())),
                _ => regex::bytes::RegexBuilder::new(&if k == 4 { q } else { esc(&q) }).case_insensitive(!case).unicode(k != 4).build().map(M::S).map_err(|e| e.to_string()),
            };
            match m { Err(x) => self.msg = x, Ok(m) => e.job(ui.ctx(), &mut self.job, false, move |t, ids| {
                let at = ids.partition_point(|i| *i < from); let at2 = at + (ids.get(at) == Some(&from)) as usize;
                let test = |i: &u32| match &m { M::F(f) => !f.run(t, &[*i]).is_empty(), M::S(r) => match k { 1 => t.with(*i, Mode::Columns, |cx| r.is_match(format!("{} {} {} {}", cx.src, cx.dst, cx.protocol, cx.info).as_bytes())), 2 => r.is_match(oxshark_core::view::PacketView::native(t, *i).text().as_bytes()), _ => r.is_match(t.frame(*i)) } };
                if go > 0 { ids[at2..].iter().find(|i| test(i)).copied() } else { ids[..at].iter().rev().find(|i| test(i)).copied() } }) }
        }
    }
}

pub struct Goto { text: String, done: bool }
impl Goto { pub fn new() -> Self { Goto { text: String::new(), done: false } } }
impl Tool for Goto { fn title(&self) -> String { "Go to packet".into() } fn size(&self) -> [f32; 2] { [240.0, 60.0] } fn done(&self) -> bool { self.done }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) { let r = ui.add(egui::TextEdit::singleline(&mut self.text).hint_text("Packet number")); if r.lost_focus() { if ui.input(|i| i.key_pressed(egui::Key::Enter)) { if let Ok(n) = self.text.trim().replace(',', "").parse::<u32>() { e.act.push(Action::Goto(n.saturating_sub(1))); } } self.done = true; } else { r.request_focus(); } } }

pub struct Note { pkt: Option<u32>, text: String, done: bool }
impl Note { /** Edits one packet's comment, or the whole capture's with `None`. */ pub fn new(pkt: Option<u32>, text: String) -> Self { Note { pkt, text, done: false } } }
impl Tool for Note { fn title(&self) -> String { self.pkt.map_or("Capture comment".into(), |p| format!("Comment on packet {}", p + 1)) } fn size(&self) -> [f32; 2] { [420.0, 180.0] } fn done(&self) -> bool { self.done }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) { ui.add(egui::TextEdit::multiline(&mut self.text).desired_width(f32::INFINITY).desired_rows(6)); ui.horizontal(|ui| { if ui.button("Save").clicked() { e.act.push(Action::Comment(self.pkt, self.text.trim().into())); self.done = true; } ui.colored_label(e.p.muted, "Comments are kept when you save as pcapng."); }); } }

pub struct Firewall { a: (String, u16), b: (String, u16), proto: String, kind: usize, allow: bool }
impl Firewall { pub fn new(a: (String, u16), b: (String, u16), proto: String) -> Self { Firewall { a, b, proto, kind: 0, allow: false } } }
impl Tool for Firewall { fn title(&self) -> String { "Firewall rules".into() } fn size(&self) -> [f32; 2] { [660.0, 320.0] }
    fn ui(&mut self, ui: &mut Ui, e: &mut Env) {
        ui.horizontal(|ui| { for (i, n) in ["iptables", "nftables", "pf (macOS, BSD)", "Windows", "Cisco ACL"].iter().enumerate() { ui.selectable_value(&mut self.kind, i, *n); } ui.checkbox(&mut self.allow, "Allow"); });
        let pr = self.proto.as_str(); let v6 = self.a.0.contains(':'); let al = self.allow;
        for (what, ip, port) in [("Source address", Some(&self.a.0), None), ("Destination address", Some(&self.b.0), None), ("Source port", None, Some(self.a.1)), ("Destination port", None, Some(self.b.1)), ("Destination address and port", Some(&self.b.0), Some(self.b.1))] {
            if port == Some(0) { continue; } let src = what.starts_with('S'); let s = |a: &'static str, b: &'static str| if al { a } else { b };
            let mut l = String::new();
            match self.kind {
                0 => { l += if v6 { "ip6tables" } else { "iptables" }; l += " -A INPUT"; if let Some(i) = ip { l += &format!(" {} {i}", if src { "-s" } else { "-d" }); } if let Some(p) = port { l += &format!(" -p {pr} --{} {p}", if src { "sport" } else { "dport" }); } l += &format!(" -j {}", s("ACCEPT", "DROP")); }
                1 => { l += "nft add rule inet filter input"; if let Some(i) = ip { l += &format!(" {} {} {i}", if v6 { "ip6" } else { "ip" }, if src { "saddr" } else { "daddr" }); } if let Some(p) = port { l += &format!(" {pr} {} {p}", if src { "sport" } else { "dport" }); } l += &format!(" {}", s("accept", "drop")); }
                2 => { l += s("pass", "block"); l += " in quick"; if port.is_some() { l += &format!(" proto {pr}"); } let a = |x: bool| { let mut o = if x { ip.map_or("any".into(), |i| i.to_string()) } else { "any".to_string() }; if x { if let Some(p) = port { o += &format!(" port {p}"); } } o }; l += &format!(" from {} to {}", a(src), a(!src)); }
                3 => { l += &format!("netsh advfirewall firewall add rule name=\"oxshark\" dir=in action={}", s("allow", "block")); if let Some(i) = ip { l += &format!(" {}={i}", if src { "remoteip" } else { "localip" }); } if let Some(p) = port { l += &format!(" protocol={} {}={p}", pr.to_uppercase(), if src { "remoteport" } else { "localport" }); } }
                _ => { let a = |x: bool| { let mut o = if x { ip.map_or("any".into(), |i| format!("host {i}")) } else { "any".to_string() }; if x { if let Some(p) = port { o += &format!(" eq {p}"); } } o }; l += &format!("access-list 101 {} {} {} {}", s("permit", "deny"), if port.is_some() { pr } else { "ip" }, a(src), a(!src)); }
            }
            ui.colored_label(e.p.muted, what); ui.horizontal(|ui| { ui.add(egui::Label::new(egui::RichText::new(&l).font(mono(12.0))).selectable(true)); if ui.small_button("Copy").clicked() { ui.ctx().copy_text(l.clone()); } });
        }
    }
}
