//! The packet list. Rows are dissected on demand, so its cost does not depend on capture size.
use crate::theme::*;
use crate::{Action, App};
use eframe::egui::{self, Align2, Color32, Key, Rect, Sense, Ui};
use oxshark_core::{export, field::Field, Mode, Tables, REG};
use std::collections::HashMap;

pub struct Row { pub cells: Vec<String>, /** Payload the native engine could not name. */ pub partial: bool, pub color: Option<([u8; 3], [u8; 3])> }
#[derive(Default)]
pub struct List { pub top: f64, pub cache: HashMap<u32, Row>, pub follow_sel: bool, /** Protocol and Info supplied by Wireshark; `None` while asked for. */ pub deep: HashMap<u32, Option<(String, String)>>, pub visible: usize, pub map: crate::engine::Job<Vec<Option<[u8; 3]>>>, pub map_key: (usize, u64, usize) }

/// Rule colour of one packet.
pub fn colour(t: &Tables, i: u32, rules: &[oxshark_core::color::Rule], want: &[&'static Field]) -> Option<([u8; 3], [u8; 3])> {
    let a = Default::default();
    let mut cx = oxshark_core::Cx::new(&a, t, Mode::Filter);
    cx.interest = Some(want);
    t.dissect(&mut cx, i);
    rules.iter().filter(|r| r.on).find(|r| r.compiled.as_ref().is_some_and(|f| f.matches(&cx))).map(|r| (r.bg, r.fg))
}

impl App {
    fn row(&self, t: &Tables, i: u32) -> Row {
        let cols = &self.set.columns;
        let mut cells = vec![String::new(); cols.len()];
        let partial = t.with(i, Mode::Columns, |cx| cx.layers.last().is_some_and(|l| l.name == "data"));
        let deep = self.list.deep.get(&i).cloned().flatten().filter(|_| partial);
        t.with(i, Mode::Columns, |cx| for (c, o) in cols.iter().zip(&mut cells) {
            *o = match c.field.as_str() {
                "%n" => (i + 1).to_string(), "%t" => self.time_text(t, i), "%p" => deep.as_ref().map_or_else(|| cx.protocol.into(), |d| d.0.clone()), "%L" => t.lens(i).1.to_string(), "%i" => deep.as_ref().map_or_else(|| oxshark_core::field::escape(&cx.info), |d| d.1.clone()),
                "%s" => if self.set.resolve { self.names.host(cx.src) } else { cx.src.to_string() }, "%d" => if self.set.resolve { self.names.host(cx.dst) } else { cx.dst.to_string() },
                "%sp" => cx.sport.map_or(String::new(), |p| p.to_string()), "%dp" => cx.dport.map_or(String::new(), |p| p.to_string()), _ => continue,
            };
        });
        let extra: Vec<&'static Field> = cols.iter().filter(|c| !c.field.starts_with('%')).flat_map(|c| REG.fields.get(c.field.as_str()).cloned().unwrap_or_default()).collect();
        if !extra.is_empty() {
            let a = Default::default(); let mut cx = oxshark_core::Cx::new(&a, t, Mode::Filter); cx.interest = Some(&extra); t.dissect(&mut cx, i);
            for (c, o) in cols.iter().zip(&mut cells).filter(|(c, _)| !c.field.starts_with('%')) {
                let Some(g) = REG.fields.get(c.field.as_str()) else { continue };
                *o = cx.nodes.iter().filter(|n| g.iter().any(|f| std::ptr::eq(*f, n.field))).map(|n| if n.val.is_none() { "✓".into() } else { n.val.pretty(n.field) }).collect::<Vec<_>>().join(", ");
            }
        }
        Row { cells, partial, color: if self.set.colorize { colour(t, i, &self.rules, &self.rule_fields) } else { None } }
    }
    pub fn time_text(&self, t: &Tables, i: u32) -> String {
        use export::TimeFmt::*;
        if self.set.time == 0 { if let Some(r) = self.timeref.range(..=i).next_back() { return if *r == i { "*REF*".into() } else { format!("{:.6}", (t.pkts[i as usize].ts - t.pkts[*r as usize].ts) as f64 / 1e9) }; } }
        export::fmt_time(t, i, [Relative, Absolute, AbsoluteDate, UtcDate, Epoch, Delta][self.set.time.min(5) as usize])
    }

    pub fn list_ui(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        let p = pal(self.set.dark);
        let full = ui.available_rect_before_wrap();
        ui.allocate_rect(full, Sense::hover());
        ui.painter().rect_filled(full, 0.0, p.bg);
        let bar_w = 14.0;
        let head = Rect::from_min_size(full.min, egui::vec2(full.width(), 24.0));
        let body = Rect::from_min_max(egui::pos2(full.left(), head.bottom()), egui::pos2(full.right() - bar_w, full.bottom()));
        // Header.
        ui.painter().rect_filled(head, 0.0, p.raised);
        let fixed: f32 = self.set.columns.iter().rev().skip(1).map(|c| c.width).sum();
        let n_cols = self.set.columns.len();
        let mut xs = vec![]; let mut x = body.left();
        let mut swap = None;
        for i in 0..n_cols {
            let w = if i + 1 == n_cols { (body.width() - fixed).max(120.0) } else { self.set.columns[i].width };
            let r = Rect::from_min_size(egui::pos2(x, head.top()), egui::vec2(w, 24.0));
            xs.push((x, w));
            if i + 1 < n_cols {
                let g = ui.interact(Rect::from_center_size(egui::pos2(r.right(), r.center().y), egui::vec2(8.0, 24.0)), ui.scope_id().with(("colr", i)), Sense::drag()).on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                self.set.columns[i].width = (self.set.columns[i].width + g.drag_delta().x).max(30.0);
                ui.painter().vline(r.right(), r.y_range().shrink(5.0), egui::Stroke::new(1.0, p.line));
            }
            let h = ui.interact(r.shrink2(egui::vec2(5.0, 0.0)), ui.scope_id().with(("colh", i)), Sense::click());
            if h.clicked() { act.push(Action::Sort(i)); }
            let f = self.set.columns[i].field.clone();
            h.context_menu(|ui| {
                ui.set_min_width(170.0);
                ui.colored_label(p.muted, if f.starts_with('%') { "Built-in column" } else { &f });
                ui.text_edit_singleline(&mut self.set.columns[i].title);
                if i > 0 && ui.button("Move left").clicked() { swap = Some((i, i - 1)); ui.close(); }
                if i + 1 < n_cols && ui.button("Move right").clicked() { swap = Some((i, i + 1)); ui.close(); }
                if n_cols > 1 && ui.button("Remove column").clicked() { act.push(Action::RemoveColumn(i)); ui.close(); }
                ui.separator();
                for (t, f) in [("Source port", "%sp"), ("Destination port", "%dp"), ("Stream", "tcp.stream"), ("Server name", "tls.handshake.extensions_server_name")] { if ui.button(format!("Add {t}")).clicked() { act.push(Action::Column(t.into(), f.into())); ui.close(); } }
            });
            let mark = match self.sort { Some((c, d)) if c == i => if d { " ↓" } else { " ↑" }, _ => "" };
            ui.painter().with_clip_rect(r).text(r.left_center() + egui::vec2(8.0, 0.0), Align2::LEFT_CENTER, format!("{}{mark}", self.set.columns[i].title), prop(12.0), if h.hovered() { p.text } else { p.muted });
            x += w;
        }
        if let Some((a, b)) = swap { self.set.columns.swap(a, b); self.list.cache.clear(); }

        let n = self.shown();
        let vis = (body.height() / ROW) as usize;
        self.list.visible = vis;
        let max_top = (n as f64 - vis as f64 + 0.0).max(0.0);
        let resp = ui.interact(body, ui.scope_id().with("list"), Sense::click_and_drag());
        if resp.hovered() {
            let d = ui.input(|i| i.smooth_scroll_delta().y);
            if d != 0.0 { self.list.top -= (d / ROW) as f64; self.stick = false; }
        }
        // Keyboard, unless a text field has focus.
        if !ui.ctx().egui_wants_keyboard_input() && self.focus == crate::Focus::List {
            let step = ui.input_mut(|i| { let m = egui::Modifiers::NONE; let k = |i: &mut egui::InputState, k| i.count_and_consume_key(m, k) as i64;
                k(i, Key::ArrowDown) - k(i, Key::ArrowUp) + (k(i, Key::PageDown) - k(i, Key::PageUp)) * vis.max(1) as i64 + (k(i, Key::End) - k(i, Key::Home)) * n as i64 });
            if step != 0 && n > 0 { let cur = self.sel_pos().unwrap_or(0) as i64; let to = (cur + step).clamp(0, n as i64 - 1) as usize; if let Some(id) = self.id_at(to) { act.push(Action::Select(id)); } self.list.follow_sel = true; self.stick = false; }
        }
        if self.list.follow_sel { if let Some(s) = self.sel_pos() { let s = s as f64; if s < self.list.top { self.list.top = s; } else if s > self.list.top + vis as f64 - 1.0 { self.list.top = s - vis as f64 + 1.0; } } self.list.follow_sel = false; }
        if self.stick && self.eng.capturing.load(std::sync::atomic::Ordering::Relaxed) && self.set.autoscroll { self.list.top = max_top; }
        if self.list.top >= max_top { if self.eng.capturing.load(std::sync::atomic::Ordering::Relaxed) { self.stick = true; } self.list.top = max_top; }
        self.list.top = self.list.top.max(0.0);

        let first = self.list.top.floor() as usize; let frac = (self.list.top.fract() * ROW as f64) as f32;
        let ids: Vec<u32> = (first..(first + vis + 2).min(n)).filter_map(|k| self.id_at(k)).collect();
        if self.list.cache.len() > 20_000 { self.list.cache.clear(); }
        // Never block a frame on the indexer; missing rows appear next frame.
        let eng = self.eng.clone();
        let missing: Vec<u32> = ids.iter().copied().filter(|i| !self.list.cache.contains_key(i)).collect();
        if !missing.is_empty() { match eng.s.try_read() { Ok(s) => for i in missing { if (i as usize) < s.t.pkts.len() { let r = self.row(&s.t, i); self.list.cache.insert(i, r); } }, Err(_) => ui.ctx().request_repaint() } }
        let ask: Vec<u32> = ids.iter().copied().filter(|i| !self.list.deep.contains_key(i) && self.list.cache.get(i).is_some_and(|r| r.partial)).collect();
        if !ask.is_empty() { self.ask_rows(ask); }
        let paint = ui.painter().with_clip_rect(body);
        let ptr = resp.hover_pos();
        for (k, id) in ids.iter().enumerate() {
            let y = body.top() + k as f32 * ROW - frac;
            let r = Rect::from_min_size(egui::pos2(body.left(), y), egui::vec2(body.width(), ROW));
            let Some(row) = self.list.cache.get(id) else { continue };
            let (mut bg, mut fg) = match row.color { Some((b, f)) => theme_rule(self.set.dark, b, f), None => (Color32::TRANSPARENT, p.text) };
            if self.ignored.contains(id) { fg = p.muted; bg = Color32::TRANSPARENT; }
            if self.marked.contains(id) { bg = p.accent; fg = p.bg; }
            let sel = self.sel == Some(*id);
            if sel { bg = p.sel; fg = if self.set.dark { Color32::WHITE } else { p.text }; }
            if bg != Color32::TRANSPARENT { paint.rect_filled(r, 0.0, bg); }
            if sel { paint.rect_filled(Rect::from_min_size(r.min, egui::vec2(3.0, ROW)), 0.0, p.accent); }
            else if ptr.is_some_and(|q| r.contains(q)) { paint.rect_filled(r, 0.0, Color32::from_white_alpha(if self.set.dark { 10 } else { 0 })); }
            for ((x, w), (c, col)) in xs.iter().zip(row.cells.iter().zip(&self.set.columns)) {
                let cr = Rect::from_min_size(egui::pos2(*x, y), egui::vec2(*w, ROW)); let pt = paint.with_clip_rect(cr.shrink2(egui::vec2(3.0, 0.0)).intersect(body));
                let c: &str = if c.len() > 400 { let mut e = 400; while !c.is_char_boundary(e) { e -= 1; } &c[..e] } else { c };
                if matches!(col.field.as_str(), "%n" | "%L" | "%t") { pt.text(cr.right_center() - egui::vec2(10.0, 0.0), Align2::RIGHT_CENTER, c, mono(11.5), fg); }
                else { pt.text(cr.left_center() + egui::vec2(8.0, 0.0), Align2::LEFT_CENTER, c, if matches!(col.field.as_str(), "%i" | "%p") { prop(12.5) } else { mono(11.5) }, fg); }
            }
        }
        if n == 0 { let msg = if self.eng.growing() { "Waiting for packets…" } else if self.eng.s.try_read().is_ok_and(|s| s.t.pkts.is_empty()) { "This capture has no packets" } else if self.view.as_ref().is_some_and(|v| !v.done.load(std::sync::atomic::Ordering::Relaxed)) { "Filtering…" } else { "No packets match this filter" };
            ui.painter().text(body.center(), Align2::CENTER_CENTER, msg, prop(14.0), p.muted); }
        let at = |q: egui::Pos2| { let k = ((q.y - body.top() + frac) / ROW) as usize; ids.get(k).copied() };
        if resp.is_pointer_button_down_on() || resp.clicked() || resp.secondary_clicked() { if let Some(id) = resp.interact_pointer_pos().and_then(at) { self.focus = crate::Focus::List; if self.sel != Some(id) { act.push(Action::Select(id)); self.stick = false; } } }
        resp.context_menu(|ui| self.packet_menu(ui, act));

        // Scroll bar with a colour overview of the whole list.
        let bar = Rect::from_min_max(egui::pos2(body.right(), head.bottom()), full.max);
        ui.painter().rect_filled(bar, 0.0, p.panel);
        let h = (bar.height() as usize / 2).max(1);
        let key = (n, self.eng.gen.load(std::sync::atomic::Ordering::Relaxed), h);
        self.list.map.poll();
        if self.set.colorize && key != self.list.map_key && !self.list.map.busy() && n > 0 && !self.eng.growing() {
            self.list.map_key = key;
            let ids: Vec<u32> = (0..h.min(n)).filter_map(|k| self.id_at(k * n / h.min(n))).collect();
            let (e, r, f) = (self.eng.clone(), self.rules.clone(), self.rule_fields.clone());
            self.list.map.run(ui.ctx(), move || { let s = e.s.read().unwrap(); ids.iter().map(|i| colour(&s.t, *i, &r, &f).map(|c| c.0)).collect() });
        }
        if let Some(m) = &self.list.map.val { let hh = bar.height() / m.len().max(1) as f32; if n > vis { for (k, c) in m.iter().enumerate() { if let Some(c) = c { let c = theme_rule(self.set.dark, *c, [200; 3]).0; ui.painter().rect_filled(Rect::from_min_size(egui::pos2(bar.left() + 3.0, bar.top() + k as f32 * hh), egui::vec2(bar.width() - 6.0, hh.max(1.0))), 0.0, c.gamma_multiply(1.6)); } } } }
        if n > vis {
            let hh = (bar.height() * vis as f32 / n as f32).max(24.0);
            let y = bar.top() + (bar.height() - hh) * (self.list.top / max_top.max(1.0)) as f32;
            let thumb = Rect::from_min_size(egui::pos2(bar.left() + 1.0, y), egui::vec2(bar.width() - 2.0, hh));
            let r = ui.interact(bar, ui.scope_id().with("bar"), Sense::click_and_drag());
            if let Some(q) = r.interact_pointer_pos().filter(|_| r.dragged() || r.clicked()) { self.list.top = (((q.y - bar.top() - hh / 2.0) / (bar.height() - hh)) as f64).clamp(0.0, 1.0) * max_top; self.stick = false; }
            ui.painter().rect(thumb, 3.0, p.text.gamma_multiply(if r.hovered() || r.dragged() { 0.35 } else { 0.2 }), egui::Stroke::new(1.0, p.muted), egui::StrokeKind::Inside);
        }
    }
}
use crate::theme::rule as theme_rule;
