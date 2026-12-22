//! Filter bar with completion, and the command palette.
use crate::theme::*;
use crate::{Action, App, CMDS};
use eframe::egui::{self, Key, Modifiers, Ui};
use oxshark_core::{filter, REG};

#[derive(Default)]
pub struct Complete { items: Vec<(String, String)>, sel: Option<usize>, start: usize, end: usize }
impl Complete { pub fn close(&mut self) { self.items.clear(); self.sel = None; } pub fn visible(&self) -> bool { !self.items.is_empty() } }
#[derive(Default)]
pub struct Palette { q: String, sel: usize }

impl App {
    pub fn filter_ui(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        let p = pal(self.set.dark); let id = egui::Id::unique("filterbar");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.menu_button("Saved", |ui| {
                ui.set_min_width(260.0); let mut del = None;
                for (i, (n, f)) in self.set.saved.iter().enumerate() { ui.horizontal(|ui| { if ui.button(n).on_hover_text(f).clicked() { act.push(Action::Filter(f.clone())); ui.close(); } if ui.small_button("Remove").clicked() { del = Some(i); } }); }
                if let Some(i) = del { self.set.saved.remove(i); }
                if !self.filter.trim().is_empty() && ui.button("Save current filter").clicked() { let f = self.filter.trim().to_string(); self.set.saved.push((f.clone(), f)); ui.close(); }
                if !self.set.history.is_empty() { ui.separator(); ui.colored_label(p.muted, "Recent"); for h in self.set.history.iter().take(12) { if ui.button(egui::RichText::new(h).font(mono(11.5))).clicked() { act.push(Action::Filter(h.clone())); ui.close(); } } }
            });
            if ui.add_enabled(!self.filter.is_empty() || !self.applied.is_empty(), egui::Button::new("Clear")).clicked() { act.push(Action::Filter(String::new())); }
            let ready = self.filter.trim() != self.applied;
            if ui.add_enabled(ready, egui::Button::new("Apply")).clicked() { act.push(Action::Filter(self.filter.clone())); }

            let focused = ui.ctx().memory(|m| m.has_focus(id));
            if focused && self.comp.visible() {
                let n = self.comp.items.len();
                let (d, u, tab, esc, ent) = ui.input_mut(|i| { let m = Modifiers::NONE; (i.consume_key(m, Key::ArrowDown), i.consume_key(m, Key::ArrowUp), i.consume_key(m, Key::Tab), i.consume_key(m, Key::Escape), self.comp.sel.is_some() && i.consume_key(m, Key::Enter)) });
                if d { self.comp.sel = Some(self.comp.sel.map_or(0, |s| (s + 1) % n)); } if u { self.comp.sel = Some(self.comp.sel.map_or(n - 1, |s| (s + n - 1) % n)); }
                if tab || ent { self.accept(ui.ctx(), self.comp.sel.unwrap_or(0)); } if esc { self.comp.close(); }
            }
            let check = filter::compile(&self.filter); let empty = self.filter.trim().is_empty();
            let stroke = match (&check, empty) { (_, true) => p.line, (Ok(_), _) => p.ok, _ => p.bad };
            let r = egui::Frame::NONE.fill(p.bg).stroke(egui::Stroke::new(1.0, stroke)).corner_radius(4.0).inner_margin(egui::Margin::symmetric(6, 1)).show(ui, |ui| ui.add(egui::TextEdit::singleline(&mut self.filter).id(id).frame(egui::Frame::NONE).font(mono(12.5)).hint_text("Filter packets, for example ip.addr == 10.0.0.5 && tcp.port == 443").desired_width(ui.available_width()).lock_focus(true))).inner;
            if std::mem::take(&mut self.focus_filter) { r.request_focus(); }
            if r.changed() { self.suggest(ui.ctx(), id); self.fmsg = None; }
            if r.lost_focus() { if ui.input(|i| i.key_pressed(Key::Enter)) { act.push(Action::Filter(self.filter.clone())); self.focus = crate::Focus::List; } self.comp.close(); }
            let msg = self.fmsg.clone().or_else(|| if focused && !empty { check.err().map(|e| e.msg) } else { None });
            if self.comp.visible() || msg.is_some() {
                let mut pick = None;
                egui::Area::new(egui::Id::unique("filterpop")).order(egui::Order::Foreground).fixed_pos(r.rect.left_bottom() + egui::vec2(-6.0, 5.0)).show(ui.ctx(), |ui| egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width(520.0);
                    if self.comp.visible() { for (i, (n, d)) in self.comp.items.iter().enumerate() { let mut j = egui::text::LayoutJob::default(); j.append(n, 0.0, egui::TextFormat::simple(mono(12.0), p.text)); j.append(d, 12.0, egui::TextFormat::simple(prop(12.0), p.muted)); if ui.selectable_label(self.comp.sel == Some(i), j).clicked() { pick = Some(i); } } }
                    else if let Some(m) = msg { ui.colored_label(p.bad, m); }
                }));
                if let Some(i) = pick { self.accept(ui.ctx(), i); self.focus_filter = true; }
            }
        });
    }
    fn suggest(&mut self, ctx: &egui::Context, id: egui::Id) {
        self.comp.close();
        let cur = egui::TextEdit::load_state(ctx, id).and_then(|s| s.cursor.char_range()).map_or(self.filter.chars().count(), |r| r.primary.index.into());
        let end = self.filter.char_indices().nth(cur).map_or(self.filter.len(), |x| x.0);
        let head = &self.filter[..end];
        if head.matches('"').count() % 2 == 1 { return; }
        let start = head.rfind(|c: char| !(c.is_alphanumeric() || "._-".contains(c))).map_or(0, |i| i + head[i..].chars().next().unwrap().len_utf8());
        let w = &head[start..]; if w.is_empty() || w.starts_with(|c: char| c.is_ascii_digit()) { return; }
        let v = filter::complete(w);
        if v.len() == 1 && v[0].name == w { return; }
        self.comp = Complete { items: v.iter().take(12).map(|f| (f.name.to_string(), f.label.to_string())).collect(), sel: None, start, end };
    }
    fn accept(&mut self, ctx: &egui::Context, i: usize) {
        let Some((n, _)) = self.comp.items.get(i).cloned() else { return };
        self.filter.replace_range(self.comp.start..self.comp.end, &n);
        let at = self.filter[..self.comp.start + n.len()].chars().count(); let id = egui::Id::unique("filterbar");
        let mut st = egui::TextEdit::load_state(ctx, id).unwrap_or_default(); st.cursor.set_char_range(Some(egui::text::CCursorRange::one(egui::text::CCursor::new(at)))); st.store(ctx, id); self.comp.close();
    }
    pub fn palette_ui(&mut self, ctx: &egui::Context, act: &mut Vec<Action>) {
        let p = pal(self.set.dark); let pl = self.pal.as_mut().unwrap(); let mut close = false;
        let (d, u, ent, esc) = ctx.input_mut(|i| { let m = Modifiers::NONE; (i.consume_key(m, Key::ArrowDown), i.consume_key(m, Key::ArrowUp), i.consume_key(m, Key::Enter), i.consume_key(m, Key::Escape)) });
        let q = pl.q.to_lowercase(); let words: Vec<&str> = q.split_whitespace().collect(); let hit = |s: &str| { let s = s.to_lowercase(); words.iter().all(|w| s.contains(w)) };
        enum It { C(usize), F(&'static oxshark_core::Field), G(u32) }
        let mut v: Vec<It> = vec![]; if let Ok(n) = q.trim().parse::<u32>() { v.push(It::G(n)); }
        v.extend(CMDS.iter().enumerate().filter(|(_, c)| hit(&format!("{} {}", c.0, c.1))).map(|x| It::C(x.0)));
        if q.len() > 1 { let mut f: Vec<_> = REG.all_fields.iter().filter(|f| !f.name.starts_with('_') && hit(&format!("{} {}", f.name, f.label))).collect(); f.sort_by_key(|f| (!f.name.starts_with(q.trim()), f.name.len())); v.extend(f.into_iter().take(40).map(|f| It::F(f))); }
        v.truncate(60); let n = v.len().max(1);
        if d { pl.sel = (pl.sel + 1) % n; } if u { pl.sel = (pl.sel + n - 1) % n; } pl.sel = pl.sel.min(n - 1);
        let mut go = ent.then_some(pl.sel);
        let m = egui::Modal::new(egui::Id::unique("palette")).show(ctx, |ui| {
            ui.set_width(600.0);
            let r = ui.add(egui::TextEdit::singleline(&mut pl.q).hint_text("Command, field or packet number").font(prop(15.0)).desired_width(f32::INFINITY)); r.request_focus(); if r.changed() { pl.sel = 0; }
            egui::ScrollArea::vertical().max_height(380.0).auto_shrink([false, true]).show(ui, |ui| for (i, it) in v.iter().enumerate() {
                let (a, b, s) = match it { It::C(k) => (CMDS[*k].1.to_string(), CMDS[*k].0.to_string(), CMDS[*k].3.map(|s| ctx.format_shortcut(&s))), It::F(f) => (f.name.into(), format!("Filter by {}", f.label), None), It::G(g) => (format!("Go to packet {g}"), String::new(), None) };
                let (rc, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 25.0), egui::Sense::click()); let on = i == pl.sel;
                if on { ui.painter().rect_filled(rc, 4.0, p.sel); if d || u { resp.scroll_to_me(None); } } else if resp.hovered() { ui.painter().rect_filled(rc, 4.0, p.raised); }
                let w = ui.painter().text(rc.left_center() + egui::vec2(8.0, 0.0), egui::Align2::LEFT_CENTER, a, if matches!(it, It::F(_)) { mono(12.5) } else { prop(13.5) }, p.text).width();
                ui.painter().text(rc.left_center() + egui::vec2(20.0 + w, 0.0), egui::Align2::LEFT_CENTER, b, prop(12.0), p.muted); if let Some(s) = s { ui.painter().text(rc.right_center() - egui::vec2(8.0, 0.0), egui::Align2::RIGHT_CENTER, s, mono(11.5), p.muted); }
                if resp.clicked() { go = Some(i); }
            });
        });
        if let Some(it) = go.and_then(|g| v.get(g)) { close = true; act.push(match it { It::C(k) => Action::Cmd(CMDS[*k].2), It::F(f) => Action::Draft(f.name.into()), It::G(g) => Action::Goto(g.saturating_sub(1)) }); }
        if esc || close || m.should_close() { self.pal = None; }
    }
}
