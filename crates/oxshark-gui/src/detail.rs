//! Protocol tree and byte view. Selecting in one highlights the other.
use crate::theme::*;
use crate::{Action, App, Focus};
use eframe::egui::{self, Align2, Color32, Key, Rect, Sense, Stroke, Ui};
use oxshark_core::{dissect::Sev, view::PacketView};
use std::collections::HashMap;

#[derive(Default)]
pub struct Detail { pub v: PacketView, pub pkt: Option<u32>, pub sel: Option<usize>, hover: Option<usize>, pub open: HashMap<String, bool>, pub src: usize, pub scroll: bool, hex_scroll: bool, pub waiting: bool }
const PLUMBING: [&str; 10] = ["frame", "eth", "ip", "ipv6", "tcp", "udp", "null", "sll", "sll2", "vlan"];

impl Detail {
    pub fn set(&mut self, pkt: u32, v: PacketView) {
        // Keep the same field selected while stepping through packets.
        let keep = self.sel.and_then(|s| self.v.items.get(s)).map(|i| i.name.clone()).filter(|n| !n.is_empty());
        self.sel = keep.and_then(|n| v.items.iter().position(|i| i.name == n));
        self.src = self.sel.map_or(0, |s| v.items[s].src).min(v.sources.len().saturating_sub(1));
        self.v = v; self.pkt = Some(pkt); self.hover = None; self.hex_scroll = self.sel.is_some();
    }
    fn key(&self, i: usize) -> String { let n = &self.v.items[i]; if n.name.is_empty() { n.label.split([':', ',']).next().unwrap_or("").to_string() } else { n.name.clone() } }
    pub fn is_open(&self, i: usize) -> bool { let k = self.key(i); self.open.get(&k).copied().unwrap_or(self.v.items[i].depth == 0 && !PLUMBING.contains(&k.as_str())) }
    fn rows(&self) -> Vec<usize> {
        let (mut o, mut i) = (vec![], 0);
        while i < self.v.items.len() {
            o.push(i);
            let d = self.v.items[i].depth;
            i += 1;
            if self.v.has_children(i - 1) && !self.is_open(i - 1) { while i < self.v.items.len() && self.v.items[i].depth > d { i += 1; } }
        }
        o
    }
    fn reveal(&mut self, i: usize) { let mut d = self.v.items[i].depth; for k in (0..i).rev() { if self.v.items[k].depth < d { d = self.v.items[k].depth; let key = self.key(k); self.open.insert(key, true); } } self.scroll = true; }
    pub fn all(&mut self, open: bool) { for i in 0..self.v.items.len() { if self.v.has_children(i) { let k = self.key(i); self.open.insert(k, open); } } }
    pub fn bytes_of(&self, i: usize) -> &[u8] { let n = &self.v.items[i]; self.v.sources.get(n.src).and_then(|s| s.1.get(n.off..n.off + n.len)).unwrap_or(&[]) }
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
pub fn carray(b: &[u8]) -> String { format!("static const unsigned char data[{}] = {{\n{}}};\n", b.len(), b.chunks(12).map(|c| format!("  {},\n", c.iter().map(|x| format!("0x{x:02x}")).collect::<Vec<_>>().join(", "))).collect::<String>()) }

impl App {
    pub fn tree_ui(&mut self, ui: &mut Ui, act: &mut Vec<Action>) {
        let p = pal(self.set.dark);
        ui.painter().rect_filled(ui.available_rect_before_wrap(), 0.0, p.bg);
        if self.detail.v.items.is_empty() { ui.centered_and_justified(|ui| ui.colored_label(p.muted, "Select a packet to see its details")); return; }
        let rows = self.detail.rows();
        if self.focus == Focus::Tree && !ui.ctx().egui_wants_keyboard_input() {
            let (up, dn, l, r) = ui.input_mut(|i| { let m = egui::Modifiers::NONE; (i.count_and_consume_key(m, Key::ArrowUp), i.count_and_consume_key(m, Key::ArrowDown), i.consume_key(m, Key::ArrowLeft), i.consume_key(m, Key::ArrowRight)) });
            if up + dn > 0 { let cur = self.detail.sel.and_then(|s| rows.iter().position(|r| *r == s)).unwrap_or(0); let to = (cur + dn).saturating_sub(up).min(rows.len() - 1); self.pick(rows[to]); self.detail.scroll = true; }
            if let (true, Some(s)) = (l || r, self.detail.sel) { let k = self.detail.key(s); self.detail.open.insert(k, r); }
        }
        let mut sa = egui::ScrollArea::vertical().id_salt("tree").auto_shrink([false, false]);
        if std::mem::take(&mut self.detail.scroll) { if let Some(k) = self.detail.sel.and_then(|s| rows.iter().position(|r| *r == s)) { sa = sa.vertical_scroll_offset((k as f32 * ROW - ui.available_height() / 2.0).max(0.0)); } }
        let mut hover = None;
        sa.show_rows(ui, ROW, rows.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for k in range {
                let i = rows[k];
                let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW), Sense::click());
                let it = &self.detail.v.items[i];
                let (d, kids) = (it.depth as f32, self.detail.v.has_children(i));
                let sel = self.detail.sel == Some(i);
                let pt = ui.painter();
                if sel { pt.rect_filled(r, 0.0, p.sel); } else if it.depth == 0 { pt.rect_filled(r, 0.0, p.panel); }
                if !sel && (resp.hovered() || self.detail.hover == Some(i)) { pt.rect_filled(r, 0.0, p.raised); }
                if let Some(s) = it.sev { pt.rect_filled(Rect::from_min_size(r.min, egui::vec2(3.0, ROW)), 0.0, sev(&p, s)); }
                let x = r.left() + 8.0 + d * 15.0;
                if kids { let c = egui::pos2(x + 4.0, r.center().y); let t = if self.detail.is_open(i) { vec![c + egui::vec2(-4.0, -2.0), c + egui::vec2(4.0, -2.0), c + egui::vec2(0.0, 3.0)] } else { vec![c + egui::vec2(-2.0, -4.0), c + egui::vec2(3.0, 0.0), c + egui::vec2(-2.0, 4.0)] }; pt.add(egui::Shape::convex_polygon(t, p.muted, Stroke::NONE)); }
                let col = match it.sev { Some(s) => sev(&p, s), _ => p.text };
                let lab: String = it.label.chars().take(500).collect();
                pt.text(egui::pos2(x + 15.0, r.center().y), Align2::LEFT_CENTER, lab, if it.depth == 0 { prop(13.0) } else { mono(12.0) }, col);
                if resp.hovered() { hover = Some(i); }
                let toggle = kids && (resp.double_clicked() || resp.clicked() && resp.interact_pointer_pos().is_some_and(|q| q.x < x + 14.0));
                if toggle { let o = !self.detail.is_open(i); let key = self.detail.key(i); if ui.input(|i| i.modifiers.shift) { self.detail.all(o); } else { self.detail.open.insert(key, o); } }
                if resp.clicked() || resp.secondary_clicked() { self.focus = Focus::Tree; self.pick(i); }
                if resp.double_clicked() && !kids { let it = &self.detail.v.items[i]; if it.name.ends_with("_in") || it.name.contains("frame") || it.name.ends_with("_frame") { if let Ok(n) = it.value.trim().parse::<u32>() { act.push(Action::Goto(n.saturating_sub(1))); } } }
                let it = self.detail.v.items[i].clone();
                resp.context_menu(|ui| {
                    ui.set_min_width(210.0);
                    if let Some(f) = &it.filter { crate::filter_menu(ui, f, act); ui.separator(); }
                    if !it.name.is_empty() {
                        if ui.button("Add as column").clicked() { act.push(Action::Column(it.label.split(':').next().unwrap_or(&it.name).trim().to_string(), it.name.clone())); ui.close(); }
                        if ui.button("Count values").clicked() { act.push(Action::TopValues(it.name.clone())); ui.close(); }
                        if ui.button("Graph over time").clicked() { act.push(Action::GraphField(it.name.clone())); ui.close(); }
                        if let Some(f) = &it.filter { if ui.button("Colour matching packets").clicked() { act.push(Action::Colour(f.clone())); ui.close(); } }
                        ui.separator();
                    }
                    ui.menu_button("Copy", |ui| {
                        let b = self.detail.bytes_of(i);
                        let mut end = i + 1; while end < self.detail.v.items.len() && self.detail.v.items[end].depth > it.depth { end += 1; }
                        for (l, t) in [("Line", it.label.clone()), ("Value", it.value.clone()), ("Field name", it.name.clone()), ("Bytes as hex", hex(b)), ("Bytes as text", String::from_utf8_lossy(b).into()), ("Bytes as C array", carray(b)), ("Subtree", self.detail.v.items[i..end].iter().map(|n| format!("{:w$}{}\n", "", n.label, w = (n.depth - it.depth) as usize * 4)).collect())] { if ui.button(l).clicked() { ui.ctx().copy_text(t); ui.close(); } }
                    });
                    if it.len > 0 && ui.button("Save bytes…").clicked() { if let Some(f) = rfd::FileDialog::new().set_file_name("bytes.bin").save_file() { if let Err(e) = std::fs::write(f, self.detail.bytes_of(i)) { act.push(Action::Error(e.to_string())); } } ui.close(); }
                    if kids { ui.separator(); if ui.button("Expand all").clicked() { self.detail.all(true); ui.close(); } if ui.button("Collapse all").clicked() { self.detail.all(false); ui.close(); } }
                });
            }
        });
        if hover.is_some() || ui.ui_contains_pointer() { self.detail.hover = hover; }
    }
    pub fn pick(&mut self, i: usize) { self.detail.sel = Some(i); let n = &self.detail.v.items[i]; if n.len > 0 { self.detail.src = n.src; self.detail.hex_scroll = true; } }

    pub fn hex_ui(&mut self, ui: &mut Ui) {
        let p = pal(self.set.dark);
        ui.painter().rect_filled(ui.available_rect_before_wrap(), 0.0, p.bg);
        if self.detail.v.sources.is_empty() { ui.take_available_space(); return; }
        if self.detail.v.sources.len() > 1 { egui::ScrollArea::horizontal().id_salt("srcs").show(ui, |ui| ui.horizontal(|ui| for (i, s) in self.detail.v.sources.iter().enumerate() { if ui.selectable_label(self.detail.src == i, format!("{} ({})", s.0, s.1.len())).clicked() { self.detail.src = i; self.detail.sel = None; } })); }
        let src = self.detail.src.min(self.detail.v.sources.len() - 1);
        let n = self.detail.v.sources[src].1.len();
        let font = mono(12.0); let cw = ui.ctx().fonts_mut(|f| f.glyph_width(&font, '0'));
        let rows = n.div_ceil(16);
        let (hx, tx) = (cw * 7.5, cw * (7.5 + 16.0 * 3.0 + 2.5));
        // x position of byte `c` in the hex block, with a gap after the eighth.
        let bx = |c: usize| hx + c as f32 * cw * 3.0 + if c >= 8 { cw } else { 0.0 };
        let mut sa = egui::ScrollArea::vertical().id_salt(("hex", src)).auto_shrink([false, false]);
        if std::mem::take(&mut self.detail.hex_scroll) { if let Some(i) = self.detail.sel.and_then(|s| self.detail.v.items.get(s)) { sa = sa.vertical_scroll_offset(((i.off / 16) as f32 * 18.0 - ui.available_height() / 3.0).max(0.0)); } }
        let range = |i: Option<usize>, d: &Detail| i.and_then(|i| d.v.items.get(i)).filter(|n| n.src == src && n.len > 0).map(|n| n.off..n.off + n.len);
        let (rs, rh) = (range(self.detail.sel, &self.detail), range(self.detail.hover, &self.detail));
        let mut over = None; let mut click = None;
        sa.show_rows(ui, 18.0, rows, |ui, vis| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for row in vis {
                let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width().max(tx + cw * 18.0), 18.0), Sense::click());
                let d = &self.detail.v.sources[src].1[row * 16..((row + 1) * 16).min(n)];
                let pt = ui.painter(); let o = row * 16; let left = r.left() + 8.0;
                for (rg, c) in [(&rh, p.raised), (&rs, p.sel)] { if let Some(g) = rg {
                    let (a, b) = (g.start.max(o), g.end.min(o + d.len()));
                    if a < b { let (a, b) = (a - o, b - o - 1);
                        pt.rect_filled(Rect::from_x_y_ranges(left + bx(a) - cw * 0.4..=left + bx(b) + cw * 2.4, r.y_range()), 0.0, c);
                        pt.rect_filled(Rect::from_x_y_ranges(left + tx + a as f32 * cw..=left + tx + (b + 1) as f32 * cw, r.y_range()), 0.0, c); }
                } }
                pt.text(egui::pos2(left, r.center().y), Align2::LEFT_CENTER, format!("{o:05x}"), font.clone(), p.muted);
                let mut h = String::with_capacity(50); for (i, b) in d.iter().enumerate() { if i == 8 { h.push(' '); } h += &format!("{b:02x} "); }
                pt.text(egui::pos2(left + hx, r.center().y), Align2::LEFT_CENTER, h, font.clone(), p.text);
                pt.text(egui::pos2(left + tx, r.center().y), Align2::LEFT_CENTER, d.iter().map(|b| if (32..127).contains(b) { *b as char } else { '·' }).collect::<String>(), font.clone(), p.b);
                if let Some(q) = resp.hover_pos() {
                    let x = q.x - left;
                    let c = if x >= tx { ((x - tx) / cw) as usize } else { (0..16).rev().find(|c| x >= bx(*c) - cw * 0.5).unwrap_or(99) };
                    if c < d.len() { over = self.detail.v.at(src, o + c); if resp.clicked() { click = over; } }
                }
                resp.context_menu(|ui| {
                    let all = &self.detail.v.sources[src].1;
                    for (l, t) in [("Copy all as hex dump", oxshark_core::view::hexdump(all)), ("Copy all as hex", hex(all)), ("Copy all as text", String::from_utf8_lossy(all).into()), ("Copy all as C array", carray(all))] { if ui.button(l).clicked() { ui.ctx().copy_text(t); ui.close(); } }
                });
            }
        });
        if ui.ui_contains_pointer() { self.detail.hover = over; }
        if let Some(i) = click { self.detail.reveal(i); self.detail.sel = Some(i); self.focus = Focus::Tree; }
    }
}
pub fn sev(p: &Palette, s: Sev) -> Color32 { match s { Sev::Error => p.bad, Sev::Warn => p.warn, Sev::Note => p.b, Sev::Chat => p.muted } }
