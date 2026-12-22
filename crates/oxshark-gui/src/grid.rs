//! A sortable, virtualised table used by every statistics window.
use crate::theme::*;
use crate::Action;
use eframe::egui::{self, Align2, Rect, Sense, Ui};

#[derive(Clone)]
pub struct Cell { pub s: String, pub n: Option<f64> }
impl From<String> for Cell { fn from(s: String) -> Self { Cell { s, n: None } } }
impl From<&str> for Cell { fn from(s: &str) -> Self { Cell { s: s.into(), n: None } } }
impl From<u64> for Cell { fn from(v: u64) -> Self { Cell { s: group(v), n: Some(v as f64) } } }
/// Number with a fixed count of decimals.
pub fn f(v: f64, d: usize) -> Cell { Cell { s: format!("{v:.d$}"), n: Some(v) } }
pub fn group(v: u64) -> String { let s = v.to_string(); let mut o = String::new(); for (i, c) in s.chars().enumerate() { if i > 0 && (s.len() - i) % 3 == 0 { o.push(','); } o.push(c); } o }

#[derive(Clone, Default)]
pub struct Grid { pub head: Vec<(String, f32)>, pub rows: Vec<Vec<Cell>>, /** What double-click and the context menu act on. */ pub filters: Vec<String>, pub gotos: Vec<u32>, pub sort: Option<(usize, bool)>, order: Vec<usize>, sel: Option<usize>, pub indent: Vec<usize>, find: String }
impl Grid {
    pub fn new(head: &[(&str, f32)]) -> Grid { Grid { head: head.iter().map(|h| (h.0.into(), h.1)).collect(), ..Default::default() } }
    pub fn push(&mut self, r: Vec<Cell>, filter: String) { self.rows.push(r); self.filters.push(filter); }
    pub fn csv(&self) -> String {
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        let mut o = self.head.iter().map(|h| q(&h.0)).collect::<Vec<_>>().join(",") + "\n";
        for r in &self.rows { o += &r.iter().map(|c| c.n.map_or_else(|| q(&c.s), |n| n.to_string())).collect::<Vec<_>>().join(","); o.push('\n'); }
        o
    }
    fn reorder(&mut self) {
        let q = self.find.to_lowercase();
        self.order = (0..self.rows.len()).filter(|i| q.is_empty() || self.rows[*i].iter().any(|c| c.s.to_lowercase().contains(&q))).collect();
        if let Some((c, desc)) = self.sort {
            let r = &self.rows;
            self.order.sort_by(|a, b| { let (x, y) = (&r[*a][c], &r[*b][c]); let o = match (x.n, y.n) { (Some(x), Some(y)) => x.total_cmp(&y), _ => x.s.cmp(&y.s) }; if desc { o.reverse() } else { o } });
        }
    }
    pub fn selected(&self) -> Option<usize> { self.sel }
    pub fn ui(&mut self, ui: &mut Ui, p: &Palette, act: &mut Vec<Action>) {
        if self.order.is_empty() && self.find.is_empty() { self.reorder(); }
        ui.horizontal(|ui| {
            if ui.add(egui::TextEdit::singleline(&mut self.find).hint_text("Search").desired_width(180.0)).changed() { self.reorder(); }
            if ui.button("Copy as CSV").clicked() { ui.ctx().copy_text(self.csv()); }
            ui.colored_label(p.muted, format!("{} rows", group(self.order.len() as u64)));
        });
        let total: f32 = self.head.iter().map(|h| h.1).sum();
        egui::ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_min_width(total);
            let (hr, _) = ui.allocate_exact_size(egui::vec2(total.max(ui.available_width()), 22.0), Sense::hover());
            ui.painter().rect_filled(hr, 0.0, p.raised);
            let mut x = hr.left(); let mut resort = false;
            for (i, h) in self.head.iter_mut().enumerate() {
                let r = Rect::from_min_size(egui::pos2(x, hr.top()), egui::vec2(h.1, 22.0));
                let g = ui.interact(Rect::from_min_size(egui::pos2(r.right() - 4.0, r.top()), egui::vec2(8.0, 22.0)), ui.scope_id().with(("gr", i)), Sense::drag()).on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                h.1 = (h.1 + g.drag_delta().x).max(30.0);
                let resp = ui.interact(r.shrink2(egui::vec2(4.0, 0.0)), ui.scope_id().with(("gh", i)), Sense::click());
                if resp.clicked() { self.sort = Some(match self.sort { Some((c, d)) if c == i => (i, !d), _ => (i, true) }); resort = true; }
                let mark = match self.sort { Some((c, d)) if c == i => if d { " ↓" } else { " ↑" }, _ => "" };
                ui.painter().with_clip_rect(r).text(r.left_center() + egui::vec2(6.0, 0.0), Align2::LEFT_CENTER, format!("{}{mark}", h.0), prop(12.0), if resp.hovered() { p.text } else { p.muted });
                x += h.1;
            }
            if resort { self.reorder(); }
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW, self.order.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for k in range {
                    let i = self.order[k];
                    let (r, resp) = ui.allocate_exact_size(egui::vec2(total.max(ui.available_width()), ROW), Sense::click());
                    if self.sel == Some(i) { ui.painter().rect_filled(r, 0.0, p.sel); } else if resp.hovered() { ui.painter().rect_filled(r, 0.0, p.raised); }
                    let mut x = r.left();
                    for (c, cell) in self.rows[i].iter().enumerate() {
                        let w = self.head[c].1; let cr = Rect::from_min_size(egui::pos2(x, r.top()), egui::vec2(w, ROW));
                        let ind = if c == 0 { self.indent.get(i).map_or(0.0, |d| *d as f32 * 14.0) } else { 0.0 };
                        let pt = ui.painter().with_clip_rect(cr.intersect(ui.clip_rect()));
                        if cell.n.is_some() { pt.text(cr.right_center() - egui::vec2(8.0, 0.0), Align2::RIGHT_CENTER, &cell.s, mono(11.5), p.text); } else { pt.text(cr.left_center() + egui::vec2(6.0 + ind, 0.0), Align2::LEFT_CENTER, &cell.s, prop(12.5), p.text); }
                        x += w;
                    }
                    let flt = self.filters.get(i).filter(|f| !f.is_empty()).cloned(); let go = self.gotos.get(i).copied();
                    if resp.clicked() { self.sel = Some(i); if let Some(g) = go { act.push(Action::Goto(g)); } }
                    if resp.double_clicked() { if let Some(f) = &flt { act.push(Action::Filter(f.clone())); } }
                    resp.context_menu(|ui| {
                        if let Some(f) = &flt { crate::filter_menu(ui, f, act); }
                        if ui.button("Copy row").clicked() { ui.ctx().copy_text(self.rows[i].iter().map(|c| c.s.clone()).collect::<Vec<_>>().join("\t")); ui.close(); }
                    });
                }
            });
        });
    }
}
