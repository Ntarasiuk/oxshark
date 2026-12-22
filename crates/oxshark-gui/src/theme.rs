use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle};

#[derive(Clone, Copy)]
pub struct Palette { pub bg: Color32, pub panel: Color32, pub raised: Color32, pub line: Color32, pub text: Color32, pub muted: Color32, pub accent: Color32, pub sel: Color32, pub ok: Color32, pub warn: Color32, pub bad: Color32, pub a: Color32, pub b: Color32 }
const fn c(h: u32) -> Color32 { Color32::from_rgb((h >> 16) as u8, (h >> 8) as u8, h as u8) }
pub const DARK: Palette = Palette { bg: c(0x121519), panel: c(0x191d23), raised: c(0x242a32), line: c(0x2d343e), text: c(0xd9dee6), muted: c(0x8b95a4), accent: c(0xf08a4b), sel: c(0x33506f), ok: c(0x6cc98f), warn: c(0xe9b44c), bad: c(0xf0736a), a: c(0xf2a489), b: c(0x8fc4f4) };
pub const LIGHT: Palette = Palette { bg: c(0xffffff), panel: c(0xf4f5f7), raised: c(0xe6e9ed), line: c(0xd3d8de), text: c(0x1b2027), muted: c(0x5d6774), accent: c(0xb9501a), sel: c(0xbcd8f5), ok: c(0x1d7a45), warn: c(0x8d6200), bad: c(0xb3261e), a: c(0x9c3b1c), b: c(0x1b5c99) };
pub fn pal(dark: bool) -> Palette { if dark { DARK } else { LIGHT } }

pub const ROW: f32 = 20.0;
pub fn mono(s: f32) -> FontId { FontId::new(s, FontFamily::Monospace) }
pub fn prop(s: f32) -> FontId { FontId::new(s, FontFamily::Proportional) }

pub fn fonts(ctx: &egui::Context) {
    let mut f = FontDefinitions::default();
    f.font_data.insert("inter".into(), FontData::from_static(include_bytes!("../assets/Inter.ttf")).into());
    f.font_data.insert("jbm".into(), FontData::from_static(include_bytes!("../assets/JetBrainsMono.ttf")).into());
    f.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "inter".into());
    f.families.get_mut(&FontFamily::Monospace).unwrap().insert(0, "jbm".into());
    ctx.set_fonts(f);
}
pub fn apply(ctx: &egui::Context, dark: bool) {
    let p = pal(dark);
    ctx.set_theme(if dark { egui::Theme::Dark } else { egui::Theme::Light });
    ctx.all_styles_mut(|s| {
        s.text_styles = [(TextStyle::Heading, prop(17.0)), (TextStyle::Body, prop(13.0)), (TextStyle::Button, prop(13.0)), (TextStyle::Small, prop(11.5)), (TextStyle::Monospace, mono(12.0))].into();
        s.spacing.item_spacing = egui::vec2(6.0, 4.0);
        s.spacing.button_padding = egui::vec2(8.0, 3.0);
        let v = &mut s.visuals;
        v.dark_mode = dark; v.panel_fill = p.panel; v.window_fill = p.panel; v.extreme_bg_color = p.bg; v.faint_bg_color = p.raised; v.override_text_color = Some(p.text);
        v.window_stroke = Stroke::new(1.0, p.line); v.selection.bg_fill = p.sel; v.selection.stroke = Stroke::new(1.0, p.text); v.hyperlink_color = p.accent;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open, &mut v.widgets.noninteractive] { w.corner_radius = 4.into(); }
        v.widgets.inactive.weak_bg_fill = p.raised; v.widgets.inactive.bg_fill = p.raised;
        v.widgets.hovered.weak_bg_fill = p.line; v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.muted);
        v.widgets.active.weak_bg_fill = p.sel; v.widgets.open.weak_bg_fill = p.line;
        v.window_corner_radius = 8.into(); v.menu_corner_radius = 6.into();
    });
}
/// Rule colours are authored for dark mode; light mode swaps them, giving dark text on a pastel row.
pub fn rule(dark: bool, bg: [u8; 3], fg: [u8; 3]) -> (Color32, Color32) {
    let t = |c: [u8; 3]| Color32::from_rgb(c[0], c[1], c[2]);
    if dark { return (t(bg), t(fg)); }
    let light = |c: [u8; 3]| c.iter().map(|x| *x as u32).sum::<u32>() > 382;
    let soft = |c: [u8; 3]| t(c.map(|x| 255 - (255 - x) / 2));
    if light(fg) && !light(bg) { (soft(fg), t(bg)) } else { (t(bg), t(fg)) }
}
