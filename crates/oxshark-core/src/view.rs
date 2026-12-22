//! Owned, display-ready dissection of one packet, from either engine.
use crate::dissect::*;
use crate::session::Tables;

#[derive(Clone, Debug, Default)]
pub struct Item {
    pub label: String,
    pub depth: u8,
    pub src: usize,
    pub off: usize,
    pub len: usize,
    /// Field name, empty for free text.
    pub name: String,
    /// Display filter selecting this value.
    pub filter: Option<String>,
    pub value: String,
    pub sev: Option<Sev>,
    pub desc: String,
}
#[derive(Clone, Debug, Default)]
pub struct PacketView { pub items: Vec<Item>, pub sources: Vec<(String, Vec<u8>)>, pub engine: &'static str, /** Native dissection stopped at an unknown payload. */ pub partial: bool }

impl PacketView {
    pub fn native(t: &Tables, i: u32) -> PacketView {
        t.with(i, Mode::Full, |cx| PacketView {
            engine: "oxshark",
            partial: cx.layers.last().is_some_and(|l| l.name == "data"),
            sources: cx.sources.iter().map(|(n, d)| (n.to_string(), d.to_vec())).collect(),
            items: cx.nodes.iter().filter(|n| n.flags & HIDDEN == 0).map(|n| Item {
                label: n.label().into_owned(), depth: n.depth, src: n.src as usize, off: n.off as usize, len: n.len as usize,
                name: if n.field.name == "_ws.text" { String::new() } else { n.field.name.into() },
                filter: crate::filter::for_node(n, None), value: n.val.pretty(n.field),
                sev: if n.flags & EXPERT != 0 { ["Error", "Warn", "Note", "Chat"].iter().zip([Sev::Error, Sev::Warn, Sev::Note, Sev::Chat]).find(|(s, _)| n.label().contains(&format!("({s}"))).map(|x| x.1) } else { None },
                desc: format!("{} ({})", n.field.label, n.field.type_name()),
            }).collect(),
        })
    }
    /// Indexes of children-bearing items' subtree ends.
    pub fn has_children(&self, i: usize) -> bool { self.items.get(i + 1).is_some_and(|n| n.depth > self.items[i].depth) }
    /// Deepest item covering byte `off` of source `src`.
    pub fn at(&self, src: usize, off: usize) -> Option<usize> {
        self.items.iter().enumerate().filter(|(_, n)| n.src == src && n.len > 0 && n.off <= off && off < n.off + n.len).min_by_key(|(i, n)| (n.len, usize::MAX - i)).map(|x| x.0)
    }
    pub fn text(&self) -> String { self.items.iter().map(|n| format!("{:w$}{}\n", "", n.label, w = n.depth as usize * 4)).collect() }
}

pub fn hexdump(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 5);
    for (i, c) in d.chunks(16).enumerate() {
        s += &format!("{:04x}  ", i * 16);
        for k in 0..16 { s += &c.get(k).map_or("   ".into(), |b| format!("{b:02x} ")); if k == 7 { s.push(' '); } }
        s += "  ";
        s.extend(c.iter().map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' }));
        s.push('\n');
    }
    s
}
