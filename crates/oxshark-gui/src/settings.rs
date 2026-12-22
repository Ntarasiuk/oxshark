//! Persistent settings, one JSON file per profile.
use oxshark_core::{color, names::config_dir};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct Column { pub title: String, /** A display-filter field, or one of the built-in `%` columns. */ pub field: String, pub width: f32 }
fn col(t: &str, f: &str, w: f32) -> Column { Column { title: t.into(), field: f.into(), width: w } }

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum DeepMode { Auto, Always, Never }

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dark: bool, pub zoom: f32, pub recent: Vec<PathBuf>, pub columns: Vec<Column>, pub history: Vec<String>, pub saved: Vec<(String, String)>,
    pub keylog: String, pub decode_as: Vec<(String, u16, String)>, pub absolute_seq: bool, pub verify_checksums: bool, pub resolve: bool,
    pub time: u8, pub colorize: bool, pub colors: String, pub deep: DeepMode, pub autoscroll: bool,
    pub iface: Vec<String>, pub bpf: String, pub promisc: bool, pub monitor: bool, pub snaplen: i32, pub buffer: i32,
    pub side_by_side: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Settings { dark: true, zoom: 1.0, recent: vec![], history: vec![], saved: vec![("Web".into(), "http || http2 || tls || quic".into()), ("DNS".into(), "dns || mdns".into()), ("TCP problems".into(), "tcp.analysis.flags && !tcp.analysis.window_update".into()), ("New connections".into(), "tcp.flags.syn == 1 && tcp.flags.ack == 0".into())],
            columns: vec![col("No.", "%n", 70.0), col("Time", "%t", 100.0), col("Source", "%s", 160.0), col("Destination", "%d", 160.0), col("Protocol", "%p", 82.0), col("Length", "%L", 62.0), col("Info", "%i", 600.0)],
            keylog: String::new(), decode_as: vec![], absolute_seq: false, verify_checksums: false, resolve: false, time: 0, colorize: true, colors: String::new(), deep: DeepMode::Auto, autoscroll: true,
            iface: vec![], bpf: String::new(), promisc: true, monitor: false, snaplen: 262144, buffer: 16, side_by_side: false }
    }
}
fn path(profile: &str) -> PathBuf { if profile.is_empty() { config_dir().join("settings.json") } else { config_dir().join("profiles").join(format!("{profile}.json")) } }
impl Settings {
    pub fn load(profile: &str) -> Settings { std::fs::read_to_string(path(profile)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default() }
    pub fn save(&self, profile: &str) {
        let p = path(profile);
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        if let Ok(s) = serde_json::to_string_pretty(self) { let _ = std::fs::write(p, s); }
    }
    pub fn rules(&self) -> Vec<color::Rule> { if self.colors.is_empty() { color::defaults() } else { color::load(&self.colors) } }
}
pub fn profiles() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(config_dir().join("profiles")).into_iter().flatten().flatten().filter_map(|e| Some(e.path().file_stem()?.to_str()?.to_string())).collect();
    v.sort(); v
}
