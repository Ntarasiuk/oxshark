//! Name resolution from local data only: hosts files, captured DNS answers, services, MAC vendors, GeoIP.
use crate::dissect::*;
use crate::field::*;
use crate::session::Tables;
use hashbrown::HashMap;
use std::path::PathBuf;

#[derive(Default)]
pub struct Names { pub hosts: HashMap<Addr, String>, services: HashMap<(bool, u16), String>, vendors: HashMap<[u8; 3], String>, geo: Vec<maxminddb::Reader<Vec<u8>>> }

pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OXSHARK_CONFIG_DIR") { return d.into(); }
    let h = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).or_else(|| std::env::var_os("APPDATA").map(PathBuf::from)).unwrap_or_default();
    h.join("oxshark")
}
impl Names {
    pub fn load() -> Names {
        let mut n = Names::default();
        let cfg = config_dir();
        for p in [PathBuf::from("/etc/hosts"), cfg.join("hosts")] { for l in std::fs::read_to_string(p).unwrap_or_default().lines() {
            let mut w = l.split('#').next().unwrap().split_whitespace();
            if let (Some(Ok(ip)), Some(h)) = (w.next().map(|a| a.parse::<std::net::IpAddr>()), w.next()) { n.hosts.entry(ip_addr(ip)).or_insert_with(|| h.into()); }
        } }
        for l in std::fs::read_to_string("/etc/services").unwrap_or_default().lines() {
            let mut w = l.split('#').next().unwrap().split_whitespace();
            if let (Some(name), Some((p, pr))) = (w.next(), w.next().and_then(|x| x.split_once('/'))) { if let Ok(p) = p.parse() { n.services.entry((pr == "tcp", p)).or_insert_with(|| name.into()); } }
        }
        // "manuf"-style (AA:BB:CC <tab> Short) or IEEE oui.txt ("AA-BB-CC   (hex)  Name").
        for p in [cfg.join("manuf"), cfg.join("oui.txt"), "/usr/share/ieee-data/oui.txt".into(), "/usr/share/wireshark/manuf".into(), "/var/lib/ieee-data/oui.txt".into()] {
            for l in std::fs::read_to_string(p).unwrap_or_default().lines() {
                let Some((a, r)) = l.trim().split_once(char::is_whitespace) else { continue };
                if a.len() != 8 { continue; }
                if let Some(b) = crate::tls_keys::unhex(&a.replace([':', '-'], "")) { if let Ok(k) = <[u8; 3]>::try_from(b) { n.vendors.entry(k).or_insert_with(|| r.trim().trim_start_matches("(hex)").trim().split('\t').next().unwrap().into()); } }
            }
        }
        for d in [cfg.join("geoip"), "/usr/share/GeoIP".into(), "/opt/homebrew/var/GeoIP".into(), "/var/lib/GeoIP".into()] {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() { if e.path().extension().is_some_and(|x| x == "mmdb") { if let Ok(r) = maxminddb::Reader::open_readfile(e.path()) { n.geo.push(r); } } }
        }
        n
    }
    /// Learns names from DNS answers present in the capture.
    pub fn learn(&mut self, t: &Tables, ids: &[u32]) {
        let g = |n: &str| REG.fields.get(n).and_then(|v| v.first()).copied();
        let (Some(name), Some(a)) = (g("dns.resp.name"), g("dns.a")) else { return };
        let q = g("dns.qry.name"); let a6 = g("dns.aaaa");
        let want: Vec<&'static Field> = [Some(name), Some(a), q, a6].into_iter().flatten().collect();
        for (k, v) in t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<(Addr, String)>, cx| {
            // CDNs answer through CNAMEs; the question is the name people recognise.
            let nm = q.and_then(|q| cx.node(q)).or_else(|| cx.node(name)); let Some(nm) = nm else { return };
            for n in &cx.nodes { let k = match n.val { Value::Ip4(x) if std::ptr::eq(n.field, a) => Addr::V4(x), Value::Ip6(x) if a6.is_some_and(|f| std::ptr::eq(n.field, f)) => Addr::V6(x), _ => continue }; o.push((k, nm.val.show(nm.field).into_owned())); }
        }).into_iter().flatten() { self.hosts.insert(k, v); }
        for (k, v) in &t.names { self.hosts.insert(*k, v.clone()); }
    }
    pub fn host(&self, a: Addr) -> String {
        if let Some(h) = self.hosts.get(&a) { return h.clone(); }
        if let Addr::Mac(m) = a { if let Some(v) = self.vendor(&m) { return format!("{}_{}", v.split_whitespace().next().unwrap_or(v), mac_str(&m[3..])); } if m == [255; 6] { return "Broadcast".into(); } }
        a.to_string()
    }
    pub fn vendor(&self, m: &[u8]) -> Option<&str> { self.vendors.get(m.get(..3)?).map(|s| s.as_str()) }
    pub fn service(&self, tcp: bool, p: u16) -> Option<&str> { self.services.get(&(tcp, p)).map(|s| s.as_str()) }
    pub fn has_geo(&self) -> bool { !self.geo.is_empty() }
    /// "City, Country, AS" from any installed MaxMind databases.
    pub fn geo(&self, a: Addr) -> Option<String> {
        let ip: std::net::IpAddr = match a { Addr::V4(x) => x.into(), Addr::V6(x) => x.into(), _ => return None };
        let mut v = vec![];
        for r in &self.geo {
            let Ok(Some(j)) = r.lookup::<serde_json::Value>(ip) else { continue };
            for p in ["/city/names/en", "/country/names/en", "/autonomous_system_organization"] { if let Some(s) = j.pointer(p).and_then(|x| x.as_str()) { if !v.iter().any(|x| x == s) { v.push(s.to_string()); } } }
        }
        (!v.is_empty()).then(|| v.join(", "))
    }
}
pub fn ip_addr(i: std::net::IpAddr) -> Addr { match i { std::net::IpAddr::V4(a) => Addr::V4(a.octets()), std::net::IpAddr::V6(a) => Addr::V6(a.octets()) } }
