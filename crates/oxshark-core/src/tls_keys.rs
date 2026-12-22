//! TLS key material from `SSLKEYLOGFILE` files and pcapng decryption-secrets blocks.
use hashbrown::HashMap;

#[derive(Default)]
pub struct KeyLog {
    secrets: HashMap<([u8; 32], &'static str), Box<[u8]>>,
}
const LABELS: [&str; 7] = ["CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "CLIENT_EARLY_TRAFFIC_SECRET", "EXPORTER_SECRET"];

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 { return None; }
    let n = |c: u8| (c as char).to_digit(16).map(|x| x as u8);
    b.chunks_exact(2).map(|p| Some(n(p[0])? << 4 | n(p[1])?)).collect()
}
impl KeyLog {
    pub fn is_empty(&self) -> bool { self.secrets.is_empty() }
    pub fn len(&self) -> usize { self.secrets.len() }
    pub fn parse(&mut self, text: &str) {
        for l in text.lines() {
            let mut p = l.split_whitespace();
            let (Some(label), Some(cr), Some(sec)) = (p.next(), p.next(), p.next()) else { continue };
            let Some(label) = LABELS.iter().find(|x| **x == label) else { continue };
            let (Some(cr), Some(sec)) = (unhex(cr), unhex(sec.trim_end_matches('\\'))) else { continue };
            if let Ok(cr) = <[u8; 32]>::try_from(cr) { self.secrets.insert((cr, label), sec.into()); }
        }
    }
    pub fn get(&self, client_random: &[u8; 32], label: &'static str) -> Option<&[u8]> { self.secrets.get(&(*client_random, label)).map(|b| &**b) }
}
