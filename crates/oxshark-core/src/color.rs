//! Packet-list colouring rules, stored in Wireshark's `colorfilters` text format.
use crate::filter::Filter;

#[derive(Clone)]
pub struct Rule { pub name: String, pub filter: String, pub bg: [u8; 3], pub fg: [u8; 3], pub on: bool, pub compiled: Option<Filter> }
impl Rule {
    pub fn new(name: &str, filter: &str, bg: [u8; 3], fg: [u8; 3]) -> Rule { let mut r = Rule { name: name.into(), filter: filter.into(), bg, fg, on: true, compiled: None }; r.compile(); r }
    pub fn compile(&mut self) { self.compiled = crate::filter::compile(&self.filter).ok().flatten(); }
}
/// Default rules, tuned for dark backgrounds. The first match wins.
pub fn defaults() -> Vec<Rule> {
    let r = Rule::new;
    vec![
        r("Malformed or error", "_ws.malformed || _ws.expert.severity == \"Error\"", [92, 26, 32], [255, 205, 200]),
        r("TCP reset", "tcp.flags.reset == 1", [84, 30, 36], [255, 190, 180]),
        r("TCP problem", "tcp.analysis.flags && !tcp.analysis.window_update && !tcp.analysis.keep_alive && !tcp.analysis.keep_alive_ack", [66, 34, 38], [255, 170, 160]),
        r("ICMP error", "icmp.type in {3..5, 11} || icmpv6.type in {1..4}", [72, 50, 22], [255, 214, 140]),
        r("Routing", "ospf || bgp || isis || eigrp || rip || hsrp || vrrp || pim", [58, 48, 24], [240, 220, 160]),
        r("Name resolution", "dns || mdns || llmnr || nbns", [22, 44, 66], [170, 212, 250]),
        r("ARP, ICMP and discovery", "arp || icmp || icmpv6 || dhcp || dhcpv6 || igmp || lldp || cdp || stp", [52, 46, 26], [238, 220, 160]),
        r("HTTP", "http || http2 || websocket || http3", [24, 52, 36], [178, 236, 190]),
        r("Encrypted", "tls || quic || dtls || ssh || wg || esp", [42, 36, 64], [212, 200, 250]),
        r("File sharing", "smb || smb2 || nbss || nfs", [58, 50, 24], [245, 226, 160]),
        r("Databases", "mysql || pgsql || resp || mongo || tds || tns || cql || memcache", [20, 52, 54], [165, 232, 230]),
        r("Voice", "sip || rtp || rtcp || sdp", [54, 32, 54], [240, 190, 236]),
        r("TCP open/close", "tcp.flags.syn == 1 || tcp.flags.fin == 1", [40, 44, 50], [205, 212, 222]),
    ]
}
fn hex(c: [u8; 3]) -> String { c.iter().map(|x| format!("{}", *x as u32 * 257)).collect::<Vec<_>>().join(",") }
pub fn save(r: &[Rule]) -> String { r.iter().map(|r| format!("{}@{}@{}@[{}][{}]\n", if r.on { "" } else { "!" }, r.name, r.filter, hex(r.bg), hex(r.fg))).collect() }
/// Parses a Wireshark `colorfilters` file.
pub fn load(s: &str) -> Vec<Rule> {
    let col = |c: &str| -> Option<[u8; 3]> { let v: Vec<u8> = c.trim_matches(['[', ']']).split(',').filter_map(|x| x.trim().parse::<u32>().ok()).map(|x| (x / 257) as u8).collect(); v.try_into().ok() };
    s.lines().filter(|l| !l.starts_with('#')).filter_map(|l| {
        let (on, l) = match l.strip_prefix('!') { Some(l) => (false, l), None => (true, l) };
        let (l, cols) = l.strip_prefix('@')?.rsplit_once('@')?;
        let (name, f) = l.split_once('@')?;
        let (bg, fg) = cols.split_once("][")?;
        let mut r = Rule::new(name, f, col(bg)?, col(fg)?); r.on = on; Some(r)
    }).collect()
}
