//! Network layer: IPv4, IPv6 and extension headers, ICMP, ICMPv6/NDP, IGMP, GRE, AH/ESP.
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use std::borrow::Cow;

fields! {
    IP = proto("ip", "Internet Protocol Version 4", "IPv4");
    IP_VER = uint("ip.version", "Version");
    IP_HL = uint("ip.hdr_len", "Header Length").units("bytes");
    IP_DSF = hex("ip.dsfield", "Differentiated Services Field", 2).alias(&["ip.tos"]);
    IP_DSCP = uint("ip.dsfield.dscp", "Differentiated Services Codepoint").vals_fn(dscp);
    IP_ECN = uint("ip.dsfield.ecn", "Explicit Congestion Notification").vals(&ECN);
    IP_LEN = uint("ip.len", "Total Length");
    IP_ID = Field::new("ip.id", "Identification", Ty::Uint).disp(Disp::HexDec(4));
    IP_FLAGS = hex("ip.flags", "Flags", 1);
    IP_RB = boolean("ip.flags.rb", "Reserved bit");
    IP_DF = boolean("ip.flags.df", "Don't fragment");
    IP_MF = boolean("ip.flags.mf", "More fragments");
    IP_OFF = uint("ip.frag_offset", "Fragment Offset");
    IP_TTL = uint("ip.ttl", "Time to Live");
    IP_PROTO = uint("ip.proto", "Protocol").vals_fn(ipproto);
    IP_CSUM = hex("ip.checksum", "Header Checksum", 4);
    IP_CSUM_ST = uint("ip.checksum.status", "Header checksum status").vals(&CSUM);
    IP_SRC = ipv4("ip.src", "Source Address").alias(&["ip.addr", "ip.src_host", "ip.host"]);
    IP_DST = ipv4("ip.dst", "Destination Address").alias(&["ip.addr", "ip.dst_host", "ip.host"]);
    IP_FRAG_IN = framenum("ip.reassembled_in", "Reassembled IPv4 in frame");
    IP_FRAG = framenum("ip.fragment", "Frame");
    IP_FRAG_CNT = uint("ip.fragment.count", "Fragment count");
    IP_RLEN = uint("ip.reassembled.length", "Reassembled IPv4 length");
    IP_STREAM = uint("ip.stream", "Stream index");
    IP6 = proto("ipv6", "Internet Protocol Version 6", "IPv6");
    IP6_VER = uint("ipv6.version", "Version").alias(&["ip.version"]);
    IP6_TC = hex("ipv6.tclass", "Traffic Class", 2);
    IP6_DSCP = uint("ipv6.tclass.dscp", "Differentiated Services Codepoint").vals_fn(dscp);
    IP6_ECN = uint("ipv6.tclass.ecn", "Explicit Congestion Notification").vals(&ECN);
    IP6_FLOW = hex("ipv6.flow", "Flow Label", 6);
    IP6_PLEN = uint("ipv6.plen", "Payload Length");
    IP6_NXT = uint("ipv6.nxt", "Next Header").vals_fn(ipproto);
    IP6_HLIM = uint("ipv6.hlim", "Hop Limit");
    IP6_SRC = ipv6("ipv6.src", "Source Address").alias(&["ipv6.addr", "ipv6.src_host", "ipv6.host"]);
    IP6_DST = ipv6("ipv6.dst", "Destination Address").alias(&["ipv6.addr", "ipv6.dst_host", "ipv6.host"]);
    HOPOPTS = none("ipv6.hopopts", "IPv6 Hop-by-Hop Option");
    DSTOPTS = none("ipv6.dstopts", "Destination Options for IPv6");
    ROUTING = none("ipv6.routing", "Routing Header for IPv6");
    ROUTING_TYPE = uint("ipv6.routing.type", "Type").vals(&[(0, "Source Route"), (2, "Type 2 Routing Header"), (3, "RPL Source Route Header"), (4, "Segment Routing")]);
    ROUTING_LEFT = uint("ipv6.routing.segleft", "Segments Left");
    SRH_ADDR = ipv6("ipv6.routing.srh.addr", "Address");
    FRAGHDR = none("ipv6.fraghdr", "Fragment Header for IPv6");
    F6_NXT = uint("ipv6.fraghdr.nxt", "Next header").vals_fn(ipproto);
    F6_OFF = uint("ipv6.fraghdr.offset", "Offset");
    F6_MORE = boolean("ipv6.fraghdr.more", "More Fragments").flag("Yes", "No");
    F6_ID = hex("ipv6.fraghdr.ident", "Identification", 8);
    F6_IN = framenum("ipv6.reassembled.in", "Reassembled IPv6 in frame");
    ICMP = proto("icmp", "Internet Control Message Protocol", "ICMP");
    ICMP_TYPE = uint("icmp.type", "Type").vals_fn(icmp_type);
    ICMP_CODE = uint("icmp.code", "Code");
    ICMP_CSUM = hex("icmp.checksum", "Checksum", 4);
    ICMP_IDENT = Field::new("icmp.ident", "Identifier (BE)", Ty::Uint).disp(Disp::DecHex(4));
    ICMP_SEQ = Field::new("icmp.seq", "Sequence Number (BE)", Ty::Uint).disp(Disp::DecHex(4));
    ICMP_SEQ_LE = Field::new("icmp.seq_le", "Sequence Number (LE)", Ty::Uint).disp(Disp::DecHex(4));
    ICMP_MTU = uint("icmp.mtu", "MTU of next hop");
    ICMP_GW = ipv4("icmp.redir_gw", "Gateway Address");
    ICMP_UNUSED = bytes("icmp.unused", "Unused");
    ICMP6 = proto("icmpv6", "Internet Control Message Protocol v6", "ICMPv6");
    ICMP6_TYPE = uint("icmpv6.type", "Type").vals_fn(icmp6_type);
    ICMP6_CODE = uint("icmpv6.code", "Code");
    ICMP6_CSUM = hex("icmpv6.checksum", "Checksum", 4);
    ICMP6_ID = hex("icmpv6.echo.identifier", "Identifier", 4);
    ICMP_RESP_IN = framenum("icmp.resp_in", "Response frame");
    ICMP_RESP_TO = framenum("icmp.resp_to", "Request frame");
    ICMP_RTT = Field::new("icmp.resptime", "Response time", Ty::Float);
    ICMP6_RESP_IN = framenum("icmpv6.resp_in", "Response In");
    ICMP6_RESP_TO = framenum("icmpv6.resp_to", "Response To");
    ICMP6_RTT = Field::new("icmpv6.resptime", "Response Time", Ty::Float);
    ICMP6_SEQ = uint("icmpv6.echo.sequence_number", "Sequence");
    ICMP6_MTU = uint("icmpv6.mtu", "MTU");
    ND_NS_TGT = ipv6("icmpv6.nd.ns.target_address", "Target Address");
    ND_NA_FLAGS = hex("icmpv6.nd.na.flag", "Flags", 8);
    ND_NA_R = boolean("icmpv6.nd.na.flag.r", "Router");
    ND_NA_S = boolean("icmpv6.nd.na.flag.s", "Solicited");
    ND_NA_O = boolean("icmpv6.nd.na.flag.o", "Override");
    ND_NA_TGT = ipv6("icmpv6.nd.na.target_address", "Target Address");
    ND_RA_HLIM = uint("icmpv6.nd.ra.cur_hop_limit", "Cur hop limit");
    ND_RA_FLAGS = hex("icmpv6.nd.ra.flag", "Flags", 2);
    ND_RA_M = boolean("icmpv6.nd.ra.flag.m", "Managed address configuration");
    ND_RA_O = boolean("icmpv6.nd.ra.flag.o", "Other configuration");
    ND_RA_LIFE = uint("icmpv6.nd.ra.router_lifetime", "Router lifetime (s)");
    ND_RA_REACH = uint("icmpv6.nd.ra.reachable_time", "Reachable time (ms)");
    ND_RA_RETR = uint("icmpv6.nd.ra.retrans_timer", "Retrans timer (ms)");
    ND_RD_TGT = ipv6("icmpv6.rd.target_address", "Target Address");
    ND_RD_DST = ipv6("icmpv6.rd.destination_address", "Destination Address");
    ND_OPT = none("icmpv6.opt", "ICMPv6 Option");
    ND_OPT_TYPE = uint("icmpv6.opt.type", "Type").vals(&[(1, "Source link-layer address"), (2, "Target link-layer address"), (3, "Prefix information"), (4, "Redirected header"), (5, "MTU"), (14, "Nonce"), (24, "Route Information"), (25, "Recursive DNS Server"), (31, "DNS Search List Option"), (38, "PREF64 Option")]);
    ND_OPT_LEN = uint("icmpv6.opt.length", "Length");
    ND_OPT_LL = mac("icmpv6.opt.linkaddr", "Link-layer address");
    ND_OPT_PLEN = uint("icmpv6.opt.prefix.length", "Prefix Length");
    ND_OPT_VALID = uint("icmpv6.opt.prefix.valid_lifetime", "Valid Lifetime");
    ND_OPT_PREF = uint("icmpv6.opt.prefix.preferred_lifetime", "Preferred Lifetime");
    ND_OPT_PFX = ipv6("icmpv6.opt.prefix", "Prefix");
    ND_OPT_MTU = uint("icmpv6.opt.mtu", "MTU");
    ND_OPT_RDNSS = ipv6("icmpv6.opt.rdnss", "Recursive DNS Servers");
    MLD_MAX = uint("icmpv6.mld.maximum_response_delay", "Maximum Response Delay [ms]");
    MLD_ADDR = ipv6("icmpv6.mld.multicast_address", "Multicast Address");
    MLD_NREC = uint("icmpv6.mldr.nb_mcast_records", "Number of Multicast Address Records");
    MLD_RTYPE = uint("icmpv6.mldr.mar.record_type", "Record Type").vals(&IGMP_REC);
    MLD_RADDR = ipv6("icmpv6.mldr.mar.multicast_address", "Multicast Address");
    IGMP = proto("igmp", "Internet Group Management Protocol", "IGMP");
    IGMP_VER = uint("igmp.version", "IGMP Version");
    IGMP_TYPE = hex("igmp.type", "Type", 2).vals(&[(0x11, "Membership Query"), (0x12, "Membership Report"), (0x16, "Membership Report"), (0x17, "Leave Group"), (0x22, "Membership Report")]);
    IGMP_MAX = uint("igmp.max_resp", "Max Resp Time");
    IGMP_CSUM = hex("igmp.checksum", "Checksum", 4);
    IGMP_ADDR = ipv4("igmp.maddr", "Multicast Address");
    IGMP_NREC = uint("igmp.num_grp_recs", "Num Group Records");
    IGMP_RTYPE = uint("igmp.record_type", "Record Type").vals(&IGMP_REC);
    IGMP_NSRC = uint("igmp.num_src", "Num Src");
    IGMP_SADDR = ipv4("igmp.saddr", "Source Address");
    GRE = proto("gre", "Generic Routing Encapsulation", "GRE");
    GRE_FLAGS = hex("gre.flags_and_version", "Flags and Version", 4);
    GRE_C = boolean("gre.flags.checksum", "Checksum Bit").flag("Yes", "No");
    GRE_K = boolean("gre.flags.key", "Key Bit").flag("Yes", "No");
    GRE_S = boolean("gre.flags.sequence_number", "Sequence Number Bit").flag("Yes", "No");
    GRE_VER = uint("gre.flags.version", "Version").vals(&[(0, "GRE"), (1, "Enhanced GRE")]);
    GRE_PROTO = hex("gre.proto", "Protocol Type", 4).vals_fn(super::link::ethertype);
    GRE_CSUM = hex("gre.checksum", "Checksum", 4);
    GRE_KEY = hex("gre.key", "Key", 8);
    GRE_SEQ = uint("gre.sequence_number", "Sequence Number");
    AH = proto("ah", "Authentication Header", "AH");
    AH_NXT = uint("ah.next_header", "Next header").vals_fn(ipproto);
    AH_LEN = uint("ah.length", "Length");
    AH_SPI = hex("ah.spi", "AH SPI", 8);
    AH_SEQ = uint("ah.sequence", "AH Sequence");
    AH_ICV = bytes("ah.icv", "AH ICV");
    ESP = proto("esp", "Encapsulating Security Payload", "ESP");
    ESP_SPI = Field::new("esp.spi", "ESP SPI", Ty::Uint).disp(Disp::HexDec(8));
    ESP_SEQ = uint("esp.sequence", "ESP Sequence");
}
static ECN: [(u64, &str); 4] = [(0, "Not ECN-Capable Transport"), (1, "ECN-Capable Transport codepoint '01'"), (2, "ECN-Capable Transport codepoint '10'"), (3, "Congestion Experienced")];
pub static CSUM: [(u64, &str); 4] = [(0, "Bad"), (1, "Good"), (2, "Unverified"), (3, "Not present")];
static IGMP_REC: [(u64, &str); 6] = [(1, "Mode Is Include"), (2, "Mode Is Exclude"), (3, "Change To Include Mode"), (4, "Change To Exclude Mode"), (5, "Allow New Sources"), (6, "Block Old Sources")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&IP, ip4).on(&[On(Eth, 0x0800), On(Ip, 4)]),
    Dissector::new(&IP6, ip6_dis).on(&[On(Eth, 0x86dd), On(Ip, 41)]),
    Dissector::new(&ICMP, icmp).on(&[On(Ip, 1)]),
    Dissector::new(&ICMP6, icmp6).on(&[On(Ip, 58)]),
    Dissector::new(&IGMP, igmp).on(&[On(Ip, 2)]),
    Dissector::new(&GRE, gre).on(&[On(Ip, 47)]),
    Dissector::new(&AH, ah).on(&[On(Ip, 51)]),
    Dissector::new(&ESP, esp).on(&[On(Ip, 50)]),
] };

pub fn ipproto(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "IPv6 Hop-by-Hop Option", 1 => "ICMP", 2 => "IGMP", 4 => "IPIP", 6 => "TCP", 8 => "EGP", 17 => "UDP", 33 => "DCCP", 41 => "IPv6", 43 => "Routing Header for IPv6", 44 => "Fragment Header for IPv6", 46 => "Reservation Protocol", 47 => "Generic Routing Encapsulation", 50 => "Encap Security Payload", 51 => "Authentication Header", 58 => "ICMPv6", 59 => "No Next Header for IPv6", 60 => "Destination Options for IPv6", 88 => "EIGRP", 89 => "OSPF IGP", 97 => "Ethernet over IP", 103 => "Protocol Independent Multicast", 108 => "IPComp", 112 => "VRRP", 115 => "Layer 2 Tunneling", 132 => "SCTP", 136 => "UDPlite", 137 => "MPLS in IP", _ => return None })
}
fn dscp_short(v: u8) -> Cow<'static, str> {
    match v { 0..=56 if v % 8 == 0 => format!("CS{}", v / 8).into(), 10..=38 if v % 2 == 0 && v % 8 != 0 => format!("AF{}{}", v / 8, v % 8 / 2).into(), 46 => "EF PHB".into(), 44 => "VOICE-ADMIT".into(), 1 => "LE".into(), 4 => "4".into(), _ => "Unknown".into() }
}
/// The generated checksum status node, which Wireshark shows without its number.
pub fn csum_status(cx: &mut Cx, f: &'static Field, verified: bool, ok: bool) {
    let n = cx.gen(f, Value::U(if verified { ok as u64 } else { 2 }));
    label!(cx, n, "{}: {}", f.label, if !verified { "Unverified" } else if ok { "Good" } else { "Bad" });
}
fn dscp(v: u64) -> Option<&'static str> { Some(match v { 0 => "Default", 8 => "Class Selector 1", 16 => "Class Selector 2", 24 => "Class Selector 3", 32 => "Class Selector 4", 40 => "Class Selector 5", 48 => "Class Selector 6", 56 => "Class Selector 7", 10 => "Assured Forwarding 11", 12 => "Assured Forwarding 12", 14 => "Assured Forwarding 13", 18 => "Assured Forwarding 21", 20 => "Assured Forwarding 22", 22 => "Assured Forwarding 23", 26 => "Assured Forwarding 31", 28 => "Assured Forwarding 32", 30 => "Assured Forwarding 33", 34 => "Assured Forwarding 41", 36 => "Assured Forwarding 42", 38 => "Assured Forwarding 43", 44 => "Voice Admit", 46 => "Expedited Forwarding", 1 => "Lower Effort", _ => return None }) }
fn icmp_type(v: u64) -> Option<&'static str> { Some(match v { 0 => "Echo (ping) reply", 3 => "Destination unreachable", 4 => "Source quench (flow control)", 5 => "Redirect", 8 => "Echo (ping) request", 9 => "Router advertisement", 10 => "Router solicitation", 11 => "Time-to-live exceeded", 12 => "Parameter problem", 13 => "Timestamp request", 14 => "Timestamp reply", 17 => "Address mask request", 18 => "Address mask reply", _ => return None }) }
fn icmp6_type(v: u64) -> Option<&'static str> { Some(match v { 1 => "Destination Unreachable", 2 => "Packet Too Big", 3 => "Time Exceeded", 4 => "Parameter Problem", 128 => "Echo (ping) request", 129 => "Echo (ping) reply", 130 => "Multicast Listener Query", 131 => "Multicast Listener Report", 132 => "Multicast Listener Done", 133 => "Router Solicitation", 134 => "Router Advertisement", 135 => "Neighbor Solicitation", 136 => "Neighbor Advertisement", 137 => "Redirect", 143 => "Multicast Listener Report Message v2", _ => return None }) }

/// Internet checksum of the concatenated parts; 0 means valid when the checksum field is included.
pub fn checksum(parts: &[&[u8]]) -> u16 {
    let (mut s, mut odd) = (0u32, false);
    for p in parts { for &x in *p { s += if odd { x as u32 } else { (x as u32) << 8 }; odd = !odd; } while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); } }
    !(s as u16)
}

fn next<'a>(cx: &mut Cx<'a>, proto: u32, b: Buf<'a>) {
    if cx.mode == Mode::Index && !matches!(proto, 1 | 58 | 6 | 17 | 132 | 136 | 4 | 41 | 47 | 51 | 97) { return; }
    match REG.get(Ip, proto) { Some(d) => cx.call(d.run, b), None => { info!(cx, "{} ({proto})", ipproto(proto as u64).unwrap_or("Unknown")); cx.data(b) } }
}

fn ip4<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let h: [u8; 20] = b.arr(0)?;
    let hl = (h[0] & 15) as usize * 4;
    let tl = u16::from_be_bytes([h[2], h[3]]) as usize;
    let proto = h[9] as u32;
    let (s, d): ([u8; 4], [u8; 4]) = (h[12..16].try_into().unwrap(), h[16..20].try_into().unwrap());
    let n = cx.layer(&IP, b, hl);
    cx.src = Addr::V4(s); cx.dst = Addr::V4(d);
    let fl = u16::from_be_bytes([h[6], h[7]]);
    let (off, mf) = ((fl & 0x1fff) as u32 * 8, fl & 0x2000 != 0);
    if cx.mode != Mode::Index {
        append!(cx, n, ", Src: {}, Dst: {}", cx.src, cx.dst);
        cx.bits(&IP_VER, b, 0, 1, 0xf0)?;
        let n = cx.add(&IP_HL, b, 0, 1, Value::U(hl as u64)); label!(cx, n, ".... {:04b} = Header Length: {hl} bytes ({})", hl / 4, hl / 4);
        let ds = b.u8(1)?;
        let i = cx.nodes.len(); cx.be(&IP_DSF, b, 1, 1)?;
        if cx.nodes.len() > i { append!(cx, i, " (DSCP: {}, ECN: {})", dscp_short(ds >> 2), ["Not-ECT", "ECT(1)", "ECT(0)", "CE"][ds as usize & 3]); }
        cx.open(); cx.bits(&IP_DSCP, b, 1, 1, 0xfc)?; cx.bits(&IP_ECN, b, 1, 1, 3)?; cx.close();
        cx.be(&IP_LEN, b, 2, 2)?;
        let id = cx.be(&IP_ID, b, 4, 2)?;
        let i = cx.nodes.len(); let v = cx.bits(&IP_FLAGS, b, 6, 1, 0xe0)?;
        if cx.nodes.len() > i { for (m, t) in [(4, "Reserved bit"), (2, "Don't fragment"), (1, "More fragments")] { if v & m != 0 { append!(cx, i, ", {t}"); } } }
        cx.open(); cx.flags(b, 6, 1, &[(&IP_RB, 0x80), (&IP_DF, 0x40), (&IP_MF, 0x20)])?; cx.close();
        let i = cx.add(&IP_OFF, b, 6, 2, Value::U(off as u64)); let v = fl & 0x1fff;
        label!(cx, i, "...{} {:04b} {:04b} {:04b} = Fragment Offset: {off}", v >> 12, v >> 8 & 15, v >> 4 & 15, v & 15);
        cx.be(&IP_TTL, b, 8, 1)?; cx.be(&IP_PROTO, b, 9, 1)?;
        let c = cx.nodes.len(); cx.be(&IP_CSUM, b, 10, 2)?;
        let verify = cx.t.prefs.verify_checksums && b.len() >= hl;
        let ok = verify && checksum(&[&b.d[..hl]]) == 0;
        if cx.nodes.len() > c { append!(cx, c, "{}", if !verify { " [validation disabled]" } else if ok { " [correct]" } else { " [incorrect]" }); }
        csum_status(cx, &IP_CSUM_ST, verify, ok);
        if verify && !ok { cx.expert(Sev::Error, "Checksum", "Bad IPv4 header checksum"); }
        cx.ip4(&IP_SRC, b, 12)?; cx.ip4(&IP_DST, b, 16)?;
        if hl > 20 { text!(cx, b, 20, hl - 20, "Options: ({} bytes)", hl - 20); cx.open(); ip_opts(cx, b.sub(20, hl - 20)); cx.close(); }
        if off > 0 || mf { info!(cx, "Fragmented IP protocol (proto={} {proto}, off={off}, ID={id:04x})", ipproto(proto as u64).unwrap_or("Unknown")); }
    }
    if hl < 20 { return Err(Short); }
    // Zero total length means the sender offloaded segmentation.
    let end = if tl < hl { b.len().max(hl) } else { tl };
    let p = b.sub(hl, end - hl);
    if off > 0 || mf {
        let id = u16::from_be_bytes([h[4], h[5]]) as u32;
        return fragment(cx, p, FragRec { src: Addr::V4(s), dst: Addr::V4(d), id, proto: h[9], off, more: mf, frame_off: p.base, len: p.len() as u32 }, proto, b.src, &IP_FRAG_IN);
    }
    next(cx, proto, p);
    Ok(())
}
/// Records a fragment while indexing; afterwards shows either the reassembled payload or where to find it.
fn fragment<'a>(cx: &mut Cx<'a>, p: Buf<'a>, rec: FragRec, proto: u32, src: u8, fin: &'static Field) -> R {
    if let Some(segs) = cx.t.defrag.get(&cx.pkt) {
        let mut v = Vec::new(); cx.t.gather_frags(segs, &mut v);
        if cx.mode != Mode::Index {
            text!(cx, p, 0, p.len(), "[{} IP Fragments ({} bytes)]", segs.len(), v.len());
            cx.open();
            for s in segs.iter() { cx.gen(&IP_FRAG, Value::U(s.pkt as u64 + 1)); }
            cx.gen(&IP_FRAG_CNT, Value::U(segs.len() as u64)); cx.gen(&IP_RLEN, Value::U(v.len() as u64));
            cx.close();
        }
        let r = cx.source_vec("Reassembled IP", &v);
        next(cx, proto, r);
        return Ok(());
    }
    if cx.mode == Mode::Index { if src == 0 { cx.frag = Some(rec); } return Ok(()); }
    if let Some(&f) = cx.t.frag_in.get(&cx.pkt) { cx.gen(fin, Value::U(f as u64 + 1)); info_add!(cx, " [Reassembled in #{}]", f + 1); }
    cx.data(p);
    Ok(())
}
fn ip_opts<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    let mut o = 0;
    while let Ok(t) = b.u8(o) {
        if t == 0 { text!(cx, b, o, 1, "End of Options List (EOL)"); break; }
        if t == 1 { text!(cx, b, o, 1, "No Operation (NOP)"); o += 1; continue; }
        let l = b.u8(o + 1).unwrap_or(0) as usize;
        if l < 2 { break; }
        let nm = match t { 7 => "Record Route", 68 => "Time Stamp", 131 => "Loose Source Route", 137 => "Strict Source Route", 148 => "Router Alert", 130 => "Security", _ => "Unknown" };
        text!(cx, b, o, l, "IP Option - {nm} ({l} bytes)");
        o += l;
    }
}

fn ip6_dis<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (s, d): ([u8; 16], [u8; 16]) = (b.arr(8)?, b.arr(24)?);
    let n = cx.layer(&IP6, b, 40);
    cx.src = Addr::V6(s); cx.dst = Addr::V6(d);
    let plen = b.be16(4)? as usize;
    let mut nh = b.u8(6)? as u32;
    if cx.mode != Mode::Index {
        append!(cx, n, ", Src: {}, Dst: {}", cx.src, cx.dst);
        cx.bits(&IP6_VER, b, 0, 1, 0xf0)?;
        cx.bits(&IP6_TC, b, 0, 4, 0x0ff0_0000)?;
        cx.open(); cx.bits(&IP6_DSCP, b, 0, 4, 0x0fc0_0000)?; cx.bits(&IP6_ECN, b, 0, 4, 0x0030_0000)?; cx.close();
        cx.bits(&IP6_FLOW, b, 0, 4, 0xfffff)?;
        cx.be(&IP6_PLEN, b, 4, 2)?; cx.be(&IP6_NXT, b, 6, 1)?; cx.be(&IP6_HLIM, b, 7, 1)?;
        cx.ip6(&IP6_SRC, b, 8)?; cx.ip6(&IP6_DST, b, 24)?;
    }
    let mut p = if plen == 0 { b.at(40) } else { b.sub(40, plen) };
    loop {
        match nh {
            0 | 60 | 43 => {
                let l = (p.u8(1)? as usize + 1) * 8;
                if cx.mode != Mode::Index {
                    cx.add(match nh { 0 => &HOPOPTS, 60 => &DSTOPTS, _ => &ROUTING }, p, 0, l, Value::None);
                    cx.open(); cx.be(&IP6_NXT, p, 0, 1)?;
                    if nh == 43 {
                        let t = cx.be(&ROUTING_TYPE, p, 2, 1)?; cx.be(&ROUTING_LEFT, p, 3, 1)?;
                        if matches!(t, 0 | 2 | 4) { let mut o = 8; while o + 16 <= l { cx.ip6(&SRH_ADDR, p, o)?; o += 16; } }
                    } else {
                        let mut o = 2;
                        while o + 1 < l { let t = p.u8(o)?; if t == 0 { o += 1; continue; } let n = p.u8(o + 1)? as usize;
                            text!(cx, p, o, n + 2, "{}", match t { 1 => "PadN", 5 => "Router Alert", 0xc2 => "Jumbo Payload", 0x63 => "RPL Option", 0xc9 => "Home Address", _ => "Unknown IPv6 Option" }); o += 2 + n; }
                    }
                    cx.close();
                }
                nh = p.u8(0)? as u32; p = p.at(l);
            }
            44 => {
                let w = p.be16(2)?; let id = p.be32(4)?;
                let (off, more) = ((w & 0xfff8) as u32, w & 1 != 0);
                if cx.mode != Mode::Index {
                    cx.add(&FRAGHDR, p, 0, 8, Value::None);
                    cx.open(); cx.be(&F6_NXT, p, 0, 1)?; cx.bits(&F6_OFF, p, 2, 2, 0xfff8)?; cx.bits(&F6_MORE, p, 2, 2, 1)?; cx.be(&F6_ID, p, 4, 4)?; cx.close();
                }
                nh = p.u8(0)? as u32;
                let q = p.at(8);
                if off > 0 || more {
                    info!(cx, "IPv6 fragment (off={off} more={} ident=0x{id:08x} nxt={nh})", if more { "y" } else { "n" });
                    return fragment(cx, q, FragRec { src: Addr::V6(s), dst: Addr::V6(d), id, proto: nh as u8, off, more, frame_off: q.base, len: q.len() as u32 }, nh, b.src, &F6_IN);
                }
                p = q;
            }
            59 => { info!(cx, "IPv6 no next header"); return Ok(()); }
            _ => break,
        }
    }
    next(cx, nh, p);
    Ok(())
}

/// Dissects the packet quoted inside an ICMP error without disturbing the outer columns.
fn quoted<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v6: bool) {
    if b.is_empty() || cx.mode == Mode::Index { return; }
    let save = (cx.src, cx.dst, cx.protocol, cx.info.clone(), cx.sport, cx.dport, cx.nflow);
    cx.nflow = 9;
    // Quoted packets are routinely cut short; that is not a malformed packet.
    let n = cx.nodes.len();
    let _ = if v6 { ip6_dis(cx, b) } else { ip4(cx, b) };
    if let Some(i) = cx.nodes[n..].iter().position(|x| std::ptr::eq(x.field, &MALFORMED)) { cx.nodes.truncate(n + i); }
    (cx.src, cx.dst, cx.protocol, cx.info, cx.sport, cx.dport, cx.nflow) = save;
}

/// Notes a ping for pairing, or names the packet it pairs with.
fn echo<'a>(cx: &mut Cx<'a>, b: Buf<'a>, reply: bool, f: [&'static Field; 3], sp: &str) -> R {
    if cx.mode == Mode::Index { cx.echo = Some(Box::new(Echo { reply, src: cx.src, dst: cx.dst, id: b.be32(4)? })); return Ok(()); }
    let t = cx.t;
    match t.echo.get(&cx.pkt) {
        Some(&p) if reply => {
            info_add!(cx, "{sp}(request in {})", p + 1);
            cx.gen(f[1], Value::U(p as u64 + 1));
            let ms = (t.pkts[cx.pkt as usize].ts - t.pkts[p as usize].ts) as f64 / 1e6;
            let n = cx.gen(f[2], Value::F(ms)); label!(cx, n, "{}: {ms:.3} ms", f[2].label);
        }
        Some(&p) => { info_add!(cx, "{sp}(reply in {})", p + 1); cx.gen(f[0], Value::U(p as u64 + 1)); }
        None if !reply => { info_add!(cx, "{sp}(no response found!)"); cx.expert(Sev::Warn, "Sequence", "No response seen to ICMP request"); }
        None => {}
    }
    Ok(())
}
fn icmp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if cx.mode == Mode::Index { let t = b.u8(0)?; return if matches!(t, 0 | 8) { echo(cx, b, t == 0, [&ICMP_RESP_IN; 3], "") } else { Ok(()) }; }
    cx.layer(&ICMP, b, b.len());
    let t = cx.be(&ICMP_TYPE, b, 0, 1)?; let c = b.u8(1)?;
    let code = match (t, c) { (3, 0) => "Network unreachable", (3, 1) => "Host unreachable", (3, 2) => "Protocol unreachable", (3, 3) => "Port unreachable", (3, 4) => "Fragmentation needed", (3, 5) => "Source route failed", (3, 9) => "Network administratively prohibited", (3, 10) => "Host administratively prohibited", (3, 13) => "Communication administratively filtered", (11, 0) => "Time to live exceeded in transit", (11, 1) => "Fragment reassembly time exceeded", (5, 0) => "Redirect for network", (5, 1) => "Redirect for host", _ => "" };
    let n = cx.be(&ICMP_CODE, b, 1, 1); if !code.is_empty() { let _ = n; let i = cx.nodes.len().wrapping_sub(1); if cx.full() { label!(cx, i, "Code: {c} ({code})"); } }
    cx.be(&ICMP_CSUM, b, 2, 2)?;
    let nm = icmp_type(t).unwrap_or("Unknown ICMP");
    match t {
        0 | 8 => {
            let id = cx.be(&ICMP_IDENT, b, 4, 2)?; let s = cx.be(&ICMP_SEQ, b, 6, 2)?; cx.le(&ICMP_SEQ_LE, b, 6, 2)?;
            let ttl = cx.node(&IP_TTL).and_then(|n| n.val.as_u64());
            info!(cx, "{nm:<20} id=0x{id:04x}, seq={s}/{}", b.le16(6)?);
            if let Some(t) = ttl { info_add!(cx, ", ttl={t}"); }
            echo(cx, b, t == 0, [&ICMP_RESP_IN, &ICMP_RESP_TO, &ICMP_RTT], " ")?;
            cx.data(b.at(8));
        }
        3 | 4 | 5 | 11 | 12 => {
            if t == 5 { cx.ip4(&ICMP_GW, b, 4)?; } else if t == 3 && c == 4 { cx.be(&ICMP_MTU, b, 6, 2)?; } else { cx.bytes(&ICMP_UNUSED, b, 4, 4)?; }
            info!(cx, "{nm} ({code})");
            quoted(cx, b.at(8), false);
        }
        _ => info!(cx, "{nm}"),
    }
    Ok(())
}
fn icmp6<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if cx.mode == Mode::Index { let t = b.u8(0)?; return if matches!(t, 128 | 129) { echo(cx, b, t == 129, [&ICMP_RESP_IN; 3], "") } else { Ok(()) }; }
    cx.layer(&ICMP6, b, b.len());
    let t = cx.be(&ICMP6_TYPE, b, 0, 1)?; let c = cx.be(&ICMP6_CODE, b, 1, 1)?; cx.be(&ICMP6_CSUM, b, 2, 2)?;
    let nm = icmp6_type(t).unwrap_or("Unknown");
    info!(cx, "{nm}");
    let ip = |a: [u8; 16]| std::net::Ipv6Addr::from(a);
    match t {
        1..=4 => {
            if t == 2 { cx.be(&ICMP6_MTU, b, 4, 4)?; }
            let cs = match (t, c) { (1, 0) => "No route to destination", (1, 1) => "Administratively prohibited", (1, 3) => "Address unreachable", (1, 4) => "Port unreachable", (3, 0) => "Hop limit exceeded in transit", (3, 1) => "Fragment reassembly time exceeded", _ => "" };
            if !cs.is_empty() { info_add!(cx, " ({cs})"); }
            quoted(cx, b.at(8), true);
        }
        128 | 129 => {
            let id = cx.be(&ICMP6_ID, b, 4, 2)?; let s = cx.be(&ICMP6_SEQ, b, 6, 2)?;
            let hl = cx.node(&IP6_HLIM).and_then(|n| n.val.as_u64());
            info_add!(cx, " id=0x{id:04x}, seq={s}"); if let Some(h) = hl { info_add!(cx, ", hop limit={h}"); }
            echo(cx, b, t == 129, [&ICMP6_RESP_IN, &ICMP6_RESP_TO, &ICMP6_RTT], " ")?;
            cx.data(b.at(8));
        }
        130..=132 => { cx.be(&MLD_MAX, b, 4, 2)?; cx.ip6(&MLD_ADDR, b, 8)?; }
        133 => nd_opts(cx, b, 8)?,
        134 => {
            cx.be(&ND_RA_HLIM, b, 4, 1)?; cx.be(&ND_RA_FLAGS, b, 5, 1)?;
            cx.open(); cx.flags(b, 5, 1, &[(&ND_RA_M, 0x80), (&ND_RA_O, 0x40)])?; cx.close();
            cx.be(&ND_RA_LIFE, b, 6, 2)?; cx.be(&ND_RA_REACH, b, 8, 4)?; cx.be(&ND_RA_RETR, b, 12, 4)?;
            nd_opts(cx, b, 16)?;
        }
        135 => { let a = cx.ip6(&ND_NS_TGT, b, 8)?; info_add!(cx, " for {}", ip(a)); nd_opts(cx, b, 24)?; }
        136 => {
            let f = cx.be(&ND_NA_FLAGS, b, 4, 4)?;
            cx.open(); cx.flags(b, 4, 4, &[(&ND_NA_R, 1 << 31), (&ND_NA_S, 1 << 30), (&ND_NA_O, 1 << 29)])?; cx.close();
            let a = cx.ip6(&ND_NA_TGT, b, 8)?;
            let s: Vec<&str> = [(31, "rtr"), (30, "sol"), (29, "ovr")].iter().filter(|x| f >> x.0 & 1 == 1).map(|x| x.1).collect();
            info_add!(cx, " {} ({})", ip(a), s.join(", ")); nd_opts(cx, b, 24)?;
        }
        137 => { cx.ip6(&ND_RD_TGT, b, 8)?; cx.ip6(&ND_RD_DST, b, 24)?; nd_opts(cx, b, 40)?; }
        143 => {
            let n = cx.be(&MLD_NREC, b, 6, 2)?; let mut o = 8;
            for _ in 0..n { text!(cx, b, o, 20, "Multicast Address Record"); cx.open(); cx.be(&MLD_RTYPE, b, o, 1)?; let k = b.be16(o + 2)? as usize; cx.ip6(&MLD_RADDR, b, o + 4)?; cx.close(); o += 20 + k * 16 + b.u8(o + 1)? as usize * 4; }
        }
        _ => {}
    }
    Ok(())
}
fn nd_opts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o + 2 <= b.len() {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize * 8);
        if l == 0 { return Err(Short); }
        let n = cx.add(&ND_OPT, b, o, l, Value::None);
        append!(cx, n, " ({})", ND_OPT_TYPE.lookup(t as u64).unwrap_or("Unknown"));
        cx.open(); cx.be(&ND_OPT_TYPE, b, o, 1)?; cx.be(&ND_OPT_LEN, b, o + 1, 1)?;
        match t {
            1 | 2 if l == 8 => { let m = cx.mac(&ND_OPT_LL, b, o + 2)?; info_add!(cx, " {} {}", if t == 1 { "from" } else { "is at" }, mac_str(&m)); }
            3 => { cx.be(&ND_OPT_PLEN, b, o + 2, 1)?; cx.be(&ND_OPT_VALID, b, o + 4, 4)?; cx.be(&ND_OPT_PREF, b, o + 8, 4)?; cx.ip6(&ND_OPT_PFX, b, o + 16)?; }
            5 => { cx.be(&ND_OPT_MTU, b, o + 4, 4)?; }
            25 => { let mut i = o + 8; while i + 16 <= o + l { cx.ip6(&ND_OPT_RDNSS, b, i)?; i += 16; } }
            _ => {}
        }
        cx.close(); o += l;
    }
    Ok(())
}
fn igmp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&IGMP, b, b.len());
    let t = b.u8(0)?;
    let v = match t { 0x12 => 1, 0x11 if b.len() >= 12 => 3, 0x11 if b.u8(1)? == 0 => 1, 0x22 => 3, _ => 2 };
    cx.protocol = match v { 1 => "IGMPv1", 2 => "IGMPv2", _ => "IGMPv3" };
    cx.gen(&IGMP_VER, Value::U(v)); cx.be(&IGMP_TYPE, b, 0, 1)?;
    if t != 0x22 { cx.be(&IGMP_MAX, b, 1, 1)?; }
    cx.be(&IGMP_CSUM, b, 2, 2)?;
    if t == 0x22 {
        info!(cx, "Membership Report");
        let n = cx.be(&IGMP_NREC, b, 6, 2)?; let mut o = 8;
        for _ in 0..n {
            let ns = b.be16(o + 2)? as usize; let rt = b.u8(o)?;
            let g: [u8; 4] = b.arr(o + 4)?;
            text!(cx, b, o, 8 + ns * 4, "Group Record : {}  {}", std::net::Ipv4Addr::from(g), IGMP_RTYPE.lookup(rt as u64).unwrap_or("Unknown"));
            cx.open(); cx.be(&IGMP_RTYPE, b, o, 1)?; cx.be(&IGMP_NSRC, b, o + 2, 2)?; cx.ip4(&IGMP_ADDR, b, o + 4)?; for k in 0..ns { cx.ip4(&IGMP_SADDR, b, o + 8 + k * 4)?; } cx.close();
            info_add!(cx, " / {}", match (rt, ns) { (4 | 2, 0) => format!("Join group {} for any sources", std::net::Ipv4Addr::from(g)), (3 | 1, 0) => format!("Leave group {}", std::net::Ipv4Addr::from(g)), _ => format!("Group {}, {} sources", std::net::Ipv4Addr::from(g), ns) });
            o += 8 + ns * 4;
        }
        return Ok(());
    }
    let g = cx.ip4(&IGMP_ADDR, b, 4)?; let g4 = std::net::Ipv4Addr::from(g);
    match t { 0x11 if g == [0; 4] => info!(cx, "Membership Query, general"), 0x11 => info!(cx, "Membership Query, specific for group {g4}"), 0x17 => info!(cx, "Leave Group {g4}"), _ => info!(cx, "Membership Report group {g4}") }
    Ok(())
}
fn gre<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&GRE, b, 4);
    let f = cx.be(&GRE_FLAGS, b, 0, 2)?;
    cx.open(); cx.flags(b, 0, 2, &[(&GRE_C, 0x8000), (&GRE_K, 0x2000), (&GRE_S, 0x1000), (&GRE_VER, 7)])?; cx.close();
    let p = cx.be(&GRE_PROTO, b, 2, 2)? as u32;
    append!(cx, n, " ({})", super::link::ethertype(p as u64).unwrap_or("Unknown"));
    info!(cx, "Encapsulated {}", super::link::ethertype(p as u64).unwrap_or("Unknown"));
    let mut o = 4;
    if f & 0xc000 != 0 { cx.be(&GRE_CSUM, b, o, 2)?; o += 4; }
    if f & 0x2000 != 0 { cx.be(&GRE_KEY, b, o, 4)?; o += 4; }
    if f & 0x1000 != 0 { cx.be(&GRE_SEQ, b, o, 4)?; o += 4; }
    if f & 7 == 1 && f & 0x80 != 0 { o += 4; }
    cx.set_len(n, o);
    if b.len() > o { cx.dispatch(Eth, p, b.at(o)); }
    Ok(())
}
fn ah<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = (b.u8(1)? as usize + 2) * 4;
    cx.layer(&AH, b, l);
    let nh = cx.be(&AH_NXT, b, 0, 1)? as u32; cx.be(&AH_LEN, b, 1, 1)?;
    let spi = cx.be(&AH_SPI, b, 4, 4)?; cx.be(&AH_SEQ, b, 8, 4)?; cx.bytes(&AH_ICV, b, 12, l.saturating_sub(12))?;
    info!(cx, "AH (SPI=0x{spi:08x})");
    next(cx, nh, b.at(l));
    Ok(())
}
fn esp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ESP, b, b.len());
    let s = cx.be(&ESP_SPI, b, 0, 4)?; cx.be(&ESP_SEQ, b, 4, 4)?;
    info!(cx, "ESP (SPI=0x{s:08x})");
    Ok(())
}
