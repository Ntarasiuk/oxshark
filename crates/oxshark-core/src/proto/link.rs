//! Link layers: Ethernet, VLAN, ARP, Linux cooked, loopback, PPP(oE), LLC/SNAP, MPLS, STP, LLDP, LACP, CDP.
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    ETH = proto("eth", "Ethernet II", "Ethernet");
    ETH_DST = mac("eth.dst", "Destination").alias(&["eth.addr"]);
    ETH_SRC = mac("eth.src", "Source").alias(&["eth.addr"]);
    ETH_TYPE = hex("eth.type", "Type", 4).vals_fn(ethertype);
    ETH_LEN = uint("eth.len", "Length");
    ETH_LG = boolean("eth.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    ETH_IG = boolean("eth.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    ETH_PAD = bytes("eth.padding", "Padding");
    ETH_TRAILER = bytes("eth.trailer", "Trailer");
    VLAN = proto("vlan", "802.1Q Virtual LAN", "");
    VLAN_PRIO = uint("vlan.priority", "Priority").vals(&[(0, "Best Effort (default)"), (1, "Background"), (2, "Spare"), (3, "Excellent Effort"), (4, "Controlled Load"), (5, "Video, < 100ms latency and jitter"), (6, "Voice, < 10ms latency and jitter"), (7, "Network Control")]);
    VLAN_DEI = boolean("vlan.dei", "DEI").flag("Eligible", "Ineligible");
    VLAN_ID = uint("vlan.id", "ID");
    VLAN_TYPE = hex("vlan.etype", "Type", 4).vals_fn(ethertype);
    ARP = proto("arp", "Address Resolution Protocol", "ARP");
    ARP_HW = uint("arp.hw.type", "Hardware type").vals(&[(1, "Ethernet"), (6, "IEEE 802"), (7, "ARCNET"), (15, "Frame Relay"), (24, "IEEE 1394"), (32, "InfiniBand")]);
    ARP_PROTO = hex("arp.proto.type", "Protocol type", 4).vals_fn(ethertype);
    ARP_HLEN = uint("arp.hw.size", "Hardware size");
    ARP_PLEN = uint("arp.proto.size", "Protocol size");
    ARP_OP = uint("arp.opcode", "Opcode").vals(&[(1, "request"), (2, "reply"), (3, "reverse request"), (4, "reverse reply"), (8, "inverse request"), (9, "inverse reply")]);
    ARP_GRAT = boolean("arp.isgratuitous", "Is gratuitous");
    ARP_SHA = mac("arp.src.hw_mac", "Sender MAC address");
    ARP_SPA = ipv4("arp.src.proto_ipv4", "Sender IP address");
    ARP_THA = mac("arp.dst.hw_mac", "Target MAC address");
    ARP_TPA = ipv4("arp.dst.proto_ipv4", "Target IP address");
    SLL = proto("sll", "Linux cooked capture", "SLL");
    SLL_PKTTYPE = uint("sll.pkttype", "Packet type").vals(&[(0, "Unicast to us"), (1, "Broadcast"), (2, "Multicast"), (3, "Unicast to another host"), (4, "Sent by us")]);
    SLL_HATYPE = uint("sll.hatype", "Link-layer address type");
    SLL_HALEN = uint("sll.halen", "Link-layer address length");
    SLL_SRC = mac("sll.src.eth", "Source");
    SLL_OTHER = bytes("sll.src.other", "Source");
    SLL_ETYPE = hex("sll.etype", "Protocol", 4).vals_fn(ethertype);
    SLL_IFINDEX = uint("sll.ifindex", "Interface index");
    RAW = proto("raw", "Raw packet data", "");
    NULL = proto("null", "Null/Loopback", "");
    NULL_FAMILY = uint("null.family", "Family").vals(&[(2, "IP"), (7, "OSI"), (23, "IPX"), (24, "IPv6 for BSD"), (28, "IPv6 for FreeBSD"), (30, "IPv6 for Darwin")]);
    PPPOE = proto("pppoed", "PPP-over-Ethernet Discovery", "PPPoED").alias(&["pppoe"]);
    PPPOES = proto("pppoes", "PPP-over-Ethernet Session", "PPPoES").alias(&["pppoe"]);
    PPPOE_VER = uint("pppoe.version", "Version");
    PPPOE_TYPE = uint("pppoe.type", "Type");
    PPPOE_CODE = hex("pppoe.code", "Code", 2).vals_fn(pppoe_code);
    PPPOE_SID = hex("pppoe.session_id", "Session ID", 4);
    PPPOE_LEN = uint("pppoe.payload_length", "Payload Length");
    PPPOE_TAG = hex("pppoed.tag", "Tag", 4).vals(&[(0, "End-Of-List"), (0x101, "Service-Name"), (0x102, "AC-Name"), (0x103, "Host-Uniq"), (0x104, "AC-Cookie"), (0x105, "Vendor-Specific"), (0x110, "Relay-Session-Id"), (0x120, "PPP-Max-Payload"), (0x201, "Service-Name-Error"), (0x202, "AC-System-Error"), (0x203, "Generic-Error")]);
    PPPOE_TAGLEN = uint("pppoed.tag_length", "Tag Length");
    PPP = proto("ppp", "Point-to-Point Protocol", "PPP");
    PPP_ADDR = hex("ppp.address", "Address", 2);
    PPP_CTRL = hex("ppp.control", "Control", 2);
    PPP_PROTO = hex("ppp.protocol", "Protocol", 4).vals_fn(ppp_proto);
    LCP = proto("lcp", "PPP Link Control Protocol", "PPP LCP");
    IPCP = proto("ipcp", "PPP IP Control Protocol", "PPP IPCP");
    IP6CP = proto("ipv6cp", "PPP IPv6 Control Protocol", "PPP IPV6CP");
    CCP = proto("ccp", "PPP Compression Control Protocol", "PPP CCP");
    CP_CODE = uint("ppp.code", "Code").vals(&[(1, "Configuration Request"), (2, "Configuration Ack"), (3, "Configuration Nak"), (4, "Configuration Reject"), (5, "Termination Request"), (6, "Termination Ack"), (7, "Code Reject"), (8, "Protocol Reject"), (9, "Echo Request"), (10, "Echo Reply"), (11, "Discard Request")]);
    CP_ID = uint("ppp.identifier", "Identifier");
    CP_LEN = uint("ppp.length", "Length");
    PAP = proto("pap", "PPP Password Authentication Protocol", "PPP PAP");
    PAP_CODE = uint("pap.code", "Code").vals(&[(1, "Authenticate-Request"), (2, "Authenticate-Ack"), (3, "Authenticate-Nak")]);
    PAP_PEER = string("pap.peer_id", "Peer-ID");
    PAP_PASS = string("pap.password", "Password");
    CHAP = proto("chap", "PPP Challenge Handshake Authentication Protocol", "PPP CHAP");
    CHAP_CODE = uint("chap.code", "Code").vals(&[(1, "Challenge"), (2, "Response"), (3, "Success"), (4, "Failure")]);
    CHAP_ID = uint("chap.identifier", "Identifier");
    CHAP_VALUE = bytes("chap.value", "Value");
    CHAP_NAME = string("chap.name", "Name");
    CHAP_MSG = string("chap.message", "Message");
    LLC = proto("llc", "Logical-Link Control", "LLC");
    LLC_DSAP = hex("llc.dsap", "DSAP", 2).vals_fn(sap);
    LLC_SSAP = hex("llc.ssap", "SSAP", 2).vals_fn(sap);
    LLC_CTRL = hex("llc.control", "Control field", 2);
    LLC_OUI = hex("llc.oui", "Organization Code", 6).vals(&[(0, "Encapsulated Ethernet"), (0xc, "Cisco Systems, Inc"), (0x80c2, "IEEE 802.1"), (0xf8, "Cisco 802.1H")]);
    LLC_TYPE = hex("llc.type", "Type", 4).vals_fn(ethertype);
    LLC_PID = hex("llc.pid", "Protocol ID", 4);
    MPLS = proto("mpls", "MultiProtocol Label Switching Header", "MPLS");
    MPLS_LABEL = uint("mpls.label", "MPLS Label");
    MPLS_EXP = uint("mpls.exp", "MPLS Experimental Bits");
    MPLS_BOTTOM = uint("mpls.bottom", "MPLS Bottom Of Label Stack");
    MPLS_TTL = uint("mpls.ttl", "MPLS TTL");
    STP = proto("stp", "Spanning Tree Protocol", "STP");
    STP_PROTO = hex("stp.protocol", "Protocol Identifier", 4).vals(&[(0, "Spanning Tree Protocol")]);
    STP_VER = uint("stp.version", "Protocol Version Identifier").vals(&[(0, "Spanning Tree"), (2, "Rapid Spanning Tree"), (3, "Multiple Spanning Tree"), (4, "Shortest Path Tree")]);
    STP_TYPE = hex("stp.type", "BPDU Type", 2).vals(&[(0, "Configuration"), (2, "Rapid/Multiple Spanning Tree"), (0x80, "Topology Change Notification")]);
    STP_FLAGS = hex("stp.flags", "BPDU flags", 2);
    STP_TCACK = boolean("stp.flags.tcack", "Topology Change Acknowledgment").flag("Yes", "No");
    STP_AGREE = boolean("stp.flags.agreement", "Agreement").flag("Yes", "No");
    STP_FWD = boolean("stp.flags.forwarding", "Forwarding").flag("Yes", "No");
    STP_LEARN = boolean("stp.flags.learning", "Learning").flag("Yes", "No");
    STP_ROLE = uint("stp.flags.port_role", "Port Role").vals(&[(0, "Unknown"), (1, "Alternate or Backup"), (2, "Root"), (3, "Designated")]);
    STP_PROP = boolean("stp.flags.proposal", "Proposal").flag("Yes", "No");
    STP_TC = boolean("stp.flags.tc", "Topology Change").flag("Yes", "No");
    STP_ROOT_PRIO = uint("stp.root.prio", "Root Bridge Priority");
    STP_ROOT_EXT = uint("stp.root.ext", "Root Bridge System ID Extension");
    STP_ROOT_HW = mac("stp.root.hw", "Root Bridge System ID");
    STP_COST = uint("stp.root.cost", "Root Path Cost");
    STP_BR_PRIO = uint("stp.bridge.prio", "Bridge Priority");
    STP_BR_EXT = uint("stp.bridge.ext", "Bridge System ID Extension");
    STP_BR_HW = mac("stp.bridge.hw", "Bridge System ID");
    STP_PORT = hex("stp.port", "Port identifier", 4);
    STP_AGE = float("stp.msg_age", "Message Age");
    STP_MAXAGE = float("stp.max_age", "Max Age");
    STP_HELLO = float("stp.hello", "Hello Time");
    STP_DELAY = float("stp.forward", "Forward Delay");
    LLDP = proto("lldp", "Link Layer Discovery Protocol", "LLDP");
    LLDP_TYPE = uint("lldp.tlv.type", "TLV Type").vals(&[(0, "End of LLDPDU"), (1, "Chassis Id"), (2, "Port Id"), (3, "Time to Live"), (4, "Port Description"), (5, "System Name"), (6, "System Description"), (7, "System Capabilities"), (8, "Management Address"), (127, "Organization Specific")]);
    LLDP_LEN = uint("lldp.tlv.len", "TLV Length");
    LLDP_CH_SUB = uint("lldp.chassis.subtype", "Chassis Id Subtype").vals(&[(1, "Chassis component"), (2, "Interface alias"), (3, "Port component"), (4, "MAC address"), (5, "Network address"), (6, "Interface name"), (7, "Locally assigned")]);
    LLDP_CH_MAC = mac("lldp.chassis.id.mac", "Chassis Id");
    LLDP_CH_ID = string("lldp.chassis.id", "Chassis Id");
    LLDP_PORT_SUB = uint("lldp.port.subtype", "Port Id Subtype").vals(&[(1, "Interface alias"), (2, "Port component"), (3, "MAC address"), (4, "Network address"), (5, "Interface name"), (6, "Agent circuit Id"), (7, "Locally assigned")]);
    LLDP_PORT_MAC = mac("lldp.port.id.mac", "Port Id");
    LLDP_PORT_ID = string("lldp.port.id", "Port Id");
    LLDP_TTL = uint("lldp.time_to_live", "Seconds");
    LLDP_PORT_DESC = string("lldp.port.desc", "Port Description");
    LLDP_SYS_NAME = string("lldp.tlv.system.name", "System Name");
    LLDP_SYS_DESC = string("lldp.tlv.system.desc", "System Description");
    LLDP_CAPS = hex("lldp.tlv.system_cap", "Capabilities", 4);
    LLDP_CAPS_EN = hex("lldp.tlv.enable_system_cap", "Enabled Capabilities", 4);
    LLDP_MGMT4 = ipv4("lldp.mgn.addr.ip4", "Management Address");
    LLDP_MGMT6 = ipv6("lldp.mgn.addr.ip6", "Management Address");
    LLDP_OUI = hex("lldp.orgtlv.oui", "Organization Unique Code", 6).vals(&[(0x80c2, "Ieee 802.1"), (0x120f, "Ieee 802.3"), (0x12bb, "Media (TIA TR-41 Committee)"), (0xecf, "PROFIBUS Nutzerorganisation e.V.")]);
    LLDP_SUBTYPE = hex("lldp.unknown_subtype", "Subtype", 2);
    CDP = proto("cdp", "Cisco Discovery Protocol", "CDP");
    CDP_VER = uint("cdp.version", "Version");
    CDP_TTL = uint("cdp.ttl", "TTL").units("seconds");
    CDP_CSUM = hex("cdp.checksum", "Checksum", 4);
    CDP_TYPE = hex("cdp.tlv.type", "Type", 4).vals(&[(1, "Device ID"), (2, "Addresses"), (3, "Port ID"), (4, "Capabilities"), (5, "Software version"), (6, "Platform"), (7, "IP Prefix/Gateway"), (9, "VTP Management Domain"), (0xa, "Native VLAN"), (0xb, "Duplex"), (0x11, "MTU"), (0x16, "Management Address")]);
    CDP_LEN = uint("cdp.tlv.len", "Length");
    CDP_DEV = string("cdp.deviceid", "Device ID");
    CDP_PORT = string("cdp.portid", "Sent through Interface");
    CDP_SW = string("cdp.software_version", "Software Version");
    CDP_PLAT = string("cdp.platform", "Platform");
    CDP_NVLAN = uint("cdp.native_vlan", "Native VLAN");
    LACP = proto("lacp", "Link Aggregation Control Protocol", "LACP");
    LACP_VER = hex("lacp.version", "LACP Version", 2);
    LACP_ASYS_PRIO = uint("lacp.actor.sys_priority", "Actor System Priority");
    LACP_ASYS = mac("lacp.actor.sysid", "Actor System ID");
    LACP_AKEY = uint("lacp.actor.key", "Actor Key");
    LACP_APORT = uint("lacp.actor.port", "Actor Port");
    LACP_ASTATE = hex("lacp.actor.state", "Actor State", 2);
    LACP_PSYS_PRIO = uint("lacp.partner.sys_priority", "Partner System Priority");
    LACP_PSYS = mac("lacp.partner.sysid", "Partner System");
    LACP_PKEY = uint("lacp.partner.key", "Partner Key");
    LACP_PPORT = uint("lacp.partner.port", "Partner Port");
    LACP_PSTATE = hex("lacp.partner.state", "Partner State", 2);
    LOOP = proto("loop", "Configuration Test Protocol (loopback)", "LOOP");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&ETH, eth).on(&[On(Dlt, 1), On(Eth, 0x6558)]),
    Dissector::new(&VLAN, vlan).on(&[On(Eth, 0x8100), On(Eth, 0x88a8), On(Eth, 0x9100)]),
    Dissector::new(&ARP, arp).on(&[On(Eth, 0x0806), On(Eth, 0x8035)]),
    Dissector::new(&SLL, sll).on(&[On(Dlt, 113)]),
    Dissector::new(&SLL, sll2).on(&[On(Dlt, 276)]),
    Dissector::new(&NULL, null).on(&[On(Dlt, 0), On(Dlt, 108)]),
    Dissector::new(&RAW, raw_ip).on(&[On(Dlt, 101), On(Dlt, 12), On(Dlt, 14), On(Dlt, 228), On(Dlt, 229)]),
    Dissector::new(&PPPOE, pppoe).on(&[On(Eth, 0x8863), On(Eth, 0x8864)]),
    Dissector::new(&PPP, ppp_hdlc).on(&[On(Dlt, 9), On(Dlt, 50), On(Eth, 0x880b)]),
    Dissector::new(&LCP, |c, b| cp(c, b, &LCP)).on(&[On(Ppp, 0xc021)]),
    Dissector::new(&IPCP, |c, b| cp(c, b, &IPCP)).on(&[On(Ppp, 0x8021)]),
    Dissector::new(&IP6CP, |c, b| cp(c, b, &IP6CP)).on(&[On(Ppp, 0x8057)]),
    Dissector::new(&CCP, |c, b| cp(c, b, &CCP)).on(&[On(Ppp, 0x80fd)]),
    Dissector::new(&PAP, pap).on(&[On(Ppp, 0xc023)]),
    Dissector::new(&CHAP, chap).on(&[On(Ppp, 0xc223)]),
    Dissector::new(&LLC, llc),
    Dissector::new(&MPLS, mpls).on(&[On(Eth, 0x8847), On(Eth, 0x8848), On(Ip, 137), On(Ppp, 0x281), On(Udp, 6635)]),
    Dissector::new(&STP, stp).on(&[On(Llc, 0x42), On(Snap, 0x0c_010b)]),
    Dissector::new(&LLDP, lldp).on(&[On(Eth, 0x88cc)]),
    Dissector::new(&CDP, cdp).on(&[On(Snap, 0x0c_2000)]),
    Dissector::new(&LACP, lacp).on(&[On(Eth, 0x8809)]),
    Dissector::new(&LOOP, |cx, b| { cx.layer(&LOOP, b, b.len()); info!(cx, "Reply"); Ok(()) }).on(&[On(Eth, 0x9000)]),
] };

pub fn ethertype(v: u64) -> Option<&'static str> {
    Some(match v { 0x0800 => "IPv4", 0x0806 => "ARP", 0x0842 => "Wake on LAN", 0x22f3 => "TRILL", 0x6558 => "Transparent Ethernet bridging", 0x8035 => "RARP", 0x809b => "AppleTalk", 0x8100 => "802.1Q Virtual LAN", 0x8137 => "IPX", 0x86dd => "IPv6", 0x8808 => "MAC Control", 0x8809 => "Slow Protocols", 0x880b => "PPP", 0x8847 => "MPLS label switched packet", 0x8848 => "MPLS multicast packet", 0x8863 => "PPPoE Discovery", 0x8864 => "PPPoE Session", 0x888e => "802.1X Authentication", 0x8892 => "PROFINET", 0x88a2 => "ATA over Ethernet", 0x88a4 => "EtherCAT frame", 0x88a8 => "802.1ad Provider Bridge (Q-in-Q)", 0x88b8 => "IEC 61850/GOOSE", 0x88ba => "IEC 61850/SV", 0x88cc => "802.1 Link Layer Discovery Protocol (LLDP)", 0x88e5 => "802.1AE (MACsec)", 0x88f7 => "PTPv2 over Ethernet (IEEE1588)", 0x8902 => "IEEE 802.1Q Connectivity Fault Management (CFM) protocol", 0x8906 => "FCoE", 0x8915 => "RoCE", 0x9000 => "Loopback", 0x9100 => "QinQ: old non-standard 802.1ad", 0x892f => "High-availability Seamless Redundancy (IEC62439 Part 3)", 0x893a => "1905.1a Convergent Digital Home Network for Heterogenous Technologies", _ => return None })
}
fn pppoe_code(v: u64) -> Option<&'static str> { Some(match v { 0 => "Session Data", 7 => "Active Discovery Offer (PADO)", 9 => "Active Discovery Initiation (PADI)", 0x19 => "Active Discovery Request (PADR)", 0x65 => "Active Discovery Session-confirmation (PADS)", 0xa7 => "Active Discovery Terminate (PADT)", _ => return None }) }
fn ppp_proto(v: u64) -> Option<&'static str> { Some(match v { 0x21 => "Internet Protocol version 4", 0x57 => "Internet Protocol version 6", 0xfd => "Compressed datagram", 0x3d => "Multi-Link", 0x281 => "MPLS Unicast", 0x8021 => "Internet Protocol Control Protocol", 0x8057 => "IPv6 Control Protocol", 0x80fd => "Compression Control Protocol", 0xc021 => "Link Control Protocol", 0xc023 => "Password Authentication Protocol", 0xc223 => "Challenge Handshake Authentication Protocol", 0xc227 => "Extensible Authentication Protocol", _ => return None }) }
fn sap(v: u64) -> Option<&'static str> { Some(match v { 0 => "NULL LSAP", 6 => "TCP/IP", 0x42 => "Spanning Tree BPDU", 0xaa => "SNAP", 0xe0 => "NetWare", 0xf0 => "NetBIOS", 0xfe => "ISO Network Layer", 0xff => "Global DSAP", _ => return None }) }

fn addr_mac<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<[u8; 6]> {
    let m = cx.mac(f, b, o)?;
    cx.open();
    cx.bits(&ETH_LG, b, o, 3, 0x020000)?;
    cx.bits(&ETH_IG, b, o, 3, 0x010000)?;
    cx.close();
    Ok(m)
}
fn eth<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&ETH, b, 14);
    let d = addr_mac(cx, &ETH_DST, b, 0)?;
    let s = addr_mac(cx, &ETH_SRC, b, 6)?;
    if cx.src == Addr::None || !matches!(cx.src, Addr::V4(_) | Addr::V6(_)) { cx.src = Addr::Mac(s); cx.dst = Addr::Mac(d); }
    let ty = b.be16(12)?;
    if ty <= 1500 {
        label!(cx, n, "IEEE 802.3 Ethernet");
        cx.be(&ETH_LEN, b, 12, 2)?;
        let l = (ty as usize).min(b.len() - 14);
        trailer(cx, b.at(14 + l), 0);
        if b.be16(14) == Ok(0xffff) { cx.data(b.sub(14, l)); return Ok(()); }
        cx.call(llc, b.sub(14, l));
        return Ok(());
    }
    if cx.full() { append!(cx, n, ", Src: {}, Dst: {}", mac_str(&s), mac_str(&d)); }
    cx.be(&ETH_TYPE, b, 12, 2)?;
    info!(cx, "{}", ethertype(ty as u64).unwrap_or("Ethernet II"));
    let rest = b.at(14);
    // Short frames are padded; IP tells us where the real payload stops.
    let used = match ty { 0x0800 => rest.be16(2).map_or(rest.len(), |l| if l == 0 { rest.len() } else { l as usize }), 0x86dd => rest.be16(4).map_or(rest.len(), |l| if l == 0 { rest.len() } else { l as usize + 40 }), 0x0806 => 28, _ => rest.len() };
    if used < rest.len() { trailer(cx, rest.at(used), used + 14); cx.dispatch(Eth, ty as u32, rest.sub(0, used)); }
    else { cx.dispatch(Eth, ty as u32, rest); }
    Ok(())
}
fn trailer<'a>(cx: &mut Cx<'a>, t: Buf<'a>, used: usize) {
    if t.is_empty() { return; }
    let f = if used + t.len() <= 60 && t.d.iter().all(|c| *c == 0) { &ETH_PAD } else { &ETH_TRAILER };
    cx.add(f, t, 0, t.len(), Value::Y(t.d));
}
fn vlan<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&VLAN, b, 4);
    let p = cx.bits(&VLAN_PRIO, b, 0, 2, 0xe000)?;
    cx.bits(&VLAN_DEI, b, 0, 2, 0x1000)?;
    let id = cx.bits(&VLAN_ID, b, 0, 2, 0x0fff)?;
    append!(cx, n, ", PRI: {p}, DEI: {}, ID: {id}", b.d[0] >> 4 & 1);
    let ty = b.be16(2)?;
    if ty <= 1500 { cx.call(llc, b.sub(4, ty as usize)); return Ok(()); }
    cx.be(&VLAN_TYPE, b, 2, 2)?;
    cx.dispatch(Eth, ty as u32, b.at(4));
    Ok(())
}
fn arp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&ARP, b, 28);
    let hw = cx.be(&ARP_HW, b, 0, 2)?;
    let pt = cx.be(&ARP_PROTO, b, 2, 2)?;
    let hl = cx.be(&ARP_HLEN, b, 4, 1)? as usize;
    let pl = cx.be(&ARP_PLEN, b, 5, 1)? as usize;
    let op = cx.be(&ARP_OP, b, 6, 2)?;
    if hl != 6 || pl != 4 || pt != 0x800 { info!(cx, "ARP hardware type {hw}, opcode {op}"); return Ok(()); }
    let ip = |a: [u8; 4]| std::net::Ipv4Addr::from(a);
    let (sp, tp): ([u8; 4], [u8; 4]) = (b.arr(14)?, b.arr(24)?);
    if op <= 2 && sp == tp { cx.gen(&ARP_GRAT, Value::B(true)); }
    let sh = cx.mac(&ARP_SHA, b, 8)?; cx.ip4(&ARP_SPA, b, 14)?;
    cx.mac(&ARP_THA, b, 18)?; cx.ip4(&ARP_TPA, b, 24)?;
    append!(cx, n, " ({})", ARP_OP.lookup(op).unwrap_or("unknown"));
    match op {
        1 if sp == tp => info!(cx, "ARP Announcement for {}", ip(sp)),
        1 if sp == [0; 4] => info!(cx, "Who has {}? (ARP Probe)", ip(tp)),
        1 => info!(cx, "Who has {}? Tell {}", ip(tp), ip(sp)),
        2 if sp == tp => info!(cx, "Gratuitous ARP for {} (Reply)", ip(sp)),
        2 => info!(cx, "{} is at {}", ip(sp), mac_str(&sh)),
        3 => info!(cx, "Who is {}? Tell {}", mac_str(&b.d[18..24]), mac_str(&sh)),
        4 => info!(cx, "{} is at {}", mac_str(&b.d[18..24]), ip(tp)),
        _ => info!(cx, "Unknown ARP opcode 0x{op:04x}"),
    }
    Ok(())
}
fn sll_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, hl: usize) -> R {
    if hl == 6 { let m = cx.mac(&SLL_SRC, b, o)?; cx.src = Addr::Mac(m); } else if hl > 0 { cx.bytes(&SLL_OTHER, b, o, hl.min(8))?; }
    Ok(())
}
fn sll_next<'a>(cx: &mut Cx<'a>, ha: u16, ty: u16, b: Buf<'a>) {
    match (ha, ty) { (_, 4) => cx.call(llc, b), (280, _) => { if !cx.call_named("can", b) { cx.data(b); } } _ => { cx.dispatch(Eth, ty as u32, b); } }
}
fn sll<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SLL, b, 16);
    cx.be(&SLL_PKTTYPE, b, 0, 2)?;
    let ha = cx.be(&SLL_HATYPE, b, 2, 2)?;
    let hl = cx.be(&SLL_HALEN, b, 4, 2)? as usize;
    sll_addr(cx, b, 6, hl)?;
    let ty = cx.be(&SLL_ETYPE, b, 14, 2)? as u16;
    sll_next(cx, ha as u16, ty, b.at(16));
    Ok(())
}
fn sll2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&SLL, b, 20);
    label!(cx, n, "Linux cooked capture v2");
    let ty = cx.be(&SLL_ETYPE, b, 0, 2)? as u16;
    cx.be(&SLL_IFINDEX, b, 4, 4)?;
    let ha = cx.be(&SLL_HATYPE, b, 8, 2)?;
    cx.be(&SLL_PKTTYPE, b, 10, 1)?;
    let hl = cx.be(&SLL_HALEN, b, 11, 1)? as usize;
    sll_addr(cx, b, 12, hl)?;
    sll_next(cx, ha as u16, ty, b.at(20));
    Ok(())
}
fn null<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&NULL, b, 4);
    let raw = b.le32(0)?;
    let le = raw & 0xffff_0000 == 0;
    let f = cx.num(&NULL_FAMILY, b, 0, 4, le)?;
    let et = match f { 2 => 0x0800, 24 | 28 | 30 | 10 => 0x86dd, x if x > 1500 => x as u32, _ => 0 };
    cx.dispatch(Eth, et, b.at(4));
    Ok(())
}
fn raw_ip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v = b.u8(0)? >> 4;
    cx.layer(&RAW, b, 0);
    if v == 4 || v == 6 { cx.dispatch(Eth, if v == 4 { 0x0800 } else { 0x86dd }, b); } else { cx.data(b); }
    Ok(())
}
fn pppoe<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let code = b.u8(1)?;
    let n = cx.layer(if code == 0 { &PPPOES } else { &PPPOE }, b, 6);
    cx.bits(&PPPOE_VER, b, 0, 1, 0xf0)?; cx.bits(&PPPOE_TYPE, b, 0, 1, 0x0f)?;
    cx.be(&PPPOE_CODE, b, 1, 1)?; cx.be(&PPPOE_SID, b, 2, 2)?;
    let l = cx.be(&PPPOE_LEN, b, 4, 2)? as usize;
    info!(cx, "{}", pppoe_code(code as u64).unwrap_or("Unknown"));
    if code == 0 { cx.call(ppp, b.sub(6, l)); return Ok(()); }
    cx.set_len(n, 6 + l);
    let b = b.sub(0, 6 + l);
    let mut o = 6;
    while o + 4 <= b.len() {
        let t = cx.be(&PPPOE_TAG, b, o, 2)?;
        let l = b.be16(o + 2)? as usize;
        cx.open(); cx.be(&PPPOE_TAGLEN, b, o + 2, 2)?;
        if l > 0 { let v = b.bytes(o + 4, l)?;
            if matches!(t, 0x101 | 0x102 | 0x201..=0x203) { let s = cx.utf8(v); text!(cx, b, o + 4, l, "{s}"); info_add!(cx, " {}='{s}'", PPPOE_TAG.lookup(t).unwrap_or("")); }
            else { text!(cx, b, o + 4, l, "{}", hexstr(v)); } }
        cx.close();
        o += 4 + l;
        if t == 0 { break; }
    }
    Ok(())
}
fn ppp_hdlc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.be16(0)? == 0xff03 { ppp_at(cx, b, 2) } else { ppp_at(cx, b, 0) }
}
fn ppp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { ppp_at(cx, b, 0) }
fn ppp_at<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let one = b.u8(o)? & 1 == 1;
    let l = if one { 1 } else { 2 };
    cx.layer(&PPP, b, o + l);
    if o == 2 { cx.be(&PPP_ADDR, b, 0, 1)?; cx.be(&PPP_CTRL, b, 1, 1)?; }
    let p = cx.be(&PPP_PROTO, b, o, l)? as u32;
    info!(cx, "{}", ppp_proto(p as u64).unwrap_or("PPP"));
    match p { 0x21 => cx.dispatch(Eth, 0x0800, b.at(o + l)), 0x57 => cx.dispatch(Eth, 0x86dd, b.at(o + l)), _ => cx.dispatch(Ppp, p, b.at(o + l)) };
    Ok(())
}
fn cp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: &'static Field) -> R {
    cx.layer(p, b, b.len());
    let c = cx.be(&CP_CODE, b, 0, 1)?; cx.be(&CP_ID, b, 1, 1)?;
    let l = cx.be(&CP_LEN, b, 2, 2)? as usize;
    info!(cx, "{}", CP_CODE.lookup(c).unwrap_or("Unknown"));
    if !(1..=4).contains(&c) { return Ok(()); }
    let mut o = 4;
    while o + 2 <= l.min(b.len()) {
        let (t, n) = (b.u8(o)?, b.u8(o + 1)? as usize);
        if n < 2 { break; }
        let v = b.bytes(o + 2, n - 2)?;
        let name = match (p.name, t) { ("lcp", 1) => "Maximum Receive Unit", ("lcp", 2) => "Async Control Character Map", ("lcp", 3) => "Authentication Protocol", ("lcp", 5) => "Magic Number", ("lcp", 7) => "Protocol Field Compression", ("lcp", 8) => "Address and Control Field Compression",
            ("ipcp", 2) => "IP Compression Protocol", ("ipcp", 3) => "IP Address", ("ipcp", 129) => "Primary DNS Server IP Address", ("ipcp", 131) => "Secondary DNS Server IP Address", ("ipv6cp", 1) => "Interface Identifier", _ => "Option" };
        if p.name == "ipcp" && v.len() == 4 { text!(cx, b, o, n, "{name}: {}.{}.{}.{}", v[0], v[1], v[2], v[3]); }
        else if v.len() == 2 { text!(cx, b, o, n, "{name}: {}", u16::from_be_bytes([v[0], v[1]])); } else { text!(cx, b, o, n, "{name}: {}", hexstr(v)); }
        o += n;
    }
    Ok(())
}
fn pap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&PAP, b, b.len());
    let c = cx.be(&PAP_CODE, b, 0, 1)?;
    info!(cx, "{}", PAP_CODE.lookup(c).unwrap_or("Unknown"));
    let n = b.u8(4)? as usize;
    let p = cx.str(&PAP_PEER, b, 5, n)?;
    if c == 1 { let m = b.u8(5 + n)? as usize; let w = cx.str(&PAP_PASS, b, 6 + n, m)?; info_add!(cx, " (Peer-ID='{p}', Password='{w}')"); }
    else { info_add!(cx, " (Message='{p}')"); }
    Ok(())
}
fn chap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&CHAP, b, b.len());
    let c = cx.be(&CHAP_CODE, b, 0, 1)?; cx.be(&CHAP_ID, b, 1, 1)?;
    let l = (b.be16(2)? as usize).min(b.len());
    info!(cx, "{}", CHAP_CODE.lookup(c).unwrap_or("Unknown"));
    if c <= 2 {
        let n = b.u8(4)? as usize;
        let v = cx.bytes(&CHAP_VALUE, b, 5, n)?;
        let s = cx.str(&CHAP_NAME, b, 5 + n, l.saturating_sub(5 + n))?;
        info_add!(cx, " (NAME='{s}', VALUE=0x{})", hexstr(v));
    } else { let s = cx.str(&CHAP_MSG, b, 4, l.saturating_sub(4))?; info_add!(cx, " (MESSAGE='{s}')"); }
    Ok(())
}
pub fn llc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&LLC, b, 3);
    let d = cx.be(&LLC_DSAP, b, 0, 1)?; let s = cx.be(&LLC_SSAP, b, 1, 1)?;
    let c = b.u8(2)?;
    let cl = if c & 3 == 3 { 1 } else { 2 };
    cx.be(&LLC_CTRL, b, 2, cl)?;
    let what = match c & 3 {
        3 => format!("U, func={}", match (c & 0xec, s & 1) { (0x00, _) => "UI", (0x0c, 1) => "DM", (0x40, _) => "DISC", (0x60, _) => "UA", (0x6c, _) => "SABME", (0x84, _) => "FRMR", (0xac, _) => "XID", (0xe0, _) => "TEST", _ => "Unknown" }),
        1 => format!("S, func={}, N(R)={}", ["RR", "RNR", "REJ", "SREJ"][c as usize >> 2 & 3], b.u8(3)? >> 1),
        _ => format!("I, N(R)={}, N(S)={}", b.u8(3)? >> 1, c >> 1),
    };
    info!(cx, "{what}; DSAP {} {}, SSAP {} {}", sap(d & 0xfe).unwrap_or("Unknown"), if d & 1 == 0 { "Individual" } else { "Group" }, sap(s & 0xfe).unwrap_or("Unknown"), if s & 1 == 0 { "Command" } else { "Response" });
    let o = 2 + cl;
    if d == 0xaa && s == 0xaa {
        let oui = cx.be(&LLC_OUI, b, o, 3)?;
        let pid = b.be16(o + 3)? as u32;
        if oui == 0 || oui == 0xf8 { cx.be(&LLC_TYPE, b, o + 3, 2)?; cx.dispatch(Eth, pid, b.at(o + 5)); }
        else { cx.be(&LLC_PID, b, o + 3, 2)?; cx.dispatch(Snap, (oui as u32) << 16 | pid, b.at(o + 5)); }
    } else if d == 6 { cx.dispatch(Eth, 0x0800, b.at(o)); } else { cx.dispatch(Llc, d as u32, b.at(o)); }
    Ok(())
}
fn mpls<'a>(cx: &mut Cx<'a>, mut b: Buf<'a>) -> R {
    loop {
        let n = cx.layer(&MPLS, b, 4);
        let l = cx.bits(&MPLS_LABEL, b, 0, 4, 0xffff_f000)?; let e = cx.bits(&MPLS_EXP, b, 0, 4, 0xe00)?;
        let s = cx.bits(&MPLS_BOTTOM, b, 0, 4, 0x100)?; let t = cx.bits(&MPLS_TTL, b, 0, 4, 0xff)?;
        append!(cx, n, ", Label: {l}, Exp: {e}, S: {s}, TTL: {t}");
        info!(cx, "MPLS Label {l}");
        b = b.at(4);
        if s == 1 { break; }
    }
    match b.u8(0)? >> 4 { 4 => { cx.dispatch(Eth, 0x0800, b); } 6 => { cx.dispatch(Eth, 0x86dd, b); }
        // Pseudowire control word, or a bare Ethernet frame.
        0 if b.len() > 18 => cx.call(eth, b.at(4)), _ => cx.call(eth, b) }
    Ok(())
}
fn stp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&STP, b, b.len());
    cx.be(&STP_PROTO, b, 0, 2)?; let v = cx.be(&STP_VER, b, 2, 1)?; let t = cx.be(&STP_TYPE, b, 3, 1)?;
    if t == 0x80 { info!(cx, "Topology Change Notification"); return Ok(()); }
    let f = cx.be(&STP_FLAGS, b, 4, 1)?;
    cx.open(); cx.flags(b, 4, 1, &[(&STP_TCACK, 0x80), (&STP_AGREE, 0x40), (&STP_FWD, 0x20), (&STP_LEARN, 0x10), (&STP_ROLE, 0xc), (&STP_PROP, 2), (&STP_TC, 1)])?; cx.close();
    cx.bits(&STP_ROOT_PRIO, b, 5, 2, 0xf000)?; fix_prio(cx); let ext = cx.bits(&STP_ROOT_EXT, b, 5, 2, 0xfff)?;
    let root = cx.mac(&STP_ROOT_HW, b, 7)?;
    let cost = cx.be(&STP_COST, b, 13, 4)?;
    cx.bits(&STP_BR_PRIO, b, 17, 2, 0xf000)?; fix_prio(cx); cx.bits(&STP_BR_EXT, b, 17, 2, 0xfff)?;
    cx.mac(&STP_BR_HW, b, 19)?;
    let port = cx.be(&STP_PORT, b, 25, 2)?;
    for (i, f) in [&STP_AGE, &STP_MAXAGE, &STP_HELLO, &STP_DELAY].into_iter().enumerate() { let x = b.be16(27 + i * 2)?; cx.add(f, b, 27 + i * 2, 2, Value::F(x as f64 / 256.0)); }
    let pre = match (v, t) { (0, _) => "Conf. ", (2, _) => "RST. ", _ => "MST. " };
    let tc = match f & 0x81 { 0 => "", 1 => "TC + ", 0x80 => "TCA + ", _ => "TC + TCA + " };
    info!(cx, "{pre}{tc}Root = {}/{ext}/{}  Cost = {cost}  Port = 0x{port:04x}", b.be16(5)? & 0xf000, mac_str(&root));
    Ok(())
}
/// Bridge priority is shown unshifted (multiples of 4096).
fn fix_prio(cx: &mut Cx) { if let Some(n) = cx.nodes.last_mut() { if let (Value::U(v), true) = (n.val, n.mask == 0xf000) { n.val = Value::U(v << 12); n.mask = 0; } } }
fn lldp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&LLDP, b, b.len());
    let mut o = 0;
    while o + 2 <= b.len() {
        let h = b.be16(o)?; let (t, l) = (h >> 9, (h & 0x1ff) as usize);
        let v = b.sub(o + 2, l);
        text!(cx, b, o, 2 + l, "{}", LLDP_TYPE.lookup(t as u64).unwrap_or("Unknown TLV"));
        cx.open();
        cx.bits(&LLDP_TYPE, b, o, 2, 0xfe00)?; cx.bits(&LLDP_LEN, b, o, 2, 0x1ff)?;
        match t {
            0 => { cx.close(); break; }
            1 | 2 => {
                let s = cx.be(if t == 1 { &LLDP_CH_SUB } else { &LLDP_PORT_SUB }, v, 0, 1)?;
                if (t == 1 && s == 4) || (t == 2 && s == 3) { let m = cx.mac(if t == 1 { &LLDP_CH_MAC } else { &LLDP_PORT_MAC }, v, 1)?; info_add!(cx, "MA/{} ", mac_str(&m)); }
                else { let x = cx.str(if t == 1 { &LLDP_CH_ID } else { &LLDP_PORT_ID }, v, 1, v.len().saturating_sub(1))?; info_add!(cx, "{}{x} ", if s == 5 && t == 2 { "IN/" } else { "LA/" }); }
            }
            3 => { let s = cx.be(&LLDP_TTL, v, 0, 2)?; info_add!(cx, "{s} "); }
            4 => { cx.str(&LLDP_PORT_DESC, v, 0, l)?; }
            5 => { let s = cx.str(&LLDP_SYS_NAME, v, 0, l)?; info_add!(cx, "SysN={s} "); }
            6 => { let s = cx.str(&LLDP_SYS_DESC, v, 0, l)?; info_add!(cx, "SysD={s} "); }
            7 => { cx.be(&LLDP_CAPS, v, 0, 2)?; cx.be(&LLDP_CAPS_EN, v, 2, 2)?; }
            8 => match v.u8(1)? { 1 => { cx.ip4(&LLDP_MGMT4, v, 2)?; } 2 => { cx.ip6(&LLDP_MGMT6, v, 2)?; } _ => {} },
            127 => { cx.be(&LLDP_OUI, v, 0, 3)?; cx.be(&LLDP_SUBTYPE, v, 3, 1)?; if l > 4 { text!(cx, v, 4, l - 4, "Data: {}", hexstr(v.bytes(4, l - 4)?)); } }
            _ => {}
        }
        cx.close();
        o += 2 + l;
    }
    Ok(())
}
fn cdp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&CDP, b, b.len());
    cx.be(&CDP_VER, b, 0, 1)?; cx.be(&CDP_TTL, b, 1, 1)?; cx.be(&CDP_CSUM, b, 2, 2)?;
    let mut o = 4;
    while o + 4 <= b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        if l < 4 { break; }
        text!(cx, b, o, l, "{}", CDP_TYPE.lookup(t as u64).unwrap_or("Unknown"));
        cx.open(); cx.be(&CDP_TYPE, b, o, 2)?; cx.be(&CDP_LEN, b, o + 2, 2)?;
        match t {
            1 => { let s = cx.str(&CDP_DEV, b, o + 4, l - 4)?; info_add!(cx, "Device ID: {s}  "); }
            3 => { let s = cx.str(&CDP_PORT, b, o + 4, l - 4)?; info_add!(cx, "Port ID: {s}  "); }
            5 => { cx.str(&CDP_SW, b, o + 4, l - 4)?; } 6 => { cx.str(&CDP_PLAT, b, o + 4, l - 4)?; }
            10 => { cx.be(&CDP_NVLAN, b, o + 4, 2)?; } _ => {}
        }
        cx.close(); o += l;
    }
    Ok(())
}
fn lacp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.u8(0)? != 1 { cx.data(b); return Ok(()); }
    cx.layer(&LACP, b, b.len());
    cx.be(&LACP_VER, b, 1, 1)?;
    let mut key = [0; 2]; let mut port = [0; 2];
    for (i, f) in [[&LACP_ASYS_PRIO, &LACP_ASYS, &LACP_AKEY, &LACP_APORT, &LACP_ASTATE], [&LACP_PSYS_PRIO, &LACP_PSYS, &LACP_PKEY, &LACP_PPORT, &LACP_PSTATE]].iter().enumerate() {
        let o = 4 + i * 20;
        cx.be(f[0], b, o, 2)?; cx.mac(f[1], b, o + 2)?; key[i] = cx.be(f[2], b, o + 8, 2)?; port[i] = cx.be(f[3], b, o + 12, 2)?; cx.be(f[4], b, o + 14, 1)?;
    }
    info!(cx, "v{} ACTOR {} P: {} K: {} PARTNER {} P: {} K: {}", b.d[1], mac_str(&b.d[6..12]), port[0], key[0], mac_str(&b.d[26..32]), port[1], key[1]);
    Ok(())
}
