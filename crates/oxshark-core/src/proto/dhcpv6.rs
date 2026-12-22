//! DHCPv6 (RFC 8415 and option RFCs).
use super::dhcp::{enterprise, hw, labels};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const MSGS: &[(u64, &str)] = &[(1, "Solicit"), (2, "Advertise"), (3, "Request"), (4, "Confirm"), (5, "Renew"), (6, "Rebind"), (7, "Reply"), (8, "Release"), (9, "Decline"), (10, "Reconfigure"), (11, "Information-request"), (12, "Relay-forw"), (13, "Relay-reply"), (14, "Leasequery"), (15, "Leasequery-reply"), (16, "Leasequery-done"), (17, "Leasequery-data"), (18, "Reconfigure-request"), (19, "Reconfigure-reply"),
    (20, "DHCPv4-query"), (21, "DHCPv4-response"), (22, "Active Leasequery"), (23, "Start TLS"), (24, "Binding Update"), (25, "Binding Reply"), (26, "Pool Request"), (27, "Pool Response"), (28, "Update Request"), (29, "Update Request All"), (30, "Update Done"), (31, "Connect"), (32, "Connect Reply"), (33, "Disconnect"), (34, "State"), (35, "Contact"), (36, "Address Registration Inform"), (37, "Address Registration Reply")];
pub const DUIDS: &[(u64, &str)] = &[(1, "link-layer address plus time"), (2, "assigned by vendor based on Enterprise number"), (3, "link-layer address"), (4, "Universally Unique IDentifier (UUID)")];
const STATUS: &[(u64, &str)] = &[(0, "Success"), (1, "UnspecFail"), (2, "NoAddrAvail"), (3, "NoBinding"), (4, "NotOnLink"), (5, "UseMulticast"), (6, "NoPrefixAvail"), (7, "UnknownQueryType"), (8, "MalformedQuery"), (9, "NotConfigured"), (10, "NotAllowed"), (11, "QueryTerminated"), (12, "DataMissing"), (13, "CatchUpComplete"), (14, "NotSupported"), (15, "TLSConnectionRefused")];
fields! {
    DHCPV6 = proto("dhcpv6", "DHCPv6", "DHCPv6");
    BULK = proto("dhcpv6.bulk_leasequery", "DHCPv6 Bulk Leasequery", "DHCPv6 BulkLease");
    BL_S = uint("dhcpv6.bulk_leasequery.size", "Message size");
    BL_T = uint("dhcpv6.bulk_leasequery.msgtype", "Message type").vals(MSGS);
    BL_R = uint("dhcpv6.bulk_leasequery.reserved", "Reserved");
    BL_X = uint("dhcpv6.bulk_leasequery.trans_id", "Transaction ID");
    LA_T = uint("dhcpv6.lladdr.linklayer.type", "Link-layer type").vals_fn(hw);
    LA_L = uint("dhcpv6.lladdr.linklayer.len", "Link-layer length");
    LA_A = string("dhcpv6.lladdr.linklayer.addr", "Link-layer address");
    LA_E = mac("dhcpv6.lladdr.linklayer.addr_ether", "Link-layer address (Ethernet)");
    LA_X = uint("dhcpv6.lladdr.extra_addr", "Extra addresses");
    LA_V = uint("dhcpv6.lladdr.valid_lifetime", "Valid lifetime");
    LQ_Q = uint("dhcpv6.lq_query", "Query-type").vals(&[(1, "by-address"), (2, "by-clientID"), (3, "by-relayID"), (4, "by-linkAddress"), (5, "by-remoteID")]);
    LQ_L = ipv6("dhcpv6.lq_query_link_address", "Link address");
    LQ_C = ipv6("dhcpv6.lq_client_link", "LQ client links address");
    MT = uint("dhcpv6.msgtype", "Message type").vals(MSGS);
    XID = hex("dhcpv6.xid", "Transaction ID", 6);
    HOPC = uint("dhcpv6.hopcount", "Hopcount");
    LINK = ipv6("dhcpv6.linkaddr", "Link address");
    PEER = ipv6("dhcpv6.peeraddr", "Peer address");
    OSTR = string("dhcpv6.option.type_str", "Option type string");
    OT = uint("dhcpv6.option.type", "Option").vals_fn(opt);
    OL = uint("dhcpv6.option.length", "Length");
    OD = bytes("dhcpv6.option.data", "Data");
    DUID = bytes("dhcpv6.duid.bytes", "DUID");
    DT = uint("dhcpv6.duid.type", "DUID Type").vals(DUIDS);
    LLT_H = uint("dhcpv6.duidllt.hwtype", "Hardware type").vals_fn(hw);
    LLT_T = time("dhcpv6.duidllt.time", "DUID Time");
    LLT_A = string("dhcpv6.duidllt.link_layer_addr", "Link-layer address");
    LLT_E = mac("dhcpv6.duidllt.link_layer_addr_ether", "Link-layer address (Ethernet)");
    LL_H = uint("dhcpv6.duidll.hwtype", "Hardware type").vals_fn(hw);
    LL_A = string("dhcpv6.duidll.link_layer_addr", "Link-layer address");
    LL_E = mac("dhcpv6.duidll.link_layer_addr_ether", "Link-layer address (Ethernet)");
    EN_E = uint("dhcpv6.duiden.enterprise", "Enterprise ID").vals_fn(enterprise);
    EN_I = bytes("dhcpv6.duiden.identifier", "Identifier");
    UUID = bytes("dhcpv6.duiduuid.bytes", "UUID");
    ORO = uint("dhcpv6.requested_option_code", "Requested Option code").vals_fn(opt);
    ELAPSED = uint("dhcpv6.elapsed_time", "Elapsed time");
    IAID = bytes("dhcpv6.iaid", "IAID");
    T1 = uint("dhcpv6.iaid.t1", "T1");
    T2 = uint("dhcpv6.iaid.t2", "T2");
    IATA = bytes("dhcpv6.iata", "IATA");
    IA_IP = ipv6("dhcpv6.iaaddr.ip", "IPv6 address");
    IA_P = uint("dhcpv6.iaaddr.pref_lifetime", "Preferred lifetime");
    IA_V = uint("dhcpv6.iaaddr.valid_lifetime", "Valid lifetime");
    PD_P = uint("dhcpv6.iaprefix.pref_lifetime", "Preferred lifetime");
    PD_V = uint("dhcpv6.iaprefix.valid_lifetime", "Valid lifetime");
    PD_L = uint("dhcpv6.iaprefix.pref_len", "Prefix length");
    PD_A = ipv6("dhcpv6.iaprefix.pref_addr", "Prefix address");
    PREF = uint("dhcpv6.option_preference", "Pref-value");
    AU_P = uint("dhcpv6.auth.protocol", "Protocol");
    AU_A = uint("dhcpv6.auth.algorithm", "Algorithm");
    AU_R = uint("dhcpv6.auth.rdm", "RDM");
    AU_D = bytes("dhcpv6.auth.replay_detection", "Replay Detection");
    AU_I = bytes("dhcpv6.auth.info", "Authentication Information");
    UNI = ipv6("dhcpv6.unicast", "IPv6 address");
    ST_C = uint("dhcpv6.status_code", "Status Code").vals(STATUS);
    ST_M = string("dhcpv6.status_msg", "Status Message");
    UC_L = uint("dhcpv6.userclass.length", "Length");
    UC_D = bytes("dhcpv6.userclass.opaque_data", "Suboption");
    VC_E = uint("dhcpv6.vendorclass.enterprise", "Enterprise ID").vals_fn(enterprise);
    VC_D = string("dhcpv6.vendorclass.data", "vendor-class-data");
    VO_E = uint("dhcpv6.vendoropts.enterprise", "Enterprise ID").vals_fn(enterprise);
    VO_O = none("dhcpv6.vendoropts.enterprise.option", "option");
    VO_C = uint("dhcpv6.vendoropts.enterprise.option_code", "Option code");
    VO_L = uint("dhcpv6.vendoropts.enterprise.option_length", "Option length");
    VO_D = bytes("dhcpv6.vendoropts.enterprise.option_data", "Option data");
    IFID = bytes("dhcpv6.interface_id", "Interface-ID");
    RECO = uint("dhcpv6.reconf_msg", "Reconfigure message type").vals(MSGS);
    DNS = ipv6("dhcpv6.dns_server", "DNS server address");
    SEARCH = string("dhcpv6.search_list_entry", "List entry");
    SIP_A = ipv6("dhcpv6.sip_server_a", "SIP server address");
    SIP_D = string("dhcpv6.sip_server_domain_search_fqdn", "SIP Server Domain Search FQDN");
    NIS = ipv6("dhcpv6.nis_server", "NIS server address");
    NISP = ipv6("dhcpv6.nisp_server", "NISP server address");
    NISD = string("dhcpv6.nis_fqdn", "NIS FQDN");
    NISPD = string("dhcpv6.nisp_fqdn", "NISP FQDN");
    SNTP = ipv6("dhcpv6.sntp_server", "SNTP server address");
    LIFE = uint("dhcpv6.lifetime", "Lifetime");
    BC_D = string("dhcpv6.bcmcs_server_fqdn", "BCMCS server FQDN");
    BC_A = ipv6("dhcpv6.bcmcs_server_a", "BCMCS server address");
    RID_E = uint("dhcpv6.remoteid.enterprise", "Enterprise ID").vals_fn(enterprise);
    RID_D = bytes("dhcpv6.remoteid", "Remote-ID");
    SUBID = string("dhcpv6.subscriber_id", "Subscriber-ID");
    FQ_F = hex("dhcpv6.client_fqdn_flags", "Flags", 2);
    FC_N = boolean("dhcpv6.clientfqdn.client.n", "N bit").flag("Server SHOULD NOT perform PTR RR updates", "Server SHOULD perform PTR RR updates");
    FC_S = boolean("dhcpv6.clientfqdn.client.s", "S bit").flag("Server SHOULD perform AAAA RR updates", "Server SHOULD NOT perform AAAA RR updates");
    FS_N = boolean("dhcpv6.clientfqdn.server.n", "N bit").flag("Server SHOULD NOT perform PTR RR updates", "Server SHOULD perform PTR RR updates");
    FS_O = boolean("dhcpv6.clientfqdn.server.o", "O bit").flag("Server HAS overridden client's S bit preference", "Server HAS NOT overridden client's S bit preference");
    FS_S = boolean("dhcpv6.clientfqdn.server.s", "S bit").flag("Server SHOULD perform AAAA RR updates", "Server SHOULD NOT perform AAAA RR updates");
    FQ_N = string("dhcpv6.client_domain", "Client Domain Name");
    PANA = ipv6("dhcpv6.pana_agent", "PANA agents address");
    TZP = string("dhcpv6.timezone", "Time-zone");
    TZD = string("dhcpv6.tzdb", "TZ-database");
    CAPW = ipv6("dhcpv6.capwap_ac_v6", "CAPWAP Access Controllers address");
    NTP_T = uint("dhcpv6.ntpserver.option.type", "Suboption").vals(&[(1, "NTP Server Address"), (2, "NTP Multicast Address"), (3, "NTP Server FQDN")]);
    NTP_L = uint("dhcpv6.ntpserver.option.length", "Length");
    NTP_A = ipv6("dhcpv6.ntpserver.addr", "NTP Server Address");
    NTP_M = ipv6("dhcpv6.ntpserver.mc_addr", "NTP Multicast Address");
    NTP_F = string("dhcpv6.ntpserver.fqdn", "NTP Server FQDN");
    BF_U = string("dhcpv6.bootfile.url", "Boot URL");
    BF_L = uint("dhcpv6.bootfile.param_len", "Boot Parameter Length");
    BF_D = string("dhcpv6.bootfile.param_data", "Boot Parameter Data");
    ARCHT = hex("dhcpv6.client_arch_type", "Architecture Type", 4).vals(super::dhcp::ARCH);
    NII_T = uint("dhcpv6.nii.type", "Type").vals(&[(0, "Reserved"), (1, "Universal Network Device Interface (UNDI)")]);
    NII_A = uint("dhcpv6.nii.major", "Major");
    NII_I = uint("dhcpv6.nii.minor", "Minor");
    AFTR = string("dhcpv6.aftr_name", "DS-Lite AFTR Name");
    PDX_L = uint("dhcpv6.pd_exclude.pref_len", "Prefix length");
    PDX_S = uint("dhcpv6.pd_exclude.subnet_id", "IPv6 subnet ID");
    CLL_H = uint("dhcpv6.client_link_layer_addr_hwtype", "Hardware type").vals_fn(hw);
    CLL_A = string("dhcpv6.client_link_layer_addr", "Link-layer address");
    CLL_E = mac("dhcpv6.client_link_layer_addr_ether", "Link-layer address (Ethernet)");
    D4O6 = ipv6("dhcpv6.dhcp4o6_server", "DHCP4o6 server address");
    CAPP = string("dhcpv6.captive_portal", "Captive Portal");
    MUD = string("dhcpv6.mudurl", "MUDURL");
    RPORT = uint("dhcpv6.relay_port", "Downstream Source Port");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&DHCPV6, dhcpv6).on(&[On(Udp, 546), On(Udp, 547)]).heur(|d| d.len() >= 4 && d[0] > 0 && (matches!(d[0], 12 | 13) && d.len() >= 34 || d.len() == 4 || d.len() >= 8)), Dissector::new(&BULK, bulk).on(&[On(Tcp, 547)]).decoder(|| Box::new(Bulk))] };

fn opt(v: u64) -> Option<&'static str> {
    Some(match v {
        1 => "Client Identifier", 2 => "Server Identifier", 3 => "Identity Association for Non-temporary Address", 4 => "Identity Association for Temporary Address", 5 => "IA Address", 6 => "Option Request", 7 => "Preference", 8 => "Elapsed time", 9 => "Relay Message", 11 => "Authentication", 12 => "Server unicast", 13 => "Status code", 14 => "Rapid Commit", 15 => "User Class", 16 => "Vendor Class", 17 => "Vendor-specific Information",
        18 => "Interface-Id", 19 => "Reconfigure Message", 20 => "Reconfigure Accept", 21 => "SIP Server Domain Name List", 22 => "SIP Servers IPv6 Address List", 23 => "DNS recursive name server", 24 => "Domain Search List", 25 => "Identity Association for Prefix Delegation", 26 => "IA Prefix", 27 => "Network Information Server", 28 => "Network Information Server V2", 29 => "Network Information Server Domain Name", 30 => "Network Information Server V2 Domain Name",
        31 => "Simple Network Time Protocol Server", 32 => "Lifetime", 33 => "BCMCS Server Domain", 34 => "BCMCS Servers IPv6 Address List", 36 => "Geoconf Civic Address", 37 => "Remote Identifier", 38 => "Subscriber Identifier", 39 => "Client Fully Qualified Domain Name", 40 => "PANA Agents IPv6 Address List", 41 => "Time Zone", 42 => "Time Zone Database", 43 => "Echo Request Option", 44 => "Leasequery Query", 45 => "Leasequery Client Data",
        46 => "Client Last Transaction Time", 47 => "Leasequery Relay Data", 48 => "Leasequery Client Link Address List", 49 => "Home Network Identifier FQDN", 50 => "Visited Home Network Information", 51 => "LoST Server", 52 => "CAPWAP Access Controllers", 53 => "Relay-ID", 54 => "MoS IPv6 Address", 55 => "MoS Domain Name List", 56 => "NTP Server", 57 => "V6 Access Domain", 58 => "SIP UA Configuration Service Domain List", 59 => "Boot File URL", 60 => "Boot File Parameters",
        61 => "Client System Architecture Type", 62 => "Client Network Interface Identifier", 63 => "Geolocation", 64 => "Dual-Stack Lite AFTR Name", 65 => "ERP Local Domain Name", 66 => "Relay-Supplied Options", 67 => "Prefix Exclude", 68 => "Virtual Subnet Selection", 69 => "Identified Home Network Information", 70 => "Unrestricted Home Network Information", 71 => "Home Network Prefix", 72 => "Home Agent Address", 73 => "Home Agent FQDN", 74 => "RDNSS selection",
        75 => "Kerberos Principal Name", 76 => "Kerberos Realm Name", 77 => "Kerberos Default Realm Name", 78 => "Kerberos KDC", 79 => "Client Link-Layer Address", 80 => "Link Address", 81 => "RADIUS", 82 => "SOL_MAX_RT", 83 => "INF_MAX_RT", 84 => "Address Selection", 85 => "Address Selection Policy Table", 86 => "Port Control Protocol Server", 87 => "DHCPv4 Message", 88 => "DHCP 4o6 Servers Address", 89 => "S46 Rule", 90 => "S46 BR", 91 => "S46 DMR",
        92 => "S46 IPv4/IPv6 Address Binding", 93 => "S46 Port Parameters", 94 => "S46 MAP-E Container", 95 => "S46 MAP-T Container", 96 => "S46 Lightweight 4over6 Container", 97 => "4RD", 98 => "4RD Mapping Rule", 99 => "4RD Non-Mapping Rule", 100 => "Leasequery Base Time", 101 => "Leasequery Start Time", 102 => "Leasequery End Time", 103 => "Captive Portal", 104 => "Manufacturer Usage Description Parameters", 105 => "Access Network Identifier Access Technology Type",
        111 => "S46 Priority", 112 => "Manufacturer Usage Description", 113 => "IPv6 Prefix64", 135 => "Relay Source Port", 136 => "Zerotouch Redirect", 137 => "IPv6 Address ANDSF", 138 => "Identity Association for Link-Layer Addresses", 139 => "Link-Layer Address", 140 => "Quad", 143 => "IPv6 Address ANDSF", 144 => "Discovery of Network DNS Resolvers", 145 => "Registered Domain", 146 => "Forward Distribution Manager", 147 => "Reverse Distribution Manager", 148 => "Address Registration Enable", _ => return None,
    })
}
/// Bulk leasequery over TCP (RFC 5460): 2-byte length, then the message.
struct Bulk;
impl Decoder for Bulk { fn frame(&mut self, d: &[u8], _: &mut FrameCx) -> Frame { match d { [a, b, ..] => { let n = 2 + u16::from_be_bytes([*a, *b]) as usize; if n < 6 { Frame::Reject } else if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) } } _ => Frame::Need(2) } } }
fn bulk<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&BULK, b, b.len());
    cx.be(&BL_S, b, 0, 2)?; let t = cx.be(&BL_T, b, 2, 1)?; cx.be(&BL_R, b, 3, 1)?; let x = cx.be(&BL_X, b, 4, 2)?;
    info!(cx, "{}, Transaction ID: {x}", MT.lookup(t).unwrap_or("Unknown"));
    let mut o = 6; while o < b.len() { o += option(cx, b, o, t, 0)?; }
    Ok(())
}
fn dhcpv6<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&DHCPV6, b, b.len()); cx.info.clear(); message(cx, b, 0) }
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) -> R {
    if depth > 16 { return Err(Short); }
    let t = b.u8(0)? as u64;
    info_add!(cx, "{}", MT.lookup(t).map_or_else(|| format!("Message Type {t}"), String::from));
    cx.be(&MT, b, 0, 1)?;
    let mut o = 4;
    if matches!(t, 12 | 13) {
        cx.be(&HOPC, b, 1, 1)?; let l = cx.ip6(&LINK, b, 2)?; cx.ip6(&PEER, b, 18)?; o = 34;
        info_add!(cx, " L: {}", std::net::Ipv6Addr::from(l));
    } else if matches!(t, 20 | 21) { cx.be(&XID, b, 1, 3)?; cx.protocol = "DHCPv4o6"; }
    else { let x = cx.be(&XID, b, 1, 3)?; info_add!(cx, " XID: 0x{x:06x}"); }
    while o < b.len() { o += option(cx, b, o, t, depth)?; }
    Ok(())
}
/// Bytes of a non-Ethernet link-layer address are shown without separators.
fn lladdr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: usize, h: u64, f: &'static Field, e: &'static Field) -> R {
    if l == 0 { return Ok(()); }
    let d = b.bytes(o, l)?; let eth = matches!(h, 1 | 6) && l == 6;
    let s = if eth { mac_str(d) } else { hexstr(d).to_string() }; cx.add_str(f, b, o, l, &s);
    if eth { cx.mac(e, b, o)?; }
    Ok(())
}
fn names<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>) -> R { let mut o = 0; while o < b.len() { let (s, e) = labels(b.d, o)?; cx.add_str(f, b, o, e - o, &(s + ".")); o = e; } Ok(()) }
fn addrs<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>) -> R { for (i, o) in (0..b.len()).step_by(16).enumerate() { let a = std::net::Ipv6Addr::from(cx.ip6(f, b, o)?); if matches!(b.len(), 16..) && cx.full() && f.name.contains("dns") { let k = cx.nodes.len() - 1; label!(cx, k, " {} DNS server address: {a}", i + 1); } } Ok(()) }
fn option<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, msg: u64, depth: u8) -> R<usize> {
    if cx.depth > 50 { return Err(Short); }
    let (t, l) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
    let nm = opt(t).unwrap_or("Unknown");
    let k = cx.add(&OSTR, b, o, 4 + l, Value::S(nm)); label!(cx, k, "{nm}");
    cx.open();
    cx.be(&OT, b, o, 2)?; cx.be(&OL, b, o + 2, 2)?;
    b.bytes(o + 4, l)?;
    let s = b.sub(o + 4, l);
    // A bad option must not hide the ones after it.
    let d = cx.depth;
    if body(cx, s, t, msg, depth).is_err() { cx.depth = d; cx.expert(Sev::Error, "Protocol", "Option length is not valid"); }
    cx.close();
    Ok(4 + l)
}
fn body<'a>(cx: &mut Cx<'a>, s: Buf<'a>, t: u64, msg: u64, depth: u8) -> R {
    let l = s.len();
    // Fixed part, then nested options.
    let mut nest = None;
    match t {
        1 | 2 | 53 if l >= 2 => {
            cx.bytes(&DUID, s, 0, l)?; if t == 1 { info_add!(cx, " CID: {}", hexstr(s.d)); }
            match cx.be(&DT, s, 0, 2)? {
                1 => { let h = cx.be(&LLT_H, s, 2, 2)?; let tm = s.be32(4)?; cx.add(&LLT_T, s, 4, 4, Value::T((tm as i64 + 946_684_800) * 1_000_000_000)); lladdr(cx, s, 8, l - 8, h, &LLT_A, &LLT_E)?; }
                2 => { cx.be(&EN_E, s, 2, 4)?; if l > 6 { cx.bytes(&EN_I, s, 6, l - 6)?; } }
                3 => { let h = cx.be(&LL_H, s, 2, 2)?; lladdr(cx, s, 4, l.saturating_sub(4), h, &LL_A, &LL_E)?; }
                4 if l == 18 => { cx.bytes(&UUID, s, 2, 16)?; }
                _ => {}
            }
        }
        3 | 25 | 138 => { cx.bytes(&IAID, s, 0, 4)?; cx.be(&T1, s, 4, 4)?; cx.be(&T2, s, 8, 4)?; nest = Some(12); }
        4 => { cx.bytes(&IATA, s, 0, 4)?; nest = Some(4); }
        5 => { let a = cx.ip6(&IA_IP, s, 0)?; info_add!(cx, " IAA: {}", std::net::Ipv6Addr::from(a)); for (o, f) in [(16, &IA_P), (20, &IA_V)] { let v = cx.be(f, s, o, 4)?; if v == 0xffff_ffff && cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{}: infinity", f.label); } } nest = Some(24); }
        6 | 43 => for i in (0..l).step_by(2) { cx.be(&ORO, s, i, 2)?; },
        7 => { cx.be(&PREF, s, 0, 1)?; }
        8 => { let v = s.be16(0)? as u64 * 10; let k = cx.add(&ELAPSED, s, 0, 2, Value::U(v)); label!(cx, k, "Elapsed time: {v}ms"); }
        9 => { cx.add_layer(s); if cx.wants_info() { cx.info.push(' '); } message(cx, s, depth + 1)?; cx.close(); }
        11 => { cx.be(&AU_P, s, 0, 1)?; cx.be(&AU_A, s, 1, 1)?; cx.be(&AU_R, s, 2, 1)?; cx.bytes(&AU_D, s, 3, 8)?; if l > 11 && s.d[0] != 3 { cx.bytes(&AU_I, s, 11, l - 11)?; } }
        12 => { cx.ip6(&UNI, s, 0)?; }
        13 => { cx.be(&ST_C, s, 0, 2)?; if l > 2 { cx.str(&ST_M, s, 2, l - 2)?; } }
        15 => { let mut i = 0; while i < l { let n = s.be16(i)? as usize; text!(cx, s, i, 2 + n, "User Class suboption"); cx.open(); cx.be(&UC_L, s, i, 2)?; cx.bytes(&UC_D, s, i + 2, n)?; cx.close(); i += 2 + n; } }
        16 => { cx.be(&VC_E, s, 0, 4)?; let mut i = 4; while i < l { let n = s.be16(i)? as usize; cx.str(&VC_D, s, i + 2, n)?; i += 2 + n; } }
        17 => { cx.be(&VO_E, s, 0, 4)?; let mut i = 4; while i < l { let n = s.be16(i + 2)? as usize; cx.add(&VO_O, s, i, 4 + n, Value::None); cx.open(); cx.be(&VO_C, s, i, 2)?; cx.be(&VO_L, s, i + 2, 2)?; cx.bytes(&VO_D, s, i + 4, n)?; cx.close(); i += 4 + n; } }
        18 => if l > 0 { cx.bytes(&IFID, s, 0, l)?; },
        19 => { cx.be(&RECO, s, 0, 1)?; }
        21 => names(cx, &SIP_D, s)?, 24 => names(cx, &SEARCH, s)?, 29 => names(cx, &NISD, s)?, 30 => names(cx, &NISPD, s)?, 33 => names(cx, &BC_D, s)?, 64 => names(cx, &AFTR, s)?,
        22 => addrs(cx, &SIP_A, s)?, 23 => addrs(cx, &DNS, s)?, 27 => addrs(cx, &NIS, s)?, 28 => addrs(cx, &NISP, s)?, 31 => addrs(cx, &SNTP, s)?, 34 => addrs(cx, &BC_A, s)?, 40 => addrs(cx, &PANA, s)?, 52 => addrs(cx, &CAPW, s)?, 88 => addrs(cx, &D4O6, s)?,
        26 => { cx.be(&PD_P, s, 0, 4)?; cx.be(&PD_V, s, 4, 4)?; cx.be(&PD_L, s, 8, 1)?; cx.ip6(&PD_A, s, 9)?; nest = Some(25); }
        32 => { cx.be(&LIFE, s, 0, 4)?; }
        37 => { cx.be(&RID_E, s, 0, 4)?; if l > 4 { cx.bytes(&RID_D, s, 4, l - 4)?; } }
        38 => { cx.str(&SUBID, s, 0, l)?; }
        39 if !(matches!(msg, 1 | 2 | 3 | 5 | 6 | 7)) => cx.expert(Sev::Error, "Protocol", "This message type is not permitted to use OPTION_CLIENT_FQDN"),
        39 => {
            cx.be(&FQ_F, s, 0, 1)?; cx.open();
            if matches!(msg, 1 | 3 | 5 | 6) { cx.flags(s, 0, 1, &[(&FC_N, 4), (&FC_S, 1)])?; } else { cx.flags(s, 0, 1, &[(&FS_N, 4), (&FS_O, 2), (&FS_S, 1)])?; }
            cx.close();
            if l > 1 { let (n, _) = labels(s.d, 1)?; cx.add_str(&FQ_N, s, 1, l - 1, &if s.d[l - 1] == 0 { n + "." } else { n }); }
        }
        41 => { cx.str(&TZP, s, 0, l)?; } 42 => { cx.str(&TZD, s, 0, l)?; } 59 => { cx.str(&BF_U, s, 0, l)?; } 103 => { cx.str(&CAPP, s, 0, l)?; } 112 => { cx.str(&MUD, s, 0, l)?; }
        45 | 66 | 94 | 95 | 96 => nest = Some(0),
        56 => { let mut i = 0; while i < l { let (c, n) = (s.be16(i)? as u64, s.be16(i + 2)? as usize); text!(cx, s, i, 4 + n, "{}", NTP_T.lookup(c).unwrap_or("NTP Server suboption")); cx.open(); cx.be(&NTP_T, s, i, 2)?; cx.be(&NTP_L, s, i + 2, 2)?; match c { 1 => { cx.ip6(&NTP_A, s, i + 4)?; } 2 => { cx.ip6(&NTP_M, s, i + 4)?; } 3 => names(cx, &NTP_F, s.sub(i + 4, n))?, _ => {} } cx.close(); i += 4 + n; } }
        60 => { let mut i = 0; while i < l { let n = cx.be(&BF_L, s, i, 2)? as usize; cx.str(&BF_D, s, i + 2, n)?; i += 2 + n; } }
        61 => for i in (0..l).step_by(2) { cx.be(&ARCHT, s, i, 2)?; },
        62 => { cx.be(&NII_T, s, 0, 1)?; cx.be(&NII_A, s, 1, 1)?; cx.be(&NII_I, s, 2, 1)?; }
        67 => { cx.be(&PDX_L, s, 0, 1)?; if l > 1 { let n = (l - 1).min(8); cx.be(&PDX_S, s, 1, n)?; } }
        79 => { let h = cx.be(&CLL_H, s, 0, 2)?; lladdr(cx, s, 2, l - 2, h, &CLL_A, &CLL_E)?; }
        44 => { cx.be(&LQ_Q, s, 0, 1)?; cx.ip6(&LQ_L, s, 1)?; nest = Some(17); }
        48 => addrs(cx, &LQ_C, s)?,
        139 => {
            let h = cx.be(&LA_T, s, 0, 2)?; let n = cx.be(&LA_L, s, 2, 2)? as usize;
            lladdr(cx, s, 4, n, h, &LA_A, &LA_E)?;
            let d = s.bytes(4, n)?; if n == 6 && h == 1 { info_add!(cx, " LLA: {}", mac_str(d)); }
            cx.be(&LA_X, s, 4 + n, 4)?; cx.be(&LA_V, s, 8 + n, 4)?; nest = Some(12 + n);
        }
        135 => { cx.be(&RPORT, s, 0, 2)?; }
        87 => { let q = if msg == 20 { "4o6 Query " } else { "4o6 Response " }; cx.call_named("dhcp", s); cx.protocol = "DHCPv4o6"; if cx.wants_info() { let t = std::mem::take(&mut cx.info); info!(cx, "{q}{t}"); } }
        14 | 20 => {}
        _ => if l > 0 { cx.bytes(&OD, s, 0, l)?; },
    }
    if let Some(mut i) = nest { while i < l { i += option(cx, s, i, msg, depth)?; } }
    Ok(())
}
impl<'a> Cx<'a> {
    /// Opens a relayed DHCPv6 message as a nested layer.
    fn add_layer(&mut self, b: Buf<'a>) { self.add(&DHCPV6, b, 0, b.len(), Value::None); self.open(); }
}
