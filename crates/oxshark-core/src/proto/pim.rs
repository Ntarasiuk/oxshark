//! PIM (RFC 7761, 5015, 8364) and EIGRP (RFC 7868).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    PIM_SOURCE_JA_FLAGS_F = boolean("pim.source_ja.flags.f", "Forward").flag("Set", "Not set");
    PIM_SOURCE_JA_FLAGS_E = boolean("pim.source_ja.flags.e", "End of Attributes").flag("Set", "Not set");
    PIM_SOURCE_JA_FLAGS_ATTR_TYPE = uint("pim.source_ja.flags.attr_type", "Attribute Type").vals(&[(0, "RPF Vector TLV"), (1, "MVPN Join Attribute"), (2, "MT-ID Join Attribute"), (3, "Pop-Count"), (4, "Explicit RPF Vector"), (5, "Transport Attribute"), (6, "Receiver RLOC Attribute")]);
    PIM_GROUP_ADDR_FLAGS_B = boolean("pim.group_addr.flags.b", "Bidirectional PIM").flag("Set", "Not set");
    PIM_GROUP_ADDR_FLAGS_RESERVED = hex("pim.group_addr.flags.reserved", "Reserved", 2);
    PIM_GROUP_ADDR_FLAGS_Z = boolean("pim.group_addr.flags.z", "Admin Scope Zone").flag("Set", "Not set");
    PIM_SOURCE_ADDR_FLAGS_RESERVED = hex("pim.source_addr.flags.reserved", "Reserved", 2);
    PIM_SOURCE_ADDR_FLAGS_S = boolean("pim.source_addr.flags.s", "Sparse").flag("Set", "Not set");
    PIM_SOURCE_ADDR_FLAGS_W = boolean("pim.source_addr.flags.w", "WildCard").flag("Set", "Not set");
    PIM_SOURCE_ADDR_FLAGS_R = boolean("pim.source_addr.flags.r", "Rendezvous Point Tree").flag("Set", "Not set");
    PIM_VERSION = uint("pim.version", "Version");
    PIM_TYPE = uint("pim.type", "Type").vals(&[(0, "Hello"), (1, "Register"), (2, "Register-stop"), (3, "Join/Prune"), (4, "Bootstrap"), (5, "Assert"), (6, "Graft"), (7, "Graft-Ack"), (8, "Candidate-RP-Advertisement"), (9, "State-Refresh"), (10, "DF election"), (11, "ECMP redirect"), (12, "PIM Flooding Mechanism"), (13, "Packed Messages")]);
    PIM_DF_ELECT_SUBTYPE = uint("pim.df_elect.subtype", "DF Subtype").vals(&[(1, "Offer"), (2, "Winner"), (3, "Backoff"), (4, "Pass")]);
    PIM_DF_ELECT_RSVD = uint("pim.df_elect.rsvd", "DF reserved");
    PIM_PFMNOFORWARDBIT = boolean("pim.pfmnoforwardbit", "Pfm no forward bit").flag("True", "False");
    PIM_SUBTYPE_TYPE13 = uint("pim.subtype_type13", "Subtype").vals(&[(0, "Packed Null-Register"), (1, "Packed Register-Stop")]);
    PIM_FLAG_BITS_TYPE13 = uint("pim.flag_bits_type13", "Flag Bits");
    PIM_T = boolean("pim.t", "T").flag("True", "False");
    PIM_PROPAGATION_DELAY = uint("pim.propagation_delay", "Propagation Delay");
    PIM_REGISTER_FLAG_BORDER = boolean("pim.register_flag.border", "Border").flag("Yes", "No");
    PIM_REGISTER_FLAG_NULL_REGISTER = boolean("pim.register_flag.null_register", "Null-Register").flag("Yes", "No");
    PIM_RPT = boolean("pim.rpt", "RP Tree").flag("True", "False");
    PIM_METRIC_PREF = uint("pim.metric_pref", "Metric Preference");
    PIM_PRUNE_INDICATOR = boolean("pim.prune_indicator", "Prune indicator").flag("Set", "Not set");
    PIM_PRUNE_NOW = boolean("pim.prune_now", "Prune now").flag("Set", "Not set");
    PIM_ASSERT_OVERRIDE = boolean("pim.assert_override", "Assert override").flag("Set", "Not set");
    PIM_TRANSITIVETYPE = boolean("pim.transitivetype", "Transitive Type").flag("True", "False");
    PIM_OPTIONTYPE = uint("pim.optiontype", "Type");
    EIGRP_FLAGS_INIT = boolean("eigrp.flags.init", "Init").flag("Set", "Not set");
    EIGRP_FLAGS_CONDRECV = boolean("eigrp.flags.condrecv", "Conditional Receive").flag("Set", "Not set");
    EIGRP_FLAGS_RESTART = boolean("eigrp.flags.restart", "Restart").flag("Set", "Not set");
    EIGRP_FLAGS_EOT = boolean("eigrp.flags.eot", "End Of Table").flag("Set", "Not set");
    EIGRP_METRIC_FLAGS_SRCWD = boolean("eigrp.metric.flags.srcwd", "Source Withdraw").flag("True", "False");
    EIGRP_METRIC_FLAGS_CD = boolean("eigrp.metric.flags.cd", "Candidate Default").flag("True", "False");
    EIGRP_METRIC_FLAGS_ACTIVE = boolean("eigrp.metric.flags.active", "Route is Active").flag("True", "False");
    EIGRP_METRIC_FLAGS_REPL = boolean("eigrp.metric.flags.repl", "Route is Replicated").flag("True", "False");
    EIGRP_OPAQUE_FLAG_EXT = boolean("eigrp.opaque.flag.ext", "Route is External").flag("True", "False");
    EIGRP_OPAQUE_FLAG_CD = boolean("eigrp.opaque.flag.cd", "Route is Candidate Default").flag("True", "False");
    EIGRP_STUB_OPTIONS_CONNECTED = boolean("eigrp.stub_options.connected", "Connected").flag("Set", "Not set");
    EIGRP_STUB_OPTIONS_STATIC = boolean("eigrp.stub_options.static", "Static").flag("Set", "Not set");
    EIGRP_STUB_OPTIONS_SUMMARY = boolean("eigrp.stub_options.summary", "Summary").flag("Set", "Not set");
    EIGRP_STUB_OPTIONS_REDIST = boolean("eigrp.stub_options.redist", "Redistributed").flag("Set", "Not set");
    EIGRP_STUB_OPTIONS_LEAKMAP = boolean("eigrp.stub_options.leakmap", "Leak-Map").flag("Set", "Not set");
    EIGRP_STUB_OPTIONS_RECVONLY = boolean("eigrp.stub_options.recvonly", "Receive-Only").flag("Set", "Not set");
    PIM_ADDR_ADDRESS_FAMILY = uint("pim.addr_address_family", "Address Family").vals(&[(0, "Reserved"), (1, "IPv4"), (2, "IPv6")]);
    PIM_ADDR_ENCODING_TYPE = uint("pim.addr_encoding_type", "Encoding Type").vals(&[(0, "Native"), (1, "Native with Join Attribute")]);
    PIM_SOURCE_JA_FLAGS = hex("pim.source_ja.flags", "Flags", 2);
    PIM_SOURCE_JA_LENGTH = uint("pim.source_ja.length", "Length");
    PIM_ATTRIBUTE_TRANSPORT_MODE = uint("pim.attribute_transport_mode", "Attribute Transport Mode");
    PIM_GROUP_ADDR_FLAGS = hex("pim.group_addr.flags", "Flags", 2);
    PIM_MASK_LEN = uint("pim.mask_len", "Masklen");
    PIM_SOURCE_ADDR_FLAGS = hex("pim.source_addr.flags", "Flags", 2);
    PIM_RES_BYTES = bytes("pim.res_bytes", "Reserved byte(s)");
    PIM_OPTIONLENGTH = uint("pim.optionlength", "Length");
    PIM_HOLDTIME = uint("pim.holdtime", "Holdtime");
    PIM_OVERRIDE_INTERVAL = uint("pim.override_interval", "Override Interval");
    PIM_DR_PRIORITY = uint("pim.dr_priority", "DR Priority");
    PIM_GENERATION_ID = uint("pim.generation_id", "Generation ID");
    PIM_STATE_REFRESH_VERSION = uint("pim.state_refresh_version", "Version");
    PIM_STATE_REFRESH_INTERVAL = uint("pim.state_refresh_interval", "Interval");
    PIM_STATE_REFRESH_RESERVED = uint("pim.state_refresh_reserved", "Reserved");
    PIM_REGISTER_FLAG = hex("pim.register_flag", "Flags", 8);
    PIM_DUMMY_HEADER = none("pim.dummy_header", "Dummy Header");
    PIM_NUMGROUPS = uint("pim.numgroups", "Num Groups");
    PIM_NUMJOINS = uint("pim.numjoins", "Num Joins");
    PIM_NUMPRUNES = uint("pim.numprunes", "Num Prunes");
    PIM_FRAGMENT_TAG = hex("pim.fragment_tag", "Fragment tag", 4);
    PIM_HASH_MASK_LEN = uint("pim.hash_mask_len", "Hash mask len");
    PIM_BSR_PRIORITY = uint("pim.bsr_priority", "BSR priority");
    PIM_RP_COUNT = uint("pim.rp_count", "RP count");
    PIM_FRP_COUNT = uint("pim.frp_count", "FRP count");
    PIM_PRIORITY = uint("pim.priority", "Priority");
    PIM_METRIC = uint("pim.metric", "Metric");
    PIM_PREFIX_COUNT = uint("pim.prefix_count", "Prefix-count");
    PIM_TTL = uint("pim.ttl", "TTL");
    PIM_INTERVAL = uint("pim.interval", "Interval");
    PIM_BIDIR_WIN_METRIC_PREF = uint("pim.bidir_win_metric_pref", "Winner Metric Preference");
    PIM_BIDIR_WIN_METRIC = uint("pim.bidir_win_metric", "Winner Metric");
    PIM_BIDIR_OFF_METRIC_PREF = uint("pim.bidir_off_metric_pref", "Offering Metric Preference");
    PIM_BIDIR_OFF_METRIC = uint("pim.bidir_off_metric", "Offering Metric");
    PIM_BIDIR_OFFERING_INTERVAL = uint("pim.bidir_offering_interval", "Offering interval (ms)");
    PIM_SRCCOUNT = uint("pim.srccount", "Source Count");
    PIM_SRCHOLDTIME = uint("pim.srcholdtime", "Source Holdtime");
    EIGRP_VERSION = uint("eigrp.version", "Version");
    EIGRP_OPCODE = uint("eigrp.opcode", "Opcode").vals(&[(1, "Update"), (2, "Request"), (3, "Query"), (4, "Reply"), (5, "Hello"), (6, "IPX SAP"), (7, "Route Probe"), (8, "Hello (Ack)"), (9, "Stub-Info"), (10, "SIA-Query"), (11, "SIA-Reply")]);
    EIGRP_FLAGS = hex("eigrp.flags", "Flags", 8);
    EIGRP_SEQ = uint("eigrp.seq", "Sequence");
    EIGRP_ACK = uint("eigrp.ack", "Acknowledge");
    EIGRP_VRID = uint("eigrp.vrid", "Virtual Router ID").vals(&[(0, "(Address-Family)"), (1, "(Multi-Cast)"), (0x8000, "(Service-Family)")]);
    EIGRP_AS = uint("eigrp.as", "Autonomous System");
    EIGRP_TLV_TYPE = hex("eigrp.tlv_type", "Type", 4).vals(&[(1, "Parameters"), (2, "Authentication"), (3, "Sequence"), (4, "Software Version"), (5, "Next multicast sequence"), (6, "Peer Stub Information"), (7, "Peer Termination"), (8, "Peer Topology ID List"), (0x102, "Internal Route(IPv4)"), (0x103, "External Route(IPv4)"), (0x104, "Ext-Community(IPv4)"), (0x202, "Internal Route(ATALK)"), (0x203, "External Route(ATALK)"), (0x204, "Cable Configuration"), (0x302, "Internal Route(IPX)"), (0x303, "External Route(IPX)"), (0x402, "Internal Route(IPv6)"), (0x403, "External Route(IPv6)"), (0x404, "Ext-Community(IPv6)"), (0xf1, "Peer Topology ID List"), (0xf2, "Internal Route(MTR)"), (0xf3, "External Route(MTR)"), (0xf5, "Peer Topology ID List"), (0x602, "Internal Route"), (0x603, "External Route")]);
    EIGRP_TLV_LEN = uint("eigrp.tlv.len", "Length");
    EIGRP_OLD_METRIC_DELAY = uint("eigrp.old_metric.delay", "Scaled Delay");
    EIGRP_OLD_METRIC_BW = uint("eigrp.old_metric.bw", "Scaled BW");
    EIGRP_OLD_METRIC_MTU = uint("eigrp.old_metric.mtu", "MTU");
    EIGRP_OLD_METRIC_HOPCOUNT = uint("eigrp.old_metric.hopcount", "Hop Count");
    EIGRP_OLD_METRIC_REL = uint("eigrp.old_metric.rel", "Reliability");
    EIGRP_OLD_METRIC_LOAD = uint("eigrp.old_metric.load", "Load");
    EIGRP_OLD_METRIC_INTAG = uint("eigrp.old_metric.intag", "Route Tag");
    EIGRP_EXTDATA_ORIGRID = ipv4("eigrp.extdata.origrid", "Originating RouterID");
    EIGRP_EXTDATA_AS = uint("eigrp.extdata.as", "Originating A.S.");
    EIGRP_EXTDATA_TAG = uint("eigrp.extdata.tag", "Administrative Tag");
    EIGRP_EXTDATA_METRIC = uint("eigrp.extdata.metric", "External Metric");
    EIGRP_EXTDATA_RESERVED = uint("eigrp.extdata.reserved", "Reserved");
    EIGRP_EXTDATA_PROTO = uint("eigrp.extdata.proto", "External Protocol ID").vals(&[(1, "IGRP"), (2, "EIGRP"), (3, "Static Route"), (4, "RIP"), (5, "HELLO"), (6, "OSPF"), (7, "IS-IS"), (8, "EGP"), (9, "BGP"), (10, "IDRP"), (11, "Connected Route")]);
    EIGRP_IPV6_PREFIXLEN = uint("eigrp.ipv6.prefixlen", "Prefix Length");
    EIGRP_IPV4_PREFIXLEN = uint("eigrp.ipv4.prefixlen", "Prefix Length");
    EIGRP_PAR_K1 = uint("eigrp.par.k1", "K1");
    EIGRP_PAR_K2 = uint("eigrp.par.k2", "K2");
    EIGRP_PAR_K3 = uint("eigrp.par.k3", "K3");
    EIGRP_PAR_K4 = uint("eigrp.par.k4", "K4");
    EIGRP_PAR_K5 = uint("eigrp.par.k5", "K5");
    EIGRP_PAR_K6 = uint("eigrp.par.k6", "K6");
    EIGRP_PAR_HOLDTIME = uint("eigrp.par.holdtime", "Hold Time");
    EIGRP_AUTH_TYPE = uint("eigrp.auth.type", "Type").vals(&[(2, "MD5"), (3, "SHA256")]);
    EIGRP_AUTH_LENGTH = uint("eigrp.auth.length", "Length");
    EIGRP_AUTH_KEYID = uint("eigrp.auth.keyid", "Key ID");
    EIGRP_AUTH_KEYSEQ = uint("eigrp.auth.keyseq", "Key Sequence");
    EIGRP_NULLPAD = bytes("eigrp.nullpad", "Nullpad");
    EIGRP_SEQ_ADDRLEN = uint("eigrp.seq.addrlen", "Address length");
    EIGRP_NEXT_MCAST_SEQ = uint("eigrp.next_mcast_seq", "Multicast Sequence");
    EIGRP_STUB_OPTIONS = hex("eigrp.stub_options", "Stub Options", 4);
    EIGRP_TIDLIST_FLAGS = hex("eigrp.tidlist.flags", "TID List Flags", 4);
    EIGRP_TIDLIST_LEN = uint("eigrp.tidlist.len", "TID List Size");
    EIGRP_IPV6_NEXTHOP = ipv6("eigrp.ipv6.nexthop", "NextHop");
    EIGRP_IPV4_NEXTHOP = ipv4("eigrp.ipv4.nexthop", "NextHop");
    EIGRP_TID = uint("eigrp.tid", "Topology");
    EIGRP_AFI = uint("eigrp.afi", "AFI").vals(&[(0, "Reserved"), (1, "IPv4"), (2, "IPv6"), (11, "IPX"), (12, "Appletalk"), (0x4000, "EIGRP Common Service Family"), (0x4001, "EIGRP IPv4 Service Family"), (0x4002, "EIGRP IPv6 Service Family")]);
    EIGRP_ROUTERID = ipv4("eigrp.routerid", "RouterID");
    EIGRP_METRIC_OFFSET = uint("eigrp.metric.offset", "Offset");
    EIGRP_METRIC_PRIORITY = uint("eigrp.metric.priority", "Priority");
    EIGRP_METRIC_RELIABILITY = uint("eigrp.metric.reliability", "Reliability");
    EIGRP_METRIC_LOAD = uint("eigrp.metric.load", "Load");
    EIGRP_METRIC_MTU = uint("eigrp.metric.mtu", "MTU");
    EIGRP_METRIC_HOPCOUNT = uint("eigrp.metric.hopcount", "Hop Count");
    EIGRP_METRIC_DELAY = uint("eigrp.metric.delay", "Delay");
    EIGRP_METRIC_BANDWIDTH = uint("eigrp.metric.bandwidth", "Bandwidth");
    EIGRP_METRIC_RESERVED = hex("eigrp.metric.reserved", "Reserved", 4);
    EIGRP_ATTR_OPCODE = uint("eigrp.attr.opcode", "Opcode").vals(&[(0, "No-Op"), (1, "Scaled Metric"), (2, "Administrator Tag"), (3, "Community"), (4, "Jitter"), (5, "Quiescent Energy"), (6, "Energy"), (7, "AddPath")]);
    EIGRP_ATTR_OFFSET = uint("eigrp.attr.offset", "Offset");
    EIGRP_ATTR_SCALED = uint("eigrp.attr.scaled", "Legacy Metric");
    EIGRP_ATTR_TAG = uint("eigrp.attr.tag", "Tag");
    EIGRP_ATTR_JITTER = uint("eigrp.attr.jitter", "Jitter");
    EIGRP_ATTR_QENERGY = uint("eigrp.attr.qenergy", "Q-Energy");
    EIGRP_ATTR_ENERGY = uint("eigrp.attr.energy", "Energy");
    EIGRP_SAF_SERVICE = uint("eigrp.saf.service", "Service");
    EIGRP_SAF_SUBSERVICE = uint("eigrp.saf.subservice", "Sub-Service");
    EIGRP_SAF_GUID = string("eigrp.saf.guid", "GUID");
    EIGRP_EXTCOMM_FLAG = hex("eigrp.extcomm.flag", "FLAG", 4);
    EIGRP_EXTCOMM_TAG = uint("eigrp.extcomm.tag", "TAG");
    EIGRP_EXTCOMM_AS = uint("eigrp.extcomm.as", "AS");
    EIGRP_EXTCOMM_SDLY = uint("eigrp.extcomm.sdly", "SDLY");
    EIGRP_EXTCOMM_REL = uint("eigrp.extcomm.rel", "RID");
    EIGRP_EXTCOMM_HOP = uint("eigrp.extcomm.hop", "AS");
    EIGRP_EXTCOMM_SBW = uint("eigrp.extcomm.sbw", "SDLY");
    EIGRP_EXTCOMM_LOAD = uint("eigrp.extcomm.load", "LOAD");
    EIGRP_EXTCOMM_MTU = uint("eigrp.extcomm.mtu", "MTU");
    EIGRP_EXTCOMM_XAS = hex("eigrp.extcomm.xas", "xAS", 4);
    EIGRP_EXTCOMM_XRID = uint("eigrp.extcomm.xrid", "xRID");
    EIGRP_EXTCOMM_XPROTO = hex("eigrp.extcomm.xproto", "xProto", 4);
    EIGRP_EXTCOMM_XMETRIC = uint("eigrp.extcomm.xmetric", "xMETRIC");
    PIM = proto("pim", "Protocol Independent Multicast", "PIMv2");
    EIGRP = proto("eigrp", "Enhanced Interior Gateway Routing Protocol", "EIGRP");
    PIM_UNICAST = ipv4("pim.unicast", "Unicast");
    PIM_UNICAST_IPV6 = ipv6("pim.unicast_ipv6", "Unicast");
    PIM_SOURCE_JA = none("pim.source_ja", "Join Attribute");
    PIM_RLOC = ipv4("pim.rloc", "RLOC");
    PIM_RLOC_IPV6 = ipv6("pim.rloc_ipv6", "RLOC");
    PIM_SOURCE_JA_VALUE = bytes("pim.source_ja.value", "Value");
    PIM_GROUP = ipv4("pim.group", "Group");
    PIM_GROUP_IP6 = ipv6("pim.group_ip6", "Group");
    PIM_SOURCE = ipv4("pim.source", "Source");
    PIM_SOURCE_IP6 = ipv6("pim.source_ip6", "Source");
    PIM_CKSUM = hex("pim.cksum", "Checksum", 4);
    PIM_CKSUM_STATUS = uint("pim.cksum.status", "Checksum Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    PIM_OPTION = none("pim.option", "PIM Options");
    PIM_ADDRESS_LIST = ipv4("pim.address_list", "Address");
    PIM_ADDRESS_LIST_IP6 = ipv6("pim.address_list_ip6", "Address");
    PIM_OPTIONVALUE = bytes("pim.optionvalue", "Unknown");
    PIM_IP_VERSION = uint("pim.ip_version", "IP Version").vals(&[(0, "Dummy Header"), (4, "IPv4"), (6, "IPv6")]);
    PIM_UPSTREAM_NEIGHBOR = ipv4("pim.upstream_neighbor", "Upstream-neighbor");
    PIM_UPSTREAM_NEIGHBOR_IP6 = ipv6("pim.upstream_neighbor_ip6", "Upstream-neighbor");
    PIM_JOIN_IP = ipv4("pim.join_ip", "IP address");
    PIM_JOIN_IP6 = ipv6("pim.join_ip6", "IP address");
    PIM_PRUNE_IP = ipv4("pim.prune_ip", "IP address");
    PIM_PRUNE_IP6 = ipv6("pim.prune_ip6", "IP address");
    PIM_BSR = ipv4("pim.bsr", "BSR");
    PIM_BSR_IP6 = ipv6("pim.bsr_ip6", "BSR");
    PIM_RP = ipv4("pim.rp", "RP");
    PIM_RP_IP6 = ipv6("pim.rp_ip6", "RP");
    PIM_ORIGINATOR = ipv4("pim.originator", "Originator");
    PIM_ORIGINATOR_IP6 = ipv6("pim.originator_ip6", "Originator");
    PIM_BIDIR_WINNER_IP4 = ipv4("pim.bidir_winner_ip4", "New Winner IP");
    PIM_BIDIR_WINNER_IP6 = ipv6("pim.bidir_winner_ip6", "New Winner IP");
    PIM_BIDIR_OFFERING_IP4 = ipv4("pim.bidir_offering_ip4", "Offering IP");
    PIM_BIDIR_OFFERING_IP6 = ipv6("pim.bidir_offering_ip6", "Offering IP");
    EIGRP_CHECKSUM = hex("eigrp.checksum", "Checksum", 4);
    EIGRP_CHECKSUM_STATUS = uint("eigrp.checksum.status", "Checksum Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    EIGRP_IPV6_DESTINATION = ipv6("eigrp.ipv6.destination", "Destination");
    EIGRP_IPV4_DESTINATION = ipv4("eigrp.ipv4.destination", "Destination");
    EIGRP_AUTH_DIGEST = bytes("eigrp.auth.digest", "Digest");
    EIGRP_SEQ_IPV4ADDR = ipv4("eigrp.seq.ipv4addr", "IP Address");
    EIGRP_SEQ_IPV6ADDR = ipv6("eigrp.seq.ipv6addr", "IPv6 Address");
    EIGRP_IPX_ADDRESS = bytes("eigrp.ipx_address", "IPX Address");
    EIGRP_RELEASE_VERSION = uint("eigrp.release_version", "EIGRP Release");
    EIGRP_TLV_VERSION = uint("eigrp.tlv_version", "EIGRP TLV version");
    EIGRP_TIDLIST = uint("eigrp.tidlist", "TID List");
    EIGRP_METRIC_COMM_TYPE = uint("eigrp.metric.comm_type", "Type");
}

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&PIM, pim).on(&[On(Ip, 103)]),
    Dissector::new(&EIGRP, eigrp).on(&[On(Ip, 88)]),
] };

fn fam(cx: &mut Cx, b: Buf, o: usize) -> R<usize> {
    let (f, e) = (b.u8(o)?, b.u8(o + 1)?); let _ = e;
    match f { 1 => Ok(4), 2 => Ok(16), _ => { cx.expert(Sev::Warn, "Protocol", "Unsupported address family type"); Err(Short) } }
}
fn addr(b: Buf, o: usize, n: usize) -> R<String> { Ok(if n == 4 { v4(b.arr(o)?).to_string() } else { v6(b.arr(o)?).to_string() }) }
fn put<'a>(cx: &mut Cx<'a>, f: (&'static Field, &'static Field), b: Buf<'a>, o: usize, n: usize) -> R { if n == 4 { cx.ip4(f.0, b, o)?; } else { cx.ip6(f.1, b, o)?; } Ok(()) }
/// Encoded unicast address; returns the offset after it.
fn uni<'a>(cx: &mut Cx<'a>, f: (&'static Field, &'static Field), b: Buf<'a>, o: usize) -> R<usize> {
    let n = fam(cx, b, o)?; let mut e = o + 2 + n;
    let i = cx.nodes.len(); put(cx, f, b, o + 2, n)?;
    if cx.full() { if let Some(x) = cx.nodes.get_mut(i) { x.off = x.off.saturating_sub(2); x.len = 2 + n as u32; } }
    cx.open(); seq(cx, b, o, &[(&PIM_ADDR_ADDRESS_FAMILY, 1), (&PIM_ADDR_ENCODING_TYPE, 1)])?; put(cx, (&PIM_UNICAST, &PIM_UNICAST_IPV6), b, o + 2, n)?;
    if b.u8(o + 1)? == 1 { e = attrs(cx, b, e)?; }
    cx.close(); Ok(e)
}
fn attrs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R<usize> {
    loop {
        let (f, l) = (b.u8(o)?, b.u8(o + 1)? as usize);
        let n = cx.add(&PIM_SOURCE_JA, b, o, 2 + l, Value::None); append!(cx, n, ": {}", name(&PIM_SOURCE_JA_FLAGS_ATTR_TYPE, f as u64 & 63)); cx.open();
        seq(cx, b, o, &[(&PIM_SOURCE_JA_FLAGS, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&PIM_SOURCE_JA_FLAGS_F, 0x80), (&PIM_SOURCE_JA_FLAGS_E, 0x40), (&PIM_SOURCE_JA_FLAGS_ATTR_TYPE, 0x3f)])?; cx.close(); seq(cx, b, o + 1, &[(&PIM_SOURCE_JA_LENGTH, 1)])?;
        match f & 63 {
            5 if l == 1 => { seq(cx, b, o + 2, &[(&PIM_ATTRIBUTE_TRANSPORT_MODE, 1)])?; }
            6 if l >= 5 => { let a = b.u8(o + 2)?; seq(cx, b, o + 2, &[(&PIM_ADDR_ADDRESS_FAMILY, 1)])?; if a == 1 { cx.ip4(&PIM_RLOC, b, o + 3)?; } else if l >= 17 { cx.ip6(&PIM_RLOC_IPV6, b, o + 3)?; } }
            0 | 1 | 5 | 6 => {}
            _ => { cx.bytes(&PIM_SOURCE_JA_VALUE, b, o + 2, l)?; }
        }
        cx.close(); o += 2 + l; if f & 0x40 != 0 { return Ok(o); }
    }
}
fn grp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, i: Option<usize>) -> R<usize> {
    let n = fam(cx, b, o)?;
    if cx.full() { let a = addr(b, o + 4, n)?; match i { Some(i) => text!(cx, b, o, 4 + n, "Group {i}: {a}/{}", b.u8(o + 3)?), None => { let i = cx.nodes.len(); put(cx, (&PIM_GROUP, &PIM_GROUP_IP6), b, o + 4, n)?; append!(cx, i, "/{}", b.u8(o + 3)?); i } }; }
    cx.open(); seq(cx, b, o, &[(&PIM_ADDR_ADDRESS_FAMILY, 1), (&PIM_ADDR_ENCODING_TYPE, 1), (&PIM_GROUP_ADDR_FLAGS, 1)])?; cx.open(); cx.flags(b, o + 2, 1, &[(&PIM_GROUP_ADDR_FLAGS_B, 0x80), (&PIM_GROUP_ADDR_FLAGS_RESERVED, 0x7e), (&PIM_GROUP_ADDR_FLAGS_Z, 0x1)])?; cx.close();
    seq(cx, b, o + 3, &[(&PIM_MASK_LEN, 1)])?; put(cx, (&PIM_GROUP, &PIM_GROUP_IP6), b, o + 4, n)?;
    cx.close(); Ok(o + 4 + n)
}
fn srcs<'a>(cx: &mut Cx<'a>, f: (&'static Field, &'static Field), b: Buf<'a>, mut o: usize) -> R<usize> {
    let n = fam(cx, b, o)?; let fl = b.u8(o + 2)?;
    let i = cx.nodes.len(); put(cx, f, b, o + 4, n)?;
    if cx.full() && i < cx.nodes.len() { let s: String = [(4, 'S'), (2, 'W'), (1, 'R')].iter().filter(|x| fl & x.0 != 0).map(|x| x.1).collect(); append!(cx, i, "/{}{}", b.u8(o + 3)?, if s.is_empty() { s } else { format!(" ({s})") }); }
    cx.open(); seq(cx, b, o, &[(&PIM_ADDR_ADDRESS_FAMILY, 1), (&PIM_ADDR_ENCODING_TYPE, 1), (&PIM_SOURCE_ADDR_FLAGS, 1)])?; cx.open(); cx.flags(b, o + 2, 1, &[(&PIM_SOURCE_ADDR_FLAGS_RESERVED, 0xf8), (&PIM_SOURCE_ADDR_FLAGS_S, 0x4), (&PIM_SOURCE_ADDR_FLAGS_W, 0x2), (&PIM_SOURCE_ADDR_FLAGS_R, 0x1)])?; cx.close();
    seq(cx, b, o + 3, &[(&PIM_MASK_LEN, 1)])?; put(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, o + 4, n)?;
    let e = b.u8(o + 1)?; o += 4 + n; if e == 1 { o = attrs(cx, b, o)?; }
    cx.close(); Ok(o)
}
fn pim<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?; if t >> 4 != 2 { return Err(Short); } let ty = t & 15;
    let n = cx.layer(&PIM, b, b.len());
    let sub = b.u8(1)? >> 4;
    match ty { 13 => info!(cx, "{}", match sub { 0 => "Packed Null-Register", 1 => "Packed Register-Stop", _ => "" }), 12 => info!(cx, "Unknown"), _ => info!(cx, "{}", name(&PIM_TYPE, ty as u64)) }
    if ty == 13 && sub > 1 { info!(cx, "Unknown ({sub})"); }
    cx.flags(b, 0, 1, &[(&PIM_VERSION, 0xf0), (&PIM_TYPE, 0xf)])?;
    match ty { 10 => cx.flags(b, 1, 1, &[(&PIM_DF_ELECT_SUBTYPE, 0xf0), (&PIM_DF_ELECT_RSVD, 0xf)])?, 12 => { cx.flags(b, 1, 1, &[(&PIM_PFMNOFORWARDBIT, 0x80)])?; } 13 => cx.flags(b, 1, 1, &[(&PIM_SUBTYPE_TYPE13, 0xf0), (&PIM_FLAG_BITS_TYPE13, 0xf)])?, _ => { seq(cx, b, 1, &[(&PIM_RES_BYTES, 1)])?; } }
    let v6 = matches!(cx.src, Addr::V6(_)); let h = if ty == 1 { b.sub(0, 8) } else { b };
    let ok = if v6 { pseudo_ok(cx, 103, b) || ty == 1 && pseudo_ok(cx, 103, h) } else { super::ip::checksum(&[h.d]) == 0 || super::ip::checksum(&[b.d]) == 0 };
    cksum(cx, &PIM_CKSUM, &PIM_CKSUM_STATUS, b, 2, Some(ok))?;
    let mut o = 4; let _ = n;
    let opt = cx.add(&PIM_OPTION, b, 4, b.len().saturating_sub(4), Value::None); cx.open();
    match ty {
        0 => {
            let mut k = 0;
            while o < b.len() {
                let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); let e = b.sub(o + 4, l); k += 1;
                text!(cx, b, o, 4 + l, "Option {t}: {}", match t { 1 => "Hold Time", 2 => "LAN Prune Delay", 19 => "DR Priority", 20 => "Generation ID", 21 => "State-Refresh", 22 => "Bidir Capable", 24 => "Address List", 65001 => "Address list, old implementation", _ => "Unknown" }); cx.open();
                seq(cx, b, o, &[(&PIM_OPTIONTYPE, 2), (&PIM_OPTIONLENGTH, 2)])?; b.bytes(o + 4, l)?;
                match (t, l) {
                    (1, 2) => { seq(cx, e, 0, &[(&PIM_HOLDTIME, 2)])?; } (2, 4) => { cx.flags(e, 0, 1, &[(&PIM_T, 0x80)])?; cx.flags(e, 0, 2, &[(&PIM_PROPAGATION_DELAY, 0x7fff)])?; seq(cx, e, 2, &[(&PIM_OVERRIDE_INTERVAL, 2)])?; }
                    (19, 4) => { seq(cx, e, 0, &[(&PIM_DR_PRIORITY, 4)])?; } (20, 4) => { seq(cx, e, 0, &[(&PIM_GENERATION_ID, 4)])?; } (21, 4) => { seq(cx, e, 0, &[(&PIM_STATE_REFRESH_VERSION, 1), (&PIM_STATE_REFRESH_INTERVAL, 1), (&PIM_STATE_REFRESH_RESERVED, 2)])?; }
                    (24 | 65001, _) => { let mut p = 0; while p < l { p = uni(cx, (&PIM_ADDRESS_LIST, &PIM_ADDRESS_LIST_IP6), e, p)?; } }
                    _ => { if l > 0 { cx.bytes(&PIM_OPTIONVALUE, e, 0, l)?; } }
                }
                cx.close(); o += 4 + l;
            }
            append!(cx, opt, ": {k}");
        }
        1 => {
            let f = b.be32(4)?;
            seq(cx, b, 4, &[(&PIM_REGISTER_FLAG, 4)])?; cx.open(); cx.flags(b, 4, 4, &[(&PIM_REGISTER_FLAG_BORDER, 0x80000000), (&PIM_REGISTER_FLAG_NULL_REGISTER, 0x40000000)])?; cx.close();
            let v = cx.bits(&PIM_IP_VERSION, b, 8, 1, 0xf0)?; cx.close();
            let p = b.at(8);
            let (pr, inf) = (cx.protocol, std::mem::take(&mut cx.info));
            if f & 0x4000_0000 != 0 && v == 0 { seq(cx, p, 0, &[(&PIM_DUMMY_HEADER, 0)])?; }
            else { cx.dispatch(Eth, if v == 6 { 0x86dd } else if v == 4 { 0x800 } else { 0xffff_ffff }, p); }
            cx.protocol = pr; cx.info = inf;
            return Ok(());
        }
        2 => { o = grp(cx, b, 4, None)?; uni(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, o)?; }
        3 | 6 | 7 => {
            o = uni(cx, (&PIM_UPSTREAM_NEIGHBOR, &PIM_UPSTREAM_NEIGHBOR_IP6), b, o)?;
            let k = b.u8(o + 1)?; seq(cx, b, o, &[(&PIM_RES_BYTES, 1), (&PIM_NUMGROUPS, 1), (&PIM_HOLDTIME, 2)])?; o += 4;
            for i in 0..k as usize {
                text!(cx, b, o, 0, "Group {i}"); cx.open(); o = grp(cx, b, o, Some(i))?;
                let (j, p) = (b.be16(o)?, b.be16(o + 2)?);
                seq(cx, b, o, &[(&PIM_NUMJOINS, 2)])?; cx.open(); let s = o + 2; o += 4; for _ in 0..j { o = srcs(cx, (&PIM_JOIN_IP, &PIM_JOIN_IP6), b, o)?; } cx.close();
                seq(cx, b, s, &[(&PIM_NUMPRUNES, 2)])?; cx.open(); for _ in 0..p { o = srcs(cx, (&PIM_PRUNE_IP, &PIM_PRUNE_IP6), b, o)?; } cx.close(); cx.close();
            }
        }
        4 => {
            o = seq(cx, b, o, &[(&PIM_FRAGMENT_TAG, 2), (&PIM_HASH_MASK_LEN, 1), (&PIM_BSR_PRIORITY, 1)])?; o = uni(cx, (&PIM_BSR, &PIM_BSR_IP6), b, o)?;
            let mut i = 0;
            while o < b.len() {
                o = grp(cx, b, o, Some(i))?; i += 1; let f = b.u8(o + 1)?;
                cx.open(); seq(cx, b, o, &[(&PIM_RP_COUNT, 1), (&PIM_FRP_COUNT, 1)])?; cx.close(); o += 4;
                for _ in 0..f { o = uni(cx, (&PIM_RP, &PIM_RP_IP6), b, o)?; seq(cx, b, o, &[(&PIM_HOLDTIME, 2), (&PIM_PRIORITY, 1)])?; o += 4; }
            }
        }
        5 => { o = grp(cx, b, o, None)?; o = uni(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, o)?; cx.flags(b, o, 1, &[(&PIM_RPT, 0x80)])?; cx.flags(b, o, 4, &[(&PIM_METRIC_PREF, 0x7fffffff)])?; seq(cx, b, o + 4, &[(&PIM_METRIC, 4)])?; }
        8 => { let k = b.u8(o)?; seq(cx, b, o, &[(&PIM_PREFIX_COUNT, 1), (&PIM_PRIORITY, 1), (&PIM_HOLDTIME, 2)])?; o = uni(cx, (&PIM_RP, &PIM_RP_IP6), b, o + 4)?; for i in 0..k as usize { o = grp(cx, b, o, Some(i))?; } }
        9 => {
            o = grp(cx, b, o, None)?; o = uni(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, o)?; o = uni(cx, (&PIM_ORIGINATOR, &PIM_ORIGINATOR_IP6), b, o)?;
            cx.flags(b, o, 1, &[(&PIM_RPT, 0x80)])?; cx.flags(b, o, 4, &[(&PIM_METRIC_PREF, 0x7fffffff)])?; o = seq(cx, b, o + 4, &[(&PIM_METRIC, 4), (&PIM_MASK_LEN, 1), (&PIM_TTL, 1)])?;
            cx.flags(b, o, 1, &[(&PIM_PRUNE_INDICATOR, 0x80), (&PIM_PRUNE_NOW, 0x40), (&PIM_ASSERT_OVERRIDE, 0x20)])?; seq(cx, b, o + 1, &[(&PIM_INTERVAL, 1)])?;
        }
        10 => {
            o = uni(cx, (&PIM_RP, &PIM_RP_IP6), b, o)?;
            seq(cx, b, o, &[(&PIM_METRIC_PREF, 4), (&PIM_METRIC, 4)])?; o += 8;
            match sub {
                2 | 4 if o < b.len() => { o = uni(cx, (&PIM_BIDIR_WINNER_IP4, &PIM_BIDIR_WINNER_IP6), b, o)?; seq(cx, b, o, &[(&PIM_BIDIR_WIN_METRIC_PREF, 4), (&PIM_BIDIR_WIN_METRIC, 4)])?; }
                3 if o < b.len() => { o = uni(cx, (&PIM_BIDIR_OFFERING_IP4, &PIM_BIDIR_OFFERING_IP6), b, o)?; seq(cx, b, o, &[(&PIM_BIDIR_OFF_METRIC_PREF, 4), (&PIM_BIDIR_OFF_METRIC, 4), (&PIM_BIDIR_OFFERING_INTERVAL, 2)])?; }
                _ => {}
            }
        }
        12 => {
            o = uni(cx, (&PIM_ORIGINATOR, &PIM_ORIGINATOR_IP6), b, o)?; let mut k = 0;
            while o < b.len() {
                let (t, l) = (b.be16(o)? & 0x7fff, b.be16(o + 2)? as usize); k += 1;
                text!(cx, b, o, 4 + l, "Option {t}: {}", match t { 1 => "Group Source Holdtime TLV", 2 => "Group RP-Mapping TLV", _ => "Unknown" }); cx.open();
                cx.flags(b, o, 1, &[(&PIM_TRANSITIVETYPE, 0x80)])?; cx.flags(b, o, 2, &[(&PIM_OPTIONTYPE, 0x7fff)])?; seq(cx, b, o + 2, &[(&PIM_OPTIONLENGTH, 2)])?; cx.close(); let end = o + 4 + l; b.bytes(o + 4, l)?;
                if t == 1 { let mut p = grp(cx, b, o + 4, None)?; let c = b.be16(p)?; p = seq(cx, b, p, &[(&PIM_SRCCOUNT, 2), (&PIM_SRCHOLDTIME, 2)])?; for _ in 0..c { p = uni(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, p)?; } }
                else if l > 0 { cx.bytes(&PIM_OPTIONVALUE, b, o + 4, l)?; }
                o = end;
            }
            append!(cx, opt, ": {k}");
        }
        13 if sub <= 1 => { let mut i = 1; while o < b.len() { text!(cx, b, o, 0, "Record {i}"); cx.open(); o = grp(cx, b, o, None)?; o = uni(cx, (&PIM_SOURCE, &PIM_SOURCE_IP6), b, o)?; cx.close(); i += 1; } }
        _ => {}
    }
    cx.close(); Ok(())
}

// --- EIGRP ---
fn eigrp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (op, ack) = (b.u8(1)? as u64, b.be32(12)?);
    cx.layer(&EIGRP, b, b.len());
    let ackh = op == 5 && ack != 0 && b.len() <= 20;
    match EIGRP_OPCODE.lookup(op) { Some(s) => info!(cx, "{}", if ackh { "Hello (Ack)" } else { s }), None => info!(cx, "Unknown OpCode (0x{op:04x})") }
    seq(cx, b, 0, &[(&EIGRP_VERSION, 1), (&EIGRP_OPCODE, 1)])?; cksum(cx, &EIGRP_CHECKSUM, &EIGRP_CHECKSUM_STATUS, b, 2, Some(super::ip::checksum(&[b.d]) == 0))?;
    seq(cx, b, 4, &[(&EIGRP_FLAGS, 4)])?; cx.open(); cx.flags(b, 4, 4, &[(&EIGRP_FLAGS_INIT, 0x1), (&EIGRP_FLAGS_CONDRECV, 0x2), (&EIGRP_FLAGS_RESTART, 0x4), (&EIGRP_FLAGS_EOT, 0x8)])?; cx.close();
    seq(cx, b, 8, &[(&EIGRP_SEQ, 4), (&EIGRP_ACK, 4), (&EIGRP_VRID, 2), (&EIGRP_AS, 2)])?;
    let mut o = 20;
    if op == 6 { return if cx.call_named("ipxsap", b.at(20)) { Ok(()) } else { cx.data(b.at(20)); Ok(()) }; }
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        if l < 4 { cx.expert(Sev::Error, "Malformed", "Corrupt TLV (Length field less than 4)"); return Ok(()); }
        let n = text!(cx, b, o, l, "{}", EIGRP_TLV_TYPE.lookup(t as u64).map_or_else(|| format!("Unknown TLV (0x{t:04x})"), String::from)); cx.open();
        seq(cx, b, o, &[(&EIGRP_TLV_TYPE, 2), (&EIGRP_TLV_LEN, 2)])?; b.bytes(o, l)?; let e = b.sub(o + 4, l - 4);
        e_tlv(cx, e, t, n)?; cx.close(); o += l;
    }
    Ok(())
}
fn old_metric<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    text!(cx, b, o, 16, "Legacy Metric"); cx.open();
    let p = seq(cx, b, o, &[(&EIGRP_OLD_METRIC_DELAY, 4), (&EIGRP_OLD_METRIC_BW, 4), (&EIGRP_OLD_METRIC_MTU, 3), (&EIGRP_OLD_METRIC_HOPCOUNT, 1), (&EIGRP_OLD_METRIC_REL, 1), (&EIGRP_OLD_METRIC_LOAD, 1), (&EIGRP_OLD_METRIC_INTAG, 1)])?;
    mflags(cx, b, p)?; cx.close(); Ok(p + 1)
}
fn mflags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { text!(cx, b, o, 1, "Flags"); cx.open(); cx.flags(b, o, 1, &[(&EIGRP_METRIC_FLAGS_SRCWD, 0x1), (&EIGRP_METRIC_FLAGS_CD, 0x2), (&EIGRP_METRIC_FLAGS_ACTIVE, 0x4), (&EIGRP_METRIC_FLAGS_REPL, 0x8)])?; cx.close(); Ok(()) }
fn extdata<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    text!(cx, b, o, 20, "External Data"); cx.open();
    let p = seq(cx, b, o, &[(&EIGRP_EXTDATA_ORIGRID, 4), (&EIGRP_EXTDATA_AS, 4), (&EIGRP_EXTDATA_TAG, 4), (&EIGRP_EXTDATA_METRIC, 4), (&EIGRP_EXTDATA_RESERVED, 2), (&EIGRP_EXTDATA_PROTO, 1)])?;
    text!(cx, b, p, 1, "External Flags"); cx.open(); cx.flags(b, p, 1, &[(&EIGRP_OPAQUE_FLAG_EXT, 0x1), (&EIGRP_OPAQUE_FLAG_CD, 0x2)])?; cx.close(); cx.close(); Ok(p + 1)
}
fn dests<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, v6_: bool, n: N, down: bool) -> R {
    let mut k = 0;
    while o < b.len() {
        let l = b.u8(o)? as usize; if l > if v6_ { 128 } else { 32 } { cx.expert(Sev::Warn, "Malformed", "Invalid prefix length"); return Ok(()); }
        let m = if v6_ { (l / 8 + 1).min(16) } else { l.div_ceil(8).max(1) }; let mut a = [0u8; 16]; a[..m].copy_from_slice(b.bytes(o + 1, m)?);
        if v6_ { seq(cx, b, o, &[(&EIGRP_IPV6_PREFIXLEN, 1)])?; cx.add(&EIGRP_IPV6_DESTINATION, b, o + 1, m, Value::Ip6(a)); }
        else { seq(cx, b, o, &[(&EIGRP_IPV4_PREFIXLEN, 1)])?; cx.add(&EIGRP_IPV4_DESTINATION, b, o + 1, m, Value::Ip4([a[0], a[1], a[2], a[3]])); }
        if v6_ { append!(cx, n, "{}{}/{l}", if k == 0 { "  =   " } else { "  ,   " }, v6(a)); } else { append!(cx, n, "{}{}/{l}", if k == 0 { "  =   " } else { "  ,   " }, v4([a[0], a[1], a[2], a[3]])); }
        if down { append!(cx, n, " - Destination unreachable"); }
        k += 1; o += 1 + m;
    }
    Ok(())
}
fn e_tlv<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u16, n: N) -> R {
    match t {
        1 => { seq(cx, b, 0, &[(&EIGRP_PAR_K1, 1), (&EIGRP_PAR_K2, 1), (&EIGRP_PAR_K3, 1), (&EIGRP_PAR_K4, 1), (&EIGRP_PAR_K5, 1), (&EIGRP_PAR_K6, 1), (&EIGRP_PAR_HOLDTIME, 2)])?; if b.d[..6] == [255; 6] { cx.expert(Sev::Note, "Response", "Peer Termination"); } }
        2 => { let l = b.be16(2)? as usize; append!(cx, n, " {}", name(&EIGRP_AUTH_TYPE, b.be16(0)? as u64)); seq(cx, b, 0, &[(&EIGRP_AUTH_TYPE, 2), (&EIGRP_AUTH_LENGTH, 2), (&EIGRP_AUTH_KEYID, 4), (&EIGRP_AUTH_KEYSEQ, 4), (&EIGRP_NULLPAD, 8)])?; let m = b.len().saturating_sub(20).min(l); if m > 0 { cx.bytes(&EIGRP_AUTH_DIGEST, b, 20, m)?; } }
        3 => { let mut o = 0; while o < b.len() { let l = b.u8(o)? as usize; o = seq(cx, b, o, &[(&EIGRP_SEQ_ADDRLEN, 1)])?; match l { 4 => { cx.ip4(&EIGRP_SEQ_IPV4ADDR, b, o)?; } 16 => { cx.ip6(&EIGRP_SEQ_IPV6ADDR, b, o)?; } 10 => { cx.bytes(&EIGRP_IPX_ADDRESS, b, o, 10)?; } _ => { cx.expert(Sev::Error, "Malformed", "Invalid address length"); return Ok(()); } } o += l; } }
        4 => {
            let v: [u8; 4] = b.arr(0)?; append!(cx, n, ": EIGRP={}.{}, TLV={}.{}", v[0], v[1], v[2], v[3]);
            let i = cx.add(&EIGRP_RELEASE_VERSION, b, 0, 2, Value::U(b.be16(0)? as u64)); label!(cx, i, "EIGRP Release: {}.{:02}", v[0], v[1]);
            let i = cx.add(&EIGRP_TLV_VERSION, b, 2, 2, Value::U(b.be16(2)? as u64)); label!(cx, i, "EIGRP TLV version: {}.{:02}", v[2], v[3]);
        }
        5 => { seq(cx, b, 0, &[(&EIGRP_NEXT_MCAST_SEQ, 4)])?; }
        6 => { seq(cx, b, 0, &[(&EIGRP_STUB_OPTIONS, 2)])?; cx.open(); cx.flags(b, 0, 2, &[(&EIGRP_STUB_OPTIONS_CONNECTED, 0x1), (&EIGRP_STUB_OPTIONS_STATIC, 0x2), (&EIGRP_STUB_OPTIONS_SUMMARY, 0x4), (&EIGRP_STUB_OPTIONS_REDIST, 0x8), (&EIGRP_STUB_OPTIONS_LEAKMAP, 0x10), (&EIGRP_STUB_OPTIONS_RECVONLY, 0x20)])?; cx.close(); }
        8 | 0xf5 => { let k = b.be16(2)? as usize; seq(cx, b, 0, &[(&EIGRP_TIDLIST_FLAGS, 2), (&EIGRP_TIDLIST_LEN, 2)])?; for i in 0..k / 2 { cx.be(&EIGRP_TIDLIST, b, 4 + 2 * i, 2)?; } }
        0x101..=0x104 | 0x401..=0x404 => {
            let v6_ = t >> 8 == 4; let mut o = if v6_ { seq(cx, b, 0, &[(&EIGRP_IPV6_NEXTHOP, 16)])? } else { seq(cx, b, 0, &[(&EIGRP_IPV4_NEXTHOP, 4)])? };
            if t & 15 == 3 { o = extdata(cx, b, o)?; } let down = b.be32(o)? == u32::MAX; o = old_metric(cx, b, o)?;
            if t & 15 == 4 && v6_ { return Ok(()); }
            dests(cx, b, o, v6_, n, down)?;
        }
        0xf1..=0xf3 => {
            let a = b.be16(4)?; let mut o = seq(cx, b, 2, &[(&EIGRP_TID, 2), (&EIGRP_AFI, 2), (&EIGRP_ROUTERID, 4)])?;
            o = old_metric(cx, b, o)?;
            match a { 1 => { o = seq(cx, b, o, &[(&EIGRP_IPV4_NEXTHOP, 4)])?; } 2 => { o = seq(cx, b, o, &[(&EIGRP_IPV6_NEXTHOP, 16)])?; } _ => return Ok(()) }
            if t == 0xf3 { o = extdata(cx, b, o)?; }
            dests(cx, b, o, a == 2, n, false)?;
        }
        0x601..=0x603 => wide(cx, b, t, n)?,
        _ => {}
    }
    Ok(())
}
fn wide<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u16, n: N) -> R {
    let a = b.be16(2)?; let off = b.u8(8)? as usize * 2; let down = b.be(16, 6)? == 0xffff_ffff_ffff;
    let o = seq(cx, b, 0, &[(&EIGRP_TID, 2), (&EIGRP_AFI, 2), (&EIGRP_ROUTERID, 4)])?;
    text!(cx, b, o, 24, "Wide Metric"); cx.open();
    let o = seq(cx, b, o, &[(&EIGRP_METRIC_OFFSET, 1), (&EIGRP_METRIC_PRIORITY, 1), (&EIGRP_METRIC_RELIABILITY, 1), (&EIGRP_METRIC_LOAD, 1), (&EIGRP_METRIC_MTU, 3), (&EIGRP_METRIC_HOPCOUNT, 1), (&EIGRP_METRIC_DELAY, 6), (&EIGRP_METRIC_BANDWIDTH, 6), (&EIGRP_METRIC_RESERVED, 2)])?;
    let mut o = { mflags(cx, b, o + 1)?; o + 2 }; cx.close();
    if off > 0 {
        let end = o + off; text!(cx, b, o, off, "Attributes"); cx.open();
        while o < end {
            let (c, l) = (b.u8(o)?, b.u8(o + 1)? as usize * 2);
            if c == 0 { seq(cx, b, o, &[(&EIGRP_ATTR_OPCODE, 1)])?; o += 1; continue; }
            seq(cx, b, o, &[(&EIGRP_ATTR_OPCODE, 1), (&EIGRP_ATTR_OFFSET, 1)])?; let e = b.sub(o + 2, l);
            match c { 1 => { seq(cx, e, 2, &[(&EIGRP_ATTR_SCALED, 4)])?; } 2 => { seq(cx, e, 2, &[(&EIGRP_ATTR_TAG, 4)])?; } 3 => comm(cx, e)?, 4 => { seq(cx, e, 2, &[(&EIGRP_ATTR_JITTER, 4)])?; } 5 => { seq(cx, e, 2, &[(&EIGRP_ATTR_QENERGY, 4)])?; } 6 => { seq(cx, e, 2, &[(&EIGRP_ATTR_ENERGY, 4)])?; } _ => {} }
            o += 2 + l;
        }
        cx.close(); o = end;
    }
    match a {
        1 => { o = seq(cx, b, o, &[(&EIGRP_IPV4_NEXTHOP, 4)])?; } 2 => { o = seq(cx, b, o, &[(&EIGRP_IPV6_NEXTHOP, 16)])?; }
        0x4000..=0x4002 => { if a == 0x4002 { o = seq(cx, b, o, &[(&EIGRP_IPV6_NEXTHOP, 16)])?; } else { o = seq(cx, b, o, &[(&EIGRP_IPV4_NEXTHOP, 4)])?; } if t == 0x603 { o = extdata(cx, b, o)?; } while o + 20 <= b.len() { o = seq(cx, b, o, &[(&EIGRP_SAF_SERVICE, 2), (&EIGRP_SAF_SUBSERVICE, 2), (&EIGRP_SAF_GUID, 16)])?; } return Ok(()); }
        _ => return Ok(()),
    }
    if t == 0x603 { o = extdata(cx, b, o)?; }
    dests(cx, b, o, a == 2, n, down)
}
fn comm<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o + 8 <= b.len() {
        let t = b.be16(o)?; cx.be(&EIGRP_METRIC_COMM_TYPE, b, o, 2)?; let p = o + 2;
        match t & 0xff {
            0x00 => { seq(cx, b, p, &[(&EIGRP_EXTCOMM_FLAG, 2), (&EIGRP_EXTCOMM_TAG, 4)])?; } 0x01 => { seq(cx, b, p, &[(&EIGRP_EXTCOMM_AS, 2), (&EIGRP_EXTCOMM_SDLY, 4)])?; } 0x02 => { seq(cx, b, p, &[(&EIGRP_EXTCOMM_REL, 1), (&EIGRP_EXTCOMM_HOP, 1), (&EIGRP_EXTCOMM_SBW, 4)])?; }
            0x03 => { seq(cx, b, p + 1, &[(&EIGRP_EXTCOMM_LOAD, 1), (&EIGRP_EXTCOMM_MTU, 4)])?; } 0x04 => { seq(cx, b, p, &[(&EIGRP_EXTCOMM_XAS, 2), (&EIGRP_EXTCOMM_XRID, 4)])?; } 0x05 => { seq(cx, b, p, &[(&EIGRP_EXTCOMM_XPROTO, 2), (&EIGRP_EXTCOMM_XMETRIC, 4)])?; } _ => {}
        }
        o += 8;
    }
    Ok(())
}
