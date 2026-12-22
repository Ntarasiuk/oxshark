//! IS-IS (ISO 10589, RFC 1195, 5305, 5308).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    ISIS_TYPE_RESERVED = hex("isis.type.reserved", "Reserved", 2);
    ISIS_TYPE = uint("isis.type", "PDU Type").vals(&[(15, "L1 HELLO"), (16, "L2 HELLO"), (17, "P2P HELLO"), (18, "L1 LSP"), (20, "L2 LSP"), (24, "L1 CSNP"), (25, "L2 CSNP"), (26, "L1 PSNP"), (27, "L2 PSNP")]);
    ISIS_HELLO_RESERVED = hex("isis.hello.reserved", "Reserved", 2);
    ISIS_HELLO_CIRCUIT_TYPE = hex("isis.hello.circuit_type", "Circuit type", 2).vals(&[(0, "Reserved 0, must discard PDU"), (1, "Level 1 only"), (2, "Level 2 only"), (3, "Level 1 and 2")]);
    ISIS_HELLO_PRIORITY = uint("isis.hello.priority", "Priority");
    ISIS_LSP_PARTITION_REPAIR = boolean("isis.lsp.partition_repair", "Partition Repair").flag("Supported", "Not supported");
    ISIS_LSP_ATT = uint("isis.lsp.att", "Attachment");
    ISIS_LSP_OVERLOAD = boolean("isis.lsp.overload", "Overload bit").flag("Set", "Not set");
    ISIS_LSP_IS_TYPE = uint("isis.lsp.is_type", "Type of Intermediate System").vals(&[(0, "unused"), (1, "Level 1 (1)"), (2, "unused"), (3, "Level 2 (3)")]);
    ISIS_LSP_EIS_NEIGHBORS_DEFAULT_METRIC = uint("isis.lsp.eis_neighbors.default_metric", "Default Metric");
    ISIS_LSP_EIS_NEIGHBORS_DEFAULT_METRIC_IE = boolean("isis.lsp.eis_neighbors.default_metric_ie", "Default Metric").flag("External", "Internal");
    ISIS_LSP_EIS_NEIGHBORS_DELAY_METRIC = uint("isis.lsp.eis_neighbors.delay_metric", "Delay Metric");
    ISIS_LSP_DELAY_METRIC_SUPPORTED = boolean("isis.lsp.eis_neighbors_delay_metric.supported", "Delay Metric").flag("Supported", "Not supported");
    ISIS_LSP_EIS_NEIGHBORS_DELAY_METRIC_IE = boolean("isis.lsp.eis_neighbors.delay_metric_ie", "Delay Metric").flag("External", "Internal");
    ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC = uint("isis.lsp.eis_neighbors.expense_metric", "Expense Metric");
    ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC_SUPPORTED = boolean("isis.lsp.eis_neighbors.expense_metric_supported", "Expense Metric").flag("Not Supported", "Supported");
    ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC_IE = boolean("isis.lsp.eis_neighbors.expense_metric_ie", "Expense Metric").flag("External", "Internal");
    ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC = uint("isis.lsp.eis_neighbors.error_metric", "Error Metric");
    ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC_SUPPORTED = boolean("isis.lsp.eis_neighbors.error_metric_supported", "Error Metric").flag("Not Supported", "Supported");
    ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC_IE = boolean("isis.lsp.eis_neighbors.error_metric_ie", "Error Metric").flag("External", "Internal");
    ISIS_LSP_IP_REACHABILITY_DEFAULT_METRIC = uint("isis.lsp.ip_reachability.default_metric", "Default Metric");
    ISIS_LSP_IP_REACHABILITY_DEFAULT_METRIC_IE = boolean("isis.lsp.ip_reachability.default_metric_ie", "Default Metric IE").flag("External", "Internal");
    ISIS_LSP_IP_REACHABILITY_DISTRIBUTION = boolean("isis.lsp.ip_reachability.distribution", "Distribution").flag("Down", "Up");
    ISIS_LSP_IP_REACHABILITY_DELAY_METRIC = uint("isis.lsp.ip_reachability.delay_metric", "Delay Metric");
    ISIS_LSP_IP_REACHABILITY_DELAY_METRIC_SUPPORT = boolean("isis.lsp.ip_reachability.delay_metric_support", "Delay Metric").flag("Not Supported", "Supported");
    ISIS_LSP_IP_REACHABILITY_DELAY_METRIC_IE = boolean("isis.lsp.ip_reachability.delay_metric_ie", "Delay Metric").flag("External", "Internal");
    ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC = uint("isis.lsp.ip_reachability.expense_metric", "Expense Metric");
    ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC_SUPPORT = boolean("isis.lsp.ip_reachability.expense_metric_support", "Expense Metric").flag("Not Supported", "Supported");
    ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC_IE = boolean("isis.lsp.ip_reachability.expense_metric_ie", "Expense Metric").flag("External", "Internal");
    ISIS_LSP_IP_REACHABILITY_ERROR_METRIC = uint("isis.lsp.ip_reachability.error_metric", "Error Metric");
    ISIS_LSP_IP_REACHABILITY_ERROR_METRIC_SUPPORT = boolean("isis.lsp.ip_reachability.error_metric_support", "Error Metric").flag("Not Supported", "Supported");
    ISIS_LSP_IP_REACHABILITY_ERROR_METRIC_IE = boolean("isis.lsp.ip_reachability.error_metric_ie", "Error Metric").flag("External", "Internal");
    ISIS_HELLO_TRILL_NEIGHBOR_SF = boolean("isis.hello.trill_neighbor.sf", "Smallest flag");
    ISIS_HELLO_TRILL_NEIGHBOR_LF = boolean("isis.hello.trill_neighbor.lf", "Largest flag");
    ISIS_HELLO_TRILL_NEIGHBOR_SIZE = uint("isis.hello.trill_neighbor.size", "SNPA Size");
    ISIS_HELLO_TRILL_NEIGHBOR_FF = boolean("isis.hello.trill_neighbor.ff", "Failed flag");
    ISIS_HELLO_TRILL_NEIGHBOR_OF = boolean("isis.hello.trill_neighbor.of", "OOMF flag");
    ISIS_HELLO_TRILL_NEIGHBOR_RESERVED = uint("isis.hello.trill_neighbor.reserved", "Reserved");
    ISIS_HELLO_MTID = uint("isis.hello.mtid", "Topology ID").vals(&[(0, "Standard topology"), (1, "IPv4 In-Band Management"), (2, "IPv6 routing topology"), (3, "IPv4 multicast topology"), (4, "IPv6 multicast topology"), (5, "IPv6 in-band management")]);
    ISIS_HELLO_CLV_RESTART_FLAGS_SA = boolean("isis.hello.clv_restart_flags.sa", "Suppress Adjacency");
    ISIS_HELLO_CLV_RESTART_FLAGS_RA = boolean("isis.hello.clv_restart_flags.ra", "Restart Acknowledgment");
    ISIS_HELLO_CLV_RESTART_FLAGS_RR = boolean("isis.hello.clv_restart_flags.rr", "Restart Request");
    ISIS_LSP_EXT_IP_REACHABILITY_DISTRIBUTION = boolean("isis.lsp.ext_ip_reachability.distribution", "Distribution").flag("Down", "Up");
    ISIS_LSP_EXT_IP_REACHABILITY_SUBTLV = boolean("isis.lsp.ext_ip_reachability.subtlv", "Sub-TLV").flag("Yes", "No");
    ISIS_LSP_EXT_IP_REACHABILITY_PREFIX_LENGTH = uint("isis.lsp.ext_ip_reachability.prefix_length", "Prefix Length");
    ISIS_LSP_IPV6_REACHABILITY_DISTRIBUTION = boolean("isis.lsp.ipv6_reachability.distribution", "Distribution").flag("Down", "Up");
    ISIS_LSP_IPV6_REACHABILITY_DISTRIBUTION_INTERNAL = boolean("isis.lsp.ipv6_reachability.distribution_internal", "Distribution").flag("External", "Internal");
    ISIS_LSP_IPV6_REACHABILITY_SUBTLV = boolean("isis.lsp.ipv6_reachability.subtlv", "Sub-TLV").flag("Yes", "No");
    ISIS_LSP_IPV6_REACHABILITY_RESERVED_BITS = hex("isis.lsp.ipv6_reachability.reserved_bits", "Reserved bits", 2);
    ISIS_IRPD = hex("isis.irpd", "Intradomain Routing Protocol Discriminator", 2).vals(&[(0x83, "ISIS")]);
    ISIS_LEN = uint("isis.len", "Length Indicator");
    ISIS_VERSION = uint("isis.version", "Version/Protocol ID Extension");
    ISIS_SYSID_LEN = uint("isis.sysid_len", "ID Length");
    ISIS_VERSION2 = uint("isis.version2", "Version");
    ISIS_RESERVED = uint("isis.reserved", "Reserved");
    ISIS_MAX_AREA_ADR = uint("isis.max_area_adr", "Maximum Area Addresses");
    ISIS_HELLO_HOLDING_TIMER = uint("isis.hello.holding_timer", "Holding timer");
    ISIS_HELLO_PDU_LENGTH = uint("isis.hello.pdu_length", "PDU length");
    ISIS_HELLO_LOCAL_CIRCUIT_ID = uint("isis.hello.local_circuit_id", "Local circuit ID");
    ISIS_LSP_PDU_LENGTH = uint("isis.lsp.pdu_length", "PDU length");
    ISIS_LSP_REMAINING_LIFE = uint("isis.lsp.remaining_life", "Remaining lifetime");
    ISIS_LSP_SEQUENCE_NUMBER = hex("isis.lsp.sequence_number", "Sequence number", 8);
    ISIS_LSP_CHECKSUM = hex("isis.lsp.checksum", "Checksum", 4);
    ISIS_LSP_IS_VIRTUAL = boolean("isis.lsp.is_virtual", "IsVirtual");
    ISIS_CLV_KEY_ID = uint("isis.clv.key_id", "Key ID");
    ISIS_LSP_ORIGINATING_LSP_BUFFER_SIZE = uint("isis.lsp.originating_lsp_buffer_size", "Neighbor originating buffer size");
    ISIS_HELLO_TRILL_NEIGHBOR_MTU = uint("isis.hello.trill_neighbor.mtu", "Tested MTU");
    ISIS_HELLO_BFD_ENABLED_NLPID = hex("isis.hello.bfd_enabled.nlpid", "NLPID", 2).vals(&[(0xcc, "IP"), (0x8e, "IPv6")]);
    ISIS_HELLO_CLV_RESTART_FLAGS = hex("isis.hello.clv_restart_flags", "Restart Signaling Flags", 2);
    ISIS_HELLO_CLV_RESTART_REMAIN_TIME = uint("isis.hello.clv_restart.remain_time", "Remaining holding time").units("s");
    ISIS_HELLO_ADJACENCY_STATE = uint("isis.hello.adjacency_state", "Adjacency State").vals(&[(0, "Up"), (1, "Initializing"), (2, "Down")]);
    ISIS_HELLO_EXTENDED_LOCAL_CIRCUIT_ID = hex("isis.hello.extended_local_circuit_id", "Extended Local circuit ID", 8);
    ISIS_HELLO_NEIGHBOR_EXTENDED_LOCAL_CIRCUIT_ID = hex("isis.hello.neighbor_extended_local_circuit_id", "Neighbor Extended Local circuit ID", 8);
    ISIS_LSP_EXT_IS_REACHABILITY_METRIC = uint("isis.lsp.ext_is_reachability.metric", "Metric");
    ISIS_LSP_EXT_IS_REACHABILITY_SUBCLVS_LENGTH = uint("isis.lsp.ext_is_reachability.subclvs_length", "SubCLV Length");
    ISIS_LSP_EXT_IS_REACHABILITY_CODE = uint("isis.lsp.ext_is_reachability.code", "Code").vals(&[(3, "Administrative group (color)"), (4, "Link Local/Remote Identifiers"), (6, "IPv4 interface address"), (8, "IPv4 neighbor address"), (9, "Maximum link bandwidth"), (10, "Maximum reservable link bandwidth"), (11, "Unreserved bandwidth"), (12, "IPv6 Interface Address"), (13, "IPv6 Neighbor Address"), (15, "Link MSD"), (16, "Application-Specific Link Attributes"), (18, "TE Default metric"), (19, "Link-attributes"), (20, "Link Protection Type"), (21, "Interface Switching Capability Descriptor"), (22, "Bandwidth Constraints"), (31, "Adj-SID"), (32, "LAN-Adj-SID"), (33, "Unidirectional Link Delay"), (34, "Min/Max Unidirectional Link Delay"), (35, "Unidirectional Delay Variation"), (36, "Unidirectional Link Loss")]);
    ISIS_LSP_EXT_IS_REACHABILITY_LENGTH = uint("isis.lsp.ext_is_reachability.length", "Length");
    ISIS_LSP_EXT_IS_REACHABILITY_LINK_LOCAL_IDENTIFIER = uint("isis.lsp.ext_is_reachability.link_local_identifier", "Link Local Identifier");
    ISIS_LSP_EXT_IS_REACHABILITY_LINK_REMOTE_IDENTIFIER = uint("isis.lsp.ext_is_reachability.link_remote_identifier", "Link Remote Identifier");
    ISIS_LSP_EXT_IS_REACHABILITY_IPV4_INTERFACE_ADDRESS = ipv4("isis.lsp.ext_is_reachability.ipv4_interface_address", "IPv4 interface address");
    ISIS_LSP_EXT_IS_REACHABILITY_IPV4_NEIGHBOR_ADDRESS = ipv4("isis.lsp.ext_is_reachability.ipv4_neighbor_address", "IPv4 neighbor address");
    ISIS_LSP_EXT_IS_REACHABILITY_IPV6_INTERFACE_ADDRESS = ipv6("isis.lsp.ext_is_reachability.ipv6_interface_address", "IPv6 interface address");
    ISIS_LSP_EXT_IS_REACHABILITY_IPV6_NEIGHBOR_ADDRESS = ipv6("isis.lsp.ext_is_reachability.ipv6_neighbor_address", "IPv6 neighbor address");
    ISIS_LSP_EXT_IS_REACHABILITY_TRAFFIC_ENGINEERING_DEFAULT_METRIC = uint("isis.lsp.ext_is_reachability.traffic_engineering_default_metric", "Traffic engineering default metric");
    ISIS_LSP_EXT_IP_REACHABILITY_CODE = uint("isis.lsp.ext_ip_reachability.code", "Code");
    ISIS_LSP_EXT_IP_REACHABILITY_LENGTH = uint("isis.lsp.ext_ip_reachability.length", "Length");
    ISIS_LSP_EXT_IP_REACHABILITY_METRIC = uint("isis.lsp.ext_ip_reachability.metric", "Metric");
    ISIS_LSP_IPV6_REACHABILITY_METRIC = uint("isis.lsp.ipv6_reachability.metric", "Metric");
    ISIS_LSP_IPV6_REACHABILITY_PREFIX_LENGTH = uint("isis.lsp.ipv6_reachability.prefix_length", "Prefix Length");
    ISIS = proto("isis", "ISO 10589 ISIS InTRA Domain Routeing Information Exchange Protocol", "ISIS");
    ISIS_HELLO = proto("isis.hello", "ISIS HELLO", "ISIS HELLO");
    ISIS_HELLO_SOURCE_ID = string("isis.hello.source_id", "SystemID {Sender of PDU}");
    ISIS_HELLO_LAN_ID = string("isis.hello.lan_id", "SystemID {Designated IS}");
    ISIS_LSP = proto("isis.lsp", "ISO 10589 ISIS Link State Protocol Data Unit", "ISIS LSP");
    ISIS_LSP_LSP_ID = string("isis.lsp.lsp_id", "LSP-ID");
    ISIS_LSP_CHECKSUM_STATUS = uint("isis.lsp.checksum.status", "Checksum Status").vals(&CK);
    ISIS_LSP_ERROR_METRIC = boolean("isis.lsp.error_metric", "Error metric").flag("Set", "Not set");
    ISIS_LSP_EXPENSE_METRIC = boolean("isis.lsp.expense_metric", "Expense metric").flag("Set", "Not set");
    ISIS_LSP_DELAY_METRIC = boolean("isis.lsp.delay_metric", "Delay metric").flag("Set", "Not set");
    ISIS_LSP_DEFAULT_METRIC = boolean("isis.lsp.default_metric", "Default metric").flag("Set", "Not set");
    ISIS_CSNP = proto("isis.csnp", "ISO 10589 ISIS Complete Sequence Numbers Protocol Data Unit", "ISIS CSNP");
    ISIS_CSNP_SOURCE_ID = string("isis.csnp.source_id", "Source-ID");
    ISIS_CSNP_SOURCE_CIRCUIT = bytes("isis.csnp.source_circuit", "Source-ID-Circuit");
    ISIS_PSNP = proto("isis.psnp", "ISO 10589 ISIS Partial Sequence Numbers Protocol Data Unit", "ISIS PSNP");
    ISIS_PSNP_SOURCE_ID = string("isis.psnp.source_id", "Source-ID");
    ISIS_PSNP_SOURCE_CIRCUIT = bytes("isis.psnp.source_circuit", "Source-ID-Circuit");
    ISIS_CSNP_PDU_LENGTH = uint("isis.csnp.pdu_length", "PDU length");
    ISIS_PSNP_PDU_LENGTH = uint("isis.psnp.pdu_length", "PDU length");
    ISIS_CSNP_START_LSP_ID = string("isis.csnp.start_lsp_id", "Start LSP-ID");
    ISIS_CSNP_END_LSP_ID = string("isis.csnp.end_lsp_id", "End LSP-ID");
    ISIS_HELLO_CLV_TYPE = uint("isis.hello.clv.type", "Type");
    ISIS_LSP_CLV_TYPE = uint("isis.lsp.clv.type", "Type");
    ISIS_CSNP_CLV_TYPE = uint("isis.csnp.clv.type", "Type");
    ISIS_PSNP_CLV_TYPE = uint("isis.psnp.clv.type", "Type");
    ISIS_HELLO_CLV_LENGTH = uint("isis.hello.clv.length", "Length");
    ISIS_LSP_CLV_LENGTH = uint("isis.lsp.clv.length", "Length");
    ISIS_CSNP_CLV_LENGTH = uint("isis.csnp.clv.length", "Length");
    ISIS_PSNP_CLV_LENGTH = uint("isis.psnp.clv.length", "Length");
    ISIS_HELLO_AREA_ADDRESS = bytes("isis.hello.area_address", "Area address");
    ISIS_LSP_AREA_ADDRESS = bytes("isis.lsp.area_address", "Area address");
    ISIS_LSP_EIS_NEIGHBORS_IS_NEIGHBOR = string("isis.lsp.eis_neighbors.is_neighbor", "IS Neighbor");
    ISIS_HELLO_IS_NEIGHBOR = mac("isis.hello.is_neighbor", "IS Neighbor");
    ISIS_HELLO_IID = uint("isis.hello.iid", "Instance Identifier");
    ISIS_LSP_IID = uint("isis.lsp.iid", "Instance Identifier");
    ISIS_CSNP_IID = uint("isis.csnp.iid", "Instance Identifier");
    ISIS_HELLO_SUPPORTED_ITID = uint("isis.hello.supported_itid", "Supported ITID");
    ISIS_LSP_SUPPORTED_ITID = uint("isis.lsp.supported_itid", "Supported ITID");
    ISIS_CSNP_SUPPORTED_ITID = uint("isis.csnp.supported_itid", "Supported ITID");
    ISIS_CSNP_LSP_SEQ_NUM = hex("isis.csnp.lsp_seq_num", "LSP Sequence Number", 8);
    ISIS_CSNP_LSP_REMAIN_LIFE = uint("isis.csnp.lsp_remain_life", "Remaining Lifetime");
    ISIS_CSNP_LSP_CHECKSUM = hex("isis.csnp.lsp_checksum", "LSP checksum", 4);
    ISIS_CSNP_LSP_ID = string("isis.csnp.lsp_id", "LSP-ID");
    ISIS_HELLO_CLV_AUTHENTICATION = bytes("isis.hello.clv_authentication", "Authentication");
    ISIS_LSP_AUTHENTICATION = bytes("isis.lsp.authentication", "Authentication");
    ISIS_CSNP_AUTHENTICATION = bytes("isis.csnp.authentication", "Authentication");
    ISIS_HELLO_CHECKSUM = hex("isis.hello.checksum", "Checksum", 4);
    ISIS_CSNP_CHECKSUM = hex("isis.csnp.checksum", "Checksum", 4);
    ISIS_HELLO_CHECKSUM_STATUS = uint("isis.hello.checksum.status", "Checksum Status").vals(&CK);
    ISIS_CSNP_CHECKSUM_STATUS = uint("isis.csnp.checksum.status", "Checksum Status").vals(&CK);
    ISIS_LSP_IP_REACHABILITY_IPV4_PREFIX = ipv4("isis.lsp.ip_reachability.ipv4_prefix", "IPv4 prefix");
    ISIS_HELLO_CLV_NLPID_NLPID = hex("isis.hello.clv_nlpid.nlpid", "NLPID", 2);
    ISIS_LSP_CLV_NLPID_NLPID = hex("isis.lsp.clv_nlpid.nlpid", "NLPID", 2);
    ISIS_HELLO_CLV_IPV4_INT_ADDR = ipv4("isis.hello.clv_ipv4_int_addr", "IPv4 interface address");
    ISIS_LSP_CLV_IPV4_INT_ADDR = ipv4("isis.lsp.clv_ipv4_int_addr", "IPv4 interface address");
    ISIS_HELLO_CLV_IPV6_INT_ADDR = ipv6("isis.hello.clv_ipv6_int_addr", "IPv6 interface address");
    ISIS_LSP_CLV_IPV6_INT_ADDR = ipv6("isis.lsp.clv_ipv6_int_addr", "IPv6 interface address");
    ISIS_HELLO_CLV_IP_AUTHENTICATION = string("isis.hello.clv_ip_authentication", "NLPID");
    ISIS_LSP_IP_AUTHENTICATION = string("isis.lsp.ip_authentication", "IP Authentication");
    ISIS_LSP_CLV_TE_ROUTER_ID = ipv4("isis.lsp.clv_te_router_id", "Traffic Engineering Router ID");
    ISIS_LSP_CLV_IPV6_TE_ROUTER_ID = ipv6("isis.lsp.clv_ipv6_te_router_id", "IPv6 TE Router ID");
    ISIS_LSP_HOSTNAME = string("isis.lsp.hostname", "Hostname");
    ISIS_HELLO_TRILL_NEIGHBOR_SNPA = string("isis.hello.trill_neighbor.snpa", "SNPA");
    ISIS_HELLO_CLV_RESTART_NEIGHBOR = string("isis.hello.clv_restart.neighbor", "Restarting Neighbor ID");
    ISIS_HELLO_CLV_MT = hex("isis.hello.clv_mt", "MT-ID", 4);
    ISIS_LSP_CLV_MT = hex("isis.lsp.clv_mt", "MT-ID", 4);
    ISIS_HELLO_NEIGHBOR_SYSTEMID = string("isis.hello.neighbor_systemid", "Neighbor SystemID");
    ISIS_LSP_EXT_IS_REACHABILITY_IS_NEIGHBOR_ID = string("isis.lsp.ext_is_reachability.is_neighbor_id", "IS neighbor ID");
    ISIS_LSP_MAXIMUM_LINK_BANDWIDTH = float("isis.lsp.maximum_link_bandwidth", "Maximum link bandwidth");
    ISIS_LSP_RESERVABLE_LINK_BANDWIDTH = float("isis.lsp.reservable_link_bandwidth", "Reservable link bandwidth");
    ISIS_LSP_EXT_IP_REACHABILITY_SUBCLVS_LENGTH = uint("isis.lsp.ext_ip_reachability.subclvs_length", "SubCLV Length");
    ISIS_LSP_EXT_IP_REACHABILITY_IPV4_PREFIX = ipv4("isis.lsp.ext_ip_reachability.ipv4_prefix", "IPv4 prefix");
    ISIS_LSP_IPV6_REACHABILITY_IPV6_PREFIX = ipv6("isis.lsp.ipv6_reachability.ipv6_prefix", "IPv6 prefix");
}
static CK: [(u64, &str); 4] = [(0, "Bad"), (1, "Good"), (2, "Unverified"), (3, "Not present")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&ISIS, isis).on(&[On(Llc, 0xfe), On(Eth, 0x22f4)])] };

/// System-id style string: dotted pairs, then ".pseudonode" and "-fragment".
fn sid(d: &[u8]) -> String {
    let mut s = String::new();
    for (i, x) in d.iter().enumerate() { if (6..=8).contains(&d.len()) { if i == 7 { s.push('-'); } else if i > 0 && i % 2 == 0 { s.push('.'); } } let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{x:02x}")); }
    s
}
fn sys<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R<String> { let d = b.bytes(o, n)?; let s = if cx.mode != Mode::Index { sid(d) } else { String::new() }; cx.add_str(f, b, o, n, &s); Ok(s) }

fn isis<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.u8(0)? != 0x83 { cx.protocol = "CLNP"; cx.data(b); return Ok(()); }
    let (h, t) = (b.u8(1)? as usize, b.u8(4)? & 0x1f); let il = match b.u8(3)? { 0 => 6, 255 => 0, x => x as usize };
    cx.info.clear(); cx.layer(&ISIS, b, 8); seq(cx, b, 0, &[(&ISIS_IRPD, 1), (&ISIS_LEN, 1), (&ISIS_VERSION, 1), (&ISIS_SYSID_LEN, 1)])?; cx.flags(b, 4, 1, &[(&ISIS_TYPE_RESERVED, 0xe0), (&ISIS_TYPE, 0x1f)])?; seq(cx, b, 5, &[(&ISIS_VERSION2, 1), (&ISIS_RESERVED, 1), (&ISIS_MAX_AREA_ADR, 1)])?;
    match ISIS_TYPE.lookup(t as u64) { Some(s) => info!(cx, "{s}"), None => { info!(cx, "Unknown (0x{t:x})"); return Ok(()); } }
    match t { 15..=17 => hello(cx, b, h, t, il), 18 | 20 => lsp(cx, b, h, il), _ => snp(cx, b, h, t < 26, il) }
}
fn hello<'a>(cx: &mut Cx<'a>, b: Buf<'a>, h: usize, t: u8, il: usize) -> R {
    cx.layer(&ISIS_HELLO, b.at(8), b.len().saturating_sub(8)); cx.flags(b, 8, 1, &[(&ISIS_HELLO_RESERVED, 0xfc), (&ISIS_HELLO_CIRCUIT_TYPE, 0x3)])?;
    let s = sys(cx, &ISIS_HELLO_SOURCE_ID, b, 9, il)?; info_add!(cx, ", System-ID: {s}");
    let o = seq(cx, b, 9 + il, &[(&ISIS_HELLO_HOLDING_TIMER, 2), (&ISIS_HELLO_PDU_LENGTH, 2)])?; let l = b.be16(o - 2)? as usize;
    if t == 17 { seq(cx, b, o, &[(&ISIS_HELLO_LOCAL_CIRCUIT_ID, 1)])?; } else { cx.flags(b, o, 1, &[(&ISIS_HELLO_PRIORITY, 0x7f), (&ISIS_HELLO_RESERVED, 0x80)])?; sys(cx, &ISIS_HELLO_LAN_ID, b, o + 1, il + 1)?; }
    tlvs(cx, b, h, l, 0, il)
}
fn lsp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, h: usize, il: usize) -> R {
    cx.layer(&ISIS_LSP, b.at(8), b.len().saturating_sub(8)); let l = b.be16(8)? as usize; seq(cx, b, 8, &[(&ISIS_LSP_PDU_LENGTH, 2), (&ISIS_LSP_REMAINING_LIFE, 2)])?;
    let s = sys(cx, &ISIS_LSP_LSP_ID, b, 12, il + 2)?; let o = 14 + il;
    if cx.wants_info() { info_add!(cx, ", LSP-ID: {s}, Sequence: 0x{:08x}, Lifetime: {:>5}s", b.be32(o)?, b.be16(10)?); }
    seq(cx, b, o, &[(&ISIS_LSP_SEQUENCE_NUMBER, 4)])?;
    if b.be16(o + 4)? == 0 { seq(cx, b, o + 4, &[(&ISIS_LSP_CHECKSUM, 2)])?; let n = last(cx); append!(cx, n, " [missing]"); cx.gen(&ISIS_LSP_CHECKSUM_STATUS, Value::U(3)); }
    else { cksum(cx, &ISIS_LSP_CHECKSUM, &ISIS_LSP_CHECKSUM_STATUS, b, o + 4, b.bytes(12, l.saturating_sub(12)).ok().map(fletcher))?; }
    let f = b.u8(o + 6)?; text!(cx, b, o + 6, 1, "Type block(0x{f:02x}): Partition Repair:{}, Attached bits:{}, Overload bit:{}, IS type:{}", f >> 7, f >> 3 & 15, f >> 2 & 1, f & 3); cx.open();
    cx.flags(b, o + 6, 1, &[(&ISIS_LSP_PARTITION_REPAIR, 0x80), (&ISIS_LSP_ATT, 0x78)])?; cx.open(); cx.add(&ISIS_LSP_ERROR_METRIC, b, o + 6, 1, Value::U((f >> 6 & 1) as u64)); cx.add(&ISIS_LSP_EXPENSE_METRIC, b, o + 6, 1, Value::U((f >> 5 & 1) as u64)); cx.add(&ISIS_LSP_DELAY_METRIC, b, o + 6, 1, Value::U((f >> 4 & 1) as u64)); cx.add(&ISIS_LSP_DEFAULT_METRIC, b, o + 6, 1, Value::U((f >> 3 & 1) as u64)); cx.close();
    cx.flags(b, o + 6, 1, &[(&ISIS_LSP_OVERLOAD, 0x4), (&ISIS_LSP_IS_TYPE, 0x3)])?; cx.close();
    tlvs(cx, b, h, l, 1, il)
}
fn snp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, h: usize, c: bool, il: usize) -> R {
    let l = b.be16(8)? as usize; let (p, f, g): (_, &'static Field, &'static Field) = if c { (&ISIS_CSNP, &ISIS_CSNP_SOURCE_ID, &ISIS_CSNP_SOURCE_CIRCUIT) } else { (&ISIS_PSNP, &ISIS_PSNP_SOURCE_ID, &ISIS_PSNP_SOURCE_CIRCUIT) };
    cx.layer(p, b.at(8), b.len().saturating_sub(8)); cx.be(if c { &ISIS_CSNP_PDU_LENGTH } else { &ISIS_PSNP_PDU_LENGTH }, b, 8, 2)?;
    sys(cx, f, b, 10, il)?; cx.bytes(g, b, 10 + il, 1)?; info_add!(cx, ", Source-ID: {}", sid(b.bytes(10, il + 1)?));
    if c { let o = 11 + il; let s = sys(cx, &ISIS_CSNP_START_LSP_ID, b, o, il + 2)?; let e = sys(cx, &ISIS_CSNP_END_LSP_ID, b, o + il + 2, il + 2)?; info_add!(cx, ", Start LSP-ID: {s}, End LSP-ID: {e}"); }
    tlvs(cx, b, h, l, if c { 2 } else { 3 }, il)
}
fn tname(t: u8, k: usize) -> &'static str {
    match (t, k) { (1, 0 | 1) => "Area address(es)", (2, 1) => "IS Reachability", (3, 1) => "ES Neighbor(s)", (4, 1) => "Partition Designated Level 2 IS", (5, 1) => "Prefix neighbors", (6, 0) => "IS Neighbor(s)", (7, _) => "Instance Identifier", (8, 0) => "Padding", (9, 2 | 3) => "LSP entries", (10, _) => "Authentication", (12, _) => "Checksum", (13, 1) => "Purge Originator ID", (14, 1) => "Originating neighbor buffer size", (16, 0) => "Reverse Metric", (22, 1) => "Extended IS reachability", (128, 1) => "IP Internal reachability", (129, 0 | 1) => "Protocols Supported", (130, 1) => "IP External reachability", (132, 0 | 1) => "IP Interface address(es)", (133, _) => "IP Authentication", (134, 1) => "Traffic Engineering Router ID", (135, 1) => "Extended IP Reachability", (137, 1) => "Hostname", (140, 1) => "IPv6 TE Router ID", (143, 0) => "MT Port Capability", (145, 0) => "TRILL Neighbor", (148, 0) => "BFD Enabled", (211, 0) => "Restart Signaling", (222, 1) => "Multi Topology IS Reachability", (229, 0 | 1) => "Multi Topology", (232, 0 | 1) => "IPv6 Interface address(es)", (233, 0) => "IPv6 Global Interface Address", (235, 1) => "Multi Topology Reachable IPv4 Prefixes", (236, 1) => "IPv6 reachability", (237, 1) => "Multi Topology Reachable IPv6 Prefixes", (240, 0) => "Point-to-point Adjacency State", (242, 1) => "Router Capability", _ => "Unknown code" }
}
fn tlvs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, h: usize, end: usize, k: usize, il: usize) -> R {
    static TY: [&Field; 4] = [&ISIS_HELLO_CLV_TYPE, &ISIS_LSP_CLV_TYPE, &ISIS_CSNP_CLV_TYPE, &ISIS_PSNP_CLV_TYPE]; static LN: [&Field; 4] = [&ISIS_HELLO_CLV_LENGTH, &ISIS_LSP_CLV_LENGTH, &ISIS_CSNP_CLV_LENGTH, &ISIS_PSNP_CLV_LENGTH];
    let mut o = h;
    while o + 2 <= end {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize); if o + 2 + l > end { return Err(Short); } b.bytes(o + 2, l)?;
        text!(cx, b, o, 2 + l, "{} (t={t}, l={l})", tname(t, k)); cx.open(); cx.be(TY[k], b, o, 1)?; cx.be(LN[k], b, o + 1, 1)?;
        let r = tlv(cx, b, b.sub(o + 2, l), o + 2, t, l, k, il, end); cx.close(); r?; o += 2 + l;
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn tlv<'a>(cx: &mut Cx<'a>, all: Buf<'a>, b: Buf<'a>, at: usize, t: u8, l: usize, k: usize, il: usize, end: usize) -> R {
    macro_rules! pick { ($(& $f:ident)*) => { [$(&$f),*][k] } }
    let mut o = 0;
    match (t, k) {
        (1, 0 | 1) => while o < l { let n = b.u8(o)? as usize; b.bytes(o + 1, n)?; let f = pick!(&ISIS_HELLO_AREA_ADDRESS &ISIS_LSP_AREA_ADDRESS); let i = cx.bytes(f, b, o, n + 1).map(|_| last(cx))?; if cx.full() { let d = b.bytes(o + 1, n)?; let mut s = String::new(); for (j, x) in d.iter().enumerate() { if j % 2 == 1 { s.push('.'); } s.push_str(&format!("{x:02x}")); } label!(cx, i, "Area address ({n}): {s}"); } o += 1 + n; },
        (2, 1) if l > 0 => { seq(cx, b, 0, &[(&ISIS_LSP_IS_VIRTUAL, 1)])?; o = 1; while o < l { text!(cx, b, o, 5 + il, "IS Neighbor: {}", sid(b.bytes(o + 4, il + 1)?)); cx.open(); cx.flags(b, o, 1, &[(&ISIS_LSP_EIS_NEIGHBORS_DEFAULT_METRIC, 0x3f), (&ISIS_LSP_EIS_NEIGHBORS_DEFAULT_METRIC_IE, 0x40)])?; cx.flags(b, o + 1, 1, &[(&ISIS_LSP_EIS_NEIGHBORS_DELAY_METRIC, 0x3f), (&ISIS_LSP_DELAY_METRIC_SUPPORTED, 0x80), (&ISIS_LSP_EIS_NEIGHBORS_DELAY_METRIC_IE, 0x40)])?; cx.flags(b, o + 2, 1, &[(&ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC, 0x3f), (&ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC_SUPPORTED, 0x80), (&ISIS_LSP_EIS_NEIGHBORS_EXPENSE_METRIC_IE, 0x40)])?; cx.flags(b, o + 3, 1, &[(&ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC, 0x3f), (&ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC_SUPPORTED, 0x80), (&ISIS_LSP_EIS_NEIGHBORS_ERROR_METRIC_IE, 0x40)])?; sys(cx, &ISIS_LSP_EIS_NEIGHBORS_IS_NEIGHBOR, b, o + 4, il + 1)?; cx.close(); o += 5 + il; } }
        (6, 0) if l % 6 == 0 => while o < l { cx.mac(&ISIS_HELLO_IS_NEIGHBOR, b, o)?; o += 6; },
        (7, _) if l >= 2 => { cx.be(pick!(&ISIS_HELLO_IID &ISIS_LSP_IID &ISIS_CSNP_IID &ISIS_CSNP_IID), b, 0, 2)?; o = 2; while o + 2 <= l { cx.be(pick!(&ISIS_HELLO_SUPPORTED_ITID &ISIS_LSP_SUPPORTED_ITID &ISIS_CSNP_SUPPORTED_ITID &ISIS_CSNP_SUPPORTED_ITID), b, o, 2)?; o += 2; } }
        (9, 2 | 3) => while o < l { text!(cx, b, o, 10 + il, "LSP Entry"); cx.open(); let id = o + 2; cx.be(if k == 2 { &ISIS_CSNP_LSP_SEQ_NUM } else { &ISIS_CSNP_LSP_SEQ_NUM }, b, o + 4 + il, 4)?; cx.be(if k == 2 { &ISIS_CSNP_LSP_REMAIN_LIFE } else { &ISIS_CSNP_LSP_REMAIN_LIFE }, b, o, 2)?; cx.be(if k == 2 { &ISIS_CSNP_LSP_CHECKSUM } else { &ISIS_CSNP_LSP_CHECKSUM }, b, o + 8 + il, 2)?; cx.close(); sys(cx, if k == 2 { &ISIS_CSNP_LSP_ID } else { &ISIS_CSNP_LSP_ID }, b, id, il + 2)?; o += 10 + il; },
        (10, _) => {
            let f = pick!(&ISIS_HELLO_CLV_AUTHENTICATION &ISIS_LSP_AUTHENTICATION &ISIS_CSNP_AUTHENTICATION &ISIS_CSNP_AUTHENTICATION);
            match b.u8(0)? { 1 if l > 1 => { text!(cx, b, 0, l, "clear text (1), password (length {}) = {}", l - 1, cx.utf8(b.bytes(1, l - 1)?)); } 54 if l == 17 => { cx.bytes(f, b, 1, 16)?; } 3 if l >= 3 => { seq(cx, b, 1, &[(&ISIS_CLV_KEY_ID, 2)])?; if matches!(l - 3, 20 | 28 | 32 | 48 | 64) { cx.bytes(f, b, 3, l - 3)?; } } _ => {} }
        }
        (12, 0 | 2 | 3) if l == 2 => { let v = b.be16(0)?; let ok = (v != 0).then(|| { let _ = at; all.bytes(0, end).is_ok_and(fletcher) }); cksum(cx, pick!(&ISIS_HELLO_CHECKSUM &ISIS_LSP_CHECKSUM &ISIS_CSNP_CHECKSUM &ISIS_CSNP_CHECKSUM), pick!(&ISIS_HELLO_CHECKSUM_STATUS &ISIS_LSP_CHECKSUM_STATUS &ISIS_CSNP_CHECKSUM_STATUS &ISIS_CSNP_CHECKSUM_STATUS), b, 0, ok)?; if ok.is_none() { let n = cx.nodes.len(); if n > 0 { cx.nodes[n - 1].val = Value::U(3); } } }
        (22, 1) => while o < l { o += isn(cx, b, o, il)?; },
        (222, 1) => { mt(cx, b)?; o = 2; while o < l { o += isn(cx, b, o, il)?; } }
        (128 | 130, 1) => while o < l {
            let (a, m) = (b.arr::<4>(o + 4)?, b.be32(o + 8)?); let n = cx.add(&ISIS_LSP_IP_REACHABILITY_IPV4_PREFIX, b, o, 12, Value::Ip4(a)); if m.leading_ones() == m.count_ones() { append!(cx, n, "/{}", m.count_ones()); } else { append!(cx, n, " mask {}", v4(m.to_be_bytes())); } cx.open();
            cx.flags(b, o, 1, &[(&ISIS_LSP_IP_REACHABILITY_DEFAULT_METRIC, 0x3f), (&ISIS_LSP_IP_REACHABILITY_DEFAULT_METRIC_IE, 0x40), (&ISIS_LSP_IP_REACHABILITY_DISTRIBUTION, 0x80)])?; cx.flags(b, o + 1, 1, &[(&ISIS_LSP_IP_REACHABILITY_DELAY_METRIC, 0x3f), (&ISIS_LSP_IP_REACHABILITY_DELAY_METRIC_SUPPORT, 0x80), (&ISIS_LSP_IP_REACHABILITY_DELAY_METRIC_IE, 0x40)])?; cx.flags(b, o + 2, 1, &[(&ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC, 0x3f), (&ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC_SUPPORT, 0x80), (&ISIS_LSP_IP_REACHABILITY_EXPENSE_METRIC_IE, 0x40)])?; cx.flags(b, o + 3, 1, &[(&ISIS_LSP_IP_REACHABILITY_ERROR_METRIC, 0x3f), (&ISIS_LSP_IP_REACHABILITY_ERROR_METRIC_SUPPORT, 0x80), (&ISIS_LSP_IP_REACHABILITY_ERROR_METRIC_IE, 0x40)])?; cx.close(); o += 12;
        },
        (129, 0 | 1) => while o < l { cx.be(if k == 0 { &ISIS_HELLO_CLV_NLPID_NLPID } else { &ISIS_LSP_CLV_NLPID_NLPID }, b, o, 1)?; o += 1; },
        (132, 0 | 1) => while o < l { cx.ip4(if k == 0 { &ISIS_HELLO_CLV_IPV4_INT_ADDR } else { &ISIS_LSP_CLV_IPV4_INT_ADDR }, b, o)?; o += 4; },
        (232 | 233, 0 | 1) => while o < l { cx.ip6(if k == 0 { &ISIS_HELLO_CLV_IPV6_INT_ADDR } else { &ISIS_LSP_CLV_IPV6_INT_ADDR }, b, o)?; o += 16; },
        (133, 0 | 1) => { cx.str(if k == 0 { &ISIS_HELLO_CLV_IP_AUTHENTICATION } else { &ISIS_LSP_IP_AUTHENTICATION }, b, 0, l)?; }
        (134, 1) if l == 4 => { cx.ip4(&ISIS_LSP_CLV_TE_ROUTER_ID, b, 0)?; }
        (14, 1) if l == 2 => { seq(cx, b, 0, &[(&ISIS_LSP_ORIGINATING_LSP_BUFFER_SIZE, 2)])?; }
        (140, 1) if l == 16 => { cx.ip6(&ISIS_LSP_CLV_IPV6_TE_ROUTER_ID, b, 0)?; }
        (135, 1) => while o < l { o += ip4(cx, b, o)?; },
        (235, 1) => { mt(cx, b)?; o = 2; while o < l { o += ip4(cx, b, o)?; } }
        (236, 1) => while o < l { o += ip6(cx, b, o)?; },
        (237, 1) => { mt(cx, b)?; o = 2; while o < l { o += ip6(cx, b, o)?; } }
        (137, 1) => { cx.str(&ISIS_LSP_HOSTNAME, b, 0, l)?; }
        (145, 0) if l > 1 => { let n = match b.u8(0)? & 31 { 0 => 6, x => x as usize }; cx.flags(b, 0, 1, &[(&ISIS_HELLO_TRILL_NEIGHBOR_SF, 0x80), (&ISIS_HELLO_TRILL_NEIGHBOR_LF, 0x40), (&ISIS_HELLO_TRILL_NEIGHBOR_SIZE, 0x1f)])?; o = 1; while o < l { cx.flags(b, o, 1, &[(&ISIS_HELLO_TRILL_NEIGHBOR_FF, 0x80), (&ISIS_HELLO_TRILL_NEIGHBOR_OF, 0x40), (&ISIS_HELLO_TRILL_NEIGHBOR_RESERVED, 0x3f)])?; seq(cx, b, o + 1, &[(&ISIS_HELLO_TRILL_NEIGHBOR_MTU, 2)])?; sys(cx, &ISIS_HELLO_TRILL_NEIGHBOR_SNPA, b, o + 3, n)?; o += 3 + n; } }
        (148, 0) => while o < l { cx.flags(b, o, 2, &[(&ISIS_HELLO_MTID, 0xfff)])?; seq(cx, b, o + 2, &[(&ISIS_HELLO_BFD_ENABLED_NLPID, 1)])?; o += 3; },
        (211, 0) if l > 0 => { seq(cx, b, 0, &[(&ISIS_HELLO_CLV_RESTART_FLAGS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&ISIS_HELLO_CLV_RESTART_FLAGS_SA, 0x4), (&ISIS_HELLO_CLV_RESTART_FLAGS_RA, 0x2), (&ISIS_HELLO_CLV_RESTART_FLAGS_RR, 0x1)])?; cx.close(); if l >= 3 { seq(cx, b, 1, &[(&ISIS_HELLO_CLV_RESTART_REMAIN_TIME, 2)])?; } if l > 3 { sys(cx, &ISIS_HELLO_CLV_RESTART_NEIGHBOR, b, 3, il)?; } }
        (229, 0 | 1) => while o < l {
            let v = b.be16(o)?; let n = cx.add(if k == 0 { &ISIS_HELLO_CLV_MT } else { &ISIS_LSP_CLV_MT }, b, o, 2, Value::U(v as u64));
            label!(cx, n, "{} (0x{:03x}){}{}", match v & 0xfff { 0 => "IPv4 Unicast Topology", 1 => "IPv4 In-Band Management Topology", 2 => "IPv6 Unicast Topology", 3 => "IPv4 Multicast Topology", 4 => "IPv6 Multicast Topology", 5 => "IPv6 In-Band Management Topology", _ => "Unknown Topology" }, v & 0xfff, if v & 0x8000 != 0 { ", Overload bit set" } else { "" }, if v & 0x4000 != 0 { ", ATT bit set" } else { "" }); o += 2;
        },
        (240, 0) if l > 0 => { seq(cx, b, 0, &[(&ISIS_HELLO_ADJACENCY_STATE, 1)])?; if l >= 5 { seq(cx, b, 1, &[(&ISIS_HELLO_EXTENDED_LOCAL_CIRCUIT_ID, 4)])?; } if l >= 5 + il { sys(cx, &ISIS_HELLO_NEIGHBOR_SYSTEMID, b, 5, il)?; } if l >= 9 + il { seq(cx, b, 5 + il, &[(&ISIS_HELLO_NEIGHBOR_EXTENDED_LOCAL_CIRCUIT_ID, 4)])?; } }
        (8, 0) => {}
        _ => {}
    }
    Ok(())
}
static MT: [(u64, &str); 6] = [(0, "Standard topology"), (1, "IPv4 In-Band Management"), (2, "IPv6 routing topology"), (3, "IPv4 multicast topology"), (4, "IPv6 multicast topology"), (5, "IPv6 in-band management")];
fn mt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let v = b.be16(0)? & 0xfff; text!(cx, b, 0, 2, "Topology ID: {} ({v})", MT.iter().find(|x| x.0 == v as u64).map_or("Unknown", |x| x.1)); Ok(()) }
fn isn<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, il: usize) -> R<usize> {
    let i = sys(cx, &ISIS_LSP_EXT_IS_REACHABILITY_IS_NEIGHBOR_ID, b, o, il + 1).map(|_| ())?; let _ = i; cx.open(); let q = seq(cx, b, o + il + 1, &[(&ISIS_LSP_EXT_IS_REACHABILITY_METRIC, 3), (&ISIS_LSP_EXT_IS_REACHABILITY_SUBCLVS_LENGTH, 1)])?;
    let e = q + b.u8(q - 1)? as usize; let mut p = q;
    while p < e {
        let (t, l) = (b.u8(p)?, b.u8(p + 1)? as usize); b.bytes(p, 2 + l)?; text!(cx, b, p, 2 + l, "subTLV: {} (c={t}, l={l})", name(&ISIS_LSP_EXT_IS_REACHABILITY_CODE, t as u64)); cx.open(); seq(cx, b, p, &[(&ISIS_LSP_EXT_IS_REACHABILITY_CODE, 1), (&ISIS_LSP_EXT_IS_REACHABILITY_LENGTH, 1)])?; let v = p + 2;
        match (t, l) { (4, 8) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_LINK_LOCAL_IDENTIFIER, 4), (&ISIS_LSP_EXT_IS_REACHABILITY_LINK_REMOTE_IDENTIFIER, 4)])?; } (6, 4) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_IPV4_INTERFACE_ADDRESS, 4)])?; } (8, 4) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_IPV4_NEIGHBOR_ADDRESS, 4)])?; } (12, 16) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_IPV6_INTERFACE_ADDRESS, 16)])?; } (13, 16) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_IPV6_NEIGHBOR_ADDRESS, 16)])?; } (18, 3) => { seq(cx, b, v, &[(&ISIS_LSP_EXT_IS_REACHABILITY_TRAFFIC_ENGINEERING_DEFAULT_METRIC, 3)])?; }
            (9 | 10, 4) => { let x = f32::from_bits(b.be32(v)?); cx.add(if t == 9 { &ISIS_LSP_MAXIMUM_LINK_BANDWIDTH } else { &ISIS_LSP_RESERVABLE_LINK_BANDWIDTH }, b, v, 4, Value::F(x as f64 * 8.0 / 1e6)); }
            _ => {} }
        cx.close(); p += 2 + l;
    }
    cx.close(); Ok(e - o)
}
fn subs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut q: usize) -> R<usize> { let n = cx.be(&ISIS_LSP_EXT_IP_REACHABILITY_SUBCLVS_LENGTH, b, q, 1)? as usize; q += 1; let e = q + n; while q < e { seq(cx, b, q, &[(&ISIS_LSP_EXT_IP_REACHABILITY_CODE, 1), (&ISIS_LSP_EXT_IP_REACHABILITY_LENGTH, 1)])?; q += 2 + b.u8(q + 1)? as usize; } Ok(e) }
fn ip4<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let c = b.u8(o + 4)?; let l = c & 63; if l > 32 { return Err(Short); } let n = (l as usize).div_ceil(8); let mut a = [0u8; 4]; a[..n].copy_from_slice(b.bytes(o + 5, n)?);
    text!(cx, b, o, 5 + n, "Ext. IP Reachability: {}/{l}", v4(a)); cx.open(); seq(cx, b, o, &[(&ISIS_LSP_EXT_IP_REACHABILITY_METRIC, 4)])?; cx.flags(b, o + 4, 1, &[(&ISIS_LSP_EXT_IP_REACHABILITY_DISTRIBUTION, 0x80), (&ISIS_LSP_EXT_IP_REACHABILITY_SUBTLV, 0x40), (&ISIS_LSP_EXT_IP_REACHABILITY_PREFIX_LENGTH, 0x3f)])?;
    cx.add(&ISIS_LSP_EXT_IP_REACHABILITY_IPV4_PREFIX, b, o + 5, n, Value::Ip4(a)); let mut e = o + 5 + n; if c & 0x40 != 0 { e = subs(cx, b, e)?; } cx.close(); Ok(e - o)
}
fn ip6<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let (c, l) = (b.u8(o + 4)?, b.u8(o + 5)?); if l > 128 { return Err(Short); } let n = (l as usize).div_ceil(8); let mut a = [0u8; 16]; a[..n].copy_from_slice(b.bytes(o + 6, n)?);
    text!(cx, b, o, 6 + n, "IPv6 Reachability: {}/{l}", v6(a)); cx.open(); seq(cx, b, o, &[(&ISIS_LSP_IPV6_REACHABILITY_METRIC, 4)])?; cx.flags(b, o + 4, 1, &[(&ISIS_LSP_IPV6_REACHABILITY_DISTRIBUTION, 0x80), (&ISIS_LSP_IPV6_REACHABILITY_DISTRIBUTION_INTERNAL, 0x40), (&ISIS_LSP_IPV6_REACHABILITY_SUBTLV, 0x20), (&ISIS_LSP_IPV6_REACHABILITY_RESERVED_BITS, 0x1f)])?; seq(cx, b, o + 5, &[(&ISIS_LSP_IPV6_REACHABILITY_PREFIX_LENGTH, 1)])?;
    cx.add(&ISIS_LSP_IPV6_REACHABILITY_IPV6_PREFIX, b, o + 6, n, Value::Ip6(a)); let mut e = o + 6 + n; if c & 0x20 != 0 { e = subs(cx, b, e)?; } cx.close(); Ok(e - o)
}
