//! NetFlow v1/v5/v7/v9 (RFC 3954) and IPFIX (RFC 7011/7012). Templates are kept per conversation.
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};
use std::collections::HashMap;

const APP: &[(u64, &str)] = &[(1, "IANA-L3"), (2, "PANA-L3"), (3, "IANA-L4"), (4, "PANA-L4"), (6, "USER-Defined"), (12, "PANA-L2"), (13, "PANA-L7"), (18, "ETHERTYPE"), (19, "LLC"), (20, "PANA-L7-PEN")];
const FWD: &[(u64, &str)] = &[(0, "Unknown"), (1, "Forward"), (2, "Drop"), (3, "Consumed")];
fields! {
    CFLOW = proto("cflow", "Cisco NetFlow/IPFIX", "CFLOW");
    VER = uint("cflow.version", "Version");
    LEN = uint("cflow.len", "Length");
    COUNT = uint("cflow.count", "Count");
    UPTIME = duration("cflow.sysuptime", "SysUptime");
    XTIME = uint("cflow.exporttime", "ExportTime");
    STAMP = time("cflow.timestamp", "Timestamp");
    SECS = uint("cflow.unix_secs", "CurrentSecs");
    NSECS = uint("cflow.unix_nsecs", "CurrentNSecs");
    SMODE = uint("cflow.samplingmode", "SamplingMode").vals(&[(0, "No sampling mode configured"), (1, "Packet Interval sampling mode configured"), (2, "Random sampling mode configured")]);
    SRATE = uint("cflow.samplerate", "SampleRate");
    SEQ = uint("cflow.sequence", "FlowSequence");
    SOURCE = uint("cflow.source_id", "SourceId");
    SETID = uint("cflow.flowset_id", "FlowSet Id");
    SETLEN = uint("cflow.flowset_length", "FlowSet Length");
    T_N = uint("cflow.template_field_count", "Field Count");
    T_T = uint("cflow.template_field_type", "Type").vals_fn(ie_name);
    T_L = uint("cflow.template_field_length", "Length");
    T_TOT = uint("cflow.template_ipfix_total_field_count", "Total Field Count");
    T_SC = uint("cflow.template_ipfix_scope_field_count", "Scope Field Count");
    T_PEN = boolean("cflow.template_ipfix_pen_provided", "Pen provided").flag("Yes", "No");
    T_X = uint("cflow.template_ipfix_field_type", "Type").vals_fn(ie_name);
    T_E = uint("cflow.template_ipfix_field_type_enterprise", "Type");
    T_P = uint("cflow.template_ipfix_field_pen", "PEN").vals_fn(super::dhcp::enterprise);
    O_SL = uint("cflow.option_scope_length", "Option Scope Length");
    O_L = uint("cflow.option_length", "Option Length");
    O_T = uint("cflow.scope_field_type", "Scope Type").vals(SCOPE);
    S_SYS = bytes("cflow.scope_system", "ScopeSystem");
    S_IF = uint("cflow.scope_interface", "ScopeInterface");
    S_LC = uint("cflow.scope_linecard", "ScopeLinecard");
    S_CA = bytes("cflow.scope_cache", "ScopeCache");
    S_TM = bytes("cflow.scope_template", "ScopeTemplate");
    PAD = bytes("cflow.padding", "Padding");
    UNKF = bytes("cflow.unknown_field_type", "Unknown Field Type");
    PEN = bytes("cflow.pie.unknown", "Enterprise Private entry");
    DELTA = duration("cflow.timedelta", "Duration");
    FIN = boolean("cflow.tcpflags.fin", "FIN").flag("Used", "Not used");
    SYN = boolean("cflow.tcpflags.syn", "SYN").flag("Used", "Not used");
    RST = boolean("cflow.tcpflags.rst", "RST").flag("Used", "Not used");
    PSH = boolean("cflow.tcpflags.psh", "PSH").flag("Used", "Not used");
    ACK = boolean("cflow.tcpflags.ack", "ACK").flag("Used", "Not used");
    URG = boolean("cflow.tcpflags.urg", "URG").flag("Used", "Not used");
    ECE = boolean("cflow.tcpflags.ece", "ECN Echo").flag("Used", "Not used");
    CWR = boolean("cflow.tcpflags.cwr", "CWR").flag("Used", "Not used");
    NS = boolean("cflow.tcpflags.ns", "ECN Nonce Sum").flag("Used", "Not used");
    TRES = hex("cflow.tcpflags.reserved", "Reserved", 2);
    TZERO = hex("cflow.tcpflags.zero", "Zero (Header Length)", 4);
    ROUTERSC = ipv4("cflow.routersc", "Router Shortcut");
    FLAGS = hex("cflow.flags", "Export Flags", 2);
    FS = uint("cflow.forwarding_status", "ForwardingStatus").vals(FWD);
    FS_U = uint("cflow.forwarding_status_unknown_code", "ForwardingStatusUnknown").vals(&[(0, "Unknown")]);
    FS_F = uint("cflow.forwarding_status_forward_code", "ForwardingStatusForwardCode").vals(&[(0, "Unknown"), (1, "Fragmented"), (2, "Not Fragmented")]);
    FS_D = uint("cflow.forwarding_status_drop_code", "ForwardingStatusDropCode").vals(&[(0, "Unknown"), (1, "ACL deny"), (2, "ACL drop"), (3, "Unroutable"), (4, "Adjacency"), (5, "Fragmentation and DF set"), (6, "Bad header checksum"), (7, "Bad total length"), (8, "Bad header length"), (9, "Bad TTL"), (10, "Policer"), (11, "WRED"), (12, "RPF"), (13, "For us"), (14, "Bad output interface"), (15, "Hardware")]);
    FS_C = uint("cflow.forwarding_status_consume_code", "ForwardingStatusConsumeCode").vals(&[(0, "Unknown"), (1, "Punt Adjacency"), (2, "Incomplete Adjacency"), (3, "For us")]);
    APPE = uint("cflow.appl_id.classification_engine_id", "Classification Engine ID").vals(APP);
    M_L = uint("cflow.mpls_label", "MPLS label");
    M_E = uint("cflow.mpls_exp", "MPLS experimental bits");
    M_B = boolean("cflow.mpls_bos", "MPLS Bottom of Stack").flag("Bottom-of-Stack", "Not Bottom-of-Stack");
    TFRAME = framenum("cflow.template_frame", "Template Frame");
    SLEN = uint("cflow.string_len_short", "String_len_short");
    OCTETS = uint("cflow.octets", "Octets");
    PACKETS = uint("cflow.packets", "Packets");
    FLOWS = uint("cflow.flows", "Flows");
    PROTO = uint("cflow.protocol", "Protocol").vals_fn(ip_proto);
    TOS = hex("cflow.tos", "IP ToS", 2);
    TCPFLAGS = hex("cflow.tcpflags", "TCP Flags", 2);
    SRCPORT = uint("cflow.srcport", "SrcPort");
    SRCADDR = ipv4("cflow.srcaddr", "SrcAddr");
    SRCMASK = uint("cflow.srcmask", "SrcMask");
    INPUTINT = uint("cflow.inputint", "InputInt");
    DSTPORT = uint("cflow.dstport", "DstPort");
    DSTADDR = ipv4("cflow.dstaddr", "DstAddr");
    DSTMASK = uint("cflow.dstmask", "DstMask");
    OUTPUTINT = uint("cflow.outputint", "OutputInt");
    NEXTHOP = ipv4("cflow.nexthop", "NextHop");
    SRCAS = uint("cflow.srcas", "SrcAS");
    DSTAS = uint("cflow.dstas", "DstAS");
    BGPNEXTHOP = ipv4("cflow.bgpnexthop", "BGPNextHop");
    MULPACKETS = uint("cflow.mulpackets", "MulticastPackets");
    MULOCTETS = uint("cflow.muloctets", "MulticastOctets");
    TIMEEND = duration("cflow.timeend", "EndTime");
    TIMESTART = duration("cflow.timestart", "StartTime");
    POST_OCTETS = uint("cflow.post_octets", "Post Octets");
    POST_PACKETS = uint("cflow.post_packets", "Post Packets");
    LENGTH_MIN = uint("cflow.length_min", "MinLength");
    LENGTH_MAX = uint("cflow.length_max", "MaxLength");
    SRCADDRV6 = ipv6("cflow.srcaddrv6", "SrcAddr");
    DSTADDRV6 = ipv6("cflow.dstaddrv6", "DstAddr");
    SRCMASKV6 = uint("cflow.srcmaskv6", "SrcMask");
    DSTMASKV6 = uint("cflow.dstmaskv6", "DstMask");
    IPV6FLOWLABEL = uint("cflow.ipv6flowlabel", "ipv6FlowLabel");
    ICMP_TYPE_CODE_IPV4 = hex("cflow.icmp_type_code_ipv4", "ICMP Type", 4);
    IGMP_TYPE = uint("cflow.igmp_type", "IGMP Type");
    SAMPLING_INTERVAL = uint("cflow.sampling_interval", "Sampling interval");
    SAMPLING_ALGORITHM = uint("cflow.sampling_algorithm", "Sampling algorithm").vals(&[(0, "No sampling mode configured"), (1, "Deterministic sampling"), (2, "Random sampling")]);
    FLOW_ACTIVE_TIMEOUT = uint("cflow.flow_active_timeout", "Flow active timeout");
    FLOW_INACTIVE_TIMEOUT = uint("cflow.flow_inactive_timeout", "Flow inactive timeout");
    ENGINE_TYPE = uint("cflow.engine_type", "EngineType").vals(&[(0, "RP"), (1, "VIP/Linecard"), (2, "PFC/DFC")]);
    ENGINE_ID = uint("cflow.engine_id", "EngineId");
    OCTETSEXP = uint("cflow.octetsexp", "OctetsExp");
    PACKETSEXP = uint("cflow.packetsexp", "PacketsExp");
    FLOWSEXP = uint("cflow.flowsexp", "FlowsExp");
    SRCPREFIX = ipv4("cflow.srcprefix", "SrcPrefix");
    DSTPREFIX = ipv4("cflow.dstprefix", "DstPrefix");
    TOPLABELTYPE = uint("cflow.toplabeltype", "TopLabelType").vals(&[(0, "Unknown"), (1, "TE-MIDPT"), (2, "ATOM"), (3, "VPN"), (4, "BGP"), (5, "LDP")]);
    TOPLABELADDR = ipv4("cflow.toplabeladdr", "TopLabelAddr");
    SAMPLER_ID = uint("cflow.sampler_id", "SamplerID");
    SAMPLER_MODE = uint("cflow.sampler_mode", "SamplerMode");
    SAMPLER_RANDOM_INTERVAL = uint("cflow.sampler_random_interval", "SamplerRandomInterval");
    FLOW_CLASS = uint("cflow.flow_class", "FlowClass");
    TTL_MIN = uint("cflow.ttl_min", "MinTTL");
    TTL_MAX = uint("cflow.ttl_max", "MaxTTL");
    FRAG_IDENT = uint("cflow.frag_ident", "fragIdent");
    POST_TOS = hex("cflow.post_tos", "Post IP ToS", 2);
    SRCMAC = mac("cflow.srcmac", "Source Mac Address");
    POST_DSTMAC = mac("cflow.post_dstmac", "Post Destination Mac Address");
    VLANID = uint("cflow.vlanid", "Vlan Id");
    POST_VLANID = uint("cflow.post_vlanid", "Post Vlan Id");
    IP_VERSION = uint("cflow.ip_version", "IPVersion");
    DIRECTION = uint("cflow.direction", "Direction").vals(&[(0, "Ingress"), (1, "Egress")]);
    NEXTHOPV6 = ipv6("cflow.nexthopv6", "NextHop");
    BGPNEXTHOPV6 = ipv6("cflow.bgpnexthopv6", "BGPNextHop");
    IPV6_EXTHDR = hex("cflow.ipv6_exthdr", "IPv6 Extension Headers", 8);
    DSTMAC = mac("cflow.dstmac", "Destination Mac Address");
    POST_SRCMAC = mac("cflow.post_srcmac", "Post Source Mac Address");
    IF_NAME = string("cflow.if_name", "IfName");
    IF_DESCR = string("cflow.if_descr", "IfDescr");
    SAMPLER_NAME = string("cflow.sampler_name", "SamplerName");
    PERMANENT_OCTETS = uint("cflow.permanent_octets", "Permanent Octets");
    PERMANENT_PACKETS = uint("cflow.permanent_packets", "Permanent Packets");
    FRAGMENT_OFFSET = uint("cflow.fragment_offset", "Fragment Offset");
    FORWARDING_STATUS = uint("cflow.forwarding_status", "ForwardingStatus");
    MPLS_VPN_RD = bytes("cflow.mpls_vpn_rd", "MPLS VPN RD");
    MPLS_TOP_LABEL_PREFIX_LENGTH = uint("cflow.mpls_top_label_prefix_length", "MPLS Top Label Prefix Length");
    SRC_TRAFFIC_INDEX = uint("cflow.src_traffic_index", "Src Traffic Index");
    DST_TRAFFIC_INDEX = uint("cflow.dst_traffic_index", "Dst Traffic Index");
    APPL_DESC = string("cflow.appl_desc", "ApplicationDesc");
    APPL_ID_SELECTOR_ID = bytes("cflow.appl_id.selector_id", "Selector ID");
    APPL_NAME = string("cflow.appl_name", "ApplicationName");
    POST_IP_DIFF_SERV_CODE_POINT = uint("cflow.post_ip_diff_serv_code_point", "Post Ip Diff Serv Code Point");
    MULTICAST_REPLICATION_FACTOR = uint("cflow.multicast_replication_factor", "Multicast Replication Factor");
    CLASSIFICATION_ENGINE_ID = uint("cflow.classification_engine_id", "Classification Engine Id").vals(APP);
    PEER_DSTAS = uint("cflow.peer_dstas", "PeerDstAS");
    PEER_SRCAS = uint("cflow.peer_srcas", "PeerSrcAS");
    EXPORTER_ADDR = ipv4("cflow.exporter_addr", "ExporterAddr");
    EXPORTER_ADDR_V6 = ipv6("cflow.exporter_addr_v6", "ExporterAddr");
    DROP_OCTETS = uint("cflow.drop_octets", "Dropped Octets");
    DROP_PACKETS = uint("cflow.drop_packets", "Dropped Packets");
    DROP_TOTAL_OCTETS = uint("cflow.drop_total_octets", "Dropped Total Octets");
    DROP_TOTAL_PACKETS = uint("cflow.drop_total_packets", "Dropped Total Packets");
    FLOW_END_REASON = uint("cflow.flow_end_reason", "Flow End Reason").vals(&[(1, "Idle timeout"), (2, "Active timeout"), (3, "End of Flow detected"), (4, "Forced end"), (5, "Lack of resources")]);
    COMMON_PROPERTIES_ID = uint("cflow.common_properties_id", "Common Properties Id");
    OBSERVATION_POINT_ID = uint("cflow.observation_point_id", "Observation Point Id");
    TOPLABELADDR_V6 = ipv6("cflow.toplabeladdr_v6", "TopLabelAddr V6");
    PORT_ID = uint("cflow.port_id", "Port Id");
    MP_ID = uint("cflow.mp_id", "Metering Process Id");
    FLOW_EXPORTER = uint("cflow.flow_exporter", "FlowExporter");
    WLAN_CHANNEL_ID = uint("cflow.wlan_channel_id", "Wireless LAN Channel Id");
    WLAN_SSID = string("cflow.wlan_ssid", "Wireless LAN SSId");
    FLOW_ID = uint("cflow.flow_id", "Flow Id");
    OD_ID = uint("cflow.od_id", "Observation Domain Id");
    ABSTIMESTART = time("cflow.abstimestart", "StartTime");
    ABSTIMEEND = time("cflow.abstimeend", "EndTime");
    SYS_INIT_TIME = time("cflow.sys_init_time", "System Init Time");
    IGNORE_PACKETS = uint("cflow.ignore_packets", "Ignored Packets");
    IGNORE_OCTETS = uint("cflow.ignore_octets", "Ignored Octets");
    NOTSENT_FLOWS = uint("cflow.notsent_flows", "Not Sent Flows");
    NOTSENT_PACKETS = uint("cflow.notsent_packets", "Not Sent Packets");
    NOTSENT_OCTETS = uint("cflow.notsent_octets", "Not Sent Octets");
    DSTNETV6 = ipv6("cflow.dstnetv6", "DstNet");
    SRCNETV6 = ipv6("cflow.srcnetv6", "SrcNet");
    POST_TOTAL_OCTETS = uint("cflow.post_total_octets", "Post Total Octets");
    POST_TOTAL_PACKETS = uint("cflow.post_total_packets", "Post Total Packets");
    POST_KEY = bytes("cflow.post_key", "floKeyIndicator");
    POST_TOTAL_MULPACKETS = uint("cflow.post_total_mulpackets", "Post Total Multicast Packets");
    POST_TOTAL_MULOCTETS = uint("cflow.post_total_muloctets", "Post Total Multicast Octets");
    ICMP_IPV4_TYPE = uint("cflow.icmp_ipv4_type", "IPv4 ICMP Type");
    ICMP_IPV4_CODE = uint("cflow.icmp_ipv4_code", "IPv4 ICMP Code");
    ICMP_IPV6_TYPE = uint("cflow.icmp_ipv6_type", "IPv6 ICMP Type");
    ICMP_IPV6_CODE = uint("cflow.icmp_ipv6_code", "IPv6 ICMP Code");
    TCP_SEQ_NUM = uint("cflow.tcp_seq_num", "TCP Sequence Number");
    TCP_ACK_NUM = uint("cflow.tcp_ack_num", "TCP Acknowledgement Number");
    TCP_WINDOWS_SIZE = uint("cflow.tcp_windows_size", "TCP Windows Size");
    TCP_URG_PTR = uint("cflow.tcp_urg_ptr", "TCP Urgent Pointer");
    TCP_HEADER_LENGTH = uint("cflow.tcp_header_length", "TCP Header Length");
    IP_HEADER_LENGTH = uint("cflow.ip_header_length", "IP Header Length");
    IPV4_TOTAL_LENGTH = uint("cflow.ipv4_total_length", "IPV4 Total Length");
    IPV6_PAYLOAD_LENGTH = uint("cflow.ipv6_payload_length", "IPv6 Payload Length");
    IP_TTL = uint("cflow.ip_ttl", "IP TTL");
    IPV6_NEXT_HDR = uint("cflow.ipv6_next_hdr", "IPv6 Next Header").vals_fn(ip_proto);
    MPLS_PAYLOAD_LENGTH = uint("cflow.mpls_payload_length", "mplsPayloadLength");
    IP_DSCP = uint("cflow.ip_dscp", "DSCP");
    IP_PRECEDENCE = uint("cflow.ip_precedence", "IP Precedence");
    IP_FRAGMENT_FLAGS = hex("cflow.ip_fragment_flags", "IP Fragment Flags", 2);
    DELTA_OCTETS_SQUARED = uint("cflow.delta_octets_squared", "DeltaOctetsSquared");
    TOTAL_OCTETS_SQUARED = uint("cflow.total_octets_squared", "TotalOctetsSquared");
    MPLS_TOP_LABEL_TTL = uint("cflow.mpls_top_label_ttl", "MPLS Top Label TTL");
    MPLS_LABEL_LENGTH = uint("cflow.mpls_label_length", "MPLS Label Stack Length");
    MPLS_LABEL_DEPTH = uint("cflow.mpls_label_depth", "MPLS Label Stack Depth");
    MPLS_TOP_LABEL_EXP = uint("cflow.mpls_top_label_exp", "MPLS Top Label Exp");
    IP_PAYLOAD_LENGTH = uint("cflow.ip_payload_length", "IP Payload Length");
    UDP_LENGTH = uint("cflow.udp_length", "UDP Length");
    IS_MULTICAST = hex("cflow.is_multicast", "IsMulticast", 2);
    IP_HEADER_WORDS = uint("cflow.ip_header_words", "IPHeaderLen");
    OPTION_MAP = bytes("cflow.option_map", "OptionMap");
    TCP_OPTION_MAP = bytes("cflow.tcp_option_map", "TCP OptionMap");
    COLLECTOR_ADDR = ipv4("cflow.collector_addr", "CollectorAddr");
    COLLECTOR_ADDR_V6 = ipv6("cflow.collector_addr_v6", "CollectorAddr");
    EXPORT_INTERFACE = uint("cflow.export_interface", "ExportInterface");
    EXPORT_PROTOCOL_VERSION = uint("cflow.export_protocol_version", "ExportProtocolVersion");
    EXPORTER_PROTOCOL = uint("cflow.exporter_protocol", "ExportTransportProtocol").vals_fn(ip_proto);
    COLLECTOR_PORT = uint("cflow.collector_port", "CollectorPort");
    EXPORTER_PORT = uint("cflow.exporter_port", "ExporterPort");
    TOTAL_TCP_SYN = uint("cflow.total_tcp_syn", "Total TCP syn");
    TOTAL_TCP_FIN = uint("cflow.total_tcp_fin", "Total TCP fin");
    TOTAL_TCP_RST = uint("cflow.total_tcp_rst", "Total TCP rst");
    TOTAL_TCP_PSH = uint("cflow.total_tcp_psh", "Total TCP psh");
    TOTAL_TCP_ACK = uint("cflow.total_tcp_ack", "Total TCP ack");
    TOTAL_TCP_URG = uint("cflow.total_tcp_urg", "Total TCP urg");
    IP_TOTAL_LENGTH = uint("cflow.ip_total_length", "IP Total Length");
    POST_NATSOURCE_IPV4_ADDRESS = ipv4("cflow.post_natsource_ipv4_address", "Post NAT Source IPv4 Address");
    POST_NATDESTINATION_IPV4_ADDRESS = ipv4("cflow.post_natdestination_ipv4_address", "Post NAT Destination IPv4 Address");
    POST_NAPTSOURCE_TRANSPORT_PORT = uint("cflow.post_naptsource_transport_port", "Post NAPT Source Transport Port");
    POST_NAPTDESTINATION_TRANSPORT_PORT = uint("cflow.post_naptdestination_transport_port", "Post NAPT Destination Transport Port");
    NAT_ORIGINATING_ADDRESS_REALM = uint("cflow.nat_originating_address_realm", "Nat Originating Address Realm");
    NAT_EVENT = uint("cflow.nat_event", "Nat Event").vals(&[(1, "NAT translation create"), (2, "NAT translation delete"), (3, "NAT Addresses exhausted"), (4, "NAT44 session create"), (5, "NAT44 session delete"), (6, "NAT64 session create"), (7, "NAT64 session delete"), (8, "NAT44 BIB create"), (9, "NAT44 BIB delete"), (10, "NAT64 BIB create"), (11, "NAT64 BIB delete")]);
    INITIATOR_OCTETS = uint("cflow.initiator_octets", "Initiator Octets");
    RESPONDER_OCTETS = uint("cflow.responder_octets", "Responder Octets");
    FIREWALL_EVENT = uint("cflow.firewall_event", "Firewall Event").vals(&[(0, "Ignore"), (1, "Flow created"), (2, "Flow deleted"), (3, "Flow denied"), (4, "Flow alert"), (5, "Flow update")]);
    INGRESS_VRFID = uint("cflow.ingress_vrfid", "Ingress VRFID");
    EGRESS_VRFID = uint("cflow.egress_vrfid", "Egress VRFID");
    VRFNAME = string("cflow.vrfname", "VRFname");
    POST_MPLS_TOP_LABEL_EXP = uint("cflow.post_mpls_top_label_exp", "Post MPLS Top Label Exp");
    TCP_WINDOW_SCALE = uint("cflow.tcp_window_scale", "Tcp Window Scale");
    BIFLOW_DIRECTION = uint("cflow.biflow_direction", "Biflow Direction").vals(&[(0, "Arbitrary"), (1, "Initiator"), (2, "ReverseInitiator"), (3, "Perimeter")]);
    ETHERNET_HEADER_LENGTH = uint("cflow.ethernet_header_length", "Ethernet Header Length");
    ETHERNET_PAYLOAD_LENGTH = uint("cflow.ethernet_payload_length", "Ethernet Payload Length");
    ETHERNET_TOTAL_LENGTH = uint("cflow.ethernet_total_length", "Ethernet Total Length");
    DOT1Q_VLAN_ID = uint("cflow.dot1q_vlan_id", "Dot1q Vlan Id");
    DOT1Q_PRIORITY = uint("cflow.dot1q_priority", "Dot1q Priority");
    DOT1Q_CUSTOMER_VLAN_ID = uint("cflow.dot1q_customer_vlan_id", "Dot1q Customer Vlan Id");
    DOT1Q_CUSTOMER_PRIORITY = uint("cflow.dot1q_customer_priority", "Dot1q Customer Priority");
    METRO_EVC_ID = string("cflow.metro_evc_id", "Metro Evc Id");
    METRO_EVC_TYPE = uint("cflow.metro_evc_type", "Metro Evc Type");
    PSEUDO_WIRE_ID = uint("cflow.pseudo_wire_id", "Pseudo Wire Id");
    PSEUDO_WIRE_TYPE = uint("cflow.pseudo_wire_type", "Pseudo Wire Type");
    PSEUDO_WIRE_CONTROL_WORD = uint("cflow.pseudo_wire_control_word", "Pseudo Wire Control Word");
    INGRESS_PHYSICAL_INTERFACE = uint("cflow.ingress_physical_interface", "Ingress Physical Interface");
    EGRESS_PHYSICAL_INTERFACE = uint("cflow.egress_physical_interface", "Egress Physical Interface");
    POST_DOT1Q_VLAN_ID = uint("cflow.post_dot1q_vlan_id", "Post Dot1q Vlan Id");
    POST_DOT1Q_CUSTOMER_VLAN_ID = uint("cflow.post_dot1q_customer_vlan_id", "Post Dot1q Customer Vlan Id");
    ETHERNET_TYPE = uint("cflow.ethernet_type", "Ethernet Type");
    POST_IP_PRECEDENCE = uint("cflow.post_ip_precedence", "Post Ip Precedence");
    COLLECTION_TIME_MILLISECONDS = time("cflow.collection_time_milliseconds", "Collection Time Milliseconds");
    EXPORT_SCTP_STREAM_ID = uint("cflow.export_sctp_stream_id", "Export Sctp Stream Id");
    MAX_EXPORT_SECONDS = time("cflow.max_export_seconds", "Max Export Seconds");
    MAX_FLOW_END_SECONDS = time("cflow.max_flow_end_seconds", "Max Flow End Seconds");
    MESSAGE_MD5_CHECKSUM = bytes("cflow.message_md5_checksum", "Message MD5 Checksum");
    MESSAGE_SCOPE = uint("cflow.message_scope", "Message Scope");
    MIN_EXPORT_SECONDS = time("cflow.min_export_seconds", "Min Export Seconds");
    MIN_FLOW_START_SECONDS = time("cflow.min_flow_start_seconds", "Min Flow Start Seconds");
    OPAQUE_OCTETS = bytes("cflow.opaque_octets", "Opaque Octets");
    SESSION_SCOPE = uint("cflow.session_scope", "Session Scope");
    MAX_FLOW_END_MICROSECONDS = time("cflow.max_flow_end_microseconds", "Max Flow End Microseconds");
    MAX_FLOW_END_MILLISECONDS = time("cflow.max_flow_end_milliseconds", "Max Flow End Milliseconds");
    MAX_FLOW_END_NANOSECONDS = time("cflow.max_flow_end_nanoseconds", "Max Flow End Nanoseconds");
    MIN_FLOW_START_MICROSECONDS = time("cflow.min_flow_start_microseconds", "Min Flow Start Microseconds");
    MIN_FLOW_START_MILLISECONDS = time("cflow.min_flow_start_milliseconds", "Min Flow Start Milliseconds");
    MIN_FLOW_START_NANOSECONDS = time("cflow.min_flow_start_nanoseconds", "Min Flow Start Nanoseconds");
    COLLECTOR_CERTIFICATE = bytes("cflow.collector_certificate", "Collector Certificate");
    EXPORTER_CERTIFICATE = bytes("cflow.exporter_certificate", "Exporter Certificate");
    OBSERVATION_POINT_TYPE = uint("cflow.observation_point_type", "Observation Point Type");
    NEW_CONNECTION_DELTA_COUNT = uint("cflow.new_connection_delta_count", "New Connection Delta Count");
    CONNECTION_SUM_DURATION_SECONDS = uint("cflow.connection_sum_duration_seconds", "Connection Sum Duration Seconds");
    CONNECTION_TRANSACTION_ID = uint("cflow.connection_transaction_id", "Connection Transaction Id");
    POST_NAT_SOURCE_IPV6_ADDRESS = ipv6("cflow.post_nat_source_ipv6_address", "Post NAT Source IPv6 Address");
    POST_NAT_DESTINATION_IPV6_ADDRESS = ipv6("cflow.post_nat_destination_ipv6_address", "Post NAT Destination IPv6 Address");
    NAT_POOL_ID = uint("cflow.nat_pool_id", "Nat Pool Id");
    NAT_POOL_NAME = string("cflow.nat_pool_name", "Nat Pool Name");
    ANONYMIZATION_FLAGS = bytes("cflow.anonymization_flags", "Anonymization Flags");
    ANONYMIZATION_TECHNIQUE = uint("cflow.anonymization_technique", "Anonymization Technique");
    INFORMATION_ELEMENT_INDEX = uint("cflow.information_element_index", "Information Element Index");
    P2P_TECHNOLOGY = string("cflow.p2p_technology", "P2p Technology");
    TUNNEL_TECHNOLOGY = string("cflow.tunnel_technology", "Tunnel Technology");
    ENCRYPTED_TECHNOLOGY = string("cflow.encrypted_technology", "Encrypted Technology");
    BGP_VALIDITY_STATE = uint("cflow.bgp_validity_state", "Bgp Validity State");
    IPSEC_SPI = uint("cflow.ipsec_spi", "IPSec SPI");
    GRE_KEY = uint("cflow.gre_key", "Gre Key");
    NAT_TYPE = uint("cflow.nat_type", "Nat Type");
    INITIATOR_PACKETS = uint("cflow.initiator_packets", "Initiator Packets");
    RESPONDER_PACKETS = uint("cflow.responder_packets", "Responder Packets");
    OBSERVATION_DOMAIN_NAME = string("cflow.observation_domain_name", "Observation Domain Name");
    SELECTION_SEQUENCE_ID = uint("cflow.selection_sequence_id", "Selection Sequence Id");
    SELECTOR_ID = uint("cflow.selector_id", "Selector Id");
    INFORMATION_ELEMENT_ID = uint("cflow.information_element_id", "Information Element Id");
    SELECTOR_ALGORITHM = uint("cflow.selector_algorithm", "Selector Algorithm");
    SAMPLING_PACKET_INTERVAL = uint("cflow.sampling_packet_interval", "Sampling Packet Interval");
    SAMPLING_PACKET_SPACE = uint("cflow.sampling_packet_space", "Sampling Packet Space");
    SAMPLING_TIME_INTERVAL = uint("cflow.sampling_time_interval", "Sampling Time Interval");
    SAMPLING_TIME_SPACE = uint("cflow.sampling_time_space", "Sampling Time Space");
    SAMPLING_SIZE = uint("cflow.sampling_size", "Sampling Size");
    SAMPLING_POPULATION = uint("cflow.sampling_population", "Sampling Population");
    SAMPLING_PROBABILITY = float("cflow.sampling_probability", "Sampling Probability");
    DATA_LINK_FRAME_SIZE = uint("cflow.data_link_frame_size", "Data Link Frame Size");
    SECTION_HEADER = bytes("cflow.section_header", "SectionHeader");
    SECTION_PAYLOAD = bytes("cflow.section_payload", "SectionPayload");
    DATA_LINK_FRAME_SECTION = bytes("cflow.data_link_frame_section", "Data Link Frame Section");
    MPLS_LABEL_STACK_SECTION = bytes("cflow.mpls_label_stack_section", "MPLS Label Stack Section");
    MPLS_PAYLOAD_PACKET_SECTION = bytes("cflow.mpls_payload_packet_section", "MPLS Payload Packet Section");
    SELECTOR_ID_TOTAL_PKTS_OBSERVED = uint("cflow.selector_id_total_pkts_observed", "Selector Id Total Pkts Observed");
    SELECTOR_ID_TOTAL_PKTS_SELECTED = uint("cflow.selector_id_total_pkts_selected", "Selector Id Total Pkts Selected");
    ABSOLUTE_ERROR = float("cflow.absolute_error", "Absolute Error");
    RELATIVE_ERROR = float("cflow.relative_error", "Relative Error");
    OBSERVATION_TIME_SECONDS = time("cflow.observation_time_seconds", "Observation Time Seconds");
    OBSERVATION_TIME_MILLISECONDS = time("cflow.observation_time_milliseconds", "Observation Time Milliseconds");
    OBSERVATION_TIME_MICROSECONDS = time("cflow.observation_time_microseconds", "Observation Time Microseconds");
    OBSERVATION_TIME_NANOSECONDS = time("cflow.observation_time_nanoseconds", "Observation Time Nanoseconds");
    SELECTOR_NAME = string("cflow.selector_name", "Selector Name");
    PRIVATE_ENTERPRISE_NUMBER = uint("cflow.private_enterprise_number", "Private Enterprise Number");
    LAYER2_SEGMENT_ID = uint("cflow.layer2_segment_id", "Layer2 Segment Id");
    LAYER2_OCTET_DELTA_COUNT = uint("cflow.layer2_octet_delta_count", "Layer2 Octet Delta Count");
    LAYER2_OCTET_TOTAL_COUNT = uint("cflow.layer2_octet_total_count", "Layer2 Octet Total Count");
    PORT_RANGE_START = uint("cflow.port_range_start", "Port Range Start");
    PORT_RANGE_END = uint("cflow.port_range_end", "Port Range End");
    PORT_RANGE_STEP_SIZE = uint("cflow.port_range_step_size", "Port Range Step Size");
    PORT_RANGE_NUM_PORTS = uint("cflow.port_range_num_ports", "Port Range Num Ports");
    STA_MAC_ADDRESS = mac("cflow.sta_mac_address", "Sta Mac Address");
    STA_IPV4_ADDRESS = ipv4("cflow.sta_ipv4_address", "Sta Ipv4 Address");
    WTP_MAC_ADDRESS = mac("cflow.wtp_mac_address", "Wtp Mac Address");
    INGRESS_INTERFACE_TYPE = uint("cflow.ingress_interface_type", "Ingress Interface Type");
    EGRESS_INTERFACE_TYPE = uint("cflow.egress_interface_type", "Egress Interface Type");
    RTP_SEQUENCE_NUMBER = uint("cflow.rtp_sequence_number", "Rtp Sequence Number");
    USER_NAME = string("cflow.user_name", "User Name");
    APPLICATION_CATEGORY_NAME = string("cflow.application_category_name", "Application Category Name");
    APPLICATION_SUB_CATEGORY_NAME = string("cflow.application_sub_category_name", "Application Sub Category Name");
    APPLICATION_GROUP_NAME = string("cflow.application_group_name", "Application Group Name");
    TEMPLATE_ID = uint("cflow.template_id", "Template Id");
}
static NONE: Field = none("", "");
/// IANA information elements with the field each one is shown as (`NONE`: not decoded).
static IES: &[(u16, &str, &Field)] = &[
    (1, "BYTES", &OCTETS), (2, "PKTS", &PACKETS), (3, "FLOWS", &FLOWS), (4, "PROTOCOL", &PROTO), (5, "IP_TOS", &TOS), (6, "TCP_FLAGS", &TCPFLAGS), (7, "L4_SRC_PORT", &SRCPORT), (8, "IP_SRC_ADDR", &SRCADDR),
    (9, "SRC_MASK", &SRCMASK), (10, "INPUT_SNMP", &INPUTINT), (11, "L4_DST_PORT", &DSTPORT), (12, "IP_DST_ADDR", &DSTADDR), (13, "DST_MASK", &DSTMASK), (14, "OUTPUT_SNMP", &OUTPUTINT), (15, "IP_NEXT_HOP", &NEXTHOP),
    (16, "SRC_AS", &SRCAS), (17, "DST_AS", &DSTAS), (18, "BGP_NEXT_HOP", &BGPNEXTHOP), (19, "MUL_DPKTS", &MULPACKETS), (20, "MUL_DOCTETS", &MULOCTETS), (21, "LAST_SWITCHED", &TIMEEND), (22, "FIRST_SWITCHED", &TIMESTART),
    (23, "OUT_BYTES", &POST_OCTETS), (24, "OUT_PKTS", &POST_PACKETS), (25, "IP LENGTH MINIMUM", &LENGTH_MIN), (26, "IP LENGTH MAXIMUM", &LENGTH_MAX), (27, "IPV6_SRC_ADDR", &SRCADDRV6), (28, "IPV6_DST_ADDR", &DSTADDRV6),
    (29, "IPV6_SRC_MASK", &SRCMASKV6), (30, "IPV6_DST_MASK", &DSTMASKV6), (31, "FLOW_LABEL", &IPV6FLOWLABEL), (32, "ICMP_TYPE", &ICMP_TYPE_CODE_IPV4), (33, "IGMP_TYPE", &IGMP_TYPE),
    (34, "SAMPLING_INTERVAL", &SAMPLING_INTERVAL), (35, "SAMPLING_ALGORITHM", &SAMPLING_ALGORITHM), (36, "FLOW_ACTIVE_TIMEOUT", &FLOW_ACTIVE_TIMEOUT), (37, "FLOW_INACTIVE_TIMEOUT", &FLOW_INACTIVE_TIMEOUT),
    (38, "ENGINE_TYPE", &ENGINE_TYPE), (39, "ENGINE_ID", &ENGINE_ID), (40, "TOTAL_BYTES_EXP", &OCTETSEXP), (41, "TOTAL_PKTS_EXP", &PACKETSEXP), (42, "TOTAL_FLOWS_EXP", &FLOWSEXP), (44, "IP_SRC_PREFIX", &SRCPREFIX),
    (45, "IP_DST_PREFIX", &DSTPREFIX), (46, "MPLS_TOP_LABEL_TYPE", &TOPLABELTYPE), (47, "MPLS_TOP_LABEL_ADDR", &TOPLABELADDR), (48, "FLOW_SAMPLER_ID", &SAMPLER_ID), (49, "FLOW_SAMPLER_MODE", &SAMPLER_MODE),
    (50, "FLOW_SAMPLER_RANDOM_INTERVAL", &SAMPLER_RANDOM_INTERVAL), (51, "FLOW_CLASS", &FLOW_CLASS), (52, "IP TTL MINIMUM", &TTL_MIN), (53, "IP TTL MAXIMUM", &TTL_MAX), (54, "IPv4 ID", &FRAG_IDENT),
    (55, "DST_TOS", &POST_TOS), (56, "SRC_MAC", &SRCMAC), (57, "DST_MAC", &POST_DSTMAC), (58, "SRC_VLAN", &VLANID), (59, "DST_VLAN", &POST_VLANID), (60, "IP_PROTOCOL_VERSION", &IP_VERSION), (61, "DIRECTION", &DIRECTION),
    (62, "IPV6_NEXT_HOP", &NEXTHOPV6), (63, "BGP_IPV6_NEXT_HOP", &BGPNEXTHOPV6), (64, "IPV6_OPTION_HEADERS", &IPV6_EXTHDR), (80, "DESTINATION_MAC", &DSTMAC), (81, "SOURCE_MAC", &POST_SRCMAC), (82, "IF_NAME", &IF_NAME),
    (83, "IF_DESC", &IF_DESCR), (84, "SAMPLER_NAME", &SAMPLER_NAME), (85, "BYTES_TOTAL", &PERMANENT_OCTETS), (86, "PACKETS_TOTAL", &PERMANENT_PACKETS), (88, "FRAGMENT_OFFSET", &FRAGMENT_OFFSET),
    (89, "FORWARDING_STATUS", &FORWARDING_STATUS), (90, "VPN_ROUTE_DISTINGUISHER", &MPLS_VPN_RD), (91, "mplsTopLabelPrefixLength", &MPLS_TOP_LABEL_PREFIX_LENGTH), (92, "SRC_TRAFFIC_INDEX", &SRC_TRAFFIC_INDEX),
    (93, "DST_TRAFFIC_INDEX", &DST_TRAFFIC_INDEX), (94, "APPLICATION_DESC", &APPL_DESC), (95, "APPLICATION_ID", &APPL_ID_SELECTOR_ID), (96, "APPLICATION_NAME", &APPL_NAME),
    (98, "postIpDiffServCodePoint", &POST_IP_DIFF_SERV_CODE_POINT), (99, "multicastReplicationFactor", &MULTICAST_REPLICATION_FACTOR), (101, "classificationEngineId", &CLASSIFICATION_ENGINE_ID),
    (128, "DST_AS_PEER", &PEER_DSTAS), (129, "SRC_AS_PEER", &PEER_SRCAS), (130, "exporterIPv4Address", &EXPORTER_ADDR), (131, "exporterIPv6Address", &EXPORTER_ADDR_V6), (132, "DROPPED_BYTES", &DROP_OCTETS),
    (133, "DROPPED_PACKETS", &DROP_PACKETS), (134, "DROPPED_BYTES_TOTAL", &DROP_TOTAL_OCTETS), (135, "DROPPED_PACKETS_TOTAL", &DROP_TOTAL_PACKETS), (136, "flowEndReason", &FLOW_END_REASON),
    (137, "commonPropertiesId", &COMMON_PROPERTIES_ID), (138, "observationPointId", &OBSERVATION_POINT_ID), (139, "icmpTypeCodeIPv6", &NONE), (140, "MPLS_TOP_LABEL_IPv6_ADDRESS", &TOPLABELADDR_V6),
    (141, "lineCardId", &NONE), (142, "portId", &PORT_ID), (143, "meteringProcessId", &MP_ID), (144, "FLOW_EXPORTER", &FLOW_EXPORTER), (145, "templateId", &TEMPLATE_ID), (146, "wlanChannelId", &WLAN_CHANNEL_ID),
    (147, "wlanSSID", &WLAN_SSID), (148, "flowId", &FLOW_ID), (149, "observationDomainId", &OD_ID), (150, "flowStartSeconds", &ABSTIMESTART), (151, "flowEndSeconds", &ABSTIMEEND),
    (152, "flowStartMilliseconds", &ABSTIMESTART), (153, "flowEndMilliseconds", &ABSTIMEEND), (154, "flowStartMicroseconds", &ABSTIMESTART), (155, "flowEndMicroseconds", &ABSTIMEEND),
    (156, "flowStartNanoseconds", &ABSTIMESTART), (157, "flowEndNanoseconds", &ABSTIMEEND), (160, "systemInitTimeMilliseconds", &SYS_INIT_TIME), (163, "observedFlowTotalCount", &NONE),
    (164, "ignoredPacketTotalCount", &IGNORE_PACKETS), (165, "ignoredOctetTotalCount", &IGNORE_OCTETS), (166, "notSentFlowTotalCount", &NOTSENT_FLOWS), (167, "notSentPacketTotalCount", &NOTSENT_PACKETS),
    (168, "notSentOctetTotalCount", &NOTSENT_OCTETS), (169, "destinationIPv6Prefix", &DSTNETV6), (170, "sourceIPv6Prefix", &SRCNETV6), (171, "postOctetTotalCount", &POST_TOTAL_OCTETS),
    (172, "postPacketTotalCount", &POST_TOTAL_PACKETS), (173, "flowKeyIndicator", &POST_KEY), (174, "postMCastPacketTotalCount", &POST_TOTAL_MULPACKETS), (175, "postMCastOctetTotalCount", &POST_TOTAL_MULOCTETS),
    (176, "ICMP_IPv4_TYPE", &ICMP_IPV4_TYPE), (177, "ICMP_IPv4_CODE", &ICMP_IPV4_CODE), (178, "ICMP_IPv6_TYPE", &ICMP_IPV6_TYPE), (179, "ICMP_IPv6_CODE", &ICMP_IPV6_CODE), (180, "UDP_SRC_PORT", &SRCPORT),
    (181, "UDP_DST_PORT", &DSTPORT), (182, "TCP_SRC_PORT", &SRCPORT), (183, "TCP_DST_PORT", &DSTPORT), (184, "TCP_SEQ_NUM", &TCP_SEQ_NUM), (185, "TCP_ACK_NUM", &TCP_ACK_NUM), (186, "TCP_WINDOW_SIZE", &TCP_WINDOWS_SIZE),
    (187, "TCP_URGENT_PTR", &TCP_URG_PTR), (188, "TCP_HEADER_LEN", &TCP_HEADER_LENGTH), (189, "IP_HEADER_LEN", &IP_HEADER_LENGTH), (190, "IP_TOTAL_LEN", &IPV4_TOTAL_LENGTH), (191, "payloadLengthIPv6", &IPV6_PAYLOAD_LENGTH),
    (192, "IP_TTL", &IP_TTL), (193, "nextHeaderIPv6", &IPV6_NEXT_HDR), (194, "mplsPayloadLength", &MPLS_PAYLOAD_LENGTH), (195, "IP_DSCP", &IP_DSCP), (196, "IP_PRECEDENCE", &IP_PRECEDENCE),
    (197, "IP_FRAGMENT_FLAGS", &IP_FRAGMENT_FLAGS), (198, "DELTA_BYTES_SQUARED", &DELTA_OCTETS_SQUARED), (199, "TOTAL_BYTES_SQUARED", &TOTAL_OCTETS_SQUARED), (200, "MPLS_TOP_LABEL_TTL", &MPLS_TOP_LABEL_TTL),
    (201, "MPLS_LABEL_STACK_OCTETS", &MPLS_LABEL_LENGTH), (202, "MPLS_LABEL_STACK_DEPTH", &MPLS_LABEL_DEPTH), (203, "MPLS_TOP_LABEL_EXP", &MPLS_TOP_LABEL_EXP), (204, "IP_PAYLOAD_LENGTH", &IP_PAYLOAD_LENGTH),
    (205, "UDP_LENGTH", &UDP_LENGTH), (206, "IS_MULTICAST", &IS_MULTICAST), (207, "IP_HEADER_WORDS", &IP_HEADER_WORDS), (208, "IP_OPTION_MAP", &OPTION_MAP), (209, "TCP_OPTION_MAP", &TCP_OPTION_MAP),
    (210, "paddingOctets", &NONE), (211, "collectorIPv4Address", &COLLECTOR_ADDR), (212, "collectorIPv6Address", &COLLECTOR_ADDR_V6), (213, "exportInterface", &EXPORT_INTERFACE),
    (214, "exportProtocolVersion", &EXPORT_PROTOCOL_VERSION), (215, "exportTransportProtocol", &EXPORTER_PROTOCOL), (216, "collectorTransportPort", &COLLECTOR_PORT), (217, "exporterTransportPort", &EXPORTER_PORT),
    (218, "tcpSynTotalCount", &TOTAL_TCP_SYN), (219, "tcpFinTotalCount", &TOTAL_TCP_FIN), (220, "tcpRstTotalCount", &TOTAL_TCP_RST), (221, "tcpPshTotalCount", &TOTAL_TCP_PSH), (222, "tcpAckTotalCount", &TOTAL_TCP_ACK),
    (223, "tcpUrgTotalCount", &TOTAL_TCP_URG), (224, "ipTotalLength", &IP_TOTAL_LENGTH), (225, "postNATSourceIPv4Address", &POST_NATSOURCE_IPV4_ADDRESS),
    (226, "postNATDestinationIPv4Address", &POST_NATDESTINATION_IPV4_ADDRESS), (227, "postNAPTSourceTransportPort", &POST_NAPTSOURCE_TRANSPORT_PORT),
    (228, "postNAPTDestinationTransportPort", &POST_NAPTDESTINATION_TRANSPORT_PORT), (229, "natOriginatingAddressRealm", &NAT_ORIGINATING_ADDRESS_REALM), (230, "natEvent", &NAT_EVENT),
    (231, "initiatorOctets", &INITIATOR_OCTETS), (232, "responderOctets", &RESPONDER_OCTETS), (233, "firewallEvent", &FIREWALL_EVENT), (234, "ingressVRFID", &INGRESS_VRFID), (235, "egressVRFID", &EGRESS_VRFID),
    (236, "VRFname", &VRFNAME), (237, "postMplsTopLabelExp", &POST_MPLS_TOP_LABEL_EXP), (238, "tcpWindowScale", &TCP_WINDOW_SCALE), (239, "biflowDirection", &BIFLOW_DIRECTION),
    (240, "ethernetHeaderLength", &ETHERNET_HEADER_LENGTH), (241, "ethernetPayloadLength", &ETHERNET_PAYLOAD_LENGTH), (242, "ethernetTotalLength", &ETHERNET_TOTAL_LENGTH), (243, "dot1qVlanId", &DOT1Q_VLAN_ID),
    (244, "dot1qPriority", &DOT1Q_PRIORITY), (245, "dot1qCustomerVlanId", &DOT1Q_CUSTOMER_VLAN_ID), (246, "dot1qCustomerPriority", &DOT1Q_CUSTOMER_PRIORITY), (247, "metroEvcId", &METRO_EVC_ID),
    (248, "metroEvcType", &METRO_EVC_TYPE), (249, "pseudoWireId", &PSEUDO_WIRE_ID), (250, "pseudoWireType", &PSEUDO_WIRE_TYPE), (251, "pseudoWireControlWord", &PSEUDO_WIRE_CONTROL_WORD),
    (252, "ingressPhysicalInterface", &INGRESS_PHYSICAL_INTERFACE), (253, "egressPhysicalInterface", &EGRESS_PHYSICAL_INTERFACE), (254, "postDot1qVlanId", &POST_DOT1Q_VLAN_ID),
    (255, "postDot1qCustomerVlanId", &POST_DOT1Q_CUSTOMER_VLAN_ID), (256, "ethernetType", &ETHERNET_TYPE), (257, "postIpPrecedence", &POST_IP_PRECEDENCE), (258, "collectionTimeMilliseconds", &COLLECTION_TIME_MILLISECONDS),
    (259, "exportSctpStreamId", &EXPORT_SCTP_STREAM_ID), (260, "maxExportSeconds", &MAX_EXPORT_SECONDS), (261, "maxFlowEndSeconds", &MAX_FLOW_END_SECONDS), (262, "messageMD5Checksum", &MESSAGE_MD5_CHECKSUM),
    (263, "messageScope", &MESSAGE_SCOPE), (264, "minExportSeconds", &MIN_EXPORT_SECONDS), (265, "minFlowStartSeconds", &MIN_FLOW_START_SECONDS), (266, "opaqueOctets", &OPAQUE_OCTETS), (267, "sessionScope", &SESSION_SCOPE),
    (268, "maxFlowEndMicroseconds", &MAX_FLOW_END_MICROSECONDS), (269, "maxFlowEndMilliseconds", &MAX_FLOW_END_MILLISECONDS), (270, "maxFlowEndNanoseconds", &MAX_FLOW_END_NANOSECONDS),
    (271, "minFlowStartMicroseconds", &MIN_FLOW_START_MICROSECONDS), (272, "minFlowStartMilliseconds", &MIN_FLOW_START_MILLISECONDS), (273, "minFlowStartNanoseconds", &MIN_FLOW_START_NANOSECONDS),
    (274, "collectorCertificate", &COLLECTOR_CERTIFICATE), (275, "exporterCertificate", &EXPORTER_CERTIFICATE), (277, "observationPointType", &OBSERVATION_POINT_TYPE),
    (278, "newConnectionDeltaCount", &NEW_CONNECTION_DELTA_COUNT), (279, "connectionSumDurationSeconds", &CONNECTION_SUM_DURATION_SECONDS), (280, "connectionTransactionId", &CONNECTION_TRANSACTION_ID),
    (281, "postNATSourceIPv6Address", &POST_NAT_SOURCE_IPV6_ADDRESS), (282, "postNATDestinationIPv6Address", &POST_NAT_DESTINATION_IPV6_ADDRESS), (283, "natPoolId", &NAT_POOL_ID), (284, "natPoolName", &NAT_POOL_NAME),
    (285, "anonymizationFlags", &ANONYMIZATION_FLAGS), (286, "anonymizationTechnique", &ANONYMIZATION_TECHNIQUE), (287, "informationElementIndex", &INFORMATION_ELEMENT_INDEX), (288, "p2pTechnology", &P2P_TECHNOLOGY),
    (289, "tunnelTechnology", &TUNNEL_TECHNOLOGY), (290, "encryptedTechnology", &ENCRYPTED_TECHNOLOGY), (291, "basicList", &NONE), (292, "subTemplateList", &NONE), (293, "subTemplateMultiList", &NONE),
    (294, "bgpValidityState", &BGP_VALIDITY_STATE), (295, "IPSecSPI", &IPSEC_SPI), (296, "greKey", &GRE_KEY), (297, "natType", &NAT_TYPE), (298, "initiatorPackets", &INITIATOR_PACKETS),
    (299, "responderPackets", &RESPONDER_PACKETS), (300, "observationDomainName", &OBSERVATION_DOMAIN_NAME), (301, "selectionSequenceId", &SELECTION_SEQUENCE_ID), (302, "selectorId", &SELECTOR_ID),
    (303, "informationElementId", &INFORMATION_ELEMENT_ID), (304, "selectorAlgorithm", &SELECTOR_ALGORITHM), (305, "samplingPacketInterval", &SAMPLING_PACKET_INTERVAL), (306, "samplingPacketSpace", &SAMPLING_PACKET_SPACE),
    (307, "samplingTimeInterval", &SAMPLING_TIME_INTERVAL), (308, "samplingTimeSpace", &SAMPLING_TIME_SPACE), (309, "samplingSize", &SAMPLING_SIZE), (310, "samplingPopulation", &SAMPLING_POPULATION),
    (311, "samplingProbability", &SAMPLING_PROBABILITY), (312, "dataLinkFrameSize", &DATA_LINK_FRAME_SIZE), (313, "ipHeaderPacketSection", &SECTION_HEADER), (314, "ipPayloadPacketSection", &SECTION_PAYLOAD),
    (315, "dataLinkFrameSection", &DATA_LINK_FRAME_SECTION), (316, "mplsLabelStackSection", &MPLS_LABEL_STACK_SECTION), (317, "mplsPayloadPacketSection", &MPLS_PAYLOAD_PACKET_SECTION),
    (318, "selectorIdTotalPktsObserved", &SELECTOR_ID_TOTAL_PKTS_OBSERVED), (319, "selectorIdTotalPktsSelected", &SELECTOR_ID_TOTAL_PKTS_SELECTED), (320, "absoluteError", &ABSOLUTE_ERROR),
    (321, "relativeError", &RELATIVE_ERROR), (322, "observationTimeSeconds", &OBSERVATION_TIME_SECONDS), (323, "observationTimeMilliseconds", &OBSERVATION_TIME_MILLISECONDS),
    (324, "observationTimeMicroseconds", &OBSERVATION_TIME_MICROSECONDS), (325, "observationTimeNanoseconds", &OBSERVATION_TIME_NANOSECONDS), (335, "selectorName", &SELECTOR_NAME),
    (346, "privateEnterpriseNumber", &PRIVATE_ENTERPRISE_NUMBER), (351, "layer2SegmentId", &LAYER2_SEGMENT_ID), (352, "layer2OctetDeltaCount", &LAYER2_OCTET_DELTA_COUNT),
    (353, "layer2OctetTotalCount", &LAYER2_OCTET_TOTAL_COUNT), (361, "portRangeStart", &PORT_RANGE_START), (362, "portRangeEnd", &PORT_RANGE_END), (363, "portRangeStepSize", &PORT_RANGE_STEP_SIZE),
    (364, "portRangeNumPorts", &PORT_RANGE_NUM_PORTS), (365, "staMacAddress", &STA_MAC_ADDRESS), (366, "staIPv4Address", &STA_IPV4_ADDRESS), (367, "wtpMacAddress", &WTP_MAC_ADDRESS),
    (368, "ingressInterfaceType", &INGRESS_INTERFACE_TYPE), (369, "egressInterfaceType", &EGRESS_INTERFACE_TYPE), (370, "rtpSequenceNumber", &RTP_SEQUENCE_NUMBER), (371, "userName", &USER_NAME),
    (372, "applicationCategoryName", &APPLICATION_CATEGORY_NAME), (373, "applicationSubCategoryName", &APPLICATION_SUB_CATEGORY_NAME), (374, "applicationGroupName", &APPLICATION_GROUP_NAME),
];
const SCOPE: &[(u64, &str)] = &[(1, "System"), (2, "Interface"), (3, "Line Card"), (4, "Cache"), (5, "Template")];
const REVERSE: u32 = 29305;
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&CFLOW, cflow).on(&[On(Udp, 2055), On(Udp, 4739), On(Udp, 9995), On(Udp, 9996), On(Tcp, 4739)]).heur(ok).decoder(|| Box::new(Dec::default())),
] };
fn find(t: u16) -> Option<&'static (u16, &'static str, &'static Field)> { IES.binary_search_by_key(&t, |x| x.0).ok().map(|i| &IES[i]) }
const MPLS: [&str; 10] = ["MPLS_LABEL_1", "MPLS_LABEL_2", "MPLS_LABEL_3", "MPLS_LABEL_4", "MPLS_LABEL_5", "MPLS_LABEL_6", "MPLS_LABEL_7", "MPLS_LABEL_8", "MPLS_LABEL_9", "MPLS_LABEL_10"];
fn ie_name(v: u64) -> Option<&'static str> { if let 70..=79 = v { return Some(MPLS[v as usize - 70]); } find(u16::try_from(v).ok()?).map(|x| x.1) }
fn w(d: &[u8], o: usize) -> usize { u16::from_be_bytes([d[o], d[o + 1]]) as usize }
fn ok(d: &[u8]) -> bool {
    d.len() >= 16 && match w(d, 0) { 1 => d.len() >= 16 + 48 * w(d, 2).min(1), 5 => d.len() >= 24 && w(d, 2) <= 30, 7 => d.len() >= 24 && w(d, 2) <= 28, 9 => d.len() >= 20, 10 => w(d, 2) >= 16, _ => false }
}
/// One template field: element, length (65535 = variable), enterprise, scope.
#[derive(Clone, Copy)]
struct F { t: u16, l: u16, pen: u32, scope: bool }
struct Tmpl { id: u16, f: Vec<F>, scopes: usize, len: usize, total: usize }
/// Reads one template record. Returns what fits; `len` stays 0 when the record is cut short.
fn template(b: Buf, v: u16, opt: bool) -> Result<Tmpl, Short> {
    let (id, n) = (b.be16(0)?, b.be16(2)? as usize);
    let mut t = Tmpl { id, f: vec![], scopes: 0, len: 0, total: n };
    let mut o = 4;
    if opt { let s = b.be16(4)? as usize; o = 6; if v == 9 { t.scopes = n / 4; t.total = n / 4 + s / 4; } else { t.scopes = s; } }
    for i in 0..t.total {
        let (Ok(ty), Ok(l)) = (b.be16(o), b.be16(o + 2)) else { return Ok(t) };
        o += 4;
        let mut pen = 0;
        if v == 10 && ty & 0x8000 != 0 { let Ok(p) = b.be32(o) else { return Ok(t) }; pen = p; o += 4; }
        t.f.push(F { t: if v == 10 { ty & 0x7fff } else { ty }, l, pen, scope: i < t.scopes });
    }
    t.len = o;
    Ok(t)
}
fn header(v: u16) -> usize { match v { 9 => 20, _ => 16 } }
#[derive(Default)]
struct Dec { t: HashMap<(u32, u16), (u32, Vec<F>)> }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 16 { return if cx.datagram { Frame::Pdu(d.len()) } else { Frame::Need(16) }; }
        let v = w(d, 0) as u16;
        if !cx.datagram {
            if v != 10 || w(d, 2) < 16 { return Frame::Reject; }
            if d.len() < w(d, 2) { return Frame::Need(w(d, 2)); }
        }
        let n = if v == 10 { w(d, 2).clamp(16, d.len()) } else { d.len() };
        if v != 9 && v != 10 || d.len() < header(v) { return Frame::Pdu(d.len()); }
        let b = Buf::new(&d[..n]);
        let dom = b.be32(header(v) - 4).unwrap_or(0);
        let mut o = header(v);
        while let (Ok(id), Ok(l)) = (b.be16(o), b.be16(o + 2)) {
            let l = l as usize; if l < 4 { break; }
            let s = b.sub(o + 4, (l - 4).min(n.saturating_sub(o + 4)));
            if id < 4 {
                let mut p = 0;
                while p + 4 <= s.len() {
                    let Ok(t) = template(s.at(p), v, matches!(id, 1 | 3)) else { break };
                    if t.len == 0 || t.id < 256 { break; }
                    p += t.len; if self.t.len() < 4096 { self.t.insert((dom, t.id), (cx.pkt as u32 + 1, t.f)); }
                }
            } else if id > 255 {
                // The template in force when this set was sent travels with the message.
                let mut spec = String::new();
                if let Some((pkt, f)) = self.t.get(&(dom, id)) {
                    use std::fmt::Write;
                    let _ = write!(spec, "{pkt}"); for x in f { let _ = write!(spec, ";{},{},{},{}", x.t, x.l, x.pen, x.scope as u8); }
                }
                cx.meta.headers.push(("".into(), spec.into()));
            }
            o += l;
        }
        Frame::Pdu(n)
    }
}
fn spec(s: &str) -> Option<(u32, Vec<F>)> {
    let mut it = s.split(';'); let pkt = it.next()?.parse().ok()?;
    Some((pkt, it.filter_map(|f| { let mut p = f.split(',').map(|x| x.parse::<u32>().unwrap_or(0)); Some(F { t: p.next()? as u16, l: p.next()? as u16, pen: p.next()?, scope: p.next()? == 1 }) }).collect()))
}
fn cflow<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v = b.be16(0)?;
    cx.layer(&CFLOW, b, b.len());
    cx.be(&VER, b, 0, 2)?;
    let n = b.be16(2)?;
    if v == 10 { cx.be(&LEN, b, 2, 2)?; } else { cx.be(&COUNT, b, 2, 2)?; }
    let t = if v == 10 { 4 } else { cx.add(&UPTIME, b, 4, 4, Value::D(b.be32(4)? as i64 * 1_000_000)); 8 };
    let secs = b.be32(t)? as i64;
    let ns = if v < 9 { b.be32(t + 4)? as i64 } else { 0 };
    cx.add(&STAMP, b, t, if v < 9 { 8 } else { 4 }, Value::T(secs * 1_000_000_000 + ns)); cx.open();
    cx.be(if v == 10 { &XTIME } else { &SECS }, b, t, 4)?; if v < 9 { cx.be(&NSECS, b, t + 4, 4)?; }
    cx.close();
    if v >= 9 {
        let h = header(v);
        cx.be(&SEQ, b, h - 8, 4)?; let id = b.be32(h - 4)?;
        if v == 9 { cx.be(&SOURCE, b, h - 4, 4)?; info!(cx, "total: {n} (v9) record{} Obs-Domain-ID={id:5}", if n == 1 { "" } else { "s" }); }
        else { cx.be(&OD_ID, b, h - 4, 4)?; info!(cx, "IPFIX flow ({n:4} bytes) Obs-Domain-ID={id:5}"); }
        return sets(cx, b, v, h);
    }
    info!(cx, "total: {n} (v{v}) flow{}", if n == 1 { "" } else { "s" });
    let (mut o, rl) = match v { 1 => (16, 52), 5 => (24, 48), 7 => (24, 52), _ => return Ok(()) };
    if v != 1 { cx.be(&SEQ, b, 16, 4)?; }
    if v == 5 { cx.be(&ENGINE_TYPE, b, 20, 1)?; cx.be(&ENGINE_ID, b, 21, 1)?; cx.bits(&SMODE, b, 22, 2, 0xc000)?; cx.bits(&SRATE, b, 22, 2, 0x3fff)?; }
    for i in 0..n {
        text!(cx, b, o, rl, "pdu {}/{n}", i + 1); cx.open();
        let r = b.at(o); r.bytes(0, 4)?;
        let (s, d) = (cx.ip4(&SRCADDR, r, 0)?, cx.ip4(&DSTADDR, r, 4)?); cx.ip4(&NEXTHOP, r, 8)?;
        cx.be(&INPUTINT, r, 12, 2)?; cx.be(&OUTPUTINT, r, 14, 2)?; cx.be(&PACKETS, r, 16, 4)?; cx.be(&OCTETS, r, 20, 4)?;
        span(cx, r.sub(24, 8), &TIMESTART, &TIMEEND, r.be32(24)? as i64 * 1_000_000, r.be32(28)? as i64 * 1_000_000, "")?;
        cx.be(&SRCPORT, r, 32, 2)?; cx.be(&DSTPORT, r, 34, 2)?;
        if v == 1 {
            cx.bytes(&PAD, r, 36, 2)?; cx.be(&PROTO, r, 38, 1)?; cx.be(&TOS, r, 39, 1)?; cx.be(&TCPFLAGS, r, 40, 1)?; cx.bytes(&PAD, r, 41, 3)?; cx.bytes(&PAD, r, 44, 4)?;
        } else {
            if v == 5 { cx.bytes(&PAD, r, 36, 1)?; } else { cx.be(&FLAGS, r, 36, 1)?; }
            cx.be(&TCPFLAGS, r, 37, 1)?; cx.be(&PROTO, r, 38, 1)?; cx.be(&TOS, r, 39, 1)?; cx.be(&SRCAS, r, 40, 2)?; cx.be(&DSTAS, r, 42, 2)?;
            for (f, o, a) in [(&SRCMASK, 44, s), (&DSTMASK, 45, d)] {
                let m = r.u8(o)?; let x = cx.be(f, r, o, 1).map(|_| cx.nodes.len().wrapping_sub(1))?;
                let net = std::net::Ipv4Addr::from(u32::from_be_bytes(a) & (!0u32).checked_shl(32 - m.min(32) as u32).unwrap_or(0));
                if cx.full() { append!(cx, x, " (prefix: {net}/{m})"); }
            }
            cx.bytes(&PAD, r, 46, 2)?; if v == 7 { cx.ip4(&ROUTERSC, r, 48)?; }
        }
        cx.close(); o += rl;
    }
    Ok(())
}
/// Start and end of a flow under its duration.
fn span<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: &'static Field, e: &'static Field, from: i64, to: i64, unit: &str) -> R {
    let n = cx.gen(&DELTA, Value::D(to.wrapping_sub(from))); if !unit.is_empty() { append!(cx, n, " ({unit})"); }
    cx.open(); let v = |x| if s.ty == Ty::Duration { Value::D(x) } else { Value::T(x) };
    cx.add(s, b, 0, b.len(), v(from)); cx.add(e, b, 0, b.len(), v(to)); cx.close();
    Ok(())
}
fn sets<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v: u16, mut o: usize) -> R {
    let mut specs = cx.pdu.and_then(|p| p.meta.as_ref()).map(|m| m.headers.as_slice()).unwrap_or(&[]).iter();
    let mut i = 0;
    while b.len() >= o + 4 {
        i += 1;
        let (id, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        let n = text!(cx, b, o, l.max(4), "{} {i} [id={id}]", if v == 9 { "FlowSet" } else { "Set" }); cx.open();
        let x = cx.add(&SETID, b, o, 2, Value::U(id as u64));
        label!(cx, x, "FlowSet Id: {} ({id})", match (v, id) { (9, 0) => "Data Template (V9)", (9, 1) => "Options Template(V9)", (10, 2) => "Data Template (V10 [IPFIX])", (10, 3) => "Options Template (V10 [IPFIX])", (_, 256..) => "(Data)", _ => "(Unknown)" });
        cx.be(&SETLEN, b, o + 2, 2)?;
        if l < 4 { cx.expert(Sev::Warn, "Malformed", "Length is less than the header"); cx.close(); return Ok(()); }
        let s = b.sub(o + 4, (l - 4).min(b.len() - o - 4));
        let opt = matches!((v, id), (9, 1) | (10, 3));
        if opt || matches!((v, id), (9, 0) | (10, 2)) { templates(cx, s, v, opt, n)?; }
        else if id > 255 { info_add!(cx, " [Data:{id}]"); data(cx, s, id, specs.next().and_then(|h| spec(&h.1)), n)?; }
        cx.close(); o += l;
    }
    Ok(())
}
fn templates<'a>(cx: &mut Cx<'a>, s: Buf<'a>, v: u16, opt: bool, n: N) -> R {
    append!(cx, n, " ({} Template): ", if opt { "Options" } else { "Data" }); info_add!(cx, " [{}-Template:", if opt { "Options" } else { "Data" });
    let mut o = 0;
    while s.len() >= o + 4 && (o == 0 || s.be16(o)? > 255) {
        let b = s.at(o); let t = template(b, v, opt)?; let id = t.id;
        let c = if o > 0 { "," } else { "" };
        append!(cx, n, "{c}{id}"); info_add!(cx, "{c}{id}");
        let count = b.be16(2)?;
        if opt { text!(cx, b, 0, t.len, "Options Template (Id = {id}) (Scope Count = {}; Data Count = {})", t.scopes, t.total.saturating_sub(t.scopes)); } else { text!(cx, b, 0, t.len, "Template (Id = {id}, Count = {count})"); }
        cx.open(); cx.be(&TEMPLATE_ID, b, 0, 2)?;
        let mut p = 4;
        match (opt, v) { (false, _) => { cx.be(&T_N, b, 2, 2)?; } (_, 9) => { cx.be(&O_SL, b, 2, 2)?; cx.be(&O_L, b, 4, 2)?; p = 6; } _ => { cx.be(&T_TOT, b, 2, 2)?; cx.be(&T_SC, b, 4, 2)?; p = 6; } }
        for (i, f) in t.f.iter().enumerate() {
            let sc = f.scope && v == 9; let rev = f.pen == REVERSE;
            let name = if sc { O_T.lookup(f.t as u64) } else if f.pen == 0 || rev { ie_name(f.t as u64) } else { None };
            let mut name = name.map_or_else(|| f.t.to_string(), String::from);
            if rev { name += " [Reverse]"; } else if f.pen != 0 { name = format!("{:3} [pen: {}]", f.t, super::dhcp::enterprise(f.pen as u64).unwrap_or("(Unknown)")); }
            let (i, m) = if f.scope { (i + 1, t.scopes) } else { (i + 1 - t.scopes, t.total - t.scopes) };
            text!(cx, b, p, if f.pen != 0 { 8 } else { 4 }, "Field ({i}/{m}){}: {name}", if f.scope { " [Scope]" } else { "" }); cx.open();
            if v == 10 {
                cx.flags(b, p, 2, &[(&T_PEN, 0x8000)])?; let x = cx.add(if f.pen == 0 || rev { &T_X } else { &T_E }, b, p, 2, Value::U(f.t as u64));
                if x != NOP { cx.nodes[x].mask = 0x7fff; } if rev { append!(cx, x, " [Reverse]"); }
            } else { cx.be(if sc { &O_T } else { &T_T }, b, p, 2)?; }
            cx.be(&T_L, b, p + 2, 2)?; p += 4; if f.pen != 0 || v == 10 && b.u8(p - 4)? & 0x80 != 0 { cx.be(&T_P, b, p, 4)?; p += 4; }
            cx.close();
        }
        if t.len == 0 { return Err(Short); }
        cx.close(); o += t.len;
    }
    info_add!(cx, "]");
    if o < s.len() { cx.bytes(&PAD, s, o, s.len() - o)?; }
    Ok(())
}
fn data<'a>(cx: &mut Cx<'a>, s: Buf<'a>, _id: u16, t: Option<(u32, Vec<F>)>, n: N) -> R {
    let Some((pkt, f)) = t else {
        let l = s.len(); text!(cx, s, 0, l, "Data ({l} bytes), no template found"); cx.open(); cx.expert(Sev::Warn, "Malformed", "No template found"); cx.close(); return Ok(());
    };
    cx.gen(&TFRAME, Value::U(pkt as u64));
    let min: usize = f.iter().map(|x| if x.l == 65535 { 1 } else { x.l as usize }).sum();
    let (mut o, mut k) = (0, 0);
    while min > 0 && s.len() - o >= min {
        k += 1;
        let r = text!(cx, s, o, 0, "Flow {k}"); cx.open(); let a = o; o = record(cx, s, o, &f)?; cx.set_len(r, o - a); cx.close();
        if o > s.len() { break; }
    }
    append!(cx, n, " ({k} flows)");
    if o < s.len() { cx.bytes(&PAD, s, o, s.len() - o)?; }
    Ok(())
}
/// NTP-format time as Unix nanoseconds.
fn ntp(v: u64) -> i64 { ((v >> 32) as i64 - 2_208_988_800) * 1_000_000_000 + ((v & 0xffff_ffff) as i64 * 1_000_000_000 >> 32) }
fn when(b: Buf, name: &str) -> Option<i64> {
    let v = b.be(0, b.len()).ok()?;
    Some(if name.ends_with("Seconds") { (v as i64).wrapping_mul(1_000_000_000) } else if name.ends_with("Milliseconds") { (v as i64).wrapping_mul(1_000_000) } else { ntp(v) })
}
fn record<'a>(cx: &mut Cx<'a>, s: Buf<'a>, mut o: usize, f: &[F]) -> R<usize> {
    // Start times wait for their end so both show under one duration.
    let mut open: Vec<(u16, i64, Buf<'a>)> = vec![];
    for x in f {
        let mut l = x.l as usize; let mut pre = 0;
        if l == 65535 { l = s.u8(o)? as usize; pre = 1; if l == 255 { l = s.be16(o + 1)? as usize; pre = 3; } }
        s.bytes(o + pre, l)?; let b = s.sub(o + pre, l); o += pre + l;
        if x.scope && x.pen == 0 && (1..=5).contains(&x.t) && l <= 8 && pre == 0 {
            match x.t { 2 | 3 if (1..=8).contains(&l) => { cx.be(if x.t == 2 { &S_IF } else { &S_LC }, b, 0, l)?; } t => { cx.bytes(match t { 1 => &S_SYS, 4 => &S_CA, _ => &S_TM }, b, 0, l)?; } }
            continue;
        }
        if x.pen != 0 && x.pen != REVERSE {
            let n = cx.add(&PEN, b, 0, l, Value::Y(b.d)); if n != NOP { let h: Vec<String> = b.d.iter().map(|x| format!("{x:02x}")).collect(); label!(cx, n, "Enterprise Private entry: ({}) Type {}: Value (hex bytes): {}", super::dhcp::enterprise(x.pen as u64).unwrap_or("(Unknown)"), x.t, h.join(" ")); }
            continue;
        }
        if let (150..=157, 0) | (21 | 22, 0) = (x.t, x.pen) {
            let Some((name, field)) = find(x.t).map(|e| (e.1, e.2)) else { continue };
            let v = if x.t < 100 { b.be(0, l.min(8)).ok().map(|v| (v as i64).wrapping_mul(1_000_000)) } else { when(b, name) };
            let Some(v) = v else { cx.bytes(&UNKF, b, 0, l)?; continue };
            let mate = match x.t { 21 => 22, 22 => 21, t => t ^ 1 };
            match open.iter().position(|e| e.0 == mate) {
                Some(i) => {
                    let (t, w, _) = open.remove(i); let end = matches!(x.t, 21 | 151 | 153 | 155 | 157);
                    let (from, to) = if end { (w, v) } else { (v, w) }; let _ = t;
                    let unit = match x.t { 21 | 22 => "switched", 150 | 151 => "seconds", 152 | 153 => "milliseconds", 154 | 155 => "microseconds", _ => "nanoseconds" };
                    let (sf, ef) = if x.t < 100 { (&TIMESTART, &TIMEEND) } else { (&ABSTIMESTART, &ABSTIMEEND) };
                    span(cx, b, sf, ef, from, to, unit)?;
                }
                None => { let _ = field; open.push((x.t, v, b)) }
            }
            continue;
        }
        let n = value(cx, b, x.t, l)?;
        if pre > 0 { cx.open(); cx.be(&SLEN, s, o - l - pre, 1)?; cx.close(); }
        if x.pen == REVERSE { append!(cx, n, " (Reverse Type {} {})", x.t, ie_name(x.t as u64).unwrap_or("")); }
    }
    for (t, v, b) in open { if let Some(e) = find(t) { cx.add(e.2, b, 0, b.len(), if t < 100 { Value::D(v) } else { Value::T(v) }); } }
    Ok(o)
}
fn value<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u16, l: usize) -> R<N> {
    if l == 0 { return Ok(NOP); }
    match (t, l) {
        (70..=79, 3) => {
            let (v, c) = (b.be24(0)?, cx.nodes.len()); let _ = c;
            let n = text!(cx, b, 0, 3, "MPLS-Label{}: {} exp-bits: {} {}", t - 69, v >> 4, v >> 1 & 7, if v & 1 != 0 { "bottom-of-stack" } else { "" });
            cx.open(); cx.bits(&M_L, b, 0, 3, 0xffff_f0)?; cx.bits(&M_E, b, 2, 1, 0xe)?; cx.flags(b, 2, 1, &[(&M_B, 1)])?; cx.close();
            return Ok(n);
        }
        (89, 1) => {
            let n = text!(cx, b, 0, 1, "Forwarding Status"); cx.open(); let c = cx.bits(&FS, b, 0, 1, 0xc0)?;
            cx.bits(match c { 0 => &FS_U, 1 => &FS_F, 2 => &FS_D, _ => &FS_C }, b, 0, 1, 0x3f)?; cx.close(); return Ok(n);
        }
        (95, 2..) => { cx.be(&APPE, b, 0, 1)?; return Ok(cx.add(&APPL_ID_SELECTOR_ID, b, 1, l - 1, Value::Y(&b.d[1..]))); }
        (210, _) => return Ok(cx.add(&PAD, b, 0, l, Value::Y(b.d))),
        (6, 1 | 2) => {
            let v = b.be(0, l)?; let n = cx.add(&TCPFLAGS, b, 0, l, Value::U(v));
            const F: [(&Field, &str); 8] = [(&CWR, "CWR"), (&ECE, "ECN Echo"), (&URG, "URG"), (&ACK, "ACK"), (&PSH, "PSH"), (&RST, "RST"), (&SYN, "SYN"), (&FIN, "FIN")];
            if l == 2 { label!(cx, n, "TCP Flags: 0x{v:04x}"); if v & 0x100 != 0 { append!(cx, n, ", ECN Nonce Sum"); } }
            for (i, (_, s)) in F.iter().enumerate() { if v & 0x80 >> i != 0 && (l == 2 || i > 1) { append!(cx, n, ", {s}"); } }
            cx.open();
            if l == 2 { cx.bits(&TZERO, b, 0, 2, 0xf000)?; cx.bits(&TRES, b, 0, 2, 0xe00)?; cx.flags(b, 0, 2, &[(&NS, 0x100), (&CWR, 0x80), (&ECE, 0x40), (&URG, 0x20), (&ACK, 0x10), (&PSH, 8), (&RST, 4), (&SYN, 2), (&FIN, 1)])?; }
            else { cx.bits(&TRES, b, 0, 1, 0xc0)?; cx.flags(b, 0, 1, &[(&URG, 0x20), (&ACK, 0x10), (&PSH, 8), (&RST, 4), (&SYN, 2), (&FIN, 1)])?; }
            cx.close(); return Ok(n);
        }
        _ => {}
    }
    let Some(e) = find(t).filter(|e| e.2.ty != Ty::None) else { return Ok(cx.add(&UNKF, b, 0, l, Value::Y(b.d))) };
    let v = match (e.2.ty, l) {
        (Ty::Uint, 1..=8) => Value::U(b.be(0, l)?), (Ty::Bool, 1) => Value::B(b.u8(0)? == 1),
        (Ty::Ipv4, 4) => Value::Ip4(b.arr(0)?), (Ty::Ipv6, 16) => Value::Ip6(b.arr(0)?), (Ty::Mac, 6) => Value::Mac(b.arr(0)?),
        (Ty::Str, _) => Value::S(cx.utf8(&b.d[..b.d.iter().position(|c| *c == 0).unwrap_or(l)])), (Ty::Bytes, _) => Value::Y(b.d),
        (Ty::Time, 4 | 8) => Value::T(when(b, e.1).unwrap_or(0)), (Ty::Float, 4) => Value::F(f32::from_bits(b.be32(0)?) as f64), (Ty::Float, 8) => Value::F(f64::from_bits(b.be64(0)?)),
        _ => return Ok(cx.add(&UNKF, b, 0, l, Value::Y(b.d))),
    };
    Ok(cx.add(e.2, b, 0, l, v))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn table_is_sorted() { assert!(IES.windows(2).all(|w| w[0].0 < w[1].0)); }
    #[test] fn reads_templates() {
        let t = template(Buf::new(&[1, 0, 0, 2, 0, 8, 0, 4, 0x80, 1, 0, 8, 0, 0, 0x72, 0x79]), 10, false).unwrap();
        assert_eq!((t.id, t.len, t.f.len(), t.f[1].pen), (256, 16, 2, REVERSE));
        assert_eq!(template(Buf::new(&[1, 0, 255, 255, 0, 8, 0, 4]), 10, false).unwrap().len, 0);
    }
}
