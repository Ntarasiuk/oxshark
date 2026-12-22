//! sFlow v2, v4 and v5 (RFC 3176, sFlow.org version 5 and its structure registry).
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

const ADDR: &[(u64, &str)] = &[(1, "IPv4"), (2, "IPv6")];
const OUT: &[(u64, &str)] = &[(0, "ifindex"), (1, "packet discarded"), (2, "multiple interfaces")];
const FLOWS: &[(u64, &str)] = &[(1, "Raw packet header"), (2, "Ethernet frame data"), (3, "IPv4 data"), (4, "IPv6 data"), (1001, "Extended switch data"), (1002, "Extended router data"), (1003, "Extended gateway data"), (1004, "Extended user data"), (1005, "Extended URL data"), (1006, "Extended MPLS data"), (1007, "Extended NAT data"), (1008, "Extended MPLS tunnel data"), (1009, "Extended MPLS VC data"), (1010, "Extended MPLS FEC data"), (1011, "Extended MPLS LVP FEC data"), (1012, "Extended VLAN tunnel"), (1013, "Extended 802.11 payload"), (1014, "Extended 802.11 RX"), (1015, "Extended 802.11 TX"), (1016, "Extended 802.11 aggregation")];
const COUNTERS: &[(u64, &str)] = &[(1, "Generic interface counters"), (2, "Ethernet interface counters"), (3, "Token ring counters"), (4, "100 Base VG interface counters"), (5, "VLAN counters"), (6, "IEEE 802.11 counters"), (7, "LAG counters"), (1001, "Processor information"), (1002, "Radio utilization")];
/// Reasons a packet was discarded (ICMP unreachable codes, then sFlow's own).
const DROP: &[(u64, &str)] = &[(0, "Net Unreachable"), (1, "Host Unreachable"), (2, "Protocol Unreachable"), (3, "Port Unreachable"), (4, "Fragmentation Needed and Don't Fragment was Set"), (5, "Source Route Failed"), (6, "Destination Network Unknown"), (7, "Destination Host Unknown"), (8, "Source Host Isolated"), (9, "Communication with Destination Network is Administratively Prohibited"), (10, "Communication with Destination Host is Administratively Prohibited"), (11, "Destination Network Unreachable for Type of Service"), (12, "Destination Host Unreachable for Type of Service"), (13, "Communication Administratively Prohibited"), (14, "Host Precedence Violation"), (15, "Precedence cutoff in effect"), (256, "unknown"), (257, "ttl exceeded"), (258, "ACL"), (259, "no buffer space"), (260, "RED"), (261, "traffic shaping/rate limiting"), (262, "packet too big")];
fields! {
    SFLOW = proto("sflow", "InMon sFlow", "sFlow");
    F_OUT5 = hex("sflow.flow_sample.output_interface", "Output interface", 8);
    VERSION = uint("sflow_245.version", "Datagram version");
    AGENTTYPE = uint("sflow_245.agenttype", "Agent address type").vals(ADDR);
    AGENT = ipv4("sflow_245.agent", "Agent address");
    AGENT_V6 = ipv6("sflow_245.agent.v6", "Agent address");
    SUB_AGENT_ID = uint("sflow_245.sub_agent_id", "Sub-agent ID");
    SAMPLE_LENGTH = uint("sflow_5.sample_length", "Sample length (byte)");
    FLOW_DATA_LENGTH = uint("sflow_5.flow_data_length", "Flow data length (byte)");
    SEQUENCE_NUMBER = uint("sflow_245.sequence_number", "Sequence number");
    SYSUPTIME = uint("sflow_245.sysuptime", "SysUptime");
    NUMSAMPLES = uint("sflow_245.numsamples", "NumSamples");
    SAMPLETYPE = uint("sflow_245.sampletype", "sFlow sample type").vals(&[(1, "Flow sample"), (2, "Counters sample"), (3, "Expanded flow sample"), (4, "Expanded counters sample")]);
    IPV4_PRECEDENCE_TYPE = uint("sflow_245.ipv4_precedence_type", "Precedence").vals(&[(0, "Routine"), (1, "Priority"), (2, "Immediate"), (3, "Flash"), (4, "Flash Override"), (5, "CRITIC/ECP"), (6, "Internetwork Control"), (7, "Network Control")]);
    FLOW_RECORD_FORMAT = uint("sflow_245.flow_record_format", "Format").vals(FLOWS);
    COUNTERS_RECORD_FORMAT = uint("sflow_245.counters_record_format", "Format").vals(COUNTERS);
    HEADER_PROTOCOL = uint("sflow_245.header_protocol", "Header protocol").vals(&[(1, "Ethernet"), (2, "Token Bus"), (3, "Token Ring"), (4, "FDDI"), (5, "Frame Relay"), (6, "X.25"), (7, "PPP"), (8, "SMDS"), (9, "AAL5"), (10, "AAL5-IP (e.g., Cisco AAL5 mux)"), (11, "IPv4"), (12, "IPv6"), (13, "MPLS"), (14, "POS"), (15, "802.11 MAC")]);
    HEADER = bytes("sflow_245.header", "Header of sampled packet");
    PACKET_INFORMATION_TYPE = uint("sflow_245.packet_information_type", "Sample type").vals(&[(1, "Packet headers are sampled"), (2, "IP Version 4 data"), (3, "IP Version 6 data")]);
    EXT_TYPE = uint("sflow_245.extended_information_type", "Extended information type").vals(&[(1, "Extended switch information"), (2, "Extended router information"), (3, "Extended gateway information"), (4, "Extended user information"), (5, "Extended URL information")]);
    VLAN_IN = uint("sflow_245.vlan.in", "Incoming 802.1Q VLAN");
    VLAN_OUT = uint("sflow_245.vlan.out", "Outgoing 802.1Q VLAN");
    PRI_IN = uint("sflow_245.pri.in", "Incoming 802.1p priority");
    PRI_OUT = uint("sflow_245.pri.out", "Outgoing 802.1p priority");
    NEXTHOP = ipv4("sflow_245.nexthop", "Next hop");
    IPV4_SRC = ipv4("sflow_245.ipv4_src", "Source IP address");
    IPV4_DST = ipv4("sflow_245.ipv4_dst", "Destination IP address");
    NEXTHOP_V6 = ipv6("sflow_245.nexthop.v6", "Next hop");
    IPV6_SRC = ipv6("sflow_245.ipv6_src", "Source IP address");
    IPV6_DST = ipv6("sflow_245.ipv6_dst", "Destination IP address");
    NEXTHOP_SRC_MASK = uint("sflow_245.nexthop.src_mask", "Next hop source mask");
    NEXTHOP_DST_MASK = uint("sflow_245.nexthop.dst_mask", "Next hop destination mask");
    IFINDEX = uint("sflow_245.ifindex", "Interface index");
    AS = uint("sflow_245.as", "AS Router");
    SRCAS = uint("sflow_245.srcAS", "AS Source");
    PEERAS = uint("sflow_245.peerAS", "AS Peer");
    DSTASENTRIES = uint("sflow_245.dstASentries", "AS Destinations");
    DSTAS = uint("sflow_245.dstAS", "AS Destination");
    COMMUNITYENTRIES = uint("sflow_245.communityEntries", "Gateway Communities");
    LOCALPREF = uint("sflow_245.localpref", "localpref");
    IFTYPE = uint("sflow_245.iftype", "Interface Type");
    IFSPEED = uint("sflow_245.ifspeed", "Interface Speed");
    IFDIRECTION = uint("sflow_245.ifdirection", "Interface Direction").vals(&[(0, "Unknown"), (1, "Full-Duplex"), (2, "Half-Duplex"), (3, "In"), (4, "Out")]);
    IFADMIN_STATUS = boolean("sflow_245.ifadmin_status", "IfAdminStatus").flag("Up", "Down");
    IFOPER_STATUS = boolean("sflow_245.ifoper_status", "IfOperStatus").flag("Up", "Down");
    IFINOCT = uint("sflow_245.ifinoct", "Input Octets");
    IFINPKT = uint("sflow_245.ifinpkt", "Input Packets");
    IFINMCAST = uint("sflow_245.ifinmcast", "Input Multicast Packets");
    IFINBCAST = uint("sflow_245.ifinbcast", "Input Broadcast Packets");
    IFINDISC = uint("sflow_245.ifindisc", "Input Discarded Packets");
    IFINERR = uint("sflow_245.ifinerr", "Input Errors");
    IFINUNK = uint("sflow_245.ifinunk", "Input Unknown Protocol Packets");
    IFOUTOCT = uint("sflow_245.ifoutoct", "Output Octets");
    IFOUTPKT = uint("sflow_245.ifoutpkt", "Output Packets");
    IFOUTMCAST = uint("sflow_245.ifoutmcast", "Output Multicast Packets");
    IFOUTBCAST = uint("sflow_245.ifoutbcast", "Output Broadcast Packets");
    IFOUTDISC = uint("sflow_245.ifoutdisc", "Output Discarded Packets");
    IFOUTERR = uint("sflow_245.ifouterr", "Output Errors");
    IFPROMISC = uint("sflow_245.ifpromisc", "Promiscuous Mode");
    D3ALIGNMENTERRORS = uint("sflow_245.dot3StatsAlignmentErrors", "Alignment Errors");
    D3FCSERRORS = uint("sflow_245.dot3StatsFCSErrors", "FCS Errors");
    D3SINGLECOLLISIONFRAMES = uint("sflow_245.dot3StatsSingleCollisionFrames", "Single Collision Frames");
    D3MULTIPLECOLLISIONFRAMES = uint("sflow_245.dot3StatsMultipleCollisionFrames", "Multiple Collision Frames");
    D3SQETESTERRORS = uint("sflow_245.dot3StatsSQETestErrors", "SQE Test Errors");
    D3DEFERREDTRANSMISSIONS = uint("sflow_245.dot3StatsDeferredTransmissions", "Deferred Transmissions");
    D3LATECOLLISIONS = uint("sflow_245.dot3StatsLateCollisions", "Late Collisions");
    D3EXCESSIVECOLLISIONS = uint("sflow_245.dot3StatsExcessiveCollisions", "Excessive Collisions");
    D3INTERNALMACTRANSMITERRORS = uint("sflow_245.dot3StatsInternalMacTransmitErrors", "Internal Mac Transmit Errors");
    D3CARRIERSENSEERRORS = uint("sflow_245.dot3StatsCarrierSenseErrors", "Carrier Sense Errors");
    D3FRAMETOOLONGS = uint("sflow_245.dot3StatsFrameTooLongs", "Frame Too Longs");
    D3INTERNALMACRECEIVEERRORS = uint("sflow_245.dot3StatsInternalMacReceiveErrors", "Internal Mac Receive Errors");
    D3SYMBOLERRORS = uint("sflow_245.dot3StatsSymbolErrors", "Symbol Errors");
    D5LINEERRORS = uint("sflow_245.dot5StatsLineErrors", "Line Errors");
    D5BURSTERRORS = uint("sflow_245.dot5StatsBurstErrors", "Burst Errors");
    D5ACERRORS = uint("sflow_245.dot5StatsACErrors", "AC Errors");
    D5ABORTTRANSERRORS = uint("sflow_245.dot5StatsAbortTransErrors", "Abort Trans Errors");
    D5INTERNALERRORS = uint("sflow_245.dot5StatsInternalErrors", "Internal Errors");
    D5LOSTFRAMEERRORS = uint("sflow_245.dot5StatsLostFrameErrors", "Lost Frame Errors");
    D5RECEIVECONGESTIONS = uint("sflow_245.dot5StatsReceiveCongestions", "Receive Congestions");
    D5FRAMECOPIEDERRORS = uint("sflow_245.dot5StatsFrameCopiedErrors", "Frame Copied Errors");
    D5TOKENERRORS = uint("sflow_245.dot5StatsTokenErrors", "Token Errors");
    D5SOFTERRORS = uint("sflow_245.dot5StatsSoftErrors", "Soft Errors");
    D5HARDERRORS = uint("sflow_245.dot5StatsHardErrors", "Hard Errors");
    D5SIGNALLOSS = uint("sflow_245.dot5StatsSignalLoss", "Signal Loss");
    D5TRANSMITBEACONS = uint("sflow_245.dot5StatsTransmitBeacons", "Transmit Beacons");
    D5RECOVERIES = uint("sflow_245.dot5StatsRecoveries", "Recoveries");
    D5LOBEWIRES = uint("sflow_245.dot5StatsLobeWires", "Lobe Wires");
    D5REMOVES = uint("sflow_245.dot5StatsRemoves", "Removes");
    D5SINGLES = uint("sflow_245.dot5StatsSingles", "Singles");
    D5FREQERRORS = uint("sflow_245.dot5StatsFreqErrors", "Freq Errors");
    D12INHIGHPRIORITYFRAMES = uint("sflow_245.dot12InHighPriorityFrames", "In High Priority Frames");
    D12INHIGHPRIORITYOCTETS = uint("sflow_245.dot12InHighPriorityOctets", "In High Priority Octets");
    D12INNORMPRIORITYFRAMES = uint("sflow_245.dot12InNormPriorityFrames", "In Normal Priority Frames");
    D12INNORMPRIORITYOCTETS = uint("sflow_245.dot12InNormPriorityOctets", "In Normal Priority Octets");
    D12INIPMERRORS = uint("sflow_245.dot12InIPMErrors", "In IPM Errors");
    D12INOVERSIZEFRAMEERRORS = uint("sflow_245.dot12InOversizeFrameErrors", "In Oversize Frame Errors");
    D12INDATAERRORS = uint("sflow_245.dot12InDataErrors", "In Data Errors");
    D12INNULLADDRESSEDFRAMES = uint("sflow_245.dot12InNullAddressedFrames", "In Null Addressed Frames");
    D12OUTHIGHPRIORITYFRAMES = uint("sflow_245.dot12OutHighPriorityFrames", "Out High Priority Frames");
    D12OUTHIGHPRIORITYOCTETS = uint("sflow_245.dot12OutHighPriorityOctets", "Out High Priority Octets");
    D12TRANSITIONINTOTRAININGS = uint("sflow_245.dot12TransitionIntoTrainings", "Transition Into Trainings");
    D12HCINHIGHPRIORITYOCTETS = uint("sflow_245.dot12HCInHighPriorityOctets", "HC In High Priority Octets");
    D12HCINNORMPRIORITYOCTETS = uint("sflow_245.dot12HCInNormPriorityOctets", "HC In Normal Priority Octets");
    D12HCOUTHIGHPRIORITYOCTETS = uint("sflow_245.dot12HCOutHighPriorityOctets", "HC Out High Priority Octets");
    VLAN_ID = uint("sflow_245.vlan_id", "VLAN ID");
    OCTETS = uint("sflow_245.octets", "Octets");
    UCASTPKTS = uint("sflow_245.ucastPkts", "Unicast Packets");
    MULTICASTPKTS = uint("sflow_245.multicastPkts", "Multicast Packets");
    BROADCASTPKTS = uint("sflow_245.broadcastPkts", "Broadcast Packets");
    DISCARDS = uint("sflow_245.discards", "Discards");
    D11TRANSMITTEDFRAGMENTCOUNT = uint("sflow_5.dot11TransmittedFragmentCount", "Transmitted Fragment Count");
    D11MULTICASTTRANSMITTEDFRAMECOUNT = uint("sflow_5.dot11MulticastTransmittedFrameCount", "Multicast Transmitted Frame Count");
    D11FAILEDCOUNT = uint("sflow_5.dot11FailedCount", "Failed Count");
    D11RETRYCOUNT = uint("sflow_5.dot11RetryCount", "Retry Count");
    D11MULTIPLERETRYCOUNT = uint("sflow_5.dot11MultipleRetryCount", "Multiple Retry Count");
    D11FRAMEDUPLICATECOUNT = uint("sflow_5.dot11FrameDuplicateCount", "Frame Duplicate Count");
    D11RTSSUCCESSCOUNT = uint("sflow_5.dot11RTSSuccessCount", "RTS Success Count");
    D11RTSFAILURECOUNT = uint("sflow_5.dot11RTSFailureCount", "Failure Count");
    D11ACKFAILURECOUNT = uint("sflow_5.dot11ACKFailureCount", "ACK Failure Count");
    D11RECEIVEDFRAGMENTCOUNT = uint("sflow_5.dot11ReceivedFragmentCount", "Received Fragment Count");
    D11MULTICASTRECEIVEDFRAMECOUNT = uint("sflow_5.dot11MulticastReceivedFrameCount", "Multicast Received Frame Count");
    D11FCSERRORCOUNT = uint("sflow_5.dot11FCSErrorCount", "FCS Error Count");
    D11TRANSMITTEDFRAMECOUNT = uint("sflow_5.dot11TransmittedFrameCount", "Transmitted Frame Count");
    D11WEPUNDECRYPTABLECOUNT = uint("sflow_5.dot11WEPUndecryptableCount", "WEP Undecryptable Count");
    D11QOSDISCARDEDFRAGMENTCOUNT = uint("sflow_5.dot11QoSDiscardedFragmentCount", "QoS Discarded Fragment Count");
    D11ASSOCIATEDSTATIONCOUNT = uint("sflow_5.dot11AssociatedStationCount", "Associated Station Count");
    D11QOSCFPOLLSRECEIVEDCOUNT = uint("sflow_5.dot11QoSCFPollsReceivedCount", "QoS CF Polls Received Count");
    D11QOSCFPOLLSUNUSEDCOUNT = uint("sflow_5.dot11QoSCFPollsUnusedCount", "QoS CF Polls Unused Count");
    D11QOSCFPOLLSUNUSABLECOUNT = uint("sflow_5.dot11QoSCFPollsUnusableCount", "QoS CF Polls Unusable Count");
    D11QOSCFPOLLSLOSTCOUNT = uint("sflow_5.dot11QoSCFPollsLostCount", "QoS CF Polls Lost Count");
    CPU_5S = uint("sflow_5.cpu_5s", "5s CPU Load (100 = 1%)");
    CPU_1M = uint("sflow_5.cpu_1m", "1m CPU Load (100 = 1%)");
    CPU_5M = uint("sflow_5.cpu_5m", "5m CPU Load (100 = 1%)");
    TOTAL_MEMORY = uint("sflow_5.total_memory", "Total Memory");
    FREE_MEMORY = uint("sflow_5.free_memory", "Free Memory");
    ELAPSED_TIME = uint("sflow_5.elapsed_time", "Elapsed Time (ms)");
    ON_CHANNEL_TIME = uint("sflow_5.on_channel_time", "On Channel (ms)");
    CHANNEL_BUSY_TIME = uint("sflow_5.channel_busy_time", "On Channel Busy (ms)");
    HEADER_FRAME_LENGTH = uint("sflow_245.header.frame_length", "Frame Length");
    HEADER_PAYLOAD_STRIPPED = uint("sflow_245.header.payload_stripped", "Payload stripped");
    HEADER_SAMPLED_HEADER_LENGTH = uint("sflow_245.header.sampled_header_length", "Sampled header length");
    X_MPLS_IN_LABEL_STACK_ENTRIES = uint("sflow_245.extended_mpls.in_label_stack_entries", "In Label Stack Entries");
    X_MPLS_IN_LABEL = uint("sflow_245.extended_mpls.in_label", "Label");
    X_MPLS_OUT_LABEL_STACK_ENTRIES = uint("sflow_245.extended_mpls.out_label_stack_entries", "Out Label Stack Entries");
    X_MPLS_OUT_LABEL = uint("sflow_245.extended_mpls.out_label", "Label");
    ETHERNET_LENGTH = uint("sflow_245.ethernet.length", "Length of MAC Packet");
    ETHERNET_SOURCE_MAC_ADDRESS = mac("sflow_245.ethernet.source_mac_address", "Source MAC Address");
    ETHERNET_DESTINATION_MAC_ADDRESS = mac("sflow_245.ethernet.destination_mac_address", "Destination MAC Address");
    ETHERNET_PACKET_TYPE = hex("sflow_245.ethernet.packet_type", "Ethernet Packet Type", 8).vals_fn(super::link::ethertype);
    IP_LENGTH = uint("sflow_245.ip.length", "Length of IP Packet");
    IP_SOURCE_PORT = uint("sflow_245.ip.source_port", "Source Port");
    IP_DESTINATION_PORT = uint("sflow.ip.destination_port", "Destination Port");
    IP_TCP_FLAG_CWR = boolean("sflow_245.ip.tcp_flag.cwr", "TCP Flag (CWR)").flag("Set", "Not set");
    IP_TCP_FLAG_ECE = boolean("sflow_245.ip.tcp_flag.ece", "TCP Flag (ECE)").flag("Set", "Not set");
    IP_TCP_FLAG_URG = boolean("sflow_245.ip.tcp_flag.urg", "TCP Flag (URG)").flag("Set", "Not set");
    IP_TCP_FLAG_ACK = boolean("sflow_245.ip.tcp_flag.ack", "TCP Flag (ACK)").flag("Set", "Not set");
    IP_TCP_FLAG_PSH = boolean("sflow_245.ip.tcp_flag.psh", "TCP Flag (PSH)").flag("Set", "Not set");
    IP_TCP_FLAG_RST = boolean("sflow_245.ip.tcp_flag.rst", "TCP Flag (RST)").flag("Set", "Not set");
    IP_TCP_FLAG_SYN = boolean("sflow_245.ip.tcp_flag.syn", "TCP Flag (SYN)").flag("Set", "Not set");
    IP_TCP_FLAG_FIN = boolean("sflow_245.ip.tcp_flag.fin", "TCP Flag (FIN)").flag("Set", "Not set");
    IPV4_DELAY = boolean("sflow_245.ipv4_delay", "Delay").flag("Low", "Normal");
    IPV4_THROUGHPUT = boolean("sflow_245.ipv4_throughput", "Throughput").flag("High", "Normal");
    IPV4_RELIABILITY = boolean("sflow_245.ipv4_reliability", "Reliability").flag("High", "Normal");
    IPV4_COST = boolean("sflow_245.ipv4_cost", "Cost (RFC1349)").flag("Minimum", "Normal");
    IPV6_PRIORITY = uint("sflow_245.ipv6_priority", "Priority");
    X_USER_SOURCE_CHARACTER_SET = uint("sflow_5.extended_user.source_character_set", "Source Character Set");
    X_USER_SOURCE_LEN = uint("sflow_5.extended_user.source_user_string_length", "Source User String Length (bytes)");
    X_USER_DESTINATION_CHARACTER_SET = uint("sflow_5.extended_user.destination_character_set", "Destination Character Set");
    X_USER_DESTINATION_LEN = uint("sflow_5.extended_user.destination_user_string_length", "Destination User String Length (bytes)");
    X_URL_URL_LENGTH = uint("sflow_5.extended_url.url_length", "URL Length (bytes)");
    X_URL_HOST_LENGTH = uint("sflow_5.extended_url.host_length", "Host Length (bytes)");
    X_TUN_NAME_LENGTH = uint("sflow_5.extended_mpls_tunnel.name_length", "Tunnel Name Length (bytes)");
    X_TUN_ID = uint("sflow_5.extended_mpls_tunnel.id", "Tunnel ID");
    X_TUN_COS_VALUE = uint("sflow_5.extended_mpls_tunnel.cos_value", "Tunnel COS Value");
    X_VC_INSTANCE_NAME_LENGTH = uint("sflow_5.extended_mpls_vc.instance_name_length", "VC Instance Name Length (bytes)");
    X_VC_ID = uint("sflow_5.extended_mpls_vc.id", "VLL/VC ID");
    X_VC_LABEL_COS_VALUE = uint("sflow_5.extended_mpls_vc.label_cos_value", "VC Label COS Value");
    X_MPLS_FTN_DESCRIPTION_LENGTH = uint("sflow_5.extended_mpls.ftn_description_length", "MPLS FTN Description Length (bytes)");
    X_MPLS_FTN_MASK = uint("sflow_5.extended_mpls.ftn_mask", "MPLS FTN Mask");
    X_MPLS_FEC_ADDRESS_PREFIX_LENGTH = uint("sflow_5.extended_mpls.fec_address_prefix_length", "MPLS FEC Address Prefix Length (bytes)");
    X_VLAN_TUNNEL_NUMBER_OF_LAYERS = uint("sflow_5.extended_vlan_tunnel.number_of_layers", "Number of Layers");
    X_VLAN_TUNNEL_TPID_TCI_PAIR = uint("sflow_5.extended_vlan_tunnel.tpid_tci_pair", "TPID/TCI Pair as Integer");
    X_W_OUI = hex("sflow_5.extended_80211.oui", "OUI", 6);
    X_W_SUITE_TYPE = uint("sflow_5.extended_80211.suite_type", "Suite Type").vals(&[(0, "Use group cipher suite"), (1, "WEP-40"), (2, "TKIP"), (4, "CCMP"), (5, "WEP-104")]);
    X_W_PAYLOAD_LENGTH = uint("sflow_5.extended_80211.payload_length", "Payload Length");
    X_W_RX_BSSID = mac("sflow_5.extended_80211.rx.bssid", "BSSID");
    X_W_RX_VERSION = uint("sflow_5.extended_80211.rx.version", "Version").vals(&[(1, "802.11a"), (2, "802.11b"), (3, "802.11g"), (4, "802.11n")]);
    X_W_RX_CHANNEL = uint("sflow_5.extended_80211.rx.channel", "Channel");
    X_W_RX_SPEED = uint("sflow_5.extended_80211.rx.speed", "Speed");
    X_W_RX_RSNI = uint("sflow_5.extended_80211.rx.rsni", "RSNI");
    X_W_RX_RCPI = uint("sflow_5.extended_80211.rx.rcpi", "RCPI");
    X_W_RX_PACKET_DURATION = uint("sflow_5.extended_80211.rx.packet_duration", "Packet Duration (ms)");
    X_W_TX_BSSID = mac("sflow_5.extended_80211.tx.bssid", "BSSID");
    X_W_TX_VERSION = uint("sflow_5.extended_80211.tx.version", "Version").vals(&[(1, "802.11a"), (2, "802.11b"), (3, "802.11g"), (4, "802.11n")]);
    X_W_TX_RETRANSMISSIONS = uint("sflow_5.extended_80211.tx.retransmissions", "Retransmissions");
    X_W_TX_PACKET_DURATION = uint("sflow_5.extended_80211.tx.packet_duration", "Packet Duration (ms)");
    X_W_TX_RETRANSMISSION_DURATION = uint("sflow_5.extended_80211.tx.retransmission_duration", "Retransmission Duration (ms)");
    X_W_TX_CHANNEL = uint("sflow_5.extended_80211.tx.channel", "Channel");
    X_W_TX_SPEED = uint("sflow_5.extended_80211.tx.speed", "Speed");
    X_W_TX_POWER = uint("sflow_5.extended_80211.tx.power", "Power");
    F_SEQUENCE_NUMBER = uint("sflow.flow_sample.sequence_number", "Sequence number");
    F_SOURCE_ID_CLASS = uint("sflow.flow_sample.source_id_class", "Source ID class");
    F_SAMPLING_RATE = uint("sflow.flow_sample.sampling_rate", "Sampling rate");
    F_SAMPLE_POOL = uint("sflow.flow_sample.sample_pool", "Sample pool");
    F_DROPPED_PACKETS = uint("sflow.flow_sample.dropped_packets", "Dropped packets");
    F_IN = uint("sflow.flow_sample.input_interface", "Input interface (ifIndex)");
    F_MULTIPLE_OUTPUTS = uint("sflow.flow_sample.multiple_outputs", "Multiple outputs");
    F_OUTX_FORMAT = uint("sflow.flow_sample.output_interface.expanded.format", "Output interface expanded format").vals(OUT);
    F_OUT = uint("sflow.flow_sample.output_interface", "Output interface (ifIndex)");
    F_OUT_FORMAT = uint("sflow.flow_sample.output_interface_format", "Output interface format").vals(OUT);
    F_OUT_VALUE = uint("sflow.flow_sample.output_interface_value", "Output interface value");
    ENTERPRISE = uint("sflow.enterprise", "Enterprise");
    ENTERPRISE_LENGTH = uint("sflow.enterprise.length", "Length");
    ENTERPRISE_DATA = bytes("sflow.enterprise.data", "Data");
    F_FLOW_RECORD = uint("sflow.flow_sample.flow_record", "Flow record");
    F_SOURCE_ID_TYPE = uint("sflow.flow_sample.source_id_type", "Source ID type");
    F_SOURCE_ID_INDEX = uint("sflow.flow_sample.source_id_index", "Source ID index");
    F_IN_FORMAT = uint("sflow.flow_sample.input_interface_format", "Input interface format");
    F_IN_VALUE = uint("sflow.flow_sample.input_interface_value", "Input interface value");
    F_OUTX_VALUE = uint("sflow.flow_sample.output_interface_expanded.value", "Output interface expanded value");
    F_OUTX_VALUE_DISCARDED = uint("sflow.flow_sample.output_interface_expanded.value_discarded", "Output interface packet discarded");
    F_OUTX_NUMBER = uint("sflow.flow_sample.output_interface_expanded.number", "Output inferface number of interfaces");
    F_OUTX_IFINDEX = uint("sflow.flow_sample.output_interface_expanded.ifindex", "Output interface ifIndex");
    C_SEQUENCE_NUMBER = uint("sflow.counters_sample.sequence_number", "Sequence number");
    C_SOURCE_ID_CLASS = uint("sflow.counters_sample.source_id_class", "Source ID class");
    C_SAMPLING_INTERVAL = uint("sflow.counters_sample.sampling_interval", "Sampling Interval");
    C_COUNTERS_TYPE = uint("sflow.counters_sample.counters_type", "Counters type").vals(&[(1, "Generic counters"), (2, "Ethernet counters"), (3, "Token Ring counters"), (4, "FDDI counters"), (5, "100baseVG counters"), (6, "WAN counters"), (7, "VLAN counters")]);
    C_SOURCE_ID_TYPE = uint("sflow.counters_sample.source_id_type", "Source ID type");
    C_SOURCE_ID_INDEX = uint("sflow.counters_sample.source_id_index", "Source ID index");
    C_COUNTERS_RECORDS = uint("sflow.counters_sample.counters_records", "Counters records");
    LAG_PADDING = bytes("sflow.lag_port.padding", "Padding");
    LAG_ACTOR_SYSTEM_ID = mac("sflow.lag_port.actor_system_id", "Actor System ID");
    LAG_PARTNER_OPER_SYSTEM_ID = mac("sflow.lag_port.partner_oper_system_id", "Partner Oper System ID");
    LAG_ATTACHED_AGG_ID = uint("sflow.lag_port.attached_agg_id", "Port Attached Agg ID");
    LAG_STATE = hex("sflow.lag_port.state", "State", 8);
    LAG_ACTOR_ADMIN_STATE = boolean("sflow.lag_port.actor_admin_state", "Actor Admin State");
    LAG_ACTOR_OPER_STATE = boolean("sflow.lag_port.actor_oper_state", "Actor Oper State");
    LAG_PARTNER_ADMIN_STATE = boolean("sflow.lag_port.partner_admin_state", "Partner Admin State");
    LAG_PARTNER_OPER_STATE = boolean("sflow.lag_port.partner_oper_state", "Partner Oper State");
    LAG_RESERVED = hex("sflow.lag_port.reserved", "Reserved", 8);
    LAG_LACPDUS_RX = uint("sflow.lag_port.lacpdus.rx", "LACPDUs Rx");
    LAG_MARKER_PDUS_RX = uint("sflow.lag_port.marker_pdus.rx", "Marker PDUs Rx");
    LAG_MARKER_RESPONSE_PDUS_RX = uint("sflow.lag_port.marker_response_pdus.rx", "Marker Response PDUs Rx");
    LAG_UNKNOWN_RX = uint("sflow.lag_port.unknown.rx", "Unknown Rx");
    LAG_ILLEGAL_RX = uint("sflow.lag_port.illegal.rx", "Illegal Rx");
    LAG_LACPDUS_TX = uint("sflow.lag_port.lacpdus.tx", "LACPDUs Tx");
    LAG_MARKER_PDUS_TX = uint("sflow.lag_port.marker_pdus.tx", "Marker PDUs Tx");
    LAG_MARKER_RESPONSE_PDUS_TX = uint("sflow.lag_port.marker_response_pdus.tx", "Marker Response PDUs Tx");
    AS_TYPE = uint("sflow.as_type", "AS Type");
    IP_PROTOCOL = uint("sflow.ip_protocol", "IP Protocol").vals_fn(ip_proto);
    X_USER_SOURCE_USER = string("sflow_5.extended_user.source_user", "Source User");
    X_USER_DESTINATION_USER = string("sflow_5.extended_user.destination_user", "Destination User");
    X_URL_DIRECTION = uint("sflow_5.extended_url.direction", "Direction");
    X_URL_URL = string("sflow_5.extended_url.url", "URL");
    X_URL_HOST = string("sflow_5.extended_url.host", "Host");
    X_TUN_TUNNEL_NAME = string("sflow_5.extended_mpls_tunnel.tunnel_name", "Tunnel Name");
    X_VC_VC_INSTANCE_NAME = string("sflow_5.extended_mpls_vc.vc_instance_name", "VC Instance Name");
    X_MPLS_FTN_DESCRIPTION = string("sflow_5.extended_mpls.ftn_description", "MPLS FTN Description");
    X_W_PAYLOAD = bytes("sflow_5.extended_80211.payload", "Payload");
    X_W_RX_SSID = string("sflow_5.extended_80211.rx.ssid", "SSID");
    X_W_TX_SSID = string("sflow_5.extended_80211.tx.ssid", "SSID");
    F_INDEX = uint("sflow.flow_sample.index", "Index");
    C_INDEX = uint("sflow.counters_sample.index", "Index");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&SFLOW, sflow).on(&[On(Udp, 6343)]).heur(ok)] };
fn ok(d: &[u8]) -> bool { d.len() >= 8 && d[..3] == [0; 3] && matches!(d[3], 2 | 4 | 5) }

type FS = &'static [&'static Field];
const GENERIC: FS = &[&IFINPKT, &IFINMCAST, &IFINBCAST, &IFINDISC, &IFINERR, &IFINUNK, &IFOUTOCT, &IFOUTPKT, &IFOUTMCAST, &IFOUTBCAST, &IFOUTDISC, &IFOUTERR, &IFPROMISC];
const ETHER: FS = &[&D3ALIGNMENTERRORS, &D3FCSERRORS, &D3SINGLECOLLISIONFRAMES, &D3MULTIPLECOLLISIONFRAMES, &D3SQETESTERRORS, &D3DEFERREDTRANSMISSIONS, &D3LATECOLLISIONS, &D3EXCESSIVECOLLISIONS, &D3INTERNALMACTRANSMITERRORS, &D3CARRIERSENSEERRORS, &D3FRAMETOOLONGS, &D3INTERNALMACRECEIVEERRORS, &D3SYMBOLERRORS];
const TOKEN: FS = &[&D5LINEERRORS, &D5BURSTERRORS, &D5ACERRORS, &D5ABORTTRANSERRORS, &D5INTERNALERRORS, &D5LOSTFRAMEERRORS, &D5RECEIVECONGESTIONS, &D5FRAMECOPIEDERRORS, &D5TOKENERRORS, &D5SOFTERRORS, &D5HARDERRORS, &D5SIGNALLOSS, &D5TRANSMITBEACONS, &D5RECOVERIES, &D5LOBEWIRES, &D5REMOVES, &D5SINGLES, &D5FREQERRORS];
const VG: FS = &[&D12INHIGHPRIORITYFRAMES, &D12INHIGHPRIORITYOCTETS, &D12INNORMPRIORITYFRAMES, &D12INNORMPRIORITYOCTETS, &D12INIPMERRORS, &D12INOVERSIZEFRAMEERRORS, &D12INDATAERRORS, &D12INNULLADDRESSEDFRAMES, &D12OUTHIGHPRIORITYFRAMES, &D12OUTHIGHPRIORITYOCTETS, &D12TRANSITIONINTOTRAININGS, &D12HCINHIGHPRIORITYOCTETS, &D12HCINNORMPRIORITYOCTETS, &D12HCOUTHIGHPRIORITYOCTETS];
const VLANC: FS = &[&VLAN_ID, &OCTETS, &UCASTPKTS, &MULTICASTPKTS, &BROADCASTPKTS, &DISCARDS];
const WIFI: FS = &[&D11TRANSMITTEDFRAGMENTCOUNT, &D11MULTICASTTRANSMITTEDFRAMECOUNT, &D11FAILEDCOUNT, &D11RETRYCOUNT, &D11MULTIPLERETRYCOUNT, &D11FRAMEDUPLICATECOUNT, &D11RTSSUCCESSCOUNT, &D11RTSFAILURECOUNT, &D11ACKFAILURECOUNT, &D11RECEIVEDFRAGMENTCOUNT, &D11MULTICASTRECEIVEDFRAMECOUNT, &D11FCSERRORCOUNT, &D11TRANSMITTEDFRAMECOUNT, &D11WEPUNDECRYPTABLECOUNT, &D11QOSDISCARDEDFRAGMENTCOUNT, &D11ASSOCIATEDSTATIONCOUNT, &D11QOSCFPOLLSRECEIVEDCOUNT, &D11QOSCFPOLLSUNUSEDCOUNT, &D11QOSCFPOLLSUNUSABLECOUNT, &D11QOSCFPOLLSLOSTCOUNT];
const LAGC: FS = &[&LAG_LACPDUS_RX, &LAG_MARKER_PDUS_RX, &LAG_MARKER_RESPONSE_PDUS_RX, &LAG_UNKNOWN_RX, &LAG_ILLEGAL_RX, &LAG_LACPDUS_TX, &LAG_MARKER_PDUS_TX, &LAG_MARKER_RESPONSE_PDUS_TX];
const CPU: FS = &[&CPU_5S, &CPU_1M, &CPU_5M, &TOTAL_MEMORY, &FREE_MEMORY];
const RADIO: FS = &[&ELAPSED_TIME, &ON_CHANNEL_TIME, &CHANNEL_BUSY_TIME];
fn wide(f: &Field) -> usize { let n = f.name; if n.ends_with("Octets") || n.ends_with("octets") || n.ends_with("oct") || n.ends_with("memory") || n.ends_with("speed") { 8 } else { 4 } }

/// A read position over XDR data; every item is 4-byte aligned.
struct X<'a> { b: Buf<'a>, o: usize }
impl<'a> X<'a> {
    fn num(&mut self, cx: &mut Cx<'a>, f: &'static Field) -> R<u64> { let l = wide(f); self.o += l; cx.be(f, self.b, self.o - l, l) }
    fn all(&mut self, cx: &mut Cx<'a>, fs: &[&'static Field]) -> R { for f in fs { self.num(cx, f)?; } Ok(()) }
    fn text(&mut self, cx: &mut Cx<'a>, l: Option<&'static Field>, f: &'static Field) -> R {
        let n = match l { Some(l) => self.num(cx, l)? as usize, None => { self.o += 4; self.b.be32(self.o - 4)? as usize } };
        cx.str(f, self.b, self.o, n)?; self.o += n.next_multiple_of(4); Ok(())
    }
    fn mac(&mut self, cx: &mut Cx<'a>, f: &'static Field) -> R { cx.mac(f, self.b, self.o)?; self.o += 8; Ok(()) }
    fn addr(&mut self, cx: &mut Cx<'a>, v4: &'static Field, v6: &'static Field) -> R {
        let t = self.b.be32(self.o)?; self.o += 4;
        match t { 1 => { cx.ip4(v4, self.b, self.o)?; self.o += 4; } 2 => { cx.ip6(v6, self.b, self.o)?; self.o += 16; } _ => cx.expert(Sev::Warn, "Malformed", "Unknown/invalid address type") }
        Ok(())
    }
    /// Number with some values that have a meaning of their own.
    fn special(&mut self, cx: &mut Cx<'a>, f: &'static Field, s: &[(u64, &str)]) -> R {
        let v = self.b.be32(self.o)? as u64; let n = cx.add(f, self.b, self.o, 4, Value::U(v)); self.o += 4;
        if let Some(t) = s.iter().find(|x| x.0 == v) { label!(cx, n, "{}: {}", f.label, t.1); }
        Ok(())
    }
}

fn sflow<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SFLOW, b, b.len());
    let mut x = X { b, o: 0 };
    let v = x.num(cx, &VERSION)?; let t = x.num(cx, &AGENTTYPE)?;
    info!(cx, "V{v}");
    match t {
        1 => { let a = cx.ip4(&AGENT, b, 8)?; x.o += 4; info_add!(cx, ", agent {}", std::net::Ipv4Addr::from(a)); }
        2 => { let a = cx.ip6(&AGENT_V6, b, 8)?; x.o += 16; info_add!(cx, ", agent {}", std::net::Ipv6Addr::from(a)); }
        _ => {}
    }
    if v == 5 { let s = x.num(cx, &SUB_AGENT_ID)?; info_add!(cx, ", sub-agent ID {s}"); }
    let seq = x.num(cx, &SEQUENCE_NUMBER)?; info_add!(cx, ", seq {seq}");
    let up = b.be32(x.o)?; let n = cx.add(&SYSUPTIME, b, x.o, 4, Value::U(up as u64)); x.o += 4;
    if cx.full() { label!(cx, n, "SysUptime: {} ({up}ms)", span_text(up as u64 / 1000)); }
    let n = x.num(cx, &NUMSAMPLES)?; info_add!(cx, ", {n} samples");
    for _ in 0..n { if v == 5 { sample5(cx, &mut x)?; } else { sample4(cx, &mut x)?; } }
    Ok(())
}
fn span_text(s: u64) -> String {
    let mut o = vec![]; let p = |v: u64, u: &str| format!("{v} {u}{}", if v == 1 { "" } else { "s" });
    for (v, u) in [(s / 86400, "day"), (s / 3600 % 24, "hour"), (s / 60 % 60, "minute"), (s % 60, "second")] { if v > 0 { o.push(p(v, u)); } }
    if o.is_empty() { "0 seconds".into() } else { o.join(", ") }
}
/// The enterprise and format of a v5 record.
fn kind<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, f: &'static Field) -> R<(u32, u32)> {
    let v = x.b.be32(x.o)?; let n = cx.add(&ENTERPRISE, x.b, x.o, 4, Value::U(v as u64 >> 12));
    if n != NOP { cx.nodes[n].mask = 0xffff_f000; }
    let e = v >> 12; label!(cx, n, "Enterprise: {} ({e})", if e == 0 { "standard sFlow" } else { "Non-standard sFlow" });
    if e == 0 { cx.bits(f, x.b, x.o, 4, 0xfff)?; }
    x.o += 4;
    Ok((e, v & 0xfff))
}
fn opaque<'a>(cx: &mut Cx<'a>, x: &mut X<'a>) -> R { let l = x.num(cx, &ENTERPRISE_LENGTH)? as usize; cx.bytes(&ENTERPRISE_DATA, x.b, x.o, l)?; x.o += l.next_multiple_of(4); Ok(()) }
fn out<'a>(cx: &mut Cx<'a>, x: &mut X<'a>) -> R {
    let v = x.b.be32(x.o)?; cx.add(&F_OUT5, x.b, x.o, 4, Value::U(v as u64)); cx.open();
    let f = cx.bits(&F_OUT_FORMAT, x.b, x.o, 4, 0xc000_0000)?; let i = v & 0x3fff_ffff;
    let n = cx.add(&F_OUT_VALUE, x.b, x.o, 4, Value::U(i as u64)); if n != NOP { cx.nodes[n].mask = 0x3fff_ffff; }
    match f { 1 => label!(cx, n, "Output interface value: {} ({i})", DROP.iter().find(|d| d.0 == i as u64).map_or("Unknown", |d| d.1)), 2 if i == 0 => label!(cx, n, "Output interface value: 0 unknown number of interfaces greater than 1"), _ => {} }
    cx.close(); x.o += 4;
    Ok(())
}
fn rates<'a>(cx: &mut Cx<'a>, x: &mut X<'a>) -> R {
    let v = x.b.be32(x.o)?; let n = cx.add(&F_SAMPLING_RATE, x.b, x.o, 4, Value::U(v as u64)); label!(cx, n, "Sampling rate: 1 out of {v} packets"); x.o += 4;
    let v = x.b.be32(x.o)?; let n = cx.add(&F_SAMPLE_POOL, x.b, x.o, 4, Value::U(v as u64)); label!(cx, n, "Sample pool: {v} total packets"); x.o += 4;
    x.num(cx, &F_DROPPED_PACKETS)?; Ok(())
}
fn sample5<'a>(cx: &mut Cx<'a>, x: &mut X<'a>) -> R {
    let b = x.b; let at = x.o; let v = b.be32(at)?; let l = b.be32(at + 4)? as usize;
    let name = if v >> 12 != 0 { "Unknown enterprise format" } else { SAMPLETYPE.lookup(v as u64).unwrap_or("Unknown sample format") };
    let n = text!(cx, b, at, 8 + l, "{name}"); cx.open();
    let (e, f) = kind(cx, x, &SAMPLETYPE)?;
    if e != 0 { opaque(cx, x)?; cx.close(); return Ok(()); }
    x.num(cx, &SAMPLE_LENGTH)?;
    b.bytes(at + 8, l)?;
    let mut s = X { b: b.sub(at + 8, l), o: 0 }; x.o += l;
    let s = &mut s;
    if (1..=4).contains(&f) { append!(cx, n, ", seq {}", s.b.be32(0)?); }
    match f {
        1 => { s.num(cx, &F_SEQUENCE_NUMBER)?; cx.bits(&F_SOURCE_ID_CLASS, s.b, 4, 4, 0xff00_0000)?; cx.bits(&F_INDEX, s.b, 4, 4, 0xff_ffff)?; s.o = 8; rates(cx, s)?; s.num(cx, &F_IN)?; out(cx, s)?; }
        3 => {
            s.num(cx, &F_SEQUENCE_NUMBER)?; s.num(cx, &F_SOURCE_ID_TYPE)?; s.num(cx, &F_SOURCE_ID_INDEX)?; rates(cx, s)?; s.num(cx, &F_IN_FORMAT)?; s.num(cx, &F_IN_VALUE)?;
            match s.num(cx, &F_OUTX_FORMAT)? { 0 => { s.num(cx, &F_OUTX_IFINDEX)?; } 1 => { s.num(cx, &F_OUTX_VALUE_DISCARDED)?; } 2 => s.special(cx, &F_OUTX_NUMBER, &[(0, "0 unknown number of interfaces greater than 1")])?, _ => { s.num(cx, &F_OUTX_VALUE)?; } }
        }
        2 => { s.num(cx, &C_SEQUENCE_NUMBER)?; cx.bits(&C_SOURCE_ID_TYPE, s.b, 4, 4, 0xff00_0000)?; cx.bits(&C_SOURCE_ID_INDEX, s.b, 4, 4, 0xff_ffff)?; s.o = 8; }
        4 => { s.num(cx, &C_SEQUENCE_NUMBER)?; s.num(cx, &C_SOURCE_ID_TYPE)?; s.num(cx, &C_SOURCE_ID_INDEX)?; }
        _ => { cx.close(); return Ok(()); }
    }
    let flow = f % 2 == 1;
    let n = s.num(cx, if flow { &F_FLOW_RECORD } else { &C_COUNTERS_RECORDS })?;
    for _ in 0..n {
        let at = s.o; let v = s.b.be32(at)?; let l = s.b.be32(at + 4)? as usize;
        let ft: &'static Field = if flow { &FLOW_RECORD_FORMAT } else { &COUNTERS_RECORD_FORMAT };
        text!(cx, s.b, at, 8 + l, "{}", if v >> 12 != 0 { "Unknown enterprise format" } else { ft.lookup(v as u64).unwrap_or("Unknown") }); cx.open();
        let (e, f) = kind(cx, s, ft)?;
        if e != 0 { opaque(cx, s)?; } else {
            s.num(cx, &FLOW_DATA_LENGTH)?; s.b.bytes(s.o, l)?;
            let mut r = X { b: s.b.sub(s.o, l), o: 0 }; s.o += l.next_multiple_of(4);
            if flow { flow5(cx, &mut r, f)?; } else { counters(cx, &mut r, f)?; }
        }
        cx.close();
    }
    cx.close();
    Ok(())
}
fn counters<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, f: u32) -> R {
    match f {
        1 => { x.all(cx, &[&IFINDEX, &IFTYPE, &IFSPEED, &IFDIRECTION])?; cx.flags(x.b, x.o, 4, &[(&IFADMIN_STATUS, 1), (&IFOPER_STATUS, 2)])?; x.o += 4; x.num(cx, &IFINOCT)?; x.all(cx, GENERIC) }
        2 => x.all(cx, ETHER), 3 => x.all(cx, TOKEN), 4 => x.all(cx, VG), 5 => x.all(cx, VLANC), 6 => x.all(cx, WIFI), 1001 => x.all(cx, CPU), 1002 => x.all(cx, RADIO),
        7 => {
            for f in [&LAG_ACTOR_SYSTEM_ID, &LAG_PARTNER_OPER_SYSTEM_ID] { cx.mac(f, x.b, x.o)?; cx.bytes(&LAG_PADDING, x.b, x.o + 6, 2)?; x.o += 8; }
            x.num(cx, &LAG_ATTACHED_AGG_ID)?;
            cx.be(&LAG_STATE, x.b, x.o, 4)?; cx.open(); cx.flags(x.b, x.o, 4, &[(&LAG_ACTOR_ADMIN_STATE, 0xff), (&LAG_ACTOR_OPER_STATE, 0xff00), (&LAG_PARTNER_ADMIN_STATE, 0xff_0000), (&LAG_PARTNER_OPER_STATE, 0xff00_0000)])?; cx.close(); x.o += 4;
            x.all(cx, LAGC)
        }
        _ => Ok(()),
    }
}
/// The start of the sampled packet itself; usually cut short, which is not a fault.
fn header<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, v5: bool) -> R {
    let p = x.num(cx, &HEADER_PROTOCOL)?; x.num(cx, &HEADER_FRAME_LENGTH)?; if v5 { x.num(cx, &HEADER_PAYLOAD_STRIPPED)?; }
    let l = x.num(cx, &HEADER_SAMPLED_HEADER_LENGTH)? as usize;
    x.b.bytes(x.o, l)?; cx.bytes(&HEADER, x.b, x.o, l)?; let h = x.b.sub(x.o, l); x.o += l.next_multiple_of(4);
    if l == 0 || cx.layers.iter().filter(|f| std::ptr::eq(**f, &SFLOW)).count() > 3 { return Ok(()); }
    let name = match p { 1 => "eth", 3 => "tr", 4 => "fddi", 5 => "fr", 7 => "ppp", 11 => "ip", 12 => "ipv6", 13 => "mpls", 15 => "wlan", _ => "" };
    let n = cx.nodes.len(); cx.open();
    cx.quoted(|cx| { if !cx.call_named(name, h) { cx.data(h); } });
    if let Some(i) = cx.nodes[n.min(cx.nodes.len())..].iter().position(|x| x.field.name == "_ws.malformed") { cx.nodes.truncate(n + i); }
    cx.close();
    Ok(())
}
fn ip_data<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, v6: bool) -> R {
    x.num(cx, &IP_LENGTH)?; x.num(cx, &IP_PROTOCOL)?;
    if v6 { cx.ip6(&IPV6_SRC, x.b, x.o)?; cx.ip6(&IPV6_DST, x.b, x.o + 16)?; x.o += 32; } else { cx.ip4(&IPV4_SRC, x.b, x.o)?; cx.ip4(&IPV4_DST, x.b, x.o + 4)?; x.o += 8; }
    x.num(cx, &IP_SOURCE_PORT)?; x.num(cx, &IP_DESTINATION_PORT)?;
    cx.flags(x.b, x.o, 4, &[(&IP_TCP_FLAG_CWR, 0x80), (&IP_TCP_FLAG_ECE, 0x40), (&IP_TCP_FLAG_URG, 0x20), (&IP_TCP_FLAG_ACK, 0x10), (&IP_TCP_FLAG_PSH, 8), (&IP_TCP_FLAG_RST, 4), (&IP_TCP_FLAG_SYN, 2), (&IP_TCP_FLAG_FIN, 1)])?; x.o += 4;
    if v6 { x.num(cx, &IPV6_PRIORITY)?; } else { cx.bits(&IPV4_PRECEDENCE_TYPE, x.b, x.o, 4, 0xe0)?; cx.flags(x.b, x.o, 4, &[(&IPV4_DELAY, 0x10), (&IPV4_THROUGHPUT, 8), (&IPV4_RELIABILITY, 4), (&IPV4_COST, 2)])?; x.o += 4; }
    Ok(())
}
fn gateway<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, v: u64) -> R {
    if v == 5 { x.addr(cx, &NEXTHOP, &NEXTHOP_V6)?; }
    x.all(cx, &[&AS, &SRCAS, &PEERAS])?;
    let n = x.num(cx, &DSTASENTRIES)?;
    if v == 2 { for _ in 0..n { x.num(cx, &DSTAS)?; } return Ok(()); }
    for _ in 0..n {
        let (t, c) = (x.b.be32(x.o)?, x.b.be32(x.o + 4)?);
        let k = cx.add(&AS_TYPE, x.b, x.o, 8, Value::U(t as u64)); label!(cx, k, "{}, ({c} entries)", match t { 1 => "AS Set", 2 => "AS Sequence", _ => "Unknown" });
        x.o += 8; cx.open(); for _ in 0..c { x.num(cx, &DSTAS)?; } cx.close();
    }
    let n = x.num(cx, &COMMUNITYENTRIES)?; cx.open();
    for _ in 0..n { let c = x.b.be32(x.o)?; let k = cx.add(&DSTAS, x.b, x.o, 4, Value::U(c as u64)); label!(cx, k, "AS Destination: {c}"); x.o += 4; }
    cx.close(); x.num(cx, &LOCALPREF)?;
    Ok(())
}
fn url<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, host: bool) -> R {
    x.special(cx, &X_URL_DIRECTION, &[])?;
    x.text(cx, Some(&X_URL_URL_LENGTH), &X_URL_URL)?; if host { x.text(cx, Some(&X_URL_HOST_LENGTH), &X_URL_HOST)?; }
    Ok(())
}
fn flow5<'a>(cx: &mut Cx<'a>, x: &mut X<'a>, f: u32) -> R {
    match f {
        1 => header(cx, x, true)?,
        2 => { x.num(cx, &ETHERNET_LENGTH)?; x.mac(cx, &ETHERNET_SOURCE_MAC_ADDRESS)?; x.mac(cx, &ETHERNET_DESTINATION_MAC_ADDRESS)?; x.num(cx, &ETHERNET_PACKET_TYPE)?; }
        3 => ip_data(cx, x, false)?, 4 => ip_data(cx, x, true)?,
        1001 => x.all(cx, &[&VLAN_IN, &PRI_IN, &VLAN_OUT, &PRI_OUT])?,
        1002 => { x.addr(cx, &NEXTHOP, &NEXTHOP_V6)?; x.all(cx, &[&NEXTHOP_SRC_MASK, &NEXTHOP_DST_MASK])?; }
        1003 => gateway(cx, x, 5)?,
        1004 => { x.num(cx, &X_USER_SOURCE_CHARACTER_SET)?; x.text(cx, Some(&X_USER_SOURCE_LEN), &X_USER_SOURCE_USER)?; x.num(cx, &X_USER_DESTINATION_CHARACTER_SET)?; x.text(cx, Some(&X_USER_DESTINATION_LEN), &X_USER_DESTINATION_USER)?; }
        1005 => url(cx, x, true)?,
        1006 => {
            x.addr(cx, &NEXTHOP, &NEXTHOP_V6)?;
            for (c, l, t) in [(&X_MPLS_IN_LABEL_STACK_ENTRIES, &X_MPLS_IN_LABEL, "In Label Stack"), (&X_MPLS_OUT_LABEL_STACK_ENTRIES, &X_MPLS_OUT_LABEL, "Out Label Stack")] {
                let n = x.num(cx, c)?; text!(cx, x.b, x.o, (n as usize).saturating_mul(4).min(x.b.len()), "{t}"); cx.open();
                for i in 0..n { let v = x.b.be32(x.o)?; let k = cx.add(l, x.b, x.o, 4, Value::U(v as u64)); label!(cx, k, "Label {}: {v}", i + 1); x.o += 4; }
                cx.close();
            }
        }
        1007 => { x.addr(cx, &IPV4_SRC, &IPV6_SRC)?; x.addr(cx, &IPV4_DST, &IPV6_DST)?; }
        1008 => { x.text(cx, Some(&X_TUN_NAME_LENGTH), &X_TUN_TUNNEL_NAME)?; x.all(cx, &[&X_TUN_ID, &X_TUN_COS_VALUE])?; }
        1009 => { x.text(cx, Some(&X_VC_INSTANCE_NAME_LENGTH), &X_VC_VC_INSTANCE_NAME)?; x.all(cx, &[&X_VC_ID, &X_VC_LABEL_COS_VALUE])?; }
        1010 => { x.text(cx, Some(&X_MPLS_FTN_DESCRIPTION_LENGTH), &X_MPLS_FTN_DESCRIPTION)?; x.num(cx, &X_MPLS_FTN_MASK)?; }
        1011 => { x.num(cx, &X_MPLS_FEC_ADDRESS_PREFIX_LENGTH)?; }
        1012 => { let n = x.num(cx, &X_VLAN_TUNNEL_NUMBER_OF_LAYERS)?; for _ in 0..n { x.num(cx, &X_VLAN_TUNNEL_TPID_TCI_PAIR)?; } }
        1013 => {
            let o = x.b.be24(0)?; let n = cx.add(&X_W_OUI, x.b, 0, 3, Value::U(o as u64)); label!(cx, n, "OUI: {} (0x{o:X})", if o == 0xfac { "Default" } else { "Other vendor" });
            let s = x.b.u8(3)?; let n = cx.add(&X_W_SUITE_TYPE, x.b, 3, 1, Value::U(s as u64)); if o != 0xfac || s == 0xdd { label!(cx, n, "Suite Type: vendor specific ({s})"); }
            x.o = 4; let l = x.num(cx, &X_W_PAYLOAD_LENGTH)? as usize; cx.bytes(&X_W_PAYLOAD, x.b, x.o, l)?;
        }
        1014 => { x.text(cx, None, &X_W_RX_SSID)?; x.mac(cx, &X_W_RX_BSSID)?; x.all(cx, &[&X_W_RX_VERSION, &X_W_RX_CHANNEL, &X_W_RX_SPEED, &X_W_RX_RSNI, &X_W_RX_RCPI])?; x.special(cx, &X_W_RX_PACKET_DURATION, &[(0, "Unknown")])?; }
        1015 => {
            x.text(cx, None, &X_W_TX_SSID)?; x.mac(cx, &X_W_TX_BSSID)?; x.num(cx, &X_W_TX_VERSION)?;
            x.special(cx, &X_W_TX_RETRANSMISSIONS, &[(0, "Unknown"), (1, "Packet transmitted successfully on first attempt")])?;
            x.special(cx, &X_W_TX_PACKET_DURATION, &[(0, "Unknown")])?; x.special(cx, &X_W_TX_RETRANSMISSION_DURATION, &[(0, "Unknown")])?;
            x.all(cx, &[&X_W_TX_CHANNEL, &X_W_TX_SPEED, &X_W_TX_POWER])?;
        }
        _ => {}
    }
    Ok(())
}
/// Versions 2 and 4: no lengths, so an unknown type ends the datagram.
fn sample4<'a>(cx: &mut Cx<'a>, x: &mut X<'a>) -> R {
    let b = x.b; let at = x.o; let t = b.be32(at)?;
    let n = text!(cx, b, at, 4, "{}", match t { 1 => "Flow sample", 2 => "Counters sample", _ => "Unknown sample type" }); cx.open();
    x.num(cx, &SAMPLETYPE)?;
    if t == 1 || t == 2 { append!(cx, n, ", seq {}", b.be32(at + 4)?); }
    match t {
        1 => {
            x.num(cx, &F_SEQUENCE_NUMBER)?; cx.bits(&F_SOURCE_ID_CLASS, b, x.o, 4, 0xff00_0000)?; cx.bits(&F_INDEX, b, x.o, 4, 0xff_ffff)?; x.o += 4;
            rates(cx, x)?; x.num(cx, &F_IN)?;
            let o = b.be32(x.o)?; let c = o & 0x7fff_ffff;
            if o >> 31 != 0 { let k = cx.add(&F_MULTIPLE_OUTPUTS, b, x.o, 4, Value::U(c as u64)); if c == 0 { label!(cx, k, "Multiple outputs: unknown number"); } else { label!(cx, k, "Multiple outputs: {c} interfaces"); } }
            else { cx.bits(&F_OUT, b, x.o, 4, 0x7fff_ffff)?; }
            x.o += 4;
            match x.num(cx, &PACKET_INFORMATION_TYPE)? { 1 => header(cx, x, false)?, 2 => ip_data(cx, x, false)?, 3 => ip_data(cx, x, true)?, _ => {} }
            let e = b.be32(x.o)?; x.o += 4;
            let v = b.be32(0)? as u64;
            for _ in 0..e {
                let t = x.num(cx, &EXT_TYPE)?; cx.open();
                match t {
                    1 => x.all(cx, &[&VLAN_IN, &PRI_IN, &VLAN_OUT, &PRI_OUT])?, 2 => { x.addr(cx, &NEXTHOP, &NEXTHOP_V6)?; x.all(cx, &[&NEXTHOP_SRC_MASK, &NEXTHOP_DST_MASK])?; } 3 => gateway(cx, x, v)?,
                    // Some agents send these two empty.
                    4 | 5 => { let (o, d) = (x.o, cx.depth); if (if t == 5 { url(cx, x, false) } else { x.text(cx, None, &X_USER_SOURCE_USER).and_then(|_| x.text(cx, None, &X_USER_DESTINATION_USER)) }).is_err() { x.o = o; cx.depth = d; } }
                    _ => {}
                }
                cx.close();
            }
        }
        2 => {
            x.num(cx, &C_SEQUENCE_NUMBER)?; cx.bits(&C_SOURCE_ID_CLASS, b, x.o, 4, 0xff00_0000)?; cx.bits(&C_INDEX, b, x.o, 4, 0xff_ffff)?; x.o += 4; x.num(cx, &C_SAMPLING_INTERVAL)?;
            let k = x.num(cx, &C_COUNTERS_TYPE)?;
            if (1..=6).contains(&k) { append!(cx, n, ", ifIndex {}", b.be32(x.o)?); counters(cx, x, 1)?; }
            match k { 2 => x.all(cx, ETHER)?, 3 => x.all(cx, TOKEN)?, 5 => x.all(cx, VG)?, 7 => x.all(cx, VLANC)?, _ => {} }
        }
        _ => {}
    }
    cx.close();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn widths() { assert_eq!((wide(&IFINOCT), wide(&IFINPKT), wide(&TOTAL_MEMORY), wide(&X_W_RX_SPEED)), (8, 4, 8, 8)); }
    #[test] fn uptime() { assert_eq!(span_text(123), "2 minutes, 3 seconds"); }
}
