//! BGP-4 (RFC 4271, 4760, 5492, 6793, 7432).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    BGP_CAP_GR_TIMERS_RESTART_FLAG = boolean("bgp.cap.gr.timers.restart_flag", "Restart state").flag("Yes", "No");
    BGP_CAP_GR_TIMERS_NOTIFICATION_FLAG = boolean("bgp.cap.gr.timers.notification_flag", "Graceful notification").flag("Yes", "No");
    BGP_CAP_GR_TIMERS_RESTART_TIME = uint("bgp.cap.gr.timers.restart_time", "Time");
    BGP_CAP_GR_FLAG_PFS = boolean("bgp.cap.gr.flag.pfs", "Preserve forwarding state").flag("Yes", "No");
    BGP_ROUTE_REFRESH_ORF_ENTRY_ACTION = uint("bgp.route_refresh.orf.entry.action", "ORFEntry Action").vals(&[(0, "Add"), (1, "Remove"), (2, "RemoveAll")]);
    BGP_ROUTE_REFRESH_ORF_ENTRY_MATCH = uint("bgp.route_refresh.orf.entry.match", "ORFEntry Match").vals(&[(0, "Permit"), (1, "Deny")]);
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_OPTIONAL = boolean("bgp.update.path_attribute.flags.optional", "Optional").flag("Set", "Not set");
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_TRANSITIVE = boolean("bgp.update.path_attribute.flags.transitive", "Transitive").flag("Set", "Not set");
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_PARTIAL = boolean("bgp.update.path_attribute.flags.partial", "Partial").flag("Set", "Not set");
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_EXTENDED_LENGTH = boolean("bgp.update.path_attribute.flags.extended_length", "Extended-Length").flag("Set", "Not set");
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_UNUSED = hex("bgp.update.path_attribute.flags.unused", "Unused", 2);
    BGP_EVPN_NLRI_MPLS_LS1 = uint("bgp.evpn.nlri.mpls_ls1", "MPLS Label 1");
    BGP_EVPN_NLRI_MPLS_LS2 = uint("bgp.evpn.nlri.mpls_ls2", "MPLS Label 2");
    BGP_EXT_COM_TYPE_AUTH = boolean("bgp.ext_com.type.auth", "IANA Authority").flag("Allocated on Standard Action, Early Allocation or Experimental Basis", "Allocated on First Come First Serve Basis");
    BGP_EXT_COM_TYPE_TRAN = boolean("bgp.ext_com.type.tran", "Transitive across ASes").flag("Non-Transitive", "Transitive");
    BGP_MARKER = bytes("bgp.marker", "Marker");
    BGP_LENGTH = uint("bgp.length", "Length");
    BGP_TYPE = uint("bgp.type", "Type").vals(&[(1, "OPEN Message"), (2, "UPDATE Message"), (3, "NOTIFICATION Message"), (4, "KEEPALIVE Message"), (5, "ROUTE-REFRESH Message"), (6, "CAPABILITY Message"), (128, "Cisco ROUTE-REFRESH Message")]);
    BGP_CAP_ACTION = uint("bgp.cap.action", "Action").vals(&[(0, "advertising a capability"), (1, "removing a capability")]);
    BGP_OPEN_VERSION = uint("bgp.open.version", "Version");
    BGP_OPEN_MYAS = uint("bgp.open.myas", "My AS");
    BGP_OPEN_HOLDTIME = uint("bgp.open.holdtime", "Hold Time");
    BGP_OPEN_IDENTIFIER = ipv4("bgp.open.identifier", "BGP Identifier");
    BGP_OPEN_OPT_LEN = uint("bgp.open.opt.len", "Optional Parameters Length");
    BGP_OPEN_OPT_EXTENSION_MARK = uint("bgp.open.opt.extension.mark", "Extension Mark");
    BGP_OPEN_OPT_EXTENSION_LEN = uint("bgp.open.opt.extension_len", "Extended Length");
    BGP_OPEN_OPT_PARAM_TYPE = uint("bgp.open.opt.param.type", "Parameter Type").vals(&[(1, "Authentication"), (2, "Capability"), (255, "Extended Length")]);
    BGP_OPEN_OPT_PARAM_LEN = uint("bgp.open.opt.param.len", "Parameter Length");
    BGP_CAP_TYPE = uint("bgp.cap.type", "Type").vals(&[(1, "Multiprotocol extensions capability"), (2, "Route refresh capability"), (3, "Cooperative route filtering capability"), (5, "Extended Next Hop Encoding"), (6, "BGP-Extended Message"), (7, "BGPsec capability"), (8, "Multiple Labels capability"), (9, "BGP Role"), (64, "Graceful Restart capability"), (65, "Support for 4-octet AS number capability"), (67, "Support for Dynamic capability"), (68, "Multisession BGP Capability"), (69, "Support for Additional Paths"), (70, "Enhanced route refresh capability"), (71, "Long-Lived Graceful Restart (LLGR) Capability"), (72, "CP-ORF Capability"), (73, "FQDN Capability"), (74, "BFD Strict-Mode capability"), (75, "Software Version Capability"), (77, "Link-Local Next Hop Capability"), (128, "Route Refresh Capability (Cisco)"), (130, "Cooperative Route Filtering Capability (Cisco)"), (131, "Multisession BGP Capability (Cisco)")]);
    BGP_CAP_LENGTH = uint("bgp.cap.length", "Length");
    BGP_CAP_MP_AFI = uint("bgp.cap.mp.afi", "AFI").vals(&AFI);
    BGP_CAP_RESERVED = bytes("bgp.cap.reserved", "Reserved");
    BGP_CAP_MP_SAFI = uint("bgp.cap.mp.safi", "SAFI").vals(&SAFI);
    BGP_CAP_ORF_AFI = uint("bgp.cap.orf.afi", "AFI").vals(&AFI);
    BGP_CAP_ORF_SAFI = uint("bgp.cap.orf.safi", "SAFI").vals(&SAFI);
    BGP_CAP_ORF_NUMBER = uint("bgp.cap.orf.number", "Number");
    BGP_CAP_ORF_TYPE = uint("bgp.cap.orf.type", "Type").vals(&[(64, "Address Prefix ORF"), (65, "CP-ORF"), (128, "Address Prefix ORF (Cisco)")]);
    BGP_CAP_ORF_SENDRECEIVE = uint("bgp.cap.orf.sendreceive", "Send Receive").vals(&[(1, "Receive"), (2, "Send"), (3, "Both")]);
    BGP_CAP_ENH_AFI = uint("bgp.cap.enh.afi", "AFI").vals(&AFI);
    BGP_CAP_ENH_SAFI = uint("bgp.cap.enh.safi", "SAFI").vals(&SAFI);
    BGP_CAP_ENH_NHAFI = uint("bgp.cap.enh.nhafi", "Next hop AFI").vals(&AFI);
    BGP_CAP_GR_TIMERS = hex("bgp.cap.gr.timers", "Restart Timers", 4);
    BGP_CAP_GR_AFI = uint("bgp.cap.gr.afi", "AFI").vals(&AFI);
    BGP_CAP_GR_SAFI = uint("bgp.cap.gr.safi", "SAFI").vals(&SAFI);
    BGP_CAP_GR_FLAG = hex("bgp.cap.gr.flag", "Flag", 2);
    BGP_CAP_4AS = uint("bgp.cap.4as", "AS Number");
    BGP_CAP_AP_AFI = uint("bgp.cap.ap.afi", "AFI").vals(&AFI);
    BGP_CAP_AP_SAFI = uint("bgp.cap.ap.safi", "SAFI").vals(&SAFI);
    BGP_CAP_AP_SENDRECEIVE = uint("bgp.cap.ap.sendreceive", "Send/Receive").vals(&[(1, "Receive"), (2, "Send"), (3, "Both")]);
    BGP_CAP_ORF_FQDN_HOSTNAME_LEN = uint("bgp.cap.orf.fqdn.hostname.len", "Hostname Length");
    BGP_CAP_ORF_FQDN_DOMAIN_NAME_LEN = uint("bgp.cap.orf.fqdn.domain_name.len", "Domain Name Length");
    BGP_ROUTE_REFRESH_AFI = uint("bgp.route_refresh.afi", "Address family identifier (AFI)").vals(&AFI);
    BGP_ROUTE_REFRESH_SUBTYPE = uint("bgp.route_refresh.subtype", "Subtype").vals(&[(0, "Normal route refresh request [RFC2918] with/without ORF [RFC5291]"), (1, "Demarcation of the beginning of a route refresh"), (2, "Demarcation of the ending of a route refresh")]);
    BGP_ROUTE_REFRESH_SAFI = uint("bgp.route_refresh.safi", "Subsequent address family identifier (SAFI)").vals(&SAFI);
    BGP_ROUTE_REFRESH_ORF_FLAG = uint("bgp.route_refresh.orf.flag", "ORF flag").vals(&[(1, "Immediate"), (2, "Defer")]);
    BGP_ROUTE_REFRESH_ORF_TYPE = uint("bgp.route_refresh.orf.type", "ORF type").vals(&[(64, "Address Prefix ORF"), (65, "CP-ORF"), (128, "Address Prefix ORF (Cisco)")]);
    BGP_ROUTE_REFRESH_ORF_LENGTH = uint("bgp.route_refresh.orf.length", "ORF length");
    BGP_ROUTE_REFRESH_ORF_ENTRY_SEQUENCE = uint("bgp.route_refresh.orf.entry.sequence", "ORFEntry Sequence");
    BGP_ROUTE_REFRESH_ORF_ENTRY_PREFIXMASK_LOWER = uint("bgp.route_refresh.orf.entry.prefixmask_lower", "ORFEntry PrefixMask length lower bound");
    BGP_ROUTE_REFRESH_ORF_ENTRY_PREFIXMASK_UPPER = uint("bgp.route_refresh.orf.entry.prefixmask_upper", "ORFEntry PrefixMask length upper bound");
    BGP_PREFIX_LENGTH = uint("bgp.prefix_length", "Prefix Length");
    BGP_NLRI_PATH_ID = uint("bgp.nlri_path_id", "NLRI path id");
    BGP_UPDATE_WITHDRAWN_ROUTES_LENGTH = uint("bgp.update.withdrawn_routes.length", "Withdrawn Routes Length");
    BGP_UPDATE_PATH_ATTRIBUTE_FLAGS = hex("bgp.update.path_attribute.flags", "Flags", 2);
    BGP_UPDATE_PATH_ATTRIBUTE_TYPE_CODE = uint("bgp.update.path_attribute.type_code", "Type Code").vals(&[(1, "ORIGIN"), (2, "AS_PATH"), (3, "NEXT_HOP"), (4, "MULTI_EXIT_DISC"), (5, "LOCAL_PREF"), (6, "ATOMIC_AGGREGATE"), (7, "AGGREGATOR"), (8, "COMMUNITIES"), (9, "ORIGINATOR_ID"), (10, "CLUSTER_LIST"), (14, "MP_REACH_NLRI"), (15, "MP_UNREACH_NLRI"), (16, "EXTENDED_COMMUNITIES"), (17, "AS4_PATH"), (18, "AS4_AGGREGATOR"), (22, "PMSI_TUNNEL_ATTRIBUTE"), (23, "TUNNEL_ENCAPSULATION_ATTRIBUTE"), (25, "IPv6 Address Specific Extended Community"), (26, "AIGP"), (29, "BGP-LS Attribute"), (32, "LARGE_COMMUNITY"), (33, "BGPsec_PATH"), (35, "OTC"), (36, "D-PATH"), (40, "BGP Prefix-SID"), (128, "ATTR_SET")]);
    BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_TYPE = uint("bgp.update.path_attribute.as_path_segment.type", "Segment type").vals(&[(1, "AS_SET"), (2, "AS_SEQUENCE"), (3, "AS_CONFED_SEQUENCE"), (4, "AS_CONFED_SET")]);
    BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_LENGTH = uint("bgp.update.path_attribute.as_path_segment.length", "Segment length (number of ASN)");
    BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_WELLKNOWN = hex("bgp.update.path_attribute.community_wellknown", "Community Well-known", 8).vals(&[(0xffff0000, "GRACEFUL_SHUTDOWN"), (0xffff0001, "ACCEPT_OWN"), (0xffff0006, "LLGR_STALE"), (0xffff0007, "NO_LLGR"), (0xffff029a, "BLACKHOLE"), (0xffffff01, "NO_EXPORT"), (0xffffff02, "NO_ADVERTISE"), (0xffffff03, "NO_EXPORT_SUBCONFED"), (0xffffff04, "NOPEER")]);
    BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_AS = uint("bgp.update.path_attribute.community_as", "Community AS");
    BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_VALUE = uint("bgp.update.path_attribute.community_value", "Community value");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI_AFI = uint("bgp.update.path_attribute.mp_unreach_nlri.afi", "Address family identifier (AFI)").vals(&AFI);
    BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI_SAFI = uint("bgp.update.path_attribute.mp_unreach_nlri.safi", "Subsequent address family identifier (SAFI)").vals(&SAFI);
    BGP_LARGE_COMMUNITIES_GA = uint("bgp.large_communities.ga", "Global Administrator");
    BGP_LARGE_COMMUNITIES_LDP1 = uint("bgp.large_communities.ldp1", "Local Data Part 1");
    BGP_LARGE_COMMUNITIES_LDP2 = uint("bgp.large_communities.ldp2", "Local Data Part 2");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_AFI = uint("bgp.update.path_attribute.mp_reach_nlri.afi", "Address family identifier (AFI)").vals(&AFI);
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SAFI = uint("bgp.update.path_attribute.mp_reach_nlri.safi", "Subsequent address family identifier (SAFI)").vals(&SAFI);
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NBR_SNPA = uint("bgp.update.path_attribute.mp_reach_nlri.nbr_snpa", "Number of Subnetwork points of attachment (SNPA)");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SNPA_LENGTH = uint("bgp.update.path_attribute.mp_reach_nlri.snpa_length", "SNPA Length");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SNPA = bytes("bgp.update.path_attribute.mp_reach_nlri.snpa", "SNPA");
    BGP_EVPN_NLRI_RT = uint("bgp.evpn.nlri.rt", "Route Type").vals(&[(1, "Ethernet AD Route"), (2, "MAC Advertisement Route"), (3, "Inclusive Multicast Route"), (4, "Ethernet Segment Route"), (5, "IP Prefix route"), (6, "Selective Multicast Ethernet Tag Route"), (7, "IGMP Join Synch Route"), (8, "IGMP Leave Synch Route")]);
    BGP_EVPN_NLRI_LEN = uint("bgp.evpn.nlri.len", "Length");
    BGP_EVPN_NLRI_RD = bytes("bgp.evpn.nlri.rd", "Route Distinguisher");
    BGP_EVPN_NLRI_ESI_TYPE = uint("bgp.evpn.nlri.esi.type", "ESI Type").vals(&[(0, "ESI 9 bytes value"), (1, "ESI LACP 802.1AX defined"), (2, "ESI STP root bridge defined"), (3, "ESI MAC address defined"), (4, "ESI Router ID defined"), (5, "ESI Autonomous System defined")]);
    BGP_EVPN_NLRI_ESI_LACP_MAC = mac("bgp.evpn.nlri.esi.lacp_mac", "CE LACP system MAC");
    BGP_EVPN_NLRI_ESI_LACP_PORTKEY = uint("bgp.evpn.nlri.esi.lacp_portkey", "LACP port key").disp(Disp::DecHex(4));
    BGP_EVPN_NLRI_ETAG = uint("bgp.evpn.nlri.etag", "Ethernet Tag ID");
    BGP_EVPN_NLRI_MACLEN = uint("bgp.evpn.nlri.maclen", "MAC Address Length");
    BGP_EVPN_NLRI_MAC_ADDR = mac("bgp.evpn.nlri.mac_addr", "MAC Address");
    BGP_EVPN_NLRI_IPLEN = uint("bgp.evpn.nlri.iplen", "IP Address Length");
    BGP_EVPN_NLRI_PREFIX_LEN = uint("bgp.evpn.nlri.prefix_len", "IP prefix length");
    BGP_EVPN_NLRI_IPV4_GTW_ADDR = ipv4("bgp.evpn.nlri.ipv4.gtw_addr", "IPv4 Gateway address");
    BGP_EVPN_NLRI_IPV6_GTW_ADDR = ipv6("bgp.evpn.nlri.ipv6.gtw_addr", "IPv6 Gateway address");
    BGP_EVPN_NLRI_VNI = uint("bgp.evpn.nlri.vni", "VNI");
    BGP_EXT_COM_TYPE = hex("bgp.ext_com.type", "Type", 2).vals(&[(0, "Transitive 2-Octet AS-Specific"), (1, "Transitive IPv4-Address-Specific"), (2, "Transitive 4-Octet AS-Specific"), (3, "Transitive Opaque"), (4, "Transitive QoS Marking"), (5, "Transitive CoS Capability"), (6, "EVPN"), (8, "Flow spec redirect/mirror to IP next-hop"), (0x40, "Non-Transitive 2-Octet AS-Specific"), (0x41, "Non-Transitive IPv4-Address-Specific"), (0x42, "Non-Transitive 4-Octet AS-Specific"), (0x43, "Non-Transitive Opaque"), (0x44, "Non-Transitive QoS Marking"), (0x80, "Generic Transitive Experimental Use"), (0x81, "Generic Transitive Experimental Use Part 2"), (0x82, "Generic Transitive Experimental Use Part 3")]);
    BGP_EXT_COM_VALUE_AS2 = uint("bgp.ext_com.value_as2", "2-Octet AS");
    BGP_EXT_COM_VALUE_AN4 = uint("bgp.ext_com.value_an4", "4-Octet AN");
    BGP_EXT_COM_STYPE_TR_IP4 = hex("bgp.ext_com.stype_tr_IP4", "Subtype (IPv4)", 2).vals(&[(2, "Route Target"), (3, "Route Origin"), (5, "OSPF Domain Identifier"), (7, "OSPF Route ID"), (10, "L2VPN Identifier"), (11, "VRF Route Import"), (12, "Flow-spec Redirect to IPv4"), (0x10, "Cisco VPN-Distinguisher"), (0x12, "Inter-Area P2MP Segmented Next-Hop")]);
    BGP_EXT_COM_VALUE_AN2 = uint("bgp.ext_com.value_an2", "2-Octet AN");
    BGP_EXT_COM_STYPE_TR_AS4 = hex("bgp.ext_com.stype_tr_as4", "Subtype (AS4)", 2).vals(&[(2, "Route Target"), (3, "Route Origin"), (4, "Generic"), (5, "OSPF Domain Identifier"), (8, "BGP Data Collection"), (9, "Source AS"), (0x10, "Cisco VPN Identifier")]);
    BGP_EXT_COM_VALUE_AS4 = uint("bgp.ext_com.value_as4", "4-Octet AS");
    BGP_EXT_COM_STYPE_TR_OPAQUE = hex("bgp.ext_com.stype_tr_opaque", "Subtype (Opaque)", 2).vals(&[(1, "Cost"), (3, "CP-ORF"), (4, "Extranet Source"), (5, "Extranet Separation"), (6, "OSPF Route Type"), (7, "Additional PMSI Tunnel Attribute Flags"), (11, "Color"), (12, "Encapsulation"), (13, "Default Gateway")]);
    BGP_EXT_COM_TUNNEL_TYPE = uint("bgp.ext_com.tunnel_type", "Tunnel type").vals(&[(1, "L2TPv3 over IP"), (2, "GRE"), (7, "IP in IP"), (8, "VXLAN Encapsulation"), (9, "NVGRE Encapsulation"), (10, "MPLS Encapsulation"), (11, "MPLS in GRE Encapsulation"), (12, "VXLAN GPE Encapsulation"), (13, "MPLS in UDP Encapsulation"), (14, "IPv6 Tunnel"), (15, "SR TE Policy Type"), (19, "Geneve Encapsulation")]);
    BGP_EXT_COM_VALUE_RAW = hex("bgp.ext_com.value_raw", "Raw Value", 12);
    BGP_EXT_COM_STYPE_TR_EVPN = hex("bgp.ext_com.stype_tr_evpn", "Subtype (EVPN)", 2).vals(&[(0, "MAC Mobility"), (1, "ESI MPLS Label"), (2, "ES Import"), (3, "EVPN Router's MAC"), (4, "EVPN Layer 2 Attributes"), (5, "E-Tree"), (6, "DF Election"), (7, "I-SID"), (8, "ND"), (9, "Multicast Flags")]);
    BGP = proto("bgp", "Border Gateway Protocol", "BGP");
    BGP_OPEN_OPT = none("bgp.open.opt", "Optional Parameters");
    BGP_OPEN_OPT_EXTENSION = none("bgp.open.opt.extension", "Optional Parameter Extension");
    BGP_OPEN_OPT_PARAM = none("bgp.open.opt.param", "Optional Parameter");
    BGP_OPEN_OPT_PARAM_AUTH = bytes("bgp.open.opt.param.auth", "Authentication Data");
    BGP_OPEN_OPT_PARAM_UNKNOWN = bytes("bgp.open.opt.param.unknown", "Unknown");
    BGP_CAP = none("bgp.cap", "Capability");
    BGP_CAP_DC = uint("bgp.cap.dc", "Capability Dynamic");
    BGP_CAP_ORF_FQDN_HOSTNAME = string("bgp.cap.orf.fqdn.hostname", "Hostname");
    BGP_CAP_ORF_FQDN_DOMAIN_NAME = string("bgp.cap.orf.fqdn.domain_name", "Domain Name");
    BGP_CAP_UNKNOWN = bytes("bgp.cap.unknown", "Unknown");
    BGP_NOTIFY_MAJOR_ERROR = uint("bgp.notify.major_error", "Major error Code").vals(&[(1, "Message Header Error"), (2, "OPEN Message Error"), (3, "UPDATE Message Error"), (4, "Hold Timer Expired"), (5, "Finite State Machine Error"), (6, "Cease"), (7, "ROUTE-REFRESH Message Error")]);
    BGP_NOTIFY_MINOR_ERROR = uint("bgp.notify.minor_error", "Minor error Code (Message Header)").vals(&[(1, "Connection Not Synchronized"), (2, "Bad Message Length"), (3, "Bad Message Type")]);
    BGP_NOTIFY_MINOR_ERROR_OPEN = uint("bgp.notify.minor_error_open", "Minor error Code (Open Message)").vals(&[(1, "Unsupported Version Number"), (2, "Bad Peer AS"), (3, "Bad BGP Identifier"), (4, "Unsupported Optional Parameter"), (5, "Authentication Failure [Deprecated]"), (6, "Unacceptable Hold Time"), (7, "Unsupported Capability"), (8, "No supported AFI/SAFI (Cisco)")]);
    BGP_NOTIFY_MINOR_ERROR_UPDATE = uint("bgp.notify.minor_error_update", "Minor error Code (Update Message)").vals(&[(1, "Malformed Attribute List"), (2, "Unrecognized Well-known Attribute"), (3, "Missing Well-known Attribute"), (4, "Attribute Flags Error"), (5, "Attribute Length Error"), (6, "Invalid ORIGIN Attribute"), (7, "AS Routing Loop [Deprecated]"), (8, "Invalid NEXT_HOP Attribute"), (9, "Optional Attribute Error"), (10, "Invalid Network Field"), (11, "Malformed AS_PATH")]);
    BGP_NOTIFY_MINOR_ERROR_EXPIRED = uint("bgp.notify.minor_error_expired", "Minor error Code (Hold Timer Expired)");
    BGP_NOTIFY_MINOR_ERROR_STATE = uint("bgp.notify.minor_error_state", "Minor error Code (State Machine)").vals(&[(1, "Receive Unexpected Message in OpenSent State"), (2, "Receive Unexpected Message in OpenConfirm State"), (3, "Receive Unexpected Message in Established State")]);
    BGP_NOTIFY_MINOR_ERROR_CEASE = uint("bgp.notify.minor_error_cease", "Minor error Code (Cease)").vals(&[(1, "Maximum Number of Prefixes Reached"), (2, "Administratively Shutdown"), (3, "Peer De-configured"), (4, "Administratively Reset"), (5, "Connection Rejected"), (6, "Other Configuration Change"), (7, "Connection Collision Resolution"), (8, "Out of Resources"), (9, "Hard Reset"), (10, "BFD Down")]);
    BGP_NOTIFY_MINOR_ERROR_ROUTE_REFRESH = uint("bgp.notify.minor_error_route_refresh", "Minor error Code (Route-Refresh message)").vals(&[(1, "Invalid Message Length")]);
    BGP_NOTIFY_MINOR_ERROR_UNKNOWN = uint("bgp.notify.minor_error_unknown", "Minor error Code (Unknown)");
    BGP_NOTIFY_ERROR_OPEN_BAD_PEER_AS = uint("bgp.notify.error_open.bad_peer_as", "Bad Peer AS");
    BGP_NOTIFY_COMMUNICATION_LENGTH = uint("bgp.notify.communication_length", "BGP Shutdown Communication Length");
    BGP_NOTIFY_COMMUNICATION = string("bgp.notify.communication", "Shutdown Communication");
    BGP_NOTIFY_MINOR_DATA = bytes("bgp.notify.minor_data", "Data");
    BGP_ROUTE_REFRESH_ORF = none("bgp.route_refresh.orf", "ORF information");
    BGP_ROUTE_REFRESH_ORF_ENTRY = none("bgp.route_refresh.orf.entry", "ORFEntry PrefixList");
    BGP_ROUTE_REFRESH_ORF_ENTRY_IP = ipv4("bgp.route_refresh.orf.entry.ip", "ORFEntry IP address");
    BGP_UPDATE_WITHDRAWN_ROUTES = none("bgp.update.withdrawn_routes", "Withdrawn Routes");
    BGP_WITHDRAWN_PREFIX = ipv4("bgp.withdrawn_prefix", "Withdrawn prefix");
    BGP_UPDATE_PATH_ATTRIBUTES_LENGTH = uint("bgp.update.path_attributes.length", "Total Path Attribute Length");
    BGP_UPDATE_PATH_ATTRIBUTES = none("bgp.update.path_attributes", "Path attributes");
    BGP_UPDATE_NLRI = none("bgp.update.nlri", "Network Layer Reachability Information (NLRI)");
    BGP_NLRI_PREFIX = ipv4("bgp.nlri_prefix", "NLRI prefix");
    BGP_UPDATE_PATH_ATTRIBUTE = none("bgp.update.path_attribute", "Path Attribute");
    BGP_UPDATE_PATH_ATTRIBUTE_LENGTH = uint("bgp.update.path_attribute.length", "Length");
    BGP_UPDATE_PATH_ATTRIBUTE_ORIGIN = uint("bgp.update.path_attribute.origin", "Origin").vals(&[(0, "IGP"), (1, "EGP"), (2, "INCOMPLETE")]);
    BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT = none("bgp.update.path_attribute.as_path_segment", "AS Path segment");
    BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_AS2 = uint("bgp.update.path_attribute.as_path_segment.as2", "AS2");
    BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_AS4 = uint("bgp.update.path_attribute.as_path_segment.as4", "AS4");
    BGP_UPDATE_PATH_ATTRIBUTE_NEXT_HOP = ipv4("bgp.update.path_attribute.next_hop", "Next hop");
    BGP_UPDATE_PATH_ATTRIBUTE_MULTI_EXIT_DISC = uint("bgp.update.path_attribute.multi_exit_disc", "Multiple exit discriminator");
    BGP_UPDATE_PATH_ATTRIBUTE_LOCAL_PREF = uint("bgp.update.path_attribute.local_pref", "Local preference");
    BGP_UPDATE_PATH_ATTRIBUTE_AGGREGATOR_AS = uint("bgp.update.path_attribute.aggregator_as", "Aggregator AS");
    BGP_UPDATE_PATH_ATTRIBUTE_AGGREGATOR_ORIGIN = ipv4("bgp.update.path_attribute.aggregator_origin", "Aggregator origin");
    BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITIES = none("bgp.update.path_attribute.communities", "Communities");
    BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY = none("bgp.update.path_attribute.community", "Community");
    BGP_UPDATE_PATH_ATTRIBUTE_ORIGINATOR_ID = ipv4("bgp.update.path_attribute.originator_id", "Originator identifier");
    BGP_PATH_ATTRIBUTE_CLUSTER_ID = ipv4("bgp.path_attribute.cluster_id", "Cluster ID");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI = none("bgp.update.path_attribute.mp_unreach_nlri", "Withdrawn Routes");
    BGP_EXT_COMMUNITIES = none("bgp.ext_communities", "Carried extended communities");
    BGP_LARGE_COMMUNITIES = string("bgp.large_communities", "Large Communities");
    BGP_UPDATE_PATH_ATTRIBUTES_UNKNOWN = none("bgp.update.path_attributes.unknown", "Unknown Path attributes");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP = bytes("bgp.update.path_attribute.mp_reach_nlri.next_hop", "Next hop");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_RD = string("bgp.update.path_attribute.mp_reach_nlri.next_hop.rd", "Route Distinguisher");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV4 = ipv4("bgp.update.path_attribute.mp_reach_nlri.next_hop.ipv4", "IPv4 Address");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV6 = ipv6("bgp.update.path_attribute.mp_reach_nlri.next_hop.ipv6", "IPv6 Address");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV6_LINK_LOCAL = ipv6("bgp.update.path_attribute.mp_reach_nlri.next_hop.ipv6.link_local", "Link-local Address");
    BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI = none("bgp.update.path_attribute.mp_reach_nlri", "Network Layer Reachability Information (NLRI)");
    BGP_MP_REACH_NLRI_IPV4_PREFIX = ipv4("bgp.mp_reach_nlri_ipv4_prefix", "MP Reach NLRI IPv4 prefix");
    BGP_MP_REACH_NLRI_IPV6_PREFIX = ipv6("bgp.mp_reach_nlri_ipv6_prefix", "MP Reach NLRI IPv6 prefix");
    BGP_MP_UNREACH_NLRI_IPV4_PREFIX = ipv4("bgp.mp_unreach_nlri_ipv4_prefix", "MP Unreach NLRI IPv4 prefix");
    BGP_MP_UNREACH_NLRI_IPV6_PREFIX = ipv6("bgp.mp_unreach_nlri_ipv6_prefix", "MP Unreach NLRI IPv6 prefix");
    BGP_LABEL_STACK = string("bgp.label_stack", "Label Stack");
    BGP_RD = string("bgp.rd", "Route Distinguisher");
    BGP_EVPN_NLRI_ESI = bytes("bgp.evpn.nlri.esi", "ESI");
    BGP_EVPN_NLRI_ESI_TYPE0 = bytes("bgp.evpn.nlri.esi.type0", "ESI 9 bytes value");
    BGP_EVPN_NLRI_ESI_VALUE = bytes("bgp.evpn.nlri.esi.value", "ESI Value");
    BGP_EVPN_NLRI_IP_ADDR = ipv4("bgp.evpn.nlri.ip.addr", "IPv4 address");
    BGP_EVPN_NLRI_IPV6_ADDR = ipv6("bgp.evpn.nlri.ipv6.addr", "IPv6 address");
    BGP_EXT_COMMUNITY = none("bgp.ext_community", "Community");
    BGP_EXT_COM_STYPE_TR_AS2 = hex("bgp.ext_com.stype_tr_as2", "Subtype (AS2)", 2).vals(&[(2, "Route Target"), (3, "Route Origin"), (5, "OSPF Domain Identifier"), (8, "BGP Data Collection"), (9, "Source AS"), (10, "L2VPN Identifier"), (0x10, "Cisco VPN-Distinguisher")]);
    BGP_EXT_COM_STYPE_NTR_AS2 = hex("bgp.ext_com.stype_ntr_as2", "Subtype (Non-transitive AS2)", 2);
    BGP_EXT_COM_VALUE_IP4 = ipv4("bgp.ext_com.value_IP4", "IPv4 address");
}
static AFI: [(u64, &str); 7] = [(1, "IPv4"), (2, "IPv6"), (25, "Layer-2 VPN"), (26, "MPLS-TP Section Endpoint Identifier"), (16384, "Reserved"), (16388, "BGP-LS"), (16397, "BGP SAFI")];
static SAFI: [(u64, &str); 19] = [(1, "Unicast"), (2, "Multicast"), (3, "Unicast+Multicast"), (4, "Labeled Unicast"), (5, "MCAST-VPN"), (6, "Multi-Segment Pseudowires"), (7, "Encapsulation"), (64, "Tunnel"), (65, "VPLS"), (66, "BGP MDT"), (70, "EVPN"), (71, "BGP-LS"), (72, "BGP-LS-VPN"), (73, "SR Policy"), (128, "Labeled VPN Unicast"), (129, "Labeled VPN Multicast"), (132, "Route Target Filter"), (133, "Flow Spec Filter"), (134, "Flow Spec Filter VPN")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&BGP, bgp).on(&[On(Tcp, 179)]).heur(ok).frame(|d| if d.len() < 19 { if d.iter().take(16).all(|x| *x == 255) { Frame::Need(19) } else { Frame::Reject } } else if !ok(d) { Frame::Reject } else { Frame::Pdu(u16::from_be_bytes([d[16], d[17]]) as usize) }),
] };
fn ok(d: &[u8]) -> bool { d.len() >= 19 && d[..16] == [255; 16] && u16::from_be_bytes([d[16], d[17]]) >= 19 }

fn bgp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = b.be16(16)? as usize; let t = b.u8(18)?; let b = b.sub(0, l);
    let n = cx.layer(&BGP, b, l); append!(cx, n, " - {}", BGP_TYPE.lookup(t as u64).unwrap_or("Unknown message"));
    let first = cx.stream.is_none_or(|_| !cx.info.contains(" Message") && !cx.info.contains("Unknown message")); if first { cx.info.clear(); }
    let s = if first { "" } else { ", " };
    match BGP_TYPE.lookup(t as u64) { Some(x) => info_add!(cx, "{s}{x}"), None => info_add!(cx, "{s}Unknown message type (0x{t:02x})") }
    seq(cx, b, 0, &[(&BGP_MARKER, 16), (&BGP_LENGTH, 2), (&BGP_TYPE, 1)])?;
    match t { 1 => open(cx, b)?, 2 => update(cx, b, l)?, 3 => notify(cx, b)?, 5 | 128 => refresh(cx, b)?, 6 => { let mut o = 19; while o < l { seq(cx, b, o, &[(&BGP_CAP_ACTION, 1)])?; o = cap(cx, b, o + 1)?; } } _ => {} }
    Ok(())
}
fn open<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = seq(cx, b, 19, &[(&BGP_OPEN_VERSION, 1), (&BGP_OPEN_MYAS, 2), (&BGP_OPEN_HOLDTIME, 2), (&BGP_OPEN_IDENTIFIER, 4), (&BGP_OPEN_OPT_LEN, 1)])?; let mut n = b.u8(28)? as usize;
    if n == 0 { return Ok(()); }
    let ext = n == 255 && b.u8(29)? == 255;
    cx.add(&BGP_OPEN_OPT, b, o, n, Value::None); cx.open();
    if ext { cx.add(&BGP_OPEN_OPT_EXTENSION, b, o, 3, Value::None); cx.open(); n = b.be16(o + 1)? as usize; o = seq(cx, b, o, &[(&BGP_OPEN_OPT_EXTENSION_MARK, 1), (&BGP_OPEN_OPT_EXTENSION_LEN, 2)])?; cx.close(); }
    let end = o + n;
    while o < end {
        let t = b.u8(o)? as u64; let l = if ext { b.be16(o + 1)? as usize } else { b.u8(o + 1)? as usize }; let h = if ext { 3 } else { 2 };
        let i = cx.add(&BGP_OPEN_OPT_PARAM, b, o, h + l, Value::None); label!(cx, i, "Optional Parameter: {}", name(&BGP_OPEN_OPT_PARAM_TYPE, t)); cx.open();
        seq(cx, b, o, &[(&BGP_OPEN_OPT_PARAM_TYPE, 1)])?; if ext { cx.add(&BGP_OPEN_OPT_PARAM_LEN, b, o + 1, 2, Value::U(l as u64)); } else { seq(cx, b, o + 1, &[(&BGP_OPEN_OPT_PARAM_LEN, 1)])?; }
        let (mut q, e) = (o + h, o + h + l);
        match t { 2 => while q < e { q = cap(cx, b, q)?; }, 1 => { cx.bytes(&BGP_OPEN_OPT_PARAM_AUTH, b, q, l)?; } _ => { if l > 0 { cx.bytes(&BGP_OPEN_OPT_PARAM_UNKNOWN, b, q, l)?; } } }
        cx.close(); o = e;
    }
    cx.close(); Ok(())
}
fn cap<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize); let e = b.sub(o + 2, l); b.bytes(o + 2, l)?;
    let n = cx.add(&BGP_CAP, b, o, 2 + l, Value::None); label!(cx, n, "Capability: {}", name(&BGP_CAP_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&BGP_CAP_TYPE, 1), (&BGP_CAP_LENGTH, 1)])?;
    match t {
        1 if l == 4 => { seq(cx, e, 0, &[(&BGP_CAP_MP_AFI, 2), (&BGP_CAP_RESERVED, 1), (&BGP_CAP_MP_SAFI, 1)])?; }
        3 | 130 => { let mut q = 0; while q < l { let k = e.u8(q + 4)?; q = seq(cx, e, q, &[(&BGP_CAP_ORF_AFI, 2), (&BGP_CAP_RESERVED, 1), (&BGP_CAP_ORF_SAFI, 1), (&BGP_CAP_ORF_NUMBER, 1)])?; for _ in 0..k { q = seq(cx, e, q, &[(&BGP_CAP_ORF_TYPE, 1), (&BGP_CAP_ORF_SENDRECEIVE, 1)])?; } } }
        5 => for q in (0..l).step_by(6) { seq(cx, e, q, &[(&BGP_CAP_ENH_AFI, 2), (&BGP_CAP_ENH_SAFI, 2), (&BGP_CAP_ENH_NHAFI, 2)])?; },
        64 if l >= 2 => { seq(cx, e, 0, &[(&BGP_CAP_GR_TIMERS, 2)])?; cx.open(); cx.flags(e, 0, 2, &[(&BGP_CAP_GR_TIMERS_RESTART_FLAG, 0x8000), (&BGP_CAP_GR_TIMERS_NOTIFICATION_FLAG, 0x4000), (&BGP_CAP_GR_TIMERS_RESTART_TIME, 0xfff)])?; cx.close(); for q in (2..l).step_by(4) { seq(cx, e, q, &[(&BGP_CAP_GR_AFI, 2), (&BGP_CAP_GR_SAFI, 1), (&BGP_CAP_GR_FLAG, 1)])?; cx.open(); cx.flags(e, q + 3, 1, &[(&BGP_CAP_GR_FLAG_PFS, 0x80)])?; cx.close(); } }
        65 if l == 4 => { seq(cx, e, 0, &[(&BGP_CAP_4AS, 4)])?; }
        67 => for q in 0..l { cx.be(&BGP_CAP_DC, e, q, 1)?; },
        69 => for q in (0..l).step_by(4) { seq(cx, e, q, &[(&BGP_CAP_AP_AFI, 2), (&BGP_CAP_AP_SAFI, 1), (&BGP_CAP_AP_SENDRECEIVE, 1)])?; },
        73 => { let h = e.u8(0)? as usize; let d = e.u8(1 + h)? as usize; seq(cx, e, 0, &[(&BGP_CAP_ORF_FQDN_HOSTNAME_LEN, 1)])?; cx.str(&BGP_CAP_ORF_FQDN_HOSTNAME, e, 1, h)?; seq(cx, e, 1 + h, &[(&BGP_CAP_ORF_FQDN_DOMAIN_NAME_LEN, 1)])?; cx.str(&BGP_CAP_ORF_FQDN_DOMAIN_NAME, e, 2 + h, d)?; }
        2 | 70 | 128 | 6 | 72 | 74 | 77 if l == 0 => {}
        _ => { if l > 0 { cx.bytes(&BGP_CAP_UNKNOWN, e, 0, l)?; } }
    }
    cx.close(); Ok(o + 2 + l)
}
fn notify<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = cx.be(&BGP_NOTIFY_MAJOR_ERROR, b, 19, 1)?; let s = b.u8(20)?;
    cx.be(match m { 1 => &BGP_NOTIFY_MINOR_ERROR, 2 => &BGP_NOTIFY_MINOR_ERROR_OPEN, 3 => &BGP_NOTIFY_MINOR_ERROR_UPDATE, 4 => &BGP_NOTIFY_MINOR_ERROR_EXPIRED, 5 => &BGP_NOTIFY_MINOR_ERROR_STATE, 6 => &BGP_NOTIFY_MINOR_ERROR_CEASE, 7 => &BGP_NOTIFY_MINOR_ERROR_ROUTE_REFRESH, _ => &BGP_NOTIFY_MINOR_ERROR_UNKNOWN }, b, 20, 1)?;
    let r = b.len() - 21; if r == 0 { return Ok(()); }
    if m == 2 && s == 2 { cx.be(&BGP_NOTIFY_ERROR_OPEN_BAD_PEER_AS, b, 21, r.min(4))?; }
    else if m == 6 && matches!(s, 2 | 4) { let l = cx.be(&BGP_NOTIFY_COMMUNICATION_LENGTH, b, 21, 1)? as usize; cx.str(&BGP_NOTIFY_COMMUNICATION, b, 22, l)?; }
    else { cx.bytes(&BGP_NOTIFY_MINOR_DATA, b, 21, r)?; }
    Ok(())
}
fn refresh<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = seq(cx, b, 19, &[(&BGP_ROUTE_REFRESH_AFI, 2), (&BGP_ROUTE_REFRESH_SUBTYPE, 1), (&BGP_ROUTE_REFRESH_SAFI, 1)])?; if o >= b.len() { return Ok(()); }
    cx.add(&BGP_ROUTE_REFRESH_ORF, b, o, b.len() - o, Value::None); cx.open(); let ty = b.u8(o + 1)?; let fin = b.len(); while o < fin { let ty = if o == 23 { ty } else { b.u8(o + 1)? }; let end = o + 4 + b.be16(o + 2)? as usize;
    o = seq(cx, b, o, &[(&BGP_ROUTE_REFRESH_ORF_FLAG, 1), (&BGP_ROUTE_REFRESH_ORF_TYPE, 1), (&BGP_ROUTE_REFRESH_ORF_LENGTH, 2)])?;
    while o < end && matches!(ty, 64 | 128) {
        let f = b.u8(o)?; cx.add(&BGP_ROUTE_REFRESH_ORF_ENTRY, b, o, 1, Value::None); cx.open();
        cx.flags(b, o, 1, &[(&BGP_ROUTE_REFRESH_ORF_ENTRY_ACTION, 0xc0)])?;
        if f >> 6 == 2 { cx.close(); o += 1; continue; }
        cx.flags(b, o, 1, &[(&BGP_ROUTE_REFRESH_ORF_ENTRY_MATCH, 0x20)])?; o = seq(cx, b, o + 1, &[(&BGP_ROUTE_REFRESH_ORF_ENTRY_SEQUENCE, 4), (&BGP_ROUTE_REFRESH_ORF_ENTRY_PREFIXMASK_LOWER, 1), (&BGP_ROUTE_REFRESH_ORF_ENTRY_PREFIXMASK_UPPER, 1)])?;
        let (a, n) = ip(b, o, 4)?; seq(cx, b, o, &[(&BGP_PREFIX_LENGTH, 1)])?; cx.add(&BGP_ROUTE_REFRESH_ORF_ENTRY_IP, b, o + 1, n, Value::Ip4([a[0], a[1], a[2], a[3]])); o += 1 + n; cx.close();
    }
    o = end; }
    cx.close(); Ok(())
}
/// Length-prefixed address: (zero-padded bytes, byte count).
fn ip(b: Buf, o: usize, max: usize) -> R<([u8; 16], usize)> { let n = (b.u8(o)? as usize).div_ceil(8); if n > max { return Err(Short); } let mut a = [0; 16]; a[..n].copy_from_slice(b.bytes(o + 1, n)?); Ok((a, n)) }
/// Add-Path is negotiated in OPEN; without it, detect path ids as a run of prefixes that only parses with them.
fn has_path_id(b: Buf, max: u8) -> bool {
    let walk = |id: usize| { let (mut o, mut bad) = (0, 0); while o < b.len() { let Ok(l) = b.u8(o + id) else { return (false, 9) }; if l > max { return (false, 9); } let n = (l as usize).div_ceil(8); if l == 0 && b.len() > 1 { bad += 1; } if l & 7 != 0 && n > 0 && b.u8(o + id + n).unwrap_or(0) << (l & 7) != 0 { bad += 1; } o += id + 1 + n; } (o == b.len(), bad) };
    let (p, w) = (walk(0), walk(4)); w.0 && (!p.0 || p.1 > w.1)
}
fn prefixes<'a>(cx: &mut Cx<'a>, b: Buf<'a>, f4: &'static Field, f6: &'static Field, v6_: bool) -> R {
    let m = if v6_ { 16 } else { 4 }; let id = has_path_id(b, m as u8 * 8); let mut o = 0;
    while o < b.len() {
        let s = o; if id { o += 4; } let (a, n) = ip(b, o, m)?; let l = b.u8(o)?;
        if v6_ { text!(cx, b, s, o + 1 + n - s, "{}/{l}", v6(a)); } else { text!(cx, b, s, o + 1 + n - s, "{}.{}.{}.{}/{l}", a[0], a[1], a[2], a[3]); } cx.open();
        if id { seq(cx, b, s, &[(&BGP_NLRI_PATH_ID, 4)])?; } seq(cx, b, o, &[(&BGP_PREFIX_LENGTH, 1)])?;
        if v6_ { cx.add(f6, b, o + 1, n, Value::Ip6(a)); } else { cx.add(f4, b, o + 1, n, Value::Ip4([a[0], a[1], a[2], a[3]])); }
        cx.close(); o += 1 + n;
    }
    Ok(())
}
fn update<'a>(cx: &mut Cx<'a>, b: Buf<'a>, l: usize) -> R {
    let w = b.be16(19)? as usize; seq(cx, b, 19, &[(&BGP_UPDATE_WITHDRAWN_ROUTES_LENGTH, 2)])?;
    if w > 0 { cx.add(&BGP_UPDATE_WITHDRAWN_ROUTES, b, 21, w, Value::None); cx.open(); b.bytes(21, w)?; prefixes(cx, b.sub(21, w), &BGP_WITHDRAWN_PREFIX, &BGP_WITHDRAWN_PREFIX, false)?; cx.close(); }
    let o = 21 + w; let n = cx.be(&BGP_UPDATE_PATH_ATTRIBUTES_LENGTH, b, o, 2)? as usize;
    if n > 0 { cx.add(&BGP_UPDATE_PATH_ATTRIBUTES, b, o + 2, n, Value::None); cx.open(); b.bytes(o + 2, n)?; attrs(cx, b.sub(o + 2, n))?; cx.close(); }
    let o = o + 2 + n; if o < l { cx.add(&BGP_UPDATE_NLRI, b, o, l - o, Value::None); cx.open(); prefixes(cx, b.sub(o, l - o), &BGP_NLRI_PREFIX, &BGP_NLRI_PREFIX, false)?; cx.close(); }
    Ok(())
}
fn attrs<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let (f, t) = (b.u8(o)?, b.u8(o + 1)?); let (l, h) = if f & 0x10 != 0 { (b.be16(o + 2)? as usize, 4) } else { (b.u8(o + 2)? as usize, 3) };
        let i = cx.add(&BGP_UPDATE_PATH_ATTRIBUTE, b, o, h + l, Value::None); label!(cx, i, "Path Attribute - {}", name(&BGP_UPDATE_PATH_ATTRIBUTE_TYPE_CODE, t as u64)); cx.open();
        seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_OPTIONAL, 0x80), (&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_TRANSITIVE, 0x40), (&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_PARTIAL, 0x20), (&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_EXTENDED_LENGTH, 0x10), (&BGP_UPDATE_PATH_ATTRIBUTE_FLAGS_UNUSED, 0xf)])?; cx.close();
        seq(cx, b, o + 1, &[(&BGP_UPDATE_PATH_ATTRIBUTE_TYPE_CODE, 1)])?; cx.be(&BGP_UPDATE_PATH_ATTRIBUTE_LENGTH, b, o + 2, h - 2)?;
        b.bytes(o + h, l)?; let r = attr(cx, b.sub(o + h, l), t, l, i); cx.close(); r?; o += h + l;
    }
    Ok(())
}
fn asp(b: Buf, n: usize) -> bool { let mut o = 0; while o < b.len() { let (Ok(t), Ok(k)) = (b.u8(o), b.u8(o + 1)) else { return false }; if !(1..=4).contains(&t) || k == 0 { return false; } o += 2 + k as usize * n; } o == b.len() }
fn attr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, l: usize, i: N) -> R {
    match t {
        1 => { let v = cx.be(&BGP_UPDATE_PATH_ATTRIBUTE_ORIGIN, b, 0, 1)?; append!(cx, i, ": {}", name(&BGP_UPDATE_PATH_ATTRIBUTE_ORIGIN, v)); }
        2 | 17 => {
            let n = if t == 2 && asp(b, 2) { 2 } else { 4 }; let mut o = 0; append!(cx, i, ": {}", if l == 0 { "empty" } else { "" });
            while o < l {
                let (st, k) = (b.u8(o)?, b.u8(o + 1)? as usize); b.bytes(o + 2, k * n)?;
                let s = if cx.full() { let v: Vec<String> = (0..k).map(|j| b.be(o + 2 + j * n, n).unwrap_or(0).to_string()).collect(); match st { 1 => format!("{{{}}}", v.join(", ")), 3 => format!("({})", v.join(" ")), 4 => format!("[{}]", v.join(", ")), _ => v.join(" ") } } else { String::new() };
                append!(cx, i, "{s} "); let g = cx.add(&BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT, b, o, 2 + k * n, Value::None); label!(cx, g, "AS Path segment: {s}"); cx.open();
                seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_TYPE, 1), (&BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_LENGTH, 1)])?;
                for j in 0..k { cx.be(if n == 2 { &BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_AS2 } else { &BGP_UPDATE_PATH_ATTRIBUTE_AS_PATH_SEGMENT_AS4 }, b, o + 2 + j * n, n)?; } cx.close(); o += 2 + k * n;
            }
        }
        3 if l == 4 => { let a = cx.ip4(&BGP_UPDATE_PATH_ATTRIBUTE_NEXT_HOP, b, 0)?; append!(cx, i, ": {}", v4(a)); }
        4 if l == 4 => { let v = cx.be(&BGP_UPDATE_PATH_ATTRIBUTE_MULTI_EXIT_DISC, b, 0, 4)?; append!(cx, i, ": {v}"); }
        5 if l == 4 => { let v = cx.be(&BGP_UPDATE_PATH_ATTRIBUTE_LOCAL_PREF, b, 0, 4)?; append!(cx, i, ": {v}"); }
        7 | 18 if l == 6 || l == 8 => { let v = cx.be(&BGP_UPDATE_PATH_ATTRIBUTE_AGGREGATOR_AS, b, 0, l - 4)?; let a = cx.ip4(&BGP_UPDATE_PATH_ATTRIBUTE_AGGREGATOR_ORIGIN, b, l - 4)?; append!(cx, i, ": AS: {v} origin: {}", v4(a)); }
        8 if l % 4 == 0 => {
            let g = cx.add(&BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITIES, b, 0, l, Value::None); cx.open(); append!(cx, i, ":"); append!(cx, g, ":");
            for o in (0..l).step_by(4) { let v = b.be32(o)?; if let Some(s) = BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_WELLKNOWN.lookup(v as u64).or((v >> 16 == 0 || v >> 16 == 0xffff).then_some("Reserved")) { seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_WELLKNOWN, 4)])?; append!(cx, i, " {s}"); append!(cx, g, " {s}"); } else { let c = cx.add(&BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY, b, o, 4, Value::None); label!(cx, c, "Community: {}:{} ", v >> 16, v & 0xffff); cx.open(); seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_AS, 2), (&BGP_UPDATE_PATH_ATTRIBUTE_COMMUNITY_VALUE, 2)])?; cx.close(); append!(cx, i, " {}:{}", v >> 16, v & 0xffff); append!(cx, g, " {}:{}", v >> 16, v & 0xffff); } }
            cx.close();
        }
        9 if l == 4 => { cx.ip4(&BGP_UPDATE_PATH_ATTRIBUTE_ORIGINATOR_ID, b, 0)?; }
        10 => { text!(cx, b, 0, l, "Cluster List"); cx.open(); for o in (0..l).step_by(4) { cx.ip4(&BGP_PATH_ATTRIBUTE_CLUSTER_ID, b, o)?; } cx.close(); }
        14 => mp(cx, b)?,
        15 => {
            let (a, s) = (b.be16(0)?, b.u8(2)?); seq(cx, b, 0, &[(&BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI_AFI, 2), (&BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI_SAFI, 1)])?; cx.add(&BGP_UPDATE_PATH_ATTRIBUTE_MP_UNREACH_NLRI, b, 3, l - 3, Value::None);
            if l > 3 { cx.open(); nlri(cx, b.at(3), a, s, false)?; cx.close(); }
        }
        16 => { let g = cx.add(&BGP_EXT_COMMUNITIES, b, 0, l, Value::None); append!(cx, g, ": ({} communit{})", l / 8, if l == 8 { "y" } else { "ies" }); cx.open(); for o in (0..l).step_by(8) { extcom(cx, b, o)?; } cx.close(); }
        32 if l % 12 == 0 => { for o in (0..l).step_by(12) { let s = format!("{}:{}:{}", b.be32(o)?, b.be32(o + 4)?, b.be32(o + 8)?); append!(cx, i, "{}{s}", if o == 0 { ": " } else { " " }); cx.add_str(&BGP_LARGE_COMMUNITIES, b, o, 12, &s); cx.open(); seq(cx, b, o, &[(&BGP_LARGE_COMMUNITIES_GA, 4), (&BGP_LARGE_COMMUNITIES_LDP1, 4), (&BGP_LARGE_COMMUNITIES_LDP2, 4)])?; cx.close(); } }
        6 => {}
        _ => { if BGP_UPDATE_PATH_ATTRIBUTE_TYPE_CODE.lookup(t as u64).is_none() { cx.add(&BGP_UPDATE_PATH_ATTRIBUTES_UNKNOWN, b, 0, l, Value::None); } }
    }
    Ok(())
}
fn rds(b: Buf, o: usize) -> R<String> { Ok(match b.be16(o)? { 1 => format!("{}:{}", v4(b.arr(o + 2)?), b.be16(o + 6)?), 2 => format!("{}:{}", b.be32(o + 2)?, b.be16(o + 6)?), 0 => format!("{}:{}", b.be16(o + 2)?, b.be32(o + 4)?), t => format!("unknown (0x{t:04x}) rd type") }) }
fn spaced<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R { let s = b.bytes(o, n)?.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "); cx.add_str(f, b, o, n, &s); Ok(()) }
fn mp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (a, s, n) = (b.be16(0)?, b.u8(2)?, b.u8(3)? as usize); seq(cx, b, 0, &[(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_AFI, 2), (&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SAFI, 1)])?;
    cx.bytes(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP, b, 3, n + 1)?; cx.open();
    let known = matches!((a, s), (1 | 2, 1..=5 | 65 | 128 | 129 | 132) | (25, 65 | 70) | (16388, 71 | 72));
    let mut o = 4;
    if known {
        if matches!(s, 128 | 129 | 72) && n >= 12 { let r = rds(b, o)?; cx.add_str(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_RD, b, o, 8, &r); o += 8; }
        match n + 4 - o { 4 => { cx.ip4(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV4, b, o)?; } 16 => { cx.ip6(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV6, b, o)?; } 32 | 40 => { cx.ip6(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV6, b, o)?; if n == 48 { let r = rds(b, 28)?; cx.add_str(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_RD, b, 28, 8, &r); } cx.ip6(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NEXT_HOP_IPV6_LINK_LOCAL, b, 4 + n - 16)?; } _ => {} }
    }
    cx.close(); o = 4 + n; let k = b.u8(o)?; o = seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_NBR_SNPA, 1)])?;
    for _ in 0..k { let sl = b.u8(o)? as usize; o = seq(cx, b, o, &[(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SNPA_LENGTH, 1), (&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI_SNPA, sl.div_ceil(2))])?; }
    let l = b.len() - o; cx.add(&BGP_UPDATE_PATH_ATTRIBUTE_MP_REACH_NLRI, b, o, l, Value::None);
    if l > 0 { cx.open(); nlri(cx, b.at(o), a, s, true)?; cx.close(); }
    Ok(())
}
fn nlri<'a>(cx: &mut Cx<'a>, b: Buf<'a>, a: u16, s: u8, reach: bool) -> R {
    let (f4, f6): (&'static Field, &'static Field) = if reach { (&BGP_MP_REACH_NLRI_IPV4_PREFIX, &BGP_MP_REACH_NLRI_IPV6_PREFIX) } else { (&BGP_MP_UNREACH_NLRI_IPV4_PREFIX, &BGP_MP_UNREACH_NLRI_IPV6_PREFIX) };
    match (a, s) {
        (1 | 2, 1..=3) => prefixes(cx, b, f4, f6, a == 2),
        (1 | 2, 4 | 128 | 129) => {
            let mut o = 0; let id = has_path_id(b, 224);
            while o < b.len() {
                if id { seq(cx, b, o, &[(&BGP_NLRI_PATH_ID, 4)])?; o += 4; } let (l, s0) = (b.u8(o)? as usize, o); text!(cx, b, o, 1 + l.div_ceil(8), "NLRI"); cx.open(); seq(cx, b, o, &[(&BGP_PREFIX_LENGTH, 1)])?; o += 1; let mut bits = 0; let mut st = String::new();
                loop { let v = b.be24(o + bits / 8)?; bits += 24; if !st.is_empty() { st.push(','); } if v == 0x800000 || v == 0 { st.push_str(if v == 0 { "0" } else { "" }); if v != 0 { st.push_str("(withdrawn)"); } break; } st.push_str(&(v >> 4).to_string()); if v & 1 != 0 { st.push_str(" (bottom)"); break; } if bits + 24 > l { break; } }
                cx.add_str(&BGP_LABEL_STACK, b, o, bits / 8, &st); let mut q = o + bits / 8;
                if s != 4 { let r = rds(b, q)?; cx.add_str(&BGP_RD, b, q, 8, &r); q += 8; bits += 64; }
                let r = l.checked_sub(bits).ok_or(Short)?; let n = r.div_ceil(8); let mut x = [0u8; 16]; if n > if a == 2 { 16 } else { 4 } { return Err(Short); } x[..n].copy_from_slice(b.bytes(q, n)?);
                if a == 2 { cx.add(f6, b, q, n, Value::Ip6(x)); } else { cx.add(f4, b, q, n, Value::Ip4([x[0], x[1], x[2], x[3]])); }
                cx.close(); o = s0 + 1 + l.div_ceil(8);
            }
            Ok(())
        }
        (25, 70) => { let mut o = 0; while o < b.len() { let l = b.u8(o + 1)? as usize; b.bytes(o, 2 + l)?; evpn(cx, b.sub(o, 2 + l))?; o += 2 + l; } Ok(()) }
        _ => Ok(()),
    }
}
fn evpn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?; text!(cx, b, 0, b.len(), "EVPN NLRI: {}", name(&BGP_EVPN_NLRI_RT, t as u64)); cx.open(); seq(cx, b, 0, &[(&BGP_EVPN_NLRI_RT, 1), (&BGP_EVPN_NLRI_LEN, 1)])?;
    if t == 0 || t > 5 { cx.close(); return Ok(()); }
    let n = cx.nodes.len(); let r = rds(b, 2)?; seq(cx, b, 2, &[(&BGP_EVPN_NLRI_RD, 8)])?; append!(cx, n, " ({r})"); let mut o = 10;
    if t != 3 {
        if t != 0 { colon(cx, &BGP_EVPN_NLRI_ESI, b, o, 10, false)?; cx.open(); let e = b.u8(o)?; seq(cx, b, o, &[(&BGP_EVPN_NLRI_ESI_TYPE, 1)])?;
        match e { 0 => { spaced(cx, &BGP_EVPN_NLRI_ESI_TYPE0, b, o + 1, 9)?; } 1 => { seq(cx, b, o + 1, &[(&BGP_EVPN_NLRI_ESI_LACP_MAC, 6), (&BGP_EVPN_NLRI_ESI_LACP_PORTKEY, 2)])?; } _ => { spaced(cx, &BGP_EVPN_NLRI_ESI_VALUE, b, o + 1, 9)?; } } cx.close(); o += 10; }
    }
    if t != 4 { o = seq(cx, b, o, &[(&BGP_EVPN_NLRI_ETAG, 4)])?; }
    match t {
        1 => { cx.flags(b, o, 3, &[(&BGP_EVPN_NLRI_MPLS_LS1, 0xfffff0)])?; }
        2 => { let m = b.u8(o + 7)? as usize / 8; o = seq(cx, b, o, &[(&BGP_EVPN_NLRI_MACLEN, 1), (&BGP_EVPN_NLRI_MAC_ADDR, 6), (&BGP_EVPN_NLRI_IPLEN, 1)])?; o += eip(cx, b, o, m)?; cx.flags(b, o, 3, &[(&BGP_EVPN_NLRI_MPLS_LS1, 0xfffff0)])?; if b.len() >= o + 6 { cx.flags(b, o + 3, 3, &[(&BGP_EVPN_NLRI_MPLS_LS2, 0xfffff0)])?; } }
        3 | 4 => { let m = b.u8(o)? as usize / 8; o = seq(cx, b, o, &[(&BGP_EVPN_NLRI_IPLEN, 1)])?; eip(cx, b, o, m)?; }
        _ => { let m = if b.len() == 36 { 4 } else { 16 }; o = seq(cx, b, o, &[(&BGP_EVPN_NLRI_PREFIX_LEN, 1)])?; o += eip(cx, b, o, m)?; if m == 4 { seq(cx, b, o, &[(&BGP_EVPN_NLRI_IPV4_GTW_ADDR, 4)])?; } else { seq(cx, b, o, &[(&BGP_EVPN_NLRI_IPV6_GTW_ADDR, 16)])?; } seq(cx, b, o + m, &[(&BGP_EVPN_NLRI_VNI, 3)])?; }
    }
    cx.close(); Ok(())
}

fn eip<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize) -> R<usize> { match n { 4 => { cx.ip4(&BGP_EVPN_NLRI_IP_ADDR, b, o)?; } 16 => { cx.ip6(&BGP_EVPN_NLRI_IPV6_ADDR, b, o)?; } _ => {} } Ok(n) }
fn extcom<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let (t, s) = (b.u8(o)?, b.u8(o + 1)?); let c = cx.add(&BGP_EXT_COMMUNITY, b, o, 8, Value::None); cx.open();
    seq(cx, b, o, &[(&BGP_EXT_COM_TYPE, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&BGP_EXT_COM_TYPE_AUTH, 0x80), (&BGP_EXT_COM_TYPE_TRAN, 0x40)])?; cx.close();
    let tn = name(&BGP_EXT_COM_TYPE, t as u64);
    match t {
        0 | 0x40 => { let f = if t == 0 { &BGP_EXT_COM_STYPE_TR_AS2 } else { &BGP_EXT_COM_STYPE_NTR_AS2 }; cx.be(f, b, o + 1, 1)?; if t == 0 { seq(cx, b, o + 2, &[(&BGP_EXT_COM_VALUE_AS2, 2), (&BGP_EXT_COM_VALUE_AN4, 4)])?; label!(cx, c, "Community: {}: {}:{} [{tn}]", name(f, s as u64), b.be16(o + 2)?, b.be32(o + 4)?); } else { seq(cx, b, o + 2, &[(&BGP_EXT_COM_VALUE_AS2, 2)])?; } }
        1 => { seq(cx, b, o + 1, &[(&BGP_EXT_COM_STYPE_TR_IP4, 1)])?; cx.ip4(&BGP_EXT_COM_VALUE_IP4, b, o + 2)?; seq(cx, b, o + 6, &[(&BGP_EXT_COM_VALUE_AN2, 2)])?; label!(cx, c, "Community: {}: {}:{} [{tn}]", name(&BGP_EXT_COM_STYPE_TR_IP4, s as u64), v4(b.arr(o + 2)?), b.be16(o + 6)?); }
        2 => { seq(cx, b, o + 1, &[(&BGP_EXT_COM_STYPE_TR_AS4, 1), (&BGP_EXT_COM_VALUE_AS4, 4), (&BGP_EXT_COM_VALUE_AN2, 2)])?; label!(cx, c, "Community: {}: {}:{} [{tn}]", name(&BGP_EXT_COM_STYPE_TR_AS4, s as u64), b.be32(o + 2)?, b.be16(o + 6)?); }
        3 => { seq(cx, b, o + 1, &[(&BGP_EXT_COM_STYPE_TR_OPAQUE, 1)])?; if s == 12 { seq(cx, b, o + 6, &[(&BGP_EXT_COM_TUNNEL_TYPE, 2)])?; label!(cx, c, "Community: Encapsulation: {} [{tn}]", name(&BGP_EXT_COM_TUNNEL_TYPE, b.be16(o + 6)? as u64)); } else if !matches!(s, 1 | 6) { seq(cx, b, o + 2, &[(&BGP_EXT_COM_VALUE_RAW, 6)])?; } }
        6 => { seq(cx, b, o + 1, &[(&BGP_EXT_COM_STYPE_TR_EVPN, 1)])?; append!(cx, c, ": {} [{tn}]", name(&BGP_EXT_COM_STYPE_TR_EVPN, s as u64)); }
        _ => {}
    }
    cx.close(); Ok(())
}
