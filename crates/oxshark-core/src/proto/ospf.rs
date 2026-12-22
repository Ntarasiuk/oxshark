//! OSPF v2 (RFC 2328) and v3 (RFC 5340), LDP (RFC 5036).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    OSPF_DBD_R = boolean("ospf.dbd.r", "(R) OOBResync").flag("Set", "Not set");
    OSPF_DBD_I = boolean("ospf.dbd.i", "(I) Init").flag("Set", "Not set");
    OSPF_DBD_M = boolean("ospf.dbd.m", "(M) More").flag("Set", "Not set");
    OSPF_DBD_MS = boolean("ospf.dbd.ms", "(MS) Master").flag("Yes", "No");
    OSPF_LLS_EXT_OPTIONS_RS = boolean("ospf.lls.ext.options.rs", "(RS) Restart Signal").flag("Set", "Not set");
    OSPF_LLS_EXT_OPTIONS_LR = boolean("ospf.lls.ext.options.lr", "(LR) LSDB Resynchronization").flag("Set", "Not set");
    OSPF_V2_OPTIONS_DN = boolean("ospf.v2.options.dn", "DN").flag("Set", "Not set");
    OSPF_V2_OPTIONS_O = boolean("ospf.v2.options.o", "(O) Opaque").flag("Set", "Not set");
    OSPF_V2_OPTIONS_DC = boolean("ospf.v2.options.dc", "(DC) Demand Circuits").flag("Supported", "Not supported");
    OSPF_V2_OPTIONS_L = boolean("ospf.v2.options.l", "(L) LLS Data block").flag("Present", "Not Present");
    OSPF_V2_OPTIONS_P = boolean("ospf.v2.options.p", "(P) Propagate").flag("Set", "Not set");
    OSPF_V2_OPTIONS_N = boolean("ospf.v2.options.n", "(N) NSSA").flag("Supported", "Not supported");
    OSPF_V2_OPTIONS_MC = boolean("ospf.v2.options.mc", "(MC) Multicast").flag("Supported", "Not supported");
    OSPF_V2_OPTIONS_E = boolean("ospf.v2.options.e", "(E) External Routing").flag("Supported", "Not supported");
    OSPF_V2_OPTIONS_MT = boolean("ospf.v2.options.mt", "(MT) Multi-Topology Routing").flag("Yes", "No");
    OSPF_V3_OPTIONS_AT = boolean("ospf.v3.options.at", "AT").flag("Set", "Not set");
    OSPF_V3_OPTIONS_L = boolean("ospf.v3.options.l", "L").flag("Set", "Not set");
    OSPF_V3_OPTIONS_AF = boolean("ospf.v3.options.af", "AF").flag("Set", "Not set");
    OSPF_V3_OPTIONS_DC = boolean("ospf.v3.options.dc", "DC").flag("Set", "Not set");
    OSPF_V3_OPTIONS_R = boolean("ospf.v3.options.r", "R").flag("Set", "Not set");
    OSPF_V3_OPTIONS_N = boolean("ospf.v3.options.n", "N").flag("Set", "Not set");
    OSPF_V3_OPTIONS_MC = boolean("ospf.v3.options.mc", "MC").flag("Set", "Not set");
    OSPF_V3_OPTIONS_E = boolean("ospf.v3.options.e", "E").flag("Set", "Not set");
    OSPF_V3_OPTIONS_V6 = boolean("ospf.v3.options.v6", "V6").flag("Set", "Not set");
    OSPF_V3_LSA_U = boolean("ospf.v3.lsa.u", "LSA Handling").flag("Treat the LSA as if it had link-local flooding scope", "Store and flood the LSA as if the type is understood");
    OSPF_V3_LSA_S12 = hex("ospf.v3.lsa.s12", "Flooding Scope", 4).vals(&[(0, "Link-Local Scoping - Flooded only on originating link"), (1, "Area Scoping - Flooded only in originating area"), (2, "AS Scoping - Flooded throughout AS"), (3, "Reserved")]);
    OSPF_V3_LSA_FC = uint("ospf.v3.lsa.fc", "Function Code").vals(&LSA3);
    OSPF_LSA_DONOTAGE = uint("ospf.lsa.donotage", "Do Not Age Flag");
    OSPF_V3_LSA_DO_NOT_AGE = boolean("ospf.v3.lsa.do_not_age", "Do Not Age");
    OSPF_V2_ROUTER_LSA_FLAGS_H = boolean("ospf.v2.router.lsa.flags.h", "(H) Host").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_S = boolean("ospf.v2.router.lsa.flags.s", "(S) Shortcut-capable ABR").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_N = boolean("ospf.v2.router.lsa.flags.n", "(N) NSSA translation").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_W = boolean("ospf.v2.router.lsa.flags.w", "(W) Wild-card multicast receiver").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_V = boolean("ospf.v2.router.lsa.flags.v", "(V) Virtual link endpoint").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_E = boolean("ospf.v2.router.lsa.flags.e", "(E) AS boundary router").flag("Yes", "No");
    OSPF_V2_ROUTER_LSA_FLAGS_B = boolean("ospf.v2.router.lsa.flags.b", "(B) Area border router").flag("Yes", "No");
    OSPF_LSA_ASEXT_TYPE = boolean("ospf.lsa.asext.type", "External Type").flag("Type 2 (metric is larger than any other link state path)", "Type 1 (metric is specified in the same units as interface cost)");
    OSPF_LSA_TOS = uint("ospf.lsa.tos", "TOS");
    OSPF_RI_OPTIONS_GRC = boolean("ospf.ri.options.grc", "(GRC) Graceful Restart");
    OSPF_RI_OPTIONS_GRH = boolean("ospf.ri.options.grh", "(GRH) Graceful Restart Helper");
    OSPF_RI_OPTIONS_SRS = boolean("ospf.ri.options.srs", "Stub Router Support");
    OSPF_RI_OPTIONS_TES = boolean("ospf.ri.options.tes", "(TES) Traffic Engineering");
    OSPF_RI_OPTIONS_P2PLAN = boolean("ospf.ri.options.p2plan", "(P2PLAN) Point-to-point over LAN");
    OSPF_RI_OPTIONS_ETE = boolean("ospf.ri.options.ete", "(ETE) Experimental TE");
    OSPF_RI_OPTIONS_HOST = boolean("ospf.ri.options.host", "Host Router");
    OSPF_V3_PREFIX_OPTIONS_P = boolean("ospf.v3.prefix.options.p", "(P) Propagate").flag("Set", "Not set");
    OSPF_V3_PREFIX_OPTIONS_MC = boolean("ospf.v3.prefix.options.mc", "(MC) Multicast").flag("Set", "Not set");
    OSPF_V3_PREFIX_OPTIONS_LA = boolean("ospf.v3.prefix.options.la", "(LA) Local Address").flag("Set", "Not set");
    OSPF_V3_PREFIX_OPTIONS_NU = boolean("ospf.v3.prefix.options.nu", "(NU) NoUnicast").flag("Set", "Not set");
    OSPF_V3_ROUTER_LSA_FLAGS_W = boolean("ospf.v3.router.lsa.flags.w", "(W) Wild-card multicast receiver").flag("Yes", "No");
    OSPF_V3_ROUTER_LSA_FLAGS_V = boolean("ospf.v3.router.lsa.flags.v", "(V) Virtual link endpoint").flag("Yes", "No");
    OSPF_V3_ROUTER_LSA_FLAGS_E = boolean("ospf.v3.router.lsa.flags.e", "(E) AS boundary router").flag("Yes", "No");
    OSPF_V3_ROUTER_LSA_FLAGS_B = boolean("ospf.v3.router.lsa.flags.b", "(B) Area border router").flag("Yes", "No");
    OSPF_V3_AS_EXTERNAL_FLAGS_E = boolean("ospf.v3.as.external.flags.e", "(E) External Metric").flag("Type 2", "Type 1");
    OSPF_V3_AS_EXTERNAL_FLAGS_F = boolean("ospf.v3.as.external.flags.f", "(F) Forwarding Address").flag("Present", "Absent");
    OSPF_V3_AS_EXTERNAL_FLAGS_T = boolean("ospf.v3.as.external.flags.t", "(T) External Route Tag").flag("Present", "Absent");
    LDP_MSG_UBIT = boolean("ldp.msg.ubit", "U bit").flag("Unknown bit set", "Unknown bit not set");
    LDP_MSG_TYPE = hex("ldp.msg.type", "Message Type", 4).vals(&LDPM);
    LDP_MSG_TLV_UNKNOWN = hex("ldp.msg.tlv.unknown", "TLV Unknown bits", 2);
    LDP_MSG_TLV_TYPE = hex("ldp.msg.tlv.type", "TLV Type", 4).vals(&[(0x100, "FEC"), (0x101, "Address List"), (0x103, "Hop Count"), (0x104, "Path Vector"), (0x200, "Generic Label"), (0x201, "ATM Label"), (0x202, "Frame Relay Label"), (0x203, "FT Protection"), (0x300, "Status"), (0x301, "Extended Status"), (0x302, "Returned PDU"), (0x303, "Returned Message"), (0x400, "Common Hello Parameters"), (0x401, "IPv4 Transport Address"), (0x402, "Configuration Sequence Number"), (0x403, "IPv6 Transport Address"), (0x404, "MAC"), (0x500, "Common Session Parameters"), (0x501, "ATM Session Parameters"), (0x502, "Frame Relay Session Parameters"), (0x503, "Fault Tolerant Session Parameters"), (0x600, "Label Request Message ID"), (0x96a, "PW Status"), (0x96b, "PW Interface Parameters"), (0x96c, "PW Grouping ID")]);
    LDP_MSG_TLV_ATM_LABEL_VBITS = hex("ldp.msg.tlv.atm.label.vbits", "V-bits", 2);
    LDP_MSG_TLV_ATM_LABEL_VPI = uint("ldp.msg.tlv.atm.label.vpi", "VPI");
    LDP_MSG_TLV_FR_LABEL_LEN = uint("ldp.msg.tlv.fr.label.len", "Number of DLCI bits");
    LDP_MSG_TLV_FR_LABEL_DLCI = uint("ldp.msg.tlv.fr.label.dlci", "DLCI");
    LDP_MSG_TLV_STATUS_EBIT = boolean("ldp.msg.tlv.status.ebit", "E Bit").flag("Fatal Error Notification", "Advisory Notification");
    LDP_MSG_TLV_STATUS_FBIT = boolean("ldp.msg.tlv.status.fbit", "F Bit").flag("Notification should be Forwarded", "Notification should NOT be Forwarded");
    LDP_MSG_TLV_STATUS_DATA = hex("ldp.msg.tlv.status.data", "Status Data", 8).vals(&[(0, "Success"), (1, "Bad LDP Identifier"), (2, "Bad Protocol Version"), (3, "Bad PDU Length"), (4, "Unknown Message Type"), (5, "Bad Message Length"), (6, "Unknown TLV"), (7, "Bad TLV Length"), (8, "Malformed TLV Value"), (9, "Hold Timer Expired"), (10, "Shutdown"), (11, "Loop Detected"), (12, "Unknown FEC"), (13, "No Route"), (14, "No Label Resources"), (15, "Label Resources / Available"), (16, "Session Rejected / No Hello"), (17, "Session Rejected / Parameters Advertisement Mode"), (18, "Session Rejected / Parameters Max PDU Length"), (19, "Session Rejected / Parameters Label Range"), (20, "KeepAlive Timer Expired"), (21, "Label Request Aborted"), (22, "Missing Message Parameters"), (23, "Unsupported Address Family"), (24, "Session Rejected / Bad KeepAlive Time"), (25, "Internal Error")]);
    LDP_MSG_TLV_HELLO_TARGETED = boolean("ldp.msg.tlv.hello.targeted", "Targeted Hello").flag("Targeted Hello", "Link Hello");
    LDP_MSG_TLV_HELLO_REQUESTED = boolean("ldp.msg.tlv.hello.requested", "Hello Requested").flag("Source requests periodic hellos", "Source does not request periodic hellos");
    LDP_MSG_TLV_HELLO_GTSM = boolean("ldp.msg.tlv.hello.gtsm", "GTSM Flag");
    LDP_MSG_TLV_HELLO_RES = hex("ldp.msg.tlv.hello.res", "Reserved", 4);
    LDP_MSG_TLV_SESS_ADVBIT = boolean("ldp.msg.tlv.sess.advbit", "Session Label Advertisement Discipline").flag("Downstream On Demand proposed", "Downstream Unsolicited proposed");
    LDP_MSG_TLV_SESS_LDETBIT = boolean("ldp.msg.tlv.sess.ldetbit", "Session Loop Detection").flag("Loop Detection Enabled", "Loop Detection Disabled");
    LDP_MSG_TLV_FT_SESS_FLAG_R = boolean("ldp.msg.tlv.ft_sess.flag_r", "R bit");
    LDP_MSG_TLV_FT_SESS_FLAG_RES = hex("ldp.msg.tlv.ft_sess.flag_res", "Reserved", 4);
    LDP_MSG_TLV_FT_SESS_FLAG_S = boolean("ldp.msg.tlv.ft_sess.flag_s", "S bit");
    LDP_MSG_TLV_FT_SESS_FLAG_A = boolean("ldp.msg.tlv.ft_sess.flag_a", "A bit");
    LDP_MSG_TLV_FT_SESS_FLAG_C = boolean("ldp.msg.tlv.ft_sess.flag_c", "C bit");
    LDP_MSG_TLV_FT_SESS_FLAG_L = boolean("ldp.msg.tlv.ft_sess.flag_l", "L bit");
    LDP_MSG_TLV_FEC_VC_CONTROLWORD = boolean("ldp.msg.tlv.fec.vc.controlword", "C-bit").flag("Control Word Present", "Control Word NOT Present");
    LDP_MSG_TLV_FEC_VC_VCTYPE = hex("ldp.msg.tlv.fec.vc.vctype", "VC Type", 4);
    LDP_MSG_TLV_FEC_PW_CONTROLWORD = boolean("ldp.msg.tlv.fec.pw.controlword", "C-bit").flag("Control Word Present", "Control Word NOT Present");
    LDP_MSG_TLV_FEC_PW_PWTYPE = hex("ldp.msg.tlv.fec.pw.pwtype", "PW Type", 4);
    OSPF_VERSION = uint("ospf.version", "Version");
    OSPF_MSG = uint("ospf.msg", "Message Type").vals(&[(1, "Hello Packet"), (2, "DB Description"), (3, "LS Request"), (4, "LS Update"), (5, "LS Acknowledge")]);
    OSPF_PACKET_LENGTH = uint("ospf.packet_length", "Packet Length");
    OSPF_SRCROUTER = ipv4("ospf.srcrouter", "Source OSPF Router");
    OSPF_AREA_ID = ipv4("ospf.area_id", "Area ID");
    OSPF_CHECKSUM = hex("ospf.checksum", "Checksum", 4);
    OSPF_INSTANCE_ID = uint("ospf.instance_id", "Instance ID").vals_fn(inst2);
    OSPF_AUTH_TYPE = uint("ospf.auth.type", "Auth Type").vals(&[(0, "Null"), (1, "Simple password"), (2, "Cryptographic")]);
    OSPF_AUTH_NONE = bytes("ospf.auth.none", "Auth Data (none)");
    OSPF_AUTH_CRYPT_KEY_ID = uint("ospf.auth.crypt.key_id", "Auth Crypt Key id");
    OSPF_AUTH_CRYPT_DATA_LENGTH = uint("ospf.auth.crypt.data_length", "Auth Crypt Data Length");
    OSPF_AUTH_CRYPT_SEQ_NBR = uint("ospf.auth.crypt.seq_nbr", "Auth Crypt Sequence Number");
    OSPF_AUTH_UNKNOWN = bytes("ospf.auth.unknown", "Auth Unknown");
    OSPF_V3_INSTANCE_ID = uint("ospf.v3.instance_id", "Instance ID").vals_fn(inst3);
    OSPF_RESERVED = bytes("ospf.reserved", "Reserved");
    OSPF_HELLO_NETWORK_MASK = ipv4("ospf.hello.network_mask", "Network Mask");
    OSPF_HELLO_HELLO_INTERVAL = uint("ospf.hello.hello_interval", "Hello Interval [sec]");
    OSPF_HELLO_ROUTER_PRIORITY = uint("ospf.hello.router_priority", "Router Priority");
    OSPF_HELLO_ROUTER_DEAD_INTERVAL = uint("ospf.hello.router_dead_interval", "Router Dead Interval [sec]");
    OSPF_HELLO_DESIGNATED_ROUTER = ipv4("ospf.hello.designated_router", "Designated Router");
    OSPF_HELLO_BACKUP_DESIGNATED_ROUTER = ipv4("ospf.hello.backup_designated_router", "Backup Designated Router");
    OSPF_HELLO_INTERFACE_ID = uint("ospf.hello.interface_id", "Interface ID");
    OSPF_DB_INTERFACE_MTU = uint("ospf.db.interface_mtu", "Interface MTU");
    OSPF_DBD = hex("ospf.dbd", "DB Description", 2);
    OSPF_DB_DD_SEQUENCE = uint("ospf.db.dd_sequence", "DD Sequence");
    OSPF_LSA = uint("ospf.lsa", "LS Type").vals(&LSA2);
    OSPF_LINK_STATE_ID = ipv4("ospf.link_state_id", "Link State ID");
    OSPF_ADVROUTER = ipv4("ospf.advrouter", "Advertising Router");
    OSPF_LS_NUMBER_OF_LSAS = uint("ospf.ls.number_of_lsas", "Number of LSAs");
    OSPF_LLS_CHECKSUM = hex("ospf.lls.checksum", "Checksum", 4);
    OSPF_TLV_TYPE = uint("ospf.tlv_type", "TLV Type");
    OSPF_TLV_LENGTH = uint("ospf.tlv_length", "TLV Length");
    OSPF_LLS_EXT_OPTIONS = hex("ospf.lls.ext.options", "Options", 8);
    OSPF_V2_LLS_SEQUENCE_NUMBER = hex("ospf.v2.lls.sequence_number", "Sequence number", 8);
    OSPF_V2_LLS_AUTH_DATA = bytes("ospf.v2.lls.auth_data", "Auth Data");
    OSPF_V3_LLS_LL_ID = bytes("ospf.v3.lls.ll_id", "Local Interface ID");
    OSPF_AT_AUTH_TYPE = uint("ospf.at.auth_type", "Authentication Type").vals(&[(0, "Reserved"), (1, "HMAC Cryptographic Authentication")]);
    OSPF_AT_AUTH_DATA_LEN = uint("ospf.at.auth_data_len", "Authentication Data Length");
    OSPF_AT_RESERVED = hex("ospf.at.reserved", "Reserved", 4);
    OSPF_AT_SA_ID = hex("ospf.at.sa_id", "Security Association Identifier (SA ID)", 4);
    OSPF_AT_CRYPTO_SEQ_NBR = uint("ospf.at.crypto_seq_nbr", "Cryptographic Sequence Number");
    OSPF_LSID_TE_LSA_RESERVED = uint("ospf.lsid_te_lsa.reserved", "Link State ID TE-LSA Reserved");
    OSPF_LSID_TE_LSA_INSTANCE = uint("ospf.lsid_te_lsa.instance", "Link State ID TE-LSA Instance");
    OSPF_LSID_OPAQUE_ID = uint("ospf.lsid.opaque_id", "Link State ID Opaque ID");
    OSPF_V3_LSA = hex("ospf.v3.lsa", "LS Type", 4);
    OSPF_LSA_SEQNUM = hex("ospf.lsa.seqnum", "Sequence Number", 8);
    OSPF_LSA_CHKSUM = hex("ospf.lsa.chksum", "Checksum", 4);
    OSPF_LSA_LENGTH = uint("ospf.lsa.length", "Length");
    OSPF_V2_ROUTER_LSA_FLAGS = hex("ospf.v2.router.lsa.flags", "Flags", 2);
    OSPF_LSA_ROUTER_LINKID = ipv4("ospf.lsa.router.linkid", "Link ID");
    OSPF_LSA_ROUTER_LINKDATA = ipv4("ospf.lsa.router.linkdata", "Link Data");
    OSPF_LSA_ROUTER_LINKTYPE = uint("ospf.lsa.router.linktype", "Link Type").vals(&[(1, "Point-to-point connection to another router"), (2, "Connection to a transit network"), (3, "Connection to a stub network"), (4, "Virtual link")]);
    OSPF_LSA_ROUTER_NUMMETRICS = uint("ospf.lsa.router.nummetrics", "Number of Metrics");
    OSPF_LSA_ROUTER_METRIC0 = uint("ospf.lsa.router.metric0", "0 Metric");
    OSPF_LSA_NETWORK_NETMASK = ipv4("ospf.lsa.network.netmask", "Netmask");
    OSPF_LSA_ASBR_NETMASK = ipv4("ospf.lsa.asbr.netmask", "Netmask");
    OSPF_METRIC = uint("ospf.metric", "Metric");
    OSPF_LSA_ASEXT_NETMASK = ipv4("ospf.lsa.asext.netmask", "Netmask");
    OSPF_LSA_ASEXT_FWDADDR = ipv4("ospf.lsa.asext.fwdaddr", "Forwarding Address");
    OSPF_LSA_ASEXT_EXTRTTAG = uint("ospf.lsa.asext.extrttag", "External Route Tag");
    OSPF_MPLS_ROUTERID = ipv4("ospf.mpls.routerid", "MPLS/TE Router ID");
    OSPF_MPLS_LINKTYPE = uint("ospf.mpls.linktype", "MPLS/TE Link Type").vals(&[(1, "Point-to-point"), (2, "Multi-access")]);
    OSPF_MPLS_LINKID = ipv4("ospf.mpls.linkid", "MPLS/TE Link ID");
    OSPF_MPLS_LINKCOLOR = hex("ospf.mpls.linkcolor", "MPLS/TE Link Resource Class/Color", 8);
    OSPF_MPLS_LOCAL_ID = uint("ospf.mpls.local_id", "MPLS/TE Local Interface Index");
    OSPF_MPLS_REMOTE_ID = uint("ospf.mpls.remote_id", "MPLS/TE Remote Interface Index");
    OSPF_MPLS_TE_METRIC = uint("ospf.mpls.te_metric", "MPLS/TE Metric");
    OSPF_GRACE_PERIOD = uint("ospf.grace.period", "Grace Period");
    OSPF_GRACE_REASON = uint("ospf.grace.reason", "Restart Reason").vals(&[(0, "Unknown"), (1, "Software Restart"), (2, "Software Reload/Upgrade"), (3, "Switch to Redundant Control Processor")]);
    OSPF_GRACE_IP = ipv4("ospf.grace.ip", "Restart IP");
    OSPF_TLV_TYPE_OPAQUE = uint("ospf.tlv_type.opaque", "TLV Type");
    OSPF_RI_OPTIONS = hex("ospf.ri.options", "RI Options", 2);
    OSPF_V3_PREFIX_OPTIONS = hex("ospf.v3.prefix.options", "PrefixOptions", 2);
    OSPF_V3_ROUTER_LSA_FLAGS = hex("ospf.v3.router.lsa.flags", "Flags", 2);
    OSPF_V3_LSA_TYPE = uint("ospf.v3.lsa.type", "Type").vals(&[(1, "Point-to-point connection to another router"), (2, "Connection to a transit network"), (4, "Virtual link")]);
    OSPF_V3_LSA_INTERFACE_ID = uint("ospf.v3.lsa.interface_id", "Interface ID");
    OSPF_V3_LSA_NEIGHBOR_INTERFACE_ID = uint("ospf.v3.lsa.neighbor_interface_id", "Neighbor Interface ID");
    OSPF_V3_LSA_NEIGHBOR_ROUTER_ID = ipv4("ospf.v3.lsa.neighbor_router_id", "Neighbor Router ID");
    OSPF_PREFIX_LENGTH = uint("ospf.prefix_length", "PrefixLength");
    OSPF_V3_LSA_DESTINATION_ROUTER_ID = ipv4("ospf.v3.lsa.destination_router_id", "Destination Router ID");
    OSPF_V3_AS_EXTERNAL_FLAGS = hex("ospf.v3.as.external.flags", "Flags", 2);
    OSPF_V3_LSA_REFERENCED_LS_TYPE = hex("ospf.v3.lsa.referenced_ls_type", "Referenced LS type", 4);
    OSPF_V3_LSA_FORWARDING_ADDRESS_IPV4 = ipv4("ospf.v3.lsa.forwarding_address.ipv4", "Forwarding Address");
    OSPF_V3_LSA_FORWARDING_ADDRESS_IPV6 = ipv6("ospf.v3.lsa.forwarding_address.ipv6", "Forwarding Address");
    OSPF_V3_LSA_EXTERNAL_ROUTE_TAG = uint("ospf.v3.lsa.external_route_tag", "External Route Tag");
    OSPF_V3_LSA_REFERENCED_LINK_STATE_ID = ipv4("ospf.v3.lsa.referenced_link_state_id", "Referenced Link State ID");
    OSPF_V3_LSA_ROUTER_PRIORITY = uint("ospf.v3.lsa.router_priority", "Router Priority");
    OSPF_V3_LSA_LINK_LOCAL_INTERFACE_ADDRESS_IPV4 = ipv4("ospf.v3.lsa.link_local_interface_address.ipv4", "Link-local Interface Address");
    OSPF_V3_LSA_LINK_LOCAL_INTERFACE_ADDRESS_IPV6 = ipv6("ospf.v3.lsa.link_local_interface_address.ipv6", "Link-local Interface Address");
    OSPF_V3_LSA_REFERENCED_ADVERTISING_ROUTER = ipv4("ospf.v3.lsa.referenced_advertising_router", "Referenced Advertising Router");
    LDP_HDR_VERSION = uint("ldp.hdr.version", "Version");
    LDP_HDR_PDU_LEN = uint("ldp.hdr.pdu_len", "PDU Length");
    LDP_HDR_LDPID_LSR = ipv4("ldp.hdr.ldpid.lsr", "LSR ID");
    LDP_HDR_LDPID_LSID = uint("ldp.hdr.ldpid.lsid", "Label Space ID");
    LDP_MSG_LEN = uint("ldp.msg.len", "Message Length");
    LDP_MSG_ID = hex("ldp.msg.id", "Message ID", 8);
    LDP_MSG_VENDOR_ID = hex("ldp.msg.vendor.id", "Vendor ID", 8);
    LDP_MSG_EXPERIMENT_ID = hex("ldp.msg.experiment.id", "Experiment ID", 8);
    LDP_MSG_TLV_LEN = uint("ldp.msg.tlv.len", "TLV Length");
    LDP_MSG_TLV_HC_VALUE = uint("ldp.msg.tlv.hc.value", "Hop Count Value");
    LDP_MSG_TLV_ATM_LABEL_VCI = uint("ldp.msg.tlv.atm.label.vci", "VCI");
    LDP_MSG_TLV_FT_PROTECT_SEQUENCE_NUM = hex("ldp.msg.tlv.ft_protect.sequence_num", "FT Sequence Number", 8);
    LDP_MSG_TLV_STATUS_MSG_ID = hex("ldp.msg.tlv.status.msg.id", "Message ID", 8);
    LDP_MSG_TLV_STATUS_MSG_TYPE = hex("ldp.msg.tlv.status.msg.type", "Message Type", 4);
    LDP_MSG_TLV_EXTSTATUS_DATA = hex("ldp.msg.tlv.extstatus.data", "Extended Status Data", 8);
    LDP_MSG_TLV_HELLO_HOLD = uint("ldp.msg.tlv.hello.hold", "Hold Time");
    LDP_MSG_TLV_IPV4_TADDR = ipv4("ldp.msg.tlv.ipv4.taddr", "IPv4 Transport Address");
    LDP_MSG_TLV_HELLO_CNF_SEQNO = uint("ldp.msg.tlv.hello.cnf_seqno", "Configuration Sequence Number");
    LDP_MSG_TLV_IPV6_TADDR = ipv6("ldp.msg.tlv.ipv6.taddr", "IPv6 Transport Address");
    LDP_MSG_TLV_SESS_VER = uint("ldp.msg.tlv.sess.ver", "Session Protocol Version");
    LDP_MSG_TLV_SESS_KA = uint("ldp.msg.tlv.sess.ka", "Session KeepAlive Time");
    LDP_MSG_TLV_SESS_PVLIM = uint("ldp.msg.tlv.sess.pvlim", "Session Path Vector Limit");
    LDP_MSG_TLV_SESS_MXPDU = uint("ldp.msg.tlv.sess.mxpdu", "Session Max PDU Length");
    LDP_MSG_TLV_SESS_RXLSR = ipv4("ldp.msg.tlv.sess.rxlsr", "Session Receiver LSR Identifier");
    LDP_MSG_TLV_SESS_RXLS = uint("ldp.msg.tlv.sess.rxls", "Session Receiver Label Space Identifier");
    LDP_MSG_TLV_FT_SESS_FLAGS = hex("ldp.msg.tlv.ft_sess.flags", "Flags", 4);
    LDP_MSG_TLV_FT_SESS_RES = hex("ldp.msg.tlv.ft_sess.res", "Reserved", 4);
    LDP_MSG_TLV_FT_SESS_RECONN_TO = uint("ldp.msg.tlv.ft_sess.reconn_to", "Reconnect Timeout");
    LDP_MSG_TLV_FT_SESS_RECOVERY_TIME = uint("ldp.msg.tlv.ft_sess.recovery_time", "Recovery Time");
    LDP_MSG_TLV_LBL_REQ_MSG_ID = hex("ldp.msg.tlv.lbl_req_msg_id", "Label Request Message ID", 8);
    LDP_MSG_TLV_PWSTATUS_CODE = hex("ldp.msg.tlv.pwstatus.code", "PW Status", 8);
    LDP_MSG_TLV_PWGROUPING_VALUE = uint("ldp.msg.tlv.pwgrouping.value", "Value");
    LDP_MSG_TLV_FEC_TYPE = uint("ldp.msg.tlv.fec.type", "FEC Element Type").vals(&[(1, "Wildcard FEC"), (2, "Prefix FEC"), (3, "Host Address FEC"), (0x80, "Virtual Circuit FEC"), (0x81, "Generalized PWid FEC")]);
    LDP_MSG_TLV_FEC_AF = uint("ldp.msg.tlv.fec.af", "FEC Element Address Type").vals(&[(1, "IPv4"), (2, "IPv6")]);
    LDP_MSG_TLV_FEC_LEN = uint("ldp.msg.tlv.fec.len", "FEC Element Length");
    LDP_MSG_TLV_FEC_VC_INFOLENGTH = uint("ldp.msg.tlv.fec.vc.infolength", "VC Info Length");
    LDP_MSG_TLV_FEC_VC_GROUPID = uint("ldp.msg.tlv.fec.vc.groupid", "Group ID");
    LDP_MSG_TLV_FEC_VC_VCID = uint("ldp.msg.tlv.fec.vc.vcid", "VC ID");
    LDP_MSG_TLV_FEC_VC_INTPARAM_ID = hex("ldp.msg.tlv.fec.vc.intparam.id", "ID", 2);
    LDP_MSG_TLV_FEC_VC_INTPARAM_LENGTH = uint("ldp.msg.tlv.fec.vc.intparam.length", "Length");
    LDP_MSG_TLV_FEC_VC_INTPARAM_MTU = uint("ldp.msg.tlv.fec.vc.intparam.mtu", "MTU");
    LDP_MSG_TLV_FEC_VC_INTPARAM_MAXATM = uint("ldp.msg.tlv.fec.vc.intparam.maxatm", "Number of Cells");
    LDP_MSG_TLV_FEC_VC_INTPARAM_VLANID = uint("ldp.msg.tlv.fec.vc.intparam.vlanid", "VLAN Id");
    LDP_MSG_TLV_FEC_PW_INFOLENGTH = uint("ldp.msg.tlv.fec.pw.infolength", "PW Info Length");
    LDP_MSG_TLV_FEC_GEN_AGI_TYPE = uint("ldp.msg.tlv.fec.gen.agi.type", "AGI Type");
    LDP_MSG_TLV_FEC_GEN_AGI_LENGTH = uint("ldp.msg.tlv.fec.gen.agi.length", "AGI Length");
    LDP_MSG_TLV_FEC_GEN_AGI_VALUE = bytes("ldp.msg.tlv.fec.gen.agi.value", "AGI Value");
    LDP_MSG_TLV_FEC_GEN_SAII_TYPE = uint("ldp.msg.tlv.fec.gen.saii.type", "SAII Type");
    LDP_MSG_TLV_FEC_GEN_SAII_LENGTH = uint("ldp.msg.tlv.fec.gen.saii.length", "SAII Length");
    LDP_MSG_TLV_FEC_GEN_SAII_VALUE = bytes("ldp.msg.tlv.fec.gen.saii.value", "SAII Value");
    LDP_MSG_TLV_FEC_GEN_TAII_TYPE = uint("ldp.msg.tlv.fec.gen.taii.type", "TAII Type");
    LDP_MSG_TLV_FEC_GEN_TAII_LENGTH = uint("ldp.msg.tlv.fec.gen.taii.length", "TAII length");
    LDP_MSG_TLV_FEC_GEN_TAII_VALUE = bytes("ldp.msg.tlv.fec.gen.taii.value", "TAII Value");
    OSPF = proto("ospf", "Open Shortest Path First", "OSPF");
    LDP = proto("ldp", "Label Distribution Protocol", "LDP");
    OSPF_HEADER = none("ospf.header", "OSPF Header");
    OSPF_MSG_HELLO = boolean("ospf.msg.hello", "Hello");
    OSPF_MSG_DBDESC = boolean("ospf.msg.dbdesc", "Database Description");
    OSPF_MSG_LSREQ = boolean("ospf.msg.lsreq", "Link State Adv Request");
    OSPF_MSG_LSUPDATE = boolean("ospf.msg.lsupdate", "Link State Adv Update");
    OSPF_MSG_LSACK = boolean("ospf.msg.lsack", "Link State Adv Acknowledgement");
    OSPF_AUTH_SIMPLE = string("ospf.auth.simple", "Auth Data (Simple)");
    OSPF_AUTH_CRYPT_DATA = bytes("ospf.auth.crypt.data", "Auth Crypt Data");
    OSPF_HELLO = none("ospf.hello", "OSPF Hello Packet");
    OSPF_HELLO_ACTIVE_NEIGHBOR = ipv4("ospf.hello.active_neighbor", "Active Neighbor");
    OSPF_LLS_DATA_LENGTH = uint("ospf.lls.data_length", "LLS Data Length");
    OSPF_AT = none("ospf.at", "OSPF Authentication Trailer");
    OSPF_AT_AUTH_DATA = bytes("ospf.at.auth_data", "Authentication Data");
    OSPF_V2_OPTIONS = hex("ospf.v2.options", "Options", 2);
    OSPF_V3_OPTIONS = hex("ospf.v3.options", "Options", 6);
    OSPF_LSID_OPAQUE_TYPE = uint("ospf.lsid_opaque_type", "Link State ID Opaque Type").vals(&[(1, "Traffic Engineering LSA"), (2, "Sycamore Optical Topology Descriptions"), (3, "grace-LSA"), (4, "Router Information (RI)"), (5, "L1VPN LSA"), (6, "Inter-AS-TE-v2 LSA"), (7, "OSPFv2 Extended Prefix Opaque LSA"), (8, "OSPFv2 Extended Link Opaque LSA")]);
    OSPF_LSA_ID = ipv4("ospf.lsa.id", "Link State ID");
    OSPF_LSA_AGE = uint("ospf.lsa.age", "LS Age (seconds)");
    OSPF_LSA_ROUTER = boolean("ospf.lsa.router", "Router LSA");
    OSPF_LSA_NETWORK = boolean("ospf.lsa.network", "Network LSA");
    OSPF_LSA_SUMMARY = boolean("ospf.lsa.summary", "Summary LSA (IP Network)");
    OSPF_LSA_ASBR = boolean("ospf.lsa.asbr", "Summary LSA (ASBR)");
    OSPF_LSA_ASEXT = boolean("ospf.lsa.asext", "AS-External LSA (ASBR)");
    OSPF_LSA_MEMBER = boolean("ospf.lsa.member", "Group Membership LSA");
    OSPF_LSA_NSSA = boolean("ospf.lsa.nssa", "NSSA AS-External LSA");
    OSPF_LSA_ATTR = boolean("ospf.lsa.attr", "External Attributes LSA");
    OSPF_LSA_OPAQUE = boolean("ospf.lsa.opaque", "Opaque LSA");
    OSPF_LSA_NUMBER_OF_LINKS = uint("ospf.lsa.number_of_links", "Number of Links");
    OSPF_LSA_NETWORK_ATTCHRTR = ipv4("ospf.lsa.network.attchrtr", "Attached Router");
    OSPF_LSA_MPLS = boolean("ospf.lsa.mpls", "MPLS Traffic Engineering LSA");
    OSPF_MPLS_LOCAL_ADDR = ipv4("ospf.mpls.local_addr", "MPLS/TE Local Interface Address");
    OSPF_MPLS_REMOTE_ADDR = ipv4("ospf.mpls.remote_addr", "MPLS/TE Remote Interface Address");
    OSPF_GRACE = none("ospf.grace", "Grace TLV");
    OSPF_PAD_BYTES = bytes("ospf.pad_bytes", "Pad Bytes");
    OSPF_DYNHOSTNAME = string("ospf.dynhostname", "Dynamic Hostname");
    OSPF_LSA_SA = uint("ospf.lsa_sa", "SR-Algorithm").vals(&[(0, "Shortest Path First"), (1, "Strict Shortest Path First")]);
    OSPF_V3_ADDRESS_PREFIX_IPV4 = ipv4("ospf.v3.address_prefix.ipv4", "Address Prefix");
    OSPF_V3_ADDRESS_PREFIX_IPV6 = ipv6("ospf.v3.address_prefix.ipv6", "Address Prefix");
    OSPF_V3_LSA_ATTACHED_ROUTER = ipv4("ospf.v3.lsa.attached_router", "Attached Router");
    OSPF_V3_LSA_NUM_PREFIXES = uint("ospf.v3.lsa.num_prefixes", "# prefixes");
    LDP_DATA = bytes("ldp.data", "Data");
    LDP_MSG_TLV_ADDRL_ADDR_FAMILY = uint("ldp.msg.tlv.addrl.addr_family", "Address Family").vals(&[(1, "IPv4"), (2, "IPv6")]);
    LDP_MSG_TLV_ADDRL_ADDR = string("ldp.msg.tlv.addrl.addr", "Address");
    LDP_MSG_TLV_PV_LSRID = ipv4("ldp.msg.tlv.pv.lsrid", "LSR Id");
    LDP_MSG_TLV_GENERIC_LABEL = uint("ldp.msg.tlv.generic.label", "Generic Label").disp(Disp::DecHex(8));
    LDP_MSG_TLV_MAC = mac("ldp.msg.tlv.mac", "MAC address");
    LDP_MSG_TLV_VALUE = bytes("ldp.msg.tlv.value", "TLV Value");
    LDP_MSG_TLV_FEC_PFVAL = string("ldp.msg.tlv.fec.pfval", "FEC Element Prefix Value");
    LDP_MSG_TLV_FEC_HOVAL = string("ldp.msg.tlv.fec.hoval", "FEC Element Host Address Value");
    LDP_MSG_TLV_FEC_VC_INTPARAM_DESC = string("ldp.msg.tlv.fec.vc.intparam.desc", "Description");
}
static LSA2: [(u64, &str); 11] = [(1, "Router-LSA"), (2, "Network-LSA"), (3, "Summary-LSA (IP network)"), (4, "Summary-LSA (ASBR)"), (5, "AS-External-LSA (ASBR)"), (6, "Group Membership LSA"), (7, "NSSA AS-External-LSA"), (8, "External Attributes LSA"), (9, "Opaque LSA, Link-local scope"), (10, "Opaque LSA, Area-local scope"), (11, "Opaque LSA, AS-local scope")];
static LSA3: [(u64, &str); 19] = [(1, "Router-LSA"), (2, "Network-LSA"), (3, "Inter-Area-Prefix-LSA"), (4, "Inter-Area-Router-LSA"), (5, "AS-External-LSA"), (6, "Group-Membership-LSA"), (7, "NSSA-LSA"), (8, "Link-LSA"), (9, "Intra-Area-Prefix-LSA"), (11, "GRACE-LSA"), (12, "Router Information Opaque-LSA"), (16, "OSPFv3 Dynamic Flooding LSA"), (33, "E-Router-LSA"), (34, "E-Network-LSA"), (35, "E-Inter-Area-Prefix-LSA"), (37, "E-AS-External-LSA"), (39, "E-NSSA-LSA"), (40, "E-Link-LSA"), (41, "E-Intra-Area-Prefix-LSA")];
static LDPM: [(u64, &str); 20] = [(1, "Notification Message"), (0x100, "Hello Message"), (0x200, "Initialization Message"), (0x201, "Keep Alive Message"), (0x202, "Capability Message"), (0x300, "Address Message"), (0x301, "Address Withdrawal Message"), (0x400, "Label Mapping Message"), (0x401, "Label Request Message"), (0x402, "Label Withdrawal Message"), (0x403, "Label Release Message"), (0x404, "Label Abort Request Message"), (0x500, "Call Setup Message"), (0x501, "Call Release Message"), (0x700, "RG Connect Message"), (0x701, "RG Disconnect Message"), (0x702, "RG Notification Message"), (0x703, "RG Application Data Message"), (0x3e00, "Vendor-Private Message"), (0x3f00, "Experimental Message")];
fn inst2(v: u64) -> Option<&'static str> { Some(match v { 0 => "Base IPv4 Unicast Instance", 1 => "Base IPv4 Multicast Instance", 2 => "Base IPv4 In-band Management Instance", 3..=127 => "Local Policy", _ => return None }) }
fn inst3(v: u64) -> Option<&'static str> { Some(match v { 0 => "Base IPv6 Unicast AF", 1..=31 => "IPv6 Unicast AFs (local policy)", 32 => "Base IPv6 Multicast", 33..=63 => "IPv6 Multicast AFs (local policy)", 64 => "Base IPv4 Unicast AF", 65..=95 => "IPv4 Unicast AFs (local policy)", 96 => "Base IPv4 Multicast", 97..=127 => "IPv4 Multicast AFs (local policy)", _ => return None }) }

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&OSPF, ospf).on(&[On(Ip, 89)]),
    Dissector::new(&LDP, ldp).on(&[On(Udp, 646), On(Tcp, 646)]).heur(is_ldp).frame(|d| if d.len() < 4 { Frame::Need(4) } else if !is_ldp(d) { Frame::Reject } else { Frame::Pdu(4 + u16::from_be_bytes([d[2], d[3]]) as usize) }),
] };

fn hid<'a>(cx: &mut Cx<'a>, f: &'static Field) { let n = cx.gen(f, Value::B(true)); cx.hide(n); }
fn ospf<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (v, t, l) = (b.u8(0)?, b.u8(1)? as u64, b.be16(2)? as usize);
    cx.layer(&OSPF, b, b.len());
    match OSPF_MSG.lookup(t) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown ({t})") }
    let h = if v == 2 { 24 } else { 16 };
    cx.add(&OSPF_HEADER, b, 0, h, Value::None); cx.open();
    seq(cx, b, 0, &[(&OSPF_VERSION, 1), (&OSPF_MSG, 1)])?; if let Some(f) = [&OSPF_MSG_HELLO, &OSPF_MSG_DBDESC, &OSPF_MSG_LSREQ, &OSPF_MSG_LSUPDATE, &OSPF_MSG_LSACK].get((t as usize).wrapping_sub(1)) { hid(cx, f); }
    seq(cx, b, 2, &[(&OSPF_PACKET_LENGTH, 2), (&OSPF_SRCROUTER, 4), (&OSPF_AREA_ID, 4), (&OSPF_CHECKSUM, 2)])?;
    let p = b.sub(0, l); let mut end = l;
    let ck = |cx: &mut Cx<'a>, ok| { let n = cx.nodes.len().wrapping_sub(1); append!(cx, n, "{}", if ok { " [correct]" } else { " [incorrect]" }); };
    if v == 2 {
        ck(cx, p.len() >= 24 && super::ip::checksum(&[&p.d[..16], &p.d[24..]]) == 0);
        let a = b.u8(15)?; seq(cx, b, 14, &[(&OSPF_INSTANCE_ID, 1), (&OSPF_AUTH_TYPE, 1)])?;
        match a { 0 => { seq(cx, b, 16, &[(&OSPF_AUTH_NONE, 8)])?; } 1 => { cx.str(&OSPF_AUTH_SIMPLE, b, 16, 8)?; } 2 => { let n = b.u8(19)? as usize; seq(cx, b, 18, &[(&OSPF_AUTH_CRYPT_KEY_ID, 1), (&OSPF_AUTH_CRYPT_DATA_LENGTH, 1), (&OSPF_AUTH_CRYPT_SEQ_NBR, 4)])?; if n > 0 { cx.bytes(&OSPF_AUTH_CRYPT_DATA, b, l, n)?; } end += n; } _ => { seq(cx, b, 16, &[(&OSPF_AUTH_UNKNOWN, 8)])?; } }
    } else if v == 3 { let k = pseudo_ok(cx, 89, p); ck(cx, k); seq(cx, b, 14, &[(&OSPF_V3_INSTANCE_ID, 1), (&OSPF_RESERVED, 1)])?; } else { cx.close(); return Ok(()); }
    cx.close();
    // Address family instances 64-127 carry IPv4 prefixes.
    let v4af = v == 3 && (64..128).contains(&b.u8(14)?);
    let mut o = h; let (mut lls, mut at) = (false, false);
    match t {
        1 => {
            cx.add(&OSPF_HELLO, p, o, l.saturating_sub(h), Value::None); cx.open();
            if v == 2 {
                seq(cx, p, o, &[(&OSPF_HELLO_NETWORK_MASK, 4), (&OSPF_HELLO_HELLO_INTERVAL, 2)])?; lls = opts2(cx, p, o + 6, false)?; seq(cx, p, o + 7, &[(&OSPF_HELLO_ROUTER_PRIORITY, 1), (&OSPF_HELLO_ROUTER_DEAD_INTERVAL, 4), (&OSPF_HELLO_DESIGNATED_ROUTER, 4), (&OSPF_HELLO_BACKUP_DESIGNATED_ROUTER, 4)])?;
            } else { seq(cx, p, o, &[(&OSPF_HELLO_INTERFACE_ID, 4), (&OSPF_HELLO_ROUTER_PRIORITY, 1)])?; (lls, at) = opts3(cx, p, o + 5)?; seq(cx, p, o + 8, &[(&OSPF_HELLO_HELLO_INTERVAL, 2), (&OSPF_HELLO_ROUTER_DEAD_INTERVAL, 2), (&OSPF_HELLO_DESIGNATED_ROUTER, 4), (&OSPF_HELLO_BACKUP_DESIGNATED_ROUTER, 4)])?; }
            o += 20; while o < p.len() { cx.ip4(&OSPF_HELLO_ACTIVE_NEIGHBOR, p, o)?; o += 4; } cx.close();
        }
        2 => {
            text!(cx, p, o, if v == 2 { 8 } else { 12 }, "OSPF DB Description"); cx.open();
            if v == 2 { seq(cx, p, o, &[(&OSPF_DB_INTERFACE_MTU, 2)])?; lls = opts2(cx, p, o + 2, false)?; o += 3; } else { seq(cx, p, o, &[(&OSPF_RESERVED, 1)])?; (lls, at) = opts3(cx, p, o + 1)?; seq(cx, p, o + 4, &[(&OSPF_DB_INTERFACE_MTU, 2), (&OSPF_RESERVED, 1)])?; o += 7; }
            seq(cx, p, o, &[(&OSPF_DBD, 1)])?; cx.open(); cx.flags(p, o, 1, &[(&OSPF_DBD_R, 0x8), (&OSPF_DBD_I, 0x4), (&OSPF_DBD_M, 0x2), (&OSPF_DBD_MS, 0x1)])?; cx.close(); o = seq(cx, p, o + 1, &[(&OSPF_DB_DD_SEQUENCE, 4)])?; cx.close();
            while o < p.len() { o = lsa(cx, p, o, v, false, v4af)?; }
        }
        3 => while o < p.len() {
            text!(cx, p, o, 12, "Link State Request"); cx.open(); let ty = p.be32(o)?;
            if v == 2 { seq(cx, p, o, &[(&OSPF_LSA, 4)])?; if (9..=11).contains(&ty) { lsid2(cx, p, o + 4, ty as u8)?; } else { seq(cx, p, o + 4, &[(&OSPF_LINK_STATE_ID, 4)])?; } } else { seq(cx, p, o, &[(&OSPF_RESERVED, 2)])?; lsty3(cx, p, o + 2)?; seq(cx, p, o + 4, &[(&OSPF_LINK_STATE_ID, 4)])?; }
            seq(cx, p, o + 8, &[(&OSPF_ADVROUTER, 4)])?; cx.close(); o += 12;
        },
        4 => { let k = p.be32(o)?; text!(cx, p, o, l.saturating_sub(o), "LS Update Packet"); cx.open(); o = seq(cx, p, o, &[(&OSPF_LS_NUMBER_OF_LSAS, 4)])?; for _ in 0..k { if o >= p.len() { break; } o = lsa(cx, p, o, v, true, v4af)?; } cx.close(); }
        5 => while o < p.len() { o = lsa(cx, p, o, v, false, v4af)?; },
        _ => { if p.len() > o { cx.data(p.at(o)); } }
    }
    let mut o = end;
    if lls && o + 4 <= b.len() {
        let n = b.be16(o + 2)? as usize * 4; text!(cx, b, o, n, "OSPF LLS Data Block"); cx.open(); seq(cx, b, o, &[(&OSPF_LLS_CHECKSUM, 2)])?; cx.add(&OSPF_LLS_DATA_LENGTH, b, o + 2, 2, Value::U(n as u64));
        let mut q = o + 4;
        while q < o + n {
            let (t, l) = (b.be16(q)?, b.be16(q + 2)? as usize); text!(cx, b, q, 4 + l, "{}", match (t, v) { (1, 2) => "Extended options TLV", (1, _) => "Extended Options TLV", (2, 2) => "Crypto Authentication TLV", (18, _) => "Local Interface ID", _ => "LLS TLV" }); cx.open(); seq(cx, b, q, &[(&OSPF_TLV_TYPE, 2), (&OSPF_TLV_LENGTH, 2)])?;
            match (t, v) { (1, 2) => { seq(cx, b, q + 4, &[(&OSPF_LLS_EXT_OPTIONS, 4)])?; cx.open(); cx.flags(b, q + 4, 4, &[(&OSPF_LLS_EXT_OPTIONS_RS, 0x2), (&OSPF_LLS_EXT_OPTIONS_LR, 0x1)])?; cx.close(); } (2, 2) => { seq(cx, b, q + 4, &[(&OSPF_V2_LLS_SEQUENCE_NUMBER, 4), (&OSPF_V2_LLS_AUTH_DATA, l.saturating_sub(4))])?; } (18, _) => { seq(cx, b, q + 4, &[(&OSPF_V3_LLS_LL_ID, 4)])?; } _ => {} }
            cx.close(); q += 4 + l.div_ceil(4) * 4;
        }
        cx.close(); o += n;
    }
    if at && o + 16 <= b.len() { let n = b.be16(o + 2)? as usize; cx.add(&OSPF_AT, b, o, n, Value::None); cx.open(); let e = seq(cx, b, o, &[(&OSPF_AT_AUTH_TYPE, 2), (&OSPF_AT_AUTH_DATA_LEN, 2), (&OSPF_AT_RESERVED, 2), (&OSPF_AT_SA_ID, 2), (&OSPF_AT_CRYPTO_SEQ_NBR, 8)])?; if n > 16 { cx.bytes(&OSPF_AT_AUTH_DATA, b, e, n - 16)?; } cx.close(); }
    Ok(())
}
fn opts2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, nssa: bool) -> R<bool> {
    let v = cx.be(&OSPF_V2_OPTIONS, b, o, 1)?; cx.open(); cx.flags(b, o, 1, &[(&OSPF_V2_OPTIONS_DN, 0x80), (&OSPF_V2_OPTIONS_O, 0x40), (&OSPF_V2_OPTIONS_DC, 0x20), (&OSPF_V2_OPTIONS_L, 0x10)])?;
    if nssa { cx.flags(b, o, 1, &[(&OSPF_V2_OPTIONS_P, 0x8)])?; } else { cx.flags(b, o, 1, &[(&OSPF_V2_OPTIONS_N, 0x8)])?; } cx.flags(b, o, 1, &[(&OSPF_V2_OPTIONS_MC, 0x4), (&OSPF_V2_OPTIONS_E, 0x2), (&OSPF_V2_OPTIONS_MT, 0x1)])?; cx.close(); Ok(v & 0x10 != 0)
}
fn opts3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(bool, bool)> {
    let v = cx.be(&OSPF_V3_OPTIONS, b, o, 3)?; cx.open(); cx.flags(b, o, 3, &[(&OSPF_V3_OPTIONS_AT, 0x400), (&OSPF_V3_OPTIONS_L, 0x200), (&OSPF_V3_OPTIONS_AF, 0x100), (&OSPF_V3_OPTIONS_DC, 0x20), (&OSPF_V3_OPTIONS_R, 0x10), (&OSPF_V3_OPTIONS_N, 0x8), (&OSPF_V3_OPTIONS_MC, 0x4), (&OSPF_V3_OPTIONS_E, 0x2), (&OSPF_V3_OPTIONS_V6, 0x1)])?; cx.close(); Ok((v & 0x200 != 0, v & 0x400 != 0))
}
fn lsid2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, ty: u8) -> R {
    if (9..=11).contains(&ty) { if cx.be(&OSPF_LSID_OPAQUE_TYPE, b, o, 1)? == 1 { seq(cx, b, o + 1, &[(&OSPF_LSID_TE_LSA_RESERVED, 1), (&OSPF_LSID_TE_LSA_INSTANCE, 2)])?; } else { seq(cx, b, o + 1, &[(&OSPF_LSID_OPAQUE_ID, 3)])?; } } else { cx.ip4(&OSPF_LSA_ID, b, o)?; }
    Ok(())
}
fn lsty3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { seq(cx, b, o, &[(&OSPF_V3_LSA, 2)])?; cx.open(); cx.flags(b, o, 2, &[(&OSPF_V3_LSA_U, 0x8000), (&OSPF_V3_LSA_S12, 0x6000), (&OSPF_V3_LSA_FC, 0x1fff)])?; cx.close(); Ok(()) }
fn lsa<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, v: u8, body: bool, v4af: bool) -> R<usize> {
    let l = b.be16(o + 18)? as usize; let ty = if v == 2 { b.u8(o + 3)? as u16 } else { b.be16(o + 2)? & 0x1fff };
    text!(cx, b, o, if body { l } else { 20 }, "LSA-type {ty} ({}), len {l}", if v == 2 { name(&OSPF_LSA, ty as u64) } else { name(&OSPF_V3_LSA_FC, ty as u64) }); cx.open();
    cx.bits(&OSPF_LSA_AGE, b, o, 2, 0x7fff)?;
    if v == 2 {
        cx.flags(b, o, 2, &[(&OSPF_LSA_DONOTAGE, 0x8000)])?; opts2(cx, b, o + 2, ty == 7)?; seq(cx, b, o + 3, &[(&OSPF_LSA, 1)])?;
        if let Some(f) = [&OSPF_LSA_ROUTER, &OSPF_LSA_NETWORK, &OSPF_LSA_SUMMARY, &OSPF_LSA_ASBR, &OSPF_LSA_ASEXT, &OSPF_LSA_MEMBER, &OSPF_LSA_NSSA, &OSPF_LSA_ATTR, &OSPF_LSA_OPAQUE, &OSPF_LSA_OPAQUE, &OSPF_LSA_OPAQUE].get((ty as usize).wrapping_sub(1)) { hid(cx, f); }
        lsid2(cx, b, o + 4, ty as u8)?;
    } else { cx.flags(b, o, 2, &[(&OSPF_V3_LSA_DO_NOT_AGE, 0x8000)])?; lsty3(cx, b, o + 2)?; seq(cx, b, o + 4, &[(&OSPF_LINK_STATE_ID, 4)])?; }
    seq(cx, b, o + 8, &[(&OSPF_ADVROUTER, 4), (&OSPF_LSA_SEQNUM, 4), (&OSPF_LSA_CHKSUM, 2), (&OSPF_LSA_LENGTH, 2)])?;
    if !body { cx.close(); return Ok(o + 20); }
    if l < 20 { cx.close(); return Err(Short); }
    let e = b.sub(o + 20, l - 20); b.bytes(o, l)?;
    let r = if v == 2 { body2(cx, e, ty, b.u8(o + 4)?) } else { body3(cx, e, ty, v4af) }; cx.close(); r?;
    Ok(o + l)
}
fn body2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ty: u16, op: u8) -> R {
    match ty {
        1 => {
            seq(cx, b, 0, &[(&OSPF_V2_ROUTER_LSA_FLAGS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&OSPF_V2_ROUTER_LSA_FLAGS_H, 0x80), (&OSPF_V2_ROUTER_LSA_FLAGS_S, 0x20), (&OSPF_V2_ROUTER_LSA_FLAGS_N, 0x10), (&OSPF_V2_ROUTER_LSA_FLAGS_W, 0x8), (&OSPF_V2_ROUTER_LSA_FLAGS_V, 0x4), (&OSPF_V2_ROUTER_LSA_FLAGS_E, 0x2), (&OSPF_V2_ROUTER_LSA_FLAGS_B, 0x1)])?; cx.close();
            let k = cx.be(&OSPF_LSA_NUMBER_OF_LINKS, b, 2, 2)?; let mut o = 4;
            for _ in 0..k {
                let (t, m) = (b.u8(o + 8)?, b.u8(o + 9)? as usize);
                text!(cx, b, o, 12 + 4 * m, "Type: {:<8} ID: {:<15} Data: {:<15} Metric: {}", match t { 1 => "PTP", 2 => "Transit", 3 => "Stub", 4 => "Virtual", _ => "Unknown" }, v4(b.arr(o)?), v4(b.arr(o + 4)?), b.be16(o + 10)?); cx.open();
                o = seq(cx, b, o, &[(&OSPF_LSA_ROUTER_LINKID, 4), (&OSPF_LSA_ROUTER_LINKDATA, 4), (&OSPF_LSA_ROUTER_LINKTYPE, 1), (&OSPF_LSA_ROUTER_NUMMETRICS, 1), (&OSPF_LSA_ROUTER_METRIC0, 2)])?;
                for _ in 0..m { text!(cx, b, o, 4, "TOS: {}, Metric: {}", b.u8(o)?, b.be16(o + 2)?); o += 4; } cx.close();
            }
        }
        2 => { seq(cx, b, 0, &[(&OSPF_LSA_NETWORK_NETMASK, 4)])?; for o in (4..b.len()).step_by(4) { cx.ip4(&OSPF_LSA_NETWORK_ATTCHRTR, b, o)?; } }
        3 | 4 => { seq(cx, b, 0, &[(&OSPF_LSA_ASBR_NETMASK, 4)])?; for o in (4..b.len()).step_by(4) { seq(cx, b, o, &[(&OSPF_LSA_TOS, 1), (&OSPF_METRIC, 3)])?; } }
        5 | 7 => { seq(cx, b, 0, &[(&OSPF_LSA_ASEXT_NETMASK, 4)])?; for o in (4..b.len()).step_by(12) { cx.flags(b, o, 1, &[(&OSPF_LSA_ASEXT_TYPE, 0x80), (&OSPF_LSA_TOS, 0x7f)])?; seq(cx, b, o + 1, &[(&OSPF_METRIC, 3), (&OSPF_LSA_ASEXT_FWDADDR, 4), (&OSPF_LSA_ASEXT_EXTRTTAG, 4)])?; } }
        9..=11 if op == 1 => te(cx, b)?,
        9..=11 if op == 3 => grace(cx, b)?,
        9..=11 if op == 4 => ri(cx, b)?,
        _ => {}
    }
    Ok(())
}
fn te<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    text!(cx, b, 0, b.len(), "MPLS Traffic Engineering LSA"); cx.open(); let n = cx.gen(&OSPF_LSA_MPLS, Value::B(true)); cx.hide(n);
    let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); let e = b.sub(o + 4, l);
        text!(cx, b, o, 4 + l, "{}", match t { 1 => "Router Address", 2 => "Link Information", _ => "Unknown" }); cx.open(); seq(cx, b, o, &[(&OSPF_TLV_TYPE, 2), (&OSPF_TLV_LENGTH, 2)])?;
        if t == 1 { seq(cx, e, 0, &[(&OSPF_MPLS_ROUTERID, 4)])?; }
        if t == 2 {
            let mut q = 0;
            while q < e.len() {
                let (st, sl) = (e.be16(q)?, e.be16(q + 2)? as usize); let s = e.sub(q + 4, sl); text!(cx, e, q, 4 + sl, "Sub-TLV {st}"); cx.open(); seq(cx, e, q, &[(&OSPF_TLV_TYPE, 2), (&OSPF_TLV_LENGTH, 2)])?;
                match st { 1 => { seq(cx, s, 0, &[(&OSPF_MPLS_LINKTYPE, 1)])?; } 2 => { seq(cx, s, 0, &[(&OSPF_MPLS_LINKID, 4)])?; } 3 => for i in (0..sl).step_by(4) { cx.ip4(&OSPF_MPLS_LOCAL_ADDR, s, i)?; }, 4 => for i in (0..sl).step_by(4) { cx.ip4(&OSPF_MPLS_REMOTE_ADDR, s, i)?; }, 9 => { seq(cx, s, 0, &[(&OSPF_MPLS_LINKCOLOR, 4)])?; } 11 => { seq(cx, s, 0, &[(&OSPF_MPLS_LOCAL_ID, 4), (&OSPF_MPLS_REMOTE_ID, 4)])?; } 5 => { seq(cx, s, 0, &[(&OSPF_MPLS_TE_METRIC, 4)])?; } _ => {} }
                cx.close(); q += 4 + sl.div_ceil(4) * 4;
            }
        }
        cx.close(); o += 4 + l.div_ceil(4) * 4;
    }
    cx.close(); Ok(())
}
fn grace<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); cx.add(&OSPF_GRACE, b, o, 4 + l, Value::None); cx.open(); seq(cx, b, o, &[(&OSPF_TLV_TYPE, 2), (&OSPF_TLV_LENGTH, 2)])?;
        match t { 1 => { seq(cx, b, o + 4, &[(&OSPF_GRACE_PERIOD, 4)])?; } 2 => { seq(cx, b, o + 4, &[(&OSPF_GRACE_REASON, 1)])?; } 3 => { seq(cx, b, o + 4, &[(&OSPF_GRACE_IP, 4)])?; } _ => {} }
        let p = l.div_ceil(4) * 4; if p > l { cx.bytes(&OSPF_PAD_BYTES, b, o + 4 + l, p - l)?; } cx.close(); o += 4 + p;
    }
    Ok(())
}
fn ri<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    text!(cx, b, 0, b.len(), "Opaque Router Information LSA"); cx.open(); let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); let e = b.sub(o + 4, l);
        text!(cx, b, o, 4 + l, "{}", match t { 1 => "Router Informational Capabilities", 7 => "OSPF Dynamic Hostname", 8 => "SR-Algorithm ", _ => "Unknown Opaque RI LSA TLV" }); cx.open(); seq(cx, b, o, &[(&OSPF_TLV_TYPE_OPAQUE, 2), (&OSPF_TLV_LENGTH, 2)])?;
        match t {
            1 => { seq(cx, e, 0, &[(&OSPF_RI_OPTIONS, 1)])?; cx.open(); cx.flags(e, 0, 1, &[(&OSPF_RI_OPTIONS_GRC, 0x80), (&OSPF_RI_OPTIONS_GRH, 0x40), (&OSPF_RI_OPTIONS_SRS, 0x20), (&OSPF_RI_OPTIONS_TES, 0x10), (&OSPF_RI_OPTIONS_P2PLAN, 0x8), (&OSPF_RI_OPTIONS_ETE, 0x4), (&OSPF_RI_OPTIONS_HOST, 0x1)])?; cx.close(); }
            7 => { cx.str(&OSPF_DYNHOSTNAME, e, 0, l)?; } 8 => for i in 0..l { cx.be(&OSPF_LSA_SA, e, i, 1)?; }, _ => {}
        }
        cx.close(); o += 4 + l.div_ceil(4) * 4;
    }
    cx.close(); Ok(())
}
fn popts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { seq(cx, b, o, &[(&OSPF_V3_PREFIX_OPTIONS, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&OSPF_V3_PREFIX_OPTIONS_P, 0x8), (&OSPF_V3_PREFIX_OPTIONS_MC, 0x4), (&OSPF_V3_PREFIX_OPTIONS_LA, 0x2), (&OSPF_V3_PREFIX_OPTIONS_NU, 0x1)])?; cx.close(); Ok(()) }
/// Prefix address in 32-bit words; returns its size.
fn pfx<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, bits: usize, v4af: bool) -> R<usize> {
    let n = bits.div_ceil(32) * 4; if n > 16 { return Err(Short); } let mut a = [0u8; 16]; a[..n].copy_from_slice(b.bytes(o, n)?);
    if v4af { cx.add(&OSPF_V3_ADDRESS_PREFIX_IPV4, b, o, n, Value::Ip4([a[0], a[1], a[2], a[3]])); } else { cx.add(&OSPF_V3_ADDRESS_PREFIX_IPV6, b, o, n, Value::Ip6(a)); }
    Ok(n)
}
fn body3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ty: u16, v4af: bool) -> R {
    match ty {
        1 => {
            seq(cx, b, 0, &[(&OSPF_V3_ROUTER_LSA_FLAGS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&OSPF_V3_ROUTER_LSA_FLAGS_W, 0x8), (&OSPF_V3_ROUTER_LSA_FLAGS_V, 0x4), (&OSPF_V3_ROUTER_LSA_FLAGS_E, 0x2), (&OSPF_V3_ROUTER_LSA_FLAGS_B, 0x1)])?; cx.close(); opts3(cx, b, 1)?;
            if b.len() > 4 { text!(cx, b, 4, b.len() - 4, "Router Interfaces"); cx.open(); }
            for (i, o) in (4..b.len()).step_by(16).enumerate() { text!(cx, b, o, 16, "Entry #{}", i + 1); cx.open(); seq(cx, b, o, &[(&OSPF_V3_LSA_TYPE, 1), (&OSPF_RESERVED, 1), (&OSPF_METRIC, 2), (&OSPF_V3_LSA_INTERFACE_ID, 4), (&OSPF_V3_LSA_NEIGHBOR_INTERFACE_ID, 4), (&OSPF_V3_LSA_NEIGHBOR_ROUTER_ID, 4)])?; cx.close(); }
            if b.len() > 4 { cx.close(); }
        }
        2 => { seq(cx, b, 0, &[(&OSPF_RESERVED, 1)])?; opts3(cx, b, 1)?; for o in (4..b.len()).step_by(4) { cx.ip4(&OSPF_V3_LSA_ATTACHED_ROUTER, b, o)?; } }
        3 => { seq(cx, b, 0, &[(&OSPF_RESERVED, 1), (&OSPF_METRIC, 3), (&OSPF_PREFIX_LENGTH, 1)])?; popts(cx, b, 5)?; seq(cx, b, 6, &[(&OSPF_RESERVED, 2)])?; pfx(cx, b, 8, b.u8(4)? as usize, v4af)?; }
        4 => { seq(cx, b, 0, &[(&OSPF_RESERVED, 1)])?; opts3(cx, b, 1)?; seq(cx, b, 4, &[(&OSPF_RESERVED, 1), (&OSPF_METRIC, 3), (&OSPF_V3_LSA_DESTINATION_ROUTER_ID, 4)])?; }
        5 | 7 => {
            let f = b.u8(0)?; seq(cx, b, 0, &[(&OSPF_V3_AS_EXTERNAL_FLAGS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&OSPF_V3_AS_EXTERNAL_FLAGS_E, 0x4), (&OSPF_V3_AS_EXTERNAL_FLAGS_F, 0x2), (&OSPF_V3_AS_EXTERNAL_FLAGS_T, 0x1)])?; cx.close();
            seq(cx, b, 1, &[(&OSPF_METRIC, 3), (&OSPF_PREFIX_LENGTH, 1)])?; popts(cx, b, 5)?; let r = b.be16(6)?; seq(cx, b, 6, &[(&OSPF_V3_LSA_REFERENCED_LS_TYPE, 2)])?;
            let mut o = 8 + pfx(cx, b, 8, b.u8(4)? as usize, v4af)?;
            if f & 2 != 0 { if v4af { seq(cx, b, o, &[(&OSPF_V3_LSA_FORWARDING_ADDRESS_IPV4, 4)])?; o += 16; } else { o = seq(cx, b, o, &[(&OSPF_V3_LSA_FORWARDING_ADDRESS_IPV6, 16)])?; } }
            if f & 1 != 0 { o = seq(cx, b, o, &[(&OSPF_V3_LSA_EXTERNAL_ROUTE_TAG, 4)])?; } if r != 0 { seq(cx, b, o, &[(&OSPF_V3_LSA_REFERENCED_LINK_STATE_ID, 4)])?; }
        }
        8 => {
            seq(cx, b, 0, &[(&OSPF_V3_LSA_ROUTER_PRIORITY, 1)])?; opts3(cx, b, 1)?;
            if v4af { seq(cx, b, 4, &[(&OSPF_V3_LSA_LINK_LOCAL_INTERFACE_ADDRESS_IPV4, 4)])?; } else { seq(cx, b, 4, &[(&OSPF_V3_LSA_LINK_LOCAL_INTERFACE_ADDRESS_IPV6, 16)])?; }
            let k = cx.be(&OSPF_V3_LSA_NUM_PREFIXES, b, 20, 4)?; let mut o = 24;
            for _ in 0..k { let l = cx.be(&OSPF_PREFIX_LENGTH, b, o, 1)? as usize; popts(cx, b, o + 1)?; seq(cx, b, o + 2, &[(&OSPF_RESERVED, 2)])?; o += 4 + pfx(cx, b, o + 4, l, v4af)?; }
        }
        9 => {
            let k = cx.be(&OSPF_V3_LSA_NUM_PREFIXES, b, 0, 2)?; seq(cx, b, 2, &[(&OSPF_V3_LSA_REFERENCED_LS_TYPE, 2), (&OSPF_V3_LSA_REFERENCED_LINK_STATE_ID, 4), (&OSPF_V3_LSA_REFERENCED_ADVERTISING_ROUTER, 4)])?; let mut o = 12;
            for _ in 0..k { let l = cx.be(&OSPF_PREFIX_LENGTH, b, o, 1)? as usize; popts(cx, b, o + 1)?; seq(cx, b, o + 2, &[(&OSPF_METRIC, 2)])?; o += 4 + pfx(cx, b, o + 4, l, v4af)?; }
        }
        11 => grace(cx, b)?, 12 => ri(cx, b)?,
        _ => {}
    }
    Ok(())
}

// --- LDP ---
fn is_ldp(d: &[u8]) -> bool { d.len() >= 4 && d[0] == 0 && d[1] == 1 && u16::from_be_bytes([d[2], d[3]]) >= 6 }
fn ldp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = b.be16(2)? as usize + 4; let b = b.sub(0, l);
    cx.layer(&LDP, b, l); seq(cx, b, 0, &[(&LDP_HDR_VERSION, 2), (&LDP_HDR_PDU_LEN, 2), (&LDP_HDR_LDPID_LSR, 4), (&LDP_HDR_LDPID_LSID, 2)])?;
    if cx.info.contains(" Len=") { cx.info.clear(); }
    let mut o = 10;
    while o < b.len() {
        let (t, l) = (b.be16(o)? & 0x7fff, b.be16(o + 2)? as usize); if l < 4 { return Err(Short); }
        let k = match t { 0x3e00..=0x3eff => "Vendor-Private Message", 0x3f00..=0x3fff => "Experimental Message", _ => LDP_MSG_TYPE.lookup(t as u64).unwrap_or("Unknown Message") };
        if t > 0x3dff && t != 0x3e00 && t != 0x3f00 || k == "Unknown Message" { info_add!(cx, "{k} (0x{t:04X}) "); } else { info_add!(cx, "{k} "); }
        text!(cx, b, o, 4 + l, "{k}"); cx.open(); cx.flags(b, o, 1, &[(&LDP_MSG_UBIT, 0x80)])?; cx.flags(b, o, 2, &[(&LDP_MSG_TYPE, 0x7fff)])?;
        let (mut q, end) = (o + 8, o + 4 + l);
        seq(cx, b, o + 2, &[(&LDP_MSG_LEN, 2), (&LDP_MSG_ID, 4)])?; if t >> 8 == 0x3e { q = seq(cx, b, o + 8, &[(&LDP_MSG_VENDOR_ID, 4)])?; } else if t >> 8 == 0x3f { q = seq(cx, b, o + 8, &[(&LDP_MSG_EXPERIMENT_ID, 4)])?; }
        if t < 0x3e00 { while q < end { q += ldp_tlv(cx, b.sub(q, end - q), t)?; } } else if end > q { cx.bytes(&LDP_DATA, b, q, end - q)?; }
        cx.close(); o = end;
    }
    let t = cx.info.trim_end().len(); if cx.info.len() > t + 1 { cx.info.truncate(t + 1); }
    Ok(())
}
fn ldp_tlv<'a>(cx: &mut Cx<'a>, b: Buf<'a>, msg: u16) -> R<usize> {
    let (t, l) = (b.be16(0)? & 0x3fff, b.be16(2)? as usize); let e = b.sub(4, l); b.bytes(4, l)?;
    text!(cx, b, 0, 4 + l, "{}", name(&LDP_MSG_TLV_TYPE, t as u64)); cx.open(); cx.flags(b, 0, 1, &[(&LDP_MSG_TLV_UNKNOWN, 0xc0)])?; cx.flags(b, 0, 2, &[(&LDP_MSG_TLV_TYPE, 0x3fff)])?; seq(cx, b, 2, &[(&LDP_MSG_TLV_LEN, 2)])?;
    let r = ldp_val(cx, e, t, l, msg); cx.close(); let _ = r;
    Ok(4 + l)
}
fn ldp_val<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u16, l: usize, msg: u16) -> R {
    match t {
        0x100 => { text!(cx, e, 0, l, "FEC Elements"); cx.open(); let r = fec(cx, e, msg); cx.close(); r?; }
        0x101 => {
            let f = cx.be(&LDP_MSG_TLV_ADDRL_ADDR_FAMILY, e, 0, 2)?; let n = match f { 1 => 4, 2 => 16, _ => return Ok(()) }; text!(cx, e, 2, l - 2, "Addresses"); cx.open();
            for o in (2..l).step_by(n) { let s = if n == 4 { v4(e.arr(o)?).to_string() } else { v6(e.arr(o)?).to_string() }; cx.add_str(&LDP_MSG_TLV_ADDRL_ADDR, e, o, n, &s); } cx.close();
        }
        0x103 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_HC_VALUE, 1)])?; } 0x104 => for o in (0..l).step_by(4) { cx.ip4(&LDP_MSG_TLV_PV_LSRID, e, o)?; },
        0x200 => { cx.bits(&LDP_MSG_TLV_GENERIC_LABEL, e, 0, 4, 0xfffff)?; }
        0x201 => { cx.flags(e, 0, 1, &[(&LDP_MSG_TLV_ATM_LABEL_VBITS, 0x30)])?; cx.flags(e, 0, 2, &[(&LDP_MSG_TLV_ATM_LABEL_VPI, 0xfff)])?; seq(cx, e, 2, &[(&LDP_MSG_TLV_ATM_LABEL_VCI, 2)])?; }
        0x202 => { cx.flags(e, 0, 2, &[(&LDP_MSG_TLV_FR_LABEL_LEN, 0x180)])?; cx.flags(e, 1, 3, &[(&LDP_MSG_TLV_FR_LABEL_DLCI, 0x7fffff)])?; }
        0x203 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_FT_PROTECT_SEQUENCE_NUM, 4)])?; }
        0x300 => { cx.flags(e, 0, 1, &[(&LDP_MSG_TLV_STATUS_EBIT, 0x80), (&LDP_MSG_TLV_STATUS_FBIT, 0x40)])?; cx.flags(e, 0, 4, &[(&LDP_MSG_TLV_STATUS_DATA, 0x3fffffff)])?; seq(cx, e, 4, &[(&LDP_MSG_TLV_STATUS_MSG_ID, 4), (&LDP_MSG_TLV_STATUS_MSG_TYPE, 2)])?; }
        0x301 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_EXTSTATUS_DATA, 4)])?; }
        0x400 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_HELLO_HOLD, 2)])?; cx.flags(e, 2, 2, &[(&LDP_MSG_TLV_HELLO_TARGETED, 0x8000), (&LDP_MSG_TLV_HELLO_REQUESTED, 0x4000), (&LDP_MSG_TLV_HELLO_GTSM, 0x2000), (&LDP_MSG_TLV_HELLO_RES, 0x1fff)])?; }
        0x401 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_IPV4_TADDR, 4)])?; } 0x402 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_HELLO_CNF_SEQNO, 4)])?; } 0x403 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_IPV6_TADDR, 16)])?; }
        0x404 => for o in (0..l).step_by(6) { cx.mac(&LDP_MSG_TLV_MAC, e, o)?; },
        0x500 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_SESS_VER, 2), (&LDP_MSG_TLV_SESS_KA, 2)])?; cx.flags(e, 4, 1, &[(&LDP_MSG_TLV_SESS_ADVBIT, 0x80), (&LDP_MSG_TLV_SESS_LDETBIT, 0x40)])?; seq(cx, e, 5, &[(&LDP_MSG_TLV_SESS_PVLIM, 1), (&LDP_MSG_TLV_SESS_MXPDU, 2), (&LDP_MSG_TLV_SESS_RXLSR, 4), (&LDP_MSG_TLV_SESS_RXLS, 2)])?; }
        0x503 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_FT_SESS_FLAGS, 2)])?; cx.open(); cx.flags(e, 0, 2, &[(&LDP_MSG_TLV_FT_SESS_FLAG_R, 0x8000), (&LDP_MSG_TLV_FT_SESS_FLAG_RES, 0x7ff0), (&LDP_MSG_TLV_FT_SESS_FLAG_S, 0x8), (&LDP_MSG_TLV_FT_SESS_FLAG_A, 0x4), (&LDP_MSG_TLV_FT_SESS_FLAG_C, 0x2), (&LDP_MSG_TLV_FT_SESS_FLAG_L, 0x1)])?; cx.close(); seq(cx, e, 2, &[(&LDP_MSG_TLV_FT_SESS_RES, 2), (&LDP_MSG_TLV_FT_SESS_RECONN_TO, 4), (&LDP_MSG_TLV_FT_SESS_RECOVERY_TIME, 4)])?; }
        0x600 => { seq(cx, e, 0, &[(&LDP_MSG_TLV_LBL_REQ_MSG_ID, 4)])?; }
        0x96a => { seq(cx, e, 0, &[(&LDP_MSG_TLV_PWSTATUS_CODE, 4)])?; } 0x96c => { seq(cx, e, 0, &[(&LDP_MSG_TLV_PWGROUPING_VALUE, 4)])?; }
        _ => { if l > 0 { cx.bytes(&LDP_MSG_TLV_VALUE, e, 0, l)?; } }
    }
    Ok(())
}
fn fec<'a>(cx: &mut Cx<'a>, b: Buf<'a>, _msg: u16) -> R {
    let (mut o, mut k) = (0, 1);
    while o < b.len() {
        let t = b.u8(o)?; text!(cx, b, o, 0, "FEC Element {k}"); cx.open(); seq(cx, b, o, &[(&LDP_MSG_TLV_FEC_TYPE, 1)])?;
        match t {
            1 | 4 => o += 1,
            2 | 3 => {
                let (f, n) = (b.be16(o + 1)?, b.u8(o + 3)? as usize); seq(cx, b, o + 1, &[(&LDP_MSG_TLV_FEC_AF, 2), (&LDP_MSG_TLV_FEC_LEN, 1)])?; let m = if t == 2 { n.div_ceil(8) } else { n }; if m > 16 { cx.close(); return Err(Short); }
                let mut a = [0u8; 16]; a[..m].copy_from_slice(b.bytes(o + 4, m)?); let s = if f == 1 { v4([a[0], a[1], a[2], a[3]]).to_string() } else { v6(a).to_string() };
                cx.add_str(if t == 2 { &LDP_MSG_TLV_FEC_PFVAL } else { &LDP_MSG_TLV_FEC_HOVAL }, b, o + 4, m, &s); o += 4 + m;
            }
            0x80 => {
                cx.flags(b, o + 1, 1, &[(&LDP_MSG_TLV_FEC_VC_CONTROLWORD, 0x80)])?; cx.flags(b, o + 1, 2, &[(&LDP_MSG_TLV_FEC_VC_VCTYPE, 0x7fff)])?; let n = b.u8(o + 3)? as usize; seq(cx, b, o + 3, &[(&LDP_MSG_TLV_FEC_VC_INFOLENGTH, 1), (&LDP_MSG_TLV_FEC_VC_GROUPID, 4)])?;
                if n >= 4 { seq(cx, b, o + 8, &[(&LDP_MSG_TLV_FEC_VC_VCID, 4)])?; let mut q = o + 12; while q < o + 8 + n { let (id, il) = (b.u8(q)?, b.u8(q + 1)? as usize); if il < 2 { break; } text!(cx, b, q, il, "Interface Parameter"); cx.open(); seq(cx, b, q, &[(&LDP_MSG_TLV_FEC_VC_INTPARAM_ID, 1), (&LDP_MSG_TLV_FEC_VC_INTPARAM_LENGTH, 1)])?; match id { 1 => { seq(cx, b, q + 2, &[(&LDP_MSG_TLV_FEC_VC_INTPARAM_MTU, 2)])?; } 2 => { seq(cx, b, q + 2, &[(&LDP_MSG_TLV_FEC_VC_INTPARAM_MAXATM, 2)])?; } 3 => { cx.str(&LDP_MSG_TLV_FEC_VC_INTPARAM_DESC, b, q + 2, il - 2)?; } 6 => { seq(cx, b, q + 2, &[(&LDP_MSG_TLV_FEC_VC_INTPARAM_VLANID, 2)])?; } _ => {} } cx.close(); q += il; } }
                o += 8 + n;
            }
            0x81 => {
                cx.flags(b, o + 1, 1, &[(&LDP_MSG_TLV_FEC_PW_CONTROLWORD, 0x80)])?; cx.flags(b, o + 1, 2, &[(&LDP_MSG_TLV_FEC_PW_PWTYPE, 0x7fff)])?; let n = b.u8(o + 3)? as usize; seq(cx, b, o + 3, &[(&LDP_MSG_TLV_FEC_PW_INFOLENGTH, 1)])?; let mut q = o + 4;
                let a = b.u8(q + 1)? as usize; seq(cx, b, q, &[(&LDP_MSG_TLV_FEC_GEN_AGI_TYPE, 1), (&LDP_MSG_TLV_FEC_GEN_AGI_LENGTH, 1), (&LDP_MSG_TLV_FEC_GEN_AGI_VALUE, a)])?; q += 2 + a;
                let a = b.u8(q + 1)? as usize; seq(cx, b, q, &[(&LDP_MSG_TLV_FEC_GEN_SAII_TYPE, 1), (&LDP_MSG_TLV_FEC_GEN_SAII_LENGTH, 1), (&LDP_MSG_TLV_FEC_GEN_SAII_VALUE, a)])?; q += 2 + a;
                let a = b.u8(q + 1)? as usize; seq(cx, b, q, &[(&LDP_MSG_TLV_FEC_GEN_TAII_TYPE, 1), (&LDP_MSG_TLV_FEC_GEN_TAII_LENGTH, 1), (&LDP_MSG_TLV_FEC_GEN_TAII_VALUE, a)])?;
                o += 4 + n;
            }
            _ => { cx.close(); return Ok(()); }
        }
        cx.close(); k += 1;
    }
    Ok(())
}
