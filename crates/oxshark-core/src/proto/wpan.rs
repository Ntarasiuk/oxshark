//! IEEE 802.15.4 and the ZigBee network and application support layers.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    WPAN_FRAME_TYPE = hex("wpan.frame_type", "Frame Type", 4).vals(&[(0, "Beacon"), (1, "Data"), (2, "Ack"), (3, "Command"), (4, "Reserved"), (5, "Multipurpose"), (6, "Fragment or Frak"), (7, "Extended")]);
    WPAN_SECURITY = boolean("wpan.security", "Security Enabled");
    WPAN_PENDING = boolean("wpan.pending", "Frame Pending");
    WPAN_ACK_REQUEST = boolean("wpan.ack_request", "Acknowledge Request");
    WPAN_PAN_ID_COMPRESSION = boolean("wpan.pan_id_compression", "PAN ID Compression");
    WPAN_FCF_RESERVED = boolean("wpan.fcf.reserved", "Reserved");
    WPAN_SEQNO_SUPPRESSION = boolean("wpan.seqno_suppression", "Sequence Number Suppression");
    WPAN_IE_PRESENT = boolean("wpan.ie_present", "Information Elements Present");
    WPAN_DST_ADDR_MODE = hex("wpan.dst_addr_mode", "Destination Addressing Mode", 4).vals(&[(0, "None"), (1, "Reserved"), (2, "Short/16-bit"), (3, "Long/64-bit")]);
    WPAN_VERSION = uint("wpan.version", "Frame Version").vals(&[(0, "IEEE Std 802.15.4-2003"), (1, "IEEE Std 802.15.4-2006"), (2, "IEEE Std 802.15.4-2015"), (3, "Reserved")]);
    WPAN_SRC_ADDR_MODE = hex("wpan.src_addr_mode", "Source Addressing Mode", 4).vals(&[(0, "None"), (1, "Reserved"), (2, "Short/16-bit"), (3, "Long/64-bit")]);
    WPAN_AUX_SEC_SEC_LEVEL = hex("wpan.aux_sec.sec_level", "Security Level", 2).vals(&[(0, "No Security"), (1, "32-bit Message Integrity Code"), (2, "64-bit Message Integrity Code"), (3, "128-bit Message Integrity Code"), (4, "Encryption"), (5, "Encryption with 32-bit Message Integrity Code"), (6, "Encryption with 64-bit Message Integrity Code"), (7, "Encryption with 128-bit Message Integrity Code")]);
    WPAN_AUX_SEC_KEY_ID_MODE = hex("wpan.aux_sec.key_id_mode", "Key Identifier Mode", 2).vals(&[(0, "Implicit Key"), (1, "Indexed Key using the Default Key Source"), (2, "Explicit Key with 4-octet Key Source"), (3, "Explicit Key with 8-octet Key Source")]);
    WPAN_AUX_SEC_FRAME_COUNTER_SUPPRESSION = boolean("wpan.aux_sec.frame_counter_suppression", "Frame Counter Suppression");
    WPAN_AUX_SEC_ASN_IN_NONCE = boolean("wpan.aux_sec.asn_in_nonce", "ASN in Nonce");
    WPAN_AUX_SEC_RESERVED = hex("wpan.aux_sec.reserved", "Reserved", 2);
    WPAN_HEADER_IE_TYPE = uint("wpan.header_ie.type", "Type");
    WPAN_HEADER_IE_ID = hex("wpan.header_ie.id", "Id", 4);
    WPAN_HEADER_IE_LENGTH = uint("wpan.header_ie.length", "Length");
    WPAN_NACK = boolean("wpan.nack", "Nack");
    WPAN_PAYLOAD_IE_TYPE = uint("wpan.payload_ie.type", "Type");
    WPAN_PAYLOAD_IE_ID = hex("wpan.payload_ie.id", "Id", 4);
    WPAN_PAYLOAD_IE_LENGTH = uint("wpan.payload_ie.length", "Length");
    WPAN_BEACON_ORDER = uint("wpan.beacon_order", "Beacon Interval");
    WPAN_SUPERFRAME_ORDER = uint("wpan.superframe_order", "Superframe Interval");
    WPAN_CAP = uint("wpan.cap", "Final CAP Slot");
    WPAN_BATTERY_EXT = boolean("wpan.battery_ext", "Battery Extension");
    WPAN_BCN_COORD = boolean("wpan.bcn_coord", "PAN Coordinator");
    WPAN_ASSOC_PERMIT = boolean("wpan.assoc_permit", "Association Permit");
    WPAN_GTS_COUNT = uint("wpan.gts.count", "GTS Descriptor Count");
    WPAN_GTS_PERMIT = boolean("wpan.gts.permit", "GTS Permit");
    WPAN_CINFO_ALT_COORD = boolean("wpan.cinfo.alt_coord", "Alternate PAN Coordinator");
    WPAN_CINFO_DEVICE_TYPE = boolean("wpan.cinfo.device_type", "Device Type");
    WPAN_CINFO_POWER_SRC = boolean("wpan.cinfo.power_src", "Power Source");
    WPAN_CINFO_IDLE_RX = boolean("wpan.cinfo.idle_rx", "Receive On When Idle");
    WPAN_CINFO_SEC_CAPABLE = boolean("wpan.cinfo.sec_capable", "Security Capability");
    WPAN_CINFO_ALLOC_ADDR = boolean("wpan.cinfo.alloc_addr", "Allocate Address");
    WPAN_GTSREQ_LENGTH = uint("wpan.gtsreq.length", "GTS Length");
    WPAN_GTSREQ_DIRECTION = boolean("wpan.gtsreq.direction", "GTS Direction");
    WPAN_GTSREQ_TYPE = boolean("wpan.gtsreq.type", "Characteristic Type");
    WPAN_MLME_IE_TYPE = uint("wpan.mlme.ie.type", "Type");
    WPAN_MLME_IE_ID = hex("wpan.mlme.ie.id", "Sub ID", 4);
    WPAN_MLME_IE_LENGTH = uint("wpan.mlme.ie.length", "Length");
    WPAN_TSCH_LINK_OPTIONS_TX = boolean("wpan.tsch.link_options.tx", "TX Link");
    WPAN_TSCH_LINK_OPTIONS_RX = boolean("wpan.tsch.link_options.rx", "RX Link");
    WPAN_TSCH_LINK_OPTIONS_SHARED = boolean("wpan.tsch.link_options.shared", "Shared Link");
    WPAN_TSCH_LINK_OPTIONS_TIMEKEEPING = boolean("wpan.tsch.link_options.timekeeping", "Timekeeping");
    WPAN_TSCH_LINK_OPTIONS_PRIORITY = boolean("wpan.tsch.link_options.priority", "Priority");
    ZBEE_SEC_SEC_LEVEL = hex("zbee.sec.sec_level", "Security Level", 2);
    ZBEE_SEC_KEY_ID = hex("zbee.sec.key_id", "Key Id", 2).vals(&[(0, "Link Key"), (1, "Network Key"), (2, "Key-Transport Key"), (3, "Key-Load Key")]);
    ZBEE_SEC_EXT_NONCE = boolean("zbee.sec.ext_nonce", "Extended Nonce");
    ZBEE_SEC_VERIFIED_FC = hex("zbee.sec.verified_fc", "Require Verified Frame Counter", 2);
    ZBEE_NWK_FRAME_TYPE = hex("zbee_nwk.frame_type", "Frame Type", 4).vals(&[(0, "Data"), (1, "Command"), (3, "Interpan")]);
    ZBEE_NWK_PROTO_VERSION = uint("zbee_nwk.proto_version", "Protocol Version");
    ZBEE_NWK_DISCOVERY = hex("zbee_nwk.discovery", "Discover Route", 4).vals(&[(0, "Suppress"), (1, "Enable"), (3, "Force")]);
    ZBEE_NWK_MULTICAST = boolean("zbee_nwk.multicast", "Multicast");
    ZBEE_NWK_SECURITY = boolean("zbee_nwk.security", "Security");
    ZBEE_NWK_SRC_ROUTE = boolean("zbee_nwk.src_route", "Source Route");
    ZBEE_NWK_EXT_DST = boolean("zbee_nwk.ext_dst", "Destination");
    ZBEE_NWK_EXT_SRC = boolean("zbee_nwk.ext_src", "Extended Source");
    ZBEE_NWK_END_DEVICE_INITIATOR = boolean("zbee_nwk.end_device_initiator", "End Device Initiator");
    ZBEE_NWK_MULTICAST_MODE = uint("zbee_nwk.multicast.mode", "Multicast Mode");
    ZBEE_NWK_MULTICAST_RADIUS = uint("zbee_nwk.multicast.radius", "Non-Member Radius");
    ZBEE_NWK_MULTICAST_MAX_RADIUS = uint("zbee_nwk.multicast.max_radius", "Max Non-Member Radius");
    ZBEE_NWK_CMD_ROUTE_OPTS_MCAST = boolean("zbee_nwk.cmd.route.opts.mcast", "Multicast");
    ZBEE_NWK_CMD_ROUTE_OPTS_DEST_EXT = boolean("zbee_nwk.cmd.route.opts.dest_ext", "Extended Destination");
    ZBEE_NWK_CMD_ROUTE_OPTS_MANY2ONE = hex("zbee_nwk.cmd.route.opts.many2one", "Many-to-One Discovery", 2);
    ZBEE_NWK_CMD_ROUTE_OPTS_RESP_EXT = boolean("zbee_nwk.cmd.route.opts.resp_ext", "Extended Responder");
    ZBEE_NWK_CMD_ROUTE_OPTS_ORIG_EXT = boolean("zbee_nwk.cmd.route.opts.orig_ext", "Extended Originator");
    ZBEE_NWK_CMD_LEAVE_REJOIN = boolean("zbee_nwk.cmd.leave.rejoin", "Rejoin");
    ZBEE_NWK_CMD_LEAVE_REQUEST = boolean("zbee_nwk.cmd.leave.request", "Request");
    ZBEE_NWK_CMD_LEAVE_CHILDREN = boolean("zbee_nwk.cmd.leave.children", "Remove Children");
    ZBEE_NWK_CMD_CINFO_ALT_COORD = boolean("zbee_nwk.cmd.cinfo.alt_coord", "Alternate Coordinator");
    ZBEE_NWK_CMD_CINFO_FFD = boolean("zbee_nwk.cmd.cinfo.ffd", "Full-Function Device");
    ZBEE_NWK_CMD_CINFO_POWER = boolean("zbee_nwk.cmd.cinfo.power", "AC Power");
    ZBEE_NWK_CMD_CINFO_ON_IDLE = boolean("zbee_nwk.cmd.cinfo.on_idle", "Rx On When Idle");
    ZBEE_NWK_CMD_CINFO_SECURITY = boolean("zbee_nwk.cmd.cinfo.security", "Security Capability");
    ZBEE_NWK_CMD_CINFO_ALLOC = boolean("zbee_nwk.cmd.cinfo.alloc", "Allocate Short Address");
    ZBEE_NWK_CMD_LINK_LAST = boolean("zbee_nwk.cmd.link.last", "Last Frame");
    ZBEE_NWK_CMD_LINK_FIRST = boolean("zbee_nwk.cmd.link.first", "First Frame");
    ZBEE_NWK_CMD_LINK_COUNT = uint("zbee_nwk.cmd.link.count", "Link Status Count");
    ZBEE_NWK_CMD_LINK_INCOMING_COST = uint("zbee_nwk.cmd.link.incoming_cost", "Incoming Cost");
    ZBEE_NWK_CMD_LINK_OUTGOING_COST = uint("zbee_nwk.cmd.link.outgoing_cost", "Outgoing Cost");
    ZBEE_NWK_CMD_REPORT_TYPE = hex("zbee_nwk.cmd.report.type", "Report Type", 2);
    ZBEE_NWK_CMD_REPORT_COUNT = uint("zbee_nwk.cmd.report.count", "Report Information Count");
    ZBEE_NWK_CMD_UPDATE_TYPE = hex("zbee_nwk.cmd.update.type", "Update Type", 2);
    ZBEE_NWK_CMD_UPDATE_COUNT = uint("zbee_nwk.cmd.update.count", "Update Information Count");
    ZBEE_NWK_CMD_ED_PRNT_INFO_MAC_DATA_POLL_KEEPALIVE = boolean("zbee_nwk.cmd.ed_prnt_info.mac_data_poll_keepalive", "MAC Data Poll Keepalive");
    ZBEE_NWK_CMD_ED_PRNT_INFO_ED_TMO_REQ_KEEPALIVE = boolean("zbee_nwk.cmd.ed_prnt_info.ed_tmo_req_keepalive", "End Device Timeout Request Keepalive");
    ZBEE_NWK_CMD_POWER_NEGOTIATION_SUPPORTED = boolean("zbee_nwk.cmd.power_negotiation_supported", "Power Negotiation Supported");
    ZBEE_APS_TYPE = hex("zbee_aps.type", "Frame Type", 2).vals(&[(0, "Data"), (1, "Command"), (2, "Ack"), (3, "Interpan")]);
    ZBEE_APS_DELIVERY = hex("zbee_aps.delivery", "Delivery Mode", 2).vals(&[(0, "Unicast"), (1, "Indirect"), (2, "Broadcast"), (3, "Group")]);
    ZBEE_APS_ACK_FORMAT = boolean("zbee_aps.ack_format", "Acknowledgement Format");
    ZBEE_APS_SECURITY = boolean("zbee_aps.security", "Security");
    ZBEE_APS_ACK_REQ = boolean("zbee_aps.ack_req", "Acknowledgement Request");
    ZBEE_APS_EXT_HEADER = boolean("zbee_aps.ext_header", "Extended Header");
    ZBEE_APS_FRAGMENTATION = hex("zbee_aps.fragmentation", "Fragmentation", 2);
    WPAN_TAP_VERSION = uint("wpan-tap.version", "Version");
    WPAN_TAP_RESERVED = uint("wpan-tap.reserved", "Reserved");
    WPAN_TAP_LENGTH = uint("wpan-tap.length", "Length");
    WPAN_TAP_TLV_TYPE = uint("wpan-tap.tlv.type", "TLV Type").vals(&[(0, "FCS Type"), (1, "Receive Signal Strength"), (2, "Bit Rate"), (3, "Channel Assignment"), (4, "SUN PHY Information"), (5, "Start of Frame Timestamp"), (6, "End of Frame Timestamp"), (7, "Absolute Slot Number (ASN)"), (8, "Start of Slot Timestamp"), (9, "Timeslot Length"), (10, "Link Quality Indicator"), (11, "Channel Center Frequency"), (12, "Channel Plan")]);
    WPAN_TAP_TLV_LENGTH = uint("wpan-tap.tlv.length", "TLV Length");
    WPAN_TAP_FCS_TYPE = uint("wpan-tap.fcs_type", "FCS Type");
    WPAN_TAP_RSS = float("wpan-tap.rss", "RSS");
    WPAN_TAP_CH_NUM = uint("wpan-tap.ch_num", "Channel");
    WPAN_TAP_CH_PAGE = uint("wpan-tap.ch_page", "Page");
    WPAN_TAP_LQI = uint("wpan-tap.lqi", "Link Quality Indicator");
    WPAN_SEQ_NO = uint("wpan.seq_no", "Sequence Number");
    WPAN_DST_PAN = hex("wpan.dst_pan", "Destination PAN", 4);
    WPAN_SRC_PAN = hex("wpan.src_pan", "Source PAN", 4);
    WPAN_AUX_SEC_SECURITY_CONTROL_FIELD = hex("wpan.aux_sec.security_control_field", "Security Control Field", 2);
    WPAN_AUX_SEC_FRAME_COUNTER = uint("wpan.aux_sec.frame_counter", "Frame Counter");
    WPAN_AUX_SEC_KEY_SOURCE_BYTES = bytes("wpan.aux_sec.key_source.bytes", "Key Source");
    WPAN_AUX_SEC_KEY_INDEX = hex("wpan.aux_sec.key_index", "Key Index", 2);
    WPAN_HEADER_IE_TLV = hex("wpan.header_ie_tlv", "IE Header", 4);
    WPAN_HEADER_IE_CSL_PHASE = int("wpan.header_ie.csl.phase", "Phase");
    WPAN_HEADER_IE_CSL_PERIOD = int("wpan.header_ie.csl.period", "Period");
    WPAN_HEADER_IE_CSL_RENDEZVOUS_TIME = int("wpan.header_ie.csl.rendezvous_time", "Rendezvous Time");
    WPAN_HEADER_IE_TIME_CORRECTION_TIME_SYNC_INFO = hex("wpan.header_ie.time_correction.time_sync_info", "Time Sync Info", 4);
    WPAN_MIC = bytes("wpan.mic", "MIC");
    WPAN_PAYLOAD_IE_TLV = hex("wpan.payload_ie_tlv", "IE Header", 4);
    WPAN_SUPERFRAME_SPEC_X = hex("wpan.superframe_spec", "Superframe Specification", 4);
    WPAN_GTS_ADDRESS = hex("wpan.gts.address", "Address", 4);
    WPAN_PENDING16 = hex("wpan.pending16", "Address", 4);
    WPAN_CMD = hex("wpan.cmd", "Command Identifier", 2).vals(&[(1, "Association Request"), (2, "Association Response"), (3, "Disassociation Notification"), (4, "Data Request"), (5, "PAN ID Conflict"), (6, "Orphan Notification"), (7, "Beacon Request"), (8, "Coordinator Realignment"), (9, "GTS Request"), (10, "TRLE Management Request")]);
    WPAN_ASOC_ADDR = hex("wpan.asoc.addr", "Short Address", 4);
    WPAN_ASSOC_STATUS = hex("wpan.assoc.status", "Association Status", 2);
    WPAN_DISASSOC_REASON = hex("wpan.disassoc.reason", "Disassociation Reason", 2);
    WPAN_REALIGN_PAN = hex("wpan.realign.pan", "PAN ID", 4);
    WPAN_REALIGN_CADDR = hex("wpan.realign.caddr", "Coordinator Short Address", 4);
    WPAN_REALIGN_CHANNEL = uint("wpan.realign.channel", "Logical Channel");
    WPAN_REALIGN_ADDR = hex("wpan.realign.addr", "Short Address", 4);
    WPAN_REALIGN_CHANNEL_PAGE = uint("wpan.realign.channel_page", "Channel Page");
    WPAN_MLME_IE = hex("wpan.mlme.ie", "MLME Sub IE", 4);
    WPAN_TSCH_ASN = uint("wpan.tsch.asn", "Absolute Slot Number");
    WPAN_TSCH_JOIN_METRIC = uint("wpan.tsch.join_metric", "Join Metric");
    WPAN_TSCH_TIMESLOT_ID = hex("wpan.tsch.timeslot.id", "Timeslot ID", 2);
    WPAN_TSCH_HOPPING_SEQUENCE_ID = hex("wpan.tsch.hopping_sequence_id", "Hopping Sequence ID", 2);
    WPAN_TSCH_SLOTFRAME_NUM = uint("wpan.tsch.slotframe_num", "Number of Slotframes");
    WPAN_TSCH_SLOTFRAME_HANDLE = uint("wpan.tsch.slotframe_handle", "Slotframe handle");
    WPAN_TSCH_SLOTFRAME_SIZE = uint("wpan.tsch.slotframe_size", "Slotframe size");
    WPAN_TSCH_NB_LINKS = uint("wpan.tsch.nb_links", "Number of Links");
    WPAN_TSCH_LINK_TIMESLOT = uint("wpan.tsch.link_timeslot", "Timeslot");
    WPAN_TSCH_CHANNEL_OFFSET = uint("wpan.tsch.channel_offset", "Channel Offset");
    WPAN_TSCH_LINK_OPTIONS = hex("wpan.tsch.link_options", "Link Options", 2);
    ZBEE_SEC_FIELD = hex("zbee.sec.field", "Security Control Field", 2);
    ZBEE_SEC_COUNTER = uint("zbee.sec.counter", "Frame Counter");
    ZBEE_SEC_KEY_SEQNO = uint("zbee.sec.key_seqno", "Key Sequence Number");
    ZBEE_SEC_MIC = bytes("zbee.sec.mic", "Message Integrity Code");
    ZBEE_NWK_FCF = hex("zbee_nwk.fcf", "Frame Control Field", 4);
    ZBEE_NWK_DST = hex("zbee_nwk.dst", "Destination", 4);
    ZBEE_NWK_SRC = hex("zbee_nwk.src", "Source", 4);
    ZBEE_NWK_RADIUS = uint("zbee_nwk.radius", "Radius");
    ZBEE_NWK_SEQNO = uint("zbee_nwk.seqno", "Sequence Number");
    ZBEE_NWK_MULTICAST_CF = hex("zbee_nwk.multicast.cf", "Multicast Control Field", 2);
    ZBEE_NWK_RELAY_COUNT = uint("zbee_nwk.relay.count", "Relay Count");
    ZBEE_NWK_RELAY_INDEX = uint("zbee_nwk.relay.index", "Relay Index");
    ZBEE_NWK_RELAY = uint("zbee_nwk.relay", "Relay");
    ZBEE_NWK_CMD_ID = hex("zbee_nwk.cmd.id", "Command Identifier", 2).vals(&[(1, "Route Request"), (2, "Route Reply"), (3, "Network Status"), (4, "Leave"), (5, "Route Record"), (6, "Rejoin Request"), (7, "Rejoin Response"), (8, "Link Status"), (9, "Network Report"), (0xa, "Network Update"), (0xb, "End Device Timeout Request"), (0xc, "End Device Timeout Response"), (0xd, "Link Power Delta"), (0xe, "Network Commissioning Request"), (0xf, "Network Commissioning Response")]);
    ZBEE_NWK_CMD_ROUTE_OPTS = hex("zbee_nwk.cmd.route.opts", "Command Options", 2);
    ZBEE_NWK_CMD_ROUTE_ID = uint("zbee_nwk.cmd.route.id", "Route ID");
    ZBEE_NWK_CMD_ROUTE_DEST = hex("zbee_nwk.cmd.route.dest", "Destination", 4);
    ZBEE_NWK_CMD_ROUTE_COST = uint("zbee_nwk.cmd.route.cost", "Path Cost");
    ZBEE_NWK_CMD_ROUTE_ORIG = hex("zbee_nwk.cmd.route.orig", "Originator", 4);
    ZBEE_NWK_CMD_ROUTE_RESP = hex("zbee_nwk.cmd.route.resp", "Responder", 4);
    ZBEE_NWK_CMD_STATUS = hex("zbee_nwk.cmd.status", "Status Code", 2).vals(&[(0, "No Route Available"), (1, "Tree Link Failure"), (2, "Non-tree Link Failure"), (3, "Low Battery"), (4, "No Routing Capacity"), (5, "No Indirect Capacity"), (6, "Indirect Transaction Expiry"), (7, "Target Device Unavailable"), (8, "Target Address Unallocated"), (9, "Parent Link Failure"), (0xa, "Validate Route"), (0xb, "Source Route Failure"), (0xc, "Many-to-One Route Failure"), (0xd, "Address Conflict"), (0xe, "Verify Address"), (0xf, "PAN ID Update"), (0x10, "Network Address Update"), (0x11, "Bad Frame Counter"), (0x12, "Bad Key Sequence Number")]);
    ZBEE_NWK_CMD_RELAY_COUNT = uint("zbee_nwk.cmd.relay_count", "Relay Count");
    ZBEE_NWK_CMD_RELAY_DEVICE = hex("zbee_nwk.cmd.relay_device", "Relay Device", 4);
    ZBEE_NWK_CMD_CINFO = hex("zbee_nwk.cmd.cinfo", "Capability Information", 2);
    ZBEE_NWK_CMD_ADDR = hex("zbee_nwk.cmd.addr", "Address", 4);
    ZBEE_NWK_CMD_REJOIN_STATUS = hex("zbee_nwk.cmd.rejoin_status", "Status", 2);
    ZBEE_NWK_CMD_LINK_ADDRESS = hex("zbee_nwk.cmd.link.address", "Address", 4);
    ZBEE_NWK_PANID = hex("zbee_nwk.panid", "PAN ID", 4);
    ZBEE_NWK_CMD_UPDATE_ID = uint("zbee_nwk.cmd.update.id", "Update ID");
    ZBEE_NWK_CMD_ED_TMO_REQ = uint("zbee_nwk.cmd.ed_tmo_req", "Requested Timeout Enumeration");
    ZBEE_NWK_CMD_ED_CONFIG = hex("zbee_nwk.cmd.ed_config", "End Device Configuration", 2);
    ZBEE_NWK_CMD_ED_TMO_RSP_STATUS = uint("zbee_nwk.cmd.ed_tmo_rsp_status", "Status");
    ZBEE_NWK_CMD_ED_PRNT_INFO = hex("zbee_nwk.cmd.ed_prnt_info", "Parent Information", 2);
    ZBEE_APS_GROUP = hex("zbee_aps.group", "Group", 4);
    ZBEE_APS_DST = uint("zbee_aps.dst", "Destination Endpoint");
    ZBEE_APS_PROFILE = hex("zbee_aps.profile", "Profile", 4).vals(&[(0, "ZigBee Device Profile"), (0x0104, "Home Automation"), (0x0109, "Smart Energy"), (0xa1e0, "Green Power"), (0xc05e, "ZLL")]);
    ZBEE_APS_SRC = uint("zbee_aps.src", "Source Endpoint");
    ZBEE_APS_COUNTER = uint("zbee_aps.counter", "Counter");
    ZBEE_APS_BLOCK = uint("zbee_aps.block", "Block Number");
    ZBEE_APS_BLOCK_ACKS = hex("zbee_aps.block_acks", "Block Acknowledgements", 2);
    ZBEE_APS_CMD_ID = hex("zbee_aps.cmd.id", "Command Identifier", 2).vals(&[(1, "SKKE-1"), (2, "SKKE-2"), (3, "SKKE-3"), (4, "SKKE-4"), (5, "Transport Key"), (6, "Update Device"), (7, "Remove Device"), (8, "Request Key"), (9, "Switch Key"), (0xe, "Tunnel"), (0xf, "Verify Key"), (0x10, "Confirm Key")]);
    ZBEE_APS_CMD_KEY_TYPE = hex("zbee_aps.cmd.key_type", "Key Type", 2);
    ZBEE_APS_CMD_KEY = bytes("zbee_aps.cmd.key", "Key");
    ZBEE_APS_CMD_SEQNO = uint("zbee_aps.cmd.seqno", "Sequence Number");
    ZBEE_APS_CMD_ADDR = hex("zbee_aps.cmd.addr", "Device Address", 4);
    ZBEE_APS_CMD_UPDATE_STATUS = hex("zbee_aps.cmd.update_status", "Device Status", 2);
    WPAN = proto("wpan", "IEEE 802.15.4 Low-Rate Wireless PAN", "IEEE 802.15.4");
    WPAN_TAP = proto("wpan-tap", "IEEE 802.15.4 Low-Rate Wireless PAN TAP", "IEEE 802.15.4 TAP");
    ZBEE_NWK = proto("zbee_nwk", "ZigBee Network Layer", "ZigBee");
    ZBEE_APS = proto("zbee_aps", "ZigBee Application Support Layer", "ZigBee");
    WPAN_ADDR16 = hex("wpan.addr16", "Address", 4);
    WPAN_ADDR64 = string("wpan.addr64", "Extended Address");
    WPAN_FCF = hex("wpan.fcf", "Frame Control Field", 4);
    WPAN_DST16 = hex("wpan.dst16", "Destination", 4);
    WPAN_DST64 = string("wpan.dst64", "Destination");
    WPAN_SRC16 = hex("wpan.src16", "Source", 4);
    WPAN_SRC64 = string("wpan.src64", "Extended Source");
    WPAN_AUX_SEC_HDR = none("wpan.aux_sec.hdr", "Auxiliary Security Header");
    WPAN_AUX_SEC_KEY_SOURCE = hex("wpan.aux_sec.key_source", "Key Source", 16);
    WPAN_HEADER_IE = none("wpan.header_ie", "Header IEs");
    WPAN_HEADER_IE_HT1 = none("wpan.header_ie.ht1", "Header Termination 1 IE (Payload IEs follow)");
    WPAN_HEADER_IE_HT2 = none("wpan.header_ie.ht2", "Header Termination 2 IE (Payload follows)");
    WPAN_HEADER_IE_TIME_CORRECTION = none("wpan.header_ie.time_correction", "Time Correction IE");
    WPAN_HEADER_IE_CSL = none("wpan.header_ie.csl", "CSL IE");
    WPAN_HEADER_IE_RDV = none("wpan.header_ie.rdv", "Rendezvous Time IE");
    WPAN_IE_UNSUPPORTED_ID = none("wpan.ie_unsupported_id", "Unsupported IE ID");
    WPAN_HEADER_IE_TIME_CORRECTION_VALUE = int("wpan.header_ie.time_correction.value", "Time Correction");
    WPAN_FCS = hex("wpan.fcs", "FCS", 4);
    WPAN_FCS_OK = boolean("wpan.fcs_ok", "FCS Valid");
    WPAN_PAYLOAD_IE = none("wpan.payload_ie", "Payload IEs");
    WPAN_MLME = none("wpan.mlme", "MLME IE");
    WPAN_PAYLOAD_IE_TERMINATION = none("wpan.payload_ie.termination", "Payload Termination IE");
    WPAN_PAYLOAD_IE_VENDOR = none("wpan.payload_ie.vendor", "Vendor Specific IE");
    WPAN_PAYLOAD_IE_UNKNOWN = none("wpan.payload_ie.unknown", "Unknown Payload IE");
    WPAN_GTS_DIRECTION = boolean("wpan.gts.direction", "Direction");
    WPAN_PENDING64 = string("wpan.pending64", "Address");
    WPAN_TSCH_TIME_SYNC = none("wpan.tsch.time_sync", "TSCH Synchronization IE");
    WPAN_TSCH_SLOTFRAME = none("wpan.tsch.slotframe", "Slotframe IE");
    WPAN_TSCH_TIMESLOT = none("wpan.tsch.timeslot", "TSCH Timeslot IE");
    WPAN_CHANNEL_HOPPING = none("wpan.channel_hopping", "Channel Hopping IE");
    WPAN_MLME_UNSUPPORTED = none("wpan.mlme.unsupported", "Unsupported Sub IE");
    WPAN_TSCH_LINK_INFO = none("wpan.tsch.link_info", "Link Information");
    ZBEE_SEC_SRC64 = string("zbee.sec.src64", "Extended Source");
    ZBEE_NWK_ADDR = hex("zbee_nwk.addr", "Address", 4);
    ZBEE_NWK_DST64 = string("zbee_nwk.dst64", "Destination");
    ZBEE_NWK_SRC64 = string("zbee_nwk.src64", "Extended Source");
    ZBEE_NWK_ADDR64 = string("zbee_nwk.addr64", "Extended Address");
    ZBEE_NWK_CMD_ROUTE_DEST_EXT = string("zbee_nwk.cmd.route.dest_ext", "Extended Destination");
    ZBEE_NWK_CMD_ROUTE_ORIG_EXT = string("zbee_nwk.cmd.route.orig_ext", "Extended Originator");
    ZBEE_NWK_CMD_ROUTE_RESP_EXT = string("zbee_nwk.cmd.route.resp_ext", "Extended Responder");
    ZBEE_NWK_CMD_EPID = string("zbee_nwk.cmd.epid", "Extended PAN ID");
    ZBEE_APS_FCF_X = hex("zbee_aps.fcf", "Frame Control Field", 2);
    ZBEE_APS_ZDP_CLUSTER = hex("zbee_aps.zdp_cluster", "Cluster", 4);
    ZBEE_APS_CLUSTER = hex("zbee_aps.cluster", "Cluster", 4);
    ZBEE_APS_CMD_DST = string("zbee_aps.cmd.dst", "Extended Destination");
    ZBEE_APS_CMD_SRC = string("zbee_aps.cmd.src", "Extended Source");
    ZBEE_APS_CMD_DEVICE = string("zbee_aps.cmd.device", "Device Address");
}

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&WPAN, |cx, b| wpan(cx, b, 2)).on(&[On(Dlt, 195)]), Dissector::new(&WPAN, |cx, b| wpan(cx, b, 0)).on(&[On(Dlt, 230), On(Eth, 0x809a)]), Dissector::new(&WPAN_TAP, tap).on(&[On(Dlt, 283)]),
    Dissector::new(&ZBEE_NWK, nwk), Dissector::new(&ZBEE_APS, aps),
] };

fn tap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = b.le16(2)? as usize; cx.layer(&WPAN_TAP, b, l); seq_le(cx, b, 0, &[(&WPAN_TAP_VERSION, 1), (&WPAN_TAP_RESERVED, 1), (&WPAN_TAP_LENGTH, 2)])?; let h = b.sub(0, l); let (mut o, mut fcs) = (4, 0);
    while o + 4 <= l { let (t, k) = (h.le16(o)?, h.le16(o + 2)? as usize); h.bytes(o + 4, k)?; text!(cx, h, o, 4 + k, "{}", name(&WPAN_TAP_TLV_TYPE, t as u64)); cx.open(); seq_le(cx, h, o, &[(&WPAN_TAP_TLV_TYPE, 2), (&WPAN_TAP_TLV_LENGTH, 2)])?; let p = o + 4;
        match t { 0 if k > 0 => { fcs = [0, 2, 4][(h.u8(p)? as usize).min(2)]; seq(cx, h, p, &[(&WPAN_TAP_FCS_TYPE, 1)])?; } 1 if k == 4 => { seq_le(cx, h, p, &[(&WPAN_TAP_RSS, 4)])?; } 3 if k >= 3 => { seq_le(cx, h, p, &[(&WPAN_TAP_CH_NUM, 2), (&WPAN_TAP_CH_PAGE, 1)])?; } 10 if k > 0 => { seq(cx, h, p, &[(&WPAN_TAP_LQI, 1)])?; } _ => {} } cx.close(); o = p + k.div_ceil(4) * 4; }
    wpan(cx, b.at(l), fcs)
}
/// CRC-16/KERMIT, the FCS of the 2.4 GHz PHY.
fn crc16(d: &[u8]) -> u16 { d.iter().fold(0u16, |mut c, x| { c ^= *x as u16; for _ in 0..8 { c = if c & 1 != 0 { c >> 1 ^ 0x8408 } else { c >> 1 }; } c }) }
fn eui(b: Buf, o: usize) -> R<String> { let mut v: [u8; 8] = b.arr(o)?; v.reverse(); Ok(mac_str(&v)) }
/// Adds one PAN address in the given mode; returns its display form.
fn addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: &mut usize, mode: u16, s: &'static Field, l: &'static Field) -> R<Option<&'static str>> {
    match mode { 2 => { let v = cx.le(s, b, *o, 2)?; cx.le(&WPAN_ADDR16, b, *o, 2)?; let n = last(cx); cx.hide(n); *o += 2; Ok(Some(if v == 0xffff { "Broadcast" } else { prefixed("", &format!("0x{v:04x}")) })) }
        3 => { colon(cx, l, b, *o, 8, true)?; colon(cx, &WPAN_ADDR64, b, *o, 8, true)?; let n = last(cx); if cx.mode != Mode::Index { cx.hide(n); } let e = eui(b, *o)?; *o += 8; Ok(Some(prefixed("", &e))) } _ => Ok(None) }
}
fn wpan<'a>(cx: &mut Cx<'a>, b: Buf<'a>, fl: usize) -> R {
    let f = b.le16(0)?; let end = b.len().checked_sub(fl).ok_or(Short)?; let all = b; let b = b.sub(0, end); let (t, v, dm, sm) = (f & 7, f >> 12 & 3, f >> 10 & 3, f >> 14); let nm = if t == 0 && v == 2 { "Enhanced Beacon" } else { WPAN_FRAME_TYPE.lookup(t as u64).unwrap_or("Reserved") };
    let ly = cx.layer(&WPAN, b, b.len()); info!(cx, "{nm}"); let n = cx.le(&WPAN_FCF, b, 0, 2)?; let _ = n; cx.open(); cx.flags_le(b, 0, 2, &[(&WPAN_FRAME_TYPE, 0x7)])?;
    if t > 4 { cx.close(); cx.data(b.at(2)); cx.protocol = "IEEE 802.15.4"; return Ok(()); }
    cx.flags_le(b, 0, 2, &[(&WPAN_SECURITY, 0x8), (&WPAN_PENDING, 0x10), (&WPAN_ACK_REQUEST, 0x20), (&WPAN_PAN_ID_COMPRESSION, 0x40), (&WPAN_FCF_RESERVED, 0x80), (&WPAN_SEQNO_SUPPRESSION, 0x100), (&WPAN_IE_PRESENT, 0x200), (&WPAN_DST_ADDR_MODE, 0xc00), (&WPAN_VERSION, 0x3000), (&WPAN_SRC_ADDR_MODE, 0xc000)])?; cx.close();
    let comp = f & 0x40 != 0; let mut o = 2; if v != 2 || f & 0x100 == 0 { seq(cx, b, o, &[(&WPAN_SEQ_NO, 1)])?; o += 1; }
    if dm == 1 || sm == 1 { cx.expert(Sev::Error, "Malformed", "Invalid addressing mode"); return Ok(()); }
    let (dp, sp) = if v < 2 { (dm != 0, sm != 0 && !comp) } else { match (dm, sm) { (0, 0) => (comp, false), (0, _) => (false, !comp), (_, 0) | (3, 3) => (!comp, false), _ => (true, !comp) } };
    if dp { seq_le(cx, b, o, &[(&WPAN_DST_PAN, 2)])?; o += 2; } let d = addr(cx, b, &mut o, dm, &WPAN_DST16, &WPAN_DST64)?; if sp { seq_le(cx, b, o, &[(&WPAN_SRC_PAN, 2)])?; o += 2; } let s = addr(cx, b, &mut o, sm, &WPAN_SRC16, &WPAN_SRC64)?;
    cx.src = s.map_or(Addr::None, Addr::Text); cx.dst = d.map_or(Addr::None, Addr::Text);
    append!(cx, ly, ""); label!(cx, ly, "IEEE 802.15.4 {nm}{}{}", s.map_or(String::new(), |x| format!(", Src: {x}")), d.map_or(String::new(), |x| format!(", Dst: {x}"))); if let Some(x) = s { info_add!(cx, ", Src: {x}"); } if let Some(x) = d { info_add!(cx, ", Dst: {x}"); }
    let (mut mic, mut enc) = (0, false);
    if f & 8 != 0 { let c = b.u8(o)?; let k = [0usize, 0, 4, 8][(c >> 3 & 3) as usize]; let fc = if v == 2 && c & 0x20 != 0 { 0 } else { 4 }; mic = [0, 4, 8, 16][(c & 3) as usize]; enc = c & 4 != 0; cx.add(&WPAN_AUX_SEC_HDR, b, o, 1 + fc + k + (c >> 3 & 3 != 0) as usize, Value::None); cx.open(); seq(cx, b, o, &[(&WPAN_AUX_SEC_SECURITY_CONTROL_FIELD, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&WPAN_AUX_SEC_SEC_LEVEL, 0x7), (&WPAN_AUX_SEC_KEY_ID_MODE, 0x18), (&WPAN_AUX_SEC_FRAME_COUNTER_SUPPRESSION, 0x20), (&WPAN_AUX_SEC_ASN_IN_NONCE, 0x40)])?; cx.flags(b, o, 1, &[(&WPAN_AUX_SEC_RESERVED, 0x80)])?; cx.close(); o += 1; if fc > 0 { seq_le(cx, b, o, &[(&WPAN_AUX_SEC_FRAME_COUNTER, 4)])?; o += 4; } if k > 0 { cx.add(&WPAN_AUX_SEC_KEY_SOURCE, b, o, k, Value::U(if k == 4 { b.be32(o)? as u64 } else { b.be64(o)? })); seq(cx, b, o, &[(&WPAN_AUX_SEC_KEY_SOURCE_BYTES, k)])?; o += k; } if c >> 3 & 3 != 0 { seq(cx, b, o, &[(&WPAN_AUX_SEC_KEY_INDEX, 1)])?; o += 1; } cx.close(); }
    let mut pie = false;
    if v == 2 && f & 0x200 != 0 { cx.add(&WPAN_HEADER_IE, b, o, b.len().saturating_sub(o), Value::None); cx.open(); while o + 2 <= b.len() { let h = b.le16(o)?; let (l, id) = ((h & 0x7f) as usize, h >> 7 & 0xff); if h & 0x8000 != 0 { break; } b.bytes(o + 2, l)?; let g: &'static Field = match id { 0x7e => &WPAN_HEADER_IE_HT1, 0x7f => &WPAN_HEADER_IE_HT2, 0x1e => &WPAN_HEADER_IE_TIME_CORRECTION, 0x1a => &WPAN_HEADER_IE_CSL, 0x1d => &WPAN_HEADER_IE_RDV, _ => &WPAN_IE_UNSUPPORTED_ID }; cx.add(g, b, o, 2 + l, Value::None); cx.open(); seq_le(cx, b, o, &[(&WPAN_HEADER_IE_TLV, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&WPAN_HEADER_IE_TYPE, 0x8000), (&WPAN_HEADER_IE_ID, 0x7f80), (&WPAN_HEADER_IE_LENGTH, 0x7f)])?; cx.close();
            if id == 0x1a && l >= 4 { seq_le(cx, b, o + 2, &[(&WPAN_HEADER_IE_CSL_PHASE, 2), (&WPAN_HEADER_IE_CSL_PERIOD, 2)])?; if l >= 6 { seq_le(cx, b, o + 6, &[(&WPAN_HEADER_IE_CSL_RENDEZVOUS_TIME, 2)])?; } } else if id == 0x1e && l == 2 { let x = b.le16(o + 2)?; seq_le(cx, b, o + 2, &[(&WPAN_HEADER_IE_TIME_CORRECTION_TIME_SYNC_INFO, 2)])?; cx.add(&WPAN_HEADER_IE_TIME_CORRECTION_VALUE, b, o + 2, 2, Value::I(((x << 4) as i16 >> 4) as i64)); cx.flags_le(b, o + 2, 2, &[(&WPAN_NACK, 0x8000)])?; } cx.close(); o += 2 + l; if id >= 0x7e { pie = id == 0x7e; break; } } cx.close(); }
    let e2 = b.len().checked_sub(mic).filter(|x| *x >= o).ok_or(Short)?; let foot = |cx: &mut Cx<'a>| -> R { if fl == 2 { cx.le(&WPAN_FCS, all, end, 2)?; let ok = crc16(b.d) == all.le16(end)?; let n = last(cx); append!(cx, n, "{}", if ok { " (Correct)" } else { " (Incorrect)" }); cx.gen(&WPAN_FCS_OK, Value::B(ok)); } else { cx.gen(&WPAN_FCS_OK, Value::B(true)); let n = last(cx); cx.hide(n); } Ok(()) };
    if mic > 0 { seq(cx, b, e2, &[(&WPAN_MIC, mic)])?; } let b = b.sub(0, e2);
    if enc { foot(cx)?; if o < b.len() { let p = cx.protocol; cx.data(b.at(o)); cx.protocol = p; } return Ok(()); }
    if pie { cx.add(&WPAN_PAYLOAD_IE, b, o, b.len() - o, Value::None); cx.open(); while o + 2 <= b.len() { let h = b.le16(o)?; let (l, id) = ((h & 0x7ff) as usize, h >> 11 & 15); b.bytes(o + 2, l)?; let g: &'static Field = match id { 1 => &WPAN_MLME, 15 => &WPAN_PAYLOAD_IE_TERMINATION, 2 => &WPAN_PAYLOAD_IE_VENDOR, _ => &WPAN_PAYLOAD_IE_UNKNOWN }; cx.add(g, b, o, 2 + l, Value::None); cx.open(); seq_le(cx, b, o, &[(&WPAN_PAYLOAD_IE_TLV, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&WPAN_PAYLOAD_IE_TYPE, 0x8000), (&WPAN_PAYLOAD_IE_ID, 0x7800), (&WPAN_PAYLOAD_IE_LENGTH, 0x7ff)])?; cx.close(); if id == 1 { mlme(cx, b.sub(o + 2, l))?; } cx.close(); o += 2 + l; if id == 15 { break; } } cx.close(); }
    match t {
        0 if v < 2 => { let g; seq_le(cx, b, o, &[(&WPAN_SUPERFRAME_SPEC_X, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&WPAN_BEACON_ORDER, 0xf), (&WPAN_SUPERFRAME_ORDER, 0xf0), (&WPAN_CAP, 0xf00), (&WPAN_BATTERY_EXT, 0x1000), (&WPAN_BCN_COORD, 0x4000), (&WPAN_ASSOC_PERMIT, 0x8000)])?; cx.close(); o += 2; g = b.u8(o)?; let k = (g & 7) as usize; text!(cx, b, o, 1 + if k > 0 { 1 + 3 * k } else { 0 }, "GTS"); cx.open(); cx.flags(b, o, 1, &[(&WPAN_GTS_COUNT, 7), (&WPAN_GTS_PERMIT, 0x80)])?; o += 1; if k > 0 { let dir = b.u8(o)?; o += 1; for i in 0..k { cx.add(&WPAN_GTS_DIRECTION, b, o - 1 - i * 3, 1, Value::B(dir >> i & 1 != 0)); seq_le(cx, b, o, &[(&WPAN_GTS_ADDRESS, 2)])?; o += 3; } } cx.close();
            let p = b.u8(o)?; let (sh, lo) = ((p & 7) as usize, (p >> 4 & 7) as usize); text!(cx, b, o, 1 + sh * 2 + lo * 8, "Pending Addresses: {sh} Short and {lo} Long"); cx.open(); o += 1; for _ in 0..sh { seq_le(cx, b, o, &[(&WPAN_PENDING16, 2)])?; o += 2; } for _ in 0..lo { colon(cx, &WPAN_PENDING64, b, o, 8, true)?; o += 8; } cx.close(); }
        3 => { let c = b.u8(o)?; seq(cx, b, o, &[(&WPAN_CMD, 1)])?; if let Some(x) = WPAN_CMD.lookup(c as u64) { info!(cx, "{x}"); } o += 1; match c { 1 => { cx.flags(b, o, 1, &[(&WPAN_CINFO_ALT_COORD, 0x1), (&WPAN_CINFO_DEVICE_TYPE, 0x2), (&WPAN_CINFO_POWER_SRC, 0x4), (&WPAN_CINFO_IDLE_RX, 0x8), (&WPAN_CINFO_SEC_CAPABLE, 0x40), (&WPAN_CINFO_ALLOC_ADDR, 0x80)])?; o += 1; } 2 => { seq_le(cx, b, o, &[(&WPAN_ASOC_ADDR, 2), (&WPAN_ASSOC_STATUS, 1)])?; o += 3; } 3 => { seq(cx, b, o, &[(&WPAN_DISASSOC_REASON, 1)])?; o += 1; } 8 => { seq_le(cx, b, o, &[(&WPAN_REALIGN_PAN, 2), (&WPAN_REALIGN_CADDR, 2), (&WPAN_REALIGN_CHANNEL, 1), (&WPAN_REALIGN_ADDR, 2)])?; o += 7; if o < b.len() { seq(cx, b, o, &[(&WPAN_REALIGN_CHANNEL_PAGE, 1)])?; o += 1; } } 9 => { cx.flags(b, o, 1, &[(&WPAN_GTSREQ_LENGTH, 0xf), (&WPAN_GTSREQ_DIRECTION, 0x10), (&WPAN_GTSREQ_TYPE, 0x20)])?; o += 1; } _ => {} } }
        _ => {}
    }
    foot(cx)?; let r = b.at(o.min(b.len())); if r.len() == 0 { return Ok(()); }
    if t == 1 && v < 2 && r.len() >= 8 && matches!(r.d[0], 0x08 | 0x09 | 0x0b | 0x44 | 0x45 | 0x48 | 0x49 | 0xc8) && r.d[1] & 0xc0 == 0 { cx.call(nwk, r); return Ok(()); }
    if t == 1 && cx.call_named("6lowpan", r) { return Ok(()); } let p = (cx.protocol, cx.info.clone()); cx.data(r); (cx.protocol, cx.info) = p; Ok(())
}
fn mlme<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0; while o + 2 <= b.len() { let h = b.le16(o)?; let long = h & 0x8000 != 0; let (l, id) = if long { ((h & 0x7ff) as usize, h >> 11 & 15) } else { ((h & 0xff) as usize, h >> 8 & 0x7f) }; b.bytes(o + 2, l)?; let p = o + 2;
        let g: &'static Field = match (long, id) { (false, 0x1a) => &WPAN_TSCH_TIME_SYNC, (false, 0x1b) => &WPAN_TSCH_SLOTFRAME, (false, 0x1c) => &WPAN_TSCH_TIMESLOT, (true, 9) => &WPAN_CHANNEL_HOPPING, _ => &WPAN_MLME_UNSUPPORTED }; cx.add(g, b, o, 2 + l, Value::None); cx.open(); seq_le(cx, b, o, &[(&WPAN_MLME_IE, 2)])?; cx.open(); if long { cx.bits_le(&WPAN_MLME_IE_TYPE, b, o, 2, 0x8000)?; cx.bits_le(&WPAN_MLME_IE_ID, b, o, 2, 0x7800)?; cx.bits_le(&WPAN_MLME_IE_LENGTH, b, o, 2, 0x7ff)?; } else { cx.flags_le(b, o, 2, &[(&WPAN_MLME_IE_TYPE, 0x8000), (&WPAN_MLME_IE_ID, 0x7f00), (&WPAN_MLME_IE_LENGTH, 0xff)])?; } cx.close();
        match (long, id) { (false, 0x1a) if l == 6 => { seq_le(cx, b, p, &[(&WPAN_TSCH_ASN, 5), (&WPAN_TSCH_JOIN_METRIC, 1)])?; } (false, 0x1c) if l >= 1 => { seq(cx, b, p, &[(&WPAN_TSCH_TIMESLOT_ID, 1)])?; } (true, 9) if l >= 1 => { seq(cx, b, p, &[(&WPAN_TSCH_HOPPING_SEQUENCE_ID, 1)])?; }
            (false, 0x1b) if l >= 1 => { let k = b.u8(p)?; seq(cx, b, p, &[(&WPAN_TSCH_SLOTFRAME_NUM, 1)])?; let mut q = p + 1; for _ in 0..k { let m = b.u8(q + 3)? as usize; seq_le(cx, b, q, &[(&WPAN_TSCH_SLOTFRAME_HANDLE, 1), (&WPAN_TSCH_SLOTFRAME_SIZE, 2), (&WPAN_TSCH_NB_LINKS, 1)])?; q += 4; for _ in 0..m { cx.add(&WPAN_TSCH_LINK_INFO, b, q, 5, Value::None); cx.open(); seq_le(cx, b, q, &[(&WPAN_TSCH_LINK_TIMESLOT, 2), (&WPAN_TSCH_CHANNEL_OFFSET, 2), (&WPAN_TSCH_LINK_OPTIONS, 1)])?; cx.open(); cx.flags(b, q + 4, 1, &[(&WPAN_TSCH_LINK_OPTIONS_TX, 0x1), (&WPAN_TSCH_LINK_OPTIONS_RX, 0x2), (&WPAN_TSCH_LINK_OPTIONS_SHARED, 0x4), (&WPAN_TSCH_LINK_OPTIONS_TIMEKEEPING, 0x8), (&WPAN_TSCH_LINK_OPTIONS_PRIORITY, 0x10)])?; cx.close(); cx.close(); q += 5; } } } _ => {} }
        cx.close(); o = p + l; }
    Ok(())
}
fn sec<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let c = b.u8(0)?; let mut o = 5; let n = 5 + if c & 0x20 != 0 { 8 } else { 0 } + (c >> 3 & 3 == 1) as usize; text!(cx, b, 0, n, "ZigBee Security Header"); cx.open(); seq(cx, b, 0, &[(&ZBEE_SEC_FIELD, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&ZBEE_SEC_SEC_LEVEL, 0x7), (&ZBEE_SEC_KEY_ID, 0x18), (&ZBEE_SEC_EXT_NONCE, 0x20), (&ZBEE_SEC_VERIFIED_FC, 0x40)])?; cx.close(); seq_le(cx, b, 1, &[(&ZBEE_SEC_COUNTER, 4)])?; if c & 0x20 != 0 { colon(cx, &ZBEE_SEC_SRC64, b, o, 8, true)?; o += 8; } if c >> 3 & 3 == 1 { seq(cx, b, o, &[(&ZBEE_SEC_KEY_SEQNO, 1)])?; o += 1; }
    let e = b.len().checked_sub(4).filter(|x| *x >= o).ok_or(Short)?; seq(cx, b, e, &[(&ZBEE_SEC_MIC, 4)])?; cx.close(); let p = (cx.protocol, cx.info.clone()); if e > o { cx.data(b.sub(o, e - o)); } (cx.protocol, cx.info) = p; Ok(())
}
fn nwk<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = b.le16(0)?; let (t, sm) = (f & 3, |v: u16| if v >= 0xfff8 { "Broadcast" } else { prefixed("", &format!("0x{v:04x}")) }); let nm = ZBEE_NWK_FRAME_TYPE.lookup(t as u64).unwrap_or("Reserved"); let (d, s) = (b.le16(2)?, b.le16(4)?); let ly = cx.layer(&ZBEE_NWK, b, b.len());
    label!(cx, ly, "ZigBee Network Layer {nm}, Dst: {}, Src: {}", sm(d), sm(s)); info!(cx, "{nm}, Dst: {}, Src: {}", sm(d), sm(s)); cx.src = Addr::Text(sm(s)); cx.dst = Addr::Text(sm(d));
    seq_le(cx, b, 0, &[(&ZBEE_NWK_FCF, 2)])?; cx.open(); cx.flags_le(b, 0, 2, &[(&ZBEE_NWK_FRAME_TYPE, 0x3), (&ZBEE_NWK_PROTO_VERSION, 0x3c), (&ZBEE_NWK_DISCOVERY, 0xc0), (&ZBEE_NWK_MULTICAST, 0x100), (&ZBEE_NWK_SECURITY, 0x200), (&ZBEE_NWK_SRC_ROUTE, 0x400), (&ZBEE_NWK_EXT_DST, 0x800), (&ZBEE_NWK_EXT_SRC, 0x1000), (&ZBEE_NWK_END_DEVICE_INITIATOR, 0x2000)])?; cx.close();
    let hid = |cx: &mut Cx<'a>, o: usize| -> R { cx.le(&ZBEE_NWK_ADDR, b, o, 2)?; let n = last(cx); cx.hide(n); Ok(()) }; seq_le(cx, b, 2, &[(&ZBEE_NWK_DST, 2)])?; hid(cx, 2)?; seq_le(cx, b, 4, &[(&ZBEE_NWK_SRC, 2)])?; hid(cx, 4)?; seq(cx, b, 6, &[(&ZBEE_NWK_RADIUS, 1), (&ZBEE_NWK_SEQNO, 1)])?; let mut o = 8;
    for (m, x) in [(0x800, &ZBEE_NWK_DST64), (0x1000, &ZBEE_NWK_SRC64)] { if f & m != 0 { colon(cx, x, b, o, 8, true)?; colon(cx, &ZBEE_NWK_ADDR64, b, o, 8, true)?; if cx.mode != Mode::Index { let n = last(cx); cx.hide(n); } o += 8; } }
    if f & 0x100 != 0 { seq(cx, b, o, &[(&ZBEE_NWK_MULTICAST_CF, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&ZBEE_NWK_MULTICAST_MODE, 0x3), (&ZBEE_NWK_MULTICAST_RADIUS, 0x1c), (&ZBEE_NWK_MULTICAST_MAX_RADIUS, 0xe0)])?; cx.close(); o += 1; }
    if f & 0x400 != 0 { let k = b.u8(o)?; seq(cx, b, o, &[(&ZBEE_NWK_RELAY_COUNT, 1), (&ZBEE_NWK_RELAY_INDEX, 1)])?; o += 2; for _ in 0..k { seq_le(cx, b, o, &[(&ZBEE_NWK_RELAY, 2)])?; o += 2; } }
    let r = b.at(o); if f & 0x200 != 0 {  return sec(cx, r); }
    match t { 0 => { cx.call(aps, r); Ok(()) } 1 => ncmd(cx, r, d, s), _ => { cx.data(r); Ok(()) } }
}
fn ncmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>, _d: u16, s: u16) -> R {
    let c = b.u8(0)?; let n = text!(cx, b, 0, b.len(), "Command Frame: {}", name(&ZBEE_NWK_CMD_ID, c as u64)); let _ = n; cx.open(); seq(cx, b, 0, &[(&ZBEE_NWK_CMD_ID, 1)])?; if let Some(x) = ZBEE_NWK_CMD_ID.lookup(c as u64) { info!(cx, "{x}"); } let b = b.at(1);
    match c {
        1 => { let f = b.u8(0)?; seq(cx, b, 0, &[(&ZBEE_NWK_CMD_ROUTE_OPTS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_ROUTE_OPTS_MCAST, 0x40), (&ZBEE_NWK_CMD_ROUTE_OPTS_DEST_EXT, 0x20), (&ZBEE_NWK_CMD_ROUTE_OPTS_MANY2ONE, 0x18)])?; cx.close(); seq_le(cx, b, 1, &[(&ZBEE_NWK_CMD_ROUTE_ID, 1), (&ZBEE_NWK_CMD_ROUTE_DEST, 2), (&ZBEE_NWK_CMD_ROUTE_COST, 1)])?; if f & 0x20 != 0 { colon(cx, &ZBEE_NWK_CMD_ROUTE_DEST_EXT, b, 5, 8, true)?; } if f & 0x18 != 0 { info!(cx, "Many-to-One Route Request"); } info_add!(cx, ", Dst: 0x{:04x}, Src: 0x{s:04x}", b.le16(2)?); }
        2 => { let f = b.u8(0)?; seq(cx, b, 0, &[(&ZBEE_NWK_CMD_ROUTE_OPTS, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_ROUTE_OPTS_MCAST, 0x40), (&ZBEE_NWK_CMD_ROUTE_OPTS_RESP_EXT, 0x20), (&ZBEE_NWK_CMD_ROUTE_OPTS_ORIG_EXT, 0x10)])?; cx.close(); seq_le(cx, b, 1, &[(&ZBEE_NWK_CMD_ROUTE_ID, 1), (&ZBEE_NWK_CMD_ROUTE_ORIG, 2), (&ZBEE_NWK_CMD_ROUTE_RESP, 2), (&ZBEE_NWK_CMD_ROUTE_COST, 1)])?; let mut o = 7; if f & 0x10 != 0 { colon(cx, &ZBEE_NWK_CMD_ROUTE_ORIG_EXT, b, o, 8, true)?; o += 8; } if f & 0x20 != 0 { colon(cx, &ZBEE_NWK_CMD_ROUTE_RESP_EXT, b, o, 8, true)?; } info_add!(cx, ", Responder: 0x{:04x}, Originator: 0x{:04x}", b.le16(4)?, b.le16(2)?); }
        3 => { seq_le(cx, b, 0, &[(&ZBEE_NWK_CMD_STATUS, 1), (&ZBEE_NWK_CMD_ROUTE_DEST, 2)])?; info_add!(cx, ", 0x{:04x}: {}", b.le16(1)?, name(&ZBEE_NWK_CMD_STATUS, b.u8(0)? as u64)); }
        4 => { cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_LEAVE_REJOIN, 0x20), (&ZBEE_NWK_CMD_LEAVE_REQUEST, 0x40), (&ZBEE_NWK_CMD_LEAVE_CHILDREN, 0x80)])?; }
        5 => { let k = b.u8(0)? as usize; seq(cx, b, 0, &[(&ZBEE_NWK_CMD_RELAY_COUNT, 1)])?; for i in 0..k { seq_le(cx, b, 1 + i * 2, &[(&ZBEE_NWK_CMD_RELAY_DEVICE, 2)])?; } info_add!(cx, ", Dst: 0x{_d:04x}"); }
        6 => { seq(cx, b, 0, &[(&ZBEE_NWK_CMD_CINFO, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_CINFO_ALT_COORD, 0x1), (&ZBEE_NWK_CMD_CINFO_FFD, 0x2), (&ZBEE_NWK_CMD_CINFO_POWER, 0x4), (&ZBEE_NWK_CMD_CINFO_ON_IDLE, 0x8), (&ZBEE_NWK_CMD_CINFO_SECURITY, 0x40), (&ZBEE_NWK_CMD_CINFO_ALLOC, 0x80)])?; cx.close(); info_add!(cx, ", Device: 0x{s:04x}"); }
        7 => { seq_le(cx, b, 0, &[(&ZBEE_NWK_CMD_ADDR, 2), (&ZBEE_NWK_CMD_REJOIN_STATUS, 1)])?; info_add!(cx, ", New Address: 0x{:04x}", b.le16(0)?); }
        8 => { let k = (b.u8(0)? & 31) as usize; cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_LINK_LAST, 0x40), (&ZBEE_NWK_CMD_LINK_FIRST, 0x20), (&ZBEE_NWK_CMD_LINK_COUNT, 0x1f)])?; for i in 0..k { seq_le(cx, b, 1 + i * 3, &[(&ZBEE_NWK_CMD_LINK_ADDRESS, 2)])?; cx.flags(b, 3 + i * 3, 1, &[(&ZBEE_NWK_CMD_LINK_INCOMING_COST, 0x7), (&ZBEE_NWK_CMD_LINK_OUTGOING_COST, 0x70)])?; } }
        9 => { let k = (b.u8(0)? & 31) as usize; cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_REPORT_TYPE, 0xe0), (&ZBEE_NWK_CMD_REPORT_COUNT, 0x1f)])?; colon(cx, &ZBEE_NWK_CMD_EPID, b, 1, 8, true)?; for i in 0..k { seq_le(cx, b, 9 + i * 2, &[(&ZBEE_NWK_PANID, 2)])?; } } 10 => { cx.flags(b, 0, 1, &[(&ZBEE_NWK_CMD_UPDATE_TYPE, 0xe0), (&ZBEE_NWK_CMD_UPDATE_COUNT, 0x1f)])?; colon(cx, &ZBEE_NWK_CMD_EPID, b, 1, 8, true)?; seq_le(cx, b, 9, &[(&ZBEE_NWK_CMD_UPDATE_ID, 1), (&ZBEE_NWK_PANID, 2)])?; }
        11 => { seq(cx, b, 0, &[(&ZBEE_NWK_CMD_ED_TMO_REQ, 1), (&ZBEE_NWK_CMD_ED_CONFIG, 1)])?; } 12 => { seq(cx, b, 0, &[(&ZBEE_NWK_CMD_ED_TMO_RSP_STATUS, 1), (&ZBEE_NWK_CMD_ED_PRNT_INFO, 1)])?; cx.open(); cx.flags(b, 1, 1, &[(&ZBEE_NWK_CMD_ED_PRNT_INFO_MAC_DATA_POLL_KEEPALIVE, 0x1), (&ZBEE_NWK_CMD_ED_PRNT_INFO_ED_TMO_REQ_KEEPALIVE, 0x2), (&ZBEE_NWK_CMD_POWER_NEGOTIATION_SUPPORTED, 0x4)])?; cx.close(); }
        _ => {}
    }
    cx.close(); Ok(())
}
fn aps<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = b.u8(0)?; let (t, dv) = (f & 3, f >> 2 & 3); let nm = name(&ZBEE_APS_TYPE, t as u64); let ly = cx.layer(&ZBEE_APS, b, b.len()); info!(cx, "APS: {nm}"); cx.be(&ZBEE_APS_FCF_X, b, 0, 1)?; let n = last(cx); label!(cx, n, "Frame Control Field: {nm} (0x{f:02x})"); cx.open(); cx.flags(b, 0, 1, &[(&ZBEE_APS_TYPE, 0x3), (&ZBEE_APS_DELIVERY, 0xc)])?; if t == 2 { cx.flags(b, 0, 1, &[(&ZBEE_APS_ACK_FORMAT, 0x10)])?; } cx.flags(b, 0, 1, &[(&ZBEE_APS_SECURITY, 0x20), (&ZBEE_APS_ACK_REQ, 0x40), (&ZBEE_APS_EXT_HEADER, 0x80)])?; cx.close(); let mut o = 1;
    let mut s = format!("ZigBee Application Support Layer {nm}"); let (mut zdp, mut hasc) = (false, false);
    if t == 0 || t == 2 && f & 16 == 0 {
        if dv == 3 { info_add!(cx, ", Group: 0x{:04x}", b.le16(o)?); s += &format!(", Group: 0x{:04x}", b.le16(o)?); seq_le(cx, b, o, &[(&ZBEE_APS_GROUP, 2)])?; o += 2; } else { let d = b.u8(o)?; info_add!(cx, ", Dst Endpt: {d}"); s += &format!(", Dst Endpt: {d}"); seq(cx, b, o, &[(&ZBEE_APS_DST, 1)])?; o += 1; }
        zdp = b.le16(o + 2)? == 0; hasc = true; cx.le(if zdp { &ZBEE_APS_ZDP_CLUSTER } else { &ZBEE_APS_CLUSTER }, b, o, 2)?; let e = b.u8(o + 4)?; seq_le(cx, b, o + 2, &[(&ZBEE_APS_PROFILE, 2), (&ZBEE_APS_SRC, 1)])?; o += 5; info_add!(cx, ", Src Endpt: {e}"); s += &format!(", Src Endpt: {e}");
    }
    label!(cx, ly, "{s}"); let _ = (zdp, hasc); seq(cx, b, o, &[(&ZBEE_APS_COUNTER, 1)])?; o += 1;
    if f & 0x80 != 0 { let k = b.u8(o)? & 3; cx.flags(b, o, 1, &[(&ZBEE_APS_FRAGMENTATION, 0x3)])?; o += 1; if k != 0 { seq(cx, b, o, &[(&ZBEE_APS_BLOCK, 1)])?; o += 1; if t == 2 { seq(cx, b, o, &[(&ZBEE_APS_BLOCK_ACKS, 1)])?; o += 1; } } }
    let r = b.at(o); if f & 0x20 != 0 { return sec(cx, r); } if t == 1 { let c = r.u8(0)?; text!(cx, r, 0, r.len(), "Command Frame: {}", name(&ZBEE_APS_CMD_ID, c as u64)); cx.open(); seq(cx, r, 0, &[(&ZBEE_APS_CMD_ID, 1)])?; if let Some(x) = ZBEE_APS_CMD_ID.lookup(c as u64) { info!(cx, "{x}"); } match c { 5 => { let k = r.u8(1)?; seq(cx, r, 1, &[(&ZBEE_APS_CMD_KEY_TYPE, 1), (&ZBEE_APS_CMD_KEY, 16)])?; if matches!(k, 1 | 5) { seq(cx, r, 18, &[(&ZBEE_APS_CMD_SEQNO, 1)])?; colon(cx, &ZBEE_APS_CMD_DST, r, 19, 8, true)?; colon(cx, &ZBEE_APS_CMD_SRC, r, 27, 8, true)?; } } 6 => { colon(cx, &ZBEE_APS_CMD_DEVICE, r, 1, 8, true)?; seq_le(cx, r, 9, &[(&ZBEE_APS_CMD_ADDR, 2), (&ZBEE_APS_CMD_UPDATE_STATUS, 1)])?; } 7 => { colon(cx, &ZBEE_APS_CMD_DEVICE, r, 1, 8, true)?; } 8 => { seq(cx, r, 1, &[(&ZBEE_APS_CMD_KEY_TYPE, 1)])?; } 9 => { seq(cx, r, 1, &[(&ZBEE_APS_CMD_SEQNO, 1)])?; } _ => {} } cx.close(); return Ok(()); }
    if r.len() > 0 { let p = (cx.protocol, cx.info.clone()); cx.data(r); (cx.protocol, cx.info) = p; } Ok(())
}
