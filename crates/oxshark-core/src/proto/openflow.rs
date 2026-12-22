//! OpenFlow 1.0 and 1.3 controller channel.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    OPENFLOW_VERSION = hex("openflow.version", "Version", 2).vals(&[(1, "1.0"), (4, "1.3")]);
    OPENFLOW_FLOW_STATS = boolean("openflow.flow_stats", "Flow statistics");
    OPENFLOW_TABLE_STATS = boolean("openflow.table_stats", "Table statistics");
    OPENFLOW_PORT_STATS = boolean("openflow.port_stats", "Port statistics");
    OPENFLOW_GROUP_STATS = boolean("openflow.group_stats", "Group statistics");
    OPENFLOW_IP_REASM = boolean("openflow.ip_reasm", "Can reassemble IP fragments");
    OPENFLOW_QUEUE_STATS = boolean("openflow.queue_stats", "Queue statistics");
    OPENFLOW_PORT_BLOCKED = boolean("openflow.port_blocked", "Switch will block looping ports");
    OPENFLOW_PORT_DOWN = boolean("openflow.port_down", "Port is administratively down");
    OPENFLOW_NO_STP = boolean("openflow.no_stp", "Disable 802.1D spanning tree on port");
    OPENFLOW_NO_RECV = boolean("openflow.no_recv", "Drop all packets except 802.1D spanning tree packets");
    OPENFLOW_NO_RECV_STP = boolean("openflow.no_recv_stp", "Drop received 802.1D STP packets");
    OPENFLOW_NO_FLOOD = boolean("openflow.no_flood", "Do not include this port when flooding");
    OPENFLOW_NO_FWD = boolean("openflow.no_fwd", "Drop packets forwarded to port");
    OPENFLOW_NO_PACKET_IN = boolean("openflow.no_packet_in", "Do not send packet-in msgs for port");
    OPENFLOW_LINK_DOWN = boolean("openflow.link_down", "No physical link present");
    OPENFLOW_V4_FLOWMOD_FLAGS_SEND_FLOW_REM = boolean("openflow_v4.flowmod.flags.send_flow_rem", "Send flow removed");
    OPENFLOW_V4_FLOWMOD_FLAGS_CHECK_OVERLAP = boolean("openflow_v4.flowmod.flags.check_overlap", "Check overlap");
    OPENFLOW_V4_FLOWMOD_FLAGS_RESET_COUNTS = boolean("openflow_v4.flowmod.flags.reset_counts", "Reset counts");
    OPENFLOW_V4_FLOWMOD_FLAGS_NO_PACKET_COUNTS = boolean("openflow_v4.flowmod.flags.no_packet_counts", "Don't count packets");
    OPENFLOW_V4_FLOWMOD_FLAGS_NO_BYTE_COUNTS = boolean("openflow_v4.flowmod.flags.no_byte_counts", "Don't count bytes");
    OPENFLOW_V4_MULTIPART_REQUEST_FLAGS_MORE = hex("openflow_v4.multipart_request.flags.more", "OFPMPF_REQ_MORE", 4);
    OPENFLOW_V4_MULTIPART_REPLY_FLAGS_MORE = hex("openflow_v4.multipart_reply.flags.more", "OFPMPF_REPLY_MORE", 4);
    OPENFLOW_V4_OXM_FIELD = uint("openflow_v4.oxm.field", "Field");
    OPENFLOW_V4_OXM_HM = boolean("openflow_v4.oxm.hm", "Has mask");
    OPENFLOW_V4_OXM_VALUE_VLAN_PRESENT = boolean("openflow_v4.oxm.value_vlan_present", "OFPVID_PRESENT");
    OPENFLOW_V4_OXM_VALUE_VLAN_VID = uint("openflow_v4.oxm.value_vlan_vid", "Value");
    OPENFLOW_1_0_TYPE = uint("openflow_1_0.type", "Type").vals(&T1);
    OPENFLOW_LENGTH = uint("openflow.length", "Length");
    OPENFLOW_XID = uint("openflow.xid", "Transaction ID");
    OPENFLOW_DATAPATH_ID = hex("openflow.datapath_id", "Datapath unique ID", 16);
    OPENFLOW_DATAPATH_IMP = hex("openflow.datapath_imp", "Implementers part", 4);
    OPENFLOW_DATAPATH_MAC = mac("openflow.datapath_mac", "MAC addr");
    OPENFLOW_N_BUFFERS = uint("openflow.n_buffers", "n_buffers");
    OPENFLOW_N_TABLES = uint("openflow.n_tables", "n_tables");
    OPENFLOW_FEATURES_REPLY_PAD = bytes("openflow.features_reply.pad", "Pad");
    OPENFLOW_CAPABILITIES = hex("openflow.capabilities", "capabilities", 8);
    OPENFLOW_ACTIONS = hex("openflow.actions", "actions", 8);
    OPENFLOW_CONFIG_FLAGS = hex("openflow.config_flags", "Config flags", 4);
    OPENFLOW_MISS_SEND_LEN = hex("openflow.miss_send_len", "Max bytes of packet", 4);
    OPENFLOW_BUFFER_ID = hex("openflow.buffer_id", "Buffer Id", 8);
    OPENFLOW_TOTAL_LEN = uint("openflow.total_len", "Total length");
    OPENFLOW_IN_PORT = uint("openflow.in_port", "In port");
    OPENFLOW_REASON = uint("openflow.reason", "Reason");
    OPENFLOW_PKT_IN_PAD = bytes("openflow.pkt_in.pad", "Pad");
    OPENFLOW_FLOW_REMOVED_COOKIE = hex("openflow.flow_removed.cookie", "Cookie", 16);
    OPENFLOW_FLOW_REMOVED_PRIORITY = uint("openflow.flow_removed.priority", "Priority");
    OPENFLOW_FLOW_REMOVED_REASON = uint("openflow.flow_removed.reason", "Reason");
    OPENFLOW_FLOW_REMOVED_PAD1 = hex("openflow.flow_removed.pad1", "Pad1", 2);
    OPENFLOW_FLOW_REMOVED_DURATION_SEC = uint("openflow.flow_removed.duration_sec", "Duration sec");
    OPENFLOW_FLOW_REMOVED_DURATION_NSEC = uint("openflow.flow_removed.duration_nsec", "Duration nsec");
    OPENFLOW_FLOW_REMOVED_IDLE_TIMEOUT = uint("openflow.flow_removed.idle_timeout", "Idle timeout");
    OPENFLOW_FLOW_REMOVED_PAD2 = hex("openflow.flow_removed.pad2", "Pad2", 4);
    OPENFLOW_FLOW_REMOVED_PACKET_COUNT = uint("openflow.flow_removed.packet_count", "Packet count");
    OPENFLOW_FLOW_REMOVED_BYTE_COUNT = uint("openflow.flow_removed.byte_count", "Byte count");
    OPENFLOW_ACTIONS_LEN = uint("openflow.actions_len", "Actions length");
    OPENFLOW_COOKIE = hex("openflow.cookie", "Cookie", 16);
    OPENFLOW_COMMAND = uint("openflow.command", "Command");
    OPENFLOW_IDLE_TIMEOUT = uint("openflow.idle_timeout", "Idle time-out");
    OPENFLOW_HARD_TIMEOUT = uint("openflow.hard_timeout", "hard time-out");
    OPENFLOW_PRIORITY = uint("openflow.priority", "Priority");
    OPENFLOW_OUT_PORT = uint("openflow.out_port", "Out port");
    OPENFLOW_FLAGS = uint("openflow.flags", "Flags");
    OPENFLOW_STATS_TYPE = uint("openflow.stats.type", "Type");
    OPENFLOW_PORT_NO = uint("openflow.port_no", "Port number");
    OPENFLOW_HW_ADD = mac("openflow.hw_add", "HW Address");
    OPENFLOW_PORT_CONFIG = hex("openflow.port_config", "Config flags", 8);
    OPENFLOW_PORT_STATE = hex("openflow.port_state", "State flags", 8);
    OPENFLOW_PORT_CURR = hex("openflow.port_curr", "Current features", 8);
    OPENFLOW_PORT_ADVERTISED = hex("openflow.port_advertised", "Advertised features", 8);
    OPENFLOW_PORT_SUPPORTED = hex("openflow.port_supported", "Features supported", 8);
    OPENFLOW_PORT_PEER = hex("openflow.port_peer", "Features advertised by peer", 8);
    OPENFLOW_WILDCARDS = uint("openflow.wildcards", "Wildcards");
    OPENFLOW_ETH_SRC = mac("openflow.eth_src", "Ethernet source address");
    OPENFLOW_ETH_DST = mac("openflow.eth_dst", "Ethernet destination address");
    OPENFLOW_DL_VLAN = uint("openflow.dl_vlan", "Input VLAN id");
    OPENFLOW_DL_VLAN_PCP = uint("openflow.dl_vlan_pcp", "Input VLAN priority");
    OPENFLOW_OFP_MATCH_PAD = bytes("openflow.ofp_match.pad", "Pad");
    OPENFLOW_OFP_MATCH_DL_TYPE = uint("openflow.ofp_match.dl_type", "Dl type");
    OPENFLOW_OFP_MATCH_TOS = uint("openflow.ofp_match.tos", "IP ToS");
    OPENFLOW_OFP_MATCH_NW_PROTO = uint("openflow.ofp_match.nw_proto", "IP protocol");
    OPENFLOW_OFP_MATCH_SOURCE_ADDR = ipv4("openflow.ofp_match.source_addr", "Source Address");
    OPENFLOW_OFP_MATCH_DEST_ADDR = ipv4("openflow.ofp_match.dest_addr", "Destination Address");
    OPENFLOW_OFP_MATCH_SOURCE_PORT = uint("openflow.ofp_match.source_port", "Source Port");
    OPENFLOW_OFP_MATCH_DEST_PORT = uint("openflow.ofp_match.dest_port", "Destination Port");
    OPENFLOW_ACTION_TYP = uint("openflow.action_typ", "Actions type");
    OPENFLOW_ACTION_LEN = uint("openflow.action_len", "Action length");
    OPENFLOW_OUTPUT_PORT = uint("openflow.output_port", "Output port");
    OPENFLOW_MAX_LEN = uint("openflow.max_len", "Max length");
    OPENFLOW_V4_VERSION = hex("openflow_v4.version", "Version", 2).vals(&[(1, "1.0"), (2, "1.1"), (3, "1.2"), (4, "1.3"), (5, "1.4"), (6, "1.5")]);
    OPENFLOW_V4_TYPE = uint("openflow_v4.type", "Type").vals(&T4);
    OPENFLOW_V4_LENGTH = uint("openflow_v4.length", "Length");
    OPENFLOW_V4_XID = uint("openflow_v4.xid", "Transaction ID");
    OPENFLOW_V4_HELLO_ELEMENT_TYPE = uint("openflow_v4.hello_element.type", "Type").vals(&[(1, "OFPHET_VERSIONBITMAP")]);
    OPENFLOW_V4_HELLO_ELEMENT_LENGTH = uint("openflow_v4.hello_element.length", "Length");
    OPENFLOW_V4_HELLO_ELEMENT_VERSION_BITMAP = bytes("openflow_v4.hello_element.version.bitmap", "Bitmap");
    OPENFLOW_V4_ERROR_TYPE = uint("openflow_v4.error.type", "Type").vals(&[(0, "OFPET_HELLO_FAILED"), (1, "OFPET_BAD_REQUEST"), (2, "OFPET_BAD_ACTION"), (3, "OFPET_BAD_INSTRUCTION"), (4, "OFPET_BAD_MATCH"), (5, "OFPET_FLOW_MOD_FAILED"), (6, "OFPET_GROUP_MOD_FAILED"), (7, "OFPET_PORT_MOD_FAILED"), (8, "OFPET_TABLE_MOD_FAILED"), (9, "OFPET_QUEUE_OP_FAILED"), (10, "OFPET_SWITCH_CONFIG_FAILED"), (11, "OFPET_ROLE_REQUEST_FAILED"), (12, "OFPET_METER_MOD_FAILED"), (13, "OFPET_TABLE_FEATURES_FAILED"), (0xffff, "OFPET_EXPERIMENTER")]);
    OPENFLOW_V4_ERROR_CODE = uint("openflow_v4.error.code", "Code");
    OPENFLOW_V4_ERROR_DATA_BODY = bytes("openflow_v4.error.data.body", "Body");
    OPENFLOW_V4_ECHO_DATA = bytes("openflow_v4.echo.data", "Data");
    OPENFLOW_V4_SWITCH_FEATURES_DATAPATH_ID = hex("openflow_v4.switch_features.datapath_id", "datapath_id", 16);
    OPENFLOW_V4_SWITCH_FEATURES_N_BUFFERS = uint("openflow_v4.switch_features.n_buffers", "n_buffers");
    OPENFLOW_V4_SWITCH_FEATURES_N_TABLES = uint("openflow_v4.switch_features.n_tables", "n_tables");
    OPENFLOW_V4_SWITCH_FEATURES_AUXILIARY_ID = uint("openflow_v4.switch_features.auxiliary_id", "auxiliary_id");
    OPENFLOW_V4_SWITCH_FEATURES_CAPABILITIES = hex("openflow_v4.switch_features.capabilities", "capabilities", 8);
    OPENFLOW_V4_SWITCH_CONFIG_FLAGS = hex("openflow_v4.switch_config.flags", "Flags", 4);
    OPENFLOW_V4_SWITCH_CONFIG_MISS_SEND_LEN = uint("openflow_v4.switch_config.miss_send_len", "Miss send length");
    OPENFLOW_V4_PACKET_IN_BUFFER_ID = uint("openflow_v4.packet_in.buffer_id", "Buffer ID");
    OPENFLOW_V4_PACKET_IN_TOTAL_LEN = uint("openflow_v4.packet_in.total_len", "Total length");
    OPENFLOW_V4_PACKET_IN_REASON = uint("openflow_v4.packet_in.reason", "Reason").vals(&[(0, "OFPR_NO_MATCH"), (1, "OFPR_ACTION"), (2, "OFPR_INVALID_TTL")]);
    OPENFLOW_V4_PACKET_IN_TABLE_ID = uint("openflow_v4.packet_in.table_id", "Table ID");
    OPENFLOW_V4_PACKET_IN_COOKIE = hex("openflow_v4.packet_in.cookie", "Cookie", 16);
    OPENFLOW_V4_PACKET_IN_PAD = bytes("openflow_v4.packet_in.pad", "Pad");
    OPENFLOW_V4_PACKET_OUT_BUFFER_ID = uint("openflow_v4.packet_out.buffer_id", "Buffer ID");
    OPENFLOW_V4_PACKET_OUT_IN_PORT = uint("openflow_v4.packet_out.in_port", "In port");
    OPENFLOW_V4_PACKET_OUT_ACTS_LEN = uint("openflow_v4.packet_out.acts_len", "Actions length");
    OPENFLOW_V4_PACKET_OUT_PAD = bytes("openflow_v4.packet_out.pad", "Pad");
    OPENFLOW_V4_FLOWMOD_COOKIE = hex("openflow_v4.flowmod.cookie", "Cookie", 16);
    OPENFLOW_V4_FLOWMOD_COOKIE_MASK = hex("openflow_v4.flowmod.cookie_mask", "Cookie mask", 16);
    OPENFLOW_V4_FLOWMOD_TABLE_ID = uint("openflow_v4.flowmod.table_id", "Table ID");
    OPENFLOW_V4_FLOWMOD_COMMAND = uint("openflow_v4.flowmod.command", "Command").vals(&[(0, "OFPFC_ADD"), (1, "OFPFC_MODIFY"), (2, "OFPFC_MODIFY_STRICT"), (3, "OFPFC_DELETE"), (4, "OFPFC_DELETE_STRICT")]);
    OPENFLOW_V4_FLOWMOD_IDLE_TIMEOUT = uint("openflow_v4.flowmod.idle_timeout", "Idle timeout");
    OPENFLOW_V4_FLOWMOD_HARD_TIMEOUT = uint("openflow_v4.flowmod.hard_timeout", "Hard timeout");
    OPENFLOW_V4_FLOWMOD_PRIORITY = uint("openflow_v4.flowmod.priority", "Priority");
    OPENFLOW_V4_FLOWMOD_BUFFER_ID = uint("openflow_v4.flowmod.buffer_id", "Buffer ID");
    OPENFLOW_V4_FLOWMOD_OUT_PORT = uint("openflow_v4.flowmod.out_port", "Out port");
    OPENFLOW_V4_FLOWMOD_OUT_GROUP = uint("openflow_v4.flowmod.out_group", "Out group");
    OPENFLOW_V4_FLOWMOD_FLAGS = hex("openflow_v4.flowmod.flags", "Flags", 4);
    OPENFLOW_V4_FLOWMOD_PAD = bytes("openflow_v4.flowmod.pad", "Pad");
    OPENFLOW_V4_GROUPMOD_COMMAND = uint("openflow_v4.groupmod.command", "Command");
    OPENFLOW_V4_GROUPMOD_TYPE = uint("openflow_v4.groupmod.type", "Type");
    OPENFLOW_V4_GROUPMOD_PAD = bytes("openflow_v4.groupmod.pad", "Pad");
    OPENFLOW_V4_GROUPMOD_GROUP_ID = uint("openflow_v4.groupmod.group_id", "Group ID");
    OPENFLOW_V4_BUCKET_LENGTH = uint("openflow_v4.bucket.length", "Length");
    OPENFLOW_V4_BUCKET_WEIGHT = uint("openflow_v4.bucket.weight", "Weight");
    OPENFLOW_V4_BUCKET_WATCH_PORT = uint("openflow_v4.bucket.watch_port", "Watch port");
    OPENFLOW_V4_BUCKET_WATCH_GROUP = uint("openflow_v4.bucket.watch_group", "Watch group");
    OPENFLOW_V4_BUCKET_PAD = bytes("openflow_v4.bucket.pad", "Pad");
    OPENFLOW_V4_MULTIPART_REQUEST_TYPE = uint("openflow_v4.multipart_request.type", "Type").vals(&MP);
    OPENFLOW_V4_MULTIPART_REQUEST_FLAGS = hex("openflow_v4.multipart_request.flags", "Flags", 4);
    OPENFLOW_V4_MULTIPART_REQUEST_PAD = bytes("openflow_v4.multipart_request.pad", "Pad");
    OPENFLOW_V4_MULTIPART_REPLY_TYPE = uint("openflow_v4.multipart_reply.type", "Type").vals(&MP);
    OPENFLOW_V4_MULTIPART_REPLY_FLAGS = hex("openflow_v4.multipart_reply.flags", "Flags", 4);
    OPENFLOW_V4_MULTIPART_REPLY_PAD = bytes("openflow_v4.multipart_reply.pad", "Pad");
    OPENFLOW_V4_MATCH_TYPE = uint("openflow_v4.match.type", "Type").vals(&[(0, "OFPMT_STANDARD"), (1, "OFPMT_OXM")]);
    OPENFLOW_V4_MATCH_LENGTH = uint("openflow_v4.match.length", "Length");
    OPENFLOW_V4_MATCH_PAD = bytes("openflow_v4.match.pad", "Pad");
    OPENFLOW_V4_OXM_CLASS = hex("openflow_v4.oxm.class", "Class", 4).vals(&[(0, "OFPXMC_NXM_0"), (1, "OFPXMC_NXM_1"), (0x8000, "OFPXMC_OPENFLOW_BASIC"), (0xffff, "OFPXMC_EXPERIMENTER")]);
    OPENFLOW_V4_OXM_LENGTH = uint("openflow_v4.oxm.length", "Length");
    OPENFLOW_V4_OXM_VALUE_UINT32 = uint("openflow_v4.oxm.value_uint32", "Value");
    OPENFLOW_V4_OXM_VALUE_ETHERADDR = mac("openflow_v4.oxm.value_etheraddr", "Value");
    OPENFLOW_V4_OXM_ETHER_MASK = mac("openflow_v4.oxm.ether_mask", "Mask");
    OPENFLOW_V4_OXM_VALUE_ETHERTYPE = hex("openflow_v4.oxm.value_ethertype", "Value", 4);
    OPENFLOW_V4_OXM_VALUE_IPV4ADDR = ipv4("openflow_v4.oxm.value_ipv4addr", "Value");
    OPENFLOW_V4_OXM_IPV4_MASK = ipv4("openflow_v4.oxm.ipv4_mask", "Mask");
    OPENFLOW_V4_OXM_VALUE_UINT16 = uint("openflow_v4.oxm.value_uint16", "Value");
    OPENFLOW_V4_OXM_VALUE_IPV6ADDR = ipv6("openflow_v4.oxm.value_ipv6addr", "Value");
    OPENFLOW_V4_OXM_VALUE = bytes("openflow_v4.oxm.value", "Value");
    OPENFLOW_V4_OXM_MASK = bytes("openflow_v4.oxm.mask", "Mask");
    OPENFLOW_V4_ACTION_TYPE = uint("openflow_v4.action.type", "Type").vals(&[(0, "OFPAT_OUTPUT"), (11, "OFPAT_COPY_TTL_OUT"), (12, "OFPAT_COPY_TTL_IN"), (15, "OFPAT_SET_MPLS_TTL"), (16, "OFPAT_DEC_MPLS_TTL"), (17, "OFPAT_PUSH_VLAN"), (18, "OFPAT_POP_VLAN"), (19, "OFPAT_PUSH_MPLS"), (20, "OFPAT_POP_MPLS"), (21, "OFPAT_SET_QUEUE"), (22, "OFPAT_GROUP"), (23, "OFPAT_SET_NW_TTL"), (24, "OFPAT_DEC_NW_TTL"), (25, "OFPAT_SET_FIELD"), (26, "OFPAT_PUSH_PBB"), (27, "OFPAT_POP_PBB"), (0xffff, "OFPAT_EXPERIMENTER")]);
    OPENFLOW_V4_ACTION_LENGTH = uint("openflow_v4.action.length", "Length");
    OPENFLOW_V4_ACTION_OUTPUT_PORT = uint("openflow_v4.action.output.port", "Port");
    OPENFLOW_V4_ACTION_OUTPUT_MAX_LEN = uint("openflow_v4.action.output.max_len", "Max length");
    OPENFLOW_V4_ACTION_OUTPUT_PAD = bytes("openflow_v4.action.output.pad", "Pad");
    OPENFLOW_V4_ACTION_COPY_TTL_OUT_PAD = bytes("openflow_v4.action.copy_ttl_out.pad", "Pad");
    OPENFLOW_V4_ACTION_COPY_TTL_IN_PAD = bytes("openflow_v4.action.copy_ttl_in.pad", "Pad");
    OPENFLOW_V4_ACTION_SET_MPLS_TTL_TTL = uint("openflow_v4.action.set_mpls_ttl.ttl", "TTL");
    OPENFLOW_V4_ACTION_SET_MPLS_TTL_PAD = bytes("openflow_v4.action.set_mpls_ttl.pad", "Pad");
    OPENFLOW_V4_ACTION_DEC_MPLS_TTL_PAD = bytes("openflow_v4.action.dec_mpls_ttl.pad", "Pad");
    OPENFLOW_V4_ACTION_PUSH_VLAN_ETHERTYPE = hex("openflow_v4.action.push_vlan.ethertype", "Ethertype", 4);
    OPENFLOW_V4_ACTION_PUSH_VLAN_PAD = bytes("openflow_v4.action.push_vlan.pad", "Pad");
    OPENFLOW_V4_ACTION_POP_VLAN_PAD = bytes("openflow_v4.action.pop_vlan.pad", "Pad");
    OPENFLOW_V4_ACTION_PUSH_MPLS_ETHERTYPE = hex("openflow_v4.action.push_mpls.ethertype", "Ethertype", 4);
    OPENFLOW_V4_ACTION_PUSH_MPLS_PAD = bytes("openflow_v4.action.push_mpls.pad", "Pad");
    OPENFLOW_V4_ACTION_POP_MPLS_ETHERTYPE = hex("openflow_v4.action.pop_mpls.ethertype", "Ethertype", 4);
    OPENFLOW_V4_ACTION_POP_MPLS_PAD = bytes("openflow_v4.action.pop_mpls.pad", "Pad");
    OPENFLOW_V4_ACTION_SET_QUEUE_QUEUE_ID = uint("openflow_v4.action.set_queue.queue_id", "Queue ID");
    OPENFLOW_V4_ACTION_GROUP_GROUP_ID = uint("openflow_v4.action.group.group_id", "Group ID");
    OPENFLOW_V4_ACTION_SET_NW_TTL_TTL = uint("openflow_v4.action.set_nw_ttl.ttl", "TTL");
    OPENFLOW_V4_ACTION_SET_NW_TTL_PAD = bytes("openflow_v4.action.set_nw_ttl.pad", "Pad");
    OPENFLOW_V4_ACTION_DEC_NW_TTL_PAD = bytes("openflow_v4.action.dec_nw_ttl.pad", "Pad");
    OPENFLOW_V4_ACTION_SET_FIELD_PAD = bytes("openflow_v4.action.set_field.pad", "Pad");
    OPENFLOW_V4_ACTION_PUSH_PBB_ETHERTYPE = hex("openflow_v4.action.push_pbb.ethertype", "Ethertype", 4);
    OPENFLOW_V4_ACTION_PUSH_PBB_PAD = bytes("openflow_v4.action.push_pbb.pad", "Pad");
    OPENFLOW_V4_ACTION_POP_PBB_PAD = bytes("openflow_v4.action.pop_pbb.pad", "Pad");
    OPENFLOW_V4_INSTRUCTION_TYPE = uint("openflow_v4.instruction.type", "Type").vals(&[(1, "OFPIT_GOTO_TABLE"), (2, "OFPIT_WRITE_METADATA"), (3, "OFPIT_WRITE_ACTIONS"), (4, "OFPIT_APPLY_ACTIONS"), (5, "OFPIT_CLEAR_ACTIONS"), (6, "OFPIT_METER"), (0xffff, "OFPIT_EXPERIMENTER")]);
    OPENFLOW_V4_INSTRUCTION_LENGTH = uint("openflow_v4.instruction.length", "Length");
    OPENFLOW_V4_INSTRUCTION_GOTO_TABLE_TABLE_ID = uint("openflow_v4.instruction.goto_table.table_id", "Table ID");
    OPENFLOW_V4_INSTRUCTION_GOTO_TABLE_PAD = bytes("openflow_v4.instruction.goto_table.pad", "Pad");
    OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_PAD = bytes("openflow_v4.instruction.write_metadata.pad", "Pad");
    OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_VALUE = hex("openflow_v4.instruction.write_metadata.value", "Value", 16);
    OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_MASK = hex("openflow_v4.instruction.write_metadata.mask", "Mask", 16);
    OPENFLOW_V4_INSTRUCTION_ACTIONS_PAD = bytes("openflow_v4.instruction.actions.pad", "Pad");
    OPENFLOW_V4_INSTRUCTION_METER_METER_ID = uint("openflow_v4.instruction.meter.meter_id", "Meter ID");
    OPENFLOW = proto("openflow", "OpenFlow", "OpenFlow");
    OPENFLOW_V1 = proto("openflow_v1", "OpenFlow 1.0", "openflow_v1");
    OPENFLOW_V4 = proto("openflow_v4", "OpenFlow 1.3", "openflow_v4");
    OPENFLOW_PORT_NAME = string("openflow.port_name", "Port Name");
    OPENFLOW_V4_ERROR_DATA = string("openflow_v4.error.data", "Data");
}
static T1: [(u64, &str); 22] = [(0, "OFPT_HELLO"), (1, "OFPT_ERROR"), (2, "OFPT_ECHO_REQUEST"), (3, "OFPT_ECHO_REPLY"), (4, "OFPT_VENDOR"), (5, "OFPT_FEATURES_REQUEST"), (6, "OFPT_FEATURES_REPLY"), (7, "OFPT_GET_CONFIG_REQUEST"), (8, "OFPT_GET_CONFIG_REPLY"), (9, "OFPT_SET_CONFIG"), (10, "OFPT_PACKET_IN"), (11, "OFPT_FLOW_REMOVED"), (12, "OFPT_PORT_STATUS"), (13, "OFPT_PACKET_OUT"), (14, "OFPT_FLOW_MOD"), (15, "OFPT_PORT_MOD"), (16, "OFPT_STATS_REQUEST"), (17, "OFPT_STATS_REPLY"), (18, "OFPT_BARRIER_REQUEST"), (19, "OFPT_BARRIER_REPLY"), (20, "OFPT_QUEUE_GET_CONFIG_REQUEST"), (21, "OFPT_QUEUE_GET_CONFIG_REPLY")];
static T4: [(u64, &str); 36] = [(0, "OFPT_HELLO"), (1, "OFPT_ERROR"), (2, "OFPT_ECHO_REQUEST"), (3, "OFPT_ECHO_REPLY"), (4, "OFPT_EXPERIMENTER"), (5, "OFPT_FEATURES_REQUEST"), (6, "OFPT_FEATURES_REPLY"), (7, "OFPT_GET_CONFIG_REQUEST"), (8, "OFPT_GET_CONFIG_REPLY"), (9, "OFPT_SET_CONFIG"), (10, "OFPT_PACKET_IN"), (11, "OFPT_FLOW_REMOVED"), (12, "OFPT_PORT_STATUS"), (13, "OFPT_PACKET_OUT"), (14, "OFPT_FLOW_MOD"), (15, "OFPT_GROUP_MOD"), (16, "OFPT_PORT_MOD"), (17, "OFPT_TABLE_MOD"), (18, "OFPT_MULTIPART_REQUEST"), (19, "OFPT_MULTIPART_REPLY"), (20, "OFPT_BARRIER_REQUEST"), (21, "OFPT_BARRIER_REPLY"), (22, "OFPT_QUEUE_GET_CONFIG_REQUEST"), (23, "OFPT_QUEUE_GET_CONFIG_REPLY"), (24, "OFPT_ROLE_REQUEST"), (25, "OFPT_ROLE_REPLY"), (26, "OFPT_GET_ASYNC_REQUEST"), (27, "OFPT_GET_ASYNC_REPLY"), (28, "OFPT_SET_ASYNC"), (29, "OFPT_METER_MOD"), (30, "OFPT_ROLE_STATUS"), (31, "OFPT_TABLE_STATUS"), (32, "OFPT_REQUESTFORWARD"), (33, "OFPT_BUNDLE_CONTROL"), (34, "OFPT_BUNDLE_ADD_MESSAGE"), (35, "OFPT_CONTROLLER_STATUS")];
static MP: [(u64, &str); 15] = [(0, "OFPMP_DESC"), (1, "OFPMP_FLOW"), (2, "OFPMP_AGGREGATE"), (3, "OFPMP_TABLE"), (4, "OFPMP_PORT_STATS"), (5, "OFPMP_QUEUE"), (6, "OFPMP_GROUP"), (7, "OFPMP_GROUP_DESC"), (8, "OFPMP_GROUP_FEATURES"), (9, "OFPMP_METER"), (10, "OFPMP_METER_CONFIG"), (11, "OFPMP_METER_FEATURES"), (12, "OFPMP_TABLE_FEATURES"), (13, "OFPMP_PORT_DESC"), (0xffff, "OFPMP_EXPERIMENTER")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&OPENFLOW, of).on(&[On(Tcp, 6633), On(Tcp, 6653)]).heur(|d| d.len() >= 4 && (1..=6).contains(&(d[0] & 127)) && d[1] < 36).frame(|d| if d.len() < 4 { Frame::Need(4) } else if !(1..=6).contains(&(d[0] & 127)) || d[2] == 0 && d[3] < 8 { Frame::Reject } else { Frame::Pdu(u16::from_be_bytes([d[2], d[3]]) as usize) }),
] };

fn of<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (v, t, l) = (b.u8(0)? & 127, b.u8(1)?, b.be16(2)? as usize); let b = b.sub(0, l);
    let nm = if v == 1 { &T1[..] } else { &T4[..] }.iter().find(|x| x.0 == t as u64).map_or(std::borrow::Cow::Owned(format!("Unknown ({t})")), |x| x.1.into());
    info!(cx, "Type: {nm}");
    match v {
        1 => { cx.layer(&OPENFLOW_V1, b, l); cx.protocol = "OpenFlow"; cx.flags(b, 0, 1, &[(&OPENFLOW_VERSION, 0x7f)])?; seq(cx, b, 1, &[(&OPENFLOW_1_0_TYPE, 1), (&OPENFLOW_LENGTH, 2), (&OPENFLOW_XID, 4)])?; one(cx, b, t) }
        4 => { cx.layer(&OPENFLOW_V4, b, l); cx.protocol = "OpenFlow"; four(cx, b, t, 0) }
        _ => { let n = cx.layer(&OPENFLOW, b, l); label!(cx, n, "OpenFlow 1.{}", v.saturating_sub(1)); Ok(()) }
    }
}
fn one<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8) -> R {
    match t {
        6 => { seq(cx, b, 8, &[(&OPENFLOW_DATAPATH_ID, 8)])?; cx.open(); seq(cx, b, 8, &[(&OPENFLOW_DATAPATH_IMP, 2), (&OPENFLOW_DATAPATH_MAC, 6)])?; cx.close(); seq(cx, b, 16, &[(&OPENFLOW_N_BUFFERS, 4), (&OPENFLOW_N_TABLES, 1), (&OPENFLOW_FEATURES_REPLY_PAD, 3), (&OPENFLOW_CAPABILITIES, 4)])?; cx.open(); cx.flags(b, 24, 4, &[(&OPENFLOW_FLOW_STATS, 0x1), (&OPENFLOW_TABLE_STATS, 0x2), (&OPENFLOW_PORT_STATS, 0x4), (&OPENFLOW_GROUP_STATS, 0x8), (&OPENFLOW_IP_REASM, 0x20), (&OPENFLOW_QUEUE_STATS, 0x40), (&OPENFLOW_PORT_BLOCKED, 0x100)])?; cx.close();
            seq(cx, b, 28, &[(&OPENFLOW_ACTIONS, 4)])?; let mut o = 32; while o + 48 <= b.len() { port1(cx, b, o)?; o += 48; } }
        8 | 9 => { seq(cx, b, 8, &[(&OPENFLOW_CONFIG_FLAGS, 2), (&OPENFLOW_MISS_SEND_LEN, 2)])?; }
        10 => { seq(cx, b, 8, &[(&OPENFLOW_BUFFER_ID, 4), (&OPENFLOW_TOTAL_LEN, 2), (&OPENFLOW_IN_PORT, 2), (&OPENFLOW_REASON, 1), (&OPENFLOW_PKT_IN_PAD, 1)])?; cx.call_named("eth", b.at(18)); cx.protocol = "OpenFlow"; info!(cx, "Type: OFPT_PACKET_IN"); }
        11 => { match1(cx, b, 8)?; seq(cx, b, 48, &[(&OPENFLOW_FLOW_REMOVED_COOKIE, 8), (&OPENFLOW_FLOW_REMOVED_PRIORITY, 2), (&OPENFLOW_FLOW_REMOVED_REASON, 1), (&OPENFLOW_FLOW_REMOVED_PAD1, 1), (&OPENFLOW_FLOW_REMOVED_DURATION_SEC, 4), (&OPENFLOW_FLOW_REMOVED_DURATION_NSEC, 4), (&OPENFLOW_FLOW_REMOVED_IDLE_TIMEOUT, 2), (&OPENFLOW_FLOW_REMOVED_PAD2, 2), (&OPENFLOW_FLOW_REMOVED_PACKET_COUNT, 8), (&OPENFLOW_FLOW_REMOVED_BYTE_COUNT, 8)])?; }
        12 => { seq(cx, b, 8, &[(&OPENFLOW_REASON, 1)])?; port1(cx, b, 16)?; }
        13 => { seq(cx, b, 8, &[(&OPENFLOW_BUFFER_ID, 4), (&OPENFLOW_IN_PORT, 2), (&OPENFLOW_ACTIONS_LEN, 2)])?; let e = 16 + b.be16(14)? as usize; acts1(cx, b, 16, e)?; if b.be32(8)? == u32::MAX && e < b.len() { cx.call_named("eth", b.at(e)); cx.protocol = "OpenFlow"; info!(cx, "Type: OFPT_PACKET_OUT"); } }
        14 => { match1(cx, b, 8)?; seq(cx, b, 48, &[(&OPENFLOW_COOKIE, 8), (&OPENFLOW_COMMAND, 2), (&OPENFLOW_IDLE_TIMEOUT, 2), (&OPENFLOW_HARD_TIMEOUT, 2), (&OPENFLOW_PRIORITY, 2), (&OPENFLOW_BUFFER_ID, 4), (&OPENFLOW_OUT_PORT, 2), (&OPENFLOW_FLAGS, 2)])?; acts1(cx, b, 72, b.len())?; }
        16 | 17 => { seq(cx, b, 8, &[(&OPENFLOW_STATS_TYPE, 2), (&OPENFLOW_FLAGS, 2)])?; }
        _ => {}
    }
    Ok(())
}
fn port1<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    seq(cx, b, o, &[(&OPENFLOW_PORT_NO, 2), (&OPENFLOW_HW_ADD, 6)])?; cx.str(&OPENFLOW_PORT_NAME, b, o + 8, 16)?; seq(cx, b, o + 24, &[(&OPENFLOW_PORT_CONFIG, 4)])?; cx.open(); cx.flags(b, o + 24, 4, &[(&OPENFLOW_PORT_DOWN, 0x1), (&OPENFLOW_NO_STP, 0x2), (&OPENFLOW_NO_RECV, 0x4), (&OPENFLOW_NO_RECV_STP, 0x8), (&OPENFLOW_NO_FLOOD, 0x10), (&OPENFLOW_NO_FWD, 0x20), (&OPENFLOW_NO_PACKET_IN, 0x40)])?; cx.close(); seq(cx, b, o + 28, &[(&OPENFLOW_PORT_STATE, 4)])?; cx.open(); cx.flags(b, o + 28, 4, &[(&OPENFLOW_LINK_DOWN, 0x1)])?; cx.close();
    seq(cx, b, o + 32, &[(&OPENFLOW_PORT_CURR, 4), (&OPENFLOW_PORT_ADVERTISED, 4), (&OPENFLOW_PORT_SUPPORTED, 4), (&OPENFLOW_PORT_PEER, 4)])?; Ok(())
}
fn match1<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { seq(cx, b, o, &[(&OPENFLOW_WILDCARDS, 4), (&OPENFLOW_IN_PORT, 2), (&OPENFLOW_ETH_SRC, 6), (&OPENFLOW_ETH_DST, 6), (&OPENFLOW_DL_VLAN, 2), (&OPENFLOW_DL_VLAN_PCP, 1), (&OPENFLOW_OFP_MATCH_PAD, 1), (&OPENFLOW_OFP_MATCH_DL_TYPE, 2), (&OPENFLOW_OFP_MATCH_TOS, 1), (&OPENFLOW_OFP_MATCH_NW_PROTO, 1), (&OPENFLOW_OFP_MATCH_PAD, 2), (&OPENFLOW_OFP_MATCH_SOURCE_ADDR, 4), (&OPENFLOW_OFP_MATCH_DEST_ADDR, 4), (&OPENFLOW_OFP_MATCH_SOURCE_PORT, 2), (&OPENFLOW_OFP_MATCH_DEST_PORT, 2)])?; Ok(()) }
fn acts1<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, e: usize) -> R { while o + 4 <= e { let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); if l < 8 { break; } seq(cx, b, o, &[(&OPENFLOW_ACTION_TYP, 2), (&OPENFLOW_ACTION_LEN, 2)])?; if t == 0 { seq(cx, b, o + 4, &[(&OPENFLOW_OUTPUT_PORT, 2), (&OPENFLOW_MAX_LEN, 2)])?; } o += l; } Ok(()) }

fn four<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, d: u8) -> R {
    seq(cx, b, 0, &[(&OPENFLOW_V4_VERSION, 1), (&OPENFLOW_V4_TYPE, 1), (&OPENFLOW_V4_LENGTH, 2), (&OPENFLOW_V4_XID, 4)])?; let l = b.len();
    match t {
        0 => { let mut o = 8; while o + 4 <= l { let k = b.be16(o + 2)? as usize; text!(cx, b, o, k, "Element"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_HELLO_ELEMENT_TYPE, 2), (&OPENFLOW_V4_HELLO_ELEMENT_LENGTH, 2)])?; if b.be16(o)? == 1 && k >= 8 { seq(cx, b, o + 4, &[(&OPENFLOW_V4_HELLO_ELEMENT_VERSION_BITMAP, k-4)])?; } cx.close(); if k < 4 { break; } o += k.div_ceil(8) * 8; } }
        1 => { seq(cx, b, 8, &[(&OPENFLOW_V4_ERROR_TYPE, 2), (&OPENFLOW_V4_ERROR_CODE, 2)])?; if l > 12 { if b.be16(8)? == 0 { cx.str(&OPENFLOW_V4_ERROR_DATA, b, 12, l - 12)?; } else { seq(cx, b, 12, &[(&OPENFLOW_V4_ERROR_DATA_BODY, l-12)])?; let i = b.at(12); if d == 0 && i.len() >= 8 && i.u8(0)? == 4 { cx.open(); let e = i.be16(2)? as usize; let r = four(cx, i.sub(0, e), i.u8(1)?, 1); let _ = r; } } } }
        2 | 3 => { if l > 8 { seq(cx, b, 8, &[(&OPENFLOW_V4_ECHO_DATA, l-8)])?; } }
        6 => { seq(cx, b, 8, &[(&OPENFLOW_V4_SWITCH_FEATURES_DATAPATH_ID, 8)])?; seq(cx, b, 16, &[(&OPENFLOW_V4_SWITCH_FEATURES_N_BUFFERS, 4), (&OPENFLOW_V4_SWITCH_FEATURES_N_TABLES, 1), (&OPENFLOW_V4_SWITCH_FEATURES_AUXILIARY_ID, 1)])?; seq(cx, b, 24, &[(&OPENFLOW_V4_SWITCH_FEATURES_CAPABILITIES, 4)])?; }
        8 | 9 => { seq(cx, b, 8, &[(&OPENFLOW_V4_SWITCH_CONFIG_FLAGS, 2), (&OPENFLOW_V4_SWITCH_CONFIG_MISS_SEND_LEN, 2)])?; }
        10 => { seq(cx, b, 8, &[(&OPENFLOW_V4_PACKET_IN_BUFFER_ID, 4), (&OPENFLOW_V4_PACKET_IN_TOTAL_LEN, 2), (&OPENFLOW_V4_PACKET_IN_REASON, 1), (&OPENFLOW_V4_PACKET_IN_TABLE_ID, 1), (&OPENFLOW_V4_PACKET_IN_COOKIE, 8)])?; let o = matches(cx, b, 24)?; seq(cx, b, o, &[(&OPENFLOW_V4_PACKET_IN_PAD, 2)])?; if o + 2 < l { let (p, i) = (cx.protocol, cx.info.clone()); cx.call_named("eth", b.at(o + 2)); cx.protocol = p; cx.info = i; } }
        13 => { seq(cx, b, 8, &[(&OPENFLOW_V4_PACKET_OUT_BUFFER_ID, 4), (&OPENFLOW_V4_PACKET_OUT_IN_PORT, 4), (&OPENFLOW_V4_PACKET_OUT_ACTS_LEN, 2), (&OPENFLOW_V4_PACKET_OUT_PAD, 6)])?; let e = 24 + b.be16(16)? as usize; acts(cx, b, 24, e)?; if e < l { let (p, i) = (cx.protocol, cx.info.clone()); cx.call_named("eth", b.at(e)); cx.protocol = p; cx.info = i; } }
        14 => { seq(cx, b, 8, &[(&OPENFLOW_V4_FLOWMOD_COOKIE, 8), (&OPENFLOW_V4_FLOWMOD_COOKIE_MASK, 8), (&OPENFLOW_V4_FLOWMOD_TABLE_ID, 1), (&OPENFLOW_V4_FLOWMOD_COMMAND, 1), (&OPENFLOW_V4_FLOWMOD_IDLE_TIMEOUT, 2), (&OPENFLOW_V4_FLOWMOD_HARD_TIMEOUT, 2), (&OPENFLOW_V4_FLOWMOD_PRIORITY, 2), (&OPENFLOW_V4_FLOWMOD_BUFFER_ID, 4), (&OPENFLOW_V4_FLOWMOD_OUT_PORT, 4), (&OPENFLOW_V4_FLOWMOD_OUT_GROUP, 4), (&OPENFLOW_V4_FLOWMOD_FLAGS, 2)])?; cx.open(); cx.flags(b, 44, 2, &[(&OPENFLOW_V4_FLOWMOD_FLAGS_SEND_FLOW_REM, 0x1), (&OPENFLOW_V4_FLOWMOD_FLAGS_CHECK_OVERLAP, 0x2), (&OPENFLOW_V4_FLOWMOD_FLAGS_RESET_COUNTS, 0x4), (&OPENFLOW_V4_FLOWMOD_FLAGS_NO_PACKET_COUNTS, 0x8), (&OPENFLOW_V4_FLOWMOD_FLAGS_NO_BYTE_COUNTS, 0x10)])?; cx.close(); seq(cx, b, 46, &[(&OPENFLOW_V4_FLOWMOD_PAD, 2)])?; let o = matches(cx, b, 48)?; insts(cx, b, o, l)?; }
        15 => { seq(cx, b, 8, &[(&OPENFLOW_V4_GROUPMOD_COMMAND, 2), (&OPENFLOW_V4_GROUPMOD_TYPE, 1), (&OPENFLOW_V4_GROUPMOD_PAD, 1), (&OPENFLOW_V4_GROUPMOD_GROUP_ID, 4)])?; let mut o = 16; while o + 16 <= l { let k = b.be16(o)? as usize; if k < 16 { break; } text!(cx, b, o, k, "Bucket"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_BUCKET_LENGTH, 2), (&OPENFLOW_V4_BUCKET_WEIGHT, 2), (&OPENFLOW_V4_BUCKET_WATCH_PORT, 4), (&OPENFLOW_V4_BUCKET_WATCH_GROUP, 4), (&OPENFLOW_V4_BUCKET_PAD, 4)])?; acts(cx, b, o + 16, o + k)?; cx.close(); o += k; } }
        18 => { seq(cx, b, 8, &[(&OPENFLOW_V4_MULTIPART_REQUEST_TYPE, 2), (&OPENFLOW_V4_MULTIPART_REQUEST_FLAGS, 2)])?; cx.open(); cx.flags(b, 10, 2, &[(&OPENFLOW_V4_MULTIPART_REQUEST_FLAGS_MORE, 0x1)])?; cx.close(); seq(cx, b, 12, &[(&OPENFLOW_V4_MULTIPART_REQUEST_PAD, 4)])?; }
        19 => { seq(cx, b, 8, &[(&OPENFLOW_V4_MULTIPART_REPLY_TYPE, 2), (&OPENFLOW_V4_MULTIPART_REPLY_FLAGS, 2)])?; cx.open(); cx.flags(b, 10, 2, &[(&OPENFLOW_V4_MULTIPART_REPLY_FLAGS_MORE, 0x1)])?; cx.close(); seq(cx, b, 12, &[(&OPENFLOW_V4_MULTIPART_REPLY_PAD, 4)])?; }
        _ => {}
    }
    Ok(())
}
fn matches<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let k = b.be16(o + 2)? as usize; if k < 4 { return Err(Short); } text!(cx, b, o, k, "Match"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_MATCH_TYPE, 2), (&OPENFLOW_V4_MATCH_LENGTH, 2)])?; let mut p = o + 4; while p + 4 <= o + k { p = oxm(cx, b, p)?; } let e = o + k.div_ceil(8) * 8; if e > o + k { seq(cx, b, o + k, &[(&OPENFLOW_V4_MATCH_PAD, e-o-k)])?; } cx.close(); Ok(e)
}
fn oxm<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let (c, x, l) = (b.be16(o)?, b.u8(o + 2)?, b.u8(o + 3)? as usize); let v = o + 4; b.bytes(v, l)?; text!(cx, b, o, 4 + l, "OXM field"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_OXM_CLASS, 2)])?; cx.flags(b, o + 2, 1, &[(&OPENFLOW_V4_OXM_FIELD, 0xfe), (&OPENFLOW_V4_OXM_HM, 1)])?; seq(cx, b, o + 3, &[(&OPENFLOW_V4_OXM_LENGTH, 1)])?;
    let m = x & 1 != 0; let n = if m { l / 2 } else { l };
    if c == 0x8000 && n > 0 { match (x >> 1, n) {
        (0 | 1, 4) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_UINT32, 4)])?; } (3 | 4 | 24 | 25 | 32 | 33, 6) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_ETHERADDR, 6)])?; if m { seq(cx, b, v + 6, &[(&OPENFLOW_V4_OXM_ETHER_MASK, 6)])?; } } (5, 2) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_ETHERTYPE, 2)])?; } (6, 2) => { cx.flags(b, v, 2, &[(&OPENFLOW_V4_OXM_VALUE_VLAN_PRESENT, 0x1000), (&OPENFLOW_V4_OXM_VALUE_VLAN_VID, 0xfff)])?; }
        (11 | 12 | 22 | 23, 4) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_IPV4ADDR, 4)])?; if m { seq(cx, b, v + 4, &[(&OPENFLOW_V4_OXM_IPV4_MASK, 4)])?; } } (13..=18 | 21, 2) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_UINT16, 2)])?; } (26 | 27 | 31, 16) => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE_IPV6ADDR, 16)])?; }
        _ => { seq(cx, b, v, &[(&OPENFLOW_V4_OXM_VALUE, n)])?; if m { seq(cx, b, v + n, &[(&OPENFLOW_V4_OXM_MASK, n)])?; } } } }
    cx.close(); Ok(v + l)
}
fn acts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, e: usize) -> R {
    while o + 4 <= e {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); if l < 8 { return Err(Short); } text!(cx, b, o, l, "Action"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_ACTION_TYPE, 2), (&OPENFLOW_V4_ACTION_LENGTH, 2)])?; let v = o + 4;
        match t { 0 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_OUTPUT_PORT, 4), (&OPENFLOW_V4_ACTION_OUTPUT_MAX_LEN, 2), (&OPENFLOW_V4_ACTION_OUTPUT_PAD, 6)])?; } 11 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_COPY_TTL_OUT_PAD, 4)])?; } 12 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_COPY_TTL_IN_PAD, 4)])?; } 15 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_SET_MPLS_TTL_TTL, 1), (&OPENFLOW_V4_ACTION_SET_MPLS_TTL_PAD, 3)])?; } 16 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_DEC_MPLS_TTL_PAD, 4)])?; } 17 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_PUSH_VLAN_ETHERTYPE, 2), (&OPENFLOW_V4_ACTION_PUSH_VLAN_PAD, 2)])?; } 18 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_POP_VLAN_PAD, 4)])?; }
            19 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_PUSH_MPLS_ETHERTYPE, 2), (&OPENFLOW_V4_ACTION_PUSH_MPLS_PAD, 2)])?; } 20 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_POP_MPLS_ETHERTYPE, 2), (&OPENFLOW_V4_ACTION_POP_MPLS_PAD, 2)])?; } 21 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_SET_QUEUE_QUEUE_ID, 4)])?; } 22 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_GROUP_GROUP_ID, 4)])?; } 23 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_SET_NW_TTL_TTL, 1), (&OPENFLOW_V4_ACTION_SET_NW_TTL_PAD, 3)])?; } 24 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_DEC_NW_TTL_PAD, 4)])?; } 25 => { let q = oxm(cx, b, v)?; if q < o + l { seq(cx, b, q, &[(&OPENFLOW_V4_ACTION_SET_FIELD_PAD, o+l-q)])?; } } 26 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_PUSH_PBB_ETHERTYPE, 2), (&OPENFLOW_V4_ACTION_PUSH_PBB_PAD, 2)])?; } 27 => { seq(cx, b, v, &[(&OPENFLOW_V4_ACTION_POP_PBB_PAD, 4)])?; } _ => {} }
        cx.close(); o += l;
    }
    Ok(())
}
fn insts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, e: usize) -> R {
    while o + 4 <= e {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); if l < 8 { return Err(Short); } text!(cx, b, o, l, "Instruction"); cx.open(); seq(cx, b, o, &[(&OPENFLOW_V4_INSTRUCTION_TYPE, 2), (&OPENFLOW_V4_INSTRUCTION_LENGTH, 2)])?; let v = o + 4;
        match t { 1 => { seq(cx, b, v, &[(&OPENFLOW_V4_INSTRUCTION_GOTO_TABLE_TABLE_ID, 1), (&OPENFLOW_V4_INSTRUCTION_GOTO_TABLE_PAD, 3)])?; } 2 => { seq(cx, b, v, &[(&OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_PAD, 4), (&OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_VALUE, 8), (&OPENFLOW_V4_INSTRUCTION_WRITE_METADATA_MASK, 8)])?; } 3..=5 => { seq(cx, b, v, &[(&OPENFLOW_V4_INSTRUCTION_ACTIONS_PAD, 4)])?; acts(cx, b, v + 4, o + l)?; } 6 => { seq(cx, b, v, &[(&OPENFLOW_V4_INSTRUCTION_METER_METER_ID, 4)])?; } _ => {} }
        cx.close(); o += l;
    }
    Ok(())
}
