//! Bluetooth: HCI H4 transport, L2CAP, ATT, SMP and the LE link layer.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    BTHCI_CMD_OPCODE_OGF = hex("bthci_cmd.opcode.ogf", "Opcode Group Field", 4).vals(&[(1, "Link Control Commands"), (2, "Link Policy Commands"), (3, "Host Controller & Baseband Commands"), (4, "Informational Parameters"), (5, "Status Parameters"), (6, "Testing Commands"), (8, "LE Controller Commands"), (0x3e, "Bluetooth Logo Testing Commands"), (0x3f, "Vendor-Specific Commands")]);
    BTHCI_CMD_CLOCK_OFFSET = hex("bthci_cmd.clock_offset", "Clock Offset", 4);
    BTHCI_CMD_CLOCK_OFFSET_VALID = uint("bthci_cmd.clock_offset_valid", "Clock_Offset_Valid_Flag");
    BTHCI_EVT_OPCODE_OGF = hex("bthci_evt.opcode.ogf", "Opcode Group Field", 4).vals(&[(1, "Link Control Commands"), (2, "Link Policy Commands"), (3, "Host Controller & Baseband Commands"), (4, "Informational Parameters"), (5, "Status Parameters"), (6, "Testing Commands"), (8, "LE Controller Commands"), (0x3e, "Bluetooth Logo Testing Commands"), (0x3f, "Vendor-Specific Commands")]);
    BTHCI_ACL_CHANDLE = hex("bthci_acl.chandle", "Connection Handle", 4);
    BTHCI_ACL_PB_FLAG = uint("bthci_acl.pb_flag", "PB Flag").vals(&[(0, "First Non-automatically Flushable Packet"), (1, "Continuing Fragment"), (2, "First Automatically Flushable Packet"), (3, "Complete L2CAP PDU")]);
    BTHCI_ACL_BC_FLAG = uint("bthci_acl.bc_flag", "BC Flag").vals(&[(0, "Point-To-Point"), (1, "Active Broadcast"), (2, "Piconet Broadcast")]);
    BTHCI_SCO_RESERVED = hex("bthci_sco.reserved", "Reserved", 4);
    BTHCI_SCO_PACKET_STATUS = hex("bthci_sco.packet_status", "Packet Status", 4).vals(&[(0, "Correctly Received Data"), (1, "Possibly Invalid Data"), (2, "No Data Received"), (3, "Data Partially Lost")]);
    BTHCI_SCO_CHANDLE = hex("bthci_sco.chandle", "Connection Handle", 4);
    BTL2CAP_FLAGS_RESERVED = hex("btl2cap.flags.reserved", "Reserved", 4);
    BTL2CAP_FLAGS_CONTINUATION = boolean("btl2cap.flags.continuation", "Continuation Flag");
    BTL2CAP_INFO_FLOWCONTROL = uint("btl2cap.info_flowcontrol", "Flow Control Mode");
    BTL2CAP_INFO_RETRANSMISSION = uint("btl2cap.info_retransmission", "Retransmission Mode");
    BTL2CAP_INFO_BIDIRQOS = uint("btl2cap.info_bidirqos", "Bi-Directional QOS");
    BTL2CAP_INFO_ENH_RETRANSMISSION = uint("btl2cap.info_enh_retransmission", "Enhanced Retransmission Mode");
    BTL2CAP_INFO_STREAMING = uint("btl2cap.info_streaming", "Streaming Mode");
    BTL2CAP_INFO_FCS = uint("btl2cap.info_fcs", "FCS");
    BTL2CAP_INFO_FLOW_SPEC = uint("btl2cap.info_flow_spec", "Extended Flow Specification for BR/EDR");
    BTL2CAP_INFO_FIXEDCHAN = uint("btl2cap.info_fixedchan", "Fixed Channels");
    BTL2CAP_INFO_WINDOW = uint("btl2cap.info_window", "Extended Window Size");
    BTL2CAP_INFO_UNICAST = uint("btl2cap.info_unicast", "Unicast Connectionless Data Reception");
    BTATT_OPCODE_AUTHENTICATION_SIGNATURE = boolean("btatt.opcode.authentication_signature", "Authentication Signature");
    BTATT_OPCODE_COMMAND = boolean("btatt.opcode.command", "Command");
    BTATT_OPCODE_METHOD = hex("btatt.opcode.method", "Method", 2).vals(&ATT);
    BTSMP_RESERVED_FLAGS = hex("btsmp.reserved_flags", "Reserved", 2);
    BTSMP_CT2_FLAG = boolean("btsmp.ct2_flag", "CT2 Flag");
    BTSMP_KEYPRESS_FLAG = boolean("btsmp.keypress_flag", "Keypress Flag");
    BTSMP_SC_FLAG = boolean("btsmp.sc_flag", "Secure Connection Flag");
    BTSMP_MITM_FLAG = boolean("btsmp.mitm_flag", "MITM Flag");
    BTSMP_BONDING_FLAGS = hex("btsmp.bonding_flags", "Bonding Flags", 2);
    BTSMP_KEY_DIST_RESERVED = hex("btsmp.key_dist_reserved", "Reserved", 2);
    BTSMP_KEY_DIST_LINKKEY = boolean("btsmp.key_dist_linkkey", "Link Key");
    BTSMP_KEY_DIST_SIGN = boolean("btsmp.key_dist_sign", "Signature Key (CSRK)");
    BTSMP_KEY_DIST_ID = boolean("btsmp.key_dist_id", "Id Key (IRK)");
    BTSMP_KEY_DIST_ENC = boolean("btsmp.key_dist_enc", "Encryption Key (LTK)");
    BTCOMMON_EIR_AD_ENTRY_FLAGS_RESERVED = hex("btcommon.eir_ad.entry.flags.reserved", "Reserved", 2);
    BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_BREDR_SUPPORT_HOST = hex("btcommon.eir_ad.entry.flags.le_bredr_support_host", "Simultaneous LE and BR/EDR to Same Device Capable (Host)", 2);
    BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_BREDR_SUPPORT_CONTROLLER = hex("btcommon.eir_ad.entry.flags.le_bredr_support_controller", "Simultaneous LE and BR/EDR to Same Device Capable (Controller)", 2);
    BTCOMMON_EIR_AD_ENTRY_FLAGS_BREDR_NOT_SUPPORTED = hex("btcommon.eir_ad.entry.flags.bredr_not_supported", "BR/EDR Not Supported", 2);
    BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_GENERAL_DISCOVERABLE_MODE = hex("btcommon.eir_ad.entry.flags.le_general_discoverable_mode", "LE General Discoverable Mode", 2);
    BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_LIMITED_DISCOVERABLE_MODE = hex("btcommon.eir_ad.entry.flags.le_limited_discoverable_mode", "LE Limited Discoverable Mode", 2);
    BTLE_ADVERTISING_HEADER_PDU_TYPE = hex("btle.advertising_header.pdu_type", "PDU Type", 2).vals(&[(0, "ADV_IND"), (1, "ADV_DIRECT_IND"), (2, "ADV_NONCONN_IND"), (3, "SCAN_REQ"), (4, "SCAN_RSP"), (5, "CONNECT_IND"), (6, "ADV_SCAN_IND"), (7, "ADV_EXT_IND"), (8, "AUX_CONNECT_RSP")]);
    BTLE_ADVERTISING_HEADER_RFU_1 = uint("btle.advertising_header.rfu.1", "Reserved");
    BTLE_ADVERTISING_HEADER_CH_SEL = boolean("btle.advertising_header.ch_sel", "Channel Selection Algorithm");
    BTLE_ADVERTISING_HEADER_RFU_2 = uint("btle.advertising_header.rfu.2", "Reserved");
    BTLE_ADVERTISING_HEADER_RANDOMIZED_TX = boolean("btle.advertising_header.randomized_tx", "Tx Address").flag("Random", "Public");
    BTLE_ADVERTISING_HEADER_RANDOMIZED_RX = boolean("btle.advertising_header.randomized_rx", "Rx Address").flag("Random", "Public");
    BTLE_ADVERTISING_HEADER_RFU_4 = uint("btle.advertising_header.rfu.4", "Reserved");
    BTLE_LINK_LAYER_DATA_HOP = uint("btle.link_layer_data.hop", "Hop");
    BTLE_LINK_LAYER_DATA_SLEEP_CLOCK_ACCURACY = uint("btle.link_layer_data.sleep_clock_accuracy", "Sleep Clock Accuracy");
    BTLE_DATA_HEADER_LLID = hex("btle.data_header.llid", "LLID", 2).vals(&[(0, "Reserved"), (1, "Continuation fragment of an L2CAP message, or an Empty PDU"), (2, "Start of an L2CAP message or a complete L2CAP message with no fragmentation"), (3, "Control PDU")]);
    BTLE_DATA_HEADER_NEXT_EXPECTED_SEQUENCE_NUMBER = uint("btle.data_header.next_expected_sequence_number", "Next Expected Sequence Number");
    BTLE_DATA_HEADER_SEQUENCE_NUMBER = uint("btle.data_header.sequence_number", "Sequence Number");
    BTLE_DATA_HEADER_MORE_DATA = boolean("btle.data_header.more_data", "More Data");
    BTLE_DATA_HEADER_CTE_INFO_PRESENT = boolean("btle.data_header.cte_info_present", "CTE Info");
    BTLE_DATA_HEADER_RFU = uint("btle.data_header.rfu", "RFU");
    BTCOMMON_LE_CHANNEL_MAP_0 = boolean("btcommon.le_channel_map.0", "RF Channel 1 (2404 MHz - Data - 0)");
    BTCOMMON_LE_CHANNEL_MAP_1 = boolean("btcommon.le_channel_map.1", "RF Channel 2 (2406 MHz - Data - 1)");
    BTCOMMON_LE_CHANNEL_MAP_2 = boolean("btcommon.le_channel_map.2", "RF Channel 3 (2408 MHz - Data - 2)");
    BTCOMMON_LE_CHANNEL_MAP_3 = boolean("btcommon.le_channel_map.3", "RF Channel 4 (2410 MHz - Data - 3)");
    BTCOMMON_LE_CHANNEL_MAP_4 = boolean("btcommon.le_channel_map.4", "RF Channel 5 (2412 MHz - Data - 4)");
    BTCOMMON_LE_CHANNEL_MAP_5 = boolean("btcommon.le_channel_map.5", "RF Channel 6 (2414 MHz - Data - 5)");
    BTCOMMON_LE_CHANNEL_MAP_6 = boolean("btcommon.le_channel_map.6", "RF Channel 7 (2416 MHz - Data - 6)");
    BTCOMMON_LE_CHANNEL_MAP_7 = boolean("btcommon.le_channel_map.7", "RF Channel 8 (2418 MHz - Data - 7)");
    BTCOMMON_LE_CHANNEL_MAP_8 = boolean("btcommon.le_channel_map.8", "RF Channel 9 (2420 MHz - Data - 8)");
    BTCOMMON_LE_CHANNEL_MAP_9 = boolean("btcommon.le_channel_map.9", "RF Channel 10 (2422 MHz - Data - 9)");
    BTCOMMON_LE_CHANNEL_MAP_10 = boolean("btcommon.le_channel_map.10", "RF Channel 11 (2424 MHz - Data - 10)");
    BTCOMMON_LE_CHANNEL_MAP_11 = boolean("btcommon.le_channel_map.11", "RF Channel 13 (2428 MHz - Data - 11)");
    BTCOMMON_LE_CHANNEL_MAP_12 = boolean("btcommon.le_channel_map.12", "RF Channel 14 (2430 MHz - Data - 12)");
    BTCOMMON_LE_CHANNEL_MAP_13 = boolean("btcommon.le_channel_map.13", "RF Channel 15 (2432 MHz - Data - 13)");
    BTCOMMON_LE_CHANNEL_MAP_14 = boolean("btcommon.le_channel_map.14", "RF Channel 16 (2434 MHz - Data - 14)");
    BTCOMMON_LE_CHANNEL_MAP_15 = boolean("btcommon.le_channel_map.15", "RF Channel 17 (2436 MHz - Data - 15)");
    BTCOMMON_LE_CHANNEL_MAP_16 = boolean("btcommon.le_channel_map.16", "RF Channel 18 (2438 MHz - Data - 16)");
    BTCOMMON_LE_CHANNEL_MAP_17 = boolean("btcommon.le_channel_map.17", "RF Channel 19 (2440 MHz - Data - 17)");
    BTCOMMON_LE_CHANNEL_MAP_18 = boolean("btcommon.le_channel_map.18", "RF Channel 20 (2442 MHz - Data - 18)");
    BTCOMMON_LE_CHANNEL_MAP_19 = boolean("btcommon.le_channel_map.19", "RF Channel 21 (2444 MHz - Data - 19)");
    BTCOMMON_LE_CHANNEL_MAP_20 = boolean("btcommon.le_channel_map.20", "RF Channel 22 (2446 MHz - Data - 20)");
    BTCOMMON_LE_CHANNEL_MAP_21 = boolean("btcommon.le_channel_map.21", "RF Channel 23 (2448 MHz - Data - 21)");
    BTCOMMON_LE_CHANNEL_MAP_22 = boolean("btcommon.le_channel_map.22", "RF Channel 24 (2450 MHz - Data - 22)");
    BTCOMMON_LE_CHANNEL_MAP_23 = boolean("btcommon.le_channel_map.23", "RF Channel 25 (2452 MHz - Data - 23)");
    BTCOMMON_LE_CHANNEL_MAP_24 = boolean("btcommon.le_channel_map.24", "RF Channel 26 (2454 MHz - Data - 24)");
    BTCOMMON_LE_CHANNEL_MAP_25 = boolean("btcommon.le_channel_map.25", "RF Channel 27 (2456 MHz - Data - 25)");
    BTCOMMON_LE_CHANNEL_MAP_26 = boolean("btcommon.le_channel_map.26", "RF Channel 28 (2458 MHz - Data - 26)");
    BTCOMMON_LE_CHANNEL_MAP_27 = boolean("btcommon.le_channel_map.27", "RF Channel 29 (2460 MHz - Data - 27)");
    BTCOMMON_LE_CHANNEL_MAP_28 = boolean("btcommon.le_channel_map.28", "RF Channel 30 (2462 MHz - Data - 28)");
    BTCOMMON_LE_CHANNEL_MAP_29 = boolean("btcommon.le_channel_map.29", "RF Channel 31 (2464 MHz - Data - 29)");
    BTCOMMON_LE_CHANNEL_MAP_30 = boolean("btcommon.le_channel_map.30", "RF Channel 32 (2466 MHz - Data - 30)");
    BTCOMMON_LE_CHANNEL_MAP_31 = boolean("btcommon.le_channel_map.31", "RF Channel 33 (2468 MHz - Data - 31)");
    BTCOMMON_LE_CHANNEL_MAP_32 = boolean("btcommon.le_channel_map.32", "RF Channel 34 (2470 MHz - Data - 32)");
    BTCOMMON_LE_CHANNEL_MAP_33 = boolean("btcommon.le_channel_map.33", "RF Channel 35 (2472 MHz - Data - 33)");
    BTCOMMON_LE_CHANNEL_MAP_34 = boolean("btcommon.le_channel_map.34", "RF Channel 36 (2474 MHz - Data - 34)");
    BTCOMMON_LE_CHANNEL_MAP_35 = boolean("btcommon.le_channel_map.35", "RF Channel 37 (2476 MHz - Data - 35)");
    BTCOMMON_LE_CHANNEL_MAP_36 = boolean("btcommon.le_channel_map.36", "RF Channel 38 (2478 MHz - Data - 36)");
    BTCOMMON_LE_CHANNEL_MAP_37 = boolean("btcommon.le_channel_map.37", "Reserved");
    BTCOMMON_LE_CHANNEL_MAP_38 = boolean("btcommon.le_channel_map.38", "Reserved");
    BTCOMMON_LE_CHANNEL_MAP_39 = boolean("btcommon.le_channel_map.39", "Reserved");
    HCI_H4_TYPE = hex("hci_h4.type", "HCI Packet Type", 2).vals(&[(1, "HCI Command"), (2, "ACL Data"), (3, "SCO Data"), (4, "HCI Event"), (5, "ISO Data")]);
    BTHCI_CMD_OPCODE = hex("bthci_cmd.opcode", "Command Opcode", 4).vals(&OPCODE);
    BTHCI_CMD_PARAM_LENGTH = uint("bthci_cmd.param_length", "Parameter Total Length");
    BTHCI_CMD_LAP = hex("bthci_cmd.lap", "LAP", 6);
    BTHCI_CMD_INQ_LENGTH = uint("bthci_cmd.inq_length", "Inquiry Length");
    BTHCI_CMD_NUM_RESPONSES = uint("bthci_cmd.num_responses", "Num Responses");
    BTHCI_CMD_PACKET_TYPE = hex("bthci_cmd.packet_type", "Packet Type", 4);
    BTHCI_CMD_PAGE_SCAN_REPETITION_MODE = hex("bthci_cmd.page_scan_repetition_mode", "Page Scan Repetition Mode", 2);
    BTHCI_CMD_PAGE_SCAN_MODE = hex("bthci_cmd.page_scan_mode", "Page Scan Mode", 2);
    BTHCI_CMD_ALLOW_ROLE_SWITCH = hex("bthci_cmd.allow_role_switch", "Allow Role Switch", 2);
    BTHCI_CMD_CONNECTION_HANDLE = hex("bthci_cmd.connection_handle", "Connection Handle", 4);
    BTHCI_CMD_REASON = hex("bthci_cmd.reason", "Reason", 2).vals(&STATUS);
    BTHCI_CMD_SCAN_ENABLE = hex("bthci_cmd.scan_enable", "Scan Enable", 2);
    BTHCI_CMD_AUTH_ENABLE = hex("bthci_cmd.auth_enable", "Authentication Enable", 2);
    BTHCI_CMD_INQ_MODE = uint("bthci_cmd.inq_mode", "Inquiry Mode");
    BTHCI_CMD_LE_ADVTS_INTERVAL_MIN = uint("bthci_cmd.le_advts_interval_min", "Advertising Interval Min");
    BTHCI_CMD_LE_ADVTS_INTERVAL_MAX = uint("bthci_cmd.le_advts_interval_max", "Advertising Interval Max");
    BTHCI_CMD_LE_ADVTS_TYPE = hex("bthci_cmd.le_advts_type", "Advertising Type", 2);
    BTHCI_CMD_LE_OWN_ADDRESS_TYPE = hex("bthci_cmd.le_own_address_type", "Own Address Type", 2);
    BTHCI_CMD_LE_PEER_ADDRESS_TYPE = hex("bthci_cmd.le_peer_address_type", "Peer Address Type", 2);
    BTHCI_CMD_LE_ADVTS_FILTER_POLICY = hex("bthci_cmd.le_advts_filter_policy", "Advertising Filter Policy", 2);
    BTHCI_CMD_LE_DATA_LENGTH = uint("bthci_cmd.le_data_length", "Data Length");
    BTHCI_CMD_LE_ADVTS_ENABLE = hex("bthci_cmd.le_advts_enable", "Advertising Enable", 2);
    BTHCI_CMD_LE_SCAN_TYPE = hex("bthci_cmd.le_scan_type", "Scan Type", 2);
    BTHCI_CMD_LE_SCAN_INTERVAL = uint("bthci_cmd.le_scan_interval", "Scan Interval");
    BTHCI_CMD_LE_SCAN_WINDOW = uint("bthci_cmd.le_scan_window", "Scan Window");
    BTHCI_CMD_LE_SCAN_FILTER_POLICY = hex("bthci_cmd.le_scan_filter_policy", "Scan Filter Policy", 2);
    BTHCI_CMD_LE_SCAN_ENABLE = hex("bthci_cmd.le_scan_enable", "Scan Enable", 2);
    BTHCI_CMD_LE_FILTER_DUPLICATES = hex("bthci_cmd.le_filter_duplicates", "Filter Duplicates", 2);
    BTHCI_CMD_LE_INITIATOR_FILTER_POLICY = hex("bthci_cmd.le_initiator_filter_policy", "Initiator Filter Policy", 2);
    BTHCI_CMD_LE_CON_INTERVAL_MIN = uint("bthci_cmd.le_con_interval_min", "Connection Interval Min");
    BTHCI_CMD_LE_CON_INTERVAL_MAX = uint("bthci_cmd.le_con_interval_max", "Connection Interval Max");
    BTHCI_CMD_LE_CON_LATENCY = uint("bthci_cmd.le_con_latency", "Max Connection Latency");
    BTHCI_CMD_LE_SUPV_TIMEOUT = uint("bthci_cmd.le_supv_timeout", "Supervision Timeout");
    BTHCI_CMD_LE_MIN_CE_LENGTH = uint("bthci_cmd.le_min_ce_length", "Min CE Length");
    BTHCI_CMD_LE_MAX_CE_LENGTH = uint("bthci_cmd.le_max_ce_length", "Max CE Length");
    BTHCI_EVT_CODE = hex("bthci_evt.code", "Event Code", 2).vals(&[(1, "Inquiry Complete"), (2, "Inquiry Result"), (3, "Connect Complete"), (4, "Connect Request"), (5, "Disconnect Complete"), (6, "Authentication Complete"), (7, "Remote Name Request Complete"), (8, "Encryption Change [v1]"), (9, "Change Connection Link Key Complete"), (0xb, "Read Remote Supported Features"), (0xc, "Read Remote Version Information Complete"), (0xd, "QoS Setup Complete"), (0xe, "Command Complete"), (0xf, "Command Status"), (0x10, "Hardware Error"), (0x11, "Flush Occurred"), (0x12, "Role Change"), (0x13, "Number of Completed Packets"), (0x14, "Mode Change"), (0x15, "Return Link Keys"), (0x16, "PIN Code Request"), (0x17, "Link Key Request"), (0x18, "Link Key Notification"), (0x1a, "Data Buffer Overflow"), (0x1b, "Max Slots Change"), (0x1c, "Read Clock Offset Complete"), (0x1d, "Connection Packet Type Changed"), (0x1e, "QoS Violation"), (0x20, "Page Scan Repetition Mode Change"), (0x21, "Flow Specification Complete"), (0x22, "Inquiry Result With RSSI"), (0x23, "Read Remote Extended Features Complete"), (0x2c, "Synchronous Connection Complete"), (0x2d, "Synchronous Connection Changed"), (0x2e, "Sniff Subrating"), (0x2f, "Extended Inquiry Result"), (0x30, "Encryption Key Refresh Complete"), (0x31, "IO Capability Request"), (0x32, "IO Capability Response"), (0x33, "User Confirmation Request"), (0x34, "User Passkey Request"), (0x35, "Remote OOB Data Request"), (0x36, "Simple Pairing Complete"), (0x38, "Link Supervision Timeout Changed"), (0x39, "Enhanced Flush Complete"), (0x3b, "User Passkey Notification"), (0x3c, "Keypress Notification"), (0x3d, "Remote Host Supported Features Notification"), (0x3e, "LE Meta"), (0x57, "Authenticated Payload Timeout Expired"), (0xff, "Vendor-Specific")]);
    BTHCI_EVT_PARAM_LENGTH = uint("bthci_evt.param_length", "Parameter Total Length");
    BTHCI_EVT_OPCODE = hex("bthci_evt.opcode", "Command Opcode", 4).vals(&OPCODE);
    BTHCI_EVT_STATUS = hex("bthci_evt.status", "Status", 2).vals(&STATUS);
    BTHCI_EVT_CONNECTION_HANDLE = hex("bthci_evt.connection_handle", "Connection Handle", 4);
    BTHCI_EVT_LINK_TYPE = hex("bthci_evt.link_type", "Link Type", 2);
    BTHCI_EVT_ENCRYPTION_MODE = hex("bthci_evt.encryption_mode", "Encryption Mode", 2);
    BTHCI_EVT_REASON = hex("bthci_evt.reason", "Reason", 2).vals(&STATUS);
    BTHCI_EVT_ENCRYPTION_ENABLE = hex("bthci_evt.encryption_enable", "Encryption Enable", 2);
    BTHCI_EVT_NUM_COMMAND_PACKETS = uint("bthci_evt.num_command_packets", "Number of Allowed Command Packets");
    BTHCI_EVT_RSSI = int("bthci_evt.rssi", "RSSI");
    BTHCI_EVT_ROLE = hex("bthci_evt.role", "Role", 2);
    BTHCI_EVT_NUM_HANDLES = uint("bthci_evt.num_handles", "Number of Connection Handles");
    BTHCI_EVT_NUM_COMPL_PACKETS = uint("bthci_evt.num_compl_packets", "Number of Completed Packets");
    BTHCI_EVT_NUMERIC_VALUE = uint("bthci_evt.numeric_value", "Numeric Value");
    BTHCI_EVT_LE_META_SUBEVENT = hex("bthci_evt.le_meta_subevent", "Sub Event", 2).vals(&[(1, "LE Connection Complete"), (2, "LE Advertising Report"), (3, "LE Connection Update Complete"), (4, "LE Read Remote Features Complete"), (5, "LE Long Term Key Request"), (6, "LE Remote Connection Parameter Request"), (7, "LE Data Length Change"), (8, "LE Read Local P-256 Public Key Complete"), (9, "LE Generate DHKey Complete"), (0xa, "LE Enhanced Connection Complete [v1]"), (0xb, "LE Direct Advertising Report"), (0xc, "LE PHY Update Complete"), (0xd, "LE Extended Advertising Report"), (0xe, "LE Periodic Advertising Sync Established [v1]"), (0xf, "LE Periodic Advertising Report [v1]"), (0x10, "LE Periodic Advertising Sync Lost"), (0x11, "LE Scan Timeout"), (0x12, "LE Advertising Set Terminated"), (0x13, "LE Scan Request Received"), (0x14, "LE Channel Selection Algorithm"), (0x19, "LE CIS Established [v1]"), (0x1a, "LE CIS Request"), (0x23, "LE Subrate Change")]);
    BTHCI_EVT_LE_PEER_ADDRESS_TYPE = hex("bthci_evt.le_peer_address_type", "Peer Address Type", 2);
    BTHCI_EVT_LE_CON_INTERVAL = uint("bthci_evt.le_con_interval", "Connection Interval");
    BTHCI_EVT_LE_CON_LATENCY = uint("bthci_evt.le_con_latency", "Connection Latency");
    BTHCI_EVT_LE_SUPV_TIMEOUT = uint("bthci_evt.le_supv_timeout", "Supervision Timeout");
    BTHCI_EVT_LE_CENTRAL_CLOCK_ACCURACY = hex("bthci_evt.le_central_clock_accuracy", "Central Clock Accuracy", 2);
    BTHCI_EVT_LE_NUM_REPORTS = uint("bthci_evt.le_num_reports", "Num Reports");
    BTHCI_EVT_LE_ADVTS_EVENT_TYPE = hex("bthci_evt.le_advts_event_type", "Event Type", 2);
    BTHCI_EVT_DATA_LENGTH = uint("bthci_evt.data_length", "Data Length");
    BTHCI_EVT_LE_FEATURES = hex("bthci_evt.le_features", "Supported LE Features", 16);
    BTHCI_EVT_LE_RANDOM_NUMBER = bytes("bthci_evt.le_random_number", "Random Number");
    BTHCI_EVT_LE_ENCRYPTED_DIVERSIFIER = hex("bthci_evt.le_encrypted_diversifier", "Encrypted Diversifier", 4);
    BTHCI_EVT_LE_MIN_INTERVAL = uint("bthci_evt.le_min_interval", "Min Connection Interval");
    BTHCI_EVT_LE_MAX_INTERVAL = uint("bthci_evt.le_max_interval", "Max Connection Interval");
    BTHCI_ACL_LENGTH = uint("bthci_acl.length", "Data Total Length");
    BTHCI_SCO_LENGTH = uint("bthci_sco.length", "Data Total Length");
    BTL2CAP_PSM = hex("btl2cap.psm", "PSM", 4).vals(&[(1, "SDP"), (3, "RFCOMM"), (5, "TCS-BIN"), (7, "TCS-BIN-CORDLESS"), (0xf, "BNEP"), (0x11, "HID-Control"), (0x13, "HID-Interrupt"), (0x15, "UPnP"), (0x17, "AVCTP-Control"), (0x19, "AVDTP"), (0x1b, "AVCTP-Browsing"), (0x1f, "ATT"), (0x21, "3DSP")]);
    BTL2CAP_PAYLOAD = bytes("btl2cap.payload", "Payload");
    BTL2CAP_CMD_CODE = hex("btl2cap.cmd_code", "Command Code", 2).vals(&[(1, "Command Reject"), (2, "Connection Request"), (3, "Connection Response"), (4, "Configure Request"), (5, "Configure Response"), (6, "Disconnection Request"), (7, "Disconnection Response"), (8, "Echo Request"), (9, "Echo Response"), (0xa, "Information Request"), (0xb, "Information Response"), (0xc, "Create Channel Request"), (0xd, "Create Channel Response"), (0xe, "Move Channel Request"), (0xf, "Move Channel Response"), (0x10, "Move Channel Confirmation"), (0x11, "Move Channel Confirmation Response"), (0x12, "Connection Parameter Update Request"), (0x13, "Connection Parameter Update Response"), (0x14, "LE Credit Based Connection Request"), (0x15, "LE Credit Based Connection Response"), (0x16, "LE Flow Control Credit"), (0x17, "L2CAP Credit Based Connection Request"), (0x18, "L2CAP Credit Based Connection Response"), (0x19, "L2CAP Credit Based Reconfigure Request"), (0x1a, "L2CAP Credit Based Reconfigure Response")]);
    BTL2CAP_CMD_IDENT = hex("btl2cap.cmd_ident", "Command Identifier", 2);
    BTL2CAP_CMD_LENGTH = uint("btl2cap.cmd_length", "Command Length");
    BTL2CAP_REJ_REASON = hex("btl2cap.rej_reason", "Reason", 4).vals(&[(0, "Command not understood"), (1, "Signaling MTU exceeded"), (2, "Invalid CID in request")]);
    BTL2CAP_SCID = hex("btl2cap.scid", "Source CID", 4);
    BTL2CAP_DCID = hex("btl2cap.dcid", "Destination CID", 4);
    BTL2CAP_RESULT = hex("btl2cap.result", "Result", 4).vals(&[(0, "Success"), (1, "Pending"), (2, "Refused - PSM not supported"), (3, "Refused - security block"), (4, "Refused - no resources available")]);
    BTL2CAP_STATUS = hex("btl2cap.status", "Status", 4);
    BTL2CAP_CONF_RESULT = hex("btl2cap.conf_result", "Result", 4).vals(&[(0, "Success"), (1, "Failure - unacceptable parameters"), (2, "Failure - reject (no reason provided)"), (3, "Failure - unknown options"), (4, "Pending"), (5, "Failure - flow spec rejected")]);
    BTL2CAP_DATA = bytes("btl2cap.data", "Data");
    BTL2CAP_INFO_TYPE = hex("btl2cap.info_type", "Information Type", 4).vals(&[(1, "Connectionless MTU"), (2, "Extended Features Mask"), (3, "Fixed Channels Supported")]);
    BTL2CAP_INFO_RESULT = hex("btl2cap.info_result", "Result", 4).vals(&[(0, "Success"), (1, "Not Supported")]);
    BTL2CAP_INFO_MTU = uint("btl2cap.info_mtu", "Remote Entity MTU");
    BTL2CAP_MIN_INTERVAL = uint("btl2cap.min_interval", "Min. Interval");
    BTL2CAP_MAX_INTERVAL = uint("btl2cap.max_interval", "Max. Interval");
    BTL2CAP_PERIPHERAL_LATENCY = uint("btl2cap.peripheral_latency", "Peripheral Latency");
    BTL2CAP_TIMEOUT_MULTIPLIER = uint("btl2cap.timeout_multiplier", "Timeout Multiplier");
    BTL2CAP_MOVE_RESULT = hex("btl2cap.move_result", "Move Result", 4).vals(&[(0, "Accepted"), (1, "Rejected")]);
    BTL2CAP_LE_PSM = hex("btl2cap.le_psm", "LE PSM", 4);
    BTL2CAP_OPTION_MTU = uint("btl2cap.option_mtu", "MTU");
    BTL2CAP_OPTION_MPS = uint("btl2cap.mps", "MPS");
    BTL2CAP_INITIAL_CREDITS = uint("btl2cap.initial_credits", "Initial Credits");
    BTL2CAP_LE_RESULT = hex("btl2cap.le_result", "LE Result", 4);
    BTL2CAP_OPTION_TYPE = hex("btl2cap.option_type", "Type", 2).vals(&[(1, "Maximum Transmission Unit"), (2, "Flush Timeout"), (3, "Quality of Service"), (4, "Retransmission and Flow Control"), (5, "FCS"), (6, "Extended Flow Specification"), (7, "Extended Window Size")]);
    BTL2CAP_OPTION_LENGTH = uint("btl2cap.option_length", "Length");
    BTL2CAP_OPTION_FLUSHTO = uint("btl2cap.option_flushto", "Flush Timeout (ms)");
    BTL2CAP_RETRANSMISSIONMODE = hex("btl2cap.retransmissionmode", "Mode", 2);
    BTL2CAP_TXWINDOW = uint("btl2cap.txwindow", "TxWindow");
    BTL2CAP_MAXTRANSMIT = uint("btl2cap.maxtransmit", "MaxTransmit");
    BTL2CAP_RETRANSMITTIMEOUT = uint("btl2cap.retransmittimeout", "Retransmit timeout (ms)");
    BTL2CAP_MONITORTIMEOUT = uint("btl2cap.monitortimeout", "Monitor Timeout (ms)");
    BTL2CAP_MPS = uint("btl2cap.mps", "MPS");
    BTL2CAP_OPTION_WINDOW = uint("btl2cap.option_window", "Extended Window Size");
    BTATT_OPCODE = hex("btatt.opcode", "Opcode", 2).vals(&ATT);
    BTATT_REQ_OPCODE_IN_ERROR = hex("btatt.req_opcode_in_error", "Request Opcode in Error", 2).vals(&ATT);
    BTATT_HANDLE = hex("btatt.handle", "Handle", 4);
    BTATT_ERROR_CODE = hex("btatt.error_code", "Error Code", 2).vals(&[(1, "Invalid Handle"), (2, "Read not Permitted"), (3, "Write not Permitted"), (4, "Invalid PDU"), (5, "Insufficient Authentication"), (6, "Request not Supported"), (7, "Invalid Offset"), (8, "Insufficient Authorization"), (9, "Prepare Queue Full"), (0xa, "Attribute Not Found"), (0xb, "Attribute Not Long"), (0xc, "Insufficient Encryption Key Size"), (0xd, "Invalid Attribute Value Length"), (0xe, "Unlikely Error"), (0xf, "Insufficient Encryption"), (0x10, "Unsupported Group Type"), (0x11, "Insufficient Resources"), (0xfc, "Write Request Rejected"), (0xfd, "Client Characteristic Configuration Descriptor Improperly Configured"), (0xfe, "Procedure Already in Progress"), (0xff, "Out of Range")]);
    BTATT_CLIENT_RX_MTU = uint("btatt.client_rx_mtu", "Client Rx MTU");
    BTATT_SERVER_RX_MTU = uint("btatt.server_rx_mtu", "Server Rx MTU");
    BTATT_STARTING_HANDLE = hex("btatt.starting_handle", "Starting Handle", 4);
    BTATT_ENDING_HANDLE = hex("btatt.ending_handle", "Ending Handle", 4);
    BTATT_UUID_FORMAT = hex("btatt.uuid_format", "UUID Format", 2).vals(&[(1, "16-bit UUIDs"), (2, "128-bit UUIDs")]);
    BTATT_GROUP_END_HANDLE = hex("btatt.group_end_handle", "Group End Handle", 4);
    BTATT_LENGTH = uint("btatt.length", "Length");
    BTATT_OFFSET = uint("btatt.offset", "Offset");
    BTSMP_OPCODE = hex("btsmp.opcode", "Opcode", 2).vals(&[(1, "Pairing Request"), (2, "Pairing Response"), (3, "Pairing Confirm"), (4, "Pairing Random"), (5, "Pairing Failed"), (6, "Encryption Information"), (7, "Central Identification"), (8, "Identity Information"), (9, "Identity Address Information"), (0xa, "Signing Information"), (0xb, "Security Request"), (0xc, "Pairing Public Key"), (0xd, "Pairing DHKey Check"), (0xe, "Pairing Keypress Notification")]);
    BTSMP_AUTHREQ = hex("btsmp.authreq", "AuthReq", 2);
    BTSMP_IO_CAPABILITY = hex("btsmp.io_capability", "IO Capability", 2).vals(&[(0, "Display Only"), (1, "Display Yes/No"), (2, "Keyboard Only"), (3, "No Input, No Output"), (4, "Keyboard, Display")]);
    BTSMP_OOB_DATA_FLAGS = hex("btsmp.oob_data_flags", "OOB Data Flags", 2);
    BTSMP_MAX_ENC_KEY_SIZE = uint("btsmp.max_enc_key_size", "Max Encryption Key Size");
    BTSMP_CFM_VALUE = bytes("btsmp.cfm_value", "Confirm Value");
    BTSMP_RANDOM_VALUE = bytes("btsmp.random_value", "Random Value");
    BTSMP_REASON = hex("btsmp.reason", "Reason", 2).vals(&[(1, "Passkey Entry Failed"), (2, "OOB Not Available"), (3, "Authentication Requirements"), (4, "Confirm Value Failed"), (5, "Pairing Not Supported"), (6, "Encryption Key Size"), (7, "Command Not Supported"), (8, "Unspecified Reason"), (9, "Repeated Attempts"), (0xa, "Invalid Parameters"), (0xb, "DHKey Check Failed"), (0xc, "Numeric Comparison Failed"), (0xd, "BR/EDR pairing in progress"), (0xe, "Cross-transport Key Derivation/Generation not allowed"), (0xf, "Key Rejected")]);
    BTSMP_LONG_TERM_KEY = bytes("btsmp.long_term_key", "Long Term Key");
    BTSMP_EDIV = hex("btsmp.ediv", "Encrypted Diversifier (EDIV)", 4);
    BTSMP_ID_RESOLVING_KEY = bytes("btsmp.id_resolving_key", "Identity Resolving Key");
    BTSMP_ADDRESS_TYPE = hex("btsmp.address_type", "Address Type", 2);
    BTSMP_SIGNATURE_KEY = bytes("btsmp.signature_key", "Signature Key");
    BTSMP_PUBLIC_KEY_X = bytes("btsmp.public_key_x", "Public Key X");
    BTSMP_PUBLIC_KEY_Y = bytes("btsmp.public_key_y", "Public Key Y");
    BTSMP_DHKEY_CHECK = bytes("btsmp.dhkey_check", "DHKey Check");
    BTSMP_NOTIFICATION_TYPE = hex("btsmp.notification_type", "Notification Type", 2).vals(&[(0, "Passkey Entry Started"), (1, "Passkey Digit Entered"), (2, "Passkey Digit Erased"), (3, "Passkey Cleared"), (4, "Passkey Entry Completed")]);
    BTCOMMON_EIR_AD_ENTRY_LENGTH = uint("btcommon.eir_ad.entry.length", "Length");
    BTCOMMON_EIR_AD_ENTRY_TYPE = hex("btcommon.eir_ad.entry.type", "Type", 2).vals(&[(1, "Flags"), (2, "16-bit Service Class UUIDs (incomplete)"), (3, "16-bit Service Class UUIDs"), (4, "32-bit Service Class UUIDs (incomplete)"), (5, "32-bit Service Class UUIDs"), (6, "128-bit Service Class UUIDs (incomplete)"), (7, "128-bit Service Class UUIDs"), (8, "Device Name (shortened)"), (9, "Device Name"), (0xa, "Tx Power Level"), (0xd, "Class Of Device"), (0x12, "Peripheral Connection Interval Range"), (0x14, "List of 16-bit Service Solicitation UUIDs"), (0x16, "Service Data - 16 bit UUID"), (0x19, "Appearance"), (0x1b, "LE Bluetooth Device Address"), (0x24, "URI"), (0xff, "Manufacturer Specific")]);
    BTCOMMON_EIR_AD_ENTRY_POWER_LEVEL = int("btcommon.eir_ad.entry.power_level", "Power Level (dBm)");
    BTCOMMON_EIR_AD_ENTRY_CONNECTION_INTERVAL_MIN = uint("btcommon.eir_ad.entry.connection_interval_min", "Connection Interval Min");
    BTCOMMON_EIR_AD_ENTRY_CONNECTION_INTERVAL_MAX = uint("btcommon.eir_ad.entry.connection_interval_max", "Connection Interval Max");
    BTCOMMON_EIR_AD_ENTRY_APPEARANCE = hex("btcommon.eir_ad.entry.appearance", "Appearance", 4);
    BTCOMMON_EIR_AD_ENTRY_SERVICE_DATA = bytes("btcommon.eir_ad.entry.service_data", "Service Data");
    BTCOMMON_EIR_AD_ENTRY_COMPANY_ID = hex("btcommon.eir_ad.entry.company_id", "Company ID", 4);
    BTCOMMON_EIR_AD_ENTRY_DATA = bytes("btcommon.eir_ad.entry.data", "Data");
    BTLE_RF_FLAGS = hex("btle_rf.flags", "Flags", 4);
    BTLE_ACCESS_ADDRESS = hex("btle.access_address", "Access Address", 8);
    BTLE_ADVERTISING_HEADER_LENGTH = uint("btle.advertising_header.length", "Length");
    BTLE_LINK_LAYER_DATA_ACCESS_ADDRESS = hex("btle.link_layer_data.access_address", "Access Address", 8);
    BTLE_LINK_LAYER_DATA_CRC_INIT = hex("btle.link_layer_data.crc_init", "CRC Init", 6);
    BTLE_LINK_LAYER_DATA_WINDOW_SIZE = uint("btle.link_layer_data.window_size", "Window Size");
    BTLE_LINK_LAYER_DATA_WINDOW_OFFSET = uint("btle.link_layer_data.window_offset", "Window Offset");
    BTLE_LINK_LAYER_DATA_INTERVAL = uint("btle.link_layer_data.interval", "Interval");
    BTLE_LINK_LAYER_DATA_LATENCY = uint("btle.link_layer_data.latency", "Latency");
    BTLE_LINK_LAYER_DATA_TIMEOUT = uint("btle.link_layer_data.timeout", "Timeout");
    BTLE_LINK_LAYER_DATA_CHANNEL_MAP = bytes("btle.link_layer_data.channel_map", "Channel Map");
    BTLE_DATA_HEADER_LENGTH = uint("btle.data_header.length", "Length");
    BTLE_CONTROL_OPCODE = hex("btle.control_opcode", "Control Opcode", 2).vals(&[(0, "LL_CONNECTION_UPDATE_IND"), (1, "LL_CHANNEL_MAP_IND"), (2, "LL_TERMINATE_IND"), (3, "LL_ENC_REQ"), (4, "LL_ENC_RSP"), (5, "LL_START_ENC_REQ"), (6, "LL_START_ENC_RSP"), (7, "LL_UNKNOWN_RSP"), (8, "LL_FEATURE_REQ"), (9, "LL_FEATURE_RSP"), (0xa, "LL_PAUSE_ENC_REQ"), (0xb, "LL_PAUSE_ENC_RSP"), (0xc, "LL_VERSION_IND"), (0xd, "LL_REJECT_IND"), (0xe, "LL_PERIPHERAL_FEATURE_REQ"), (0xf, "LL_CONNECTION_PARAM_REQ"), (0x10, "LL_CONNECTION_PARAM_RSP"), (0x11, "LL_REJECT_EXT_IND"), (0x12, "LL_PING_REQ"), (0x13, "LL_PING_RSP"), (0x14, "LL_LENGTH_REQ"), (0x15, "LL_LENGTH_RSP"), (0x16, "LL_PHY_REQ"), (0x17, "LL_PHY_RSP"), (0x18, "LL_PHY_UPDATE_IND"), (0x19, "LL_MIN_USED_CHANNELS_IND"), (0x1a, "LL_CTE_REQ"), (0x1b, "LL_CTE_RSP"), (0x1c, "LL_PERIODIC_SYNC_IND"), (0x1d, "LL_CLOCK_ACCURACY_REQ"), (0x1e, "LL_CLOCK_ACCURACY_RSP"), (0x1f, "LL_CIS_REQ"), (0x20, "LL_CIS_RSP"), (0x21, "LL_CIS_IND"), (0x22, "LL_CIS_TERMINATE_IND"), (0x23, "LL_POWER_CONTROL_REQ"), (0x24, "LL_POWER_CONTROL_RSP"), (0x25, "LL_POWER_CHANGE_IND"), (0x26, "LL_SUBRATE_REQ"), (0x27, "LL_SUBRATE_IND")]);
    BTLE_L2CAP_DATA = none("btle.l2cap_data", "L2CAP Fragment");
    BTLE_CONTROL_WINDOW_SIZE = uint("btle.control.window_size", "Window Size");
    BTLE_CONTROL_WINDOW_OFFSET = uint("btle.control.window_offset", "Window Offset");
    BTLE_CONTROL_INTERVAL = uint("btle.control.interval", "Interval");
    BTLE_CONTROL_LATENCY = uint("btle.control.latency", "Latency");
    BTLE_CONTROL_TIMEOUT = uint("btle.control.timeout", "Timeout");
    BTLE_CONTROL_INSTANT = uint("btle.control.instant", "Instant");
    BTLE_CONTROL_CHANNEL_MAP = bytes("btle.control.channel_map", "Channel Map");
    BTLE_CONTROL_ERROR_CODE = hex("btle.control.error_code", "Error Code", 2);
    BTLE_CONTROL_UNKNOWN_TYPE = hex("btle.control.unknown_type", "Unknown Type", 2);
    BTLE_CONTROL_RANDOM_NUMBER = uint("btle.control.random_number", "Random Number").disp(Disp::DecHex(16));
    BTLE_CONTROL_ENCRYPTED_DIVERSIFIER = uint("btle.control.encrypted_diversifier", "Encrypted Diversifier").disp(Disp::DecHex(4));
    BTLE_CONTROL_CENTRAL_SESSION_KEY_DIVERSIFIER = uint("btle.control.central_session_key_diversifier", "Central Session Key Diversifier").disp(Disp::DecHex(16));
    BTLE_CONTROL_CENTRAL_SESSION_INITIALIZATION_VECTOR = uint("btle.control.central_session_initialization_vector", "Central Session Initialization Vector").disp(Disp::DecHex(8));
    BTLE_CONTROL_PERIPHERAL_SESSION_KEY_DIVERSIFIER = uint("btle.control.peripheral_session_key_diversifier", "Peripheral Session Key Diversifier").disp(Disp::DecHex(16));
    BTLE_CONTROL_PERIPHERAL_SESSION_INITIALIZATION_VECTOR = uint("btle.control.peripheral_session_initialization_vector", "Peripheral Session Initialization Vector").disp(Disp::DecHex(16));
    BTLE_CONTROL_VERSION_NUMBER = hex("btle.control.version_number", "Version Number", 2);
    BTLE_CONTROL_COMPANY_ID = hex("btle.control.company_id", "Company Id", 4);
    BTLE_CONTROL_SUBVERSION_NUMBER = hex("btle.control.subversion_number", "Subversion Number", 4);
    BTLE_CONTROL_REJECT_OPCODE = hex("btle.control.reject_opcode", "Reject Opcode", 2);
    BTLE_CONTROL_MAX_RX_OCTETS = uint("btle.control.max_rx_octets", "Max RX octets");
    BTLE_CONTROL_MAX_RX_TIME = uint("btle.control.max_rx_time", "Max RX time");
    BTLE_CONTROL_MAX_TX_OCTETS = uint("btle.control.max_tx_octets", "Max TX octets");
    BTLE_CONTROL_MAX_TX_TIME = uint("btle.control.max_tx_time", "Max TX time");
    HCI_H4 = proto("hci_h4", "Bluetooth HCI H4", "HCI H4");
    BLUETOOTH = proto("bluetooth", "Bluetooth", "Bluetooth");
    BTLE = proto("btle", "Bluetooth Low Energy Link Layer", "LE LL");
    BTLE_RF = proto("btle_rf", "Bluetooth Low Energy RF Info", "LE RF");
    BTATT = proto("btatt", "Bluetooth Attribute Protocol", "ATT");
    BTSMP = proto("btsmp", "Bluetooth Security Manager Protocol", "SMP");
    HCI_H4_DIRECTION = hex("hci_h4.direction", "Direction", 2).vals(&[(0, "Sent"), (1, "Rcvd")]);
    BTHCI_CMD = proto("bthci_cmd", "Bluetooth HCI Command", "HCI_CMD");
    BTHCI_CMD_OPCODE_OCF = hex("bthci_cmd.opcode.ocf", "Opcode Command Field", 4).vals(&OPCODE);
    BTHCI_CMD_BD_ADDR = mac("bthci_cmd.bd_addr", "BD_ADDR");
    BTHCI_CMD_DEVICE_NAME = string("bthci_cmd.device_name", "Device Name");
    BTHCI_EVT = proto("bthci_evt", "Bluetooth HCI Event", "HCI_EVT");
    BTHCI_EVT_OPCODE_OCF = hex("bthci_evt.opcode.ocf", "Opcode Command Field", 4);
    BTHCI_EVT_BD_ADDR = mac("bthci_evt.bd_addr", "BD_ADDR");
    BTHCI_EVT_REMOTE_NAME = string("bthci_evt.remote_name", "Remote Name");
    BTHCI_EVT_LE_LOCAL_RPA = mac("bthci_evt.le_local_rpa", "Local Resolvable Private Address");
    BTHCI_EVT_LE_PEER_RPA = mac("bthci_evt.le_peer_rpa", "Peer Resolvable Private Address");
    BTHCI_ACL = proto("bthci_acl", "Bluetooth HCI ACL Packet", "HCI_ACL");
    BTHCI_SCO = proto("bthci_sco", "Bluetooth HCI SCO Packet", "HCI_SCO");
    BTHCI_SCO_DATA = none("bthci_sco.data", "Data");
    BTL2CAP = proto("btl2cap", "Bluetooth L2CAP Protocol", "L2CAP");
    BTL2CAP_LENGTH = uint("btl2cap.length", "Length");
    BTL2CAP_CID = hex("btl2cap.cid", "CID", 4).vals(&[(1, "L2CAP Signaling Channel"), (2, "Connectionless Channel"), (3, "AMP Manager Protocol"), (4, "Attribute Protocol"), (5, "Low Energy L2CAP Signaling Channel"), (6, "Security Manager Protocol"), (7, "BR/EDR Security Manager"), (0x3f, "AMP Test Manager")]);
    BTL2CAP_COMMAND = none("btl2cap.command", "Command");
    BTL2CAP_INFO_EXTFEATURES = none("btl2cap.info_extfeatures", "Extended Features");
    BTL2CAP_CONF_PARAM_OPTION = none("btl2cap.conf_param_option", "Configuration Parameter Option");
    BTL2CAP_OPTION_FCS = hex("btl2cap.option_fcs", "FCS", 4);
    BTATT_UUID16 = hex("btatt.uuid16", "UUID", 4).vals(&UUID16);
    BTATT_UUID128 = bytes("btatt.uuid128", "UUID");
    BTATT_VALUE = bytes("btatt.value", "Value");
    BTATT_INFORMATION_DATA = none("btatt.information_data", "Information Data");
    BTATT_ATTRIBUTE_DATA = none("btatt.attribute_data", "Attribute Data");
    BTSMP_INITIATOR_KEY_DISTRIBUTION = hex("btsmp.initiator_key_distribution", "Initiator Key Distribution", 2);
    BTSMP_RESPONDER_KEY_DISTRIBUTION = hex("btsmp.responder_key_distribution", "Responder Key Distribution", 2);
    BTSMP_BD_ADDR = mac("btsmp.bd_addr", "BD_ADDR");
    BTCOMMON_EIR_AD_ADVERTISING_DATA = none("btcommon.eir_ad.advertising_data", "Advertising Data");
    BTCOMMON_EIR_AD_UNUSED = none("btcommon.eir_ad.unused", "Unused");
    BTCOMMON_EIR_AD_ENTRY = none("btcommon.eir_ad.entry", "Entry");
    BTCOMMON_EIR_AD_ENTRY_UUID_16 = hex("btcommon.eir_ad.entry.uuid_16", "UUID 16", 4).vals(&UUID16);
    BTCOMMON_EIR_AD_ENTRY_UUID_32 = hex("btcommon.eir_ad.entry.uuid_32", "UUID 32", 8);
    BTCOMMON_EIR_AD_ENTRY_UUID_128 = bytes("btcommon.eir_ad.entry.uuid_128", "UUID 128");
    BTCOMMON_EIR_AD_ENTRY_DEVICE_NAME = string("btcommon.eir_ad.entry.device_name", "Device Name");
    BTLE_RF_CHANNEL = uint("btle_rf.channel", "RF Channel");
    BTLE_RF_SIGNAL_DBM = int("btle_rf.signal_dbm", "Signal dBm");
    BTLE_RF_SIGNED_BYTE_UNUSED = int("btle_rf.signed_byte_unused", "Unused signed byte");
    BTLE_RF_NOISE_DBM = int("btle_rf.noise_dbm", "Noise dBm");
    BTLE_RF_ACCESS_ADDRESS_OFFENSES = uint("btle_rf.access_address_offenses", "Access Address Offenses");
    BTLE_RF_UNSIGNED_BYTE_UNUSED = uint("btle_rf.unsigned_byte_unused", "Unused unsigned byte");
    BTLE_RF_REFERENCE_ACCESS_ADDRESS = hex("btle_rf.reference_access_address", "Reference Access Address", 8);
    BTLE_RF_WORD_UNUSED = hex("btle_rf.word_unused", "Unused word", 8);
    BTLE_CRC = hex("btle.crc", "CRC", 6);
    BTLE_ADVERTISING_HEADER = hex("btle.advertising_header", "Packet Header", 4);
    BTLE_ADVERTISING_ADDRESS = mac("btle.advertising_address", "Advertising Address");
    BTLE_SCAN_RESPONSE_DATA = bytes("btle.scan_response_data", "Scan Response Data");
    BTLE_TARGET_ADDRESS = mac("btle.target_address", "Target Address");
    BTLE_SCANNING_ADDRESS = mac("btle.scanning_address", "Scanning Address");
    BTLE_INITIATOR_ADDRESS = mac("btle.initiator_address", "Initiator Address");
    BTLE_LINK_LAYER_DATA = none("btle.link_layer_data", "Link Layer Data");
    BTLE_DATA_HEADER = none("btle.data_header", "Data Header");
}
static OPCODE: [(u64, &str); 141] = [(0x0401, "Inquiry"), (0x0402, "Inquiry Cancel"), (0x0403, "Periodic Inquiry Mode"), (0x0404, "Exit Periodic Inquiry Mode"), (0x0405, "Create Connection"), (0x0406, "Disconnect"), (0x0408, "Create Connection Cancel"), (0x0409, "Accept Connection Request"), (0x040a, "Reject Connection Request"), (0x040b, "Link Key Request Reply"), (0x040c, "Link Key Request Negative Reply"), (0x040d, "PIN Code Request Reply"), (0x040e, "PIN Code Request Negative Reply"), (0x040f, "Change Connection Packet Type"), (0x0411, "Authentication Requested"), (0x0413, "Set Connection Encryption"), (0x0415, "Change Connection Link Key"), (0x0417, "Link Key Selection"), (0x0419, "Remote Name Request"), (0x041a, "Remote Name Request Cancel"), (0x041b, "Read Remote Supported Features"), (0x041c, "Read Remote Extended Features"), (0x041d, "Read Remote Version Information"), (0x041f, "Read Clock offset"), (0x0428, "Setup Synchronous Connection"), (0x0429, "Accept Synchronous Connection Request"), (0x042a, "Reject Synchronous Connection Request"), (0x042b, "IO Capability Request Reply"), (0x042c, "User Confirmation Request Reply"), (0x042d, "User Confirmation Request Negative Reply"), (0x042e, "User Passkey Request Reply"), (0x042f, "User Passkey Request Negative Reply"),
    (0x0801, "Hold Mode"), (0x0803, "Sniff Mode"), (0x0804, "Exit Sniff Mode"), (0x0807, "QoS Setup"), (0x0809, "Role Discovery"), (0x080b, "Switch Role"), (0x080c, "Read Link Policy Settings"), (0x080d, "Write Link Policy Settings"), (0x080e, "Read Default Link Policy Settings"), (0x080f, "Write Default Link Policy Settings"), (0x0811, "Sniff Subrating"),
    (0x0c01, "Set Event Mask"), (0x0c03, "Reset"), (0x0c05, "Set Event Filter"), (0x0c08, "Flush"), (0x0c0d, "Read Stored Link Key"), (0x0c11, "Write Stored Link Key"), (0x0c12, "Delete Stored Link Key"), (0x0c13, "Change Local Name"), (0x0c14, "Read Local Name"), (0x0c15, "Read Connection Accept Timeout"), (0x0c16, "Write Connection Accept Timeout"), (0x0c17, "Read Page Timeout"), (0x0c18, "Write Page Timeout"), (0x0c19, "Read Scan Enable"), (0x0c1a, "Write Scan Enable"), (0x0c1b, "Read Page Scan Activity"), (0x0c1c, "Write Page Scan Activity"), (0x0c1d, "Read Inquiry Scan Activity"), (0x0c1e, "Write Inquiry Scan Activity"), (0x0c1f, "Read Authentication Enable"), (0x0c20, "Write Authentication Enable"), (0x0c23, "Read Class of Device"), (0x0c24, "Write Class of Device"), (0x0c25, "Read Voice Setting"), (0x0c26, "Write Voice Setting"), (0x0c2d, "Read Tx Power Level"), (0x0c33, "Host Buffer Size"), (0x0c35, "Host Number of Completed Packets"), (0x0c36, "Read Link Supervision Timeout"), (0x0c37, "Write Link Supervision Timeout"), (0x0c38, "Read Number of Supported IAC"), (0x0c39, "Read Current IAC LAP"), (0x0c3a, "Write Current IAC LAP"), (0x0c43, "Write Inquiry Scan Type"), (0x0c44, "Read Inquiry Mode"), (0x0c45, "Write Inquiry Mode"), (0x0c47, "Write Page Scan Type"), (0x0c52, "Write Extended Inquiry Response"), (0x0c55, "Read Simple Pairing Mode"), (0x0c56, "Write Simple Pairing Mode"), (0x0c57, "Read Local OOB Data"), (0x0c58, "Read Inquiry Response Tx Power Level"), (0x0c63, "Set Event Mask Page 2"), (0x0c6c, "Read LE Host Supported"), (0x0c6d, "Write LE Host Supported"), (0x0c7a, "Write Secure Connections Host Support"),
    (0x1001, "Read Local Version Information"), (0x1002, "Read Local Supported Commands"), (0x1003, "Read Local Supported Features"), (0x1004, "Read Local Extended Features"), (0x1005, "Read Buffer Size"), (0x1009, "Read BD ADDR"), (0x100b, "Read Local Supported Codecs"), (0x1405, "Read RSSI"), (0x1408, "Read Encryption Key Size"),
    (0x2001, "LE Set Event Mask"), (0x2002, "LE Read Buffer Size [v1]"), (0x2003, "LE Read Local Supported Features"), (0x2005, "LE Set Random Address"), (0x2006, "LE Set Advertising Parameters"), (0x2007, "LE Read Advertising Channel Tx Power"), (0x2008, "LE Set Advertising Data"), (0x2009, "LE Set Scan Response Data"), (0x200a, "LE Set Advertise Enable"), (0x200b, "LE Set Scan Parameters"), (0x200c, "LE Set Scan Enable"), (0x200d, "LE Create Connection"), (0x200e, "LE Create Connection Cancel"), (0x200f, "LE Read Filter Accept List Size"), (0x2010, "LE Clear Filter Accept List"), (0x2011, "LE Add Device To Filter Accept List"), (0x2012, "LE Remove Device From Filter Accept List"), (0x2013, "LE Connection Update"), (0x2014, "LE Set Host Channel Classification"), (0x2015, "LE Read Channel Map"), (0x2016, "LE Read Remote Features"), (0x2017, "LE Encrypt"), (0x2018, "LE Rand"), (0x2019, "LE Enable Encryption"), (0x201a, "LE Long Term Key Request Reply"), (0x201b, "LE Long Term Key Request Negative Reply"), (0x201c, "LE Read Supported States"), (0x2022, "LE Set Data Length"), (0x2023, "LE Read Suggested Default Data Length"), (0x2024, "LE Write Suggested Default Data Length"), (0x2027, "LE Add Device to Resolving List"), (0x2028, "LE Remove Device From Resolving List"), (0x2029, "LE Clear Resolving List"), (0x202a, "LE Read Resolving List Size"), (0x202d, "LE Set Address Resolution Enable"), (0x202e, "LE Set Resolvable Private Address Timeout"), (0x202f, "LE Read Maximum Data Length"), (0x2030, "LE Read PHY"), (0x2031, "LE Set Default PHY"), (0x2032, "LE Set PHY"), (0x2041, "LE Set Extended Scan Parameters"), (0x2042, "LE Set Extended Scan Enable"), (0x204a, "LE Read Periodic Advertiser List Size")];
static STATUS: [(u64, &str); 36] = [(0, "Success"), (1, "Unknown HCI Command"), (2, "Unknown Connection Identifier"), (3, "Hardware Failure"), (4, "Page Timeout"), (5, "Authentication Failure"), (6, "PIN or Key Missing"), (7, "Memory Capacity Exceeded"), (8, "Connection Timeout"), (9, "Connection Limit Exceeded"), (0x0a, "Synchronous Connection Limit To A Device Exceeded"), (0x0b, "Connection Already Exists"), (0x0c, "Command Disallowed"), (0x0d, "Connection Rejected due to Limited Resources"), (0x0e, "Connection Rejected due to Security Reasons"), (0x0f, "Connection Rejected due to Unacceptable BD_ADDR"), (0x10, "Connection Accept Timeout Exceeded"), (0x11, "Unsupported Feature or Parameter Value"), (0x12, "Invalid HCI Command Parameters"), (0x13, "Remote User Terminated Connection"), (0x14, "Remote Device Terminated Connection due to Low Resources"), (0x15, "Remote Device Terminated Connection due to Power Off"), (0x16, "Connection Terminated by Local Host"), (0x17, "Repeated Attempts"), (0x18, "Pairing Not Allowed"), (0x1a, "Unsupported Remote/LMP Feature"), (0x1e, "Invalid LMP/LL Parameters"), (0x1f, "Unspecified Error"), (0x22, "LMP/LL Response Timeout"), (0x28, "Instant Passed"), (0x29, "Pairing with Unit Key Not Supported"), (0x3a, "Controller Busy"), (0x3b, "Unacceptable Connection Parameters"), (0x3c, "Advertising Timeout"), (0x3d, "Connection Terminated due to MIC Failure"), (0x3e, "Connection Failed to be Established")];
static ATT: [(u64, &str); 31] = [(1, "Error Response"), (2, "Exchange MTU Request"), (3, "Exchange MTU Response"), (4, "Find Information Request"), (5, "Find Information Response"), (6, "Find By Type Value Request"), (7, "Find By Type Value Response"), (8, "Read By Type Request"), (9, "Read By Type Response"), (0xa, "Read Request"), (0xb, "Read Response"), (0xc, "Read Blob Request"), (0xd, "Read Blob Response"), (0xe, "Read Multiple Request"), (0xf, "Read Multiple Response"), (0x10, "Read By Group Type Request"), (0x11, "Read By Group Type Response"), (0x12, "Write Request"), (0x13, "Write Response"), (0x16, "Prepare Write Request"), (0x17, "Prepare Write Response"), (0x18, "Execute Write Request"), (0x19, "Execute Write Response"), (0x1b, "Handle Value Notification"), (0x1d, "Handle Value Indication"), (0x1e, "Handle Value Confirmation"), (0x20, "Read Multiple Variable Request"), (0x21, "Read Multiple Variable Response"), (0x23, "Handle Value Multiple Notification"), (0x52, "Write Command"), (0xd2, "Signed Write Command")];
static UUID16: [(u64, &str); 37] = [(0x1800, "GAP"), (0x1801, "GATT"), (0x1802, "Immediate Alert"), (0x1803, "Link Loss"), (0x1804, "Tx Power"), (0x1805, "Current Time"), (0x1808, "Glucose"), (0x1809, "Health Thermometer"), (0x180a, "Device Information"), (0x180d, "Heart Rate"), (0x180f, "Battery"), (0x1810, "Blood Pressure"), (0x1812, "Human Interface Device"), (0x1816, "Cycling Speed and Cadence"), (0x1818, "Cycling Power"), (0x181a, "Environmental Sensing"), (0x1826, "Fitness Machine"), (0x2800, "Primary Service"), (0x2801, "Secondary Service"), (0x2802, "Include"), (0x2803, "Characteristic"), (0x2900, "Characteristic Extended Properties"), (0x2901, "Characteristic User Description"), (0x2902, "Client Characteristic Configuration"), (0x2904, "Characteristic Presentation Format"), (0x2908, "Report Reference"), (0x2a00, "Device Name"), (0x2a01, "Appearance"), (0x2a05, "Service Changed"), (0x2a19, "Battery Level"), (0x2a24, "Model Number String"), (0x2a26, "Firmware Revision String"), (0x2a29, "Manufacturer Name String"), (0x2a37, "Heart Rate Measurement"), (0x2a38, "Body Sensor Location"), (0x2a4d, "Report"), (0xfeaa, "Google LLC")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&HCI_H4, |cx, b| h4(cx, b, false)).on(&[On(Dlt, 187)]), Dissector::new(&BLUETOOTH, |cx, b| h4(cx, b, true)).on(&[On(Dlt, 201)]),
    Dissector::new(&BTLE, |cx, b| { cx.layer(&BLUETOOTH, b, 0); btle(cx, b) }).on(&[On(Dlt, 251)]), Dissector::new(&BTLE_RF, rf).on(&[On(Dlt, 256)]), Dissector::new(&BTATT, att).on(&[On(BtL2cap, 4)]), Dissector::new(&BTSMP, smp).on(&[On(BtL2cap, 6), On(BtL2cap, 7)]),
] };

/// BD_ADDR, least significant octet first.
fn bd<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<[u8; 6]> { let mut m: [u8; 6] = b.arr(o)?; m.reverse(); cx.add(f, b, o, 6, Value::Mac(m)); Ok(m) }
fn h4<'a>(cx: &mut Cx<'a>, b: Buf<'a>, phdr: bool) -> R {
    cx.layer(&BLUETOOTH, b, 0); let (dir, o) = if phdr { (b.be32(0)?, 4) } else { (2, 0) }; let t = b.u8(o)?; cx.layer(&HCI_H4, b, o + 1); if phdr { cx.gen(&HCI_H4_DIRECTION, Value::U(dir as u64)); } seq(cx, b, o, &[(&HCI_H4_TYPE, 1)])?;
    let d = match dir { 0 => "Sent ", 1 => "Rcvd ", _ => "UnknownDirection " }; if cx.wants_info() { cx.info.clear(); } info!(cx, "{d}"); let r = b.at(o + 1); let (h, c) = (Addr::Text("host"), Addr::Text("controller"));
    match t { 1 => { cx.src = h; cx.dst = c; cmd(cx, r) } 4 => { cx.src = c; cx.dst = h; evt(cx, r) } 2 => { let (l, r2) = (Addr::Text("localhost ()"), Addr::Text("remote ()")); if dir == 0 { cx.src = l; cx.dst = r2; } else { cx.src = r2; cx.dst = l; } acl(cx, r) } 3 => sco(cx, r), _ => { info_add!(cx, "Unknown HCI packet type 0x{t:02x}"); if r.len() > 0 { let p = cx.protocol; cx.data(r); cx.protocol = p; } Ok(()) } }
}
fn opname(op: u16) -> String { OPCODE.iter().find(|x| x.0 == op as u64).map_or(format!("Unknown 0x{op:04x}"), |x| x.1.to_string()) }
fn cmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let op = b.le16(0)?; let nm = opname(op); let n = cx.layer(&BTHCI_CMD, b, 3 + b.u8(2)? as usize); append!(cx, n, " - {nm}"); info_add!(cx, "{nm}"); seq_le(cx, b, 0, &[(&BTHCI_CMD_OPCODE, 2)])?; cx.open(); cx.flags_le(b, 0, 2, &[(&BTHCI_CMD_OPCODE_OGF, 0xfc00)])?; let n = cx.add(&BTHCI_CMD_OPCODE_OCF, b, 0, 2, Value::U((op & 0x3ff) as u64)); label!(cx, n, "Opcode Command Field: {nm} (0x{:03x})", op & 0x3ff); cx.close(); seq(cx, b, 2, &[(&BTHCI_CMD_PARAM_LENGTH, 1)])?; let b = b.at(3);
    match op {
        0x0401 => { seq_le(cx, b, 0, &[(&BTHCI_CMD_LAP, 3), (&BTHCI_CMD_INQ_LENGTH, 1), (&BTHCI_CMD_NUM_RESPONSES, 1)])?; }
        0x0405 => { bd(cx, &BTHCI_CMD_BD_ADDR, b, 0)?; seq_le(cx, b, 6, &[(&BTHCI_CMD_PACKET_TYPE, 2), (&BTHCI_CMD_PAGE_SCAN_REPETITION_MODE, 1), (&BTHCI_CMD_PAGE_SCAN_MODE, 1)])?; cx.flags_le(b, 10, 2, &[(&BTHCI_CMD_CLOCK_OFFSET, 0x7fff), (&BTHCI_CMD_CLOCK_OFFSET_VALID, 0x8000)])?; seq(cx, b, 12, &[(&BTHCI_CMD_ALLOW_ROLE_SWITCH, 1)])?; }
        0x0419 => { bd(cx, &BTHCI_CMD_BD_ADDR, b, 0)?; seq(cx, b, 6, &[(&BTHCI_CMD_PAGE_SCAN_REPETITION_MODE, 1), (&BTHCI_CMD_PAGE_SCAN_MODE, 1)])?; cx.flags_le(b, 8, 2, &[(&BTHCI_CMD_CLOCK_OFFSET, 0x7fff), (&BTHCI_CMD_CLOCK_OFFSET_VALID, 0x8000)])?; }
        0x0406 => { seq_le(cx, b, 0, &[(&BTHCI_CMD_CONNECTION_HANDLE, 2), (&BTHCI_CMD_REASON, 1)])?; }
        0x040c | 0x040e | 0x041a | 0x0408 | 0x0409 | 0x040a | 0x040b | 0x040d | 0x0429..=0x0434 | 0x080b | 0x2005 => { bd(cx, &BTHCI_CMD_BD_ADDR, b, 0)?; }
        0x0411 | 0x040f | 0x0413 | 0x041c | 0x0420 | 0x0428 | 0x043d | 0x0801 | 0x0803 | 0x0805 | 0x0806 | 0x0807 | 0x080d | 0x0810 | 0x0811 | 0x0c27 | 0x0c28 | 0x0c2d | 0x0c37 | 0x0c7b | 0x0c7c | 0x1401 | 0x1402 | 0x1403 | 0x1406 | 0x1407 | 0x1408 | 0x2019 | 0x201a | 0x2020 | 0x2021 | 0x2022 | 0x2032 | 0x0415 | 0x041b | 0x041d | 0x041f | 0x0804 | 0x0809 | 0x080c | 0x0c08 | 0x0c36 | 0x1405 | 0x2015 | 0x2016 | 0x201b | 0x2030 => { seq_le(cx, b, 0, &[(&BTHCI_CMD_CONNECTION_HANDLE, 2)])?; }
        0x0c13 => { let v = b.bytes(0, b.len())?; let l = v.iter().position(|x| *x == 0).unwrap_or(v.len()); cx.str(&BTHCI_CMD_DEVICE_NAME, b, 0, l)?; }
        0x0c1a => { seq(cx, b, 0, &[(&BTHCI_CMD_SCAN_ENABLE, 1)])?; } 0x0c20 => { seq(cx, b, 0, &[(&BTHCI_CMD_AUTH_ENABLE, 1)])?; } 0x0c45 => { seq(cx, b, 0, &[(&BTHCI_CMD_INQ_MODE, 1)])?; }
        0x2006 => { seq_le(cx, b, 0, &[(&BTHCI_CMD_LE_ADVTS_INTERVAL_MIN, 2), (&BTHCI_CMD_LE_ADVTS_INTERVAL_MAX, 2), (&BTHCI_CMD_LE_ADVTS_TYPE, 1), (&BTHCI_CMD_LE_OWN_ADDRESS_TYPE, 1), (&BTHCI_CMD_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_CMD_BD_ADDR, b, 7)?; seq(cx, b, 14, &[(&BTHCI_CMD_LE_ADVTS_FILTER_POLICY, 1)])?; }
        0x2008 | 0x2009 => { seq(cx, b, 0, &[(&BTHCI_CMD_LE_DATA_LENGTH, 1)])?; eir(cx, b.sub(1, 31), Some(b.u8(0)? as usize))?; }
        0x200a => { seq(cx, b, 0, &[(&BTHCI_CMD_LE_ADVTS_ENABLE, 1)])?; }
        0x200b => { seq_le(cx, b, 0, &[(&BTHCI_CMD_LE_SCAN_TYPE, 1), (&BTHCI_CMD_LE_SCAN_INTERVAL, 2), (&BTHCI_CMD_LE_SCAN_WINDOW, 2), (&BTHCI_CMD_LE_OWN_ADDRESS_TYPE, 1), (&BTHCI_CMD_LE_SCAN_FILTER_POLICY, 1)])?; }
        0x200c => { seq(cx, b, 0, &[(&BTHCI_CMD_LE_SCAN_ENABLE, 1), (&BTHCI_CMD_LE_FILTER_DUPLICATES, 1)])?; }
        0x200d => { seq_le(cx, b, 0, &[(&BTHCI_CMD_LE_SCAN_INTERVAL, 2), (&BTHCI_CMD_LE_SCAN_WINDOW, 2), (&BTHCI_CMD_LE_INITIATOR_FILTER_POLICY, 1), (&BTHCI_CMD_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_CMD_BD_ADDR, b, 6)?; seq_le(cx, b, 12, &[(&BTHCI_CMD_LE_OWN_ADDRESS_TYPE, 1), (&BTHCI_CMD_LE_CON_INTERVAL_MIN, 2), (&BTHCI_CMD_LE_CON_INTERVAL_MAX, 2), (&BTHCI_CMD_LE_CON_LATENCY, 2), (&BTHCI_CMD_LE_SUPV_TIMEOUT, 2), (&BTHCI_CMD_LE_MIN_CE_LENGTH, 2), (&BTHCI_CMD_LE_MAX_CE_LENGTH, 2)])?; }
        0x2011 | 0x2012 => { seq(cx, b, 0, &[(&BTHCI_CMD_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_CMD_BD_ADDR, b, 1)?; }
        0x2013 => { seq_le(cx, b, 0, &[(&BTHCI_CMD_CONNECTION_HANDLE, 2), (&BTHCI_CMD_LE_CON_INTERVAL_MIN, 2), (&BTHCI_CMD_LE_CON_INTERVAL_MAX, 2), (&BTHCI_CMD_LE_CON_LATENCY, 2), (&BTHCI_CMD_LE_SUPV_TIMEOUT, 2), (&BTHCI_CMD_LE_MIN_CE_LENGTH, 2), (&BTHCI_CMD_LE_MAX_CE_LENGTH, 2)])?; }
        _ => {}
    }
    Ok(())
}
fn evt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, l) = (b.u8(0)?, b.u8(1)? as usize); let nm = BTHCI_EVT_CODE.lookup(c as u64).map_or(format!("Unknown 0x{c:02x}"), |x| x.to_string()); let n = cx.layer(&BTHCI_EVT, b, 2 + l); append!(cx, n, " - {nm}"); info_add!(cx, "{nm}"); seq(cx, b, 0, &[(&BTHCI_EVT_CODE, 1), (&BTHCI_EVT_PARAM_LENGTH, 1)])?; let b = b.sub(2, l);
    let op = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.le16(o)?; seq_le(cx, b, o, &[(&BTHCI_EVT_OPCODE, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&BTHCI_EVT_OPCODE_OGF, 0xfc00)])?; let n = cx.add(&BTHCI_EVT_OPCODE_OCF, b, o, 2, Value::U((v & 0x3ff) as u64)); let nm = opname(v); label!(cx, n, "Opcode Command Field: {nm} (0x{:03x})", v & 0x3ff); cx.close(); info_add!(cx, " ({nm})"); Ok(()) };
    match c {
        1 => { seq(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1)])?; }
        3 => { seq_le(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 3)?; seq(cx, b, 9, &[(&BTHCI_EVT_LINK_TYPE, 1), (&BTHCI_EVT_ENCRYPTION_MODE, 1)])?; }
        5 => { seq_le(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_REASON, 1)])?; }
        6 | 9 | 0x30 | 0x0b..=0x0d | 0x14 | 0x1c | 0x1d | 0x23 | 0x2c..=0x2e => { seq_le(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2)])?; } 8 => { seq_le(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_ENCRYPTION_ENABLE, 1)])?; }
        7 => { seq(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 1)?; let v = b.at(7).d; cx.str(&BTHCI_EVT_REMOTE_NAME, b, 7, v.iter().position(|x| *x == 0).unwrap_or(v.len()))?; }
        0x0e => { seq(cx, b, 0, &[(&BTHCI_EVT_NUM_COMMAND_PACKETS, 1)])?; op(cx, 1)?; if l > 3 { let v = b.le16(1)?; if v >> 10 != 0x3f { seq(cx, b, 3, &[(&BTHCI_EVT_STATUS, 1)])?; } match v { 0x0408 | 0x040b..=0x040e | 0x041a | 0x042b..=0x0434 => { if l > 4 { bd(cx, &BTHCI_EVT_BD_ADDR, b, 4)?; } } 0x0809 | 0x080c | 0x080d | 0x0811 | 0x0c08 | 0x0c27 | 0x0c28 | 0x0c2d | 0x0c36 | 0x0c37 | 0x0c7b | 0x0c7c | 0x1401..=0x1408 | 0x2015 | 0x201a | 0x201b | 0x2020..=0x2022 | 0x2030 => { if l > 4 { seq_le(cx, b, 4, &[(&BTHCI_EVT_CONNECTION_HANDLE, 2)])?; if v == 0x1405 { seq(cx, b, 6, &[(&BTHCI_EVT_RSSI, 1)])?; } } } 0x1009 => { bd(cx, &BTHCI_EVT_BD_ADDR, b, 4)?; } _ => {} } } }
        0x0f => { seq(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_NUM_COMMAND_PACKETS, 1)])?; let n = last(cx); let _ = n; op(cx, 2)?; }
        0x12 => { seq(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 1)?; seq(cx, b, 7, &[(&BTHCI_EVT_ROLE, 1)])?; }
        0x13 => { let k = b.u8(0)? as usize; seq(cx, b, 0, &[(&BTHCI_EVT_NUM_HANDLES, 1)])?; for i in 0..k { seq_le(cx, b, 1 + i * 4, &[(&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_NUM_COMPL_PACKETS, 2)])?; } }
        0x16 | 0x17 | 0x31 | 0x34 | 0x35 => { bd(cx, &BTHCI_EVT_BD_ADDR, b, 0)?; } 0x33 | 0x3b => { bd(cx, &BTHCI_EVT_BD_ADDR, b, 0)?; seq_le(cx, b, 6, &[(&BTHCI_EVT_NUMERIC_VALUE, 4)])?; } 0x36 => { seq(cx, b, 0, &[(&BTHCI_EVT_STATUS, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 1)?; }
        0x3e => { let s = b.u8(0)?; let sn = BTHCI_EVT_LE_META_SUBEVENT.lookup(s as u64).map_or(format!("Unknown 0x{s:02x}"), |x| x.to_string()); info_add!(cx, " ({sn})"); seq(cx, b, 0, &[(&BTHCI_EVT_LE_META_SUBEVENT, 1)])?;
            match s { 1 => { seq_le(cx, b, 1, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_ROLE, 1), (&BTHCI_EVT_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 6)?; seq_le(cx, b, 12, &[(&BTHCI_EVT_LE_CON_INTERVAL, 2), (&BTHCI_EVT_LE_CON_LATENCY, 2), (&BTHCI_EVT_LE_SUPV_TIMEOUT, 2), (&BTHCI_EVT_LE_CENTRAL_CLOCK_ACCURACY, 1)])?; }
                2 => { let k = b.u8(1)?; seq(cx, b, 1, &[(&BTHCI_EVT_LE_NUM_REPORTS, 1)])?; let mut o = 2; for _ in 0..k { let dl = b.u8(o + 8)? as usize; seq(cx, b, o, &[(&BTHCI_EVT_LE_ADVTS_EVENT_TYPE, 1), (&BTHCI_EVT_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, o + 2)?; seq(cx, b, o + 8, &[(&BTHCI_EVT_DATA_LENGTH, 1)])?; b.bytes(o + 9, dl)?; if dl > 0 { eir(cx, b.sub(o + 9, dl), None)?; } seq(cx, b, o + 9 + dl, &[(&BTHCI_EVT_RSSI, 1)])?; o += 10 + dl; } }
                3 => { seq_le(cx, b, 1, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_LE_CON_INTERVAL, 2), (&BTHCI_EVT_LE_CON_LATENCY, 2), (&BTHCI_EVT_LE_SUPV_TIMEOUT, 2)])?; }
                4 => { seq_le(cx, b, 1, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_LE_FEATURES, 8)])?; } 5 => { seq_le(cx, b, 1, &[(&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_LE_RANDOM_NUMBER, 8), (&BTHCI_EVT_LE_ENCRYPTED_DIVERSIFIER, 2)])?; } 6 => { seq_le(cx, b, 1, &[(&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_LE_MIN_INTERVAL, 2), (&BTHCI_EVT_LE_MAX_INTERVAL, 2), (&BTHCI_EVT_LE_CON_LATENCY, 2), (&BTHCI_EVT_LE_SUPV_TIMEOUT, 2)])?; }
                0x0a => { seq_le(cx, b, 1, &[(&BTHCI_EVT_STATUS, 1), (&BTHCI_EVT_CONNECTION_HANDLE, 2), (&BTHCI_EVT_ROLE, 1), (&BTHCI_EVT_LE_PEER_ADDRESS_TYPE, 1)])?; bd(cx, &BTHCI_EVT_BD_ADDR, b, 6)?; bd(cx, &BTHCI_EVT_LE_LOCAL_RPA, b, 12)?; bd(cx, &BTHCI_EVT_LE_PEER_RPA, b, 18)?; seq_le(cx, b, 24, &[(&BTHCI_EVT_LE_CON_INTERVAL, 2), (&BTHCI_EVT_LE_CON_LATENCY, 2), (&BTHCI_EVT_LE_SUPV_TIMEOUT, 2), (&BTHCI_EVT_LE_CENTRAL_CLOCK_ACCURACY, 1)])?; } _ => {} } }
        _ => {}
    }
    Ok(())
}
fn acl<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&BTHCI_ACL, b, 4); let (h, l) = (b.le16(0)?, b.le16(2)? as usize); cx.flags_le(b, 0, 2, &[(&BTHCI_ACL_CHANDLE, 0xfff), (&BTHCI_ACL_PB_FLAG, 0x3000), (&BTHCI_ACL_BC_FLAG, 0xc000)])?; seq_le(cx, b, 2, &[(&BTHCI_ACL_LENGTH, 2)])?; let r = b.sub(4, l); let pb = h >> 12 & 3;
    if pb == 1 || r.len() >= 2 && r.len() < 4 + r.le16(0)? as usize { info_add!(cx, "{}", if pb == 1 { "Continuation fragment" } else { "[Reassembled in later frame]" }); let p = cx.protocol; cx.data(r); cx.protocol = p; return Ok(()); }
    l2cap(cx, r)
}
fn sco<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let l = b.u8(2)? as usize; cx.layer(&BTHCI_SCO, b, 3 + l); cx.flags_le(b, 0, 2, &[(&BTHCI_SCO_RESERVED, 0xc000), (&BTHCI_SCO_PACKET_STATUS, 0x3000), (&BTHCI_SCO_CHANDLE, 0xfff)])?; seq(cx, b, 2, &[(&BTHCI_SCO_LENGTH, 1)])?; cx.add(&BTHCI_SCO_DATA, b, 3, l, Value::None); info_add!(cx, "SCO - {}", name(&BTHCI_SCO_PACKET_STATUS, (b.le16(0)? >> 12 & 3) as u64)); Ok(()) }
fn l2cap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (l, cid) = (b.le16(0)? as usize, b.le16(2)?); let sig = matches!(cid, 1 | 5); cx.layer(&BTL2CAP, b, if sig || !matches!(cid, 4 | 6 | 7) { 4 + l } else { 4 }); cx.le(&BTL2CAP_LENGTH, b, 0, 2)?; let n = cx.add(&BTL2CAP_CID, b, 2, 2, Value::U(cid as u64)); if cid >= 0x40 { label!(cx, n, "CID: Dynamically Allocated Channel (0x{cid:04x})"); } let r = b.sub(4, l);
    if sig { let mut o = 0; while o + 4 <= r.len() { let k = r.le16(o + 2)? as usize; let c = r.sub(o, 4 + k); sigcmd(cx, c)?; o += 4 + k; } return Ok(()); }
    if cx.dispatch(BtL2cap, cid as u32, r) { return Ok(()); }
    info_add!(cx, "{}", if cid == 2 { "Connectionless reception channel" } else { "Connection oriented channel" }); if cid == 2 { seq_le(cx, r, 0, &[(&BTL2CAP_PSM, 2)])?; } if r.len() > 0 { seq(cx, r, 0, &[(&BTL2CAP_PAYLOAD, r.len())])?; } Ok(())
}
fn sigcmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, l) = (b.u8(0)?, b.le16(2)? as usize); let nm = BTL2CAP_CMD_CODE.lookup(c as u64).unwrap_or("Unknown command"); let n = cx.add(&BTL2CAP_COMMAND, b, 0, 4 + l, Value::None); label!(cx, n, "Command: {nm}"); info_add!(cx, "{nm}"); cx.open(); seq_le(cx, b, 0, &[(&BTL2CAP_CMD_CODE, 1), (&BTL2CAP_CMD_IDENT, 1), (&BTL2CAP_CMD_LENGTH, 2)])?; let u = |o: usize| b.le16(o);
    match c {
        1 => { seq_le(cx, b, 4, &[(&BTL2CAP_REJ_REASON, 2)])?; }
        2 => { seq_le(cx, b, 4, &[(&BTL2CAP_PSM, 2), (&BTL2CAP_SCID, 2)])?; let p = u(4)? as u64; info_add!(cx, " ({}, SCID: 0x{:04x})", BTL2CAP_PSM.lookup(p).unwrap_or(if p < 0x1000 { "Unknown PSM" } else { "Unknown" }), u(6)?); }
        3 => { seq_le(cx, b, 4, &[(&BTL2CAP_DCID, 2), (&BTL2CAP_SCID, 2), (&BTL2CAP_RESULT, 2), (&BTL2CAP_STATUS, 2)])?; let r = u(8)?; info_add!(cx, " - {} (SCID: 0x{:04x}", name(&BTL2CAP_RESULT, r as u64), u(6)?); if r == 0 { info_add!(cx, ", DCID: 0x{:04x})", u(4)?); } else { info_add!(cx, ")"); } }
        4 => { seq_le(cx, b, 4, &[(&BTL2CAP_DCID, 2)])?; cx.flags_le(b, 6, 2, &[(&BTL2CAP_FLAGS_RESERVED, 0xfffe), (&BTL2CAP_FLAGS_CONTINUATION, 0x1)])?; info_add!(cx, " (DCID: 0x{:04x})", u(4)?); opts(cx, b.at(8))?; }
        5 => { seq_le(cx, b, 4, &[(&BTL2CAP_SCID, 2)])?; cx.flags_le(b, 6, 2, &[(&BTL2CAP_FLAGS_RESERVED, 0xfffe), (&BTL2CAP_FLAGS_CONTINUATION, 0x1)])?; seq_le(cx, b, 8, &[(&BTL2CAP_CONF_RESULT, 2)])?; info_add!(cx, " - {} (SCID: 0x{:04x})", name(&BTL2CAP_CONF_RESULT, u(8)? as u64), u(4)?); opts(cx, b.at(10))?; }
        6 | 7 => { seq_le(cx, b, 4, &[(&BTL2CAP_DCID, 2), (&BTL2CAP_SCID, 2)])?; info_add!(cx, " (SCID: 0x{:04x}, DCID: 0x{:04x})", u(6)?, u(4)?); }
        8 | 9 => { if l > 0 { seq(cx, b, 4, &[(&BTL2CAP_DATA, l)])?; } }
        10 => { seq_le(cx, b, 4, &[(&BTL2CAP_INFO_TYPE, 2)])?; info_add!(cx, " ({})", BTL2CAP_INFO_TYPE.lookup(u(4)? as u64).unwrap_or("Unknown type")); }
        11 => { seq_le(cx, b, 4, &[(&BTL2CAP_INFO_TYPE, 2), (&BTL2CAP_INFO_RESULT, 2)])?; let (t, r) = (u(4)?, u(6)?); info_add!(cx, " ({}, {})", BTL2CAP_INFO_TYPE.lookup(t as u64).unwrap_or("Unknown type"), name(&BTL2CAP_INFO_RESULT, r as u64)); if r == 0 { match t { 1 => { seq_le(cx, b, 8, &[(&BTL2CAP_INFO_MTU, 2)])?; } 2 => { cx.add(&BTL2CAP_INFO_EXTFEATURES, b, 8, 4, Value::None); cx.open(); cx.flags_le(b, 8, 4, &[(&BTL2CAP_INFO_FLOWCONTROL, 0x1), (&BTL2CAP_INFO_RETRANSMISSION, 0x2), (&BTL2CAP_INFO_BIDIRQOS, 0x4), (&BTL2CAP_INFO_ENH_RETRANSMISSION, 0x8), (&BTL2CAP_INFO_STREAMING, 0x10), (&BTL2CAP_INFO_FCS, 0x20), (&BTL2CAP_INFO_FLOW_SPEC, 0x40), (&BTL2CAP_INFO_FIXEDCHAN, 0x80), (&BTL2CAP_INFO_WINDOW, 0x100), (&BTL2CAP_INFO_UNICAST, 0x200)])?; cx.close(); } _ => {} } } }
        0x12 => { seq_le(cx, b, 4, &[(&BTL2CAP_MIN_INTERVAL, 2), (&BTL2CAP_MAX_INTERVAL, 2), (&BTL2CAP_PERIPHERAL_LATENCY, 2), (&BTL2CAP_TIMEOUT_MULTIPLIER, 2)])?; }
        0x13 => { seq_le(cx, b, 4, &[(&BTL2CAP_MOVE_RESULT, 2)])?; info_add!(cx, " ({})", if u(4)? == 0 { "Accepted" } else { "Rejected" }); }
        0x14 => { seq_le(cx, b, 4, &[(&BTL2CAP_LE_PSM, 2), (&BTL2CAP_SCID, 2), (&BTL2CAP_OPTION_MTU, 2), (&BTL2CAP_OPTION_MPS, 2), (&BTL2CAP_INITIAL_CREDITS, 2)])?; info_add!(cx, " (PSM: {:04x}, CID: {:04x}, Initial Credits: {})", u(4)?, u(6)?, u(12)?); }
        0x15 => { seq_le(cx, b, 4, &[(&BTL2CAP_DCID, 2), (&BTL2CAP_OPTION_MTU, 2), (&BTL2CAP_OPTION_MPS, 2), (&BTL2CAP_INITIAL_CREDITS, 2), (&BTL2CAP_LE_RESULT, 2)])?; info_add!(cx, " (CID: {:04x}, Initial Credits: {})", u(4)?, u(10)?); }
        _ => { if l > 0 { seq(cx, b, 4, &[(&BTL2CAP_DATA, l)])?; } }
    }
    cx.close(); Ok(())
}
fn opts<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0; while o + 2 <= b.len() { let (t, l) = (b.u8(o)? & 0x7f, b.u8(o + 1)? as usize); let n = cx.add(&BTL2CAP_CONF_PARAM_OPTION, b, o, 2 + l, Value::None); label!(cx, n, "Option: {}", name(&BTL2CAP_OPTION_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&BTL2CAP_OPTION_TYPE, 1), (&BTL2CAP_OPTION_LENGTH, 1)])?; let p = o + 2; b.bytes(p, l)?;
        match (t, l) { (1, 2) => { seq_le(cx, b, p, &[(&BTL2CAP_OPTION_MTU, 2)])?; } (2, 2) => { seq_le(cx, b, p, &[(&BTL2CAP_OPTION_FLUSHTO, 2)])?; } (4, 9) => { seq_le(cx, b, p, &[(&BTL2CAP_RETRANSMISSIONMODE, 1), (&BTL2CAP_TXWINDOW, 1), (&BTL2CAP_MAXTRANSMIT, 1), (&BTL2CAP_RETRANSMITTIMEOUT, 2), (&BTL2CAP_MONITORTIMEOUT, 2), (&BTL2CAP_MPS, 2)])?; } (5, 1) => { cx.be(&BTL2CAP_OPTION_FCS, b, p, 1)?; } (7, 2) => { seq_le(cx, b, p, &[(&BTL2CAP_OPTION_WINDOW, 2)])?; } _ => {} } cx.close(); o = p + l; }
    Ok(())
}
fn uuid<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: usize) -> R<&'static str> { if l == 2 { let v = cx.le(&BTATT_UUID16, b, o, 2)?; Ok(BTATT_UUID16.lookup(v).unwrap_or("Unknown")) } else { cx.bytes(&BTATT_UUID128, b, o, l)?; Ok("Unknown") } }
fn att<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, l) = (b.u8(0)?, b.len()); cx.layer(&BTATT, b, l); info_add!(cx, "{}", BTATT_OPCODE.lookup(c as u64).unwrap_or("<unknown>")); seq(cx, b, 0, &[(&BTATT_OPCODE, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&BTATT_OPCODE_AUTHENTICATION_SIGNATURE, 0x80), (&BTATT_OPCODE_COMMAND, 0x40), (&BTATT_OPCODE_METHOD, 0x3f)])?; cx.close();
    let u = |o: usize| b.le16(o); let hd = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.le16(o)?; cx.le(&BTATT_HANDLE, b, o, 2)?; let n = last(cx); append!(cx, n, " (Unknown)"); info_add!(cx, ", Handle: 0x{v:04x} (Unknown)"); Ok(()) }; let val = |cx: &mut Cx<'a>, o: usize, l: usize| -> R { if l > o { cx.bytes(&BTATT_VALUE, b, o, l - o)?; } Ok(()) };
    match c {
        1 => { seq_le(cx, b, 1, &[(&BTATT_REQ_OPCODE_IN_ERROR, 1), (&BTATT_HANDLE, 2), (&BTATT_ERROR_CODE, 1)])?; cx.open(); cx.flags(b, 1, 1, &[(&BTATT_OPCODE_AUTHENTICATION_SIGNATURE, 0x80), (&BTATT_OPCODE_COMMAND, 0x40), (&BTATT_OPCODE_METHOD, 0x3f)])?; cx.close(); let e = b.u8(4)?; if (0x80..0xa0).contains(&e) { info_add!(cx, " - Application Error 0x{e:02x}"); } else { info_add!(cx, " - {}", BTATT_ERROR_CODE.lookup(e as u64).unwrap_or("<unknown>")); } info_add!(cx, ", Handle: 0x{:04x} (Unknown)", u(2)?); }
        2 => { seq_le(cx, b, 1, &[(&BTATT_CLIENT_RX_MTU, 2)])?; info_add!(cx, ", Client Rx MTU: {}", u(1)?); } 3 => { seq_le(cx, b, 1, &[(&BTATT_SERVER_RX_MTU, 2)])?; info_add!(cx, ", Server Rx MTU: {}", u(1)?); }
        4 => { seq_le(cx, b, 1, &[(&BTATT_STARTING_HANDLE, 2), (&BTATT_ENDING_HANDLE, 2)])?; info_add!(cx, ", Handles: 0x{:04x}..0x{:04x}", u(1)?, u(3)?); }
        5 => { let f = b.u8(1)?; seq(cx, b, 1, &[(&BTATT_UUID_FORMAT, 1)])?; let k = match f { 1 => 2, 2 => 16, _ => return Ok(()) }; let mut o = 2; while o < l { cx.add(&BTATT_INFORMATION_DATA, b, o, 2 + k, Value::None); cx.open(); hd(cx, o)?; uuid(cx, b, o + 2, k)?; cx.close(); o += 2 + k; } }
        6 => { seq_le(cx, b, 1, &[(&BTATT_STARTING_HANDLE, 2), (&BTATT_ENDING_HANDLE, 2)])?; let n = uuid(cx, b, 5, 2)?; info_add!(cx, ", {n}, Handles: 0x{:04x}..0x{:04x}", u(1)?, u(3)?); val(cx, 7, l)?; }
        7 => { let mut o = 1; while o < l { seq_le(cx, b, o, &[(&BTATT_HANDLE, 2), (&BTATT_GROUP_END_HANDLE, 2)])?; o += 4; } }
        8 | 0x10 => { seq_le(cx, b, 1, &[(&BTATT_STARTING_HANDLE, 2), (&BTATT_ENDING_HANDLE, 2)])?; let n = uuid(cx, b, 5, l - 5.min(l))?; info_add!(cx, ", {n}, Handles: 0x{:04x}..0x{:04x}", u(1)?, u(3)?); }
        9 | 0x11 => { let k = b.u8(1)? as usize; seq(cx, b, 1, &[(&BTATT_LENGTH, 1)])?; let (h, mut o) = (if c == 9 { 2 } else { 4 }, 2); if k <= h { return Err(Short); } info_add!(cx, ", Attribute List Length: {}", (l - 2) / k); while o + k <= l { cx.add(&BTATT_ATTRIBUTE_DATA, b, o, k, Value::None); cx.open(); cx.le(&BTATT_HANDLE, b, o, 2)?; if c == 9 { cx.bytes(&BTATT_VALUE, b, o + 2, k - 2)?; } else { cx.le(&BTATT_GROUP_END_HANDLE, b, o + 2, 2)?; if matches!(k, 6 | 20) { let n = uuid(cx, b, o + 4, k - 4)?; info_add!(cx, ", {n}"); } } cx.close(); o += k; } }
        0x0a => hd(cx, 1)?, 0x0c => { hd(cx, 1)?; seq_le(cx, b, 3, &[(&BTATT_OFFSET, 2)])?; info_add!(cx, ", Offset: {}", u(3)?); }
        0x0b | 0x0d | 0x0f => { val(cx, 1, l)?; } 0x0e => { let mut o = 1; while o < l { hd(cx, o)?; o += 2; } }
        0x12 | 0x52 | 0x1b | 0x1d => { hd(cx, 1)?; val(cx, 3, l)?; } 0xd2 => { hd(cx, 1)?; if l < 15 { return Err(Short); } val(cx, 3, l - 12)?; }
        0x16 | 0x17 => { hd(cx, 1)?; seq_le(cx, b, 3, &[(&BTATT_OFFSET, 2)])?; info_add!(cx, ", Offset: {}", u(3)?); val(cx, 5, l)?; }
        _ => {}
    }
    Ok(())
}
fn smp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, l) = (b.u8(0)?, b.len()); cx.layer(&BTSMP, b, l); info_add!(cx, "{}", BTSMP_OPCODE.lookup(c as u64).unwrap_or("<unknown>")); seq(cx, b, 0, &[(&BTSMP_OPCODE, 1)])?;
    let auth = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.u8(o)?; seq(cx, b, o, &[(&BTSMP_AUTHREQ, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&BTSMP_RESERVED_FLAGS, 0xc0), (&BTSMP_CT2_FLAG, 0x20), (&BTSMP_KEYPRESS_FLAG, 0x10), (&BTSMP_SC_FLAG, 0x8), (&BTSMP_MITM_FLAG, 0x4), (&BTSMP_BONDING_FLAGS, 0x3)])?; cx.close(); info_add!(cx, ": AuthReq: {}", match v & 3 { 0 => "No Bonding", 1 => "Bonding", _ => "<unknown>" }); for (m, s) in [(4, "MITM"), (8, "SecureConnection"), (16, "Keypress"), (32, "CT2"), (0xc0, "Reserved")] { if v & m != 0 { info_add!(cx, ", {s}"); } } Ok(()) };
    let keys = |cx: &mut Cx<'a>, f: &'static Field, o: usize, w: &str| -> R { let v = b.u8(o)?; cx.be(f, b, o, 1)?; cx.open(); cx.flags(b, o, 1, &[(&BTSMP_KEY_DIST_RESERVED, 0xf0), (&BTSMP_KEY_DIST_LINKKEY, 0x8), (&BTSMP_KEY_DIST_SIGN, 0x4), (&BTSMP_KEY_DIST_ID, 0x2), (&BTSMP_KEY_DIST_ENC, 0x1)])?; cx.close(); info_add!(cx, " | {w} Key(s): "); let mut s = ""; for (m, k) in [(1, "LTK"), (2, "IRK"), (4, "CSRK"), (8, "Linkkey"), (0xf0, "Reserved")] { if v & m != 0 { info_add!(cx, "{s}{k}"); s = ", "; } } if v == 0 { info_add!(cx, "<none>"); } Ok(()) };
    match c {
        1 | 2 => { seq(cx, b, 1, &[(&BTSMP_IO_CAPABILITY, 1), (&BTSMP_OOB_DATA_FLAGS, 1)])?; auth(cx, 3)?; seq(cx, b, 4, &[(&BTSMP_MAX_ENC_KEY_SIZE, 1)])?; keys(cx, &BTSMP_INITIATOR_KEY_DISTRIBUTION, 5, "Initiator")?; keys(cx, &BTSMP_RESPONDER_KEY_DISTRIBUTION, 6, "Responder")?; }
        3 => { seq(cx, b, 1, &[(&BTSMP_CFM_VALUE, 16)])?; } 4 => { seq(cx, b, 1, &[(&BTSMP_RANDOM_VALUE, 16)])?; } 5 => { seq(cx, b, 1, &[(&BTSMP_REASON, 1)])?; info_add!(cx, ": {}", BTSMP_REASON.lookup(b.u8(1)? as u64).unwrap_or("<unknown>")); } 6 => { seq(cx, b, 1, &[(&BTSMP_LONG_TERM_KEY, 16)])?; } 7 => { seq_le(cx, b, 1, &[(&BTSMP_EDIV, 2), (&BTSMP_RANDOM_VALUE, 8)])?; } 8 => { seq(cx, b, 1, &[(&BTSMP_ID_RESOLVING_KEY, 16)])?; } 9 => { seq(cx, b, 1, &[(&BTSMP_ADDRESS_TYPE, 1)])?; bd(cx, &BTSMP_BD_ADDR, b, 2)?; } 10 => { seq(cx, b, 1, &[(&BTSMP_SIGNATURE_KEY, 16)])?; }
        11 => auth(cx, 1)?, 12 => { seq(cx, b, 1, &[(&BTSMP_PUBLIC_KEY_X, 32), (&BTSMP_PUBLIC_KEY_Y, 32)])?; } 13 => { seq(cx, b, 1, &[(&BTSMP_DHKEY_CHECK, 16)])?; } 14 => { seq(cx, b, 1, &[(&BTSMP_NOTIFICATION_TYPE, 1)])?; info_add!(cx, ": {}", BTSMP_NOTIFICATION_TYPE.lookup(b.u8(1)? as u64).unwrap_or("<unknown>")); } _ => {}
    }
    Ok(())
}
fn eir<'a>(cx: &mut Cx<'a>, b: Buf<'a>, used: Option<usize>) -> R {
    cx.add(&BTCOMMON_EIR_AD_ADVERTISING_DATA, b, 0, b.len(), Value::None); cx.open(); let end = used.unwrap_or(b.len()).min(b.len()); let mut o = 0;
    while o < end { let l = b.u8(o)? as usize; if l == 0 { cx.add(&BTCOMMON_EIR_AD_UNUSED, b, o, end - o, Value::None); break; } let t = b.u8(o + 1)?; b.bytes(o + 1, l)?; let n = cx.add(&BTCOMMON_EIR_AD_ENTRY, b, o, 1 + l, Value::None); label!(cx, n, "{}", name(&BTCOMMON_EIR_AD_ENTRY_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&BTCOMMON_EIR_AD_ENTRY_LENGTH, 1), (&BTCOMMON_EIR_AD_ENTRY_TYPE, 1)])?; let (p, k) = (o + 2, l - 1);
        match t {
            1 if k > 0 => { cx.flags(b, p, 1, &[(&BTCOMMON_EIR_AD_ENTRY_FLAGS_RESERVED, 0xe0), (&BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_BREDR_SUPPORT_HOST, 0x10), (&BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_BREDR_SUPPORT_CONTROLLER, 0x8), (&BTCOMMON_EIR_AD_ENTRY_FLAGS_BREDR_NOT_SUPPORTED, 0x4), (&BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_GENERAL_DISCOVERABLE_MODE, 0x2), (&BTCOMMON_EIR_AD_ENTRY_FLAGS_LE_LIMITED_DISCOVERABLE_MODE, 0x1)])?; }
            2 | 3 | 0x14 => for i in 0..k / 2 { cx.le(&BTCOMMON_EIR_AD_ENTRY_UUID_16, b, p + i * 2, 2)?; }, 4 | 5 => for i in 0..k / 4 { cx.le(&BTCOMMON_EIR_AD_ENTRY_UUID_32, b, p + i * 4, 4)?; }, 6 | 7 => for i in 0..k / 16 { cx.bytes(&BTCOMMON_EIR_AD_ENTRY_UUID_128, b, p + i * 16, 16)?; },
            8 | 9 => { cx.str(&BTCOMMON_EIR_AD_ENTRY_DEVICE_NAME, b, p, k)?; } 0x0a if k > 0 => { seq(cx, b, p, &[(&BTCOMMON_EIR_AD_ENTRY_POWER_LEVEL, 1)])?; } 0x12 if k >= 4 => { seq_le(cx, b, p, &[(&BTCOMMON_EIR_AD_ENTRY_CONNECTION_INTERVAL_MIN, 2), (&BTCOMMON_EIR_AD_ENTRY_CONNECTION_INTERVAL_MAX, 2)])?; } 0x19 if k >= 2 => { seq_le(cx, b, p, &[(&BTCOMMON_EIR_AD_ENTRY_APPEARANCE, 2)])?; }
            0x16 if k >= 2 => { cx.le(&BTCOMMON_EIR_AD_ENTRY_UUID_16, b, p, 2)?; if k > 2 { seq(cx, b, p + 2, &[(&BTCOMMON_EIR_AD_ENTRY_SERVICE_DATA, k-2)])?; } }
            0xff if k >= 2 => { seq_le(cx, b, p, &[(&BTCOMMON_EIR_AD_ENTRY_COMPANY_ID, 2)])?; if k > 2 { seq(cx, b, p + 2, &[(&BTCOMMON_EIR_AD_ENTRY_DATA, k-2)])?; } }
            _ => { if k > 0 { seq(cx, b, p, &[(&BTCOMMON_EIR_AD_ENTRY_DATA, k)])?; } }
        } cx.close(); o += 1 + l; }
    if end < b.len() { cx.add(&BTCOMMON_EIR_AD_UNUSED, b, end, b.len() - end, Value::None); } cx.close(); Ok(())
}
fn rf<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&BLUETOOTH, b, 0); cx.layer(&BTLE_RF, b, 10); let f = b.le16(8)?; cx.be(&BTLE_RF_CHANNEL, b, 0, 1)?; let g = |c: bool, a: &'static Field, z: &'static Field| if c { a } else { z };
    cx.be_i(g(f & 2 != 0, &BTLE_RF_SIGNAL_DBM, &BTLE_RF_SIGNED_BYTE_UNUSED), b, 1, 1)?; cx.be_i(g(f & 4 != 0, &BTLE_RF_NOISE_DBM, &BTLE_RF_SIGNED_BYTE_UNUSED), b, 2, 1)?; cx.be(g(f & 32 != 0, &BTLE_RF_ACCESS_ADDRESS_OFFENSES, &BTLE_RF_UNSIGNED_BYTE_UNUSED), b, 3, 1)?; cx.le(g(f & 16 != 0, &BTLE_RF_REFERENCE_ACCESS_ADDRESS, &BTLE_RF_WORD_UNUSED), b, 4, 4)?; seq_le(cx, b, 8, &[(&BTLE_RF_FLAGS, 2)])?; btle(cx, b.at(10))
}
fn btle<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let aa = b.le32(0)?; let l = b.u8(5)? as usize; cx.layer(&BTLE, b, (6 + l + 3).min(b.len())); if cx.wants_info() { cx.info.clear(); } seq_le(cx, b, 0, &[(&BTLE_ACCESS_ADDRESS, 4)])?; let p = b.sub(6, l); let end = 6 + l;
    let crc = |cx: &mut Cx<'a>| -> R { let v: [u8; 3] = b.arr(end)?; cx.add(&BTLE_CRC, b, end, 3, Value::U((v[0].reverse_bits() as u64) << 16 | (v[1].reverse_bits() as u64) << 8 | v[2].reverse_bits() as u64)); Ok(()) };
    if aa == 0x8e89_bed6 {
        let t = b.u8(4)? & 15; let nm = BTLE_ADVERTISING_HEADER_PDU_TYPE.lookup(t as u64).unwrap_or("Unknown"); info!(cx, "{nm}"); let n = cx.le(&BTLE_ADVERTISING_HEADER, b, 4, 2)?; let _ = n; let n = last(cx); append!(cx, n, " (PDU Type: {nm})"); cx.open(); cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_PDU_TYPE, 0xf), (&BTLE_ADVERTISING_HEADER_RFU_1, 0x10)])?;
        if matches!(t, 0 | 5) { cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_CH_SEL, 0x20)])?; } else { cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_RFU_2, 0x20)])?; } cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_RANDOMIZED_TX, 0x40)])?; if matches!(t, 1 | 3 | 5) { cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_RANDOMIZED_RX, 0x80)])?; } else { cx.flags(b, 4, 1, &[(&BTLE_ADVERTISING_HEADER_RFU_4, 0x80)])?; } seq(cx, b, 5, &[(&BTLE_ADVERTISING_HEADER_LENGTH, 1)])?; cx.close();
        let bc = Addr::Text("Broadcast");
        match t {
            0 | 2 | 6 | 4 => { let a = bd(cx, &BTLE_ADVERTISING_ADDRESS, p, 0)?; cx.src = Addr::Mac(a); cx.dst = bc; let r = p.at(6); if r.len() > 0 { if t == 4 { cx.add(&BTLE_SCAN_RESPONSE_DATA, p, 6, r.len(), Value::Y(r.d)); cx.open(); eir(cx, r, None)?; cx.close(); } else { eir(cx, r, None)?; } } }
            1 => { let a = bd(cx, &BTLE_ADVERTISING_ADDRESS, p, 0)?; let d = bd(cx, &BTLE_TARGET_ADDRESS, p, 6)?; cx.src = Addr::Mac(a); cx.dst = Addr::Mac(d); }
            3 => { let a = bd(cx, &BTLE_SCANNING_ADDRESS, p, 0)?; let d = bd(cx, &BTLE_ADVERTISING_ADDRESS, p, 6)?; cx.src = Addr::Mac(a); cx.dst = Addr::Mac(d); }
            5 => { let a = bd(cx, &BTLE_INITIATOR_ADDRESS, p, 0)?; let d = bd(cx, &BTLE_ADVERTISING_ADDRESS, p, 6)?; cx.src = Addr::Mac(a); cx.dst = Addr::Mac(d); cx.add(&BTLE_LINK_LAYER_DATA, p, 12, 22, Value::None); cx.open(); seq_le(cx, p, 12, &[(&BTLE_LINK_LAYER_DATA_ACCESS_ADDRESS, 4), (&BTLE_LINK_LAYER_DATA_CRC_INIT, 3), (&BTLE_LINK_LAYER_DATA_WINDOW_SIZE, 1), (&BTLE_LINK_LAYER_DATA_WINDOW_OFFSET, 2), (&BTLE_LINK_LAYER_DATA_INTERVAL, 2), (&BTLE_LINK_LAYER_DATA_LATENCY, 2), (&BTLE_LINK_LAYER_DATA_TIMEOUT, 2), (&BTLE_LINK_LAYER_DATA_CHANNEL_MAP, 5)])?; chmap(cx, p, 28)?; cx.flags(p, 33, 1, &[(&BTLE_LINK_LAYER_DATA_HOP, 0x1f), (&BTLE_LINK_LAYER_DATA_SLEEP_CLOCK_ACCURACY, 0xe0)])?; cx.close(); }
            _ => {}
        }
        return crc(cx);
    }
    let h = b.u8(4)?; let u = prefixed("", &format!("Unknown_0x{aa:08x}")); cx.src = Addr::Text(u); cx.dst = Addr::Text(u); cx.add(&BTLE_DATA_HEADER, b, 4, 2, Value::None); cx.open(); cx.flags(b, 4, 1, &[(&BTLE_DATA_HEADER_LLID, 0x3), (&BTLE_DATA_HEADER_NEXT_EXPECTED_SEQUENCE_NUMBER, 0x4), (&BTLE_DATA_HEADER_SEQUENCE_NUMBER, 0x8), (&BTLE_DATA_HEADER_MORE_DATA, 0x10), (&BTLE_DATA_HEADER_CTE_INFO_PRESENT, 0x20), (&BTLE_DATA_HEADER_RFU, 0xc0)])?; seq(cx, b, 5, &[(&BTLE_DATA_HEADER_LENGTH, 1)])?; cx.close();
    match h & 3 {
        3 => { let c = p.u8(0)?; seq(cx, p, 0, &[(&BTLE_CONTROL_OPCODE, 1)])?; info!(cx, "Control Opcode: {}", name(&BTLE_CONTROL_OPCODE, c as u64)); ctl(cx, p, c)?; crc(cx) }
        1 if l == 0 => { info!(cx, "Empty PDU"); crc(cx) }
        2 if l >= 4 && p.le16(0)? as usize + 4 == l => { crc(cx)?; if cx.wants_info() { cx.info.clear(); } l2cap(cx, p) }
        1 | 2 => { info!(cx, "L2CAP Fragment{}", if h & 3 == 2 { " Start" } else { "" }); seq(cx, p, 0, &[(&BTLE_L2CAP_DATA, l)])?; crc(cx) }
        _ => { info!(cx, "Unknown"); crc(cx) }
    }
}
fn ctl<'a>(cx: &mut Cx<'a>, p: Buf<'a>, c: u8) -> R {
    match c {
        0 => { seq_le(cx, p, 1, &[(&BTLE_CONTROL_WINDOW_SIZE, 1), (&BTLE_CONTROL_WINDOW_OFFSET, 2), (&BTLE_CONTROL_INTERVAL, 2), (&BTLE_CONTROL_LATENCY, 2), (&BTLE_CONTROL_TIMEOUT, 2), (&BTLE_CONTROL_INSTANT, 2)])?; }
        1 => { seq(cx, p, 1, &[(&BTLE_CONTROL_CHANNEL_MAP, 5)])?; chmap(cx, p, 1)?; seq_le(cx, p, 6, &[(&BTLE_CONTROL_INSTANT, 2)])?; }
        2 | 0x0d => { seq(cx, p, 1, &[(&BTLE_CONTROL_ERROR_CODE, 1)])?; } 7 => { seq(cx, p, 1, &[(&BTLE_CONTROL_UNKNOWN_TYPE, 1)])?; }
        3 => { seq(cx, p, 1, &[(&BTLE_CONTROL_RANDOM_NUMBER, 8)])?; seq_le(cx, p, 9, &[(&BTLE_CONTROL_ENCRYPTED_DIVERSIFIER, 2)])?; seq(cx, p, 11, &[(&BTLE_CONTROL_CENTRAL_SESSION_KEY_DIVERSIFIER, 8), (&BTLE_CONTROL_CENTRAL_SESSION_INITIALIZATION_VECTOR, 4)])?; }
        4 => { seq(cx, p, 1, &[(&BTLE_CONTROL_PERIPHERAL_SESSION_KEY_DIVERSIFIER, 8), (&BTLE_CONTROL_PERIPHERAL_SESSION_INITIALIZATION_VECTOR, 4)])?; }
        0x0c => { seq_le(cx, p, 1, &[(&BTLE_CONTROL_VERSION_NUMBER, 1), (&BTLE_CONTROL_COMPANY_ID, 2), (&BTLE_CONTROL_SUBVERSION_NUMBER, 2)])?; } 0x11 => { seq(cx, p, 1, &[(&BTLE_CONTROL_REJECT_OPCODE, 1), (&BTLE_CONTROL_ERROR_CODE, 1)])?; }
        0x14 | 0x15 => { seq_le(cx, p, 1, &[(&BTLE_CONTROL_MAX_RX_OCTETS, 2), (&BTLE_CONTROL_MAX_RX_TIME, 2), (&BTLE_CONTROL_MAX_TX_OCTETS, 2), (&BTLE_CONTROL_MAX_TX_TIME, 2)])?; }
        _ => {}
    }
    Ok(())
}
fn chmap<'a>(cx: &mut Cx<'a>, p: Buf<'a>, o: usize) -> R {
    cx.open();
    cx.flags(p, o, 1, &[(&BTCOMMON_LE_CHANNEL_MAP_0, 0x1), (&BTCOMMON_LE_CHANNEL_MAP_1, 0x2), (&BTCOMMON_LE_CHANNEL_MAP_2, 0x4), (&BTCOMMON_LE_CHANNEL_MAP_3, 0x8), (&BTCOMMON_LE_CHANNEL_MAP_4, 0x10), (&BTCOMMON_LE_CHANNEL_MAP_5, 0x20), (&BTCOMMON_LE_CHANNEL_MAP_6, 0x40), (&BTCOMMON_LE_CHANNEL_MAP_7, 0x80)])?; cx.flags(p, o + 1, 1, &[(&BTCOMMON_LE_CHANNEL_MAP_8, 0x1), (&BTCOMMON_LE_CHANNEL_MAP_9, 0x2), (&BTCOMMON_LE_CHANNEL_MAP_10, 0x4), (&BTCOMMON_LE_CHANNEL_MAP_11, 0x8), (&BTCOMMON_LE_CHANNEL_MAP_12, 0x10), (&BTCOMMON_LE_CHANNEL_MAP_13, 0x20), (&BTCOMMON_LE_CHANNEL_MAP_14, 0x40), (&BTCOMMON_LE_CHANNEL_MAP_15, 0x80)])?; cx.flags(p, o + 2, 1, &[(&BTCOMMON_LE_CHANNEL_MAP_16, 0x1), (&BTCOMMON_LE_CHANNEL_MAP_17, 0x2), (&BTCOMMON_LE_CHANNEL_MAP_18, 0x4), (&BTCOMMON_LE_CHANNEL_MAP_19, 0x8), (&BTCOMMON_LE_CHANNEL_MAP_20, 0x10), (&BTCOMMON_LE_CHANNEL_MAP_21, 0x20), (&BTCOMMON_LE_CHANNEL_MAP_22, 0x40), (&BTCOMMON_LE_CHANNEL_MAP_23, 0x80)])?; cx.flags(p, o + 3, 1, &[(&BTCOMMON_LE_CHANNEL_MAP_24, 0x1), (&BTCOMMON_LE_CHANNEL_MAP_25, 0x2), (&BTCOMMON_LE_CHANNEL_MAP_26, 0x4), (&BTCOMMON_LE_CHANNEL_MAP_27, 0x8), (&BTCOMMON_LE_CHANNEL_MAP_28, 0x10), (&BTCOMMON_LE_CHANNEL_MAP_29, 0x20), (&BTCOMMON_LE_CHANNEL_MAP_30, 0x40), (&BTCOMMON_LE_CHANNEL_MAP_31, 0x80)])?; cx.flags(p, o + 4, 1, &[(&BTCOMMON_LE_CHANNEL_MAP_32, 0x1), (&BTCOMMON_LE_CHANNEL_MAP_33, 0x2), (&BTCOMMON_LE_CHANNEL_MAP_34, 0x4), (&BTCOMMON_LE_CHANNEL_MAP_35, 0x8), (&BTCOMMON_LE_CHANNEL_MAP_36, 0x10), (&BTCOMMON_LE_CHANNEL_MAP_37, 0x20), (&BTCOMMON_LE_CHANNEL_MAP_38, 0x40), (&BTCOMMON_LE_CHANNEL_MAP_39, 0x80)])?;
    cx.close(); Ok(())
}
