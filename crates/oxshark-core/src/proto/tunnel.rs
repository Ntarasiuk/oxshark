//! Overlay and access tunnels: VXLAN, Geneve, GUE, NSH, ERSPAN, L2TP, PPTP, LISP, CAPWAP.
use super::link::ethertype;
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    VXLAN_FLAG_G = boolean("vxlan.flag_g", "GBP Extension").flag("Defined", "Not defined");
    VXLAN_FLAG_I = boolean("vxlan.flag_i", "VXLAN Network ID (VNI)").flag("True", "False");
    VXLAN_FLAG_D = boolean("vxlan.flag_d", "Don't Learn").flag("True", "False");
    VXLAN_FLAG_A = boolean("vxlan.flag_a", "Policy Applied").flag("True", "False");
    VXLAN_FLAGS_RESERVED = hex("vxlan.flags_reserved", "Reserved(R)", 4);
    VXLAN_VER = uint("vxlan.ver", "Version");
    VXLAN_I_BIT = uint("vxlan.i_bit", "Instance");
    VXLAN_P_BIT = uint("vxlan.p_bit", "Next Protocol Bit");
    VXLAN_O_BIT = uint("vxlan.o_bit", "OAM bit");
    GENEVE_FLAGS_OAM = boolean("geneve.flags.oam", "Operations, Administration and Management Frame").flag("True", "False");
    GENEVE_FLAGS_CRITICAL = boolean("geneve.flags.critical", "Critical Options Present").flag("True", "False");
    GENEVE_FLAGS_RESERVED = boolean("geneve.flags.reserved", "Reserved").flag("True", "False");
    GENEVE_OPTION_TYPE_CRITICAL = boolean("geneve.option.type.critical", "Critical Option");
    GENEVE_OPTION_FLAGS_RESERVED = boolean("geneve.option.flags.reserved", "Reserved");
    NSH_VERSION = uint("nsh.version", "Version").disp(Disp::DecHex(4));
    NSH_OBIT = uint("nsh.Obit", "O Bit");
    NSH_CBIT = uint("nsh.CBit", "C Bit");
    NSH_TTL = hex("nsh.ttl", "Time to live", 4);
    NSH_LENGTH = uint("nsh.length", "Length").disp(Disp::DecHex(4));
    ERSPAN_VERSION = uint("erspan.version", "Version").vals(&[(0, "Type I"), (1, "Type II"), (2, "Type III")]);
    ERSPAN_VLAN = uint("erspan.vlan", "Vlan");
    ERSPAN_ENCAP = uint("erspan.encap", "Encap").vals(&[(0, "Originally without VLAN tag"), (1, "Originally ISL encapsulated"), (2, "Originally 802.1Q encapsulated"), (3, "VLAN tag preserved in frame")]);
    ERSPAN_TRUNCATED = uint("erspan.truncated", "Truncated").vals(&[(0, "Not truncated"), (1, "Truncated")]);
    ERSPAN_SPANID = uint("erspan.spanid", "SpanID");
    ERSPAN_RESERVED = uint("erspan.reserved", "Reserved");
    ERSPAN_INDEX = uint("erspan.index", "Index");
    ERSPAN_BSO = uint("erspan.bso", "Bad/Short/Oversized").vals(&[(0, "Good or unknown integrity"), (1, "Short"), (2, "Oversized"), (3, "Bad")]);
    ERSPAN_P = uint("erspan.p", "Has Ethernet PDU");
    ERSPAN_FT = uint("erspan.ft", "Frame Type").vals(&[(0, "Ethernet"), (2, "IP")]);
    ERSPAN_HW = uint("erspan.hw", "Hardware ID");
    ERSPAN_DIRECTION = boolean("erspan.direction", "Direction").flag("Egress", "Ingress");
    ERSPAN_GRA = uint("erspan.gra", "Timestamp granularity").vals(&[(0, "100 microseconds"), (1, "100 nanoseconds"), (2, "IEEE 1588"), (3, "User configurable")]);
    ERSPAN_O = uint("erspan.o", "Optional Sub headers");
    ERSPAN_PID1_RSVD1 = uint("erspan.pid1.rsvd1", "Reserved");
    ERSPAN_PID1_VSMID = uint("erspan.pid1.vsmid", "VSM Domain ID");
    ERSPAN_PID3_RSVD1 = uint("erspan.pid3.rsvd1", "Reserved");
    ERSPAN_PID3_PORT_INDEX = uint("erspan.pid3.port_index", "Port ID/Index");
    ERSPAN_PID4_RSVD1 = uint("erspan.pid4.rsvd1", "Reserved");
    ERSPAN_PID4_RSVD2 = uint("erspan.pid4.rsvd2", "Reserved");
    ERSPAN_PID5_SWITCHID = uint("erspan.pid5.switchid", "Switch ID");
    ERSPAN_PID5_PORT_INDEX = uint("erspan.pid5.port_index", "Port ID/Index");
    ERSPAN_PID7_RSVD1 = uint("erspan.pid7.rsvd1", "Reserved");
    ERSPAN_PID7_SOURCE_INDEX = uint("erspan.pid7.source_index", "Source Index");
    ERSPAN_PID_RSVD = uint("erspan.pid.rsvd", "Reserved");
    L2TP_LENGTH_BIT = boolean("l2tp.length_bit", "Length Bit").flag("Length field is present", "Length field is not present");
    L2TP_SEQ_BIT = boolean("l2tp.seq_bit", "Sequence Bit").flag("Ns and Nr fields are present", "Ns and Nr fields are not present");
    L2TP_OFFSET_BIT = boolean("l2tp.offset_bit", "Offset bit").flag("Offset size field is present", "Offset size field is not present");
    L2TP_PRIORITY = boolean("l2tp.priority", "Priority").flag("This data message has priority", "No priority");
    L2TP_AVP_MANDATORY = boolean("l2tp.avp.mandatory", "Mandatory");
    L2TP_AVP_HIDDEN = boolean("l2tp.avp.hidden", "Hidden");
    L2TP_AVP_LENGTH = uint("l2tp.avp.length", "Length");
    L2TP_AVP_ASYNC_FRAMING_SUPPORTED = boolean("l2tp.avp.async_framing_supported", "Async Framing Supported");
    L2TP_AVP_SYNC_FRAMING_SUPPORTED = boolean("l2tp.avp.sync_framing_supported", "Sync Framing Supported");
    L2TP_AVP_ANALOG_ACCESS_SUPPORTED = boolean("l2tp.avp.analog_access_supported", "Analog Access Supported");
    L2TP_AVP_DIGITAL_ACCESS_SUPPORTED = boolean("l2tp.avp.digital_access_supported", "Digital Access Supported");
    L2TP_AVP_ANALOG_BEARER_TYPE = boolean("l2tp.avp.analog_bearer_type", "Analog Bearer Type");
    L2TP_AVP_DIGITAL_BEARER_TYPE = boolean("l2tp.avp.digital_bearer_type", "Digital Bearer Type");
    L2TP_AVP_ASYNC_FRAMING_TYPE = boolean("l2tp.avp.async_framing_type", "Async Framing Type");
    L2TP_AVP_SYNC_FRAMING_TYPE = boolean("l2tp.avp.sync_framing_type", "Sync Framing Type");
    L2TP_AVP_CIRCUIT_STATUS = boolean("l2tp.avp.circuit_status", "Circuit Status").flag("Up", "Down");
    L2TP_AVP_CIRCUIT_TYPE = boolean("l2tp.avp.circuit_type", "Circuit Type").flag("New", "Existing");
    LISP_DATA_FLAGS_NONCE = boolean("lisp-data.flags.nonce", "N bit (Nonce present)");
    LISP_DATA_FLAGS_LSB = boolean("lisp-data.flags.lsb", "L bit (Locator-Status-Bits field enabled)");
    LISP_DATA_FLAGS_ENR = boolean("lisp-data.flags.enr", "E bit (Echo-Nonce-Request)");
    LISP_DATA_FLAGS_MV = boolean("lisp-data.flags.mv", "V bit (Map-Version present)");
    LISP_DATA_FLAGS_IID = boolean("lisp-data.flags.iid", "I bit (Instance ID present)");
    LISP_DATA_FLAGS_RES = hex("lisp-data.flags.res", "Reserved", 2);
    LISP_DATA_SRCMAPVER = uint("lisp-data.srcmapver", "Source Map-Version");
    LISP_DATA_DSTMAPVER = uint("lisp-data.dstmapver", "Destination Map-Version");
    LISP_ECM_FLAGS_SEC = boolean("lisp.ecm.flags.sec", "S bit (LISP-SEC capable)");
    LISP_ECM_FLAGS_DDT = boolean("lisp.ecm.flags.ddt", "D bit (DDT-originated)");
    LISP_ECM_RES = hex("lisp.ecm.res", "Reserved bits", 8);
    LISP_MREQ_FLAGS_AUTH = boolean("lisp.mreq.flags.auth", "A bit (Authoritative)");
    LISP_MREQ_FLAGS_MRP = boolean("lisp.mreq.flags.mrp", "M bit (Map-Reply present)");
    LISP_MREQ_FLAGS_PROBE = boolean("lisp.mreq.flags.probe", "P bit (Probe)");
    LISP_MREQ_FLAGS_SMR = boolean("lisp.mreq.flags.smr", "S bit (Solicit-Map-Request)");
    LISP_MREQ_FLAGS_PITR = boolean("lisp.mreq.flags.pitr", "p bit (Proxy ITR)");
    LISP_MREQ_FLAGS_SMRI = boolean("lisp.mreq.flags.smri", "s bit (SMR-invoked)");
    LISP_MREQ_RES = hex("lisp.mreq.res", "Reserved bits", 6);
    LISP_IRC = uint("lisp.irc", "ITR-RLOC Count");
    LISP_MREP_FLAGS_PROBE = boolean("lisp.mrep.flags.probe", "P bit (Probe)");
    LISP_MREP_FLAGS_ENLR = boolean("lisp.mrep.flags.enlr", "E bit (Echo-Nonce locator reachability algorithm enabled)");
    LISP_MREP_FLAGS_SEC = boolean("lisp.mrep.flags.sec", "S bit (LISP-SEC capable)");
    LISP_MREP_RES = hex("lisp.mrep.res", "Reserved bits", 6);
    LISP_MREG_FLAGS_PMR = boolean("lisp.mreg.flags.pmr", "P bit (Proxy-Map-Reply)");
    LISP_MREG_FLAGS_SEC = boolean("lisp.mreg.flags.sec", "S bit (LISP-SEC capable)");
    LISP_MREG_FLAGS_XTRID = boolean("lisp.mreg.flags.xtrid", "I bit (xTR-ID present)");
    LISP_MREG_FLAGS_RTR = boolean("lisp.mreg.flags.rtr", "R bit (Built for an RTR)");
    LISP_MREG_RES = hex("lisp.mreg.res", "Reserved bits", 6);
    LISP_MREG_FLAGS_WMN = boolean("lisp.mreg.flags.wmn", "M bit (Want-Map-Notify)");
    LISP_MNOT_FLAGS_XTRID = boolean("lisp.mnot.flags.xtrid", "I bit (xTR-ID present)");
    LISP_MNOT_FLAGS_RTR = boolean("lisp.mnot.flags.rtr", "R bit (Built for an RTR)");
    LISP_MNOT_RES = hex("lisp.mnot.res", "Reserved bits", 6);
    LISP_INFO_R = boolean("lisp.info.r", "R bit (Info-Reply)");
    LISP_MAPPING_ACT = uint("lisp.mapping.act", "Action").vals(&[(0, "No-Action"), (1, "Natively-Forward"), (2, "Send-Map-Request"), (3, "Drop")]);
    LISP_MAPPING_AUTH = boolean("lisp.mapping.auth", "Authoritative bit");
    LISP_REFERRAL_INCOMPLETE = boolean("lisp.referral.incomplete", "Incomplete");
    LISP_REFERRAL_SIGCNT = uint("lisp.referral.sigcnt", "Signature Count");
    LISP_MAPPING_RES1 = hex("lisp.mapping.res1", "Reserved", 4);
    LISP_MAPPING_RES2 = hex("lisp.mapping.res2", "Reserved", 4);
    LISP_LOC_FLAGS_RES = hex("lisp.loc.flags.res", "Reserved", 4);
    LISP_LOC_FLAGS_LOCAL = boolean("lisp.loc.flags.local", "Local");
    LISP_LOC_FLAGS_PROBE = boolean("lisp.loc.flags.probe", "Probe");
    LISP_LOC_FLAGS_REACH = boolean("lisp.loc.flags.reach", "Reachable");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_RESERVED = uint("capwap.control.message_element.wtp_descriptor.encrypt_reserved", "Reserved (Encrypt)");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_WBID = uint("capwap.control.message_element.wtp_descriptor.encrypt_wbid", "Encrypt WBID");
    CAPWAP_PREAMBLE_VERSION = uint("capwap.preamble.version", "Version");
    CAPWAP_PREAMBLE_TYPE = uint("capwap.preamble.type", "Type").vals(&[(0, "CAPWAP Header"), (1, "CAPWAP DTLS Header")]);
    CAPWAP_HEADER_LENGTH = uint("capwap.header.length", "Header Length");
    CAPWAP_HEADER_RID = uint("capwap.header.rid", "Radio ID");
    CAPWAP_HEADER_WBID = uint("capwap.header.wbid", "Wireless Binding ID").vals(&[(0, "Reserved"), (1, "IEEE 802.11"), (2, "Reserved"), (3, "EPCGlobal")]);
    CAPWAP_HEADER_FLAGS = hex("capwap.header.flags", "Header Flags", 6);
    CAPWAP_HEADER_FLAGS_T = boolean("capwap.header.flags.t", "Payload Type").flag("Native frame format (see Wireless Binding ID field)", "IEEE 802.3 frame");
    CAPWAP_HEADER_FLAGS_F = boolean("capwap.header.flags.f", "Fragment");
    CAPWAP_HEADER_FLAGS_L = boolean("capwap.header.flags.l", "Last Fragment");
    CAPWAP_HEADER_FLAGS_W = boolean("capwap.header.flags.w", "Wireless header");
    CAPWAP_HEADER_FLAGS_M = boolean("capwap.header.flags.m", "Radio MAC header");
    CAPWAP_HEADER_FLAGS_K = boolean("capwap.header.flags.k", "Keep-Alive");
    CAPWAP_HEADER_FLAGS_R = hex("capwap.header.flags.r", "Reserved", 6);
    L2TP_NS = uint("l2tp.Ns", "Ns");
    L2TP_NR = uint("l2tp.Nr", "Nr");
    L2TP_AVP_MESSAGE_TYPE = uint("l2tp.avp.message_type", "Message Type").vals(&MSGS);
    L2TP_RESULT_CODE = uint("l2tp.result_code", "Result code");
    L2TP_AVP_ERROR_CODE = uint("l2tp.avp.error_code", "Error code");
    L2TP_AVP_PROTOCOL_VERSION = uint("l2tp.avp.protocol_version", "Version");
    L2TP_AVP_PROTOCOL_REVISION = uint("l2tp.avp.protocol_revision", "Revision");
    L2TP_TIE_BREAKER = hex("l2tp.tie_breaker", "Tie Breaker", 16);
    L2TP_AVP_FIRMWARE_REVISION = uint("l2tp.avp.firmware_revision", "Firmware Revision").disp(Disp::DecHex(4));
    L2TP_AVP_ASSIGNED_TUNNEL_ID = uint("l2tp.avp.assigned_tunnel_id", "Assigned Tunnel ID");
    L2TP_AVP_RECEIVE_WINDOW_SIZE = uint("l2tp.avp.receive_window_size", "Receive Window Size");
    L2TP_AVP_CAUSE_CODE = uint("l2tp.avp.cause_code", "Cause Code");
    L2TP_AVP_CAUSE_MSG = uint("l2tp.avp.cause_msg", "Cause Msg");
    L2TP_AVP_ASSIGNED_SESSION_ID = uint("l2tp.avp.assigned_session_id", "Assigned Session ID");
    L2TP_AVP_CALL_SERIAL_NUMBER = uint("l2tp.avp.call_serial_number", "Call Serial Number");
    L2TP_AVP_MINIMUM_BPS = uint("l2tp.avp.minimum_bps", "Minimum BPS");
    L2TP_AVP_MAXIMUM_BPS = uint("l2tp.avp.maximum_bps", "Maximum BPS");
    L2TP_AVP_CONNECT_SPEED = uint("l2tp.avp.connect_speed", "Connect Speed");
    L2TP_AVP_PHYSICAL_CHANNEL = uint("l2tp.avp.physical_channel", "Physical Channel");
    L2TP_AVP_PROXY_AUTHEN_TYPE = uint("l2tp.avp.proxy_authen_type", "Proxy Authen Type").vals(&[(1, "Textual username/password exchange"), (2, "PPP CHAP"), (3, "PPP PAP"), (4, "No Authentication"), (5, "Microsoft CHAP Version 1")]);
    L2TP_AVP_PROXY_AUTHEN_ID = uint("l2tp.avp.proxy_authen_id", "Proxy Authen ID");
    L2TP_AVP_CRC_ERRORS = uint("l2tp.avp.crc_errors", "CRC Errors");
    L2TP_AVP_FRAMING_ERRORS = uint("l2tp.avp.framing_errors", "Framing Errors");
    L2TP_AVP_HARDWARE_OVERRUNS = uint("l2tp.avp.hardware_overruns", "Hardware Overruns");
    L2TP_AVP_BUFFER_OVERRUNS = uint("l2tp.avp.buffer_overruns", "Buffer Overruns");
    L2TP_AVP_TIME_OUT_ERRORS = uint("l2tp.avp.time_out_errors", "Time-out Errors");
    L2TP_AVP_ALIGNMENT_ERRORS = uint("l2tp.avp.alignment_errors", "Alignment Errors");
    L2TP_AVP_SEND_ACCM = uint("l2tp.avp.send_accm", "Send ACCM");
    L2TP_AVP_RECEIVE_ACCM = uint("l2tp.avp.receive_accm", "Receive ACCM");
    L2TP_AVP_RX_CONNECT_SPEED = uint("l2tp.avp.rx_connect_speed", "Rx Connect Speed");
    L2TP_AVP_ROUTER_ID = uint("l2tp.avp.router_id", "Router ID");
    L2TP_AVP_ASSIGNED_CONTROL_CONN_ID = uint("l2tp.avp.assigned_control_conn_id", "Assigned Control Connection ID");
    L2TP_AVP_PW_TYPE = uint("l2tp.avp.pw_type", "PW Type").vals(&PWT);
    L2TP_AVP_LOCAL_SESSION_ID = uint("l2tp.avp.local_session_id", "Local Session ID");
    L2TP_AVP_REMOTE_SESSION_ID = uint("l2tp.avp.remote_session_id", "Remote Session ID");
    L2TP_AVP_PSEUDOWIRE_TYPE = uint("l2tp.avp.pseudowire_type", "Pseudowire Type").vals(&PWT);
    L2TP_AVP_LAYER2_SPECIFIC_SUBLAYER = uint("l2tp.avp.layer2_specific_sublayer", "Layer2 Specific Sublayer");
    L2TP_AVP_DATA_SEQUENCING = uint("l2tp.avp.data_sequencing", "Data Sequencing");
    L2TP_AVP_TX_CONNECT_SPEED_V3 = hex("l2tp.avp.tx_connect_speed_v3", "Tx Connect Speed v3", 16);
    L2TP_AVP_RX_CONNECT_SPEED_V3 = hex("l2tp.avp.rx_connect_speed_v3", "Rx Connect Speed v3", 16);
    PPTP_LENGTH = uint("pptp.length", "Length");
    PPTP_TYPE = uint("pptp.type", "Message type").vals(&[(1, "Control Message"), (2, "Management Message")]);
    PPTP_MAGIC_COOKIE = hex("pptp.magic_cookie", "Magic Cookie", 8);
    PPTP_CONTROL_MESSAGE_TYPE = uint("pptp.control_message_type", "Control Message Type").vals(&[(1, "Start-Control-Connection-Request"), (2, "Start-Control-Connection-Reply"), (3, "Stop-Control-Connection-Request"), (4, "Stop-Control-Connection-Reply"), (5, "Echo-Request"), (6, "Echo-Reply"), (7, "Outgoing-Call-Request"), (8, "Outgoing-Call-Reply"), (9, "Incoming-Call-Request"), (10, "Incoming-Call-Reply"), (11, "Incoming-Call-Connected"), (12, "Call-Clear-Request"), (13, "Call-Disconnect-Notify"), (14, "WAN-Error-Notify"), (15, "Set-Link-Info")]);
    PPTP_RESERVED = bytes("pptp.reserved", "Reserved");
    PPTP_CONTROL_RESULT = uint("pptp.control_result", "Result Code").vals(&[(1, "Successful channel establishment"), (2, "General error"), (3, "Command channel already exists"), (4, "Requester not authorized"), (5, "Protocol version not supported")]);
    PPTP_ERROR = uint("pptp.error", "Error Code").vals(&[(0, "None"), (1, "Not-Connected"), (2, "Bad-Format"), (3, "Bad-Value"), (4, "No-Resource"), (5, "Bad-Call ID"), (6, "PAC-Error")]);
    PPTP_FRAMING_CAPABILITIES = uint("pptp.framing_capabilities", "Framing Capabilities").vals(&[(1, "Asynchronous Framing supported"), (2, "Synchronous Framing supported"), (3, "Either Framing supported")]);
    PPTP_BEARER_CAPABILITIES = uint("pptp.bearer_capabilities", "Bearer Capabilities").vals(&[(1, "Analog access supported"), (2, "Digital access supported"), (3, "Either access supported")]);
    PPTP_MAXIMUM_CHANNELS = uint("pptp.maximum_channels", "Maximum Channels");
    PPTP_FIRMWARE_REVISION = uint("pptp.firmware_revision", "Firmware Revision");
    PPTP_HOST_NAME = string("pptp.host_name", "Host Name");
    PPTP_VENDOR_NAME = string("pptp.vendor_name", "Vendor Name");
    PPTP_REASON = uint("pptp.reason", "Reason").vals(&[(1, "None"), (2, "Stop-Protocol"), (3, "Stop-Local-Shutdown")]);
    PPTP_STOP_RESULT = uint("pptp.stop_result", "Result Code").vals(&[(1, "OK"), (2, "General error")]);
    PPTP_IDENTIFIER = uint("pptp.identifier", "Identifier");
    PPTP_ECHO_RESULT = uint("pptp.echo_result", "Result Code").vals(&[(1, "OK"), (2, "General error")]);
    PPTP_CALL_ID = uint("pptp.call_id", "Call ID");
    PPTP_CALL_SERIAL_NUMBER = uint("pptp.call_serial_number", "Call Serial Number");
    PPTP_MINIMUM_BPS = uint("pptp.minimum_bps", "Minimum BPS");
    PPTP_MAXIMUM_BPS = uint("pptp.maximum_bps", "Maximum BPS");
    PPTP_BEARER_TYPE = uint("pptp.bearer_type", "Bearer Type").vals(&[(1, "Analog access supported"), (2, "Digital access supported"), (3, "Either access supported")]);
    PPTP_FRAMING_TYPE = uint("pptp.framing_type", "Framing Type").vals(&[(1, "Asynchronous Framing supported"), (2, "Synchronous Framing supported"), (3, "Either Framing supported")]);
    PPTP_PACKET_RECEIVE_WINDOW_SIZE = uint("pptp.packet_receive_window_size", "Packet Receive Window Size");
    PPTP_PACKET_PROCESSING_DELAY = uint("pptp.packet_processing_delay", "Packet Processing Delay");
    PPTP_PHONE_NUMBER_LENGTH = uint("pptp.phone_number_length", "Phone Number Length");
    PPTP_PHONE_NUMBER = string("pptp.phone_number", "Phone Number");
    PPTP_SUBADDRESS = string("pptp.subaddress", "Subaddress");
    PPTP_PEER_CALL_ID = uint("pptp.peer_call_id", "Peer Call ID");
    PPTP_OUT_RESULT = uint("pptp.out_result", "Result Code").vals(&[(1, "Connected"), (2, "General Error"), (3, "No Carrier"), (4, "Busy"), (5, "No Dial Tone"), (6, "Time-out"), (7, "Do Not Accept")]);
    PPTP_CAUSE = uint("pptp.cause", "Cause Code");
    PPTP_CONNECT_SPEED = uint("pptp.connect_speed", "Connect Speed");
    PPTP_PHYSICAL_CHANNEL_ID = uint("pptp.physical_channel_id", "Physical Channel ID");
    PPTP_DIALED_NUMBER_LENGTH = uint("pptp.dialed_number_length", "Dialed Number Length");
    PPTP_DIALING_NUMBER_LENGTH = uint("pptp.dialing_number_length", "Dialing Number Length");
    PPTP_DIALED_NUMBER = string("pptp.dialed_number", "Dialed Number");
    PPTP_DIALING_NUMBER = string("pptp.dialing_number", "Dialing Number");
    PPTP_IN_RESULT = uint("pptp.in_result", "Result Code").vals(&[(1, "Connect"), (2, "General Error"), (3, "Do Not Accept")]);
    PPTP_DISC_RESULT = uint("pptp.disc_result", "Result Code").vals(&[(1, "Lost Carrier"), (2, "General Error"), (3, "Admin Shutdown"), (4, "Request")]);
    PPTP_CALL_STATISTICS = string("pptp.call_Statistics", "Call Statistics");
    PPTP_CRC_ERRORS = uint("pptp.crc_errors", "CRC Errors");
    PPTP_FRAMING_ERRORS = uint("pptp.framing_errors", "Framing Errors");
    PPTP_HARDWARE_OVERRUNS = uint("pptp.hardware_overruns", "Hardware overruns");
    PPTP_BUFFER_OVERRUNS = uint("pptp.buffer_overruns", "Buffer overruns");
    PPTP_TIMEOUT_ERRORS = uint("pptp.timeout_errors", "Time-out Errors");
    PPTP_ALIGNMENT_ERRORS = uint("pptp.alignment_errors", "Alignment Errors");
    PPTP_SEND_ACCM = hex("pptp.send_accm", "Send ACCM", 8);
    PPTP_RECEIVE_ACCM = hex("pptp.receive_accm", "Receive ACCM", 8);
    LISP_LCAF_RES1 = hex("lisp.lcaf.res1", "Reserved bits", 2);
    LISP_LCAF_FLAGS = hex("lisp.lcaf.flags", "Flags", 2);
    LISP_LCAF_TYPE = uint("lisp.lcaf.type", "Type").vals(&[(0, "Null Body"), (1, "AFI List"), (2, "Instance ID"), (3, "AS Number"), (4, "Application Data"), (5, "Geo Coordinates"), (6, "Opaque Key"), (7, "NAT Traversal"), (8, "Nonce Locator"), (9, "Multicast Info"), (10, "Explicit Locator Path"), (11, "Security Key"), (12, "Source/Dest Key"), (13, "Replication List Entry"), (14, "JSON Data Model"), (15, "Key/Value Address Pair"), (16, "Encapsulation Format")]);
    LISP_LCAF_RES2 = hex("lisp.lcaf.res2", "Reserved bits", 2);
    LISP_LCAF_LENGTH = uint("lisp.lcaf.length", "Length");
    LISP_RECORDS = uint("lisp.records", "Record Count");
    LISP_NONCE = hex("lisp.nonce", "Nonce", 16);
    LISP_MREQ_RECORD_RES = hex("lisp.mreq.record.res", "Reserved", 2);
    LISP_MREQ_RECORD_PREFIX_LENGTH = uint("lisp.mreq.record.prefix.length", "Prefix Length");
    LISP_MREQ_RECORD_PREFIX_AFI = uint("lisp.mreq.record.prefix.afi", "Prefix AFI").vals(&AFI);
    LISP_KEYID = hex("lisp.keyid", "Key ID", 4);
    LISP_AUTHLEN = uint("lisp.authlen", "Authentication Data Length");
    LISP_AUTH = bytes("lisp.auth", "Authentication Data");
    LISP_XTRID = bytes("lisp.xtrid", "xTR-ID");
    LISP_SITEID = bytes("lisp.siteid", "Site-ID");
    LISP_INFO_TTL = uint("lisp.info.ttl", "TTL");
    LISP_INFO_RES2 = hex("lisp.info.res2", "Reserved bits", 2);
    LISP_INFO_PREFIX_MASKLEN = uint("lisp.info.prefix.masklen", "EID Prefix Mask Length");
    LISP_MAPPING_TTL = uint("lisp.mapping.ttl", "Record TTL");
    LISP_MAPPING_LOCCNT = uint("lisp.mapping.loccnt", "Locator Count");
    LISP_MAPPING_EID_MASKLEN = uint("lisp.mapping.eid.masklen", "EID Mask Length");
    LISP_LOC_PRIORITY = uint("lisp.loc.priority", "Priority");
    LISP_LOC_WEIGHT = uint("lisp.loc.weight", "Weight");
    LISP_LOC_MULTICAST_PRIORITY = uint("lisp.loc.multicast_priority", "Multicast Priority");
    LISP_LOC_MULTICAST_WEIGHT = uint("lisp.loc.multicast_weight", "Multicast Weight");
    LISP_LOC_FLAGS = hex("lisp.loc.flags", "Flags", 4);
    CAPWAP_CONTROL_HEADER_SEQUENCE_NUMBER = uint("capwap.control.header.sequence_number", "Sequence Number");
    CAPWAP_CONTROL_HEADER_MESSAGE_ELEMENT_LENGTH = uint("capwap.control.header.message_element_length", "Message Element Length");
    CAPWAP_CONTROL_HEADER_FLAGS = uint("capwap.control.header.flags", "Flags");
    CAPWAP_MESSAGE_ELEMENT_TYPE = uint("capwap.message_element.type", "Type").vals(&[(1, "AC Descriptor"), (2, "AC IPv4 List"), (3, "AC IPv6 List"), (4, "AC Name"), (5, "AC Name with Priority"), (6, "AC Timestamp"), (7, "Add MAC ACL Entry"), (8, "Add Station"), (10, "CAPWAP Control IPv4 Address"), (11, "CAPWAP Control IPv6 Address"), (30, "CAPWAP Local IPv4 Address"), (50, "CAPWAP Local IPv6 Address"), (12, "CAPWAP Timers"), (51, "CAPWAP Transport Protocol"), (13, "Data Transfer Data"), (14, "Data Transfer Mode"), (15, "Decryption Error Report"), (16, "Decryption Error Report Period"), (17, "Delete MAC ACL Entry"), (18, "Delete Station"), (20, "Discovery Type"), (21, "Duplicate IPv4 Address"), (22, "Duplicate IPv6 Address"), (53, "ECN Support"), (23, "Idle Timeout"), (24, "Image Data"), (25, "Image Identifier"), (26, "Image Information"), (27, "Initiate Download"), (28, "Location Data"), (29, "Maximum Message Length"), (52, "MTU Discovery Padding"), (31, "Radio Administrative State"), (32, "Radio Operational State"), (33, "Result Code"), (34, "Returned Message Element"), (35, "Session ID"), (36, "Statistics Timer"), (37, "Vendor Specific Payload"), (38, "WTP Board Data"), (39, "WTP Descriptor"), (40, "WTP Fallback"), (41, "WTP Frame Tunnel Mode"), (44, "WTP MAC Type"), (45, "WTP Name"), (47, "WTP Radio Statistics"), (48, "WTP Reboot Statistics"), (49, "WTP Static IP Address Information"), (1048, "IEEE 802.11 WTP Radio Information")]);
    CAPWAP_MESSAGE_ELEMENT_LENGTH = uint("capwap.message_element.length", "Length");
    CAPWAP_MESSAGE_ELEMENT_VALUE = bytes("capwap.message_element.value", "Value");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_STATIONS = uint("capwap.control.message_element.ac_descriptor.stations", "Stations");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_LIMIT = uint("capwap.control.message_element.ac_descriptor.limit", "Limit Stations");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_ACTIVE_WTP = uint("capwap.control.message_element.ac_descriptor.active_wtp", "Active WTPs");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_MAX_WTP = uint("capwap.control.message_element.ac_descriptor.max_wtp", "Max WTPs");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_SECURITY = hex("capwap.control.message_element.ac_descriptor.security", "Security Flags", 2);
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_RMAC_FIELD = uint("capwap.control.message_element.ac_descriptor.rmac_field", "R-MAC Field");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_RESERVED = uint("capwap.control.message_element.ac_descriptor.reserved", "Reserved");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_DTLS_POLICY = hex("capwap.control.message_element.ac_descriptor.dtls_policy", "DTLS Policy Flags", 2);
    CAPWAP_CTLIP4 = ipv4("capwap.control.message_element.message_element.capwap_control_ipv4", "CAPWAP Control IP Address");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_CAPWAP_CONTROL_WTP_COUNT = uint("capwap.control.message_element.capwap_control_wtp_count", "CAPWAP Control WTP Count");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_IDENTIFIER = uint("capwap.control.message_element.vsp.vendor_identifier", "Vendor Identifier");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_ELEMENT_ID = uint("capwap.control.message_element.vsp.vendor_element_id", "Vendor Element ID");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_DATA = bytes("capwap.control.message_element.vsp.vendor_data", "Vendor Data");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_TYPE = uint("capwap.control.message_element.wtp_board_data.type", "Board Data Type");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_LENGTH = uint("capwap.control.message_element.wtp_board_data.length", "Board Data Length");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_VALUE = bytes("capwap.control.message_element.wtp_board_data.value", "Board Data Value");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_MAX_RADIOS = uint("capwap.control.message_element.wtp_descriptor.max_radios", "Max Radios");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_RADIO_IN_USE = uint("capwap.control.message_element.wtp_descriptor.radio_in_use", "Radio in use");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_NUMBER_ENCRYPT = uint("capwap.control.message_element.wtp_descriptor.number_encrypt", "Encryption Capabilities (Number)");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_CAPABILITIES = uint("capwap.control.message_element.wtp_descriptor.encrypt_capabilities", "Encryption Capabilities");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_VENDOR = uint("capwap.control.message_element.wtp_descriptor.vendor", "WTP Descriptor Vendor");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_TYPE = uint("capwap.control.message_element.wtp_descriptor.type", "Descriptor Type");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_LENGTH = uint("capwap.control.message_element.wtp_descriptor.length", "Descriptor Length");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_VALUE = bytes("capwap.control.message_element.wtp_descriptor.value", "Descriptor Value");
    VXLAN = proto("vxlan", "Virtual eXtensible Local Area Network", "VxLAN");
    GENEVE = proto("geneve", "Generic Network Virtualization Encapsulation", "Geneve");
    GUE = proto("gue", "Generic UDP Encapsulation", "GUE");
    NSH = proto("nsh", "Network Service Header", "NSH");
    ERSPAN = proto("erspan", "Encapsulated Remote Switch Packet ANalysis", "ERSPAN");
    L2TP = proto("l2tp", "Layer 2 Tunneling Protocol", "L2TP");
    PPTP = proto("pptp", "Point-to-Point Tunnelling Protocol", "PPTP");
    LISP = proto("lisp", "Locator/ID Separation Protocol", "LISP");
    LISP_DATA = proto("lisp-data", "Locator/ID Separation Protocol (Data)", "LISP");
    CAPWAP = proto("capwap", "Control And Provisioning of Wireless Access Points - Control", "CAPWAP-Control");
    CAPWAP_DATA = proto("capwap.data", "Control And Provisioning of Wireless Access Points - Data", "CAPWAP-Data");
    VXLAN_FLAGS = hex("vxlan.flags", "Flags", 4);
    VXLAN_GBP = uint("vxlan.gbp", "Group Policy ID");
    VXLAN_VNI = uint("vxlan.vni", "VXLAN Network Identifier (VNI)");
    VXLAN_RESERVED8 = uint("vxlan.reserved8", "Reserved");
    VXLAN_FLAGS8 = hex("vxlan.flags", "Flags", 2);
    VXLAN_RES8 = hex("vxlan.flags_reserved", "Reserved(R)", 2);
    VXLAN_RESERVED_16 = uint("vxlan.reserved_16", "Reserved");
    VXLAN_NEXT_PROTO = uint("vxlan.next_proto", "Next Protocol").vals(&[(1, "IPv4"), (2, "IPv6"), (3, "Ethernet"), (4, "NSH"), (5, "MPLS")]);
    GENEVE_VERSION = uint("geneve.version", "Version");
    GENEVE_OPTION_LENGTH = uint("geneve.option.length", "Length");
    GENEVE_FLAGS = hex("geneve.flags", "Flags", 2);
    GENEVE_PROTO_TYPE = hex("geneve.proto_type", "Protocol Type", 4).vals_fn(ethertype);
    GENEVE_VNI = uint("geneve.vni", "Virtual Network Identifier (VNI)").disp(Disp::HexDec(6));
    GENEVE_RESERVED = hex("geneve.reserved", "Reserved", 2);
    GENEVE_OPTIONS = bytes("geneve.options", "Geneve Options");
    GENEVE_OPTION = bytes("geneve.option", "Option");
    GENEVE_OPTION_CLASS = hex("geneve.option.class", "Class", 4).vals(&[(0x100, "Linux"), (0x101, "Open vSwitch"), (0x102, "Open Virtual Networking (OVN)"), (0x103, "In-band Network Telemetry (INT)"), (0x104, "VMware"), (0x107, "Cisco"), (0x108, "Amazon.com"), (0x132, "Google LLC"), (0x14b, "Cilium")]);
    GENEVE_OPTION_TYPE = hex("geneve.option.type", "Type", 2);
    GENEVE_OPTION_FLAGS = hex("geneve.option.flags", "Flags", 2);
    GENEVE_OPTION_UNKNOWN_DATA = bytes("geneve.option.unknown.data", "Unknown Option Data");
    GUE_VERSION = uint("gue.version", "Version");
    GUE_CONTROL = boolean("gue.control", "Control message");
    GUE_HLEN = uint("gue.hlen", "Header length");
    GUE_PROTO = uint("gue.proto", "Protocol").vals_fn(super::ip::ipproto);
    GUE_FLAGS = hex("gue.flags", "Flags", 4);
    NSH_MDTYPE = uint("nsh.mdtype", "MD Type").disp(Disp::DecHex(2)).vals(&[(1, "1"), (2, "2")]);
    NSH_NEXTPROTO = uint("nsh.nextproto", "Next Protocol").disp(Disp::DecHex(2)).vals(&[(1, "IPv4"), (2, "IPv6"), (3, "Ethernet"), (4, "NSH"), (5, "MPLS")]);
    NSH_SPI = uint("nsh.spi", "SPI").disp(Disp::DecHex(6));
    NSH_SI = uint("nsh.si", "SI").disp(Disp::DecHex(2));
    NSH_CONTEXTHEADER = bytes("nsh.contextheader", "Context Header");
    NSH_METADATACLASS = uint("nsh.metadataclass", "TLV Class").disp(Disp::DecHex(4));
    NSH_METADATATYPE = uint("nsh.metadatatype", "Type").disp(Disp::DecHex(2));
    NSH_METADATALEN = hex("nsh.metadatalen", "Length", 2);
    NSH_METADATA = bytes("nsh.metadata", "Variable Metadata");
    ERSPAN_COS = uint("erspan.cos", "COS");
    ERSPAN_TIMESTAMP = uint("erspan.timestamp", "Timestamp");
    ERSPAN_SGT = uint("erspan.sgt", "Security Group Tag");
    ERSPAN_PLATID = uint("erspan.platid", "Platform ID");
    ERSPAN_PID1_PORT_INDEX = uint("erspan.pid1.port_index", "Port ID/Index");
    ERSPAN_PID3_TIMESTAMP = uint("erspan.pid3.timestamp", "Upper 32-bit Timestamp");
    ERSPAN_PID4_RSVD3 = uint("erspan.pid4.rsvd3", "Reserved");
    ERSPAN_PID5_TIMESTAMP = uint("erspan.pid5.timestamp", "Timestamp (seconds)");
    ERSPAN_PID7_TIMESTAMP = uint("erspan.pid7.timestamp", "Upper 32-bit Timestamp");
    L2TP_RES = hex("l2tp.res", "Reserved", 4);
    L2TP_LENGTH = uint("l2tp.length", "Length");
    L2TP_TUNNEL = uint("l2tp.tunnel", "Tunnel ID");
    L2TP_SESSION = uint("l2tp.session", "Session ID");
    L2TP_ZERO_LENGTH_BODY_MESSAGE = none("l2tp.zero_length_body_message", "Zero Length Body message");
    L2TP_OFFSET = uint("l2tp.offset", "Offset");
    L2TP_OFFSET_PADDING = none("l2tp.offset_padding", "Offset Padding");
    L2TP_FLAGS = hex("l2tp.flags", "Flags", 4);
    L2TP_TYPE = uint("l2tp.type", "Type").vals(&[(0, "Data Message"), (1, "Control Message")]);
    L2TP_VERSION = uint("l2tp.version", "Version");
    L2TP_CCID = hex("l2tp.ccid", "Control Connection ID", 8);
    L2TP_SID = hex("l2tp.sid", "Session ID", 8);
    L2TP_AVP_TYPE = uint("l2tp.avp.type", "AVP Type").vals(&[(0, "Control Message"), (1, "Result-Error Code"), (2, "Protocol Version"), (3, "Framing Capabilities"), (4, "Bearer Capabilities"), (5, "Tie Breaker"), (6, "Firmware Revision"), (7, "Host Name"), (8, "Vendor Name"), (9, "Assigned Tunnel ID"), (10, "Receive Window Size"), (11, "Challenge"), (12, "Cause Code"), (13, "Challenge Response"), (14, "Assigned Session"), (15, "Call Serial Number"), (16, "Minimum BPS"), (17, "Maximum BPS"), (18, "Bearer Type"), (19, "Framing Type"), (21, "Called Number"), (22, "Calling Number"), (23, "Sub-Address"), (24, "Connect Speed"), (25, "Physical Channel"), (26, "Initial Received LCP CONFREQ"), (27, "Last Sent LCP CONFREQ"), (28, "Last Received LCP CONFREQ"), (29, "Proxy Authen Type"), (30, "Proxy Authen Name"), (31, "Proxy Authen Challenge"), (32, "Proxy Authen ID"), (33, "Proxy Authen Response"), (34, "Call Errors"), (35, "ACCM"), (36, "Random Vector"), (37, "Private group ID"), (38, "Rx Connect Speed"), (39, "Sequencing Required"), (40, "Rx Minimum"), (41, "Rx Maximum"), (58, "Extended Vendor ID"), (59, "Message Digest"), (60, "Router ID"), (61, "Assigned Control Connection ID"), (62, "Pseudowire Capability List"), (63, "Local Session ID"), (64, "Remote Session ID"), (65, "Assigned Cookie"), (66, "Remote End ID"), (68, "Pseudowire Type"), (69, "Layer2 specific sublayer"), (70, "Data Sequencing"), (71, "Circuit Status"), (72, "Preferred Language"), (73, "Control Message Authentication Nonce"), (74, "Tx Connect Speed"), (75, "Rx Connect Speed")]);
    L2TP_AVP_VENDOR_ID = uint("l2tp.avp.vendor_id", "Vendor ID").vals(&[(0, "Reserved"), (9, "Cisco"), (193, "Ericsson"), (3561, "Broadband Forum"), (4491, "CableLabs")]);
    L2TP_AVP_ERROR_MESSAGE = string("l2tp.avp.error_message", "Error Message");
    L2TP_AVP_ADVISORY_MSG = string("l2tp.avp.advisory_msg", "Advisory Msg");
    L2TP_AVP_HOST_NAME = string("l2tp.avp.host_name", "Host Name");
    L2TP_AVP_VENDOR_NAME = string("l2tp.avp.vendor_name", "Vendor Name");
    L2TP_AVP_CHAP_CHALLENGE = bytes("l2tp.avp.chap_challenge", "CHAP Challenge");
    L2TP_AVP_CHAP_CHALLENGE_RESPONSE = bytes("l2tp.avp.chap_challenge_response", "CHAP Challenge Response");
    L2TP_AVP_CALLED_NUMBER = string("l2tp.avp.called_number", "Called Number");
    L2TP_AVP_CALLING_NUMBER = string("l2tp.avp.calling_number", "Calling Number");
    L2TP_AVP_SUB_ADDRESS = string("l2tp.avp.sub_address", "Sub-Address");
    L2TP_AVP_INITIAL_RECEIVED_LCP_CONFREQ = bytes("l2tp.avp.initial_received_lcp_confreq", "Initial Received LCP CONFREQ");
    L2TP_AVP_LAST_SENT_LCP_CONFREQ = bytes("l2tp.avp.last_sent_lcp_confreq", "Last Sent LCP CONFREQ");
    L2TP_AVP_LAST_RECEIVED_LCP_CONFREQ = bytes("l2tp.avp.last_received_lcp_confreq", "Last Received LCP CONFREQ");
    L2TP_AVP_PROXY_AUTHEN_NAME = string("l2tp.avp.proxy_authen_name", "Proxy Authen Name");
    L2TP_AVP_PROXY_AUTHEN_CHALLENGE = bytes("l2tp.avp.proxy_authen_challenge", "Proxy Authen Challenge");
    L2TP_AVP_PROXY_AUTHEN_RESPONSE = bytes("l2tp.avp.proxy_authen_response", "Proxy Authen Response");
    L2TP_AVP_RANDOM_VECTOR = bytes("l2tp.avp.random_vector", "Random Vector");
    L2TP_AVP_PRIVATE_GROUP_ID = bytes("l2tp.avp.private_group_id", "Private Group ID");
    L2TP_AVP_ASSIGNED_COOKIE = bytes("l2tp.avp.assigned_cookie", "Assigned Cookie");
    L2TP_AVP_REMOTE_END_ID = string("l2tp.avp.remote_end_id", "Remote End ID");
    L2TP_AVP_PREFERRED_LANGUAGE = string("l2tp.avp.preferred_language", "Preferred Language");
    L2TP_AVP_NONCE = bytes("l2tp.avp.nonce", "Nonce");
    L2TP_AVP_MESSAGE_DIGEST = bytes("l2tp.avp.message_digest", "Message Digest");
    PPTP_PROTOCOL_VERSION = uint("pptp.protocol_version", "Protocol version");
    LISP_DATA_FLAGS = hex("lisp-data.flags", "Flags", 2);
    LISP_DATA_MAPVER = hex("lisp-data.mapver", "Map-Version", 6);
    LISP_DATA_NONCE = uint("lisp-data.nonce", "Nonce").disp(Disp::DecHex(6));
    LISP_DATA_IID = uint("lisp-data.iid", "Instance ID");
    LISP_DATA_LSB = hex("lisp-data.lsb", "Locator-Status-Bits", 8);
    LISP_LCAF = none("lisp.lcaf", "LCAF");
    LISP_LCAF_HEADER = bytes("lisp.lcaf.header", "LCAF Header");
    LISP_LCAF_IID = uint("lisp.lcaf.iid", "Instance ID");
    LISP_LCAF_IID_AFI = uint("lisp.lcaf.iid.afi", "Address AFI").vals(&AFI);
    LISP_LCAF_IID_IPV4 = ipv4("lisp.lcaf.iid.ipv4", "Address");
    LISP_LCAF_IID_IPV6 = ipv6("lisp.lcaf.iid.ipv6", "Address");
    LISP_LCAF_AFI_LIST_ITEM = none("lisp.lcaf.afi_list.item", "List Item");
    LISP_LCAF_AFI_LIST_AFI = uint("lisp.lcaf.afi_list.afi", "List Item AFI").vals(&AFI);
    LISP_TYPE = uint("lisp.type", "Type").vals(&[(0, "Reserved"), (1, "Map-Request"), (2, "Map-Reply"), (3, "Map-Register"), (4, "Map-Notify"), (5, "Map-Notify-Ack"), (6, "Map-Referral"), (7, "Info"), (8, "Encapsulated Control Message")]);
    LISP_MREQ_FLAGS = hex("lisp.mreq.flags", "Flags", 6);
    LISP_MREQ_SRCEID_AFI = uint("lisp.mreq.srceid.afi", "Source EID AFI").vals(&AFI);
    LISP_MREQ_SRCEID_IPV4 = ipv4("lisp.mreq.srceid.ipv4", "Source EID");
    LISP_MREQ_SRCEID_IPV6 = ipv6("lisp.mreq.srceid_ipv6", "Source EID");
    LISP_MREQ_ITR_RLOC = none("lisp.mreq.itr_rloc", "ITR-RLOC");
    LISP_MREQ_ITR_RLOC_AFI = uint("lisp.mreq.itr_rloc.afi", "ITR-RLOC AFI").vals(&AFI);
    LISP_MREQ_ITR_RLOC_IPV4 = ipv4("lisp.mreq.itr_rloc_ipv4", "ITR-RLOC Address");
    LISP_MREQ_ITR_RLOC_IPV6 = ipv6("lisp.mreq.itr_rloc_ipv6", "ITR-RLOC Address");
    LISP_MREQ_RECORD = none("lisp.mreq.record", "Map-Request Record");
    LISP_MREQ_RECORD_PREFIX_IPV4 = ipv4("lisp.mreq.record.prefix.ipv4", "Prefix");
    LISP_MREQ_RECORD_PREFIX_IPV6 = ipv6("lisp.mreq.record.prefix.ipv6", "Prefix");
    LISP_INFO_RES1 = hex("lisp.info.res1", "Reserved bits", 8);
    LISP_INFO_PREFIX_AFI = uint("lisp.info.prefix.afi", "Prefix AFI").vals(&AFI);
    LISP_INFO_PREFIX_IPV4 = ipv4("lisp.info.prefix.ipv4", "Prefix");
    LISP_INFO_PREFIX_IPV6 = ipv6("lisp.info.prefix.ipv6", "Prefix");
    LISP_MAPPING = none("lisp.mapping", "Mapping Record");
    LISP_MAPPING_VER = uint("lisp.mapping.ver", "Mapping Version");
    LISP_MAPPING_EID_AFI = uint("lisp.mapping.eid.afi", "EID Prefix AFI").vals(&AFI);
    LISP_MAPPING_EID_IPV4 = ipv4("lisp.mapping.eid.ipv4", "EID Prefix");
    LISP_MAPPING_EID_IPV6 = ipv6("lisp.mapping.eid.ipv6", "EID Prefix");
    LISP_LOC = none("lisp.loc", "Locator Record");
    LISP_LOC_AFI = uint("lisp.loc.afi", "AFI").vals(&AFI);
    LISP_LOC_LOCATOR = string("lisp.loc.locator", "Locator");
    CAPWAP_CONTROL_HEADER = none("capwap.control.header", "Control Header");
    CAPWAP_CONTROL_HEADER_MESSAGE_TYPE = uint("capwap.control.header.message_type", "Message Type");
    CAPWAP_CONTROL_HEADER_MESSAGE_TYPE_ENTERPRISE_NUMBER = uint("capwap.control.header.message_type.enterprise_number", "Message Type (Enterprise Number)");
    CAPWAP_CONTROL_HEADER_MESSAGE_TYPE_ENTERPRISE_SPECIFIC = uint("capwap.control.header.message_type.enterprise_specific", "Message Type (Enterprise Specific)").vals(&CAPT);
    CAPWAP_MESSAGE_ELEMENT = none("capwap.message_element", "Message Element");
    CAPWAP_ACIP4 = ipv4("capwap.control.message_element.message_element.ac_ipv4_list", "AC IPv4 List");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_NAME = string("capwap.control.message_element.ac_name", "AC Name");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_DISCOVERY_TYPE = uint("capwap.control.message_element.discovery_type", "Discovery Type");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_LOCATION_DATA = string("capwap.control.message_element.location_data", "Location Data");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_MAXIMUM_MESSAGE_LENGTH = uint("capwap.control.message_element.maximum_message_length", "Maximum Message Length");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_RESULT_CODE = uint("capwap.control.message_element.result_code", "Result Code").vals(&[(0, "Success"), (1, "Failure (AC List Message Element MUST Be Present)"), (2, "Success (NAT Detected)"), (4, "Join Failure (Resource Depletion)"), (5, "Join Failure (Unknown Source)"), (6, "Join Failure (Incorrect Data)")]);
    CAPWAP_CONTROL_MESSAGE_ELEMENT_SESSION_ID = bytes("capwap.control.message_element.session_id", "Session ID");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_STATISTICS_TIMER = uint("capwap.control.message_element.statistics_timer", "Statistics Timer (Sec)");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_VENDOR = uint("capwap.control.message_element.wtp_board_data.vendor", "WTP Board Data Vendor");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA = none("capwap.control.message_element.wtp_board_data", "WTP Board Data");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_MODEL_NUMBER = string("capwap.control.message_element.wtp_board_data.wtp_model_number", "WTP Model Number");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_SERIAL_NUMBER = string("capwap.control.message_element.wtp_board_data.wtp_serial_number", "WTP Serial Number");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_BOARD_ID = string("capwap.control.message_element.wtp_board_data.wtp_board_id", "WTP Board ID");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_BOARD_REVISION = string("capwap.control.message_element.wtp_board_data.wtp_board_revision", "WTP Board Revision");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_BASE_MAC_ADDRESS = mac("capwap.control.message_element.wtp_board_data.base_mac_address", "Base Mac Address");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT = none("capwap.control.message_element.wtp_descriptor.encrypt", "Encryption Capabilities");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR = none("capwap.control.message_element.wtp_descriptor", "WTP Descriptor");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_HARDWARE_VERSION = string("capwap.control.message_element.wtp_descriptor.hardware_version", "WTP Hardware Version");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ACTIVE_SOFTWARE_VERSION = string("capwap.control.message_element.wtp_descriptor.active_software_version", "WTP Active Software Version");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_BOOT_VERSION = string("capwap.control.message_element.wtp_descriptor.boot_version", "WTP Boot Version");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_OTHER_SOFTWARE_VERSION = string("capwap.control.message_element.wtp_descriptor.other_software_version", "WTP Other Software Version");
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_FRAME_TUNNEL_MODE = hex("capwap.control.message_element.wtp_frame_tunnel_mode", "WTP Frame Tunnel Mode", 2);
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_MAC_TYPE = uint("capwap.control.message_element.wtp_mac_type", "WTP MAC Type").vals(&[(0, "Local MAC"), (1, "Split MAC"), (2, "Both (Local and Split MAC)")]);
    CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_NAME = string("capwap.control.message_element.wtp_name", "WTP Name");
    CAPWAP_PREAMBLE = none("capwap.preamble", "Preamble");
    CAPWAP_PREAMBLE_RESERVED = uint("capwap.preamble.reserved", "Reserved");
    CAPWAP_HEADER = none("capwap.header", "Header");
    CAPWAP_HEADER_FRAGMENT_ID = uint("capwap.header.fragment.id", "Fragment ID");
    CAPWAP_HEADER_FRAGMENT_OFFSET = uint("capwap.header.fragment.offset", "Fragment Offset");
    CAPWAP_HEADER_FRAGMENT_RESERVED = uint("capwap.header.fragment.reserved", "Reserved");
    CAPWAP_HEADER_MAC_LENGTH = uint("capwap.header.mac.length", "MAC length");
    CAPWAP_HEADER_MAC_EUI48 = mac("capwap.header.mac.eui48", "MAC address");
    CAPWAP_HEADER_WIRELESS_LENGTH = uint("capwap.header.wireless.length", "Wireless length");
    CAPWAP_HEADER_WIRELESS_DATA = bytes("capwap.header.wireless.data", "Wireless data");
}
static MSGS: [(u64, &str); 20] = [(1, "Start_Control_Request"), (2, "Start_Control_Reply"), (3, "Start_Control_Connected"), (4, "Stop_Control_Notification"), (5, "Reserved"), (6, "Hello"), (7, "Outgoing_Call_Request"), (8, "Outgoing_Call_Reply"), (9, "Outgoing_Call_Connected"), (10, "Incoming_Call_Request"), (11, "Incoming_Call_Reply"), (12, "Incoming_Call_Connected"), (13, "Reserved"), (14, "Call_Disconnect_Notification"), (15, "WAN_Error_Notify"), (16, "Set_Link_Info"), (17, "Modem_Status"), (18, "Service_Relay_Request_Msg"), (19, "Service_Relay_Reply_Message"), (20, "Explicit_Acknowledgement")];
static PWT: [(u64, &str); 14] = [(1, "Frame Relay DLCI"), (2, "ATM AAL5 SDU VCC transport"), (3, "ATM Cell transparent Port Mode"), (4, "Ethernet VLAN"), (5, "Ethernet"), (6, "HDLC"), (7, "PPP"), (9, "ATM Cell transport VCC Port Mode"), (10, "ATM Cell transport VPC Port Mode"), (11, "IP Layer2 Transport"), (12, "MPEG-TS Payload Type (MPTPW)"), (13, "Packet Streaming Protocol (PSPPW)"), (17, "SAToP"), (0x15, "TDMoIP")];
static AFI: [(u64, &str); 6] = [(0, "Reserved"), (1, "IPv4"), (2, "IPv6"), (0x4003, "LISP Canonical Address Format (LCAF)"), (0x4005, "48-bit MAC"), (18, "AS Number")];
static CAPT: [(u64, &str); 28] = [(1, "Discovery Request"), (2, "Discovery Response"), (3, "Join Request"), (4, "Join Response"), (5, "Configuration Status Request"), (6, "Configuration Status Response"), (7, "Configuration Update Request"), (8, "Configuration Update Response"), (9, "WTP Event Request"), (10, "WTP Event Response"), (11, "Change State Request"), (12, "Change State Response"), (13, "Echo Request"), (14, "Echo Response"), (15, "Image Data Request"), (16, "Image Data Response"), (17, "Reset Request"), (18, "Reset Response"), (19, "Primary Discovery Request"), (20, "Primary Discovery Response"), (21, "Data Transfer Request"), (22, "Data Transfer Response"), (23, "Clear Configuration Request"), (24, "Clear Configuration Response"), (25, "Station Configuration Request"), (26, "Station Configuration Response"), (3398913, "IEEE 802.11 WLAN Configuration Request"), (3398914, "IEEE 802.11 WLAN Configuration Response")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&VXLAN, vxlan).on(&[On(Udp, 4789), On(Udp, 8472)]).tunnel(),
    Dissector::new(&VXLAN, vxlan_gpe).on(&[On(Udp, 4790)]).tunnel(),
    Dissector::new(&GENEVE, geneve).on(&[On(Udp, 6081)]).tunnel(),
    Dissector::new(&GUE, gue).tunnel(),
    Dissector::new(&NSH, nsh).on(&[On(Eth, 0x894f), On(Ip, 145)]),
    Dissector::new(&ERSPAN, erspan).on(&[On(Eth, 0x88be), On(Eth, 0x22eb)]),
    Dissector::new(&L2TP, l2tp).on(&[On(Udp, 1701)]).heur(is_l2tp).tunnel(),
    Dissector::new(&L2TP, l2tp_ip).on(&[On(Ip, 115)]),
    Dissector::new(&PPTP, pptp).on(&[On(Tcp, 1723)]).heur(is_pptp).frame(pptp_frame),
    Dissector::new(&LISP, lisp).on(&[On(Udp, 4342)]).tunnel(),
    Dissector::new(&LISP_DATA, lisp_data).on(&[On(Udp, 4341)]).tunnel(),
    Dissector::new(&CAPWAP, capwap_ctl).on(&[On(Udp, 5246)]),
    Dissector::new(&CAPWAP_DATA, capwap_data).on(&[On(Udp, 5247)]).tunnel(),
] };

/// Next header numbering shared by VXLAN-GPE and NSH.
fn gpe_next<'a>(cx: &mut Cx<'a>, p: u64, b: Buf<'a>) {
    let e = match p { 1 => 0x0800, 2 => 0x86dd, 3 => 0x6558, 4 => 0x894f, 5 => 0x8847, _ => return cx.data(b) };
    if !b.is_empty() { cx.dispatch(Eth, e, b); }
}
fn vxlan<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&VXLAN, b, 8); info!(cx, "");
    let f = cx.be(&VXLAN_FLAGS, b, 0, 2)?;
    cx.open(); cx.flags(b, 0, 2, &[(&VXLAN_FLAG_G, 0x8000), (&VXLAN_FLAG_I, 0x800), (&VXLAN_FLAG_D, 0x40), (&VXLAN_FLAG_A, 0x8), (&VXLAN_FLAGS_RESERVED, 0x77b7)])?; cx.close();
    cx.be(&VXLAN_GBP, b, 2, 2)?; cx.be(&VXLAN_VNI, b, 4, 3)?; cx.be(&VXLAN_RESERVED8, b, 7, 1)?;
    let _ = f;
    if b.len() > 8 { cx.dispatch(Eth, 0x6558, b.at(8)); }
    Ok(())
}
fn vxlan_gpe<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&VXLAN, b, 8); info!(cx, "");
    cx.be(&VXLAN_FLAGS8, b, 0, 1)?;
    cx.open(); cx.flags(b, 0, 1, &[(&VXLAN_VER, 0x30), (&VXLAN_I_BIT, 0x8), (&VXLAN_P_BIT, 0x4), (&VXLAN_O_BIT, 0x1)])?; cx.bits(&VXLAN_RES8, b, 0, 1, 0xc2)?; cx.close();
    cx.be(&VXLAN_RESERVED_16, b, 1, 2)?; let p = cx.be(&VXLAN_NEXT_PROTO, b, 3, 1)?; cx.be(&VXLAN_VNI, b, 4, 3)?; cx.be(&VXLAN_RESERVED8, b, 7, 1)?;
    if b.len() > 8 { gpe_next(cx, p, b.at(8)); }
    Ok(())
}
fn geneve<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let h = b.u8(0)?;
    let ol = (h & 0x3f) as usize * 4;
    let n = cx.layer(&GENEVE, b, 8 + ol);
    cx.bits(&GENEVE_VERSION, b, 0, 1, 0xc0)?;
    if h >> 6 != 0 { return Ok(()); }
    let i = cx.add(&GENEVE_OPTION_LENGTH, b, 0, 1, Value::U(ol as u64)); append!(cx, i, " bytes");
    cx.be(&GENEVE_FLAGS, b, 1, 1)?;
    cx.open(); cx.flags(b, 1, 1, &[(&GENEVE_FLAGS_OAM, 0x80), (&GENEVE_FLAGS_CRITICAL, 0x40), (&GENEVE_FLAGS_RESERVED, 0x3f)])?; cx.close();
    let p = cx.be(&GENEVE_PROTO_TYPE, b, 2, 2)?; let v = cx.be(&GENEVE_VNI, b, 4, 3)?; cx.be(&GENEVE_RESERVED, b, 7, 1)?;
    append!(cx, n, ", Encapsulated {}, VNI: 0x{v:06x}", ethertype(p).unwrap_or("Unknown"));
    info!(cx, "Encapsulated {}", match ethertype(p) { Some(s) => s.to_string(), None => format!("0x{p:04x} (unknown)") });
    if ol > 0 {
        cx.bytes(&GENEVE_OPTIONS, b, 8, ol)?;
        cx.open();
        let o = b.sub(8, ol); let mut i = 0;
        while i < ol {
            let l = 4 + (o.u8(i + 3)? & 0x1f) as usize * 4;
            cx.add(&GENEVE_OPTION, o, i, l, Value::Y(o.sub(i, l).d)); cx.open();
            let c = cx.be(&GENEVE_OPTION_CLASS, o, i, 2)?; let t = cx.be(&GENEVE_OPTION_TYPE, o, i + 2, 1)?;
            cx.open(); cx.flags(o, i + 2, 1, &[(&GENEVE_OPTION_TYPE_CRITICAL, 0x80)])?; cx.close();
            let fl = o.u8(i + 3)? as u64 & 0xe0; cx.add(&GENEVE_OPTION_FLAGS, o, i + 3, 1, Value::U(fl)); cx.open(); cx.flags(o, i + 3, 1, &[(&GENEVE_OPTION_FLAGS_RESERVED, 0xe0)])?; cx.close();
            cx.add(&GENEVE_OPTION_LENGTH, o, i + 3, 1, Value::U(l as u64));
            if l > 4 && !(c == 0x132 && matches!(t & 0x7f, 1..=3)) && c != 0x14b { cx.bytes(&GENEVE_OPTION_UNKNOWN_DATA, o, i + 4, l - 4)?; }
            cx.close(); i += l;
        }
        cx.close();
    }
    if b.len() > 8 + ol { cx.dispatch(Eth, p as u32, b.at(8 + ol)); }
    Ok(())
}
fn gue<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let h = b.u8(0)?;
    // Variant 1 carries a bare IP packet whose version nibble doubles as the variant.
    if h >> 6 == 1 { cx.layer(&GUE, b, 0); cx.dispatch(Eth, if h >> 4 == 4 { 0x0800 } else { 0x86dd }, b); return Ok(()); }
    let l = 4 + (h & 0x1f) as usize * 4;
    cx.layer(&GUE, b, l); info!(cx, "GUE");
    cx.bits(&GUE_VERSION, b, 0, 1, 0xc0)?; cx.bits(&GUE_CONTROL, b, 0, 1, 0x20)?; cx.bits(&GUE_HLEN, b, 0, 1, 0x1f)?;
    let p = cx.be(&GUE_PROTO, b, 1, 1)?; cx.be(&GUE_FLAGS, b, 2, 2)?;
    if h & 0x20 == 0 && b.len() > l { cx.dispatch(Ip, p as u32, b.at(l)); }
    Ok(())
}
fn nsh<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let w = b.be16(0)?; let hl = (w & 0x3f) as usize * 4;
    cx.layer(&NSH, b, hl); info!(cx, "Network Service Header");
    cx.flags(b, 0, 2, &[(&NSH_VERSION, 0xc000), (&NSH_OBIT, 0x2000), (&NSH_CBIT, 0x1000), (&NSH_TTL, 0xfc0), (&NSH_LENGTH, 0x3f)])?;
    let md = cx.be(&NSH_MDTYPE, b, 2, 1)?; let np = cx.be(&NSH_NEXTPROTO, b, 3, 1)?;
    cx.be(&NSH_SPI, b, 4, 3)?; cx.be(&NSH_SI, b, 7, 1)?;
    if md == 1 { for i in 0..4 { cx.bytes(&NSH_CONTEXTHEADER, b, 8 + i * 4, 4)?; } }
    else if md == 2 {
        let mut o = 8;
        while o + 4 <= hl {
            text!(cx, b, o, 4, "Variable Length Context Header"); cx.open();
            let c = cx.be(&NSH_METADATACLASS, b, o, 2)?; let t = cx.be(&NSH_METADATATYPE, b, o + 2, 1)?; let l = cx.bits(&NSH_METADATALEN, b, o + 3, 1, 0x7f)? as usize;
            if l > 0 && !(c == 0 && matches!(t, 4..=10)) { cx.bytes(&NSH_METADATA, b, o + 4, l)?; }
            cx.close(); o += 4 + (l + 3 & !3);
        }
    }
    if hl >= 8 && b.len() > hl { gpe_next(cx, np, b.at(hl)); }
    Ok(())
}
fn erspan<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v = b.u8(0)? >> 4;
    if !matches!(v, 1 | 2) { cx.layer(&ERSPAN, b, 0); info!(cx, "ERSPAN:"); cx.dispatch(Eth, 0x6558, b); return Ok(()); }
    let n = cx.layer(&ERSPAN, b, if v == 1 { 8 } else { 12 }); info!(cx, "ERSPAN:");
    append!(cx, n, " Type {}", if v == 1 { "II" } else { "III" });
    cx.flags(b, 0, 2, &[(&ERSPAN_VERSION, 0xf000), (&ERSPAN_VLAN, 0xfff)])?; cx.bits(&ERSPAN_COS, b, 2, 2, 0xe000)?;
    let mut o = 8; let mut ft = 0;
    if v == 1 { cx.flags(b, 2, 2, &[(&ERSPAN_ENCAP, 0x1800), (&ERSPAN_TRUNCATED, 0x400), (&ERSPAN_SPANID, 0x3ff)])?; cx.flags(b, 4, 4, &[(&ERSPAN_RESERVED, 0xfff00000), (&ERSPAN_INDEX, 0xfffff)])?; }
    else {
        cx.flags(b, 2, 2, &[(&ERSPAN_BSO, 0x1800), (&ERSPAN_TRUNCATED, 0x400), (&ERSPAN_SPANID, 0x3ff)])?;
        cx.be(&ERSPAN_TIMESTAMP, b, 4, 4)?; cx.be(&ERSPAN_SGT, b, 8, 2)?;
        cx.flags(b, 10, 2, &[(&ERSPAN_P, 0x8000), (&ERSPAN_FT, 0x7c00), (&ERSPAN_HW, 0x3f0), (&ERSPAN_DIRECTION, 0x8), (&ERSPAN_GRA, 0x6), (&ERSPAN_O, 0x1)])?;
        let w = b.be16(10)?; ft = w >> 10 & 31; o = 12;
        if w & 1 == 1 {
            let id = cx.bits(&ERSPAN_PLATID, b, 12, 4, 0xfc00_0000)?;
            match id {
                1 => { cx.flags(b, 12, 4, &[(&ERSPAN_PID1_RSVD1, 0x3fff000), (&ERSPAN_PID1_VSMID, 0xfff)])?; cx.be(&ERSPAN_PID1_PORT_INDEX, b, 16, 4)?; }
                3 => { cx.flags(b, 12, 4, &[(&ERSPAN_PID3_RSVD1, 0x3ffc000), (&ERSPAN_PID3_PORT_INDEX, 0x3fff)])?; cx.be(&ERSPAN_PID3_TIMESTAMP, b, 16, 4)?; }
                4 => { cx.flags(b, 12, 4, &[(&ERSPAN_PID4_RSVD1, 0x3ffc000), (&ERSPAN_PID4_RSVD2, 0x3fff)])?; cx.be(&ERSPAN_PID4_RSVD3, b, 16, 4)?; }
                5 | 6 => { cx.flags(b, 12, 4, &[(&ERSPAN_PID5_SWITCHID, 0x3ff0000), (&ERSPAN_PID5_PORT_INDEX, 0xffff)])?; cx.be(&ERSPAN_PID5_TIMESTAMP, b, 16, 4)?; }
                7 => { cx.flags(b, 12, 4, &[(&ERSPAN_PID7_RSVD1, 0x3f00000), (&ERSPAN_PID7_SOURCE_INDEX, 0xfffff)])?; cx.be(&ERSPAN_PID7_TIMESTAMP, b, 16, 4)?; }
                _ => { cx.flags(b, 12, 8, &[(&ERSPAN_PID_RSVD, 0x3ffffff)])?; }
            }
            o = 20;
        }
    }
    if b.len() <= o { return Ok(()); }
    if ft == 2 { let e = if b.u8(o)? >> 4 == 6 { 0x86dd } else { 0x0800 }; cx.dispatch(Eth, e, b.at(o)); } else { cx.dispatch(Eth, 0x6558, b.at(o)); }
    Ok(())
}

// --- L2TP (RFC 2661, RFC 3931) ---
const SHORT: [&str; 21] = ["Unknown", "SCCRQ", "SCCRP", "SCCCN", "StopCCN", "Reserved", "Hello", "OCRQ", "OCRP", "OCCN", "ICRQ", "ICRP", "ICCN", "Reserved", "CDN", "WEN", "SLI", "MDMST", "SRRQ", "SRRP", "ACK"];
fn is_l2tp(d: &[u8]) -> bool { d.len() >= 6 && matches!(d[1] & 15, 2 | 3) }
fn l2tp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = b.be16(0)?; let (ctl, ver) = (f & 0x8000 != 0, f & 15);
    if ver == 3 && !ctl { cx.layer(&L2TP, b, 8); l2_flags(cx, b, f)?; cx.be(&L2TP_RES, b, 2, 2)?; return l2tp3_data(cx, b, 4); }
    let n = cx.layer(&L2TP, b, b.len());
    l2_flags(cx, b, f)?;
    if ver == 3 { return l2tp3_ctl(cx, b, 2); }
    let mut o = 2; let mut end = b.len();
    if f & 0x4000 != 0 { end = (cx.be(&L2TP_LENGTH, b, 2, 2)? as usize).min(end); o = 4; }
    let t = cx.be(&L2TP_TUNNEL, b, o, 2)?; let s = cx.be(&L2TP_SESSION, b, o + 2, 2)?; o += 4;
    if f & 0x800 != 0 { o = seq(cx, b, o, &[(&L2TP_NS, 2), (&L2TP_NR, 2)])?; }
    if ctl {
        if end <= o { info!(cx, "Control Message - ZLB      (tunnel id={t}, session id={s})"); cx.add(&L2TP_ZERO_LENGTH_BODY_MESSAGE, b, o, 0, Value::None); return Ok(()); }
        let m = if b.be16(o + 4) == Ok(0) { b.be16(o + 6).unwrap_or(0) } else { 0 };
        info!(cx, "Control Message - {} (tunnel id={t}, session id={s})", SHORT.get(m as usize).copied().unwrap_or("Unknown"));
        return avps(cx, b.sub(0, end), o);
    }
    if f & 0x200 != 0 { let p = cx.be(&L2TP_OFFSET, b, o, 2)? as usize; o += 2; if p > 0 { cx.add(&L2TP_OFFSET_PADDING, b, o, p, Value::None); } o += p; }
    cx.set_len(n, o);
    info!(cx, "Data Message            (tunnel id={t}, session id={s})");
    if b.len() > o && !cx.call_named("ppp", b.at(o)) { cx.data(b.at(o)); }
    Ok(())
}
fn ver3_ctl(f: u16) -> bool { f & 0x8000 != 0 || f & 15 != 3 }
fn l2_flags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, f: u16) -> R {
    cx.be(&L2TP_FLAGS, b, 0, 2)?; cx.open();
    cx.bits(&L2TP_TYPE, b, 0, 2, 0x8000)?;
    if ver3_ctl(f) { cx.flags(b, 0, 2, &[(&L2TP_LENGTH_BIT, 0x4000), (&L2TP_SEQ_BIT, 0x800)])?; }
    if f & 15 == 2 { cx.flags(b, 0, 2, &[(&L2TP_OFFSET_BIT, 0x200), (&L2TP_PRIORITY, 0x100)])?; }
    cx.bits(&L2TP_VERSION, b, 0, 2, 15)?; cx.close(); Ok(())
}
fn l2tp3_ctl<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let end = (cx.be(&L2TP_LENGTH, b, o, 2)? as usize + o - 2).min(b.len());
    let c = cx.be(&L2TP_CCID, b, o + 2, 4)?;
    let o = seq(cx, b, o + 6, &[(&L2TP_NS, 2), (&L2TP_NR, 2)])?;
    if end <= o { info!(cx, "Control Message - ZLB      (tunnel id={c}, session id=0)"); cx.add(&L2TP_ZERO_LENGTH_BODY_MESSAGE, b, o, 0, Value::None); return Ok(()); }
    let m = if b.be16(o + 4) == Ok(0) { b.be16(o + 6).unwrap_or(0) } else { 0 };
    info!(cx, "Control Message - {} (tunnel id={c}, session id=0)", SHORT.get(m as usize).copied().unwrap_or("Unknown"));
    avps(cx, b.sub(0, end), o)
}
fn l2tp_ip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.be32(0)? != 0 { cx.layer(&L2TP, b, 4); return l2tp3_data(cx, b, 0); }
    cx.layer(&L2TP, b, b.len());
    cx.be(&L2TP_SID, b, 0, 4)?;
    l2_flags(cx, b.at(4), b.be16(4)?)?;
    l2tp3_ctl(cx, b, 6)
}
fn l2tp3_data<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let s = cx.be(&L2TP_SID, b, o, 4)?;
    info!(cx, "Data Message            (session id={s})");
    // Cookie and sublayer lengths are negotiated out of band; without them the payload stays opaque.
    cx.data(b.at(o + 4)); Ok(())
}
fn avps<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o < b.len() {
        let l = (b.be16(o)? & 0x3ff) as usize;
        let (v, t) = (b.be16(o + 2)?, b.be16(o + 4)?);
        if l < 6 { break; }
        let a = b.sub(o, l); let hid = b.u8(o)? & 0x40 != 0;
        text!(cx, b, o, l, "{} AVP", if v == 0 { name(&L2TP_AVP_TYPE, t as u64) } else { "Vendor-Specific" });
        cx.open(); cx.flags(a, 0, 2, &[(&L2TP_AVP_MANDATORY, 0x8000), (&L2TP_AVP_HIDDEN, 0x4000), (&L2TP_AVP_LENGTH, 0x3ff)])?; cx.be(&L2TP_AVP_VENDOR_ID, a, 2, 2)?;
        if v == 0 { cx.be(&L2TP_AVP_TYPE, a, 4, 2)?; if !hid && l > 6 { let _ = avp(cx, a, t, l); } }
        cx.close(); o += l;
    }
    Ok(())
}
fn avp<'a>(cx: &mut Cx<'a>, a: Buf<'a>, t: u16, l: usize) -> R {
    let r = l - 6;
    match t {
        0 => { seq(cx, a, 6, &[(&L2TP_AVP_MESSAGE_TYPE, 2)])?; }
        1 => { seq(cx, a, 6, &[(&L2TP_RESULT_CODE, 2)])?; if r >= 4 { seq(cx, a, 8, &[(&L2TP_AVP_ERROR_CODE, 2)])?; } if r > 4 { cx.str(&L2TP_AVP_ERROR_MESSAGE, a, 10, r - 4)?; } }
        2 => { seq(cx, a, 6, &[(&L2TP_AVP_PROTOCOL_VERSION, 1), (&L2TP_AVP_PROTOCOL_REVISION, 1)])?; }
        3 => cx.flags(a, 6, 4, &[(&L2TP_AVP_ASYNC_FRAMING_SUPPORTED, 0x2), (&L2TP_AVP_SYNC_FRAMING_SUPPORTED, 0x1)])?,
        4 => cx.flags(a, 6, 4, &[(&L2TP_AVP_ANALOG_ACCESS_SUPPORTED, 0x2), (&L2TP_AVP_DIGITAL_ACCESS_SUPPORTED, 0x1)])?,
        5 => { seq(cx, a, 6, &[(&L2TP_TIE_BREAKER, 8)])?; }
        6 => { seq(cx, a, 6, &[(&L2TP_AVP_FIRMWARE_REVISION, 2)])?; }
        9 => { seq(cx, a, 6, &[(&L2TP_AVP_ASSIGNED_TUNNEL_ID, 2)])?; }
        10 => { seq(cx, a, 6, &[(&L2TP_AVP_RECEIVE_WINDOW_SIZE, 2)])?; }
        12 => { seq(cx, a, 6, &[(&L2TP_AVP_CAUSE_CODE, 2), (&L2TP_AVP_CAUSE_MSG, 1)])?; if r > 3 { cx.str(&L2TP_AVP_ADVISORY_MSG, a, 9, r - 3)?; } }
        14 => { seq(cx, a, 6, &[(&L2TP_AVP_ASSIGNED_SESSION_ID, 2)])?; }
        15 => { seq(cx, a, 6, &[(&L2TP_AVP_CALL_SERIAL_NUMBER, 4)])?; }
        16 => { seq(cx, a, 6, &[(&L2TP_AVP_MINIMUM_BPS, 4)])?; }
        17 => { seq(cx, a, 6, &[(&L2TP_AVP_MAXIMUM_BPS, 4)])?; }
        18 => cx.flags(a, 6, 4, &[(&L2TP_AVP_ANALOG_BEARER_TYPE, 0x2), (&L2TP_AVP_DIGITAL_BEARER_TYPE, 0x1)])?,
        19 => cx.flags(a, 6, 4, &[(&L2TP_AVP_ASYNC_FRAMING_TYPE, 0x2), (&L2TP_AVP_SYNC_FRAMING_TYPE, 0x1)])?,
        24 => { seq(cx, a, 6, &[(&L2TP_AVP_CONNECT_SPEED, 4)])?; }
        25 => { seq(cx, a, 6, &[(&L2TP_AVP_PHYSICAL_CHANNEL, 4)])?; }
        29 => { seq(cx, a, 6, &[(&L2TP_AVP_PROXY_AUTHEN_TYPE, 2)])?; }
        32 => { seq(cx, a, 7, &[(&L2TP_AVP_PROXY_AUTHEN_ID, 1)])?; }
        34 => { seq(cx, a, 8, &[(&L2TP_AVP_CRC_ERRORS, 4), (&L2TP_AVP_FRAMING_ERRORS, 4), (&L2TP_AVP_HARDWARE_OVERRUNS, 4), (&L2TP_AVP_BUFFER_OVERRUNS, 4), (&L2TP_AVP_TIME_OUT_ERRORS, 4), (&L2TP_AVP_ALIGNMENT_ERRORS, 4)])?; }
        35 => { seq(cx, a, 8, &[(&L2TP_AVP_SEND_ACCM, 4), (&L2TP_AVP_RECEIVE_ACCM, 4)])?; }
        38 => { seq(cx, a, 6, &[(&L2TP_AVP_RX_CONNECT_SPEED, 4)])?; }
        60 => { seq(cx, a, 6, &[(&L2TP_AVP_ROUTER_ID, 4)])?; }
        61 => { seq(cx, a, 6, &[(&L2TP_AVP_ASSIGNED_CONTROL_CONN_ID, 4)])?; }
        62 => { let mut i = 6; while i + 2 <= l { i = seq(cx, a, i, &[(&L2TP_AVP_PW_TYPE, 2)])?; } }
        63 => { seq(cx, a, 6, &[(&L2TP_AVP_LOCAL_SESSION_ID, 4)])?; }
        64 => { seq(cx, a, 6, &[(&L2TP_AVP_REMOTE_SESSION_ID, 4)])?; }
        68 => { seq(cx, a, 6, &[(&L2TP_AVP_PSEUDOWIRE_TYPE, 2)])?; }
        69 => { seq(cx, a, 6, &[(&L2TP_AVP_LAYER2_SPECIFIC_SUBLAYER, 2)])?; }
        70 => { seq(cx, a, 6, &[(&L2TP_AVP_DATA_SEQUENCING, 2)])?; }
        71 => cx.flags(a, 6, 2, &[(&L2TP_AVP_CIRCUIT_STATUS, 0x1), (&L2TP_AVP_CIRCUIT_TYPE, 0x2)])?,
        74 => { seq(cx, a, 6, &[(&L2TP_AVP_TX_CONNECT_SPEED_V3, 8)])?; }
        75 => { seq(cx, a, 6, &[(&L2TP_AVP_RX_CONNECT_SPEED_V3, 8)])?; }
        _ => {
            let f = match t { 7 => &L2TP_AVP_HOST_NAME, 8 => &L2TP_AVP_VENDOR_NAME, 11 => &L2TP_AVP_CHAP_CHALLENGE, 13 => &L2TP_AVP_CHAP_CHALLENGE_RESPONSE, 21 => &L2TP_AVP_CALLED_NUMBER, 22 => &L2TP_AVP_CALLING_NUMBER, 23 => &L2TP_AVP_SUB_ADDRESS,
                26 => &L2TP_AVP_INITIAL_RECEIVED_LCP_CONFREQ, 27 => &L2TP_AVP_LAST_SENT_LCP_CONFREQ, 28 => &L2TP_AVP_LAST_RECEIVED_LCP_CONFREQ, 30 => &L2TP_AVP_PROXY_AUTHEN_NAME, 31 => &L2TP_AVP_PROXY_AUTHEN_CHALLENGE, 33 => &L2TP_AVP_PROXY_AUTHEN_RESPONSE,
                36 => &L2TP_AVP_RANDOM_VECTOR, 37 => &L2TP_AVP_PRIVATE_GROUP_ID, 65 => &L2TP_AVP_ASSIGNED_COOKIE, 66 => &L2TP_AVP_REMOTE_END_ID, 72 => &L2TP_AVP_PREFERRED_LANGUAGE, 73 => &L2TP_AVP_NONCE, 59 => { cx.bytes(&L2TP_AVP_MESSAGE_DIGEST, a, 6, r)?; return Ok(()); }, _ => return Ok(()) };
            any(cx, f, a, 6, r, false)?;
        }
    }
    Ok(())
}

// --- PPTP (RFC 2637) ---
fn is_pptp(d: &[u8]) -> bool { d.len() >= 8 && d[4..8] == [0x1a, 0x2b, 0x3c, 0x4d] }
fn pptp_frame(d: &[u8]) -> Frame {
    if d.len() < 8 { return Frame::Need(8); }
    if !is_pptp(d) { return Frame::Reject; }
    let n = u16::from_be_bytes([d[0], d[1]]) as usize;
    if n < 12 { Frame::Reject } else if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }
}
fn pptp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&PPTP, b, b.len());
    let t = b.be16(8)?;
    match PPTP_CONTROL_MESSAGE_TYPE.lookup(t as u64) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown control type ({t})") }
    let mut o = seq(cx, b, 0, &[(&PPTP_LENGTH, 2), (&PPTP_TYPE, 2), (&PPTP_MAGIC_COOKIE, 4), (&PPTP_CONTROL_MESSAGE_TYPE, 2), (&PPTP_RESERVED, 2)])?;
    let ver = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.be16(o)?; let i = cx.add(&PPTP_PROTOCOL_VERSION, b, o, 2, Value::U(v as u64)); label!(cx, i, "Protocol version: {}.{}", v >> 8, v & 255); Ok(()) };
    match t {
        1 | 2 => {
            ver(cx, o)?; o += 2;
            o = if t == 1 { seq(cx, b, o, &[(&PPTP_RESERVED, 2)])? } else { seq(cx, b, o, &[(&PPTP_CONTROL_RESULT, 1), (&PPTP_ERROR, 1)])? };
            seq(cx, b, o, &[(&PPTP_FRAMING_CAPABILITIES, 4), (&PPTP_BEARER_CAPABILITIES, 4), (&PPTP_MAXIMUM_CHANNELS, 2), (&PPTP_FIRMWARE_REVISION, 2), (&PPTP_HOST_NAME, 64), (&PPTP_VENDOR_NAME, 64)])?;
        }
        3 => { seq(cx, b, o, &[(&PPTP_REASON, 1), (&PPTP_RESERVED, 1), (&PPTP_RESERVED, 2)])?; }
        4 => { seq(cx, b, o, &[(&PPTP_STOP_RESULT, 1), (&PPTP_ERROR, 1), (&PPTP_RESERVED, 2)])?; }
        5 => { seq(cx, b, o, &[(&PPTP_IDENTIFIER, 4)])?; }
        6 => { seq(cx, b, o, &[(&PPTP_IDENTIFIER, 4), (&PPTP_ECHO_RESULT, 1), (&PPTP_ERROR, 1), (&PPTP_RESERVED, 2)])?; }
        7 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_CALL_SERIAL_NUMBER, 2), (&PPTP_MINIMUM_BPS, 4), (&PPTP_MAXIMUM_BPS, 4), (&PPTP_BEARER_TYPE, 4), (&PPTP_FRAMING_TYPE, 4), (&PPTP_PACKET_RECEIVE_WINDOW_SIZE, 2), (&PPTP_PACKET_PROCESSING_DELAY, 2), (&PPTP_PHONE_NUMBER_LENGTH, 2), (&PPTP_RESERVED, 2), (&PPTP_PHONE_NUMBER, 64), (&PPTP_SUBADDRESS, 64)])?; }
        8 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_PEER_CALL_ID, 2), (&PPTP_OUT_RESULT, 1), (&PPTP_ERROR, 1), (&PPTP_CAUSE, 2), (&PPTP_CONNECT_SPEED, 4), (&PPTP_PACKET_RECEIVE_WINDOW_SIZE, 2), (&PPTP_PACKET_PROCESSING_DELAY, 2), (&PPTP_PHYSICAL_CHANNEL_ID, 4)])?; }
        9 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_CALL_SERIAL_NUMBER, 2), (&PPTP_BEARER_TYPE, 4), (&PPTP_PHYSICAL_CHANNEL_ID, 4), (&PPTP_DIALED_NUMBER_LENGTH, 2), (&PPTP_DIALING_NUMBER_LENGTH, 2), (&PPTP_DIALED_NUMBER, 64), (&PPTP_DIALING_NUMBER, 64), (&PPTP_SUBADDRESS, 64)])?; }
        10 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_PEER_CALL_ID, 2), (&PPTP_IN_RESULT, 1), (&PPTP_ERROR, 1), (&PPTP_PACKET_RECEIVE_WINDOW_SIZE, 2), (&PPTP_PACKET_PROCESSING_DELAY, 2), (&PPTP_RESERVED, 2)])?; }
        11 => { seq(cx, b, o, &[(&PPTP_PEER_CALL_ID, 2), (&PPTP_RESERVED, 2), (&PPTP_CONNECT_SPEED, 4), (&PPTP_PACKET_RECEIVE_WINDOW_SIZE, 2), (&PPTP_PACKET_PROCESSING_DELAY, 2), (&PPTP_FRAMING_TYPE, 4)])?; }
        12 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_RESERVED, 2)])?; }
        13 => { seq(cx, b, o, &[(&PPTP_CALL_ID, 2), (&PPTP_DISC_RESULT, 1), (&PPTP_ERROR, 1), (&PPTP_CAUSE, 2), (&PPTP_RESERVED, 2), (&PPTP_CALL_STATISTICS, b.len().saturating_sub(20).min(128))])?; }
        14 => { seq(cx, b, o, &[(&PPTP_PEER_CALL_ID, 2), (&PPTP_RESERVED, 2), (&PPTP_CRC_ERRORS, 4), (&PPTP_FRAMING_ERRORS, 4), (&PPTP_HARDWARE_OVERRUNS, 4), (&PPTP_BUFFER_OVERRUNS, 4), (&PPTP_TIMEOUT_ERRORS, 4), (&PPTP_ALIGNMENT_ERRORS, 4)])?; }
        15 => { seq(cx, b, o, &[(&PPTP_PEER_CALL_ID, 2), (&PPTP_RESERVED, 2), (&PPTP_SEND_ACCM, 4), (&PPTP_RECEIVE_ACCM, 4)])?; }
        _ => {}
    }
    Ok(())
}

// --- LISP (RFC 6830, RFC 8060) ---
fn lisp_data<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&LISP_DATA, b, 8); info!(cx, "LISP Encapsulation Header");
    let f = cx.be(&LISP_DATA_FLAGS, b, 0, 1)?;
    cx.open(); cx.flags(b, 0, 1, &[(&LISP_DATA_FLAGS_NONCE, 0x80), (&LISP_DATA_FLAGS_LSB, 0x40), (&LISP_DATA_FLAGS_ENR, 0x20), (&LISP_DATA_FLAGS_MV, 0x10), (&LISP_DATA_FLAGS_IID, 0x8), (&LISP_DATA_FLAGS_RES, 0x7)])?; cx.close();
    if f & 0x90 == 0x10 { cx.be(&LISP_DATA_MAPVER, b, 1, 3)?; cx.open(); cx.flags(b, 1, 3, &[(&LISP_DATA_SRCMAPVER, 0xfff000), (&LISP_DATA_DSTMAPVER, 0xfff)])?; cx.close(); }
    else if f & 0x80 != 0 { cx.be(&LISP_DATA_NONCE, b, 1, 3)?; }
    if f & 8 != 0 { cx.be(&LISP_DATA_IID, b, 4, 3)?; } else if f & 0x40 != 0 { cx.be(&LISP_DATA_LSB, b, 4, 4)?; }
    match b.u8(8).unwrap_or(0) >> 4 { 4 => { cx.dispatch(Eth, 0x0800, b.at(8)); } 6 => { cx.dispatch(Eth, 0x86dd, b.at(8)); } _ => cx.data(b.at(8)) }
    Ok(())
}
/// Address of the given family at `o`; returns its text and the bytes used.
fn lisp_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, afi: u64, f4: Option<&'static Field>, f6: Option<&'static Field>, depth: u8) -> R<(String, usize)> {
    Ok(match afi {
        1 => { let a = b.arr(o)?; if let Some(f) = f4 { any(cx, f, b, o, 4, false)?; } (v4(a).to_string(), 4) }
        2 => { let a = b.arr(o)?; if let Some(f) = f6 { any(cx, f, b, o, 16, false)?; } (v6(a).to_string(), 16) }
        6 | 0x4005 => (mac_str(b.bytes(o, 6)?), 6),
        17 => { let e = b.find(o, 0).ok_or(Short)?; (cx.utf8(&b.d[o..e]).to_string(), e + 1 - o) }
        0x4003 => {
            let l = b.be16(o + 4)? as usize;
            cx.add(&LISP_LCAF, b, o, 6 + l, Value::None); cx.open();
            cx.bytes(&LISP_LCAF_HEADER, b, o, 6)?; cx.open();
            let t = b.u8(o + 2)?;
            seq(cx, b, o, &[(&LISP_LCAF_RES1, 1), (&LISP_LCAF_FLAGS, 1), (&LISP_LCAF_TYPE, 1), (&LISP_LCAF_RES2, 1), (&LISP_LCAF_LENGTH, 2)])?; cx.close();
            let c = b.sub(o + 6, l); let mut s = String::new();
            if depth < 8 { match t {
                2 => { let id = cx.be(&LISP_LCAF_IID, c, 0, 4)?; let a = cx.be(&LISP_LCAF_IID_AFI, c, 4, 2)?; let r = lisp_addr(cx, c, 6, a, Some(&LISP_LCAF_IID_IPV4), Some(&LISP_LCAF_IID_IPV6), depth + 1)?; s = format!("[{id}] {}", r.0); }
                1 => { let mut i = 0; while i + 2 <= c.len() { cx.add(&LISP_LCAF_AFI_LIST_ITEM, c, i, 2, Value::None); cx.open(); let a = cx.be(&LISP_LCAF_AFI_LIST_AFI, c, i, 2)?; let r = lisp_addr(cx, c, i + 2, a, None, None, depth + 1); cx.close(); i += 2 + r?.1; } }
                _ => {}
            } }
            cx.close(); (s, 6 + l)
        }
        _ => (String::new(), 0),
    })
}
fn lisp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&LISP, b, b.len());
    let t = b.u8(0)? >> 4; let w = b.be24(0)?;
    if t == 8 {
        cx.set_len(n, 4); info!(cx, "Encapsulated Control Message");
        cx.bits(&LISP_TYPE, b, 0, 3, 0xf0_0000)?; cx.flags(b, 0, 4, &[(&LISP_ECM_FLAGS_SEC, 0x8000000), (&LISP_ECM_FLAGS_DDT, 0x4000000), (&LISP_ECM_RES, 0x3ffffff)])?;
        match b.u8(4).unwrap_or(0) >> 4 { 4 => { cx.dispatch(Eth, 0x0800, b.at(4)); } 6 => { cx.dispatch(Eth, 0x86dd, b.at(4)); } _ => cx.data(b.at(4)) }
        return Ok(());
    }
    cx.bits(&LISP_TYPE, b, 0, 3, 0xf0_0000)?;
    info!(cx, "{}", name(&LISP_TYPE, t as u64));
    let recs = b.u8(3)? as usize;
    match t {
        1 => {
            cx.bits(&LISP_MREQ_FLAGS, b, 0, 3, 0xfc000)?; cx.open(); cx.flags(b, 0, 3, &[(&LISP_MREQ_FLAGS_AUTH, 0x80000), (&LISP_MREQ_FLAGS_MRP, 0x40000), (&LISP_MREQ_FLAGS_PROBE, 0x20000), (&LISP_MREQ_FLAGS_SMR, 0x10000), (&LISP_MREQ_FLAGS_PITR, 0x8000), (&LISP_MREQ_FLAGS_SMRI, 0x4000)])?; cx.close();
            cx.flags(b, 0, 3, &[(&LISP_MREQ_RES, 0x3fe0), (&LISP_IRC, 0x1f)])?; let irc = (w & 31) as usize + 1;
            if w & 0x8000 != 0 { info_add!(cx, " by P-ITR"); } if w & 0x10000 != 0 { info_add!(cx, " (SMR)"); } if w & 0x20000 != 0 { info_add!(cx, " (RLOC-probe)"); } if w & 0x4000 != 0 { info_add!(cx, " (SMR-invoked)"); }
            let mut o = seq(cx, b, 3, &[(&LISP_RECORDS, 1), (&LISP_NONCE, 8)])?;
            let a = cx.be(&LISP_MREQ_SRCEID_AFI, b, o, 2)?; o += 2;
            o += lisp_addr(cx, b, o, a, Some(&LISP_MREQ_SRCEID_IPV4), Some(&LISP_MREQ_SRCEID_IPV6), 0)?.1;
            for i in 0..irc {
                let n = cx.add(&LISP_MREQ_ITR_RLOC, b, o, 2, Value::None); cx.open();
                let a = cx.be(&LISP_MREQ_ITR_RLOC_AFI, b, o, 2)?; let r = lisp_addr(cx, b, o + 2, a, Some(&LISP_MREQ_ITR_RLOC_IPV4), Some(&LISP_MREQ_ITR_RLOC_IPV6), 0)?;
                append!(cx, n, " {}: {}", i + 1, r.0); cx.close(); o += 2 + r.1;
            }
            for i in 0..recs {
                let n = cx.add(&LISP_MREQ_RECORD, b, o, 4, Value::None); cx.open();
                let m = b.u8(o + 1)?; let a = b.be16(o + 2)? as u64; o = seq(cx, b, o, &[(&LISP_MREQ_RECORD_RES, 1), (&LISP_MREQ_RECORD_PREFIX_LENGTH, 1), (&LISP_MREQ_RECORD_PREFIX_AFI, 2)])?;
                let r = lisp_addr(cx, b, o, a, Some(&LISP_MREQ_RECORD_PREFIX_IPV4), Some(&LISP_MREQ_RECORD_PREFIX_IPV6), 0)?;
                append!(cx, n, " {}: {}/{m}", i + 1, r.0); if recs == 1 { info_add!(cx, " for {}/{m}", r.0); } cx.close(); o += r.1;
            }
        }
        2 | 3 | 4 | 5 | 6 => {
            let mut o = match t {
                2 => { cx.flags(b, 0, 3, &[(&LISP_MREP_FLAGS_PROBE, 0x80000), (&LISP_MREP_FLAGS_ENLR, 0x40000), (&LISP_MREP_FLAGS_SEC, 0x20000), (&LISP_MREP_RES, 0x1ffff)])?; if w & 0x80000 != 0 { info_add!(cx, " (RLOC-probe reply)"); } seq(cx, b, 3, &[(&LISP_RECORDS, 1), (&LISP_NONCE, 8)])? }
                6 => seq(cx, b, 3, &[(&LISP_RECORDS, 1), (&LISP_NONCE, 8)])?,
                _ => {
                    if t == 3 { cx.flags(b, 0, 3, &[(&LISP_MREG_FLAGS_PMR, 0x80000), (&LISP_MREG_FLAGS_SEC, 0x40000), (&LISP_MREG_FLAGS_XTRID, 0x20000), (&LISP_MREG_FLAGS_RTR, 0x10000), (&LISP_MREG_RES, 0xfffe), (&LISP_MREG_FLAGS_WMN, 0x1)])?; if w & 0x10000 != 0 { info_add!(cx, " (RTR)"); } }
                    else { cx.flags(b, 0, 3, &[(&LISP_MNOT_FLAGS_XTRID, 0x80000), (&LISP_MNOT_FLAGS_RTR, 0x40000), (&LISP_MNOT_RES, 0x3ffff)])?; if w & 0x40000 != 0 { info_add!(cx, " (RTR)"); } }
                    let al = b.be16(14)? as usize; seq(cx, b, 3, &[(&LISP_RECORDS, 1), (&LISP_NONCE, 8), (&LISP_KEYID, 2), (&LISP_AUTHLEN, 2), (&LISP_AUTH, al)])?
                }
            };
            for i in 0..recs { o = lisp_map(cx, b, o, i, t)?; }
            let x = if t == 3 { w & 0x20000 } else { w & 0x80000 };
            if matches!(t, 3 | 4) && x != 0 { seq(cx, b, o, &[(&LISP_XTRID, 16), (&LISP_SITEID, 8)])?; }
        }
        7 => {
            cx.flags(b, 0, 3, &[(&LISP_INFO_R, 0x80000)])?; cx.bits(&LISP_INFO_RES1, b, 0, 4, 0x7ff_ffff)?;
            if w & 0x80000 != 0 { info_add!(cx, "-Reply"); } else { info_add!(cx, "-Request"); }
            let al = b.be16(14)? as usize;
            let o = seq(cx, b, 4, &[(&LISP_NONCE, 8), (&LISP_KEYID, 2), (&LISP_AUTHLEN, 2), (&LISP_AUTH, al), (&LISP_INFO_TTL, 4), (&LISP_INFO_RES2, 1), (&LISP_INFO_PREFIX_MASKLEN, 1)])?;
            let a = cx.be(&LISP_INFO_PREFIX_AFI, b, o, 2)?; lisp_addr(cx, b, o + 2, a, Some(&LISP_INFO_PREFIX_IPV4), Some(&LISP_INFO_PREFIX_IPV6), 0)?;
        }
        _ => {}
    }
    Ok(())
}
fn lisp_map<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, i: usize, t: u8) -> R<usize> {
    let n = cx.add(&LISP_MAPPING, b, o, 12, Value::None); cx.open();
    let (lc, ml, w) = (b.u8(o + 4)? as usize, b.u8(o + 5)?, b.be16(o + 6)?);
    seq(cx, b, o, &[(&LISP_MAPPING_TTL, 4), (&LISP_MAPPING_LOCCNT, 1), (&LISP_MAPPING_EID_MASKLEN, 1)])?;
    cx.flags(b, o + 6, 2, &[(&LISP_MAPPING_ACT, 0xe000), (&LISP_MAPPING_AUTH, 0x1000)])?; let _ = w;
    if t == 6 { cx.flags(b, o + 6, 2, &[(&LISP_REFERRAL_INCOMPLETE, 0x800)])?; cx.flags(b, o + 8, 2, &[(&LISP_REFERRAL_SIGCNT, 0xf000)])?; } else { cx.flags(b, o + 6, 2, &[(&LISP_MAPPING_RES1, 0x7ff)])?; cx.flags(b, o + 8, 2, &[(&LISP_MAPPING_RES2, 0xf000)])?; }
    cx.bits(&LISP_MAPPING_VER, b, o + 8, 2, 0xfff)?;
    let a = cx.be(&LISP_MAPPING_EID_AFI, b, o + 10, 2)?;
    let r = lisp_addr(cx, b, o + 12, a, Some(&LISP_MAPPING_EID_IPV4), Some(&LISP_MAPPING_EID_IPV6), 0)?;
    append!(cx, n, " {}, EID Prefix: {}/{ml}", i + 1, r.0); if b.u8(3)? == 1 { info_add!(cx, " for {}/{ml}", r.0); }
    let mut o = o + 12 + r.1;
    for k in 0..lc {
        let n = cx.add(&LISP_LOC, b, o, 8, Value::None); cx.open();
        seq(cx, b, o, &[(&LISP_LOC_PRIORITY, 1), (&LISP_LOC_WEIGHT, 1), (&LISP_LOC_MULTICAST_PRIORITY, 1), (&LISP_LOC_MULTICAST_WEIGHT, 1), (&LISP_LOC_FLAGS, 2)])?;
        cx.open(); cx.flags(b, o + 4, 2, &[(&LISP_LOC_FLAGS_RES, 0xfff8), (&LISP_LOC_FLAGS_LOCAL, 0x4), (&LISP_LOC_FLAGS_PROBE, 0x2), (&LISP_LOC_FLAGS_REACH, 0x1)])?; cx.close();
        let a = cx.be(&LISP_LOC_AFI, b, o + 6, 2)?; let r = lisp_addr(cx, b, o + 8, a, None, None, 0)?;
        if matches!(a, 1 | 2) { cx.add_str(&LISP_LOC_LOCATOR, b, o + 8, r.1, &r.0); }
        append!(cx, n, " {}, RLOC: {}", k + 1, r.0); cx.close(); o += 8 + r.1;
    }
    cx.close(); Ok(o)
}

// --- CAPWAP (RFC 5415) ---
fn capwap_ctl<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let Some((o, _)) = capwap_hdr(cx, &CAPWAP, b)? else { return Ok(()) };
    cx.add(&CAPWAP_CONTROL_HEADER, b, o, 8, Value::None); cx.open();
    let t = cx.be(&CAPWAP_CONTROL_HEADER_MESSAGE_TYPE, b, o, 4)?; cx.open();
    cx.be(&CAPWAP_CONTROL_HEADER_MESSAGE_TYPE_ENTERPRISE_NUMBER, b, o, 3)?;
    let i = cx.add(&CAPWAP_CONTROL_HEADER_MESSAGE_TYPE_ENTERPRISE_SPECIFIC, b, o + 3, 1, Value::U(if t > 255 { t } else { t & 0xff })); let _ = i; cx.close();
    match CAPWAP_CONTROL_HEADER_MESSAGE_TYPE_ENTERPRISE_SPECIFIC.lookup(t) { Some(s) => info!(cx, "CAPWAP-Control - {s}"), None => info!(cx, "CAPWAP-Control - Unknown Message Type (0x{t:02x})") }
    let l = b.be16(o + 5)? as usize;
    seq(cx, b, o + 4, &[(&CAPWAP_CONTROL_HEADER_SEQUENCE_NUMBER, 1), (&CAPWAP_CONTROL_HEADER_MESSAGE_ELEMENT_LENGTH, 2), (&CAPWAP_CONTROL_HEADER_FLAGS, 1)])?; cx.close();
    // The length counts from the end of the sequence number field.
    let end = (o + 5 + l).min(b.len()); let mut p = o + 8;
    cx.add(&CAPWAP_MESSAGE_ELEMENT, b, p, end.saturating_sub(p), Value::None); cx.open();
    while p + 4 <= end {
        let (t, l) = (b.be16(p)?, b.be16(p + 2)? as usize); let e = b.sub(p + 4, l);
        text!(cx, b, p, 4 + l, "Type: (t={t},l={l}) {}", name(&CAPWAP_MESSAGE_ELEMENT_TYPE, t as u64)); cx.open();
        seq(cx, b, p, &[(&CAPWAP_MESSAGE_ELEMENT_TYPE, 2), (&CAPWAP_MESSAGE_ELEMENT_LENGTH, 2), (&CAPWAP_MESSAGE_ELEMENT_VALUE, l)])?;
        cx.open(); let r = capwap_el(cx, e, t, l); cx.close(); r?;
        cx.close(); p += 4 + l;
    }
    Ok(())
}
fn capwap_el<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u16, l: usize) -> R {
    match t {
        1 => { seq(cx, e, 0, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_STATIONS, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_LIMIT, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_ACTIVE_WTP, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_MAX_WTP, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_SECURITY, 1), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_RMAC_FIELD, 1), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_RESERVED, 1), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_DESCRIPTOR_DTLS_POLICY, 1)])?; }
        2 => { let mut i = 0; while i + 4 <= l { cx.ip4(&CAPWAP_ACIP4, e, i)?; i += 4; } }
        4 => { cx.str(&CAPWAP_CONTROL_MESSAGE_ELEMENT_AC_NAME, e, 0, l)?; }
        10 => { seq(cx, e, 0, &[(&CAPWAP_CTLIP4, 4), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_CAPWAP_CONTROL_WTP_COUNT, 2)])?; }
        20 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_DISCOVERY_TYPE, e, 0, 1)?; }
        28 => { cx.str(&CAPWAP_CONTROL_MESSAGE_ELEMENT_LOCATION_DATA, e, 0, l)?; }
        29 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_MAXIMUM_MESSAGE_LENGTH, e, 0, 2)?; }
        33 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_RESULT_CODE, e, 0, 4)?; }
        35 => { cx.bytes(&CAPWAP_CONTROL_MESSAGE_ELEMENT_SESSION_ID, e, 0, l)?; }
        36 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_STATISTICS_TIMER, e, 0, 2)?; }
        37 => { seq(cx, e, 0, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_IDENTIFIER, 4), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_ELEMENT_ID, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_VSP_VENDOR_DATA, l.saturating_sub(6))])?; }
        38 => {
            cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_VENDOR, e, 0, 4)?; let mut i = 4;
            while i + 4 <= l {
                let (t, n) = (e.be16(i)?, e.be16(i + 2)? as usize);
                cx.add(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA, e, i, 4 + n, Value::None); cx.open();
                i = seq(cx, e, i, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_TYPE, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_LENGTH, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_VALUE, n)])?;
                let f = match t { 0 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_MODEL_NUMBER, 1 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_SERIAL_NUMBER, 2 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_BOARD_ID, 3 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_WTP_BOARD_REVISION, _ => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_BOARD_DATA_BASE_MAC_ADDRESS };
                if t < 4 || (t == 4 && n == 6) { any(cx, f, e, i - n, n, false)?; } cx.close();
            }
        }
        39 => {
            let k = e.u8(2)? as usize;
            let mut i = seq(cx, e, 0, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_MAX_RADIOS, 1), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_RADIO_IN_USE, 1), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_NUMBER_ENCRYPT, 1)])?;
            for _ in 0..k { cx.add(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT, e, i, 3, Value::None); cx.open(); cx.flags(e, i, 1, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_RESERVED, 0xe0), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_WBID, 0x1f)])?; i = seq(cx, e, i + 1, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ENCRYPT_CAPABILITIES, 2)])?; cx.close(); }
            while i + 8 <= l {
                let (t, n) = (e.be16(i + 4)?, e.be16(i + 6)? as usize);
                cx.add(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR, e, i, 8 + n, Value::None); cx.open();
                i = seq(cx, e, i, &[(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_VENDOR, 4), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_TYPE, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_LENGTH, 2), (&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_VALUE, n)])?;
                let f = match t { 0 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_HARDWARE_VERSION, 1 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_ACTIVE_SOFTWARE_VERSION, 2 => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_BOOT_VERSION, _ => &CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_DESCRIPTOR_OTHER_SOFTWARE_VERSION };
                if t < 4 { cx.str(f, e, i - n, n)?; } cx.close();
            }
        }
        41 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_FRAME_TUNNEL_MODE, e, 0, 1)?; }
        44 => { cx.be(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_MAC_TYPE, e, 0, 1)?; }
        45 => { cx.str(&CAPWAP_CONTROL_MESSAGE_ELEMENT_WTP_NAME, e, 0, l)?; }
        _ => {}
    }
    Ok(())
}
/// Preamble and transport header. Returns the payload offset and header word, or None when nothing readable follows.
fn capwap_hdr<'a>(cx: &mut Cx<'a>, p: &'static Field, b: Buf<'a>) -> R<Option<(usize, u32)>> {
    let n = cx.layer(p, b, b.len());
    cx.add(&CAPWAP_PREAMBLE, b, 0, 1, Value::None); cx.open(); cx.flags(b, 0, 1, &[(&CAPWAP_PREAMBLE_VERSION, 0xf0), (&CAPWAP_PREAMBLE_TYPE, 0xf)])?; cx.close();
    if b.u8(0)? & 15 == 1 { cx.bytes(&CAPWAP_PREAMBLE_RESERVED, b, 1, 3)?; cx.set_len(n, 4); if !cx.call_named("dtls", b.at(4)) { cx.data(b.at(4)); } return Ok(None); }
    let w = b.be24(1)?; let hl = (w >> 19) as usize * 4;
    cx.add(&CAPWAP_HEADER, b, 1, 7, Value::None); cx.open();
    cx.flags(b, 1, 3, &[(&CAPWAP_HEADER_LENGTH, 0xf80000), (&CAPWAP_HEADER_RID, 0x7c000), (&CAPWAP_HEADER_WBID, 0x3e00), (&CAPWAP_HEADER_FLAGS, 0x1ff)])?;
    cx.open(); cx.flags(b, 1, 3, &[(&CAPWAP_HEADER_FLAGS_T, 0x100), (&CAPWAP_HEADER_FLAGS_F, 0x80), (&CAPWAP_HEADER_FLAGS_L, 0x40), (&CAPWAP_HEADER_FLAGS_W, 0x20), (&CAPWAP_HEADER_FLAGS_M, 0x10), (&CAPWAP_HEADER_FLAGS_K, 0x8), (&CAPWAP_HEADER_FLAGS_R, 0x7)])?; cx.close();
    cx.be(&CAPWAP_HEADER_FRAGMENT_ID, b, 4, 2)?; cx.bits(&CAPWAP_HEADER_FRAGMENT_OFFSET, b, 6, 2, 0xfff8)?; cx.bits(&CAPWAP_HEADER_FRAGMENT_RESERVED, b, 6, 2, 7)?;
    let mut o = 8;
    if w & 0x10 != 0 { let l = cx.be(&CAPWAP_HEADER_MAC_LENGTH, b, o, 1)? as usize; if l == 6 { cx.mac(&CAPWAP_HEADER_MAC_EUI48, b, o + 1)?; } o = o + 1 + l + 3 & !3; }
    if w & 0x20 != 0 { let l = cx.be(&CAPWAP_HEADER_WIRELESS_LENGTH, b, o, 1)? as usize; cx.bytes(&CAPWAP_HEADER_WIRELESS_DATA, b, o + 1, l)?; }
    cx.close();
    if hl < 8 || w & 0x80 != 0 { info!(cx, "{} (Fragment ID: {}, Fragment Offset: {})", if std::ptr::eq(p, &CAPWAP) { "CAPWAP-Control" } else { "CAPWAP-Data" }, b.be16(4)?, b.be16(6)? >> 3); cx.data(b.at(hl.max(8))); return Ok(None); }
    Ok(Some((hl, w)))
}
fn capwap_data<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, "CAPWAP-Data");
    let Some((o, w)) = capwap_hdr(cx, &CAPWAP_DATA, b)? else { return Ok(()) };
    if w & 8 != 0 {
        info_add!(cx, " Keep-Alive{}", if cx.dir == 1 { "" } else { "" }); cx.data(b.at(o));
    } else if w & 0x100 == 0 { cx.dispatch(Eth, 0x6558, b.at(o)); }
    else if !cx.call_named("wlan", b.at(o)) { cx.data(b.at(o)); }
    Ok(())
}
