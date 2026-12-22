//! Ethernet control and shim protocols: CFM, UDLD, VTP, DTP, MACsec, TRILL, FCoE, Wake-on-LAN; plus DCCP headers.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    CFM_MD_LEVEL = uint("cfm.md_level", "CFM MD Level");
    CFM_VERSION = uint("cfm.version", "CFM Version");
    CFM_CCM_FLAGS_RDI = uint("cfm.ccm.flags.rdi", "RDI");
    CFM_CCM_FLAGS_TRAFFIC = uint("cfm.ccm.flags.traffic", "Traffic");
    CFM_CCM_FLAGS_RESERVED = uint("cfm.ccm.flags.reserved", "Reserved");
    CFM_CCM_FLAGS_INTERVAL = uint("cfm.ccm.flags.interval", "Interval Field").vals(&[(0, "invalid"), (1, "Trans Int 3.33ms, max Lifetime 11.66ms, min Lifetime 10.83ms"), (2, "Trans Int 10ms, max Lifetime 35ms, min Lifetime 32.5ms"), (3, "Trans Int 100ms, max Lifetime 350ms, min Lifetime 325ms"), (4, "Trans Int 1s, max Lifetime 3.5s, min Lifetime 3.25s"), (5, "Trans Int 10s, max Lifetime 35s, min Lifetime 32.5s"), (6, "Trans Int 1min, max Lifetime 3.5min, min Lifetime 3.25min"), (7, "Trans Int 10min, max Lifetime 35min, min Lifetime 32.5min")]);
    CFM_LTR_FLAGS_USEFDBONLY = uint("cfm.ltr.flags.usefdbonly", "UseFDBonly");
    CFM_LTR_FLAGS_FWDYES = uint("cfm.ltr.flags.fwdyes", "FwdYes");
    CFM_LTR_FLAGS_TERMINALMEP = uint("cfm.ltr.flags.terminalmep", "TerminalMEP");
    CFM_LTR_FLAGS_RESERVED = uint("cfm.ltr.flags.reserved", "Reserved");
    CFM_LTM_FLAGS_USEFDBONLY = uint("cfm.ltm.flags.usefdbonly", "UseFDBonly");
    CFM_LTM_FLAGS_RESERVED = uint("cfm.ltm.flags.reserved", "Reserved");
    CFM_AIS_FLAGS_RESERVED = uint("cfm.ais.flags.Reserved", "Reserved");
    CFM_AIS_FLAGS_PERIOD = uint("cfm.ais.flags.Period", "Period");
    CFM_LCK_FLAGS_RESERVED = uint("cfm.lck.flags.Reserved", "Reserved");
    CFM_LCK_FLAGS_PERIOD = uint("cfm.lck.flags.Period", "Period");
    CFM_CSF_FLAGS_RESERVED = hex("cfm.csf.flags.Reserved", "Reserved", 2);
    CFM_CSF_FLAGS_TYPE = uint("cfm.csf.flags.Type", "Type");
    CFM_CSF_FLAGS_PERIOD = uint("cfm.csf.flags.Period", "Type");
    CFM_LMM_LMR_FLAGS_RESERVED = hex("cfm.lmm.lmr.flags.Reserved", "Reserved", 2);
    CFM_LMM_LMR_FLAGS_TYPE = boolean("cfm.lmm.lmr.flags.Type", "Type");
    CFM_ODM_DMM_DMR_FLAGS_RESERVED = hex("cfm.odm.dmm.dmr.flags.Reserved", "Reserved", 2);
    CFM_ODM_DMM_DMR_FLAGS_TYPE = boolean("cfm.odm.dmm.dmr.flags.Type", "Type");
    CFM_MEP_ID = uint("cfm.mep_id", "Maintenance Association Endpoint Identifier");
    CFM_APS_REQ_ST = uint("cfm.aps.req_st", "Request/State");
    CFM_APS_PROTEC_TYPE_A = boolean("cfm.aps.protec.type_A", "Protection type A");
    CFM_APS_PROTEC_TYPE_B = boolean("cfm.aps.protec.type_B", "Protection type B");
    CFM_APS_PROTEC_TYPE_D = boolean("cfm.aps.protec.type_D", "Protection type D");
    CFM_APS_PROTEC_TYPE_R = boolean("cfm.aps.protec.type_R", "Protection type R");
    CFM_APS_BRIDGE_TYPE = hex("cfm.aps.bridge_type", "Bridge type", 2);
    CFM_OSL_SRC_MEP_ID = uint("cfm.osl.src_mep_id", "Source MEP ID");
    CFM_SLM_SLR_SRC_MEP_ID = uint("cfm.slm.slr.src_mep_id", "Source MEP ID");
    CFM_SLR_RSP_MEP_ID = uint("cfm.slr.rsp_mep_id", "Responder MEP ID");
    CFM_MAID_MA_NAME_PVID = uint("cfm.maid.ma_name.pvid", "Short MA Name PVID");
    UDLD_VERSION = uint("udld.version", "Version");
    UDLD_OPCODE = uint("udld.opcode", "Opcode").vals(&[(0, "Reserved"), (1, "Probe"), (2, "Echo"), (3, "Flush")]);
    UDLD_FLAGS_RT = hex("udld.flags.rt", "Recommended timeout", 2);
    UDLD_FLAGS_RSY = hex("udld.flags.rsy", "ReSynch", 2);
    VTP_VLAN_INFO_STATUS_VLAN_SUSP = boolean("vtp.vlan_info.status.vlan_susp", "VLAN suspended");
    DTP_TOS = hex("dtp.tos", "Trunk Operating Status", 2).vals(&[(0, "Access"), (1, "Trunk")]);
    DTP_TAS = hex("dtp.tas", "Trunk Administrative Status", 2).vals(&[(1, "On"), (2, "Off"), (3, "Desirable"), (4, "Auto")]);
    DTP_TOT = hex("dtp.tot", "Trunk Operating Type", 2).vals(&[(0, "Negotiated"), (1, "Native"), (2, "ISL"), (5, "802.1Q")]);
    DTP_TAT = hex("dtp.tat", "Trunk Administrative Type", 2).vals(&[(0, "Negotiated"), (1, "Native"), (2, "ISL"), (5, "802.1Q")]);
    MACSEC_TCI_V = hex("macsec.TCI.V", "VER", 2);
    MACSEC_TCI_ES = boolean("macsec.TCI.ES", "ES").flag("Set", "Not set");
    MACSEC_TCI_SC = boolean("macsec.TCI.SC", "SC").flag("Set", "Not set");
    MACSEC_TCI_SCB = boolean("macsec.TCI.SCB", "SCB").flag("Set", "Not set");
    MACSEC_TCI_E = boolean("macsec.TCI.E", "E").flag("Set", "Not set");
    MACSEC_TCI_C = boolean("macsec.TCI.C", "C").flag("Set", "Not set");
    MACSEC_AN = hex("macsec.AN", "AN", 2);
    TRILL_VERSION = uint("trill.version", "Version").disp(Disp::DecHex(4)).vals(&[(0, "RFC6325 Version")]);
    TRILL_RESERVED = uint("trill.reserved", "Reserved").disp(Disp::DecHex(4)).vals(&[(0, "Legal Value")]);
    TRILL_MULTI_DST = boolean("trill.multi_dst", "Multi Destination").flag("Multi-Destination TRILL Frame", "Known Unicast TRILL Frame");
    TRILL_OP_LEN = uint("trill.op_len", "Option Length").disp(Disp::DecHex(4));
    TRILL_HOP_CNT = uint("trill.hop_cnt", "Hop Count").disp(Disp::DecHex(4));
    FCOE_VER = uint("fcoe.ver", "Version");
    DCCP_CCVAL = uint("dccp.ccval", "CCVal");
    DCCP_CSCOV = uint("dccp.cscov", "Checksum Coverage");
    DCCP_RES1 = hex("dccp.res1", "Reserved", 2);
    DCCP_TYPE = uint("dccp.type", "Type").vals(&[(0, "Request"), (1, "Response"), (2, "Data"), (3, "Ack"), (4, "DataAck"), (5, "CloseReq"), (6, "Close"), (7, "Reset"), (8, "Sync"), (9, "SyncAck"), (10, "Listen")]);
    DCCP_X = boolean("dccp.x", "Extended Sequence Numbers");
    DCCP_RES2 = hex("dccp.res2", "Reserved", 2);
    CFM_OPCODE = uint("cfm.opcode", "CFM OpCode").vals(&[(1, "Continuity Check Message (CCM)"), (2, "Loopback Reply (LBR)"), (3, "Loopback Message (LBM)"), (4, "Linktrace Reply (LTR)"), (5, "Linktrace Message (LTM)"), (6, "Reflected Frame Message (RFM)"), (7, "Send Frame Message (SFM)"), (32, "Generic Notification Message (GNM)"), (33, "Alarm Indication Signal (AIS)"), (35, "Lock Signal (LCK)"), (37, "Test Signal (TST)"), (39, "Automatic Protection Switching (APS)"), (40, "Ring-Automatic Protection Switching (R-APS)"), (41, "Maintenance Communication Channel (MCC)"), (42, "Loss Measurement Reply (LMR)"), (43, "Loss Measurement Message (LMM)"), (45, "One Way Delay Measurement (1DM)"), (46, "Delay Measurement Reply (DMR)"), (47, "Delay Measurement Message (DMM)"), (48, "Experimental OAM Reply (EXR)"), (49, "Experimental OAM Message (EXM)"), (50, "Vendor Specific Reply (VSR)"), (51, "Vendor Specific Message (VSM)"), (52, "Client Signal Fail (CSF)"), (53, "One Way Synthetic Loss Measurement (1SL)"), (54, "Synthetic Loss Reply (SLR)"), (55, "Synthetic Loss Message (SLM)")]);
    CFM_FLAGS = hex("cfm.flags", "Flags", 2);
    CFM_FLAGS_RESERVED = hex("cfm.flags.reserved", "Reserved", 2);
    CFM_FIRST_TLV_OFFSET = uint("cfm.first_tlv_offset", "First TLV Offset");
    CFM_CCM_SEQ_NUM = uint("cfm.ccm.seq_num", "Sequence Number");
    CFM_CCM_ITU_TXFCF = uint("cfm.ccm.itu.txfcf", "TxFCf");
    CFM_CCM_ITU_RXFCB = uint("cfm.ccm.itu.rxfcb", "RxFCb");
    CFM_CCM_ITU_TXFCB = uint("cfm.ccm.itu.txfcb", "TxFCb");
    CFM_CCM_ITU_RESERVED = bytes("cfm.ccm.itu.reserved", "Reserved");
    CFM_LBM_LBR_TRANSACTION_ID = uint("cfm.lbm.lbr.transaction_id", "Loopback Transaction Identifier");
    CFM_LTM_LTR_TRANSACTION_ID = uint("cfm.ltm.ltr.transaction_id", "Linktrace Transaction Identifier");
    CFM_LTM_LTR_TTL = uint("cfm.ltm.ltr.ttl", "Linktrace TTL");
    CFM_LTR_RELAY_ACTION = uint("cfm.ltr.relay_action", "Linktrace Reply Relay Action").vals(&[(1, "RlyHit"), (2, "RlyFDB"), (3, "RlyMPDB")]);
    CFM_LTM_ORIG_ADDR = mac("cfm.ltm.orig_addr", "Linktrace Message: Original Address");
    CFM_LTM_TARGET_ADDR = mac("cfm.ltm.target_addr", "Linktrace Message:   Target Address");
    CFM_RFM_TRANSACTION_ID = uint("cfm.rfm.transaction_id", "RFM Transaction Identifier");
    CFM_SFM_TRANSACTION_ID = uint("cfm.sfm.transaction_id", "SFM Transaction Identifier");
    CFM_TST_SEQUENCE_NUM = uint("cfm.tst.sequence_num", "Sequence Number");
    CFM_APS_REQ_SIGNAL = hex("cfm.aps.req_signal", "Requested signal", 2);
    CFM_APS_BRIDGED_SIGNAL = hex("cfm.aps.bridged_signal", "Bridged signal", 2);
    CFM_MCC_OUI = uint("cfm.mcc.oui", "OUI");
    CFM_MCC_SUBOPCODE = uint("cfm.mcc.subopcode", "Subopcode");
    CFM_EXR_OUI = uint("cfm.exr.oui", "OUI");
    CFM_EXR_SUBOPCODE = uint("cfm.exr.subopcode", "Subopcode");
    CFM_EXM_OUI = uint("cfm.exm.oui", "OUI");
    CFM_EXM_SUBOPCODE = uint("cfm.exm.subopcode", "Subopcode");
    CFM_VSR_OUI = uint("cfm.vsr.oui", "OUI");
    CFM_VSR_SUBOPCODE = uint("cfm.vsr.subopcode", "Subopcode");
    CFM_VSM_OUI = uint("cfm.vsm.oui", "OUI");
    CFM_VSM_SUBOPCODE = uint("cfm.vsm.subopcode", "Subopcode");
    CFM_LMM_LMR_TXFCF = uint("cfm.lmm.lmr.txfcf", "TxFCf");
    CFM_LMM_LMR_RXFCF = uint("cfm.lmm.lmr.rxfcf", "RxFCf");
    CFM_LMM_LMR_TXFCB = uint("cfm.lmm.lmr.txfcb", "TxFCb");
    CFM_OSL_RESERVED = bytes("cfm.osl.reserved", "1SL Reserved");
    CFM_OSL_TEST_ID = bytes("cfm.osl.test_id", "TestID");
    CFM_OSL_TXFCF = uint("cfm.osl.txfcf", "TxFcF");
    CFM_SLM_RESERVED = bytes("cfm.slm.reserved", "SLM Reserved");
    CFM_SLM_SLR_TEST_ID = bytes("cfm.slm.slr.test_id", "TestID");
    CFM_SLM_SLR_TXFCF = uint("cfm.slm.slr.txfcf", "TxFcF");
    CFM_SLR_TXFCB = uint("cfm.slr.txfcb", "TxFcB");
    CFM_TLV_TYPE = uint("cfm.tlv.type", "TLV Type").vals(&[(0, "End TLV"), (1, "Sender ID TLV"), (2, "Port Status TLV"), (3, "Data TLV"), (4, "Interface Status TLV"), (5, "Reply Ingress TLV"), (6, "Reply Egress TLV"), (7, "LTM Egress Identifier TLV"), (8, "LTR Egress Identifier TLV"), (31, "Organizational-Specific TLV"), (32, "Test TLV"), (33, "Target MEP/MIP ID TLV"), (34, "Replying MEP/MIP ID TLV"), (35, "Requesting MEP ID TLV"), (36, "Test ID TLV")]);
    CFM_TLV_LENGTH = uint("cfm.tlv.length", "TLV Length");
    CFM_TLV_SENDER_ID_CHASSIS_ID_LENGTH = uint("cfm.tlv.sender_id.chassis_id.length", "Chassis ID Length");
    CFM_TLV_SENDER_ID_CHASSIS_ID_SUBTYPE = uint("cfm.tlv.sender_id.chassis_id.subtype", "Chassis ID Sub-type").vals(&[(0, "Reserved"), (1, "Chassis component"), (2, "Interface alias"), (3, "Port component"), (4, "MAC address"), (5, "Network address"), (6, "Interface name"), (7, "Locally assigned")]);
    CFM_TLV_SENDER_ID_CHASSIS_ID_MAC_ADDRESS = mac("cfm.tlv.sender_id.chassis_id.mac_address", "MAC address");
    CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_FAMILY = uint("cfm.tlv.sender_id.chassis_id.network_address.family", "Network address family");
    CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_IPV4 = ipv4("cfm.tlv.sender_id.chassis_id.network_address.ipv4", "Network address");
    CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_IPV6 = ipv6("cfm.tlv.sender_id.chassis_id.network_address.ipv6", "Network address");
    CFM_TLV_SENDER_ID_MA_DOMAIN_LENGTH = uint("cfm.tlv.sender_id.ma_domain.length", "Management Address Domain Length");
    CFM_TLV_SENDER_ID_MANAGEMENT_ADDR_LENGTH = uint("cfm.tlv.sender_id.management_addr.length", "Management Address Length");
    CFM_TLV_PORT_STATUS_VALUE = uint("cfm.tlv.port_status.value", "Port Status value").vals(&[(1, "psBlocked"), (2, "psUp")]);
    CFM_TLV_DATA_VALUE = bytes("cfm.tlv.data.value", "Data Value");
    CFM_TLV_INTF_STATUS_VALUE = uint("cfm.tlv.intf_status.value", "Interface Status value").vals(&[(1, "isUp"), (2, "isDown"), (3, "isTesting"), (4, "isUnknown"), (5, "isDormant"), (6, "isNotPresent"), (7, "isLowerLayerDown")]);
    CFM_TLV_REPLY_INGRESS_ACTION = uint("cfm.tlv.reply_ingress.action", "Ingress Action");
    CFM_TLV_REPLY_INGRESS_MAC_ADDRESS = mac("cfm.tlv.reply_ingress.mac_address", "Ingress MAC address");
    CFM_TLV_REPLY_EGRESS_ACTION = uint("cfm.tlv.reply_egress.action", "Egress Action");
    CFM_TLV_REPLY_EGRESS_MAC_ADDRESS = mac("cfm.tlv.reply_egress.mac_address", "Egress MAC address");
    CFM_TLV_LTM_EGRESS_ID_UI = bytes("cfm.tlv.ltm_egress.id.ui", "Egress Identifier - Unique Identifier");
    CFM_TLV_LTM_EGRESS_ID_MAC = mac("cfm.tlv.ltm_egress.id.mac", "Egress Identifier - MAC of LT Initiator/Responder");
    CFM_TLV_LTR_EGRESS_LAST_ID_UI = bytes("cfm.tlv.ltr_egress.last_id.ui", "Last Egress Identifier - Unique Identifier");
    CFM_TLV_LTR_EGRESS_LAST_ID_MAC = mac("cfm.tlv.ltr_egress.last_id.mac", "Last Egress Identifier - MAC address");
    CFM_TLV_LTR_EGRESS_NEXT_ID_UI = bytes("cfm.tlv.ltr_egress.next_id.ui", "Next Egress Identifier - Unique Identifier");
    CFM_TLV_LTR_EGRESS_NEXT_ID_MAC = mac("cfm.tlv.ltr_egress.next_id.mac", "Next Egress Identifier - MAC address");
    CFM_TLV_ORG_SPEC_OUI = uint("cfm.tlv.org_spec.oui", "OUI");
    CFM_TLV_ORG_SPEC_SUBTYPE = bytes("cfm.tlv.org_spec.subtype", "Sub-Type");
    CFM_TLV_ORG_SPEC_VALUE = bytes("cfm.tlv.org_spec.value", "Value");
    CFM_TLV_TST_ID_TEST_ID = bytes("cfm.tlv.tst_id.test_id", "Test ID");
    CFM_TLV_UNKNOWN_DATA = bytes("cfm.tlv.unknown.data", "TLV Data");
    CFM_MAID_MD_NAME_FORMAT = uint("cfm.maid.md_name.format", "MD Name Format").vals(&[(0, "Reserved for IEEE 802.1"), (1, "No Maintenance Domain Name present"), (2, "Domain Name-based string"), (3, "MAC address + 2-octet integer"), (4, "Character String")]);
    CFM_MAID_MD_NAME_LENGTH = uint("cfm.maid.md_name.length", "MD Name Length");
    CFM_MAID_MD_NAME_MAC = mac("cfm.maid.md_name.mac", "MD Name (MAC+ID)");
    CFM_MAID_MD_NAME_MAC_ID = bytes("cfm.maid.md_name.mac.id", "MD Name (MAC+ID)");
    CFM_MAID_MD_NAME_HEX = bytes("cfm.maid.md_name.hex", "MD Name");
    CFM_MAID_MA_NAME_FORMAT = uint("cfm.maid.ma_name.format", "Short MA Name (MEG ID) Format").vals(&[(0, "Reserved for IEEE 802.1"), (1, "Primary VID"), (2, "Character String"), (3, "2-octet integer"), (4, "RFC 2685 VPN ID"), (32, "ICC-based Format"), (33, "ICC and CC based Format")]);
    CFM_MAID_MA_NAME_LENGTH = uint("cfm.maid.ma_name.length", "Short MA Name (MEG ID) Length");
    CFM_MAID_MA_NAME_ID = uint("cfm.maid.ma_name.id", "Short MA Name ID");
    CFM_MAID_MA_NAME_VPNID_OUI = uint("cfm.maid.ma_name.vpnid.oui", "Short MA Name VPN ID OUI");
    CFM_MAID_MA_NAME_VPNID_INDEX = uint("cfm.maid.ma_name.vpnid.index", "Short MA Name VPN ID index");
    CFM_MAID_MA_NAME_HEX = bytes("cfm.maid.ma_name.hex", "Short MA Name");
    UDLD_FLAGS = uint("udld.flags", "Flags");
    UDLD_CHECKSUM = hex("udld.checksum", "Checksum", 4);
    UDLD_TLV_TYPE = hex("udld.tlv.type", "Type", 4).vals(&[(1, "Device ID"), (2, "Port ID"), (3, "Echo"), (4, "Message interval"), (5, "Timeout interval"), (6, "Device name"), (7, "Sequence number")]);
    UDLD_TLV_LEN = uint("udld.tlv.len", "Length");
    VTP_VERSION = hex("vtp.version", "Version", 2);
    VTP_CODE = hex("vtp.code", "Code", 2).vals(&[(1, "Summary Advertisement"), (2, "Subset Advertisement"), (3, "Advertisement Request"), (4, "Join")]);
    VTP_MD_LEN = uint("vtp.md_len", "Management Domain Length");
    VTP_FOLLOWERS = uint("vtp.followers", "Followers");
    VTP_CONF_REV_NUM = uint("vtp.conf_rev_num", "Configuration Revision Number");
    VTP_UPD_ID = ipv4("vtp.upd_id", "Updater Identity");
    VTP_MD5_DIGEST = bytes("vtp.md5_digest", "MD5 Digest");
    VTP_SEQ_NUM = uint("vtp.seq_num", "Sequence Number");
    VTP_VLAN_INFO_LEN = uint("vtp.vlan_info.len", "VLAN Information Length");
    VTP_VLAN_INFO_STATUS = hex("vtp.vlan_info.status", "Status", 2);
    VTP_VLAN_INFO_VLAN_TYPE = hex("vtp.vlan_info.vlan_type", "VLAN Type", 2).vals(&[(1, "Ethernet"), (2, "FDDI"), (3, "TrCRF"), (4, "FDDI-net"), (5, "TrBRF")]);
    VTP_VLAN_INFO_VLAN_NAME_LEN = uint("vtp.vlan_info.vlan_name_len", "VLAN Name Length");
    VTP_VLAN_INFO_ISL_VLAN_ID = hex("vtp.vlan_info.isl_vlan_id", "ISL VLAN ID", 4);
    VTP_VLAN_INFO_MTU_SIZE = uint("vtp.vlan_info.mtu_size", "MTU Size");
    VTP_VLAN_INFO_802_10_INDEX = hex("vtp.vlan_info.802_10_index", "802.10 Index", 8);
    VTP_VLAN_INFO_TLV_TYPE = hex("vtp.vlan_info.tlv_type", "Type", 2).vals(&[(1, "Source-Routing Ring Number"), (2, "Source-Routing Bridge Number"), (3, "Spanning-Tree Protocol Type"), (4, "Parent VLAN"), (5, "Translationally Bridged VLANs"), (6, "Pruning"), (7, "Bridge Type"), (8, "Max ARE Hop Count"), (9, "Max STE Hop Count"), (10, "Backup CRF Mode")]);
    VTP_VLAN_INFO_TLV_LEN = uint("vtp.vlan_info.tlv_len", "Length");
    VTP_RESERVED = bytes("vtp.reserved", "Reserved");
    VTP_START_VALUE = hex("vtp.start_value", "Start Value", 4);
    DTP_VERSION = uint("dtp.version", "Version");
    DTP_TLV_TYPE = hex("dtp.tlv_type", "Type", 4).vals(&[(1, "Domain"), (2, "Trunk Status"), (3, "Trunk Type"), (4, "Sender ID")]);
    DTP_TLV_LEN = uint("dtp.tlv_len", "Length");
    MACSEC_SL = uint("macsec.SL", "Short length");
    MACSEC_PN = uint("macsec.PN", "Packet number");
    MACSEC_SCI_SYSTEM_IDENTIFIER = mac("macsec.SCI.system_identifier", "System Identifier");
    MACSEC_SCI_PORT_IDENTIFIER = uint("macsec.SCI.port_identifier", "Port Identifier");
    MACSEC_ETYPE = hex("macsec.etype", "Ethertype", 4).vals_fn(super::link::ethertype);
    MACSEC_ICV = bytes("macsec.ICV", "ICV");
    TRILL_OPTIONS = bytes("trill.options", "Options");
    FCOE_SOF = hex("fcoe.sof", "SOF", 2).vals(&SOF);
    FCOE_CRC = hex("fcoe.crc", "CRC", 8);
    FCOE_EOF = hex("fcoe.eof", "EOF", 2).vals(&EOF);
    WOL_SYNC = bytes("wol.sync", "Sync stream");
    DCCP_SRCPORT = uint("dccp.srcport", "Source Port");
    DCCP_DSTPORT = uint("dccp.dstport", "Destination Port");
    DCCP_DATA_OFFSET = uint("dccp.data_offset", "Data Offset");
    DCCP_ACK_RES = hex("dccp.ack_res", "Reserved", 4);
    DCCP_SERVICE_CODE = uint("dccp.service_code", "Service Code");
    DCCP_RESET_CODE = uint("dccp.reset_code", "Reset Code").vals(&[(0, "Unspecified"), (1, "Closed"), (2, "Aborted"), (3, "No Connection"), (4, "Packet Error"), (5, "Option Error"), (6, "Mandatory Error"), (7, "Connection Refused"), (8, "Bad Service Code"), (9, "Too Busy"), (10, "Bad Init Cookie"), (11, "Aggression Penalty")]);
    DCCP_DATA1 = uint("dccp.data1", "Data 1");
    DCCP_DATA2 = uint("dccp.data2", "Data 2");
    DCCP_DATA3 = uint("dccp.data3", "Data 3");
    DCCP_OPTION_TYPE = uint("dccp.option_type", "Option Type").vals(&[(0, "Padding"), (1, "Mandatory"), (2, "Slow Receiver"), (32, "Change L"), (33, "Confirm L"), (34, "Change R"), (35, "Confirm R"), (36, "Init Cookie"), (37, "NDP Count"), (38, "Ack Vector [Nonce 0]"), (39, "Ack Vector [Nonce 1]"), (40, "Data Dropped"), (41, "Timestamp"), (42, "Timestamp Echo"), (43, "Elapsed Time"), (44, "Data checksum"), (46, "Multipath"), (192, "CCID3 Loss Event Rate"), (193, "CCID3 Loss Intervals"), (194, "CCID3 Receive Rate")]);
    DCCP_PADDING = bytes("dccp.padding", "Padding");
    DCCP_MANDATORY = bytes("dccp.mandatory", "Mandatory");
    DCCP_SLOW_RECEIVER = bytes("dccp.slow_receiver", "Slow Receiver");
    DCCP_OPTION_RESERVED = bytes("dccp.option_reserved", "Reserved");
    DCCP_FEATURE_NUMBER = uint("dccp.feature_number", "Feature Number").vals(&[(1, "Congestion Control ID (CCID)"), (2, "Allow Short Seqnums"), (3, "Sequence Window"), (4, "ECN Incapable"), (5, "Ack Ratio"), (6, "Send Ack Vector"), (7, "Send NDP Count"), (8, "Minimum Checksum Coverage"), (9, "Check Data Checksum"), (10, "Multipath Capable"), (192, "Send Loss Event Rate")]);
    DCCP_INIT_COOKIE = bytes("dccp.init_cookie", "Init Cookie");
    DCCP_ACK_VECTOR_NONCE_0 = bytes("dccp.ack_vector.nonce_0", "Ack Vector [Nonce 0]");
    DCCP_ACK_VECTOR_NONCE_1 = bytes("dccp.ack_vector.nonce_1", "Ack Vector [Nonce 1]");
    DCCP_DATA_DROPPED = bytes("dccp.data_dropped", "Data Dropped");
    DCCP_TIMESTAMP = uint("dccp.timestamp", "Timestamp");
    DCCP_TIMESTAMP_ECHO = uint("dccp.timestamp_echo", "Timestamp Echo");
    DCCP_CHECKSUM_DATA = hex("dccp.checksum_data", "Data Checksum", 8);
    DCCP_CCID3_LOSS_EVENT_RATE = uint("dccp.ccid3_loss_event_rate", "CCID3 Loss Event Rate");
    DCCP_CCID3_RECEIVE_RATE = uint("dccp.ccid3_receive_rate", "CCID3 Receive Rate");
    CFM = proto("cfm", "CFM EOAM IEEE 802.1Q/ITU-T Y.1731 Protocol", "CFM");
    UDLD = proto("udld", "Unidirectional Link Detection", "UDLD");
    VTP = proto("vtp", "VLAN Trunking Protocol", "VTP");
    DTP = proto("dtp", "Dynamic Trunk Protocol", "DTP");
    MACSEC = proto("macsec", "802.1AE Security Tag", "MACSEC");
    TRILL = proto("trill", "TRILL", "TRILL");
    FCOE = proto("fcoe", "Fibre Channel over Ethernet", "FCoE");
    WOL = proto("wol", "Wake On LAN", "WOL");
    DCCP = proto("dccp", "Datagram Congestion Control Protocol", "DCCP");
    CFM_CCM_PDU = none("cfm.ccm.pdu", "CFM CCM PDU");
    CFM_LBR_PDU = none("cfm.lbr.pdu", "CFM LBR PDU");
    CFM_LBM_PDU = none("cfm.lbm.pdu", "CFM LBM PDU");
    CFM_LTR_PDU = none("cfm.ltr.pdu", "CFM LTR PDU");
    CFM_LTM_PDU = none("cfm.ltm.pdu", "CFM LTM PDU");
    CFM_RFM_PDU = none("cfm.rfm.pdu", "CFM RFM PDU");
    CFM_SFM_PDU = none("cfm.sfm.pdu", "CFM SFM PDU");
    CFM_GNM_PDU = none("cfm.gnm.pdu", "CFM GNM PDU");
    CFM_AIS_PDU = none("cfm.ais.pdu", "CFM AIS PDU");
    CFM_LCK_PDU = none("cfm.lck.pdu", "CFM LCK PDU");
    CFM_TST_PDU = none("cfm.tst.pdu", "CFM TST PDU");
    CFM_APS_PDU = none("cfm.aps.pdu", "CFM APS PDU");
    CFM_RAPS_PDU = none("cfm.raps.pdu", "CFM R-APS PDU");
    CFM_MCC_PDU = none("cfm.mcc.pdu", "CFM MCC PDU");
    CFM_LMR_PDU = none("cfm.lmr.pdu", "CFM LMR PDU");
    CFM_LMM_PDU = none("cfm.lmm.pdu", "CFM LMM PDU");
    CFM_ODM_PDU = none("cfm.odm.pdu", "CFM 1DM PDU");
    CFM_DMR_PDU = none("cfm.dmr.pdu", "CFM DMR PDU");
    CFM_DMM_PDU = none("cfm.dmm.pdu", "CFM DMM PDU");
    CFM_EXR_PDU = none("cfm.exr.pdu", "CFM EXR PDU");
    CFM_EXM_PDU = none("cfm.exm.pdu", "CFM EXM PDU");
    CFM_VSR_PDU = none("cfm.vsr.pdu", "CFM VSR PDU");
    CFM_VSM_PDU = none("cfm.vsm.pdu", "CFM VSM PDU");
    CFM_CSF_PDU = none("cfm.csf.pdu", "CFM CSF PDU");
    CFM_OSF_PDU = none("cfm.osf.pdu", "CFM 1SL PDU");
    CFM_SLR_PDU = none("cfm.slr.pdu", "CFM SLR PDU");
    CFM_SLM_PDU = none("cfm.slm.pdu", "CFM SLM PDU");
    CFM_UNKNOWN_PDU = none("cfm.unknown.pdu", "Unknown PDU");
    CFM_CCM_ITU = none("cfm.ccm.itu", "Defined by ITU-T Y.1731");
    CFM_ODM_DMM_DMR_TXTIMESTAMPF = duration("cfm.odm.dmm.dmr.txtimestampf", "TxTimestampf");
    CFM_ODM_DMM_DMR_RXTIMESTAMPF = duration("cfm.odm.dmm.dmr.rxtimestampf", "RxTimestampf");
    CFM_DMM_DMR_TXTIMESTAMPB = duration("cfm.dmm.dmr.txtimestampb", "TxTimestampb");
    CFM_DMM_DMR_RXTIMESTAMPB = duration("cfm.dmm.dmr.rxtimestampb", "RxTimestampb");
    CFM_ALL_TLVS = none("cfm.all_tlvs", "CFM TLVs");
    CFM_TLV_SENDER_ID_CHASSIS_ID_CHASSIS_COMPONENT = string("cfm.tlv.sender_id.chassis_id.chassis_component", "Chassis component");
    CFM_TLV_SENDER_ID_CHASSIS_ID_INTF_ALIAS = string("cfm.tlv.sender_id.chassis_id.intf_alias", "Interface alias");
    CFM_TLV_SENDER_ID_CHASSIS_ID_PORT_COMPONENT = bytes("cfm.tlv.sender_id.chassis_id.port_component", "Port component");
    CFM_TLV_SENDER_ID_CHASSIS_ID_INTF_NAME = string("cfm.tlv.sender_id.chassis_id.intf_name", "Interface name");
    CFM_TLV_SENDER_ID_CHASSIS_ID_LOCALLY_ASSIGNED = string("cfm.tlv.sender_id.chassis_id.locally_assigned", "Locally assigned");
    CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_UNKNOWN = bytes("cfm.tlv.sender_id.chassis_id.network_address.unknown", "Network address");
    CFM_TLV_SENDER_ID_CHASSIS_ID_UNKNOWN = bytes("cfm.tlv.sender_id.chassis_id.unknown", "Unknown");
    CFM_TLV_SENDER_ID_MA_DOMAIN = string("cfm.tlv.sender_id.ma_domain", "Management Address Domain");
    CFM_TLV_SENDER_ID_MANAGEMENT_ADDR_UNKNOWN = bytes("cfm.tlv.sender_id.management_addr.unknown", "Management Address");
    CFM_MAID = none("cfm.maid", "Maintenance Association Identifier");
    CFM_MAID_MD_NAME_STRING = string("cfm.maid.md_name.string", "MD Name (String)");
    CFM_MAID_MA_NAME_STRING = string("cfm.maid.ma_name.string", "Short MA Name");
    CFM_MAID_MA_NAME_ICC = string("cfm.maid.ma_name.icc", "MEG ID ICC");
    CFM_MAID_MA_NAME_CC = string("cfm.maid.ma_name.cc", "MEG ID CC");
    CFM_CCM_MAID_PADDING = none("cfm.ccm.maid.padding", "Zero-Padding");
    UDLD_DEVICE_ID = string("udld.device_id", "Device ID");
    UDLD_SENT_THROUGH_INTERFACE = string("udld.sent_through_interface", "Sent through Interface");
    UDLD_DATA = bytes("udld.data", "Data");
    VTP_MD = string("vtp.md", "Management Domain");
    VTP_UPD_TS = string("vtp.upd_ts", "Update Timestamp");
    VTP_VLAN_INFO_VLAN_NAME = string("vtp.vlan_info.vlan_name", "VLAN Name");
    VTP_VLAN_INFO_SRC_ROUTE_RING_NUM = hex("vtp.vlan_info.src_route_ring_num", "Source-Routing Ring Number", 4);
    VTP_VLAN_INFO_SRC_ROUTE_BRIDGE_NUM = hex("vtp.vlan_info.src_route_bridge_num", "Source-Routing Bridge Number", 4);
    VTP_VLAN_INFO_STP_TYPE = hex("vtp.vlan_info.stp_type", "Spanning-Tree Protocol Type", 4).vals(&[(1, "SRT"), (2, "SRB"), (3, "Auto")]);
    VTP_VLAN_INFO_PARENT_VLAN = hex("vtp.vlan_info.parent_vlan", "Parent VLAN", 4);
    VTP_VLAN_INFO_TRANSLATIONALLY_BRIDGED_VLANS = hex("vtp.vlan_info.translationally_bridged_vlans", "Translationally Bridged VLANs", 4);
    VTP_VLAN_INFO_PRUNING = hex("vtp.vlan_info.pruning", "Pruning", 4).vals(&[(1, "Enabled"), (2, "Disabled")]);
    VTP_VLAN_INFO_BRIDGE_TYPE = hex("vtp.vlan_info.bridge_type", "Bridge Type", 4).vals(&[(1, "SRT"), (2, "SRB")]);
    VTP_VLAN_INFO_MAX_ARE_HOP_COUNT = uint("vtp.vlan_info.max_are_hop_count", "Max ARE Hop Count");
    VTP_VLAN_INFO_MAX_STE_HOP_COUNT = uint("vtp.vlan_info.max_ste_hop_count", "Max STE Hop Count");
    VTP_VLAN_INFO_BACKUP_CRF_MODE = hex("vtp.vlan_info.backup_crf_mode", "Backup CRF Mode", 4).vals(&[(1, "Enabled"), (2, "Disabled")]);
    VTP_VLAN_INFO_DATA = bytes("vtp.vlan_info.data", "Data");
    DTP_DOMAIN = string("dtp.domain", "Domain");
    DTP_SENDERID = mac("dtp.senderid", "Sender ID");
    MACSEC_TCI = hex("macsec.TCI", "TCI", 2);
    TRILL_EGRESS_NICK = uint("trill.egress_nick", "Egress/Root RBridge Nickname").disp(Disp::DecHex(4));
    TRILL_INGRESS_NICK = uint("trill.ingress_nick", "Ingress RBridge Nickname").disp(Disp::DecHex(4));
    FCOE_CRC_STATUS = uint("fcoe.crc.status", "CRC Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    WOL_MAC = mac("wol.mac", "MAC");
    WOL_PASSWD = bytes("wol.passwd", "Password");
    DCCP_PORT = uint("dccp.port", "Source or Destination Port");
    DCCP_CHECKSUM = hex("dccp.checksum", "Checksum", 4);
    DCCP_CHECKSUM_STATUS = uint("dccp.checksum.status", "Checksum Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    DCCP_SEQ_RAW = uint("dccp.seq_raw", "Sequence Number (raw)");
    DCCP_ACK_RAW = uint("dccp.ack_raw", "Acknowledgement Number (raw)");
    DCCP_OPTIONS = none("dccp.options", "Options");
    DCCP_NDP_COUNT = uint("dccp.ndp_count", "NDP Count");
    DCCP_ELAPSED_TIME = uint("dccp.elapsed_time", "Elapsed Time");
}
static SOF: [(u64, &str); 8] = [(0x28, "SOFf"), (0x29, "SOFi4"), (0x2d, "SOFi2"), (0x2e, "SOFi3"), (0x31, "SOFn4"), (0x35, "SOFn2"), (0x36, "SOFn3"), (0x39, "SOFc4")];
static EOF: [(u64, &str); 8] = [(0x41, "EOFn"), (0x42, "EOFt"), (0x44, "EOFrt"), (0x46, "EOFdt"), (0x49, "EOFni"), (0x4e, "EOFdti"), (0x4f, "EOFrti"), (0x50, "EOFa")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&CFM, cfm).on(&[On(Eth, 0x8902)]), Dissector::new(&UDLD, udld).on(&[On(Snap, 0x0c_0111)]), Dissector::new(&VTP, vtp).on(&[On(Snap, 0x0c_2003)]), Dissector::new(&DTP, dtp).on(&[On(Snap, 0x0c_2004)]),
    Dissector::new(&MACSEC, macsec).on(&[On(Eth, 0x88e5)]), Dissector::new(&TRILL, trill).on(&[On(Eth, 0x22f3)]).tunnel(), Dissector::new(&FCOE, fcoe).on(&[On(Eth, 0x8906)]),
    Dissector::new(&WOL, wol).on(&[On(Eth, 0x0842), HeurUdp]).heur(is_wol), Dissector::new(&DCCP, dccp).on(&[On(Ip, 33)]),
] };

fn cfm<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (op, fo) = (b.u8(1)?, b.u8(3)? as usize); let nm: std::borrow::Cow<str> = match CFM_OPCODE.lookup(op as u64) { Some(s) => s.into(), None if op < 32 || (64..=255).contains(&op) && op != 64 => "Reserved for IEEE 802.1".into(), None => format!("Unknown (0x{op:x})").into() };
    let n = cx.layer(&CFM, b, b.len()); append!(cx, n, ", Type {nm}"); info!(cx, "Type {nm}"); cx.flags(b, 0, 1, &[(&CFM_MD_LEVEL, 0xe0), (&CFM_VERSION, 0x1f)])?; seq(cx, b, 1, &[(&CFM_OPCODE, 1)])?;
    let pdu: &'static Field = match op { 1 => &CFM_CCM_PDU, 2 => &CFM_LBR_PDU, 3 => &CFM_LBM_PDU, 4 => &CFM_LTR_PDU, 5 => &CFM_LTM_PDU, 6 => &CFM_RFM_PDU, 7 => &CFM_SFM_PDU, 32 => &CFM_GNM_PDU, 33 => &CFM_AIS_PDU, 35 => &CFM_LCK_PDU, 37 => &CFM_TST_PDU, 39 => &CFM_APS_PDU, 40 => &CFM_RAPS_PDU, 41 => &CFM_MCC_PDU, 42 => &CFM_LMR_PDU, 43 => &CFM_LMM_PDU, 45 => &CFM_ODM_PDU, 46 => &CFM_DMR_PDU, 47 => &CFM_DMM_PDU, 48 => &CFM_EXR_PDU, 49 => &CFM_EXM_PDU, 50 => &CFM_VSR_PDU, 51 => &CFM_VSM_PDU, 52 => &CFM_CSF_PDU, 53 => &CFM_OSF_PDU, 54 => &CFM_SLR_PDU, 55 => &CFM_SLM_PDU, _ => &CFM_UNKNOWN_PDU };
    cx.add(pdu, b, 2, b.len().min(4 + fo).saturating_sub(2), Value::None); cx.open(); seq(cx, b, 2, &[(&CFM_FLAGS, 1)])?; cx.open();
    match op {
        1 => { cx.flags(b, 2, 1, &[(&CFM_CCM_FLAGS_RDI, 0x80), (&CFM_CCM_FLAGS_TRAFFIC, 0x40), (&CFM_CCM_FLAGS_RESERVED, 0x38), (&CFM_CCM_FLAGS_INTERVAL, 0x7)])?; }
        4 => { cx.flags(b, 2, 1, &[(&CFM_LTR_FLAGS_USEFDBONLY, 0x80), (&CFM_LTR_FLAGS_FWDYES, 0x40), (&CFM_LTR_FLAGS_TERMINALMEP, 0x20), (&CFM_LTR_FLAGS_RESERVED, 0x1f)])?; } 5 => { cx.flags(b, 2, 1, &[(&CFM_LTM_FLAGS_USEFDBONLY, 0x80), (&CFM_LTM_FLAGS_RESERVED, 0x7f)])?; }
        33 => { cx.flags(b, 2, 1, &[(&CFM_AIS_FLAGS_RESERVED, 0xf8), (&CFM_AIS_FLAGS_PERIOD, 0x7)])?; } 35 => { cx.flags(b, 2, 1, &[(&CFM_LCK_FLAGS_RESERVED, 0xf8), (&CFM_LCK_FLAGS_PERIOD, 0x7)])?; } 52 => { cx.flags(b, 2, 1, &[(&CFM_CSF_FLAGS_RESERVED, 0xc0), (&CFM_CSF_FLAGS_TYPE, 0x38), (&CFM_CSF_FLAGS_PERIOD, 0x7)])?; }
        42 | 43 => { cx.flags(b, 2, 1, &[(&CFM_LMM_LMR_FLAGS_RESERVED, 0xfe), (&CFM_LMM_LMR_FLAGS_TYPE, 0x1)])?; } 45..=47 => { cx.flags(b, 2, 1, &[(&CFM_ODM_DMM_DMR_FLAGS_RESERVED, 0xfe), (&CFM_ODM_DMM_DMR_FLAGS_TYPE, 0x1)])?; }
        _ => { seq(cx, b, 2, &[(&CFM_FLAGS_RESERVED, 1)])?; }
    }
    cx.close(); seq(cx, b, 3, &[(&CFM_FIRST_TLV_OFFSET, 1)])?;
    match op {
        1 => { seq(cx, b, 4, &[(&CFM_CCM_SEQ_NUM, 4)])?; cx.flags(b, 8, 2, &[(&CFM_MEP_ID, 0x1fff)])?; maid(cx, b, 10)?; if fo >= 70 { cx.add(&CFM_CCM_ITU, b, 58, 16, Value::None); cx.open(); seq(cx, b, 58, &[(&CFM_CCM_ITU_TXFCF, 4), (&CFM_CCM_ITU_RXFCB, 4), (&CFM_CCM_ITU_TXFCB, 4), (&CFM_CCM_ITU_RESERVED, 4)])?; cx.close(); } }
        2 | 3 => { seq(cx, b, 4, &[(&CFM_LBM_LBR_TRANSACTION_ID, 4)])?; }
        4 => { seq(cx, b, 4, &[(&CFM_LTM_LTR_TRANSACTION_ID, 4), (&CFM_LTM_LTR_TTL, 1), (&CFM_LTR_RELAY_ACTION, 1)])?; } 5 => { seq(cx, b, 4, &[(&CFM_LTM_LTR_TRANSACTION_ID, 4), (&CFM_LTM_LTR_TTL, 1), (&CFM_LTM_ORIG_ADDR, 6), (&CFM_LTM_TARGET_ADDR, 6)])?; }
        6 => { seq(cx, b, 4, &[(&CFM_RFM_TRANSACTION_ID, 4)])?; } 7 => { seq(cx, b, 4, &[(&CFM_SFM_TRANSACTION_ID, 4)])?; } 37 => { seq(cx, b, 4, &[(&CFM_TST_SEQUENCE_NUM, 4)])?; }
        39 => { cx.flags(b, 4, 1, &[(&CFM_APS_REQ_ST, 0xf0), (&CFM_APS_PROTEC_TYPE_A, 0x8), (&CFM_APS_PROTEC_TYPE_B, 0x4), (&CFM_APS_PROTEC_TYPE_D, 0x2), (&CFM_APS_PROTEC_TYPE_R, 0x1)])?; seq(cx, b, 5, &[(&CFM_APS_REQ_SIGNAL, 1), (&CFM_APS_BRIDGED_SIGNAL, 1)])?; cx.flags(b, 7, 1, &[(&CFM_APS_BRIDGE_TYPE, 0x80)])?; }
        41 => { seq(cx, b, 4, &[(&CFM_MCC_OUI, 3), (&CFM_MCC_SUBOPCODE, 1)])?; } 48 => { seq(cx, b, 4, &[(&CFM_EXR_OUI, 3), (&CFM_EXR_SUBOPCODE, 1)])?; } 49 => { seq(cx, b, 4, &[(&CFM_EXM_OUI, 3), (&CFM_EXM_SUBOPCODE, 1)])?; } 50 => { seq(cx, b, 4, &[(&CFM_VSR_OUI, 3), (&CFM_VSR_SUBOPCODE, 1)])?; } 51 => { seq(cx, b, 4, &[(&CFM_VSM_OUI, 3), (&CFM_VSM_SUBOPCODE, 1)])?; }
        42 | 43 => { seq(cx, b, 4, &[(&CFM_LMM_LMR_TXFCF, 4), (&CFM_LMM_LMR_RXFCF, 4), (&CFM_LMM_LMR_TXFCB, 4)])?; }
        45..=47 => { for (i, f) in [&CFM_ODM_DMM_DMR_TXTIMESTAMPF, &CFM_ODM_DMM_DMR_RXTIMESTAMPF, &CFM_DMM_DMR_TXTIMESTAMPB, &CFM_DMM_DMR_RXTIMESTAMPB].iter().enumerate().take(if op == 45 { 2 } else { 4 }) { let o = 4 + i * 8; cx.add(f, b, o, 8, Value::D(b.be32(o)? as i64 * 1_000_000_000 + b.be32(o + 4)? as i64)); } }
        53 => { cx.flags(b, 4, 2, &[(&CFM_OSL_SRC_MEP_ID, 0x1fff)])?; seq(cx, b, 6, &[(&CFM_OSL_RESERVED, 2), (&CFM_OSL_TEST_ID, 4), (&CFM_OSL_TXFCF, 4)])?; }
        54 | 55 => { cx.flags(b, 4, 2, &[(&CFM_SLM_SLR_SRC_MEP_ID, 0x1fff)])?; if op == 54 { cx.flags(b, 6, 2, &[(&CFM_SLR_RSP_MEP_ID, 0x1fff)])?; } else { seq(cx, b, 6, &[(&CFM_SLM_RESERVED, 2)])?; } seq(cx, b, 8, &[(&CFM_SLM_SLR_TEST_ID, 4), (&CFM_SLM_SLR_TXFCF, 4)])?; if op == 54 { seq(cx, b, 16, &[(&CFM_SLR_TXFCB, 4)])?; } }
        _ => {}
    }
    cx.close(); let mut o = 4 + fo; if o >= b.len() || fo == 0 && !matches!(op, 32 | 33 | 35 | 52) { return Ok(()); }
    cx.add(&CFM_ALL_TLVS, b, o, b.len() - o, Value::None); cx.open();
    while o < b.len() {
        let t = b.u8(o)?; let l = if t == 0 { 0 } else { b.be16(o + 1)? as usize }; let v = o + 3; let h = if t == 0 { 1 } else { 3 };
        text!(cx, b, o, h + l, "TLV: {} (t={t},l={l})", name(&CFM_TLV_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&CFM_TLV_TYPE, 1)])?; if t == 0 { cx.close(); break; } seq(cx, b, o + 1, &[(&CFM_TLV_LENGTH, 2)])?;
        match t {
            1 if l > 0 => { let c = b.u8(v)? as usize; seq(cx, b, v, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_LENGTH, 1)])?; let mut p = v + 1; if c > 0 { let s = b.u8(p)?; seq(cx, b, p, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_SUBTYPE, 1)])?; p += 1; match s { 1 => { cx.str(&CFM_TLV_SENDER_ID_CHASSIS_ID_CHASSIS_COMPONENT, b, p, c)?; } 2 => { cx.str(&CFM_TLV_SENDER_ID_CHASSIS_ID_INTF_ALIAS, b, p, c)?; } 3 => { cx.bytes(&CFM_TLV_SENDER_ID_CHASSIS_ID_PORT_COMPONENT, b, p, c)?; } 4 => { seq(cx, b, p, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_MAC_ADDRESS, 6)])?; } 6 => { cx.str(&CFM_TLV_SENDER_ID_CHASSIS_ID_INTF_NAME, b, p, c)?; } 7 => { cx.str(&CFM_TLV_SENDER_ID_CHASSIS_ID_LOCALLY_ASSIGNED, b, p, c)?; } 5 => { seq(cx, b, p, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_FAMILY, 1)])?; match b.u8(p)? { 1 => { seq(cx, b, p + 1, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_IPV4, 4)])?; } 2 => { seq(cx, b, p + 1, &[(&CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_IPV6, 16)])?; } _ => { cx.bytes(&CFM_TLV_SENDER_ID_CHASSIS_ID_NETWORK_ADDRESS_UNKNOWN, b, p + 1, c.max(1) - 1)?; } } } _ => { cx.bytes(&CFM_TLV_SENDER_ID_CHASSIS_ID_UNKNOWN, b, p, c)?; } } p += c; }
                if p < v + l { let m = b.u8(p)? as usize; seq(cx, b, p, &[(&CFM_TLV_SENDER_ID_MA_DOMAIN_LENGTH, 1)])?; p += 1; if m > 0 { let s = oid(b.bytes(p, m)?); cx.add_str(&CFM_TLV_SENDER_ID_MA_DOMAIN, b, p, m, &s); p += m; let a = b.u8(p)? as usize; seq(cx, b, p, &[(&CFM_TLV_SENDER_ID_MANAGEMENT_ADDR_LENGTH, 1)])?; if a > 0 { cx.bytes(&CFM_TLV_SENDER_ID_MANAGEMENT_ADDR_UNKNOWN, b, p + 1, a)?; } } } }
            2 => { seq(cx, b, v, &[(&CFM_TLV_PORT_STATUS_VALUE, 1)])?; } 3 => { seq(cx, b, v, &[(&CFM_TLV_DATA_VALUE, l)])?; } 4 => { seq(cx, b, v, &[(&CFM_TLV_INTF_STATUS_VALUE, 1)])?; }
            5 => { seq(cx, b, v, &[(&CFM_TLV_REPLY_INGRESS_ACTION, 1), (&CFM_TLV_REPLY_INGRESS_MAC_ADDRESS, 6)])?; } 6 => { seq(cx, b, v, &[(&CFM_TLV_REPLY_EGRESS_ACTION, 1), (&CFM_TLV_REPLY_EGRESS_MAC_ADDRESS, 6)])?; }
            7 => { seq(cx, b, v, &[(&CFM_TLV_LTM_EGRESS_ID_UI, 2), (&CFM_TLV_LTM_EGRESS_ID_MAC, 6)])?; } 8 => { seq(cx, b, v, &[(&CFM_TLV_LTR_EGRESS_LAST_ID_UI, 2), (&CFM_TLV_LTR_EGRESS_LAST_ID_MAC, 6), (&CFM_TLV_LTR_EGRESS_NEXT_ID_UI, 2), (&CFM_TLV_LTR_EGRESS_NEXT_ID_MAC, 6)])?; }
            31 if l >= 4 => { seq(cx, b, v, &[(&CFM_TLV_ORG_SPEC_OUI, 3), (&CFM_TLV_ORG_SPEC_SUBTYPE, 1)])?; if l > 4 { seq(cx, b, v + 4, &[(&CFM_TLV_ORG_SPEC_VALUE, l-4)])?; } }
            36 if l == 4 => { seq(cx, b, v, &[(&CFM_TLV_TST_ID_TEST_ID, 4)])?; }
            _ => { if l > 0 && CFM_TLV_TYPE.lookup(t as u64).is_none() { seq(cx, b, v, &[(&CFM_TLV_UNKNOWN_DATA, l)])?; } }
        }
        b.bytes(v, l)?; cx.close(); o = v + l;
    }
    cx.close(); Ok(())
}
fn maid<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.add(&CFM_MAID, b, o, 48, Value::None); cx.open(); let f = b.u8(o)?; seq(cx, b, o, &[(&CFM_MAID_MD_NAME_FORMAT, 1)])?; let mut p = o + 1;
    if f != 1 { let l = b.u8(p)? as usize; seq(cx, b, p, &[(&CFM_MAID_MD_NAME_LENGTH, 1)])?; p += 1; if l > 0 && l < 45 { match f { 2 | 4 => { cx.str(&CFM_MAID_MD_NAME_STRING, b, p, l)?; } 3 if l == 8 => { seq(cx, b, p, &[(&CFM_MAID_MD_NAME_MAC, 6), (&CFM_MAID_MD_NAME_MAC_ID, 2)])?; } _ => { seq(cx, b, p, &[(&CFM_MAID_MD_NAME_HEX, l)])?; } } } p += l; }
    if p + 2 > o + 48 { return Err(Short); } let (g, l) = (b.u8(p)?, b.u8(p + 1)? as usize); seq(cx, b, p, &[(&CFM_MAID_MA_NAME_FORMAT, 1), (&CFM_MAID_MA_NAME_LENGTH, 1)])?; p += 2;
    match g { 1 if l == 2 => { cx.flags(b, p, 2, &[(&CFM_MAID_MA_NAME_PVID, 0xfff)])?; } 2 => { cx.str(&CFM_MAID_MA_NAME_STRING, b, p, l)?; } 3 if l == 2 => { seq(cx, b, p, &[(&CFM_MAID_MA_NAME_ID, 2)])?; } 4 if l == 7 => { seq(cx, b, p, &[(&CFM_MAID_MA_NAME_VPNID_OUI, 3), (&CFM_MAID_MA_NAME_VPNID_INDEX, 4)])?; } 32 => { cx.str(&CFM_MAID_MA_NAME_ICC, b, p, l)?; } 33 if l > 2 => { cx.str(&CFM_MAID_MA_NAME_CC, b, p, 2)?; cx.str(&CFM_MAID_MA_NAME_ICC, b, p + 2, l - 2)?; } _ => { if l > 0 { seq(cx, b, p, &[(&CFM_MAID_MA_NAME_HEX, l)])?; } } }
    p += l; if p < o + 48 { cx.add(&CFM_CCM_MAID_PADDING, b, p, o + 48 - p, Value::None); } cx.close(); Ok(())
}

fn udld<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&UDLD, b, b.len()); info!(cx, ""); cx.info.clear(); cx.flags(b, 0, 1, &[(&UDLD_VERSION, 0xe0), (&UDLD_OPCODE, 0x1f)])?; seq(cx, b, 1, &[(&UDLD_FLAGS, 1)])?; cx.open(); cx.flags(b, 1, 1, &[(&UDLD_FLAGS_RT, 0x1), (&UDLD_FLAGS_RSY, 0x2)])?; cx.close(); seq(cx, b, 2, &[(&UDLD_CHECKSUM, 2)])?; let mut o = 4;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); if l < 4 { seq(cx, b, o, &[(&UDLD_TLV_TYPE, 2), (&UDLD_TLV_LEN, 2)])?; break; } let n = l - 4; let d = b.bytes(o + 4, n)?;
        let s = if matches!(t, 1 | 2) { cx.utf8(d).trim_end_matches('\0') } else { "" };
        if t == 1 { info_add!(cx, "Device ID: {s}  "); } if t == 2 { info_add!(cx, "Port ID: {s}  "); }
        if matches!(t, 1 | 2) { text!(cx, b, o, l, "{}: {s}", name(&UDLD_TLV_TYPE, t as u64)); } else { text!(cx, b, o, l, "Type: {}, length: {l}", UDLD_TLV_TYPE.lookup(t as u64).map_or(format!("Unknown (0x{t:04x})"), String::from)); } cx.open(); seq(cx, b, o, &[(&UDLD_TLV_TYPE, 2), (&UDLD_TLV_LEN, 2)])?;
        match t { 1 => { cx.str(&UDLD_DEVICE_ID, b, o + 4, n)?; } 2 => { cx.str(&UDLD_SENT_THROUGH_INTERFACE, b, o + 4, n)?; } _ => { if n > 0 { cx.bytes(&UDLD_DATA, b, o + 4, n)?; } } } cx.close(); o += l;
    }
    Ok(())
}
fn vtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let c = b.u8(1)?; cx.layer(&VTP, b, b.len()); info!(cx, "{}", VTP_CODE.lookup(c as u64).unwrap_or("Unrecognized VTP message")); seq(cx, b, 0, &[(&VTP_VERSION, 1), (&VTP_CODE, 1)])?;
    let md = |cx: &mut Cx<'a>| -> R { seq(cx, b, 3, &[(&VTP_MD_LEN, 1)])?; cx.str(&VTP_MD, b, 4, 32).map(|_| ()) };
    match c {
        1 => { seq(cx, b, 2, &[(&VTP_FOLLOWERS, 1)])?; md(cx)?; info_add!(cx, ", Revision: {}", b.be32(36)?); if b.u8(2)? > 0 { info_add!(cx, ", Followers: {}", b.u8(2)?); } seq(cx, b, 36, &[(&VTP_CONF_REV_NUM, 4), (&VTP_UPD_ID, 4)])?;
            let t = b.bytes(44, 12)?; let s = cx.utf8(t); let s = if t.iter().all(u8::is_ascii_digit) { format!("{}-{}-{} {}:{}:{}", &s[..2], &s[2..4], &s[4..6], &s[6..8], &s[8..10], &s[10..]) } else { s.to_string() }; cx.str(&VTP_UPD_TS, b, 44, 12)?; let n = last(cx); label!(cx, n, "Update Timestamp: {s}"); seq(cx, b, 56, &[(&VTP_MD5_DIGEST, 16)])?; }
        2 => { seq(cx, b, 2, &[(&VTP_SEQ_NUM, 1)])?; md(cx)?; info_add!(cx, ", Revision: {}, Seq: {}", b.be32(36)?, b.u8(2)?); seq(cx, b, 36, &[(&VTP_CONF_REV_NUM, 4)])?; let mut o = 40;
            while o < b.len() {
                let l = b.u8(o)? as usize; if l < 12 { break; } text!(cx, b, o, l, "VLAN Information"); cx.open(); let v = b.sub(o, l); seq(cx, v, 0, &[(&VTP_VLAN_INFO_LEN, 1), (&VTP_VLAN_INFO_STATUS, 1)])?; cx.open(); cx.flags(v, 1, 1, &[(&VTP_VLAN_INFO_STATUS_VLAN_SUSP, 0x1)])?; cx.close();
                seq(cx, v, 2, &[(&VTP_VLAN_INFO_VLAN_TYPE, 1), (&VTP_VLAN_INFO_VLAN_NAME_LEN, 1), (&VTP_VLAN_INFO_ISL_VLAN_ID, 2), (&VTP_VLAN_INFO_MTU_SIZE, 2), (&VTP_VLAN_INFO_802_10_INDEX, 4)])?; let n = v.u8(3)? as usize; cx.str(&VTP_VLAN_INFO_VLAN_NAME, v, 12, n)?; let mut p = 12 + n.div_ceil(4) * 4;
                while p + 2 <= l { let (t, k) = (v.u8(p)?, v.u8(p + 1)? as usize * 2); text!(cx, v, p, 2 + k, "{}", VTP_VLAN_INFO_TLV_TYPE.lookup(t as u64).unwrap_or("Unknown TLV type")); cx.open(); seq(cx, v, p, &[(&VTP_VLAN_INFO_TLV_TYPE, 1), (&VTP_VLAN_INFO_TLV_LEN, 1)])?;
                    let f: Option<&'static Field> = match t { 1 => Some(&VTP_VLAN_INFO_SRC_ROUTE_RING_NUM), 2 => Some(&VTP_VLAN_INFO_SRC_ROUTE_BRIDGE_NUM), 3 => Some(&VTP_VLAN_INFO_STP_TYPE), 4 => Some(&VTP_VLAN_INFO_PARENT_VLAN), 5 => Some(&VTP_VLAN_INFO_TRANSLATIONALLY_BRIDGED_VLANS), 6 => Some(&VTP_VLAN_INFO_PRUNING), 7 => Some(&VTP_VLAN_INFO_BRIDGE_TYPE), 8 => Some(&VTP_VLAN_INFO_MAX_ARE_HOP_COUNT), 9 => Some(&VTP_VLAN_INFO_MAX_STE_HOP_COUNT), 10 => Some(&VTP_VLAN_INFO_BACKUP_CRF_MODE), _ => None };
                    match f { Some(f) if k == 2 => { cx.be(f, v, p + 2, 2)?; } _ if k > 0 => { cx.bytes(&VTP_VLAN_INFO_DATA, v, p + 2, k)?; } _ => {} } cx.close(); p += 2 + k; }
                cx.close(); o += l;
            } }
        3 => { seq(cx, b, 2, &[(&VTP_RESERVED, 1)])?; md(cx)?; seq(cx, b, 36, &[(&VTP_START_VALUE, 2)])?; }
        4 => { seq(cx, b, 2, &[(&VTP_RESERVED, 1)])?; md(cx)?; }
        _ => {}
    }
    Ok(())
}
fn dtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&DTP, b, b.len()); info!(cx, "Dynamic Trunk Protocol"); seq(cx, b, 0, &[(&DTP_VERSION, 1)])?; let mut o = 1;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); if l < 4 { break; } let v = o + 4; let k = l - 4; b.bytes(v, k)?; text!(cx, b, o, l, "{}", DTP_TLV_TYPE.lookup(t as u64).unwrap_or("Unknown TLV type")); cx.open(); seq(cx, b, o, &[(&DTP_TLV_TYPE, 2), (&DTP_TLV_LEN, 2)])?;
        match t {
            1 => { let s = cx.str(&DTP_DOMAIN, b, v, k)?; append!(cx, n, ": {}", s.trim_end_matches('\0')); }
            2 if k > 0 => { let x = b.u8(v)?; let s = format!("{}/{} (0x{x:02x})", name(&DTP_TOS, x as u64 >> 7), name(&DTP_TAS, x as u64 & 7)); text!(cx, b, v, 1, "Value: {s}"); append!(cx, n, " (Operating/Administrative): {s}"); cx.open(); cx.flags(b, v, 1, &[(&DTP_TOS, 0x80), (&DTP_TAS, 0x7)])?; cx.close(); }
            3 if k > 0 => { let x = b.u8(v)?; let s = format!("{}/{} (0x{x:02x})", name(&DTP_TOT, x as u64 >> 5), name(&DTP_TAT, x as u64 & 7)); text!(cx, b, v, 1, "Value: {s}"); append!(cx, n, " (Operating/Administrative): {s}"); cx.open(); cx.flags(b, v, 1, &[(&DTP_TOT, 0xe0), (&DTP_TAT, 0x7)])?; cx.close(); }
            4 if k == 6 => { let m = cx.mac(&DTP_SENDERID, b, v)?; append!(cx, n, ": {}", mac_str(&m)); }
            _ => {}
        }
        cx.close(); o += l;
    }
    Ok(())
}
fn macsec<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?; let sc = t & 0x20 != 0; let h = if sc { 14 } else { 6 }; let n = cx.layer(&MACSEC, b, h); let _ = n; info!(cx, "MACsec frame");
    if t & 0x80 != 0 { cx.protocol = "0x88e5"; info!(cx, "802.1AE (MACsec)"); return Ok(()); }
    let plain = t & 0x0c == 0; let i = cx.bits(&MACSEC_TCI, b, 0, 1, 0xfc).map(|_| last(cx))?;
    append!(cx, i, ", VER: 0x0{}{}{}{}{}", if t & 64 != 0 { ", ES" } else { "" }, if sc { ", SC" } else { "" }, if t & 16 != 0 { ", SCB" } else { "" }, if t & 8 != 0 { ", E" } else { "" }, if t & 4 != 0 { ", C" } else { "" });
    cx.open(); cx.flags(b, 0, 1, &[(&MACSEC_TCI_V, 0x80), (&MACSEC_TCI_ES, 0x40), (&MACSEC_TCI_SC, 0x20), (&MACSEC_TCI_SCB, 0x10), (&MACSEC_TCI_E, 0x8), (&MACSEC_TCI_C, 0x4)])?; cx.close(); cx.flags(b, 0, 1, &[(&MACSEC_AN, 0x3)])?; let sl = b.u8(1)? as usize; seq(cx, b, 1, &[(&MACSEC_SL, 1), (&MACSEC_PN, 4)])?; if sc { seq(cx, b, 6, &[(&MACSEC_SCI_SYSTEM_IDENTIFIER, 6), (&MACSEC_SCI_PORT_IDENTIFIER, 2)])?; }
    let r = b.at(h); let icv = r.len().checked_sub(16).ok_or(Short)?; let dl = if sl > 0 && sl < icv { sl } else { icv };
    if plain { seq(cx, r, 0, &[(&MACSEC_ETYPE, 2)])?; } seq(cx, r, dl, &[(&MACSEC_ICV, 16)])?;
    if plain { cx.info.clear(); let e = r.be16(0)?; if !cx.dispatch(Eth, e as u32, r.sub(2, dl.saturating_sub(2))) { cx.protocol = prefixed("0x", &format!("{e:04x}")); info!(cx, "MACsec frame"); } } else { cx.data(r.sub(0, dl)); }
    if cx.wants_info() { cx.info.push_str(" [UNVERIFIED]"); }
    Ok(())
}
fn trill<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v = b.be16(0)?; let ol = (v >> 6 & 31) as usize * 4; cx.layer(&TRILL, b, 6 + ol); cx.flags(b, 0, 2, &[(&TRILL_VERSION, 0xc000), (&TRILL_RESERVED, 0x3000), (&TRILL_MULTI_DST, 0x800), (&TRILL_OP_LEN, 0x7c0), (&TRILL_HOP_CNT, 0x3f)])?;
    for (f, o) in [(&TRILL_EGRESS_NICK, 2), (&TRILL_INGRESS_NICK, 4)] { let n = cx.be(f, b, o, 2)?; let i = last(cx); label!(cx, i, "{} RBridge Nickname: {} ({n})", if o == 2 { "Egress/Root" } else { "Ingress" }, match n { 0 => "Nickname Not Specified", 1..=0xffbf => "Valid Nickname", 0xffc0 => "Any RBridge", 0xffc1 => "OOMF", 0xffff => "Permanently Reserved", _ => "Reserved for Future Specification" }); }
    if ol > 0 { seq(cx, b, 6, &[(&TRILL_OPTIONS, ol)])?; }
    cx.call_named("eth", b.at(6 + ol)); Ok(())
}
fn fcoe<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    // T11 FC-BB-5: 14-octet header, frame padded to a multiple of four before CRC and EOF.
    let mut l = b.len().checked_sub(22).ok_or(Short)?; let eof = |l: usize| b.u8(18 + l).is_ok_and(|e| EOF.iter().any(|x| x.0 == e as u64)); if !eof(l) && l >= 28 && eof(l - 4) { l -= 4; } let (s, e) = (b.u8(13)?, b.u8(14 + l + 4)?); let n = cx.layer(&FCOE, b, 14);
    let nm = |t: &[(u64, &'static str)], v: u8| t.iter().find(|x| x.0 == v as u64).map_or(format!("0x{v:x}"), |x| x.1.to_string());
    label!(cx, n, "FCoE ({}/{}) {l} bytes", nm(&SOF, s), nm(&EOF, e)); cx.flags(b, 0, 1, &[(&FCOE_VER, 0xf0)])?; seq(cx, b, 13, &[(&FCOE_SOF, 1)])?;
    cx.protocol = "FCoE"; info!(cx, "Ethernet II"); seq(cx, b, 14 + l, &[(&FCOE_CRC, 4)])?; let ok = fc_crc(b.bytes(14, l)?) == b.be32(14 + l)?; cx.gen(&FCOE_CRC_STATUS, Value::U(ok as u64)); seq(cx, b, 14 + l + 4, &[(&FCOE_EOF, 1)])?; let r = b.sub(14, l); if !cx.call_named("fc", r) { cx.data(r); }
    Ok(())
}
/// FC-FS CRC-32, stored in reflected bit order.
fn fc_crc(d: &[u8]) -> u32 { let mut c = !0u32; for &x in d { c ^= x as u32; for _ in 0..8 { c = if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 }; } } (!c).swap_bytes() }
fn sync(d: &[u8]) -> Option<usize> { let i = memchr::memmem::find(d, &[255; 6])?; let mut i = i; while d.get(i + 6) == Some(&255) && d.len() > i + 102 && d[i + 6..i + 12] != [255; 6] { i += 1; } let m = d.get(i + 6..i + 12)?; (d.len() >= i + 102 && d[i + 6..i + 102].chunks(6).all(|c| c == m)).then_some(i) }
fn is_wol(d: &[u8]) -> bool { d.len() >= 102 && d.len() <= 1500 && sync(d).is_some() }
fn wol<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let i = sync(b.d).ok_or(Short)?; let m: [u8; 6] = b.arr(i + 6)?; let l = match b.len() - i - 102 { x if x >= 6 => 6, x if x >= 4 => 4, _ => 0 }; let n = cx.layer(&WOL, b.at(i), 102 + l);
    let a = mac_str(&m); info!(cx, "MagicPacket for {a}"); append!(cx, n, ", MAC: {a}"); seq(cx, b, i, &[(&WOL_SYNC, 6)])?; cx.mac(&WOL_MAC, b, i + 6)?; cx.open(); for k in 0..16 { cx.mac(&WOL_MAC, b, i + 6 + k * 6)?; } cx.close();
    if l > 0 { let p = b.bytes(i + 102, l)?; let s = if l == 4 { v4([p[0], p[1], p[2], p[3]]).to_string() } else { mac_str(p) }; info_add!(cx, ", password {s}"); append!(cx, n, ", password: {s}"); cx.add_str(&WOL_PASSWD, b, i + 102, l, &s); }
    Ok(())
}

fn dccp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (sp, dp, c) = (b.be16(0)?, b.be16(2)?, b.u8(8)?); let (t, x) = (c >> 1 & 15, c & 1 != 0); let hl = b.u8(4)? as usize * 4;
    let n = cx.layer(&DCCP, b, hl); cx.sport = Some(sp); cx.dport = Some(dp); seq(cx, b, 0, &[(&DCCP_SRCPORT, 2), (&DCCP_DSTPORT, 2)])?; for o in [0, 2] { let k = cx.add(&DCCP_PORT, b, o, 2, Value::U(b.be16(o)? as u64)); cx.hide(k); }
    seq(cx, b, 4, &[(&DCCP_DATA_OFFSET, 1)])?; cx.flags(b, 5, 1, &[(&DCCP_CCVAL, 0xf0), (&DCCP_CSCOV, 0x0f)])?;
    let cov = match b.u8(5)? & 15 { 0 => b.len(), k => (hl + (k as usize - 1) * 4).min(b.len()) }; let (l, p) = ((b.len() as u32).to_be_bytes(), [0, 0, 0, 33]); let ok = match (&cx.src, &cx.dst) { (Addr::V4(s), Addr::V4(d)) => Some(super::ip::checksum(&[s, d, &l, &p, &b.d[..cov]]) == 0), (Addr::V6(s), Addr::V6(d)) => Some(super::ip::checksum(&[s, d, &l, &p, &b.d[..cov]]) == 0), _ => None }; cksum(cx, &DCCP_CHECKSUM, &DCCP_CHECKSUM_STATUS, b, 6, ok)?;
    cx.flags(b, 8, 1, &[(&DCCP_RES1, 0xe0), (&DCCP_TYPE, 0x1e), (&DCCP_X, 0x01)])?;
    let (sq, mut o) = if x { cx.flags(b, 9, 1, &[(&DCCP_RES2, 0xff)])?; cx.be(&DCCP_SEQ_RAW, b, 10, 6)?; (b.be(10, 6)?, 16) } else { cx.be(&DCCP_SEQ_RAW, b, 9, 3)?; (b.be(9, 3)?, 12) };
    let nm = DCCP_TYPE.lookup(t as u64).unwrap_or("Reserved"); info!(cx, "{sp} \u{2192} {dp} [{nm}] Seq={sq}"); append!(cx, n, ", Src Port: {sp}, Dst Port: {dp} [{nm}] Seq={sq}");
    if !matches!(t, 0 | 2 | 10) { let a = if x { seq(cx, b, o, &[(&DCCP_ACK_RES, 2)])?; let a = cx.be(&DCCP_ACK_RAW, b, o + 2, 6)?; o += 8; a } else { let a = cx.be(&DCCP_ACK_RAW, b, o + 1, 3)?; o += 4; a }; info_add!(cx, " (Ack={a})"); }
    if matches!(t, 0 | 1 | 10) { let v = b.be32(o)?; seq(cx, b, o, &[(&DCCP_SERVICE_CODE, 4)])?; if v == 0 { info_add!(cx, " (service=not specified)"); } else { info_add!(cx, " (service={})", cx.utf8(b.bytes(o, 4)?)); } o += 4; }
    if t == 7 { let r = b.u8(o)?; seq(cx, b, o, &[(&DCCP_RESET_CODE, 1), (&DCCP_DATA1, 1), (&DCCP_DATA2, 1), (&DCCP_DATA3, 1)])?; info_add!(cx, " (code={})", name(&DCCP_RESET_CODE, r as u64)); o += 4; }
    if hl < o { return Err(Short); }
    if hl > o {
        b.bytes(o, hl - o)?; let k = cx.add(&DCCP_OPTIONS, b, o, hl - o, Value::None); append!(cx, k, ": ({} bytes)", hl - o); cx.open();
        while o < hl {
            let y = b.u8(o)?; let l = if y < 32 { 1 } else { b.u8(o + 1)? as usize }; if l == 0 || y >= 32 && l < 2 || o + l > hl { return Err(Short); } seq(cx, b, o, &[(&DCCP_OPTION_TYPE, 1)])?; cx.open(); let (v, q) = (o + 2, l.saturating_sub(2));
            match y {
                0 => { seq(cx, b, o, &[(&DCCP_PADDING, 1)])?; } 1 => { seq(cx, b, o, &[(&DCCP_MANDATORY, 1)])?; } 2 => { seq(cx, b, o, &[(&DCCP_SLOW_RECEIVER, 1)])?; } 3..=31 => { seq(cx, b, o, &[(&DCCP_OPTION_RESERVED, 1)])?; }
                32..=35 if q > 0 => { seq(cx, b, v, &[(&DCCP_FEATURE_NUMBER, 1)])?; } 36 if q > 0 => { seq(cx, b, v, &[(&DCCP_INIT_COOKIE, q)])?; } 37 if (1..=6).contains(&q) => { cx.be(&DCCP_NDP_COUNT, b, v, q)?; } 38 if q > 0 => { seq(cx, b, v, &[(&DCCP_ACK_VECTOR_NONCE_0, q)])?; } 39 if q > 0 => { seq(cx, b, v, &[(&DCCP_ACK_VECTOR_NONCE_1, q)])?; } 40 if q > 0 => { seq(cx, b, v, &[(&DCCP_DATA_DROPPED, q)])?; }
                41 if q == 4 => { seq(cx, b, v, &[(&DCCP_TIMESTAMP, 4)])?; } 42 if q >= 4 => { seq(cx, b, v, &[(&DCCP_TIMESTAMP_ECHO, 4)])?; if q > 4 { cx.be(&DCCP_ELAPSED_TIME, b, v + 4, q - 4)?; } } 43 if q == 2 || q == 4 => { cx.be(&DCCP_ELAPSED_TIME, b, v, q)?; } 44 if q == 4 => { seq(cx, b, v, &[(&DCCP_CHECKSUM_DATA, 4)])?; }
                192 if q == 4 => { seq(cx, b, v, &[(&DCCP_CCID3_LOSS_EVENT_RATE, 4)])?; } 194 if q == 4 => { seq(cx, b, v, &[(&DCCP_CCID3_RECEIVE_RATE, 4)])?; } _ => {}
            }
            cx.close(); o += l;
        }
        cx.close();
    }
    let r = b.at(hl); if !r.is_empty() { cx.data(r); } Ok(())
}
