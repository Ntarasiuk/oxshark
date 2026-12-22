//! GPRS tunnelling (3GPP TS 29.060, 29.274, 29.281) and PFCP (TS 29.244).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    GTP_FLAGS_VERSION = uint("gtp.flags.version", "Version").vals(&[(0, "GTP release 97/98 version"), (1, "GTP release 99 version"), (2, "GTPv2-C")]);
    GTP_FLAGS_PAYLOAD = uint("gtp.flags.payload", "Protocol type").vals(&[(0, "GTP'"), (1, "GTP")]);
    GTP_FLAGS_E = boolean("gtp.flags.e", "Is Next Extension Header present?").flag("Yes", "No");
    GTP_FLAGS_S = boolean("gtp.flags.s", "Is Sequence Number present?").flag("Yes", "No");
    GTP_FLAGS_PN = boolean("gtp.flags.pn", "Is N-PDU number present?").flag("Yes", "No");
    GTP_FLAGS_SNN = boolean("gtp.flags.snn", "Is SNDCP N-PDU included?").flag("Yes", "No");
    GTP_EXT_HDR_PDU_SES_CON_QMP = boolean("gtp.ext_hdr.pdu_ses_con.qmp", "QoS Monitoring Packet");
    GTP_EXT_HDR_PDU_SES_CON_SNP = boolean("gtp.ext_hdr.pdu_ses_con.snp", "Sequence Number Presence");
    GTP_EXT_HDR_PDU_SES_CON_MSNP = boolean("gtp.ext_hdr.pdu_ses_con.msnp", "MBS Sequence Number Presence");
    GTP_EXT_HDR_PDU_SES_CONT_PPP = boolean("gtp.ext_hdr.pdu_ses_cont.ppp", "Paging Policy Presence (PPP)");
    GTP_EXT_HDR_PDU_SES_CONT_RQI = boolean("gtp.ext_hdr.pdu_ses_cont.rqi", "Reflective QoS Indicator (RQI)");
    GTP_EXT_HDR_PDU_SES_CON_QOS_FLOW_ID = uint("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "QoS Flow Identifier (QFI)");
    GTP_EXT_HDR_PDU_SES_CONT_PPI = uint("gtp.ext_hdr.pdu_ses_cont.ppi", "Paging Policy Indicator (PPI)");
    GTP_EXT_HDR_PDU_SES_CON_DL_DELAY_IND = boolean("gtp.ext_hdr.pdu_ses_con.dl_delay_ind", "DL Delay Ind");
    GTP_EXT_HDR_PDU_SES_CON_UL_DELAY_IND = boolean("gtp.ext_hdr.pdu_ses_con.ul_delay_ind", "UL Delay Ind");
    GTP_EXT_HDR_PDU_SES_CON_N3_N9_DELAY_IND = boolean("gtp.ext_hdr.pdu_ses_con.n3_n9_delay_ind", "N3/N9 Delay Ind");
    GTP_EXT_HDR_PDU_SES_CON_NEW_IE_FLAG = boolean("gtp.ext_hdr.pdu_ses_con.new_ie_flag", "New IE Flag");
    GTP_QOS_SPARE1 = uint("gtp.qos_spare1", "Spare");
    GTP_QOS_DELAY = uint("gtp.qos_delay", "QoS delay");
    GTP_QOS_RELIABILITY = uint("gtp.qos_reliability", "QoS reliability");
    GTP_QOS_PEAK = uint("gtp.qos_peak", "QoS peak");
    GTP_QOS_SPARE2 = uint("gtp.qos_spare2", "Spare");
    GTP_QOS_PRECEDENCE = uint("gtp.qos_precedence", "QoS precedence");
    GTP_QOS_SPARE3 = uint("gtp.qos_spare3", "Spare");
    GTP_QOS_MEAN = uint("gtp.qos_mean", "QoS mean");
    GTP_CHRG_CHAR_S = uint("gtp.chrg_char_s", "Spare");
    GTP_CHRG_CHAR_N = uint("gtp.chrg_char_n", "Normal charging");
    GTP_CHRG_CHAR_P = uint("gtp.chrg_char_p", "Prepaid charging");
    GTP_CHRG_CHAR_F = uint("gtp.chrg_char_f", "Flat rate charging");
    GTP_CHRG_CHAR_H = uint("gtp.chrg_char_h", "Hot billing charging");
    GTP_CHRG_CHAR_R = uint("gtp.chrg_char_r", "Reserved");
    GTP_QOS_TRAF_CLASS = uint("gtp.qos_traf_class", "Traffic class");
    GTP_QOS_DEL_ORDER = uint("gtp.qos_del_order", "Delivery order");
    GTP_QOS_DEL_ERR_SDU = uint("gtp.qos_del_err_sdu", "Delivery of erroneous SDU");
    GTP_CMN_FLG_DUAL_ADDR_BEARER_FLG = boolean("gtp.cmn_flg.dual_addr_bearer_flg", "Dual Address Bearer Flag");
    GTP_CMN_FLG_UPGRD_QOS_SUP = boolean("gtp.cmn_flg.upgrd_qos_sup", "Upgrade QoS Supported");
    GTP_CMN_FLG_NRSN = boolean("gtp.cmn_flg.nrsn", "NRSN bit field");
    GTP_CMN_FLG_NO_QOS_NEG = boolean("gtp.cmn_flg.no_qos_neg", "No QoS negotiation");
    GTP_CMN_FLG_MBS_CNT_INF = boolean("gtp.cmn_flg.mbs_cnt_inf", "MBMS Counting Information");
    GTP_CMN_FLG_MBS_RAN_PCD_RDY = boolean("gtp.cmn_flg.mbs_ran_pcd_rdy", "RAN Procedures Ready");
    GTP_CMN_FLG_MBS_SRV_TYPE = boolean("gtp.cmn_flg.mbs_srv_type", "MBMS Service Type");
    GTP_CMN_FLG_PPC = boolean("gtp.cmn_flg.ppc", "Prohibit Payload Compression");
    GTP_EARP_PRE_EMPTION_CAPABILITY = boolean("gtp.EARP_pre_emption_Capability", "PCI Pre-emption Capability");
    GTP_EARP_PRIORITY_LEVEL = uint("gtp.EARP_priority_level", "PL Priority Level");
    GTP_EARP_PRE_EMPTION_PAR_VULNERABILITY = boolean("gtp.EARP_pre_emption_par_vulnerability", "PVI Pre-emption Vulnerability");
    GTP_EXT_COMM_FLAGS_UASI = boolean("gtp.ext_comm_flags.uasi", "UASI");
    GTP_EXT_COMM_FLAGS_BDWI = boolean("gtp.ext_comm_flags.bdwi", "BDWI");
    GTP_EXT_COMM_FLAGS_PCRI = boolean("gtp.ext_comm_flags.pcri", "PCRI");
    GTP_EXT_COMM_FLAGS_VB = boolean("gtp.ext_comm_flags.vb", "VB");
    GTP_EXT_COMM_FLAGS_RETLOC = boolean("gtp.ext_comm_flags.retloc", "RetLoc");
    GTPV2_VERSION = uint("gtpv2.version", "Version");
    GTPV2_P = uint("gtpv2.p", "Piggybacking flag (P)");
    GTPV2_T = uint("gtpv2.t", "TEID flag (T)");
    GTPV2_MP = uint("gtpv2.mp", "Message Priority(MP)");
    GTPV2_CR = uint("gtpv2.cr", "CR flag");
    GTPV2_INSTANCE = uint("gtpv2.instance", "Instance");
    GTPV2_SPARE_B7_B3 = uint("gtpv2.spare_b7_b3", "Spare bit(s)");
    GTPV2_PCE = boolean("gtpv2.pce", "PCE (PDN Connection IE Error)");
    GTPV2_BCE = boolean("gtpv2.bce", "BCE (Bearer Context IE Error)");
    GTPV2_CS = boolean("gtpv2.cs", "CS (Cause Source)");
    GTPV2_EBI = uint("gtpv2.ebi", "EPS Bearer ID (EBI)");
    GTPV2_DAF = boolean("gtpv2.daf", "DAF (Dual Address Bearer Flag)");
    GTPV2_DTF = boolean("gtpv2.dtf", "DTF (Direct Tunnel Flag)");
    GTPV2_HI = boolean("gtpv2.hi", "HI (Handover Indication)");
    GTPV2_DFI = boolean("gtpv2.dfi", "DFI (Direct Forwarding Indication)");
    GTPV2_OI = boolean("gtpv2.oi", "OI (Operation Indication)");
    GTPV2_ISRSI = boolean("gtpv2.isrsi", "ISRSI (Idle mode Signalling Reduction Supported Indication)");
    GTPV2_ISRAI = boolean("gtpv2.israi", "ISRAI (Idle mode Signalling Reduction Activation Indication)");
    GTPV2_SGWCI = boolean("gtpv2.sgwci", "SGWCI (SGW Change Indication)");
    GTPV2_SQCI = boolean("gtpv2.sqci", "SQCI (Subscribed QoS Change Indication)");
    GTPV2_UIMSI = boolean("gtpv2.uimsi", "UIMSI (Unauthenticated IMSI)");
    GTPV2_CFSI = boolean("gtpv2.cfsi", "CFSI (Change F-TEID support indication)");
    GTPV2_CRSI = boolean("gtpv2.crsi", "CRSI (Change Reporting support indication)");
    GTPV2_PS = boolean("gtpv2.ps", "PS (Piggybacking Supported)");
    GTPV2_PT = boolean("gtpv2.pt", "PT (Protocol Type)");
    GTPV2_SI = boolean("gtpv2.si", "SI (Scope Indication)");
    GTPV2_MSV = boolean("gtpv2.msv", "MSV (MS Validated)");
    GTPV2_BEARER_QOS_PCI = boolean("gtpv2.bearer_qos_pci", "PCI (Pre-emption Capability)");
    GTPV2_BEARER_QOS_PL = uint("gtpv2.bearer_qos_pl", "PL (Priority Level)");
    GTPV2_BEARER_QOS_PVI = boolean("gtpv2.bearer_qos_pvi", "PVI (Pre-emption Vulnerability)");
    GTPV2_F_TEID_V4 = boolean("gtpv2.f_teid_v4", "V4").flag("IPv4 address present", "IPv4 address not present");
    GTPV2_F_TEID_V6 = boolean("gtpv2.f_teid_v6", "V6").flag("IPv6 address present", "IPv6 address not present");
    GTPV2_F_TEID_INTERFACE_TYPE = uint("gtpv2.f_teid_interface_type", "Interface Type").vals(&[(0, "S1-U eNodeB GTP-U interface"), (1, "S1-U SGW GTP-U interface"), (2, "S12 RNC GTP-U interface"), (3, "S12 SGW GTP-U interface"), (4, "S5/S8 SGW GTP-U interface"), (5, "S5/S8 PGW GTP-U interface"), (6, "S5/S8 SGW GTP-C interface"), (7, "S5/S8 PGW GTP-C interface"), (8, "S5/S8 SGW PMIPv6 interface"), (9, "S5/S8 PGW PMIPv6 interface"), (10, "S11 MME GTP-C interface"), (11, "S11/S4 SGW GTP-C interface"), (12, "S10 MME GTP-C interface"), (13, "S3 MME GTP-C interface"), (14, "S3 SGSN GTP-C interface"), (15, "S4 SGSN GTP-U interface"), (16, "S4 SGW GTP-U interface"), (17, "S4 SGSN GTP-C interface"), (18, "S16 SGSN GTP-C interface"), (30, "S2b ePDG GTP-C interface"), (31, "S2b-U ePDG GTP-U interface"), (32, "S2b PGW GTP-C interface"), (33, "S2b-U PGW GTP-U interface")]);
    GTPV2_BEARER_FLAG_VB = boolean("gtpv2.bearer_flag.vb", "VB (Voice Bearer)");
    GTPV2_BEARER_FLAG_PPC = boolean("gtpv2.bearer_flag.ppc", "PPC (Prohibit Payload Compression)");
    GTPV2_PDN_TYPE = uint("gtpv2.pdn_type", "PDN Type").vals(&[(1, "IPv4"), (2, "IPv6"), (3, "IPv4/IPv6"), (4, "Non-IP"), (5, "Ethernet")]);
    GTPV2_SELEC_MODE = uint("gtpv2.selec_mode", "Selection Mode").vals(&SELM);
    GTPV2_TIMER_UNIT = uint("gtpv2.timer_unit", "Timer unit");
    GTPV2_TIMER_VALUE = uint("gtpv2.timer_value", "Timer value");
    GTPV2_ULI_EXT_MACRO_ENB_ID_FLG = boolean("gtpv2.uli_ext_macro_enb_id_flg", "Extended Macro eNodeB ID Present");
    GTPV2_ULI_MACRO_ENB_ID_FLG = boolean("gtpv2.uli_macro_enb_id_flg", "Macro eNodeB ID Present");
    GTPV2_ULI_LAI_FLG = boolean("gtpv2.uli_lai_flg", "LAI Present");
    GTPV2_ULI_ECGI_FLG = boolean("gtpv2.uli_ecgi_flg", "ECGI Present");
    GTPV2_ULI_TAI_FLG = boolean("gtpv2.uli_tai_flg", "TAI Present");
    GTPV2_ULI_RAI_FLG = boolean("gtpv2.uli_rai_flg", "RAI Present");
    GTPV2_ULI_SAI_FLG = boolean("gtpv2.uli_sai_flg", "SAI Present");
    GTPV2_ULI_CGI_FLG = boolean("gtpv2.uli_cgi_flg", "CGI Present");
    PFCP_VERSION = uint("pfcp.version", "Version");
    PFCP_SPARE_B4 = uint("pfcp.spare_b4", "Spare");
    PFCP_SPARE_B3 = uint("pfcp.spare_b3", "Spare");
    PFCP_FO_FLAG = boolean("pfcp.fo_flag", "Follow On (FO)");
    PFCP_MP_FLAG = boolean("pfcp.mp_flag", "Message Priority (MP)");
    PFCP_S = boolean("pfcp.s", "SEID (S)");
    PFCP_SOURCE_INTERFACE = uint("pfcp.source_interface", "Source Interface").vals(&[(0, "Access"), (1, "Core"), (2, "SGi-LAN/N6-LAN"), (3, "CP-function"), (4, "5G VN Internal")]);
    PFCP_DST_INTERFACE = uint("pfcp.dst_interface", "Interface").vals(&[(0, "Access"), (1, "Core"), (2, "SGi-LAN/N6-LAN"), (3, "CP-function"), (4, "5G VN Internal")]);
    PFCP_F_TEID_FLAGS_CH_ID = boolean("pfcp.f_teid_flags.ch_id", "CHID (CHOOSE_ID)");
    PFCP_F_TEID_FLAGS_CH = boolean("pfcp.f_teid_flags.ch", "CH (CHOOSE)");
    PFCP_F_TEID_FLAGS_V6 = boolean("pfcp.f_teid_flags.v6", "V6 (IPv6)");
    PFCP_F_TEID_FLAGS_V4 = boolean("pfcp.f_teid_flags.v4", "V4 (IPv4)");
    PFCP_SDF_FILTER_BID = boolean("pfcp.sdf_filter.bid", "BID (Bidirectional SDF Filter)");
    PFCP_SDF_FILTER_FL = boolean("pfcp.sdf_filter.fl", "FL (Flow Label)");
    PFCP_SDF_FILTER_SPI = boolean("pfcp.sdf_filter.spi", "SPI (Security Parameter Index)");
    PFCP_SDF_FILTER_TTC = boolean("pfcp.sdf_filter.ttc", "TTC (ToS Traffic Class)");
    PFCP_SDF_FILTER_FD = boolean("pfcp.sdf_filter.fd", "FD (Flow Description)");
    PFCP_GATE_STATUS_ULGATE = uint("pfcp.gate_status.ulgate", "UL Gate").vals(&[(0, "OPEN"), (1, "CLOSED"), (2, "CLOSED_RECOVERABLE")]);
    PFCP_GATE_STATUS_DLGATE = uint("pfcp.gate_status.dlgate", "DL Gate").vals(&[(0, "OPEN"), (1, "CLOSED"), (2, "CLOSED_RECOVERABLE")]);
    PFCP_REPORTING_TRIGGERS_FLAGS_LIUSA = boolean("pfcp.reporting_triggers_flags.liusa", "LIUSA (Linked Usage Reporting)");
    PFCP_REPORTING_TRIGGERS_FLAGS_DROTH = boolean("pfcp.reporting_triggers_flags.droth", "DROTH (Dropped DL Traffic Threshold)");
    PFCP_REPORTING_TRIGGERS_FLAGS_STOPT = boolean("pfcp.reporting_triggers_flags.stopt", "STOPT (Stop of Traffic)");
    PFCP_REPORTING_TRIGGERS_FLAGS_START = boolean("pfcp.reporting_triggers_flags.start", "START (Start of Traffic)");
    PFCP_REPORTING_TRIGGERS_FLAGS_QUHTI = boolean("pfcp.reporting_triggers_flags.quhti", "QUHTI (Quota Holding Time)");
    PFCP_REPORTING_TRIGGERS_FLAGS_TIMTH = boolean("pfcp.reporting_triggers_flags.timth", "TIMTH (Time Threshold)");
    PFCP_REPORTING_TRIGGERS_FLAGS_VOLTH = boolean("pfcp.reporting_triggers_flags.volth", "VOLTH (Volume Threshold)");
    PFCP_REPORTING_TRIGGERS_FLAGS_PERIO = boolean("pfcp.reporting_triggers_flags.perio", "PERIO (Periodic Reporting)");
    PFCP_REPORTING_TRIGGERS_FLAGS_QUVTI = boolean("pfcp.reporting_triggers_flags.quvti", "QUVTI (Quota Validity Time)");
    PFCP_REPORTING_TRIGGERS_FLAGS_IPMJL = boolean("pfcp.reporting_triggers_flags.ipmjl", "IPMJL (IP Multicast Join/Leave)");
    PFCP_REPORTING_TRIGGERS_FLAGS_EVEQU = boolean("pfcp.reporting_triggers_flags.evequ", "EVEQU (Event Quota)");
    PFCP_REPORTING_TRIGGERS_FLAGS_EVETH = boolean("pfcp.reporting_triggers_flags.eveth", "EVETH (Event Threshold)");
    PFCP_REPORTING_TRIGGERS_FLAGS_MACAR = boolean("pfcp.reporting_triggers_flags.macar", "MACAR (MAC Addresses Reporting)");
    PFCP_REPORTING_TRIGGERS_FLAGS_ENVCL = boolean("pfcp.reporting_triggers_flags.envcl", "ENVCL (Envelope Closure)");
    PFCP_REPORTING_TRIGGERS_FLAGS_TIMQU = boolean("pfcp.reporting_triggers_flags.timqu", "TIMQU (Time Quota)");
    PFCP_REPORTING_TRIGGERS_FLAGS_VOLQU = boolean("pfcp.reporting_triggers_flags.volqu", "VOLQU (Volume Quota)");
    PFCP_REPORTING_TRIGGERS_FLAGS_UPINT = boolean("pfcp.reporting_triggers_flags.upint", "UPINT (User Plane Inactivity Timer)");
    PFCP_REPORTING_TRIGGERS_FLAGS_REEMR = boolean("pfcp.reporting_triggers_flags.reemr", "REEMR (REport the End Marker Reception)");
    PFCP_REPORT_TYPE_UISR = boolean("pfcp.report_type.uisr", "UISR (UP Initiated Session Request)");
    PFCP_REPORT_TYPE_SESR = boolean("pfcp.report_type.sesr", "SESR (Session Report)");
    PFCP_REPORT_TYPE_TMIR = boolean("pfcp.report_type.tmir", "TMIR (TSC Management Information Report)");
    PFCP_REPORT_TYPE_UPIR = boolean("pfcp.report_type.upir", "UPIR (User Plane Inactivity Report)");
    PFCP_REPORT_TYPE_ERIR = boolean("pfcp.report_type.erir", "ERIR (Error Indication Report)");
    PFCP_REPORT_TYPE_USAR = boolean("pfcp.report_type.usar", "USAR (Usage Report)");
    PFCP_REPORT_TYPE_DLDR = boolean("pfcp.report_type.dldr", "DLDR (Downlink Data Report)");
    PFCP_UP_FUNCTION_FEATURES_TREU = boolean("pfcp.up_function_features.treu", "TREU");
    PFCP_UP_FUNCTION_FEATURES_HEEU = boolean("pfcp.up_function_features.heeu", "HEEU");
    PFCP_UP_FUNCTION_FEATURES_PFDM = boolean("pfcp.up_function_features.pfdm", "PFDM");
    PFCP_UP_FUNCTION_FEATURES_FTUP = boolean("pfcp.up_function_features.ftup", "FTUP");
    PFCP_UP_FUNCTION_FEATURES_TRST = boolean("pfcp.up_function_features.trst", "TRST");
    PFCP_UP_FUNCTION_FEATURES_DLBD = boolean("pfcp.up_function_features.dlbd", "DLBD");
    PFCP_UP_FUNCTION_FEATURES_DDND = boolean("pfcp.up_function_features.ddnd", "DDND");
    PFCP_UP_FUNCTION_FEATURES_BUCP = boolean("pfcp.up_function_features.bucp", "BUCP");
    PFCP_UP_FUNCTION_FEATURES_EPFAR = boolean("pfcp.up_function_features.epfar", "EPFAR");
    PFCP_UP_FUNCTION_FEATURES_PFDE = boolean("pfcp.up_function_features.pfde", "PFDE");
    PFCP_UP_FUNCTION_FEATURES_FRRT = boolean("pfcp.up_function_features.frrt", "FRRT");
    PFCP_UP_FUNCTION_FEATURES_TRACE = boolean("pfcp.up_function_features.trace", "TRACE");
    PFCP_UP_FUNCTION_FEATURES_QUOAC = boolean("pfcp.up_function_features.quoac", "QUOAC");
    PFCP_UP_FUNCTION_FEATURES_UDBC = boolean("pfcp.up_function_features.udbc", "UDBC");
    PFCP_UP_FUNCTION_FEATURES_PDIU = boolean("pfcp.up_function_features.pdiu", "PDIU");
    PFCP_UP_FUNCTION_FEATURES_EMPU = boolean("pfcp.up_function_features.empu", "EMPU");
    PFCP_UP_FUNCTION_FEATURES_GCOM = boolean("pfcp.up_function_features.gcom", "GCOM");
    PFCP_UP_FUNCTION_FEATURES_BUNDL = boolean("pfcp.up_function_features.bundl", "BUNDL");
    PFCP_UP_FUNCTION_FEATURES_MTE_N4 = boolean("pfcp.up_function_features.mte_n4", "MTE N4");
    PFCP_UP_FUNCTION_FEATURES_MNOP = boolean("pfcp.up_function_features.mnop", "MNOP");
    PFCP_UP_FUNCTION_FEATURES_SSET = boolean("pfcp.up_function_features.sset", "SSET");
    PFCP_UP_FUNCTION_FEATURES_UEIP = boolean("pfcp.up_function_features.ueip", "UEIP");
    PFCP_UP_FUNCTION_FEATURES_ADPDP = boolean("pfcp.up_function_features.adpdp", "ADPDP");
    PFCP_UP_FUNCTION_FEATURES_DPDRA = boolean("pfcp.up_function_features.dpdra", "DPDRA");
    PFCP_UP_FUNCTION_FEATURES_MPTCP = boolean("pfcp.up_function_features.mptcp", "MPTCP");
    PFCP_UP_FUNCTION_FEATURES_TSN = boolean("pfcp.up_function_features.tsn", "TSN");
    PFCP_UP_FUNCTION_FEATURES_IP6PL = boolean("pfcp.up_function_features.ip6pl", "IP6PL");
    PFCP_UP_FUNCTION_FEATURES_IPTV = boolean("pfcp.up_function_features.iptv", "IPTV");
    PFCP_UP_FUNCTION_FEATURES_NORP = boolean("pfcp.up_function_features.norp", "NORP");
    PFCP_UP_FUNCTION_FEATURES_VTIME = boolean("pfcp.up_function_features.vtime", "VTIME");
    PFCP_UP_FUNCTION_FEATURES_RTTL = boolean("pfcp.up_function_features.rttl", "RTTL");
    PFCP_UP_FUNCTION_FEATURES_MPAS = boolean("pfcp.up_function_features.mpas", "MPAS");
    PFCP_APPLY_ACTION_DFRT = boolean("pfcp.apply_action.dfrt", "DFRT (Duplicate for Redundant Transmission)");
    PFCP_APPLY_ACTION_IPMD = boolean("pfcp.apply_action.ipmd", "IPMD (IP Multicast Deny)");
    PFCP_APPLY_ACTION_IPMA = boolean("pfcp.apply_action.ipma", "IPMA (IP Multicast Accept)");
    PFCP_APPLY_ACTION_DUPL = boolean("pfcp.apply_action.dupl", "DUPL (Duplicate)");
    PFCP_APPLY_ACTION_NOCP = boolean("pfcp.apply_action.nocp", "NOCP (Notify the CP function)");
    PFCP_APPLY_ACTION_BUFF = boolean("pfcp.apply_action.buff", "BUFF (Buffer)");
    PFCP_APPLY_ACTION_FORW = boolean("pfcp.apply_action.forw", "FORW (Forward)");
    PFCP_APPLY_ACTION_DROP = boolean("pfcp.apply_action.drop", "DROP (Drop)");
    PFCP_APPLY_ACTION_MBSU = boolean("pfcp.apply_action.mbsu", "MBSU (Forward and replicate MBS data using Unicast transport)");
    PFCP_APPLY_ACTION_FSSM = boolean("pfcp.apply_action.fssm", "FSSM (Forward packets to lower layer SSM)");
    PFCP_APPLY_ACTION_DDPN = boolean("pfcp.apply_action.ddpn", "DDPN (Discared Downlink Packet Notification)");
    PFCP_APPLY_ACTION_BDPN = boolean("pfcp.apply_action.bdpn", "BDPN (Buffered Downlink Packet Notification)");
    PFCP_APPLY_ACTION_EDRT = boolean("pfcp.apply_action.edrt", "EDRT (Eliminate Duplicate Packets for Redundant Transmission)");
    PFCP_TIMER_UNIT = uint("pfcp.timer_unit", "Timer unit");
    PFCP_TIMER_VALUE = uint("pfcp.timer_value", "Timer value");
    PFCP_F_SEID_FLAGS_V4 = boolean("pfcp.f_seid_flags.v4", "V4 (IPv4)");
    PFCP_F_SEID_FLAGS_V6 = boolean("pfcp.f_seid_flags.v6", "V6 (IPv6)");
    PFCP_MEASUREMENT_METHOD_FLAGS_EVENT = boolean("pfcp.measurement_method_flags.event", "EVENT (Event)");
    PFCP_MEASUREMENT_METHOD_FLAGS_VOLUME = boolean("pfcp.measurement_method_flags.volume", "VOLUM (Volume)");
    PFCP_MEASUREMENT_METHOD_FLAGS_DURAT = boolean("pfcp.measurement_method_flags.durat", "DURAT (Duration)");
    PFCP_USAGE_REPORT_TRIGGER_IMMER = boolean("pfcp.usage_report_trigger.immer", "IMMER (Immediate Report)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_DROTH = boolean("pfcp.usage_report_trigger_flags.droth", "DROTH (Dropped DL Traffic Threshold)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_STOPT = boolean("pfcp.usage_report_trigger_flags.stopt", "STOPT (Stop of Traffic)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_START = boolean("pfcp.usage_report_trigger_flags.start", "START (Start of Traffic)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_QUHTI = boolean("pfcp.usage_report_trigger_flags.quhti", "QUHTI (Quota Holding Time)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_TIMTH = boolean("pfcp.usage_report_trigger_flags.timth", "TIMTH (Time Threshold)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_VOLTH = boolean("pfcp.usage_report_trigger_flags.volth", "VOLTH (Volume Threshold)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_PERIO = boolean("pfcp.usage_report_trigger_flags.perio", "PERIO (Periodic Reporting)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_EVETH = boolean("pfcp.usage_report_trigger_flags.eveth", "EVETH (Event Threshold)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_MACAR = boolean("pfcp.usage_report_trigger_flags.macar", "MACAR (MAC Addresses Reporting)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_ENVCL = boolean("pfcp.usage_report_trigger_flags.envcl", "ENVCL (Envelope Closure)");
    PFCP_USAGE_REPORT_TRIGGER_MONIT = boolean("pfcp.usage_report_trigger.monit", "MONIT (Monitoring Time)");
    PFCP_USAGE_REPORT_TRIGGER_TERM = boolean("pfcp.usage_report_trigger.term", "TERMR (Termination Report)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_LIUSA = boolean("pfcp.usage_report_trigger_flags.liusa", "LIUSA (Linked Usage Reporting)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_TIMQU = boolean("pfcp.usage_report_trigger_flags.timqu", "TIMQU (Time Quota)");
    PFCP_USAGE_REPORT_TRIGGER_FLAGS_VOLQU = boolean("pfcp.usage_report_trigger_flags.volqu", "VOLQU (Volume Quota)");
    PFCP_URR_ID_FLG = boolean("pfcp.urr_id_flg", "Allocation type");
    PFCP_URR_ID = uint("pfcp.urr_id", "URR ID");
    PFCP_FAR_ID_FLG = boolean("pfcp.far_id_flg", "Allocation type");
    PFCP_FAR_ID = uint("pfcp.far_id", "FAR ID");
    PFCP_QER_ID_FLG = boolean("pfcp.qer_id_flg", "Allocation type");
    PFCP_QER_ID = uint("pfcp.qer_id", "QER ID");
    PFCP_UE_IP_ADDRESS_FLAG_V6PL = boolean("pfcp.ue_ip_address_flag.v6pl", "IPV6PL");
    PFCP_UE_IP_ADDRESS_FLAG_CHV6 = boolean("pfcp.ue_ip_address_flag.chv6", "CHV6");
    PFCP_UE_IP_ADDRESS_FLAG_CHV4 = boolean("pfcp.ue_ip_address_flag.chv4", "CHV4");
    PFCP_UE_IP_ADDRESS_FLAG_V6D = boolean("pfcp.ue_ip_address_flag.v6d", "IPv6D");
    PFCP_UE_IP_ADDRESS_FLAG_SD = boolean("pfcp.ue_ip_address_flag.sd", "S/D");
    PFCP_UE_IP_ADDRESS_FLAG_V4 = boolean("pfcp.ue_ip_address_flag.v4", "V4 (IPv4)");
    PFCP_UE_IP_ADDRESS_FLAG_V6 = boolean("pfcp.ue_ip_address_flag.v6", "V6 (IPv6)");
    PFCP_RQI_FLAG = boolean("pfcp.rqi_flag", "RQI");
    PFCP_QFI_VALUE = hex("pfcp.qfi_value", "QFI", 2);
    GTP_SEQ_NUMBER = uint("gtp.seq_number", "Sequence number").disp(Disp::HexDec(4));
    GTP_FLOW_LABEL = hex("gtp.flow_label", "Flow label", 4);
    GTP_SNDCP_NUMBER = hex("gtp.sndcp_number", "SNDCP N-PDU LLC Number", 2);
    GTP_EXT_HDR_UDP_PORT = uint("gtp.ext_hdr.udp_port", "UDP Port");
    GTP_EXT_HDR_PDCP_SN = uint("gtp.ext_hdr.pdcp_sn", "PDCP Sequence Number");
    GTP_LAC = uint("gtp.lac", "Location Area Code (LAC)");
    GTP_RAI_RAC = uint("gtp.rai_rac", "Routing Area Code (RAC)");
    GTP_RAND = bytes("gtp.rand", "RAND");
    GTP_SRES = bytes("gtp.sres", "SRES");
    GTP_KC = bytes("gtp.kc", "Kc");
    GTP_RAB_GTP_DN = uint("gtp.rab_gtp_dn", "Downlink GTP-U seq number");
    GTP_RAB_GTP_UP = uint("gtp.rab_gtp_up", "Uplink GTP-U seq number");
    GTP_RAB_PDU_DN = uint("gtp.rab_pdu_dn", "Downlink next PDCP-PDU seq number");
    GTP_RAB_PDU_UP = uint("gtp.rab_pdu_up", "Uplink next PDCP-PDU seq number");
    GTP_USER_IPV4 = ipv4("gtp.user_ipv4", "End user address IPv4");
    GTP_USER_IPV6 = ipv6("gtp.user_ipv6", "End user address IPv6");
    GTP_CGI_CI = uint("gtp.cgi_ci", "Cell ID (CI)");
    GTP_SAI_SAC = uint("gtp.sai_sac", "Service Area Code (SAC)");
    GTP_EXT_ID = uint("gtp.ext_id", "Extension identifier");
    GTP_EXT_VAL = bytes("gtp.ext_val", "Extension value");
    GTPV2_TEID = uint("gtpv2.teid", "Tunnel Endpoint Identifier").disp(Disp::HexDec(8));
    GTPV2_IE_TYPE = uint("gtpv2.ie_type", "IE Type").vals(&V2IE);
    GTPV2_IE_LEN = uint("gtpv2.ie_len", "IE Length");
    GTPV2_CAUSE = uint("gtpv2.cause", "Cause").vals(&[(0, "Reserved"), (2, "Local Detach"), (3, "Complete Detach"), (4, "RAT changed from 3GPP to Non-3GPP"), (5, "ISR deactivation"), (6, "Error Indication received from RNC/eNodeB/S4-SGSN"), (7, "IMSI Detach Only"), (8, "Reactivation Requested"), (9, "PDN reconnection to this APN disallowed"), (10, "Access changed from Non-3GPP to 3GPP"), (11, "PDN connection inactivity timer expires"), (16, "Request accepted"), (17, "Request accepted partially"), (18, "New PDN type due to network preference"), (19, "New PDN type due to single address bearer only"), (64, "Context Not Found"), (65, "Invalid Message Format"), (66, "Version not supported by next peer"), (67, "Invalid length"), (68, "Service not supported"), (69, "Mandatory IE incorrect"), (70, "Mandatory IE missing"), (72, "System failure"), (73, "No resources available"), (74, "Semantic error in the TFT operation"), (75, "Syntactic error in the TFT operation"), (76, "Semantic errors in packet filter(s)"), (77, "Syntactic errors in packet filter(s)"), (78, "Missing or unknown APN"), (80, "GRE key not found"), (81, "Relocation failure"), (82, "Denied in RAT"), (83, "Preferred PDN type not supported"), (84, "All dynamic addresses are occupied"), (85, "UE context without TFT already activated"), (86, "Protocol type not supported"), (87, "UE not responding"), (88, "UE refuses"), (89, "Service denied"), (90, "Unable to page UE"), (91, "No memory available"), (92, "User authentication failed"), (93, "APN access denied - no subscription"), (94, "Request rejected (reason not specified)"), (95, "P-TMSI Signature mismatch"), (96, "IMSI/IMEI not known"), (97, "Semantic error in the TAD operation"), (98, "Syntactic error in the TAD operation"), (100, "Remote peer not responding"), (101, "Collision with network initiated request"), (102, "Unable to page UE due to Suspension"), (103, "Conditional IE missing")]);
    GTPV2_CAUSE_OFF_IE_T = uint("gtpv2.cause_off_ie_t", "Type of the offending IE");
    GTPV2_REC = uint("gtpv2.rec", "Restart Counter");
    GTPV2_AMBR_UP = uint("gtpv2.ambr_up", "AMBR Uplink (Aggregate Maximum Bit Rate for Uplink)");
    GTPV2_AMBR_DOWN = uint("gtpv2.ambr_down", "AMBR Downlink (Aggregate Maximum Bit Rate for Downlink)");
    GTPV2_PDN_IPV6_LEN = uint("gtpv2.pdn_ipv6_len", "IPv6 Prefix Length");
    GTPV2_PDN_ADDR_AND_PREFIX_IPV6 = ipv6("gtpv2.pdn_addr_and_prefix.ipv6", "PDN Address and Prefix(IPv6)");
    GTPV2_BEARER_QOS_LABEL_QCI = uint("gtpv2.bearer_qos_label_qci", "Label (QCI)");
    GTPV2_BEARER_QOS_MBR_UP = uint("gtpv2.bearer_qos_mbr_up", "Maximum Bit Rate For Uplink");
    GTPV2_BEARER_QOS_MBR_DOWN = uint("gtpv2.bearer_qos_mbr_down", "Maximum Bit Rate For Downlink");
    GTPV2_BEARER_QOS_GBR_UP = uint("gtpv2.bearer_qos_gbr_up", "Guaranteed Bit Rate For Uplink");
    GTPV2_BEARER_QOS_GBR_DOWN = uint("gtpv2.bearer_qos_gbr_down", "Guaranteed Bit Rate For Downlink");
    GTPV2_FLOW_QOS_LABEL_QCI = uint("gtpv2.flow_qos_label_qci", "Label (QCI)");
    GTPV2_FLOW_QOS_MBR_UP = uint("gtpv2.flow_qos_mbr_up", "Maximum Bit Rate For Uplink");
    GTPV2_FLOW_QOS_MBR_DOWN = uint("gtpv2.flow_qos_mbr_down", "Maximum Bit Rate For Downlink");
    GTPV2_FLOW_QOS_GBR_UP = uint("gtpv2.flow_qos_gbr_up", "Guaranteed Bit Rate For Uplink");
    GTPV2_FLOW_QOS_GBR_DOWN = uint("gtpv2.flow_qos_gbr_down", "Guaranteed Bit Rate For Downlink");
    GTPV2_RAT_TYPE = uint("gtpv2.rat_type", "RAT Type").vals(&[(0, "Reserved"), (1, "UTRAN"), (2, "GERAN"), (3, "WLAN"), (4, "GAN"), (5, "HSPA Evolution"), (6, "EUTRAN (WB-E-UTRAN)"), (7, "Virtual"), (8, "EUTRAN-NB-IoT"), (9, "LTE-M"), (10, "NR")]);
    GTPV2_F_TEID_GRE_KEY = uint("gtpv2.f_teid_gre_key", "TEID/GRE Key").disp(Disp::HexDec(8));
    GTPV2_F_TEID_IPV4 = ipv4("gtpv2.f_teid_ipv4", "F-TEID IPv4");
    GTPV2_F_TEID_IPV6 = ipv6("gtpv2.f_teid_ipv6", "F-TEID IPv6");
    GTPV2_DELAY_VALUE = uint("gtpv2.delay_value", "Delay Value (In integer multiples of 50 milliseconds or zero)");
    GTPV2_CHARGING_ID = uint("gtpv2.charging_id", "Charging id");
    GTPV2_CHARGING_CHARACTERISTIC = hex("gtpv2.charging_characteristic", "Charging Characteristic", 4);
    GTPV2_PTI = uint("gtpv2.pti", "Procedure Transaction Id");
    GTPV2_PORT_NUMBER = uint("gtpv2.port_number", "Port Number");
    GTPV2_APN_REST = uint("gtpv2.apn_rest", "APN Restriction");
    GTPV2_NODE_TYPE = uint("gtpv2.node_type", "Node Type");
    GTPV2_DETACH_TYPE = uint("gtpv2.detach_type", "Detach Type");
    GTPV2_ULI_CGI_LAC = uint("gtpv2.uli_cgi_lac", "Location Area Code").disp(Disp::HexDec(4));
    GTPV2_ULI_CGI_CI = uint("gtpv2.uli_cgi_ci", "Cell Identity");
    GTPV2_SAI_LAC = uint("gtpv2.sai_lac", "Location Area Code").disp(Disp::HexDec(4));
    GTPV2_SAI_SAC = uint("gtpv2.sai_sac", "Service Area Code").disp(Disp::HexDec(4));
    GTPV2_RAI_LAC = uint("gtpv2.rai_lac", "Location Area Code").disp(Disp::HexDec(4));
    GTPV2_RAI_RAC = uint("gtpv2.rai_rac", "Routing Area Code").disp(Disp::HexDec(2));
    GTPV2_TAI_TAC = uint("gtpv2.tai_tac", "Tracking Area Code").disp(Disp::HexDec(4));
    GTPV2_ULI_LAI_LAC = uint("gtpv2.uli_lai_lac", "Location Area Code (LAC)").disp(Disp::HexDec(4));
    PFCP_SEID = hex("pfcp.seid", "SEID", 16);
    PFCP_IE_TYPE = uint("pfcp.ie_type", "IE Type").vals_fn(pf_ie);
    PFCP_IE_LEN = uint("pfcp.ie_len", "IE Length");
    PFCP_ENTERPRISE_ID = uint("pfcp.enterprise_id", "Enterprise ID");
    PFCP_CAUSE = uint("pfcp.cause", "Cause").vals(&[(0, "Reserved"), (1, "Request accepted(success)"), (2, "More Usage Report to send"), (64, "Request rejected(reason not specified)"), (65, "Session context not found"), (66, "Mandatory IE missing"), (67, "Conditional IE missing"), (68, "Invalid length"), (69, "Mandatory IE incorrect"), (70, "Invalid Forwarding Policy"), (71, "Invalid F-TEID allocation option"), (72, "No established PFCP Association"), (73, "Rule creation/modification Failure"), (74, "PFCP entity in congestion"), (75, "No resources available"), (76, "Service not supported"), (77, "System failure"), (78, "Redirection Requested"), (79, "All dynamic addresses are occupied")]);
    PFCP_F_TEID_CHOOSE_ID = bytes("pfcp.f_teid.choose_id", "Choose Id");
    PFCP_F_TEID_TEID = hex("pfcp.f_teid.teid", "TEID", 8);
    PFCP_F_TEID_IPV4_ADDR = ipv4("pfcp.f_teid.ipv4_addr", "IPv4 address");
    PFCP_F_TEID_IPV6_ADDR = ipv6("pfcp.f_teid.ipv6_addr", "IPv6 address");
    PFCP_FLOW_DESC_LEN = uint("pfcp.flow_desc_len", "Length of Flow Description");
    PFCP_FLOW_DESC = string("pfcp.flow_desc", "Flow Description");
    PFCP_SPI = hex("pfcp.spi", "Security Parameter Index", 8);
    PFCP_SDF_FILTER_ID = uint("pfcp.sdf_filter_id", "SDF Filter ID");
    PFCP_UL_MBR = uint("pfcp.ul_mbr", "UL MBR");
    PFCP_DL_MBR = uint("pfcp.dl_mbr", "DL MBR");
    PFCP_UL_GBR = uint("pfcp.ul_gbr", "UL GBR");
    PFCP_DL_GBR = uint("pfcp.dl_gbr", "DL GBR");
    PFCP_QER_CORRELATION_ID = uint("pfcp.qer_correlation_id", "QER Correlation ID");
    PFCP_PRECEDENCE = uint("pfcp.precedence", "Precedence");
    PFCP_TIME_THRESHOLD = uint("pfcp.time_threshold", "Time Threshold");
    PFCP_INACTIVITY_DETECTION_TIME = uint("pfcp.inactivity_detection_time", "Inactivity Detection Time");
    PFCP_OFFENDING_IE = uint("pfcp.offending_ie", "Type of the offending IE");
    PFCP_DL_DATA_NOTIFICATION_DELAY = uint("pfcp.dl_data_notification_delay", "Delay Value");
    PFCP_SEQUENCE_NUMBER = uint("pfcp.sequence_number", "Sequence Number");
    PFCP_METRIC = uint("pfcp.metric", "Metric");
    PFCP_PDR_ID = uint("pfcp.pdr_id", "Rule ID");
    PFCP_F_SEID_IPV4 = ipv4("pfcp.f_seid.ipv4", "IPv4 address");
    PFCP_F_SEID_IPV6 = ipv6("pfcp.f_seid.ipv6", "IPv6 address");
    PFCP_MEASUREMENT_PERIOD = uint("pfcp.measurement_period", "Measurement Period");
    PFCP_DURATION_MEASUREMENT = uint("pfcp.duration_measurement", "Duration");
    PFCP_QUOTA_HOLDING_TIME = uint("pfcp.quota_holding_time", "Quota Holding Time");
    PFCP_TIME_QUOTA = uint("pfcp.time_quota", "Time Quota");
    PFCP_OUTER_HDR_CREATION_TEID = hex("pfcp.outer_hdr_creation.teid", "TEID", 8);
    PFCP_OUTER_HDR_CREATION_IPV4 = ipv4("pfcp.outer_hdr_creation.ipv4", "IPv4 Address");
    PFCP_OUTER_HDR_CREATION_IPV6 = ipv6("pfcp.outer_hdr_creation.ipv6", "IPv6 Address");
    PFCP_OUTER_HDR_CREATION_PORT = uint("pfcp.outer_hdr_creation.port", "Port Number");
    PFCP_BAR_ID = uint("pfcp.bar_id", "BAR ID");
    PFCP_OUT_HDR_DESC = uint("pfcp.out_hdr_desc", "Outer Header Removal Description").vals(&[(0, "GTP-U/UDP/IPv4"), (1, "GTP-U/UDP/IPv6"), (2, "UDP/IPv4"), (3, "UDP/IPv6"), (4, "IPv4"), (5, "IPv6"), (6, "GTP-U/UDP/IP"), (7, "VLAN S-TAG"), (8, "S-TAG and C-TAG")]);
    PFCP_UE_IP_ADDR_IPV4 = ipv4("pfcp.ue_ip_addr_ipv4", "IPv4 address");
    PFCP_UE_IP_ADDR_IPV6 = ipv6("pfcp.ue_ip_addr_ipv6", "IPv6 address");
    PFCP_UE_IP_ADDR_IPV6_PREFIX = uint("pfcp.ue_ip_addr_ipv6_prefix", "IPv6 Prefix Delegation Bits");
    PFCP_UR_SEQN = uint("pfcp.ur_seqn", "UR-SEQN");
    PFCP_USER_PLANE_INACTIVITY_TIME = uint("pfcp.user_plane_inactivity_time", "User Plane Inactivity Timer");
    PFCP_TRAFFIC_ENDPOINT_ID = uint("pfcp.traffic_endpoint_id", "Traffic Endpoint ID");
    PFCP_QUERY_URR_REFERENCE = uint("pfcp.query_urr_reference", "Query URR Reference");
    PFCP_AVERAGING_WINDOW = uint("pfcp.averaging_window", "Averaging Window");
    GTP = proto("gtp", "GPRS Tunneling Protocol", "GTP");
    GTPV2 = proto("gtpv2", "GPRS Tunneling Protocol V2", "GTPv2");
    PFCP = proto("pfcp", "Packet Forwarding Control Protocol", "PFCP");
    E212_IMSI = string("e212.imsi", "IMSI");
    E212_MCC = string("e212.mcc", "Mobile Country Code (MCC)");
    E212_MNC = string("e212.mnc", "Mobile Network Code (MNC)");
    GTPPRIME = proto("gtpprime", "GPRS Tunneling Protocol Prime", "GTP");
    GTP_FLAGS = hex("gtp.flags", "Flags", 2);
    GTP_FLAGS_RESERVED = uint("gtp.flags.reserved", "Reserved");
    GTP_MESSAGE = hex("gtp.message", "Message Type", 2).vals_fn(v1_msg);
    GTP_LENGTH = uint("gtp.length", "Length");
    GTP_TID = string("gtp.tid", "TID");
    GTP_TEID = uint("gtp.teid", "TEID").disp(Disp::HexDec(8));
    GTP_NPDU_NUMBER = hex("gtp.npdu_number", "N-PDU Number", 2);
    GTP_EXT_HDR_NEXT = hex("gtp.ext_hdr.next", "Next extension header type", 2).vals(&[(0, "No more extension headers"), (1, "MBMS support indication"), (2, "MS Info Change Reporting support indication"), (0x20, "Service Class Indicator"), (0x40, "UDP Port number"), (0x81, "RAN Container"), (0x82, "Long PDCP PDU number"), (0x83, "Xw RAN Container"), (0x84, "NR RAN Container"), (0x85, "PDU Session container"), (0xc0, "PDCP PDU number"), (0xc1, "Suspend Request"), (0xc2, "Suspend Response")]);
    GTP_EXT_HDR = none("gtp.ext_hdr", "Extension header");
    GTP_EXT_HDR_LENGTH = uint("gtp.ext_hdr.length", "Extension Header Length");
    GTP_EXT_HDR_RAN_CONT = bytes("gtp.ext_hdr.ran_cont", "RAN Container");
    GTP_EXT_HDR_XW_RAN_CONT = bytes("gtp.ext_hdr.xw_ran_cont", "Xw RAN Container");
    GTP_EXT_HDR_PDU_SES_CON_PDU_TYPE = uint("gtp.ext_hdr.pdu_ses_con.pdu_type", "PDU Type").vals(&[(0, "DL PDU SESSION INFORMATION"), (1, "UL PDU SESSION INFORMATION")]);
    GTP_EXT_HDR_PDU_SES_CONT_DL_QFI_SN = uint("gtp.ext_hdr.pdu_ses_cont.dl_qfi_sn", "DL QFI Sequence Number");
    GTP_CAUSE = uint("gtp.cause", "Cause").vals(&[(0, "Request IMSI"), (1, "Request IMEI"), (2, "Request IMSI and IMEI"), (3, "No identity needed"), (4, "MS refuses"), (5, "MS is not GPRS responding"), (128, "Request accepted"), (129, "New PDP type due to network preference"), (130, "New PDP type due to single address bearer only"), (192, "Non-existent"), (193, "Invalid message format"), (194, "IMSI not known"), (195, "MS is GPRS detached"), (196, "MS is not GPRS responding"), (197, "MS refuses"), (198, "Version not supported"), (199, "No resource available"), (200, "Service not supported"), (201, "Mandatory IE incorrect"), (202, "Mandatory IE missing"), (203, "Optional IE incorrect"), (204, "System failure"), (205, "Roaming restriction"), (206, "P-TMSI signature mismatch"), (207, "GPRS connection suspended"), (208, "Authentication failure"), (209, "User authentication failed"), (210, "Context not found"), (211, "All PDP dynamic addresses are occupied"), (212, "No memory is available"), (213, "Relocation failure"), (214, "Unknown mandatory extension header"), (215, "Semantic error in the TFT operation"), (216, "Syntactic error in the TFT operation"), (219, "Missing or unknown APN"), (220, "Unknown PDP address or PDP type"), (221, "PDP context without TFT already activated")]);
    E212_RAI_MCC = string("e212.rai.mcc", "Mobile Country Code (MCC)");
    E212_RAI_MNC = string("e212.rai.mnc", "Mobile Network Code (MNC)");
    GTP_TLLI = hex("gtp.tlli", "TLLI", 8);
    GTP_PTMSI = uint("gtp.ptmsi", "P-TMSI").disp(Disp::DecHex(8));
    GTP_REORDER = boolean("gtp.reorder", "Reordering required");
    GTP_MAP_CAUSE = uint("gtp.map_cause", "MAP cause");
    GTP_PTMSI_SIG = hex("gtp.ptmsi_sig", "P-TMSI Signature", 6);
    GTP_RECOVERY = uint("gtp.recovery", "Recovery");
    GTP_MS_VALID = boolean("gtp.ms_valid", "MS validated");
    GTP_SEL_MODE = uint("gtp.sel_mode", "Selection mode").vals(&[(0, "MS or network provided APN, subscription verified"), (1, "MS provided APN, subscription not verified"), (2, "Network provided APN, subscription not verified"), (3, "For future use")]);
    GTP_EXT_FLOW_LABEL = hex("gtp.ext_flow_label", "Flow Label Data I", 4);
    GTP_FLOW_SIG = hex("gtp.flow_sig", "Flow label Signalling", 4);
    GTP_TEID_DATA = uint("gtp.teid_data", "TEID Data I").disp(Disp::HexDec(8));
    GTP_TEID_CP = uint("gtp.teid_cp", "TEID Control Plane").disp(Disp::HexDec(8));
    GTP_NSAPI = uint("gtp.nsapi", "NSAPI");
    GTP_TEID_II = uint("gtp.teid_ii", "TEID Data II").disp(Disp::HexDec(8));
    GTP_TEAR_IND = boolean("gtp.tear_ind", "Teardown Indicator");
    GTP_MS_REASON = uint("gtp.ms_reason", "MS not reachable reason");
    GTP_RANAP_CAUSE = uint("gtp.ranap_cause", "RANAP cause");
    GTP_RP_SMS = uint("gtp.rp_sms", "Radio Priority SMS");
    GTP_RP = uint("gtp.rp", "Radio Priority");
    GTP_PKT_FLOW_ID = uint("gtp.pkt_flow_id", "Packet Flow ID");
    GTP_CHRG_CHAR = uint("gtp.chrg_char", "Charging characteristics");
    GTP_TRACE_REF = hex("gtp.trace_ref", "Trace reference", 4);
    GTP_TRACE_TYPE = hex("gtp.trace_type", "Trace type", 4);
    GTP_TR_COMM = uint("gtp.tr_comm", "Packet transfer command");
    GTP_CHRG_ID = uint("gtp.chrg_id", "Charging ID").disp(Disp::HexDec(8));
    GTP_NUM_EXT_HDR_TYPES = uint("gtp.num_ext_hdr_types", "Number of Extension Header Types in list (i.e., length)");
    GTP_EXT_HDR_TYPE = uint("gtp.ext_hdr_type", "Extension Header Type");
    GTP_IE_ID = uint("gtp.ie_id", "IE Id");
    GTP_APN_LENGTH = uint("gtp.apn_length", "APN length");
    GTP_GSN_ADDRESS_LENGTH = uint("gtp.gsn_address_length", "GSN address length");
    GTP_QOS_UMTS_LENGTH = uint("gtp.qos_umts_length", "Length");
    GTP_TFT_LENGTH = uint("gtp.tft_length", "TFT length");
    GTP_NODE_ADDRESS_LENGTH = uint("gtp.node_address_length", "Node address length");
    GTP_EXT_LENGTH = uint("gtp.ext_length", "Length");
    GTP_USER_ADDR_PDP_ORG = uint("gtp.user_addr_pdp_org", "PDP type organization").vals(&[(0, "ETSI"), (1, "IETF")]);
    GTP_USER_ADDR_PDP_TYPE = hex("gtp.user_addr_pdp_type", "PDP type number", 2).vals(&[(1, "PPP"), (0x21, "IPv4"), (0x57, "IPv6"), (0x8d, "IPv4v6")]);
    GTP_APN = string("gtp.apn", "APN");
    GTP_GSN_IPV4 = ipv4("gtp.gsn_ipv4", "GSN address IPv4");
    GTP_GSN_IPV6 = ipv6("gtp.gsn_ipv6", "GSN address IPv6");
    E164_MSISDN = string("e164.msisdn", "E.164 number (MSISDN)");
    GTP_QOS_AL_RET_PRIORITY = uint("gtp.qos_al_ret_priority", "Allocation/Retention priority");
    GTP_EXT_APN_RES = uint("gtp.ext_apn_res", "Restriction Type");
    GTP_EXT_RAT_TYPE = uint("gtp.ext_rat_type", "RAT Type").vals(&[(0, "Reserved"), (1, "UTRAN"), (2, "GERAN"), (3, "WLAN"), (4, "GAN"), (5, "HSPA Evolution"), (6, "E-UTRAN")]);
    GTP_GEO_LOC_TYPE = uint("gtp.geo_loc_type", "Geographic Location Type").vals(&[(0, "Cell Global Identification (CGI)"), (1, "Service Area Identity (SAI)"), (2, "Routing Area Identification (RAI)")]);
    E212_CGI_MCC = string("e212.cgi.mcc", "Mobile Country Code (MCC)");
    E212_CGI_MNC = string("e212.cgi.mnc", "Mobile Network Code (MNC)");
    E212_SAI_MCC = string("e212.sai.mcc", "Mobile Country Code (MCC)");
    E212_SAI_MNC = string("e212.sai.mnc", "Mobile Network Code (MNC)");
    GTP_TIMEZONE = uint("gtp.timezone", "Timezone");
    GTP_TIMEZONE_DST = uint("gtp.timezone_dst", "DST");
    GTP_EXT_IMEISV = string("gtp.ext_imeisv", "IMEI(SV)");
    GTP_CHRG_IPV4 = ipv4("gtp.chrg_ipv4", "CG address IPv4");
    GTP_CHRG_IPV6 = ipv6("gtp.chrg_ipv6", "CG address IPv6");
    GTP_NODE_IPV4 = ipv4("gtp.node_ipv4", "Node address IPv4");
    GTP_NODE_IPV6 = ipv6("gtp.node_ipv6", "Node address IPv6");
    GTPV2_FLAGS = hex("gtpv2.flags", "Flags", 2);
    GTPV2_MESSAGE_TYPE = uint("gtpv2.message_type", "Message Type").vals_fn(v2_msg);
    GTPV2_MSG_LENGTH = uint("gtpv2.msg_length", "Message Length");
    GTPV2_SEQ = uint("gtpv2.seq", "Sequence Number").disp(Disp::HexDec(6));
    GTPV2_SPARE = uint("gtpv2.spare", "Spare");
    GTPV2_APN = string("gtpv2.apn", "APN (Access Point Name)");
    GTPV2_IP_ADDRESS_IPV4 = ipv4("gtpv2.ip_address_ipv4", "IP address IPv4");
    GTPV2_IP_ADDRESS_IPV6 = ipv6("gtpv2.ip_address_ipv6", "IP address IPv6");
    GTPV2_MEI = string("gtpv2.mei", "MEI(Mobile Equipment Identity)");
    GTPV2_PDN_ADDR_AND_PREFIX_IPV4 = ipv4("gtpv2.pdn_addr_and_prefix.ipv4", "PDN Address and Prefix(IPv4)");
    GTPV2_FQDN = string("gtpv2.fqdn", "FQDN");
    GTPV2_ULI_TIMESTAMP = time("gtpv2.uli_timestamp", "ULI Timestamp");
    GTPV2_ULI_FLAGS = hex("gtpv2.uli_flags", "ULI Flags", 2);
    E212_TAI_MCC = string("e212.tai.mcc", "Mobile Country Code (MCC)");
    E212_TAI_MNC = string("e212.tai.mnc", "Mobile Network Code (MNC)");
    E212_ECGI_MCC = string("e212.ecgi.mcc", "Mobile Country Code (MCC)");
    E212_ECGI_MNC = string("e212.ecgi.mnc", "Mobile Network Code (MNC)");
    GTPV2_ECGI_ECI = uint("gtpv2.ecgi_eci", "ECI (E-UTRAN Cell Identifier)");
    E212_LAI_MCC = string("e212.lai.mcc", "Mobile Country Code (MCC)");
    E212_LAI_MNC = string("e212.lai.mnc", "Mobile Network Code (MNC)");
    PFCP_FLAGS = hex("pfcp.flags", "Flags", 2);
    PFCP_MSG_TYPE = uint("pfcp.msg_type", "Message Type").vals_fn(pf_msg);
    PFCP_LENGTH = uint("pfcp.length", "Length");
    PFCP_SEQNO = uint("pfcp.seqno", "Sequence Number");
    PFCP_MP = uint("pfcp.mp", "Message Priority");
    PFCP_SPARE_H0 = uint("pfcp.spare_h0", "Spare");
    PFCP_SPARE_OCT = uint("pfcp.spare_oct", "Spare");
    PFCP_NETWORK_INSTANCE = string("pfcp.network_instance", "Network Instance");
    PFCP_FLOW_LABEL = hex("pfcp.flow_label", "Flow Label", 6);
    PFCP_APPLICATION_ID = bytes("pfcp.application_id", "Application Identifier");
    PFCP_APPLICATION_ID_STR = string("pfcp.application_id_str", "Application Identifier");
    PFCP_VOLUME_THRESHOLD_FLAGS_TOVOL = boolean("pfcp.volume_threshold_flags.tovol", "TOVOL");
    PFCP_VOLUME_THRESHOLD_FLAGS_ULVOL = boolean("pfcp.volume_threshold_flags.ulvol", "ULVOL");
    PFCP_VOLUME_THRESHOLD_FLAGS_DLVOL = boolean("pfcp.volume_threshold_flags.dlvol", "DLVOL");
    PFCP_VOLUME_THRESHOLD_TOVOL = uint("pfcp.volume_threshold.tovol", "Total Volume");
    PFCP_VOLUME_THRESHOLD_ULVOL = uint("pfcp.volume_threshold.ulvol", "Uplink Volume");
    PFCP_VOLUME_THRESHOLD_DLVOL = uint("pfcp.volume_threshold.dlvol", "Downlink Volume");
    PFCP_VOLUME_QUOTA_FLAGS_TOVOL = boolean("pfcp.volume_quota_flags.tovol", "TOVOL");
    PFCP_VOLUME_QUOTA_FLAGS_ULVOL = boolean("pfcp.volume_quota_flags.ulvol", "ULVOL");
    PFCP_VOLUME_QUOTA_FLAGS_DLVOL = boolean("pfcp.volume_quota_flags.dlvol", "DLVOL");
    PFCP_VOLUME_QUOTA_TOVOL = uint("pfcp.volume_quota.tovol", "Total Volume");
    PFCP_VOLUME_QUOTA_ULVOL = uint("pfcp.volume_quota.ulvol", "Uplink Volume");
    PFCP_VOLUME_QUOTA_DLVOL = uint("pfcp.volume_quota.dlvol", "Downlink Volume");
    PFCP_VOLUME_MEASUREMENT_FLAGS_TOVOL = boolean("pfcp.volume_measurement_flags.tovol", "TOVOL");
    PFCP_VOLUME_MEASUREMENT_FLAGS_ULVOL = boolean("pfcp.volume_measurement_flags.ulvol", "ULVOL");
    PFCP_VOLUME_MEASUREMENT_FLAGS_DLVOL = boolean("pfcp.volume_measurement_flags.dlvol", "DLVOL");
    PFCP_VOLUME_MEASUREMENT_FLAGS_TONOP = boolean("pfcp.volume_measurement_flags.tonop", "TONOP");
    PFCP_VOLUME_MEASUREMENT_FLAGS_ULNOP = boolean("pfcp.volume_measurement_flags.ulnop", "ULNOP");
    PFCP_VOLUME_MEASUREMENT_FLAGS_DLNOPS = boolean("pfcp.volume_measurement_flags.dlnops", "DLNOP");
    PFCP_VOLUME_MEASUREMENT_TOVOL = uint("pfcp.volume_measurement.tovol", "Total Volume");
    PFCP_VOLUME_MEASUREMENT_ULVOL = uint("pfcp.volume_measurement.ulvol", "Uplink Volume");
    PFCP_VOLUME_MEASUREMENT_DLVOL = uint("pfcp.volume_measurement.dlvol", "Downlink Volume");
    PFCP_VOLUME_MEASUREMENT_TONOP = uint("pfcp.volume_measurement.tonop", "Total Number of Packets");
    PFCP_VOLUME_MEASUREMENT_ULNOP = uint("pfcp.volume_measurement.ulnop", "Uplink Number of Packets");
    PFCP_VOLUME_MEASUREMENT_DLNOP = uint("pfcp.volume_measurement.dlnop", "Downlink Number of Packets");
    PFCP_MONITORING_TIME = time("pfcp.monitoring_time", "Monitoring Time");
    PFCP_NODE_ID_TYPE = uint("pfcp.node_id_type", "Address Type").vals(&[(0, "IPv4 address"), (1, "IPv6 address"), (2, "FQDN")]);
    PFCP_NODE_ID_IPV4 = ipv4("pfcp.node_id_ipv4", "IPv4");
    PFCP_NODE_ID_IPV6 = ipv6("pfcp.node_id_ipv6", "IPv6");
    PFCP_NODE_ID_FQDN = string("pfcp.node_id_fqdn", "FQDN");
    PFCP_TIME_OF_FIRST_PACKET = time("pfcp.time_of_first_packet", "Time of First Packet");
    PFCP_TIME_OF_LAST_PACKET = time("pfcp.time_of_last_packet", "Time of Last Packet");
    PFCP_START_TIME = time("pfcp.start_time", "Start Time");
    PFCP_END_TIME = time("pfcp.end_time", "End Time");
    PFCP_RECOVERY_TIME_STAMP = time("pfcp.recovery_time_stamp", "Recovery Time Stamp");
    PFCP_TIME_STAMP = time("pfcp.time_stamp", "Time Stamp");
    PFCP_USER_ID_LENGTH_OF_IMSI = uint("pfcp.user_id.length_of_imsi", "Length of IMSI");
    PFCP_APN_DNN = string("pfcp.apn_dnn", "APN/DNN");
}
static SELM: [(u64, &str); 4] = [(0, "MS or network provided APN, subscribed verified"), (1, "MS provided APN, subscription not verified"), (2, "Network provided APN, subscription not verified"), (3, "Network provided APN, subscription not verified (Basically for future use)")];
static V2IE: [(u64, &str); 58] = [(1, "International Mobile Subscriber Identity (IMSI)"), (2, "Cause"), (3, "Recovery (Restart Counter)"), (71, "Access Point Name (APN)"), (72, "Aggregate Maximum Bit Rate (AMBR)"), (73, "EPS Bearer ID (EBI)"), (74, "IP Address"), (75, "Mobile Equipment Identity (MEI)"), (76, "MSISDN"), (77, "Indication"), (78, "Protocol Configuration Options (PCO)"), (79, "PDN Address Allocation (PAA)"), (80, "Bearer Level Quality of Service (Bearer QoS)"), (81, "Flow Quality of Service (Flow QoS)"), (82, "RAT Type"), (83, "Serving Network"), (84, "EPS Bearer Level Traffic Flow Template (Bearer TFT)"), (85, "Traffic Aggregation Description (TAD)"), (86, "User Location Info (ULI)"), (87, "Fully Qualified Tunnel Endpoint Identifier (F-TEID)"), (88, "TMSI"), (89, "Global CN-Id"), (92, "Delay Value"), (93, "Bearer Context"), (94, "Charging ID"), (95, "Charging Characteristics"), (96, "Trace Information"), (97, "Bearer Flags"), (99, "PDN Type"), (100, "Procedure Transaction ID"), (103, "MM Context (GSM Key and Triplets)"), (107, "MM Context (EPS Security Context, Quadruplets and Quintuplets)"), (109, "PDN Connection"), (110, "PDU Numbers"), (111, "P-TMSI"), (112, "P-TMSI Signature"), (113, "Hop Counter"), (114, "UE Time Zone"), (115, "Trace Reference"), (117, "GUTI"), (118, "F-Container"), (119, "F-Cause"), (120, "PLMN ID"), (121, "Target Identification"), (126, "Port Number"), (127, "APN Restriction"), (128, "Selection Mode"), (131, "Change Reporting Action"), (132, "Fully qualified PDN Connection Set Identifier (FQ-CSID)"), (135, "Node Type"), (136, "Fully Qualified Domain Name (FQDN)"), (145, "User CSG Information (UCI)"), (149, "Detach Type"), (152, "Node Features"), (155, "Allocation/Retention Priority (ARP)"), (156, "EPC Timer"), (170, "ULI Timestamp"), (255, "Private Extension")];
fn v1_msg(v: u64) -> Option<&'static str> { Some(match v { 1 => "Echo request", 2 => "Echo response", 3 => "Version not supported", 4 => "Node alive request", 5 => "Node alive response", 6 => "Redirection request", 7 => "Redirection response", 16 => "Create PDP context request", 17 => "Create PDP context response", 18 => "Update PDP context request", 19 => "Update PDP context response", 20 => "Delete PDP context request", 21 => "Delete PDP context response", 22 => "Initiate PDP Context Activation Request", 23 => "Initiate PDP Context Activation Response", 24 => "Delete AA PDP Context Request", 25 => "Delete AA PDP Context Response", 26 => "Error indication", 27 => "PDU notification request", 28 => "PDU notification response", 29 => "PDU notification reject request", 30 => "PDU notification reject response", 31 => "Supported extension header notification", 32 => "Send routing information for GPRS request", 33 => "Send routing information for GPRS response", 34 => "Failure report request", 35 => "Failure report response", 36 => "Note MS GPRS present request", 37 => "Note MS GPRS present response", 48 => "Identification request", 49 => "Identification response", 50 => "SGSN context request", 51 => "SGSN context response", 52 => "SGSN context acknowledgement", 53 => "Forward relocation request", 54 => "Forward relocation response", 55 => "Forward relocation complete", 56 => "Relocation cancel request", 57 => "Relocation cancel response", 58 => "Forward SRNS context", 59 => "Forward relocation complete acknowledge", 60 => "Forward SRNS context acknowledge", 61 => "UE Registration Query Request", 62 => "UE Registration Query Response", 70 => "RAN Information Relay", 96 => "MBMS Notification Request", 97 => "MBMS Notification Response", 98 => "MBMS Notification Reject Request", 99 => "MBMS Notification Reject Response", 100 => "Create MBMS Context Request", 101 => "Create MBMS Context Response", 102 => "Update MBMS Context Request", 103 => "Update MBMS Context Response", 104 => "Delete MBMS Context Request", 105 => "Delete MBMS Context Response", 128 => "MS Info Change Notification Request", 129 => "MS Info Change Notification Response", 240 => "Data record transfer request", 241 => "Data record transfer response", 254 => "End Marker", 255 => "T-PDU", _ => return None }) }
fn v2_msg(v: u64) -> Option<&'static str> { Some(match v { 1 => "Echo Request", 2 => "Echo Response", 3 => "Version Not Supported Indication", 4 => "Node Alive Request", 5 => "Node Alive Response", 6 => "Redirection Request", 7 => "Redirection Response", 25 => "SRVCC PS to CS Request", 26 => "SRVCC PS to CS Response", 27 => "SRVCC PS to CS Complete Notification", 28 => "SRVCC PS to CS Complete Acknowledge", 29 => "SRVCC PS to CS Cancel Notification", 30 => "SRVCC PS to CS Cancel Acknowledge", 31 => "SRVCC CS to PS Request", 32 => "Create Session Request", 33 => "Create Session Response", 34 => "Modify Bearer Request", 35 => "Modify Bearer Response", 36 => "Delete Session Request", 37 => "Delete Session Response", 38 => "Change Notification Request", 39 => "Change Notification Response", 40 => "Remote UE Report Notification", 41 => "Remote UE Report Acknowledge", 64 => "Modify Bearer Command", 65 => "Modify Bearer Failure Indication", 66 => "Delete Bearer Command", 67 => "Delete Bearer Failure Indication", 68 => "Bearer Resource Command", 69 => "Bearer Resource Failure Indication", 70 => "Downlink Data Notification Failure Indication", 71 => "Trace Session Activation", 72 => "Trace Session Deactivation", 73 => "Stop Paging Indication", 95 => "Create Bearer Request", 96 => "Create Bearer Response", 97 => "Update Bearer Request", 98 => "Update Bearer Response", 99 => "Delete Bearer Request", 100 => "Delete Bearer Response", 101 => "Delete PDN Connection Set Request", 102 => "Delete PDN Connection Set Response", 103 => "PGW Downlink Triggering Notification", 104 => "PGW Downlink Triggering Acknowledge", 128 => "Identification Request", 129 => "Identification Response", 130 => "Context Request", 131 => "Context Response", 132 => "Context Acknowledge", 133 => "Forward Relocation Request", 134 => "Forward Relocation Response", 135 => "Forward Relocation Complete Notification", 136 => "Forward Relocation Complete Acknowledge", 137 => "Forward Access Context Notification", 138 => "Forward Access Context Acknowledge", 139 => "Relocation Cancel Request", 140 => "Relocation Cancel Response", 141 => "Configuration Transfer Tunnel", 149 => "Detach Notification", 150 => "Detach Acknowledge", 151 => "CS Paging Indication", 152 => "RAN Information Relay", 153 => "Alert MME Notification", 154 => "Alert MME Acknowledge", 155 => "UE Activity Notification", 156 => "UE Activity Acknowledge", 157 => "ISR Status Indication", 158 => "UE Registration Query Request", 159 => "UE Registration Query Response", 160 => "Create Forwarding Tunnel Request", 161 => "Create Forwarding Tunnel Response", 162 => "Suspend Notification", 163 => "Suspend Acknowledge", 164 => "Resume Notification", 165 => "Resume Acknowledge", 166 => "Create Indirect Data Forwarding Tunnel Request", 167 => "Create Indirect Data Forwarding Tunnel Response", 168 => "Delete Indirect Data Forwarding Tunnel Request", 169 => "Delete Indirect Data Forwarding Tunnel Response", 170 => "Release Access Bearers Request", 171 => "Release Access Bearers Response", 176 => "Downlink Data Notification", 177 => "Downlink Data Notification Acknowledgement", 179 => "PGW Restart Notification", 180 => "PGW Restart Notification Acknowledge", 200 => "Update PDN Connection Set Request", 201 => "Update PDN Connection Set Response", 211 => "Modify Access Bearers Request", 212 => "Modify Access Bearers Response", 231 => "MBMS Session Start Request", 232 => "MBMS Session Start Response", 233 => "MBMS Session Update Request", 234 => "MBMS Session Update Response", 235 => "MBMS Session Stop Request", 236 => "MBMS Session Stop Response", _ => return None }) }
fn pf_msg(v: u64) -> Option<&'static str> { Some(match v { 1 => "PFCP Heartbeat Request", 2 => "PFCP Heartbeat Response", 3 => "PFCP PFD Management Request", 4 => "PFCP PFD Management Response", 5 => "PFCP Association Setup Request", 6 => "PFCP Association Setup Response", 7 => "PFCP Association Update Request", 8 => "PFCP Association Update Response", 9 => "PFCP Association Release Request", 10 => "PFCP Association Release Response", 11 => "PFCP Version Not Supported Response", 12 => "PFCP Node Report Request", 13 => "PFCP Node Report Response", 14 => "PFCP Session Set Deletion Request", 15 => "PFCP Session Set Deletion Response", 16 => "PFCP Session Set Modification Request", 17 => "PFCP Session Set Modification Response", 50 => "PFCP Session Establishment Request", 51 => "PFCP Session Establishment Response", 52 => "PFCP Session Modification Request", 53 => "PFCP Session Modification Response", 54 => "PFCP Session Deletion Request", 55 => "PFCP Session Deletion Response", 56 => "PFCP Session Report Request", 57 => "PFCP Session Report Response", _ => return None }) }
fn pf_ie(v: u64) -> Option<&'static str> { Some(match v { 1 => "Create PDR", 2 => "PDI", 3 => "Create FAR", 4 => "Forwarding Parameters", 5 => "Duplicating Parameters", 6 => "Create URR", 7 => "Create QER", 8 => "Created PDR", 9 => "Update PDR", 10 => "Update FAR", 11 => "Update Forwarding Parameters", 12 => "Update BAR (PFCP Session Report Response)", 13 => "Update URR", 14 => "Update QER", 15 => "Remove PDR", 16 => "Remove FAR", 17 => "Remove URR", 18 => "Remove QER", 19 => "Cause", 20 => "Source Interface", 21 => "F-TEID", 22 => "Network Instance", 23 => "SDF Filter", 24 => "Application ID", 25 => "Gate Status", 26 => "MBR", 27 => "GBR", 28 => "QER Correlation ID", 29 => "Precedence", 30 => "Transport Level Marking", 31 => "Volume Threshold", 32 => "Time Threshold", 33 => "Monitoring Time", 34 => "Subsequent Volume Threshold", 35 => "Subsequent Time Threshold", 36 => "Inactivity Detection Time", 37 => "Reporting Triggers", 38 => "Redirect Information", 39 => "Report Type", 40 => "Offending IE", 41 => "Forwarding Policy", 42 => "Destination Interface", 43 => "UP Function Features", 44 => "Apply Action", 45 => "Downlink Data Service Information", 46 => "Downlink Data Notification Delay", 47 => "DL Buffering Duration", 48 => "DL Buffering Suggested Packet Count", 49 => "PFCPSMReq-Flags", 50 => "PFCPSRRsp-Flags", 51 => "Load Control Information", 52 => "Sequence Number", 53 => "Metric", 54 => "Overload Control Information", 55 => "Timer", 56 => "Packet Detection Rule ID", 57 => "F-SEID", 58 => "Application ID's PFDs", 59 => "PFD context", 60 => "Node ID", 61 => "PFD contents", 62 => "Measurement Method", 63 => "Usage Report Trigger", 64 => "Measurement Period", 65 => "FQ-CSID", 66 => "Volume Measurement", 67 => "Duration Measurement", 68 => "Application Detection Information", 69 => "Time of First Packet", 70 => "Time of Last Packet", 71 => "Quota Holding Time", 72 => "Dropped DL Traffic Threshold", 73 => "Volume Quota", 74 => "Time Quota", 75 => "Start Time", 76 => "End Time", 77 => "Query URR", 78 => "Usage Report (Session Modification Response)", 79 => "Usage Report (Session Deletion Response)", 80 => "Usage Report (Session Report Request)", 81 => "URR ID", 82 => "Linked URR ID", 83 => "Downlink Data Report", 84 => "Outer Header Creation", 85 => "Create BAR", 86 => "Update BAR (Session Modification Request)", 87 => "Remove BAR", 88 => "BAR ID", 89 => "CP Function Features", 90 => "Usage Information", 91 => "Application Instance ID", 92 => "Flow Information", 93 => "UE IP Address", 94 => "Packet Rate", 95 => "Outer Header Removal", 96 => "Recovery Time Stamp", 97 => "DL Flow Level Marking", 98 => "Header Enrichment", 99 => "Error Indication Report", 100 => "Measurement Information", 101 => "Node Report Type", 102 => "User Plane Path Failure Report", 103 => "Remote GTP-U Peer", 104 => "UR-SEQN", 105 => "Update Duplicating Parameters", 106 => "Activate Predefined Rules", 107 => "Deactivate Predefined Rules", 108 => "FAR ID", 109 => "QER ID", 110 => "OCI Flags", 111 => "PFCP Association Release Request", 112 => "Graceful Release Period", 113 => "PDN Type", 114 => "Failed Rule ID", 115 => "Time Quota Mechanism", 116 => "User Plane IP Resource Information", 117 => "User Plane Inactivity Timer", 118 => "Aggregated URRs", 119 => "Multiplier", 120 => "Aggregated URR ID", 121 => "Subsequent Volume Quota", 122 => "Subsequent Time Quota", 123 => "RQI", 124 => "QFI", 125 => "Query URR Reference", 126 => "Additional Usage Reports Information", 127 => "Create Traffic Endpoint", 128 => "Created Traffic Endpoint", 129 => "Update Traffic Endpoint", 130 => "Remove Traffic Endpoint", 131 => "Traffic Endpoint ID", 132 => "Ethernet Packet Filter", 133 => "MAC address", 134 => "C-TAG", 135 => "S-TAG", 136 => "Ethertype", 137 => "Proxying", 138 => "Ethernet Filter ID", 139 => "Ethernet Filter Properties", 140 => "Suggested Buffering Packets Count", 141 => "User ID", 142 => "Ethernet PDU Session Information", 143 => "Ethernet Traffic Information", 144 => "MAC Addresses Detected", 145 => "MAC Addresses Removed", 146 => "Ethernet Inactivity Timer", 147 => "Additional Monitoring Time", 148 => "Event Quota", 149 => "Event Threshold", 150 => "Subsequent Event Quota", 151 => "Subsequent Event Threshold", 152 => "Trace Information", 153 => "Framed-Route", 154 => "Framed-Routing", 155 => "Framed-IPv6-Route", 156 => "Time Stamp", 157 => "Averaging Window", 158 => "Paging Policy Indicator", 159 => "APN/DNN", 160 => "3GPP Interface Type", _ => return None }) }

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&GTP, gtp).on(&[On(Udp, 2123), On(Udp, 2152), On(Udp, 3386)]).heur(is_gtp).tunnel(),
    Dissector::new(&GTPV2, gtpv2),
    Dissector::new(&PFCP, pfcp).on(&[On(Udp, 8805)]).heur(|d| d.len() >= 8 && d[0] >> 5 == 1),
] };
fn is_gtp(d: &[u8]) -> bool { d.len() >= 8 && d[0] >> 5 <= 2 }

/// Adds an E.212 IMSI with its generated country and network codes.
fn imsi<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize) -> R {
    if cx.mode == Mode::Index { return Ok(()); }
    let v = b.bytes(o, n)?; let s = bcd(v);
    cx.add_str(&E212_IMSI, b, o, n, &s);
    if s.len() >= 5 {
        cx.open(); cx.add_str(&E212_MCC, b, o, 2, &s[..3]);
        // Three-digit network codes are mostly a North American convention.
        let l = if matches!(s.as_bytes()[0], b'3') { 6 } else { 5 };
        cx.add_str(&E212_MNC, b, o + 1, 2, s.get(3..l).unwrap_or("")); cx.close();
    }
    Ok(())
}
fn mccmnc<'a>(cx: &mut Cx<'a>, c: &'static Field, n: &'static Field, b: Buf<'a>, o: usize) -> R {
    let (x, y) = plmn(b.arr(o)?);
    cx.add_str(c, b, o, 2, &x); cx.add_str(n, b, o + 1, 2, &y); Ok(())
}
fn gtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = b.u8(0)?;
    match f >> 5 { 2 => return gtpv2(cx, b), _ => {} }
    let (v1, pt) = (f >> 5 == 1, f & 0x10 != 0);
    let n = cx.layer(if pt { &GTP } else { &GTPPRIME }, b, b.len());
    cx.be(&GTP_FLAGS, b, 0, 1)?; cx.open(); if pt { cx.flags(b, 0, 1, &[(&GTP_FLAGS_VERSION, 0xe0), (&GTP_FLAGS_PAYLOAD, 0x10)])?; cx.bits(&GTP_FLAGS_RESERVED, b, 0, 1, if v1 { 8 } else { 14 })?; }
    if v1 && pt { cx.flags(b, 0, 1, &[(&GTP_FLAGS_E, 0x4), (&GTP_FLAGS_S, 0x2), (&GTP_FLAGS_PN, 0x1)])?; } else if pt { cx.flags(b, 0, 1, &[(&GTP_FLAGS_SNN, 0x1)])?; }
    cx.close();
    let t = cx.be(&GTP_MESSAGE, b, 1, 1)?; let len = cx.be(&GTP_LENGTH, b, 2, 2)? as usize;
    info!(cx, "{}", v1_msg(t).unwrap_or(""));
    let mut o = 4; let end;
    if !pt { seq(cx, b, 4, &[(&GTP_SEQ_NUMBER, 2)])?; o = if !v1 && f & 1 == 0 { 20 } else { 6 }; end = o + len; }
    else if !v1 {
        seq(cx, b, 4, &[(&GTP_SEQ_NUMBER, 2), (&GTP_FLOW_LABEL, 2), (&GTP_SNDCP_NUMBER, 1)])?;
        cx.add_str(&GTP_TID, b, 12, 8, &hexstr(&b.bytes(12, 8)?.iter().map(|c| c.rotate_left(4)).collect::<Vec<_>>()));
        o = 20; end = o + len;
    } else {
        let id = cx.be(&GTP_TEID, b, 4, 4)?; o += 4; end = o + len;
        append!(cx, n, " TEID: 0x{id:08x}");
        if f & 7 != 0 {
            if f & 2 != 0 { cx.be(&GTP_SEQ_NUMBER, b, 8, 2)?; }
            if f & 1 != 0 { cx.be(&GTP_NPDU_NUMBER, b, 10, 1)?; }
            o = 12;
            let mut nx = b.u8(11)?;
            if f & 4 != 0 {
                cx.be(&GTP_EXT_HDR_NEXT, b, 11, 1)?;
                while nx != 0 {
                    let l = b.u8(o)? as usize * 4; if l == 0 { break; }
                    let i = cx.add(&GTP_EXT_HDR, b, o, l, Value::None); append!(cx, i, " ({})", name(&GTP_EXT_HDR_NEXT, nx as u64)); cx.open();
                    cx.be(&GTP_EXT_HDR_LENGTH, b, o, 1)?; let _ = ext(cx, b.sub(o + 1, l - 2), nx);
                    nx = b.u8(o + l - 1)?; cx.be(&GTP_EXT_HDR_NEXT, b, o + l - 1, 1)?; cx.close(); o += l;
                }
            }
        }
    }
    if t == 255 {
        cx.set_len(n, o);
        let p = b.at(o);
        match p.u8(0).unwrap_or(0) >> 4 { 4 => { cx.dispatch(Eth, 0x0800, p); } 6 => { cx.dispatch(Eth, 0x86dd, p); } _ => cx.data(p) }
        if cx.protocol != "GTP" && cx.wants_info() { cx.protocol = prefixed("GTP/", cx.protocol); }
        return Ok(());
    }
    if cx.mode == Mode::Index { return Ok(()); }
    let b = b.sub(0, end.max(o));
    while o < b.len() { o += ie1(cx, b.at(o), v1)?; }
    Ok(())
}
fn ext<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u8) -> R {
    match t {
        0x40 => { seq(cx, e, 0, &[(&GTP_EXT_HDR_UDP_PORT, 2)])?; }
        0xc0 => { seq(cx, e, 0, &[(&GTP_EXT_HDR_PDCP_SN, 2)])?; }
        0x81 => { cx.bytes(&GTP_EXT_HDR_RAN_CONT, e, 0, e.len())?; }
        0x83 => { cx.bytes(&GTP_EXT_HDR_XW_RAN_CONT, e, 0, e.len())?; }
        0x85 => {
            let pt = cx.bits(&GTP_EXT_HDR_PDU_SES_CON_PDU_TYPE, e, 0, 1, 0xf0)?; let h = e.u8(0)?;
            if pt == 0 {
                cx.flags(e, 0, 1, &[(&GTP_EXT_HDR_PDU_SES_CON_QMP, 0x8), (&GTP_EXT_HDR_PDU_SES_CON_SNP, 0x4), (&GTP_EXT_HDR_PDU_SES_CON_MSNP, 0x2)])?;
                cx.flags(e, 1, 1, &[(&GTP_EXT_HDR_PDU_SES_CONT_PPP, 0x80), (&GTP_EXT_HDR_PDU_SES_CONT_RQI, 0x40), (&GTP_EXT_HDR_PDU_SES_CON_QOS_FLOW_ID, 0x3f)])?;
                let mut o = 2; if e.u8(1)? & 0x80 != 0 { cx.flags(e, 2, 1, &[(&GTP_EXT_HDR_PDU_SES_CONT_PPI, 0xe0)])?; o = 3; }
                if h & 8 != 0 { o += 8; } if h & 4 != 0 { cx.be(&GTP_EXT_HDR_PDU_SES_CONT_DL_QFI_SN, e, o, 3)?; }
            } else if pt == 1 {
                cx.flags(e, 0, 1, &[(&GTP_EXT_HDR_PDU_SES_CON_QMP, 0x8), (&GTP_EXT_HDR_PDU_SES_CON_DL_DELAY_IND, 0x4), (&GTP_EXT_HDR_PDU_SES_CON_UL_DELAY_IND, 0x2), (&GTP_EXT_HDR_PDU_SES_CON_SNP, 1)])?;
                cx.flags(e, 1, 1, &[(&GTP_EXT_HDR_PDU_SES_CON_N3_N9_DELAY_IND, 0x80), (&GTP_EXT_HDR_PDU_SES_CON_NEW_IE_FLAG, 0x40), (&GTP_EXT_HDR_PDU_SES_CON_QOS_FLOW_ID, 0x3f)])?;
            }
        }
        _ => {}
    }
    Ok(())
}
/// One GTPv1 information element; returns its size.
fn ie1<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v1: bool) -> R<usize> {
    let t = b.u8(0)?;
    macro_rules! one { ($f:expr, $n:expr) => {{ any(cx, $f, b, 1, $n, false)?; return Ok(1 + $n); }}; }
    match t {
        1 => one!(&GTP_CAUSE, 1), 2 => { imsi(cx, b, 1, 8)?; return Ok(9); }
        3 => { mccmnc(cx, &E212_RAI_MCC, &E212_RAI_MNC, b, 1)?; seq(cx, b, 4, &[(&GTP_LAC, 2), (&GTP_RAI_RAC, 1)])?; return Ok(7); }
        4 => one!(&GTP_TLLI, 4), 5 => one!(&GTP_PTMSI, 4),
        6 => { cx.flags(b, 1, 1, &[(&GTP_QOS_SPARE1, 0xc0), (&GTP_QOS_DELAY, 0x38), (&GTP_QOS_RELIABILITY, 0x7)])?; cx.flags(b, 2, 1, &[(&GTP_QOS_PEAK, 0xf0), (&GTP_QOS_SPARE2, 0x8), (&GTP_QOS_PRECEDENCE, 0x7)])?; cx.flags(b, 3, 1, &[(&GTP_QOS_SPARE3, 0xe0), (&GTP_QOS_MEAN, 0x1f)])?; return Ok(4); }
        8 => { cx.bits(&GTP_REORDER, b, 1, 1, 1)?; return Ok(2); }
        9 => { seq(cx, b, 1, &[(&GTP_RAND, 16), (&GTP_SRES, 4), (&GTP_KC, 8)])?; return Ok(29); }
        11 => one!(&GTP_MAP_CAUSE, 1), 12 => one!(&GTP_PTMSI_SIG, 3), 14 => one!(&GTP_RECOVERY, 1),
        13 => { cx.bits(&GTP_MS_VALID, b, 1, 1, 1)?; return Ok(2); }
        15 => { cx.bits(&GTP_SEL_MODE, b, 1, 1, 3)?; return Ok(2); }
        16 if !v1 => one!(&GTP_EXT_FLOW_LABEL, 2), 17 if !v1 => one!(&GTP_FLOW_SIG, 2),
        16 => one!(&GTP_TEID_DATA, 4), 17 => one!(&GTP_TEID_CP, 4),
        18 if v1 => { cx.bits(&GTP_NSAPI, b, 1, 1, 15)?; cx.be(&GTP_TEID_II, b, 2, 4)?; return Ok(6); }
        18 => { cx.bits(&GTP_NSAPI, b, 1, 1, 15)?; return Ok(4); }
        19 if v1 => { cx.bits(&GTP_TEAR_IND, b, 1, 1, 1)?; return Ok(2); }
        19 => one!(&GTP_MS_REASON, 1),
        20 => { cx.bits(&GTP_NSAPI, b, 1, 1, 15)?; return Ok(2); }
        21 => one!(&GTP_RANAP_CAUSE, 1),
        22 => { cx.bits(&GTP_NSAPI, b, 1, 1, 15)?; seq(cx, b, 2, &[(&GTP_RAB_GTP_DN, 2), (&GTP_RAB_GTP_UP, 2), (&GTP_RAB_PDU_DN, 2), (&GTP_RAB_PDU_UP, 2)])?; return Ok(10); }
        23 => { cx.bits(&GTP_RP_SMS, b, 1, 1, 7)?; return Ok(2); }
        24 => { cx.bits(&GTP_NSAPI, b, 1, 1, 0xf0)?; cx.bits(&GTP_RP, b, 1, 1, 7)?; return Ok(2); }
        25 => { cx.bits(&GTP_NSAPI, b, 1, 1, 15)?; cx.be(&GTP_PKT_FLOW_ID, b, 2, 1)?; return Ok(3); }
        26 => { cx.be(&GTP_CHRG_CHAR, b, 1, 2)?; cx.open(); cx.flags(b, 1, 2, &[(&GTP_CHRG_CHAR_S, 0xf000), (&GTP_CHRG_CHAR_N, 0x800), (&GTP_CHRG_CHAR_P, 0x400), (&GTP_CHRG_CHAR_F, 0x200), (&GTP_CHRG_CHAR_H, 0x100), (&GTP_CHRG_CHAR_R, 0xff)])?; cx.close(); return Ok(3); }
        27 => one!(&GTP_TRACE_REF, 2), 28 => one!(&GTP_TRACE_TYPE, 2), 29 => one!(&GTP_MS_REASON, 1),
        117..=126 => { if t == 126 { cx.be(&GTP_TR_COMM, b, 1, 1)?; } return Ok(2); }
        127 => one!(&GTP_CHRG_ID, 4),
        _ if t < 128 => return Err(Short),
        _ => {}
    }
    if t == 141 { let n = cx.be(&GTP_NUM_EXT_HDR_TYPES, b, 1, 1)? as usize; for i in 0..n { cx.be(&GTP_EXT_HDR_TYPE, b, 2 + i, 1)?; } return Ok(2 + n); }
    let l = b.be16(1)? as usize; let e = b.sub(3, l);
    let nm = match t { 128 => "End user address", 129 => "MM Context", 130 => "PDP Context", 131 => "Access Point Name", 132 => "Protocol configuration options", 133 => "GSN address", 134 => "MS international PSTN/ISDN number", 135 => "Quality of Service", 137 => "Traffic flow template", 148 => "Common Flags", 149 => "APN Restriction", 151 => "RAT Type", 152 => "User Location Information", 153 => "MS Time Zone", 154 => "IMEI(SV)", 251 => "Charging Gateway address", 254 => "Node address", 255 => "Private Extension", _ => "Information Element" };
    text!(cx, b, 0, 3 + l, "{nm}"); cx.open();
    if t > 148 && t < 251 || t == 148 { if t >= 184 { cx.be(&GTP_IE_ID, b, 0, 1)?; } }
    match t { 131 => { cx.be(&GTP_APN_LENGTH, b, 1, 2)?; } 133 => { cx.be(&GTP_GSN_ADDRESS_LENGTH, b, 1, 2)?; } 135 => { cx.be(&GTP_QOS_UMTS_LENGTH, b, 1, 2)?; } 137 => { cx.be(&GTP_TFT_LENGTH, b, 1, 2)?; } 251 => {} 254 => { cx.be(&GTP_NODE_ADDRESS_LENGTH, b, 1, 2)?; } _ => { cx.be(if t < 138 { &GTP_LENGTH } else { &GTP_EXT_LENGTH }, b, 1, 2)?; } }
    let r = ie1_tlv(cx, e, t, l); cx.close(); let _ = r;
    b.bytes(3, l)?;
    Ok(3 + l)
}
fn ie1_tlv<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u8, l: usize) -> R {
    match t {
        128 => {
            cx.bits(&GTP_USER_ADDR_PDP_ORG, e, 0, 1, 15)?; let p = cx.be(&GTP_USER_ADDR_PDP_TYPE, e, 1, 1)?;
            match (p, l) { (0x21, 6..) => { cx.ip4(&GTP_USER_IPV4, e, 2)?; } (0x57, 18..) => { cx.ip6(&GTP_USER_IPV6, e, 2)?; } (0x8d, 22..) => { seq(cx, e, 2, &[(&GTP_USER_IPV4, 4), (&GTP_USER_IPV6, 16)])?; } _ => {} }
        }
        131 => { let s = labels(e.d); cx.add_str(&GTP_APN, e, 0, l, &s); }
        133 => match l { 4 => { cx.ip4(&GTP_GSN_IPV4, e, 0)?; } 16 => { cx.ip6(&GTP_GSN_IPV6, e, 0)?; } _ => {} },
        134 => { let s = bcd(e.bytes(1, l.saturating_sub(1))?); cx.add_str(&E164_MSISDN, e, 1, l - 1, &s); }
        135 => {
            cx.be(&GTP_QOS_AL_RET_PRIORITY, e, 0, 1)?;
            cx.flags(e, 1, 1, &[(&GTP_QOS_SPARE1, 0xc0), (&GTP_QOS_DELAY, 0x38), (&GTP_QOS_RELIABILITY, 0x7)])?; cx.flags(e, 2, 1, &[(&GTP_QOS_PEAK, 0xf0), (&GTP_QOS_SPARE2, 0x8), (&GTP_QOS_PRECEDENCE, 0x7)])?; cx.flags(e, 3, 1, &[(&GTP_QOS_SPARE3, 0xe0), (&GTP_QOS_MEAN, 0x1f)])?;
            if l >= 12 { cx.flags(e, 4, 1, &[(&GTP_QOS_TRAF_CLASS, 0xe0), (&GTP_QOS_DEL_ORDER, 0x18), (&GTP_QOS_DEL_ERR_SDU, 0x7)])?; }
        }
        148 => { cx.flags(e, 0, 1, &[(&GTP_CMN_FLG_DUAL_ADDR_BEARER_FLG, 0x80), (&GTP_CMN_FLG_UPGRD_QOS_SUP, 0x40), (&GTP_CMN_FLG_NRSN, 0x20), (&GTP_CMN_FLG_NO_QOS_NEG, 0x10), (&GTP_CMN_FLG_MBS_CNT_INF, 0x8), (&GTP_CMN_FLG_MBS_RAN_PCD_RDY, 0x4), (&GTP_CMN_FLG_MBS_SRV_TYPE, 0x2), (&GTP_CMN_FLG_PPC, 0x1)])?; }
        149 => { cx.be(&GTP_EXT_APN_RES, e, 0, 1)?; }
        151 => { cx.be(&GTP_EXT_RAT_TYPE, e, 0, 1)?; }
        152 => {
            match cx.be(&GTP_GEO_LOC_TYPE, e, 0, 1)? {
                0 => { mccmnc(cx, &E212_CGI_MCC, &E212_CGI_MNC, e, 1)?; seq(cx, e, 4, &[(&GTP_LAC, 2), (&GTP_CGI_CI, 2)])?; }
                1 => { mccmnc(cx, &E212_SAI_MCC, &E212_SAI_MNC, e, 1)?; seq(cx, e, 4, &[(&GTP_LAC, 2), (&GTP_SAI_SAC, 2)])?; }
                2 => { mccmnc(cx, &E212_RAI_MCC, &E212_RAI_MNC, e, 1)?; seq(cx, e, 4, &[(&GTP_LAC, 2), (&GTP_RAI_RAC, 1)])?; }
                _ => {}
            }
        }
        153 => { let z = e.u8(0)?; cx.add(&GTP_TIMEZONE, e, 0, 1, Value::U(((z & 7) * 10 + (z >> 4)) as u64)); cx.bits(&GTP_TIMEZONE_DST, e, 1, 1, 3)?; }
        154 => { let s = bcd(e.d); cx.add_str(&GTP_EXT_IMEISV, e, 0, l, &s); }
        191 => cx.flags(e, 0, 1, &[(&GTP_EARP_PRE_EMPTION_CAPABILITY, 0x40), (&GTP_EARP_PRIORITY_LEVEL, 0x3c), (&GTP_EARP_PRE_EMPTION_PAR_VULNERABILITY, 0x1)])?,
        193 => cx.flags(e, 0, 1, &[(&GTP_EXT_COMM_FLAGS_UASI, 0x80), (&GTP_EXT_COMM_FLAGS_BDWI, 0x40), (&GTP_EXT_COMM_FLAGS_PCRI, 0x20), (&GTP_EXT_COMM_FLAGS_VB, 0x10), (&GTP_EXT_COMM_FLAGS_RETLOC, 0x8)])?,
        251 => match l { 4 => { cx.ip4(&GTP_CHRG_IPV4, e, 0)?; } 16 => { cx.ip6(&GTP_CHRG_IPV6, e, 0)?; } _ => {} },
        254 => match l { 4 => { cx.ip4(&GTP_NODE_IPV4, e, 0)?; } 16 => { cx.ip6(&GTP_NODE_IPV6, e, 0)?; } _ => {} },
        255 => { seq(cx, e, 0, &[(&GTP_EXT_ID, 2), (&GTP_EXT_VAL, l.saturating_sub(2))])?; }
        _ => {}
    }
    Ok(())
}

// --- GTPv2-C ---
fn gtpv2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if cx.mode == Mode::Index { return Ok(()); }
    let (f, len) = (b.u8(0)?, b.be16(2)? as usize);
    let b0 = b; let b = b.sub(0, 4 + len);
    cx.layer(&GTPV2, b, b.len());
    cx.be(&GTPV2_FLAGS, b, 0, 1)?; cx.open(); cx.flags(b, 0, 1, &[(&GTPV2_VERSION, 0xe0), (&GTPV2_P, 0x10), (&GTPV2_T, 0x8), (&GTPV2_MP, 0x4)])?; cx.close();
    let t = cx.be(&GTPV2_MESSAGE_TYPE, b, 1, 1)?; cx.be(&GTPV2_MSG_LENGTH, b, 2, 2)?;
    info!(cx, "{}", v2_msg(t).unwrap_or("Unknown"));
    let mut o = 4;
    if f & 8 != 0 { o = seq(cx, b, o, &[(&GTPV2_TEID, 4)])?; }
    cx.be(&GTPV2_SEQ, b, o, 3)?;
    cx.be(&GTPV2_SPARE, b, o + 3, 1)?;
    ies2(cx, b.at(o + 4), 0)?;
    if f & 0x10 != 0 && b0.len() > 4 + len { cx.call(gtpv2, b0.at(4 + len)); }
    Ok(())
}
fn ies2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) -> R {
    let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.u8(o)?, b.be16(o + 1)? as usize);
        let n = text!(cx, b, o, 4 + l, "{}", name(&GTPV2_IE_TYPE, t as u64)); cx.open();
        seq(cx, b, o, &[(&GTPV2_IE_TYPE, 1), (&GTPV2_IE_LEN, 2)])?; cx.flags(b, o + 3, 1, &[(&GTPV2_CR, 0xf0), (&GTPV2_INSTANCE, 0xf)])?;
        b.bytes(o + 4, l)?;
        let e = b.sub(o + 4, l);
        if matches!(t, 93 | 109 | 180) && depth < 6 { append!(cx, n, " : [Grouped IE]"); ies2(cx, e, depth + 1)?; } else if l > 0 { let _ = ie2(cx, e, t, l); }
        cx.close(); o += 4 + l;
    }
    Ok(())
}
fn ie2<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u8, l: usize) -> R {
    match t {
        1 => imsi(cx, e, 0, l)?,
        2 => { seq(cx, e, 0, &[(&GTPV2_CAUSE, 1)])?; cx.flags(e, 1, 1, &[(&GTPV2_SPARE_B7_B3, 0xf8), (&GTPV2_PCE, 0x4), (&GTPV2_BCE, 0x2), (&GTPV2_CS, 0x1)])?; if l >= 6 { seq(cx, e, 2, &[(&GTPV2_CAUSE_OFF_IE_T, 1)])?; } }
        3 => { seq(cx, e, 0, &[(&GTPV2_REC, 1)])?; }
        71 => { let s = labels(e.d); cx.add_str(&GTPV2_APN, e, 0, l, &s); }
        72 => { seq(cx, e, 0, &[(&GTPV2_AMBR_UP, 4), (&GTPV2_AMBR_DOWN, 4)])?; }
        73 => { cx.flags(e, 0, 1, &[(&GTPV2_EBI, 0xf)])?; }
        74 => { if l == 4 { cx.ip4(&GTPV2_IP_ADDRESS_IPV4, e, 0)?; } else { cx.ip6(&GTPV2_IP_ADDRESS_IPV6, e, 0)?; } }
        75 => { let s = bcd(e.d); cx.add_str(&GTPV2_MEI, e, 0, l, &s); }
        76 => { let s = bcd(e.d); cx.add_str(&E164_MSISDN, e, 0, l, &s); }
        77 => {
            cx.flags(e, 0, 1, &[(&GTPV2_DAF, 0x80), (&GTPV2_DTF, 0x40), (&GTPV2_HI, 0x20), (&GTPV2_DFI, 0x10), (&GTPV2_OI, 0x8), (&GTPV2_ISRSI, 0x4), (&GTPV2_ISRAI, 0x2), (&GTPV2_SGWCI, 0x1)])?;
            cx.flags(e, 1, 1, &[(&GTPV2_SQCI, 0x80), (&GTPV2_UIMSI, 0x40), (&GTPV2_CFSI, 0x20), (&GTPV2_CRSI, 0x10), (&GTPV2_PS, 0x8), (&GTPV2_PT, 0x4), (&GTPV2_SI, 0x2), (&GTPV2_MSV, 0x1)])?;
        }
        79 => {
            let p = cx.bits(&GTPV2_PDN_TYPE, e, 0, 1, 7)?;
            if p == 1 { cx.ip4(&GTPV2_PDN_ADDR_AND_PREFIX_IPV4, e, 1)?; }
            else if p == 2 || p == 3 { seq(cx, e, 1, &[(&GTPV2_PDN_IPV6_LEN, 1), (&GTPV2_PDN_ADDR_AND_PREFIX_IPV6, 16)])?; if p == 3 { cx.ip4(&GTPV2_PDN_ADDR_AND_PREFIX_IPV4, e, 18)?; } }
        }
        80 => { cx.flags(e, 0, 1, &[(&GTPV2_BEARER_QOS_PCI, 0x40), (&GTPV2_BEARER_QOS_PL, 0x3c), (&GTPV2_BEARER_QOS_PVI, 0x1)])?; seq(cx, e, 1, &[(&GTPV2_BEARER_QOS_LABEL_QCI, 1), (&GTPV2_BEARER_QOS_MBR_UP, 5), (&GTPV2_BEARER_QOS_MBR_DOWN, 5), (&GTPV2_BEARER_QOS_GBR_UP, 5), (&GTPV2_BEARER_QOS_GBR_DOWN, 5)])?; }
        81 => { seq(cx, e, 0, &[(&GTPV2_FLOW_QOS_LABEL_QCI, 1), (&GTPV2_FLOW_QOS_MBR_UP, 5), (&GTPV2_FLOW_QOS_MBR_DOWN, 5), (&GTPV2_FLOW_QOS_GBR_UP, 5), (&GTPV2_FLOW_QOS_GBR_DOWN, 5)])?; }
        82 => { seq(cx, e, 0, &[(&GTPV2_RAT_TYPE, 1)])?; }
        83 => mccmnc(cx, &E212_MCC, &E212_MNC, e, 0)?,
        86 => uli(cx, e)?,
        87 => {
            let f = e.u8(0)?;
            cx.flags(e, 0, 1, &[(&GTPV2_F_TEID_V4, 0x80), (&GTPV2_F_TEID_V6, 0x40), (&GTPV2_F_TEID_INTERFACE_TYPE, 0x3f)])?; let mut o = seq(cx, e, 1, &[(&GTPV2_F_TEID_GRE_KEY, 4)])?;
            if f & 0x80 != 0 { o = seq(cx, e, o, &[(&GTPV2_F_TEID_IPV4, 4)])?; } if f & 0x40 != 0 { seq(cx, e, o, &[(&GTPV2_F_TEID_IPV6, 16)])?; }
        }
        92 => { seq(cx, e, 0, &[(&GTPV2_DELAY_VALUE, 1)])?; }
        94 => { seq(cx, e, 0, &[(&GTPV2_CHARGING_ID, 4)])?; }
        95 => { seq(cx, e, 0, &[(&GTPV2_CHARGING_CHARACTERISTIC, 2)])?; }
        97 => cx.flags(e, 0, 1, &[(&GTPV2_BEARER_FLAG_VB, 0x2), (&GTPV2_BEARER_FLAG_PPC, 0x1)])?,
        99 => cx.flags(e, 0, 1, &[(&GTPV2_PDN_TYPE, 0x7)])?,
        100 => { seq(cx, e, 0, &[(&GTPV2_PTI, 1)])?; }
        126 => { seq(cx, e, 0, &[(&GTPV2_PORT_NUMBER, 2)])?; }
        127 => { seq(cx, e, 0, &[(&GTPV2_APN_REST, 1)])?; }
        128 => cx.flags(e, 0, 1, &[(&GTPV2_SELEC_MODE, 0x3)])?,
        135 => { seq(cx, e, 0, &[(&GTPV2_NODE_TYPE, 1)])?; }
        136 => { let s = labels(e.d); cx.add_str(&GTPV2_FQDN, e, 0, l, &s); }
        149 => { seq(cx, e, 0, &[(&GTPV2_DETACH_TYPE, 1)])?; }
        156 => cx.flags(e, 0, 1, &[(&GTPV2_TIMER_UNIT, 0xe0), (&GTPV2_TIMER_VALUE, 0x1f)])?,
        170 => { let v = e.be32(0)?; cx.add(&GTPV2_ULI_TIMESTAMP, e, 0, 4, ntp_secs(v)); }
        _ => {}
    }
    Ok(())
}
fn uli<'a>(cx: &mut Cx<'a>, e: Buf<'a>) -> R {
    let f = cx.be(&GTPV2_ULI_FLAGS, e, 0, 1)?;
    cx.open(); cx.flags(e, 0, 1, &[(&GTPV2_ULI_EXT_MACRO_ENB_ID_FLG, 0x80), (&GTPV2_ULI_MACRO_ENB_ID_FLG, 0x40), (&GTPV2_ULI_LAI_FLG, 0x20), (&GTPV2_ULI_ECGI_FLG, 0x10), (&GTPV2_ULI_TAI_FLG, 0x8), (&GTPV2_ULI_RAI_FLG, 0x4), (&GTPV2_ULI_SAI_FLG, 0x2), (&GTPV2_ULI_CGI_FLG, 0x1)])?; cx.close();
    let mut o = 1;
    if f & 1 != 0 { mccmnc(cx, &E212_CGI_MCC, &E212_CGI_MNC, e, o)?; o = seq(cx, e, o + 3, &[(&GTPV2_ULI_CGI_LAC, 2), (&GTPV2_ULI_CGI_CI, 2)])?; }
    if f & 2 != 0 { mccmnc(cx, &E212_SAI_MCC, &E212_SAI_MNC, e, o)?; o = seq(cx, e, o + 3, &[(&GTPV2_SAI_LAC, 2), (&GTPV2_SAI_SAC, 2)])?; }
    if f & 4 != 0 { mccmnc(cx, &E212_RAI_MCC, &E212_RAI_MNC, e, o)?; o = seq(cx, e, o + 3, &[(&GTPV2_RAI_LAC, 2), (&GTPV2_RAI_RAC, 1)])? + 1; }
    if f & 8 != 0 { mccmnc(cx, &E212_TAI_MCC, &E212_TAI_MNC, e, o)?; o = seq(cx, e, o + 3, &[(&GTPV2_TAI_TAC, 2)])?; }
    if f & 16 != 0 { mccmnc(cx, &E212_ECGI_MCC, &E212_ECGI_MNC, e, o)?; let v = e.be32(o + 3)?; cx.add(&GTPV2_ECGI_ECI, e, o + 3, 4, Value::U(v as u64 & 0xfff_ffff)); o += 7; }
    if f & 32 != 0 { mccmnc(cx, &E212_LAI_MCC, &E212_LAI_MNC, e, o)?; seq(cx, e, o + 3, &[(&GTPV2_ULI_LAI_LAC, 2)])?; }
    Ok(())
}

// --- PFCP ---
fn pfcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (f, len) = (b.u8(0)?, b.be16(2)? as usize);
    let b0 = b; let b = b.sub(0, 4 + len);
    cx.layer(&PFCP, b, b.len());
    cx.be(&PFCP_FLAGS, b, 0, 1)?; cx.open(); cx.flags(b, 0, 1, &[(&PFCP_VERSION, 0xe0), (&PFCP_SPARE_B4, 0x10), (&PFCP_SPARE_B3, 0x8), (&PFCP_FO_FLAG, 0x4), (&PFCP_MP_FLAG, 0x2), (&PFCP_S, 0x1)])?; cx.close();
    let t = cx.be(&PFCP_MSG_TYPE, b, 1, 1)?; cx.be(&PFCP_LENGTH, b, 2, 2)?;
    info!(cx, "{}", pf_msg(t).unwrap_or("Unknown"));
    let mut o = 4;
    if f & 1 != 0 { o = seq(cx, b, o, &[(&PFCP_SEID, 8)])?; }
    cx.be(&PFCP_SEQNO, b, o, 3)?;
    if f & 2 != 0 { cx.bits(&PFCP_MP, b, o + 3, 1, 0xf0)?; cx.bits(&PFCP_SPARE_H0, b, o + 3, 1, 15)?; } else { cx.be(&PFCP_SPARE_OCT, b, o + 3, 1)?; }
    pf_ies(cx, b.at(o + 4), 0)?;
    if f & 4 != 0 && b0.len() > 4 + len { cx.call(pfcp, b0.at(4 + len)); }
    Ok(())
}
fn pf_ies<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) -> R {
    let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize);
        text!(cx, b, o, 4 + l, "{}", pf_ie(t as u64).unwrap_or("Unknown")); cx.open();
        seq(cx, b, o, &[(&PFCP_IE_TYPE, 2), (&PFCP_IE_LEN, 2)])?; let mut p = o + 4; let mut n = l;
        if t & 0x8000 != 0 { seq(cx, b, p, &[(&PFCP_ENTERPRISE_ID, 2)])?; p += 2; n = n.saturating_sub(2); }
        b.bytes(p, n)?; let e = b.sub(p, n);
        if matches!(t, 1..=18 | 51 | 54 | 58 | 59 | 68 | 77..=80 | 83 | 85..=87 | 99 | 102 | 105 | 118 | 127..=130 | 132 | 143 | 147) && depth < 8 { pf_ies(cx, e, depth + 1)?; } else { let _ = pf_one(cx, e, t, n); }
        cx.close(); o += 4 + l;
    }
    Ok(())
}
/// Volume-style IE: a flag byte selecting which 64-bit counters follow.
fn vols<'a>(cx: &mut Cx<'a>, e: Buf<'a>, fl: &[&'static Field], v: &[&'static Field]) -> R {
    let f = e.u8(0)?; let mut o = 1;
    for (i, x) in fl.iter().enumerate().rev() { cx.bits(x, e, 0, 1, 1 << i)?; }
    for (i, x) in v.iter().enumerate() { if f >> i & 1 == 1 { cx.be(x, e, o, 8)?; o += 8; } }
    Ok(())
}
fn pf_one<'a>(cx: &mut Cx<'a>, e: Buf<'a>, t: u16, l: usize) -> R {
    macro_rules! ts { ($f:expr) => {{ let v = e.be32(0)?; cx.add($f, e, 0, 4, ntp_secs(v)); }}; }
    match t {
        19 => { seq(cx, e, 0, &[(&PFCP_CAUSE, 1)])?; }
        20 => { cx.flags(e, 0, 1, &[(&PFCP_SOURCE_INTERFACE, 0xf)])?; } 42 => { cx.flags(e, 0, 1, &[(&PFCP_DST_INTERFACE, 0xf)])?; }
        21 => {
            let f = e.u8(0)?; cx.flags(e, 0, 1, &[(&PFCP_F_TEID_FLAGS_CH_ID, 0x8), (&PFCP_F_TEID_FLAGS_CH, 0x4), (&PFCP_F_TEID_FLAGS_V6, 0x2), (&PFCP_F_TEID_FLAGS_V4, 0x1)])?;
            if f & 4 != 0 { if f & 8 != 0 { seq(cx, e, 1, &[(&PFCP_F_TEID_CHOOSE_ID, 1)])?; } } else {
                let mut o = seq(cx, e, 1, &[(&PFCP_F_TEID_TEID, 4)])?; if f & 1 != 0 { o = seq(cx, e, o, &[(&PFCP_F_TEID_IPV4_ADDR, 4)])?; } if f & 2 != 0 { seq(cx, e, o, &[(&PFCP_F_TEID_IPV6_ADDR, 16)])?; } }
        }
        22 => { let s = if e.u8(0)? < 0x20 { labels(e.d) } else { String::from_utf8_lossy(e.d).into_owned() }; cx.add_str(&PFCP_NETWORK_INSTANCE, e, 0, l, &s); }
        23 => {
            let f = e.u8(0)?; cx.flags(e, 0, 1, &[(&PFCP_SDF_FILTER_BID, 0x10), (&PFCP_SDF_FILTER_FL, 0x8), (&PFCP_SDF_FILTER_SPI, 0x4), (&PFCP_SDF_FILTER_TTC, 0x2), (&PFCP_SDF_FILTER_FD, 0x1)])?; let mut o = 2;
            if f & 1 != 0 { let n = e.be16(o)? as usize; o = seq(cx, e, o, &[(&PFCP_FLOW_DESC_LEN, 2), (&PFCP_FLOW_DESC, n)])?; }
            if f & 2 != 0 { o += 2; } if f & 4 != 0 { o = seq(cx, e, o, &[(&PFCP_SPI, 4)])?; } if f & 8 != 0 { cx.bits(&PFCP_FLOW_LABEL, e, o, 3, 0xfffff)?; o += 3; } if f & 16 != 0 { seq(cx, e, o, &[(&PFCP_SDF_FILTER_ID, 4)])?; }
        }
        24 => { cx.bytes(&PFCP_APPLICATION_ID, e, 0, l)?; if std::str::from_utf8(e.d).is_ok_and(|s| s.chars().all(|c| !c.is_control())) { cx.str(&PFCP_APPLICATION_ID_STR, e, 0, l)?; } }
        25 => cx.flags(e, 0, 1, &[(&PFCP_GATE_STATUS_ULGATE, 0xc), (&PFCP_GATE_STATUS_DLGATE, 0x3)])?,
        26 => { seq(cx, e, 0, &[(&PFCP_UL_MBR, 5), (&PFCP_DL_MBR, 5)])?; } 27 => { seq(cx, e, 0, &[(&PFCP_UL_GBR, 5), (&PFCP_DL_GBR, 5)])?; }
        28 => { seq(cx, e, 0, &[(&PFCP_QER_CORRELATION_ID, 4)])?; } 29 => { seq(cx, e, 0, &[(&PFCP_PRECEDENCE, 4)])?; }
        31 => vols(cx, e, &[&PFCP_VOLUME_THRESHOLD_FLAGS_TOVOL, &PFCP_VOLUME_THRESHOLD_FLAGS_ULVOL, &PFCP_VOLUME_THRESHOLD_FLAGS_DLVOL], &[&PFCP_VOLUME_THRESHOLD_TOVOL, &PFCP_VOLUME_THRESHOLD_ULVOL, &PFCP_VOLUME_THRESHOLD_DLVOL])?,
        73 => vols(cx, e, &[&PFCP_VOLUME_QUOTA_FLAGS_TOVOL, &PFCP_VOLUME_QUOTA_FLAGS_ULVOL, &PFCP_VOLUME_QUOTA_FLAGS_DLVOL], &[&PFCP_VOLUME_QUOTA_TOVOL, &PFCP_VOLUME_QUOTA_ULVOL, &PFCP_VOLUME_QUOTA_DLVOL])?,
        66 => vols(cx, e, &[&PFCP_VOLUME_MEASUREMENT_FLAGS_TOVOL, &PFCP_VOLUME_MEASUREMENT_FLAGS_ULVOL, &PFCP_VOLUME_MEASUREMENT_FLAGS_DLVOL, &PFCP_VOLUME_MEASUREMENT_FLAGS_TONOP, &PFCP_VOLUME_MEASUREMENT_FLAGS_ULNOP, &PFCP_VOLUME_MEASUREMENT_FLAGS_DLNOPS], &[&PFCP_VOLUME_MEASUREMENT_TOVOL, &PFCP_VOLUME_MEASUREMENT_ULVOL, &PFCP_VOLUME_MEASUREMENT_DLVOL, &PFCP_VOLUME_MEASUREMENT_TONOP, &PFCP_VOLUME_MEASUREMENT_ULNOP, &PFCP_VOLUME_MEASUREMENT_DLNOP])?,
        32 => { seq(cx, e, 0, &[(&PFCP_TIME_THRESHOLD, 4)])?; } 33 => ts!(&PFCP_MONITORING_TIME), 36 => { seq(cx, e, 0, &[(&PFCP_INACTIVITY_DETECTION_TIME, 4)])?; }
        37 => {
            cx.flags(e, 0, 1, &[(&PFCP_REPORTING_TRIGGERS_FLAGS_LIUSA, 0x80), (&PFCP_REPORTING_TRIGGERS_FLAGS_DROTH, 0x40), (&PFCP_REPORTING_TRIGGERS_FLAGS_STOPT, 0x20), (&PFCP_REPORTING_TRIGGERS_FLAGS_START, 0x10), (&PFCP_REPORTING_TRIGGERS_FLAGS_QUHTI, 0x8), (&PFCP_REPORTING_TRIGGERS_FLAGS_TIMTH, 0x4), (&PFCP_REPORTING_TRIGGERS_FLAGS_VOLTH, 0x2), (&PFCP_REPORTING_TRIGGERS_FLAGS_PERIO, 0x1)])?;
            if l > 1 { cx.flags(e, 1, 1, &[(&PFCP_REPORTING_TRIGGERS_FLAGS_QUVTI, 0x80), (&PFCP_REPORTING_TRIGGERS_FLAGS_IPMJL, 0x40), (&PFCP_REPORTING_TRIGGERS_FLAGS_EVEQU, 0x20), (&PFCP_REPORTING_TRIGGERS_FLAGS_EVETH, 0x10), (&PFCP_REPORTING_TRIGGERS_FLAGS_MACAR, 0x8), (&PFCP_REPORTING_TRIGGERS_FLAGS_ENVCL, 0x4), (&PFCP_REPORTING_TRIGGERS_FLAGS_TIMQU, 0x2), (&PFCP_REPORTING_TRIGGERS_FLAGS_VOLQU, 0x1)])?; }
            if l > 2 { cx.flags(e, 2, 1, &[(&PFCP_REPORTING_TRIGGERS_FLAGS_UPINT, 0x2), (&PFCP_REPORTING_TRIGGERS_FLAGS_REEMR, 0x1)])?; }
        }
        39 => cx.flags(e, 0, 1, &[(&PFCP_REPORT_TYPE_UISR, 0x40), (&PFCP_REPORT_TYPE_SESR, 0x20), (&PFCP_REPORT_TYPE_TMIR, 0x10), (&PFCP_REPORT_TYPE_UPIR, 0x8), (&PFCP_REPORT_TYPE_ERIR, 0x4), (&PFCP_REPORT_TYPE_USAR, 0x2), (&PFCP_REPORT_TYPE_DLDR, 0x1)])?,
        40 => { seq(cx, e, 0, &[(&PFCP_OFFENDING_IE, 2)])?; }
        43 => {
            cx.flags(e, 0, 1, &[(&PFCP_UP_FUNCTION_FEATURES_TREU, 0x80), (&PFCP_UP_FUNCTION_FEATURES_HEEU, 0x40), (&PFCP_UP_FUNCTION_FEATURES_PFDM, 0x20), (&PFCP_UP_FUNCTION_FEATURES_FTUP, 0x10), (&PFCP_UP_FUNCTION_FEATURES_TRST, 0x8), (&PFCP_UP_FUNCTION_FEATURES_DLBD, 0x4), (&PFCP_UP_FUNCTION_FEATURES_DDND, 0x2), (&PFCP_UP_FUNCTION_FEATURES_BUCP, 0x1)])?;
            if l > 1 { cx.flags(e, 1, 1, &[(&PFCP_UP_FUNCTION_FEATURES_EPFAR, 0x80), (&PFCP_UP_FUNCTION_FEATURES_PFDE, 0x40), (&PFCP_UP_FUNCTION_FEATURES_FRRT, 0x20), (&PFCP_UP_FUNCTION_FEATURES_TRACE, 0x10), (&PFCP_UP_FUNCTION_FEATURES_QUOAC, 0x8), (&PFCP_UP_FUNCTION_FEATURES_UDBC, 0x4), (&PFCP_UP_FUNCTION_FEATURES_PDIU, 0x2), (&PFCP_UP_FUNCTION_FEATURES_EMPU, 0x1)])?; }
            if l > 2 { cx.flags(e, 2, 1, &[(&PFCP_UP_FUNCTION_FEATURES_GCOM, 0x80), (&PFCP_UP_FUNCTION_FEATURES_BUNDL, 0x40), (&PFCP_UP_FUNCTION_FEATURES_MTE_N4, 0x20), (&PFCP_UP_FUNCTION_FEATURES_MNOP, 0x10), (&PFCP_UP_FUNCTION_FEATURES_SSET, 0x8), (&PFCP_UP_FUNCTION_FEATURES_UEIP, 0x4), (&PFCP_UP_FUNCTION_FEATURES_ADPDP, 0x2), (&PFCP_UP_FUNCTION_FEATURES_DPDRA, 0x1)])?; }
            if l > 3 { cx.flags(e, 3, 1, &[(&PFCP_UP_FUNCTION_FEATURES_MPTCP, 0x80), (&PFCP_UP_FUNCTION_FEATURES_TSN, 0x40), (&PFCP_UP_FUNCTION_FEATURES_IP6PL, 0x20), (&PFCP_UP_FUNCTION_FEATURES_IPTV, 0x10), (&PFCP_UP_FUNCTION_FEATURES_NORP, 0x8), (&PFCP_UP_FUNCTION_FEATURES_VTIME, 0x4), (&PFCP_UP_FUNCTION_FEATURES_RTTL, 0x2), (&PFCP_UP_FUNCTION_FEATURES_MPAS, 0x1)])?; }
        }
        44 => {
            cx.flags(e, 0, 1, &[(&PFCP_APPLY_ACTION_DFRT, 0x80), (&PFCP_APPLY_ACTION_IPMD, 0x40), (&PFCP_APPLY_ACTION_IPMA, 0x20), (&PFCP_APPLY_ACTION_DUPL, 0x10), (&PFCP_APPLY_ACTION_NOCP, 0x8), (&PFCP_APPLY_ACTION_BUFF, 0x4), (&PFCP_APPLY_ACTION_FORW, 0x2), (&PFCP_APPLY_ACTION_DROP, 0x1)])?;
            if l > 1 { cx.flags(e, 1, 1, &[(&PFCP_APPLY_ACTION_MBSU, 0x10), (&PFCP_APPLY_ACTION_FSSM, 0x8), (&PFCP_APPLY_ACTION_DDPN, 0x4), (&PFCP_APPLY_ACTION_BDPN, 0x2), (&PFCP_APPLY_ACTION_EDRT, 0x1)])?; }
        }
        46 => { seq(cx, e, 0, &[(&PFCP_DL_DATA_NOTIFICATION_DELAY, 1)])?; } 52 => { seq(cx, e, 0, &[(&PFCP_SEQUENCE_NUMBER, 4)])?; } 53 => { seq(cx, e, 0, &[(&PFCP_METRIC, 1)])?; }
        55 => cx.flags(e, 0, 1, &[(&PFCP_TIMER_UNIT, 0xe0), (&PFCP_TIMER_VALUE, 0x1f)])?,
        56 => { seq(cx, e, 0, &[(&PFCP_PDR_ID, 2)])?; }
        57 => { let f = e.u8(0)?; cx.flags(e, 0, 1, &[(&PFCP_F_SEID_FLAGS_V4, 0x2), (&PFCP_F_SEID_FLAGS_V6, 0x1)])?; let mut o = seq(cx, e, 1, &[(&PFCP_SEID, 8)])?; if f & 2 != 0 { o = seq(cx, e, o, &[(&PFCP_F_SEID_IPV4, 4)])?; } if f & 1 != 0 { seq(cx, e, o, &[(&PFCP_F_SEID_IPV6, 16)])?; } }
        60 => match cx.bits(&PFCP_NODE_ID_TYPE, e, 0, 1, 15)? { 0 => { cx.ip4(&PFCP_NODE_ID_IPV4, e, 1)?; } 1 => { cx.ip6(&PFCP_NODE_ID_IPV6, e, 1)?; } 2 => { let s = labels(&e.d[1..]); cx.add_str(&PFCP_NODE_ID_FQDN, e, 1, l - 1, &s); } _ => {} },
        62 => cx.flags(e, 0, 1, &[(&PFCP_MEASUREMENT_METHOD_FLAGS_EVENT, 0x4), (&PFCP_MEASUREMENT_METHOD_FLAGS_VOLUME, 0x2), (&PFCP_MEASUREMENT_METHOD_FLAGS_DURAT, 0x1)])?,
        63 => {
            cx.flags(e, 0, 1, &[(&PFCP_USAGE_REPORT_TRIGGER_IMMER, 0x80), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_DROTH, 0x40), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_STOPT, 0x20), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_START, 0x10), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_QUHTI, 0x8), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_TIMTH, 0x4), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_VOLTH, 0x2), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_PERIO, 0x1)])?;
            if l > 1 { cx.flags(e, 1, 1, &[(&PFCP_USAGE_REPORT_TRIGGER_FLAGS_EVETH, 0x80), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_MACAR, 0x40), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_ENVCL, 0x20), (&PFCP_USAGE_REPORT_TRIGGER_MONIT, 0x10), (&PFCP_USAGE_REPORT_TRIGGER_TERM, 0x8), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_LIUSA, 0x4), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_TIMQU, 0x2), (&PFCP_USAGE_REPORT_TRIGGER_FLAGS_VOLQU, 0x1)])?; }
        }
        64 => { seq(cx, e, 0, &[(&PFCP_MEASUREMENT_PERIOD, 4)])?; } 67 => { seq(cx, e, 0, &[(&PFCP_DURATION_MEASUREMENT, 4)])?; }
        69 => ts!(&PFCP_TIME_OF_FIRST_PACKET), 70 => ts!(&PFCP_TIME_OF_LAST_PACKET), 71 => { seq(cx, e, 0, &[(&PFCP_QUOTA_HOLDING_TIME, 4)])?; }
        74 => { seq(cx, e, 0, &[(&PFCP_TIME_QUOTA, 4)])?; } 75 => ts!(&PFCP_START_TIME), 76 => ts!(&PFCP_END_TIME), 96 => ts!(&PFCP_RECOVERY_TIME_STAMP), 156 => ts!(&PFCP_TIME_STAMP),
        81 => cx.flags(e, 0, 4, &[(&PFCP_URR_ID_FLG, 0x80000000), (&PFCP_URR_ID, 0x7fffffff)])?, 108 => cx.flags(e, 0, 4, &[(&PFCP_FAR_ID_FLG, 0x80000000), (&PFCP_FAR_ID, 0x7fffffff)])?, 109 => cx.flags(e, 0, 4, &[(&PFCP_QER_ID_FLG, 0x80000000), (&PFCP_QER_ID, 0x7fffffff)])?,
        84 => {
            let d = e.be16(0)?; let mut o = 2;
            if d & 0x300 != 0 { o = seq(cx, e, o, &[(&PFCP_OUTER_HDR_CREATION_TEID, 4)])?; } if d & 0x1500 != 0 { o = seq(cx, e, o, &[(&PFCP_OUTER_HDR_CREATION_IPV4, 4)])?; }
            if d & 0x2a00 != 0 { o = seq(cx, e, o, &[(&PFCP_OUTER_HDR_CREATION_IPV6, 16)])?; } if d & 0xc00 != 0 { seq(cx, e, o, &[(&PFCP_OUTER_HDR_CREATION_PORT, 2)])?; }
        }
        88 => { seq(cx, e, 0, &[(&PFCP_BAR_ID, 1)])?; } 95 => { seq(cx, e, 0, &[(&PFCP_OUT_HDR_DESC, 1)])?; }
        93 => {
            let f = e.u8(0)?; cx.flags(e, 0, 1, &[(&PFCP_UE_IP_ADDRESS_FLAG_V6PL, 0x40), (&PFCP_UE_IP_ADDRESS_FLAG_CHV6, 0x20), (&PFCP_UE_IP_ADDRESS_FLAG_CHV4, 0x10), (&PFCP_UE_IP_ADDRESS_FLAG_V6D, 0x8), (&PFCP_UE_IP_ADDRESS_FLAG_SD, 0x4), (&PFCP_UE_IP_ADDRESS_FLAG_V4, 0x2), (&PFCP_UE_IP_ADDRESS_FLAG_V6, 0x1)])?; let mut o = 1;
            if f & 0x12 == 2 { o = seq(cx, e, o, &[(&PFCP_UE_IP_ADDR_IPV4, 4)])?; } if f & 0x21 == 1 { o = seq(cx, e, o, &[(&PFCP_UE_IP_ADDR_IPV6, 16)])?; } if f & 8 != 0 { seq(cx, e, o, &[(&PFCP_UE_IP_ADDR_IPV6_PREFIX, 1)])?; }
        }
        104 => { seq(cx, e, 0, &[(&PFCP_UR_SEQN, 4)])?; } 117 => { seq(cx, e, 0, &[(&PFCP_USER_PLANE_INACTIVITY_TIME, 4)])?; }
        123 => { cx.flags(e, 0, 1, &[(&PFCP_RQI_FLAG, 0x1)])?; } 124 => { cx.flags(e, 0, 1, &[(&PFCP_QFI_VALUE, 0x3f)])?; } 131 => { seq(cx, e, 0, &[(&PFCP_TRAFFIC_ENDPOINT_ID, 1)])?; }
        125 => { seq(cx, e, 0, &[(&PFCP_QUERY_URR_REFERENCE, 4)])?; } 157 => { seq(cx, e, 0, &[(&PFCP_AVERAGING_WINDOW, 4)])?; }
        141 => { let f = e.u8(0)?; if f & 1 != 0 { let n = cx.be(&PFCP_USER_ID_LENGTH_OF_IMSI, e, 1, 1)? as usize; imsi(cx, e, 2, n)?; } }
        159 => { let s = labels(e.d); cx.add_str(&PFCP_APN_DNN, e, 0, l, &s); }
        _ => {}
    }
    Ok(())
}
