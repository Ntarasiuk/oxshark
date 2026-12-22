//! Radiotap, IEEE 802.11, 802.1X (EAPOL) and EAP.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    RADIOTAP_PRESENT_TSFT = boolean("radiotap.present.tsft", "TSFT");
    RADIOTAP_PRESENT_FLAGS = boolean("radiotap.present.flags", "Flags");
    RADIOTAP_PRESENT_RATE = boolean("radiotap.present.rate", "Rate");
    RADIOTAP_PRESENT_CHANNEL = boolean("radiotap.present.channel", "Channel");
    RADIOTAP_PRESENT_FHSS = boolean("radiotap.present.fhss", "FHSS");
    RADIOTAP_PRESENT_DBM_ANTSIGNAL = boolean("radiotap.present.dbm_antsignal", "dBm Antenna Signal");
    RADIOTAP_PRESENT_DBM_ANTNOISE = boolean("radiotap.present.dbm_antnoise", "dBm Antenna Noise");
    RADIOTAP_PRESENT_LOCK_QUALITY = boolean("radiotap.present.lock_quality", "Lock Quality");
    RADIOTAP_PRESENT_TX_ATTENUATION = boolean("radiotap.present.tx_attenuation", "TX Attenuation");
    RADIOTAP_PRESENT_DB_TX_ATTENUATION = boolean("radiotap.present.db_tx_attenuation", "dB TX Attenuation");
    RADIOTAP_PRESENT_DBM_TX_POWER = boolean("radiotap.present.dbm_tx_power", "dBm TX Power");
    RADIOTAP_PRESENT_ANTENNA = boolean("radiotap.present.antenna", "Antenna");
    RADIOTAP_PRESENT_DB_ANTSIGNAL = boolean("radiotap.present.db_antsignal", "dB Antenna Signal");
    RADIOTAP_PRESENT_DB_ANTNOISE = boolean("radiotap.present.db_antnoise", "dB Antenna Noise");
    RADIOTAP_PRESENT_RXFLAGS = boolean("radiotap.present.rxflags", "RX flags");
    RADIOTAP_PRESENT_TXFLAGS = boolean("radiotap.present.txflags", "TX flags");
    RADIOTAP_PRESENT_RESERVED16 = boolean("radiotap.present.reserved16", "Reserved bit16");
    RADIOTAP_PRESENT_DATA_RETRIES = boolean("radiotap.present.data_retries", "data retries");
    RADIOTAP_PRESENT_XCHANNEL = boolean("radiotap.present.xchannel", "XChannel");
    RADIOTAP_PRESENT_MCS = boolean("radiotap.present.mcs", "MCS information");
    RADIOTAP_PRESENT_AMPDU = boolean("radiotap.present.ampdu", "A-MPDU Status");
    RADIOTAP_PRESENT_VHT = boolean("radiotap.present.vht", "VHT information");
    RADIOTAP_PRESENT_TIMESTAMP = boolean("radiotap.present.timestamp", "frame timestamp");
    RADIOTAP_PRESENT_HE = boolean("radiotap.present.he", "HE information");
    RADIOTAP_PRESENT_HE_MU = boolean("radiotap.present.he_mu", "HE-MU information");
    RADIOTAP_PRESENT_RESERVED25 = boolean("radiotap.present.reserved25", "Reserved bit25");
    RADIOTAP_PRESENT_PSDU = boolean("radiotap.present.0_length.psdu", "0 Length PSDU");
    RADIOTAP_PRESENT_L_SIG = boolean("radiotap.present.l_sig", "L-SIG");
    RADIOTAP_PRESENT_TLV = boolean("radiotap.present.tlv", "TLVs");
    RADIOTAP_PRESENT_RTAP_NS = boolean("radiotap.present.rtap_ns", "Radiotap NS next");
    RADIOTAP_PRESENT_VENDOR_NS = boolean("radiotap.present.vendor_ns", "Vendor NS next");
    RADIOTAP_PRESENT_EXT = boolean("radiotap.present.ext", "Ext");
    RADIOTAP_FLAGS_CFP = boolean("radiotap.flags.cfp", "CFP");
    RADIOTAP_FLAGS_PREAMBLE = boolean("radiotap.flags.preamble", "Preamble").flag("Short", "Long");
    RADIOTAP_FLAGS_WEP = boolean("radiotap.flags.wep", "WEP");
    RADIOTAP_FLAGS_FRAG = boolean("radiotap.flags.frag", "Fragmentation");
    RADIOTAP_FLAGS_FCS = boolean("radiotap.flags.fcs", "FCS at end");
    RADIOTAP_FLAGS_DATAPAD = boolean("radiotap.flags.datapad", "Data Pad");
    RADIOTAP_FLAGS_BADFCS = boolean("radiotap.flags.badfcs", "Bad FCS");
    RADIOTAP_FLAGS_SHORTGI = boolean("radiotap.flags.shortgi", "Short GI");
    RADIOTAP_CHANNEL_FLAGS_700MHZ = boolean("radiotap.channel.flags.700mhz", "700 MHz spectrum");
    RADIOTAP_CHANNEL_FLAGS_800MHZ = boolean("radiotap.channel.flags.800mhz", "800 MHz spectrum");
    RADIOTAP_CHANNEL_FLAGS_900MHZ = boolean("radiotap.channel.flags.900mhz", "900 MHz spectrum");
    RADIOTAP_CHANNEL_FLAGS_TURBO = boolean("radiotap.channel.flags.turbo", "Turbo");
    RADIOTAP_CHANNEL_FLAGS_CCK = boolean("radiotap.channel.flags.cck", "Complementary Code Keying (CCK)");
    RADIOTAP_CHANNEL_FLAGS_OFDM = boolean("radiotap.channel.flags.ofdm", "Orthogonal Frequency-Division Multiplexing (OFDM)");
    RADIOTAP_CHANNEL_FLAGS_2GHZ = boolean("radiotap.channel.flags.2ghz", "2 GHz spectrum");
    RADIOTAP_CHANNEL_FLAGS_5GHZ = boolean("radiotap.channel.flags.5ghz", "5 GHz spectrum");
    RADIOTAP_CHANNEL_FLAGS_PASSIVE = boolean("radiotap.channel.flags.passive", "Passive");
    RADIOTAP_CHANNEL_FLAGS_DYNAMIC = boolean("radiotap.channel.flags.dynamic", "Dynamic CCK-OFDM");
    RADIOTAP_CHANNEL_FLAGS_GFSK = boolean("radiotap.channel.flags.gfsk", "Gaussian Frequency Shift Keying (GFSK)");
    RADIOTAP_CHANNEL_FLAGS_GSM = boolean("radiotap.channel.flags.gsm", "GSM (900MHz)");
    RADIOTAP_CHANNEL_FLAGS_STURBO = boolean("radiotap.channel.flags.sturbo", "Static Turbo");
    RADIOTAP_CHANNEL_FLAGS_HALF = boolean("radiotap.channel.flags.half", "Half Rate Channel (10MHz Channel Width)");
    RADIOTAP_CHANNEL_FLAGS_QUARTER = boolean("radiotap.channel.flags.quarter", "Quarter Rate Channel (5MHz Channel Width)");
    RADIOTAP_RXFLAGS_BADPLCP = boolean("radiotap.rxflags.badplcp", "Bad PLCP");
    RADIOTAP_RXFLAGS_FAIL = boolean("radiotap.rxflags.fail", "Fail");
    RADIOTAP_RXFLAGS_CTS = boolean("radiotap.rxflags.cts", "CTS");
    RADIOTAP_RXFLAGS_RTS = boolean("radiotap.rxflags.rts", "RTS/CTS");
    RADIOTAP_RXFLAGS_NOACK = boolean("radiotap.rxflags.noack", "No ACK");
    RADIOTAP_RXFLAGS_NOSEQNO = boolean("radiotap.rxflags.noseqno", "Has Seqnum");
    RADIOTAP_RXFLAGS_ORDER = boolean("radiotap.rxflags.order", "Order");
    RADIOTAP_XCHANNEL_FLAGS_TURBO = boolean("radiotap.xchannel.flags.turbo", "Turbo");
    RADIOTAP_XCHANNEL_FLAGS_CCK = boolean("radiotap.xchannel.flags.cck", "Complementary Code Keying (CCK)");
    RADIOTAP_XCHANNEL_FLAGS_OFDM = boolean("radiotap.xchannel.flags.ofdm", "Orthogonal Frequency-Division Multiplexing (OFDM)");
    RADIOTAP_XCHANNEL_FLAGS_2GHZ = boolean("radiotap.xchannel.flags.2ghz", "2 GHz spectrum");
    RADIOTAP_XCHANNEL_FLAGS_5GHZ = boolean("radiotap.xchannel.flags.5ghz", "5 GHz spectrum");
    RADIOTAP_CHANNEL_XTYPE_PASSIVE = boolean("radiotap.channel.xtype.passive", "Passive");
    RADIOTAP_XCHANNEL_FLAGS_DYNAMIC = boolean("radiotap.xchannel.flags.dynamic", "Dynamic CCK-OFDM");
    RADIOTAP_XCHANNEL_FLAGS_GFSK = boolean("radiotap.xchannel.flags.gfsk", "Gaussian Frequency Shift Keying (GFSK)");
    RADIOTAP_XCHANNEL_FLAGS_GSM = boolean("radiotap.xchannel.flags.gsm", "GSM (900MHz)");
    RADIOTAP_XCHANNEL_FLAGS_STURBO = boolean("radiotap.xchannel.flags.sturbo", "Static Turbo");
    RADIOTAP_XCHANNEL_FLAGS_HALF = boolean("radiotap.xchannel.flags.half", "Half Rate Channel (10MHz Channel Width)");
    RADIOTAP_XCHANNEL_FLAGS_QUARTER = boolean("radiotap.xchannel.flags.quarter", "Quarter Rate Channel (5MHz Channel Width)");
    RADIOTAP_XCHANNEL_FLAGS_HT20 = boolean("radiotap.xchannel.flags.ht20", "HT Channel (20MHz Channel Width)");
    RADIOTAP_XCHANNEL_FLAGS_HT40U = boolean("radiotap.xchannel.flags.ht40u", "HT Channel (40MHz Channel Width with Extension channel above)");
    RADIOTAP_XCHANNEL_FLAGS_HT40D = boolean("radiotap.xchannel.flags.ht40d", "HT Channel (40MHz Channel Width with Extension channel below)");
    RADIOTAP_MCS_HAVE_BW = boolean("radiotap.mcs.have_bw", "Bandwidth");
    RADIOTAP_MCS_HAVE_INDEX = boolean("radiotap.mcs.have_index", "MCS index");
    RADIOTAP_MCS_HAVE_GI = boolean("radiotap.mcs.have_gi", "Guard interval");
    RADIOTAP_MCS_HAVE_FORMAT = boolean("radiotap.mcs.have_format", "Format");
    RADIOTAP_MCS_HAVE_FEC = boolean("radiotap.mcs.have_fec", "FEC type");
    RADIOTAP_MCS_HAVE_STBC = boolean("radiotap.mcs.have_stbc", "STBC streams");
    RADIOTAP_MCS_HAVE_NESS = boolean("radiotap.mcs.have_ness", "Number of extension spatial streams");
    RADIOTAP_MCS_NESS_BIT1 = uint("radiotap.mcs.ness_bit1", "Number of extension spatial streams bit 1");
    RADIOTAP_MCS_BW = uint("radiotap.mcs.bw", "Bandwidth");
    RADIOTAP_MCS_GI = uint("radiotap.mcs.gi", "Guard interval");
    RADIOTAP_MCS_FORMAT = uint("radiotap.mcs.format", "Format");
    RADIOTAP_MCS_FEC = uint("radiotap.mcs.fec", "FEC type");
    RADIOTAP_MCS_STBC = uint("radiotap.mcs.stbc", "STBC streams");
    RADIOTAP_MCS_NESS_BIT0 = uint("radiotap.mcs.ness_bit0", "Number of extension spatial streams bit 0");
    RADIOTAP_AMPDU_FLAGS_REPORT_ZEROLEN = boolean("radiotap.ampdu.flags.report_zerolen", "Driver reports 0-length subframes in this A-MPDU");
    RADIOTAP_AMPDU_FLAGS_IS_ZEROLEN = boolean("radiotap.ampdu.flags.is_zerolen", "This is a 0-length subframe");
    RADIOTAP_AMPDU_FLAGS_LASTKNOWN = boolean("radiotap.ampdu.flags.lastknown", "Last subframe of this A-MPDU is known");
    RADIOTAP_AMPDU_FLAGS_LAST = boolean("radiotap.ampdu.flags.last", "This is the last subframe of this A-MPDU");
    RADIOTAP_AMPDU_FLAGS_DELIM_CRC_ERROR = boolean("radiotap.ampdu.flags.delim_crc_error", "Delimiter CRC error on this subframe");
    RADIOTAP_AMPDU_FLAGS_EOF = boolean("radiotap.ampdu.flags.eof", "EOF on this subframe");
    RADIOTAP_AMPDU_FLAGS_EOF_KNOWN = boolean("radiotap.ampdu.flags.eof_known", "EOF of this A-MPDU is known");
    RADIOTAP_VHT_HAVE_STBC = boolean("radiotap.vht.have_stbc", "STBC");
    RADIOTAP_VHT_HAVE_TXOP_PS = boolean("radiotap.vht.have_txop_ps", "TXOP_PS_NOT_ALLOWED");
    RADIOTAP_VHT_HAVE_GI = boolean("radiotap.vht.have_gi", "Guard interval");
    RADIOTAP_VHT_HAVE_SGI_NSYM_DA = boolean("radiotap.vht.have_sgi_nsym_da", "SGI Nsym disambiguation");
    RADIOTAP_VHT_LDPC_EXTRA = boolean("radiotap.vht.ldpc_extra", "LDPC extra OFDM symbol");
    RADIOTAP_VHT_HAVE_BEAMFORMED = boolean("radiotap.vht.have_beamformed", "Beamformed");
    RADIOTAP_MCS_HAVE_GID = boolean("radiotap.mcs.have_gid", "Group ID");
    RADIOTAP_MCS_HAVE_PAID = boolean("radiotap.mcs.have_paid", "Partial AID");
    RADIOTAP_VHT_STBC = boolean("radiotap.vht.stbc", "STBC");
    RADIOTAP_VHT_TXOP_PS = boolean("radiotap.vht.txop_ps", "TXOP_PS_NOT_ALLOWED");
    RADIOTAP_VHT_GI = uint("radiotap.vht.gi", "Guard interval");
    RADIOTAP_VHT_SGI_NSYM_DA = boolean("radiotap.vht.sgi_nsym_da", "SGI Nsym disambiguation");
    RADIOTAP_VHT_BEAMFORMED = boolean("radiotap.vht.beamformed", "Beamformed");
    RADIOTAP_TIMESTAMP_UNIT = uint("radiotap.timestamp.unit", "time unit");
    RADIOTAP_TIMESTAMP_SAMPLINGPOS = uint("radiotap.timestamp.samplingpos", "sampling position");
    RADIOTAP_TIMESTAMP_FLAGS_32BIT = boolean("radiotap.timestamp.flags.32bit", "32-bit counter");
    RADIOTAP_TIMESTAMP_FLAGS_ACCURACY = boolean("radiotap.timestamp.flags.accuracy", "accuracy field");
    WLAN_FC_VERSION = uint("wlan.fc.version", "Version");
    WLAN_FC_TYPE = uint("wlan.fc.type", "Type").vals(&[(0, "Management frame"), (1, "Control frame"), (2, "Data frame"), (3, "Extension frame")]);
    WLAN_FC_SUBTYPE = uint("wlan.fc.subtype", "Subtype");
    WLAN_FC_DS = hex("wlan.fc.ds", "DS status", 2).vals(&[(0, "Not leaving DS or network is operating in AD-HOC mode (To DS: 0 From DS: 0)"), (1, "Frame from STA to DS via an AP (To DS: 1 From DS: 0)"), (2, "Frame from DS to a STA via AP(To DS: 0 From DS: 1)"), (3, "WDS (AP to AP) or Mesh (MP to MP) Frame (To DS: 1 From DS: 1)")]);
    WLAN_FC_FRAG = boolean("wlan.fc.frag", "More Fragments").flag("More fragments follow", "This is the last fragment");
    WLAN_FC_RETRY = boolean("wlan.fc.retry", "Retry").flag("Frame is being retransmitted", "Frame is not being retransmitted");
    WLAN_FC_PWRMGT = boolean("wlan.fc.pwrmgt", "PWR MGT").flag("STA will go to sleep", "STA will stay up");
    WLAN_FC_MOREDATA = boolean("wlan.fc.moredata", "More Data").flag("Data is buffered for STA at AP", "No data buffered");
    WLAN_FC_PROTECTED = boolean("wlan.fc.protected", "Protected flag").flag("Data is protected", "Data is not protected");
    WLAN_FC_ORDER = boolean("wlan.fc.order", "+HTC/Order flag").flag("Order or HTC field present", "Not strictly ordered");
    WLAN_FRAG = uint("wlan.frag", "Fragment number");
    WLAN_SEQ = uint("wlan.seq", "Sequence number");
    WLAN_QOS_TID = uint("wlan.qos.tid", "TID");
    WLAN_QOS_PRIORITY = uint("wlan.qos.priority", "Priority").vals(&[(0, "Best Effort (Best Effort)"), (1, "Background (Background)"), (2, "Spare (Background)"), (3, "Excellent Effort (Best Effort)"), (4, "Controlled Load (Video)"), (5, "Video (Video)"), (6, "Voice (Voice)"), (7, "Network Control (Voice)")]);
    WLAN_QOS_EOSP = boolean("wlan.qos.eosp", "EOSP").flag("Service Period End", "Service Period");
    WLAN_QOS_BIT4 = boolean("wlan.qos.bit4", "QoS bit 4");
    WLAN_QOS_ACK = hex("wlan.qos.ack", "Ack Policy", 4).vals(&[(0, "Normal Ack"), (1, "No Ack"), (2, "No explicit acknowledgment"), (3, "Block Ack")]);
    WLAN_QOS_AMSDUPRESENT = boolean("wlan.qos.amsdupresent", "Payload Type").flag("A-MSDU", "MSDU");
    WLAN_QOS_QUEUE_SIZE = uint("wlan.qos.queue_size", "Queue Size");
    WLAN_QOS_TXOP_DUR_REQ = uint("wlan.qos.txop_dur_req", "TXOP Duration Requested");
    WLAN_FIXED_CAPABILITIES_ESS = boolean("wlan.fixed.capabilities.ess", "ESS capabilities");
    WLAN_FIXED_CAPABILITIES_IBSS = boolean("wlan.fixed.capabilities.ibss", "IBSS status");
    WLAN_FIXED_CAPABILITIES_RESERVED1 = uint("wlan.fixed.capabilities.reserved1", "Reserved");
    WLAN_FIXED_CAPABILITIES_RESERVED2 = uint("wlan.fixed.capabilities.reserved2", "Reserved");
    WLAN_FIXED_CAPABILITIES_PRIVACY = boolean("wlan.fixed.capabilities.privacy", "Privacy");
    WLAN_FIXED_CAPABILITIES_SHORT_PREAMBLE = boolean("wlan.fixed.capabilities.short_preamble", "Short Preamble");
    WLAN_FIXED_CAPABILITIES_CRITICAL_UPDATE_FLAG = boolean("wlan.fixed.capabilities.critical_update_flag", "Critical Update Flag");
    WLAN_FIXED_CAPABILITIES_NONTRAN_BSS_CRITICAL_UPDATE_FLAG = boolean("wlan.fixed.capabilities.nontran_bss_critical_update_flag", "Nontransmitted BSSIDs Critical Update Flag");
    WLAN_FIXED_CAPABILITIES_SPEC_MAN = boolean("wlan.fixed.capabilities.spec_man", "Spectrum Management");
    WLAN_FIXED_CAPABILITIES_QOS = boolean("wlan.fixed.capabilities.qos", "QoS");
    WLAN_FIXED_CAPABILITIES_SHORT_SLOT_TIME = boolean("wlan.fixed.capabilities.short_slot_time", "Short Slot Time");
    WLAN_FIXED_CAPABILITIES_APSD = boolean("wlan.fixed.capabilities.apsd", "Automatic Power Save Delivery");
    WLAN_FIXED_CAPABILITIES_RADIO_MEASUREMENT = boolean("wlan.fixed.capabilities.radio_measurement", "Radio Measurement");
    WLAN_FIXED_CAPABILITIES_EPD = boolean("wlan.fixed.capabilities.epd", "EPD");
    WLAN_FIXED_CAPABILITIES_RESERVED5 = uint("wlan.fixed.capabilities.reserved5", "Reserved");
    WLAN_FIXED_CAPABILITIES_RESERVED6 = uint("wlan.fixed.capabilities.reserved6", "Reserved");
    WLAN_TIM_BMAPCTL_MULTICAST = boolean("wlan.tim.bmapctl.multicast", "Multicast");
    WLAN_TIM_BMAPCTL_OFFSET = hex("wlan.tim.bmapctl.offset", "Bitmap Offset", 2);
    WLAN_ERP_INFO_ERP_PRESENT = boolean("wlan.erp_info.erp_present", "Non ERP Present").flag("Set", "Not set");
    WLAN_ERP_INFO_USE_PROTECTION = boolean("wlan.erp_info.use_protection", "Use Protection").flag("Set", "Not set");
    WLAN_ERP_INFO_BARKER_PREAMBLE_MODE = boolean("wlan.erp_info.barker_preamble_mode", "Barker Preamble Mode").flag("Set", "Not set");
    WLAN_ERP_INFO_RESERVED = hex("wlan.erp_info.reserved", "Reserved", 2);
    WLAN_RSN_CAPABILITIES_PREAUTH = boolean("wlan.rsn.capabilities.preauth", "RSN Pre-Auth capabilities");
    WLAN_RSN_CAPABILITIES_NO_PAIRWISE = boolean("wlan.rsn.capabilities.no_pairwise", "RSN No Pairwise capabilities");
    WLAN_RSN_CAPABILITIES_PTKSA_REPLAY_COUNTER = hex("wlan.rsn.capabilities.ptksa_replay_counter", "RSN PTKSA Replay Counter capabilities", 4);
    WLAN_RSN_CAPABILITIES_GTKSA_REPLAY_COUNTER = hex("wlan.rsn.capabilities.gtksa_replay_counter", "RSN GTKSA Replay Counter capabilities", 4);
    WLAN_RSN_CAPABILITIES_MFPR = boolean("wlan.rsn.capabilities.mfpr", "Management Frame Protection Required");
    WLAN_RSN_CAPABILITIES_MFPC = boolean("wlan.rsn.capabilities.mfpc", "Management Frame Protection Capable");
    WLAN_RSN_CAPABILITIES_JMR = boolean("wlan.rsn.capabilities.jmr", "Joint Multi-band RSNA");
    WLAN_RSN_CAPABILITIES_PEERKEY = boolean("wlan.rsn.capabilities.peerkey", "PeerKey Enabled");
    WLAN_RSN_CAPABILITIES_SPP_AMSDU_CAP = boolean("wlan.rsn.capabilities.spp_amsdu_cap", "SPP A-MSDU Capable");
    WLAN_RSN_CAPABILITIES_SPP_AMSDU_REQ = boolean("wlan.rsn.capabilities.spp_amsdu_req", "SPP A-MSDU Required");
    WLAN_RSN_CAPABILITIES_PBAC = boolean("wlan.rsn.capabilities.pbac", "PBAC (protected block ack agreement capable)");
    WLAN_RSN_CAPABILITIES_EXTENDED_KEY_ID_IAF = boolean("wlan.rsn.capabilities.extended_key_id_iaf", "Extended Key ID for Individually Addressed Frames");
    WLAN_RSN_CAPABILITIES_OCVC = boolean("wlan.rsn.capabilities.ocvc", "OCVC");
    WLAN_MOBILITY_DOMAIN_FT_CAPAB_FT_OVER_DS = hex("wlan.mobility_domain.ft_capab.ft_over_ds", "Fast BSS Transition over DS", 2);
    WLAN_MOBILITY_DOMAIN_FT_CAPAB_RESOURCE_REQ = hex("wlan.mobility_domain.ft_capab.resource_req", "Resource Request Protocol Capability", 2);
    WLAN_HT_INFO_SECCHANOFFSET = hex("wlan.ht.info.secchanoffset", "Secondary channel offset", 2);
    WLAN_HT_INFO_CHANWIDTH = boolean("wlan.ht.info.chanwidth", "Supported channel width");
    WLAN_HT_INFO_RIFS = boolean("wlan.ht.info.rifs", "Reduced Interframe Spacing (RIFS)");
    WLAN_HT_INFO_RESERVED_B4_B7 = hex("wlan.ht.info.reserved_b4_b7", "Reserved", 2);
    WLAN_HT_INFO_HT_PROTECTION = hex("wlan.ht.info.ht_protection", "HT Protection", 4);
    WLAN_HT_INFO_GREENFIELD = boolean("wlan.ht.info.greenfield", "Non-greenfield STAs present");
    WLAN_HT_INFO_RESERVED_B11 = hex("wlan.ht.info.reserved_b11", "Reserved", 4);
    WLAN_HT_INFO_OBSSNONHT = boolean("wlan.ht.info.obssnonht", "OBSS non-HT STAs present");
    WLAN_HT_INFO_CHAN_CENTER_FREQ_SEG_2 = uint("wlan.ht.info.chan_center_freq_seg_2", "Channel Center Frequency Segment 2");
    WLAN_HT_INFO_RESERVED_B21_B23 = hex("wlan.ht.info.reserved_b21_b23", "Reserved", 4);
    WLAN_HT_INFO_RESERVED_B24_B29 = hex("wlan.ht.info.reserved_b24_b29", "Reserved", 4);
    WLAN_HT_INFO_DUALBEACON = boolean("wlan.ht.info.dualbeacon", "Dual beacon");
    WLAN_HT_INFO_DUALCTS = boolean("wlan.ht.info.dualcts", "Dual Clear To Send (CTS) protection");
    WLAN_HT_INFO_STBCBEACON = boolean("wlan.ht.info.stbcbeacon", "STBC Beacon");
    WLAN_HT_INFO_RESERVED_B33_B39 = hex("wlan.ht.info.reserved_b33_b39", "Reserved", 4);
    WLAN_EXTCAP_B0 = boolean("wlan.extcap.b0", "20/40 BSS Coexistence Management Support");
    WLAN_EXTCAP_B1 = hex("wlan.extcap.b1", "General Link (GLK)", 2);
    WLAN_EXTCAP_B2 = boolean("wlan.extcap.b2", "Extended Channel Switching");
    WLAN_EXTCAP_B3 = hex("wlan.extcap.b3", "GLK-GCR", 2);
    WLAN_EXTCAP_B4 = boolean("wlan.extcap.b4", "PSMP Capability");
    WLAN_EXTCAP_B5 = hex("wlan.extcap.b5", "Reserved", 2);
    WLAN_EXTCAP_B6 = boolean("wlan.extcap.b6", "S-PSMP Support");
    WLAN_EXTCAP_B7 = boolean("wlan.extcap.b7", "Event");
    WLAN_EXTCAP_B8 = boolean("wlan.extcap.b8", "Diagnostics");
    WLAN_EXTCAP_B9 = boolean("wlan.extcap.b9", "Multicast Diagnostics");
    WLAN_EXTCAP_B10 = boolean("wlan.extcap.b10", "Location Tracking");
    WLAN_EXTCAP_B11 = boolean("wlan.extcap.b11", "FMS");
    WLAN_EXTCAP_B12 = boolean("wlan.extcap.b12", "Proxy ARP Service");
    WLAN_EXTCAP_B13 = boolean("wlan.extcap.b13", "Colocated Interference Reporting");
    WLAN_EXTCAP_B14 = boolean("wlan.extcap.b14", "Civic Location");
    WLAN_EXTCAP_B15 = boolean("wlan.extcap.b15", "Geospatial Location");
    WLAN_EXTCAP_B16 = boolean("wlan.extcap.b16", "TFS");
    WLAN_EXTCAP_B17 = boolean("wlan.extcap.b17", "WNM Sleep Mode");
    WLAN_EXTCAP_B18 = boolean("wlan.extcap.b18", "TIM Broadcast");
    WLAN_EXTCAP_B19 = boolean("wlan.extcap.b19", "BSS Transition");
    WLAN_EXTCAP_B20 = boolean("wlan.extcap.b20", "QoS Traffic Capability");
    WLAN_EXTCAP_B21 = boolean("wlan.extcap.b21", "AC Station Count");
    WLAN_EXTCAP_B22 = boolean("wlan.extcap.b22", "Multiple BSSID");
    WLAN_EXTCAP_B23 = boolean("wlan.extcap.b23", "Timing Measurement");
    WLAN_EXTCAP_B24 = boolean("wlan.extcap.b24", "Channel Usage");
    WLAN_EXTCAP_B25 = boolean("wlan.extcap.b25", "SSID List");
    WLAN_EXTCAP_B26 = boolean("wlan.extcap.b26", "DMS");
    WLAN_EXTCAP_B27 = boolean("wlan.extcap.b27", "UTC TSF Offset");
    WLAN_EXTCAP_B28 = boolean("wlan.extcap.b28", "TPU Buffer STA Support");
    WLAN_EXTCAP_B29 = boolean("wlan.extcap.b29", "TDLS Peer PSM Support");
    WLAN_EXTCAP_B30 = boolean("wlan.extcap.b30", "TDLS Channel Switching");
    WLAN_EXTCAP_B31 = boolean("wlan.extcap.b31", "Interworking");
    WLAN_EXTCAP_B32 = boolean("wlan.extcap.b32", "QoS Map");
    WLAN_EXTCAP_B33 = boolean("wlan.extcap.b33", "EBR");
    WLAN_EXTCAP_B34 = boolean("wlan.extcap.b34", "SSPN Interface");
    WLAN_EXTCAP_B35 = hex("wlan.extcap.b35", "Reserved", 2);
    WLAN_EXTCAP_B36 = boolean("wlan.extcap.b36", "MSGCF Capability");
    WLAN_EXTCAP_B37 = boolean("wlan.extcap.b37", "TDLS Support");
    WLAN_EXTCAP_B38 = boolean("wlan.extcap.b38", "TDLS Prohibited");
    WLAN_EXTCAP_B39 = boolean("wlan.extcap.b39", "TDLS Channel Switching Prohibited");
    WLAN_EXTCAP_B40 = boolean("wlan.extcap.b40", "Reject Unadmitted Frame");
    WLAN_EXTCAP_SERV_INT_GRANULARITY = uint("wlan.extcap.serv_int_granularity", "Service Interval Granularity");
    WLAN_EXTCAP_B44 = boolean("wlan.extcap.b44", "Identifier Location");
    WLAN_EXTCAP_B45 = boolean("wlan.extcap.b45", "U-APSD Coexistence");
    WLAN_EXTCAP_B46 = boolean("wlan.extcap.b46", "WNM Notification");
    WLAN_EXTCAP_B47 = hex("wlan.extcap.b47", "QAB Capability", 2);
    WLAN_EXTCAP_B48 = boolean("wlan.extcap.b48", "UTF-8 SSID");
    WLAN_EXTCAP_B49 = boolean("wlan.extcap.b49", "QMF Activated");
    WLAN_EXTCAP_B50 = boolean("wlan.extcap.b50", "QMF Reconfiguration Activated");
    WLAN_EXTCAP_B51 = boolean("wlan.extcap.b51", "Robust AV Streaming");
    WLAN_EXTCAP_B52 = boolean("wlan.extcap.b52", "Advanced GCR");
    WLAN_EXTCAP_B53 = boolean("wlan.extcap.b53", "Mesh GCR");
    WLAN_EXTCAP_B54 = boolean("wlan.extcap.b54", "SCS");
    WLAN_EXTCAP_B55 = boolean("wlan.extcap.b55", "QLoad Report");
    WLAN_EXTCAP_B56 = boolean("wlan.extcap.b56", "Alternate EDCA");
    WLAN_EXTCAP_B57 = boolean("wlan.extcap.b57", "Unprotected TXOP Negotiation");
    WLAN_EXTCAP_B58 = boolean("wlan.extcap.b58", "Protected TXOP Negotiation");
    WLAN_EXTCAP_B59 = hex("wlan.extcap.b59", "Reserved", 2);
    WLAN_EXTCAP_B60 = boolean("wlan.extcap.b60", "Protected QLoad Report");
    WLAN_EXTCAP_B61 = boolean("wlan.extcap.b61", "TDLS Wider Bandwidth");
    WLAN_EXTCAP_B62 = boolean("wlan.extcap.b62", "Operating Mode Notification");
    WLAN_EXTCAP_B63 = uint("wlan.extcap.b63", "Max Number Of MSDUs In A-MSDU");
    WLAN_VHT_CAPABILITIES_MAXMPDULENGTH = hex("wlan.vht.capabilities.maxmpdulength", "Maximum MPDU Length", 8);
    WLAN_VHT_CAPABILITIES_SUPPORTEDCHANWIDTHSET = hex("wlan.vht.capabilities.supportedchanwidthset", "Supported Channel Width Set", 8);
    WLAN_VHT_CAPABILITIES_RXLDPC = boolean("wlan.vht.capabilities.rxldpc", "Rx LDPC");
    WLAN_VHT_CAPABILITIES_SHORT80 = boolean("wlan.vht.capabilities.short80", "Short GI for 80MHz/TVHT_MODE_4C");
    WLAN_VHT_CAPABILITIES_SHORT160 = boolean("wlan.vht.capabilities.short160", "Short GI for 160MHz and 80+80MHz");
    WLAN_VHT_CAPABILITIES_TXSTBC = boolean("wlan.vht.capabilities.txstbc", "Tx STBC");
    WLAN_VHT_CAPABILITIES_RXSTBC = hex("wlan.vht.capabilities.rxstbc", "Rx STBC", 8);
    WLAN_VHT_CAPABILITIES_SUBEAMFORMER = boolean("wlan.vht.capabilities.subeamformer", "SU Beamformer Capable");
    WLAN_VHT_CAPABILITIES_SUBEAMFORMEE = boolean("wlan.vht.capabilities.subeamformee", "SU Beamformee Capable");
    WLAN_VHT_CAPABILITIES_BEAMFORMEE_STS_CAP = hex("wlan.vht.capabilities.beamformee_sts_cap", "Beamformee STS Capability", 8);
    WLAN_VHT_CAPABILITIES_SOUNDINGDIMENSIONS = hex("wlan.vht.capabilities.soundingdimensions", "Number of Sounding Dimensions", 8);
    WLAN_VHT_CAPABILITIES_MUBEAMFORMER = boolean("wlan.vht.capabilities.mubeamformer", "MU Beamformer Capable");
    WLAN_VHT_CAPABILITIES_MUBEAMFORMEE = boolean("wlan.vht.capabilities.mubeamformee", "MU Beamformee Capable");
    WLAN_VHT_CAPABILITIES_VHTTXOPPS = boolean("wlan.vht.capabilities.vhttxopps", "TXOP PS");
    WLAN_VHT_CAPABILITIES_VHTHTC = boolean("wlan.vht.capabilities.vhthtc", "+HTC-VHT Capable");
    WLAN_VHT_CAPABILITIES_MAXAMPDU = hex("wlan.vht.capabilities.maxampdu", "Max A-MPDU Length Exponent", 8);
    WLAN_VHT_CAPABILITIES_LINKADAPT = hex("wlan.vht.capabilities.linkadapt", "VHT Link Adaptation", 8);
    WLAN_VHT_CAPABILITIES_RXPATCONSIST = boolean("wlan.vht.capabilities.rxpatconsist", "Rx Antenna Pattern Consistency");
    WLAN_VHT_CAPABILITIES_TXPATCONSIST = boolean("wlan.vht.capabilities.txpatconsist", "Tx Antenna Pattern Consistency");
    WLAN_VHT_CAPABILITIES_EXT_NSS_BW_SUPPORT = hex("wlan.vht.capabilities.ext_nss_bw_support", "Extended NSS BW Support", 8);
    WLAN_VHT_MCSSET_RXMCSMAP_SS1 = hex("wlan.vht.mcsset.rxmcsmap.ss1", "Rx 1 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS2 = hex("wlan.vht.mcsset.rxmcsmap.ss2", "Rx 2 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS3 = hex("wlan.vht.mcsset.rxmcsmap.ss3", "Rx 3 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS4 = hex("wlan.vht.mcsset.rxmcsmap.ss4", "Rx 4 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS5 = hex("wlan.vht.mcsset.rxmcsmap.ss5", "Rx 5 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS6 = hex("wlan.vht.mcsset.rxmcsmap.ss6", "Rx 6 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS7 = hex("wlan.vht.mcsset.rxmcsmap.ss7", "Rx 7 SS", 4);
    WLAN_VHT_MCSSET_RXMCSMAP_SS8 = hex("wlan.vht.mcsset.rxmcsmap.ss8", "Rx 8 SS", 4);
    WLAN_VHT_MCSSET_RXHIGHESTLONGGIRATE = hex("wlan.vht.mcsset.rxhighestlonggirate", "Rx Highest Long GI Data Rate (in Mb/s, 0 = subfield not in use)", 4);
    WLAN_VHT_MCSSET_MAX_NSTS_TOTAL = uint("wlan.vht.mcsset.max_nsts_total", "MaX NSTS Total");
    WLAN_VHT_MCSSET_TXMCSMAP_SS1 = hex("wlan.vht.mcsset.txmcsmap.ss1", "Tx 1 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS2 = hex("wlan.vht.mcsset.txmcsmap.ss2", "Tx 2 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS3 = hex("wlan.vht.mcsset.txmcsmap.ss3", "Tx 3 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS4 = hex("wlan.vht.mcsset.txmcsmap.ss4", "Tx 4 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS5 = hex("wlan.vht.mcsset.txmcsmap.ss5", "Tx 5 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS6 = hex("wlan.vht.mcsset.txmcsmap.ss6", "Tx 6 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS7 = hex("wlan.vht.mcsset.txmcsmap.ss7", "Tx 7 SS", 4);
    WLAN_VHT_MCSSET_TXMCSMAP_SS8 = hex("wlan.vht.mcsset.txmcsmap.ss8", "Tx 8 SS", 4);
    WLAN_VHT_MCSSET_TXHIGHESTLONGGIRATE = hex("wlan.vht.mcsset.txhighestlonggirate", "Tx Highest Long GI Data Rate  (in Mb/s, 0 = subfield not in use)", 4);
    WLAN_VHT_MCSSET_VHT_EXT_NSS_BW_CAPABLE = boolean("wlan.vht.mcsset.vht_ext_nss_bw_capable", "VHT Extended NSS BW Capable");
    WLAN_VHT_MCSSET_RESERVED = hex("wlan.vht.mcsset.reserved", "Reserved", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS1 = hex("wlan.vht.op.basicmcsmap.ss1", "Basic 1 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS2 = hex("wlan.vht.op.basicmcsmap.ss2", "Basic 2 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS3 = hex("wlan.vht.op.basicmcsmap.ss3", "Basic 3 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS4 = hex("wlan.vht.op.basicmcsmap.ss4", "Basic 4 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS5 = hex("wlan.vht.op.basicmcsmap.ss5", "Basic 5 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS6 = hex("wlan.vht.op.basicmcsmap.ss6", "Basic 6 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS7 = hex("wlan.vht.op.basicmcsmap.ss7", "Basic 7 SS", 4);
    WLAN_VHT_OP_BASICMCSMAP_SS8 = hex("wlan.vht.op.basicmcsmap.ss8", "Basic 8 SS", 4);
    WLAN_HT_MCSSET_RXBITMASK_0TO7 = hex("wlan.ht.mcsset.rxbitmask.0to7", "Rx Bitmask Bits 0-7", 8);
    WLAN_HT_MCSSET_RXBITMASK_8TO15 = hex("wlan.ht.mcsset.rxbitmask.8to15", "Rx Bitmask Bits 8-15", 8);
    WLAN_HT_MCSSET_RXBITMASK_16TO23 = hex("wlan.ht.mcsset.rxbitmask.16to23", "Rx Bitmask Bits 16-23", 8);
    WLAN_HT_MCSSET_RXBITMASK_24TO31 = hex("wlan.ht.mcsset.rxbitmask.24to31", "Rx Bitmask Bits 24-31", 8);
    WLAN_HT_MCSSET_RXBITMASK_32 = hex("wlan.ht.mcsset.rxbitmask.32", "Rx Bitmask Bit 32", 8);
    WLAN_HT_MCSSET_RXBITMASK_33TO38 = hex("wlan.ht.mcsset.rxbitmask.33to38", "Rx Bitmask Bits 33-38", 8);
    WLAN_HT_MCSSET_RXBITMASK_39TO52 = hex("wlan.ht.mcsset.rxbitmask.39to52", "Rx Bitmask Bits 39-52", 8);
    WLAN_HT_MCSSET_RXBITMASK_53TO76 = hex("wlan.ht.mcsset.rxbitmask.53to76", "Rx Bitmask Bits 53-76", 8);
    WLAN_HT_MCSSET_HIGHESTDATARATE = hex("wlan.ht.mcsset.highestdatarate", "Highest Supported Data Rate", 4);
    WLAN_HT_MCSSET_TXSETDEFINED = boolean("wlan.ht.mcsset.txsetdefined", "Tx Supported MCS Set");
    WLAN_HT_MCSSET_TXRXMCSNOTEQUAL = boolean("wlan.ht.mcsset.txrxmcsnotequal", "Tx and Rx MCS Set");
    WLAN_HT_MCSSET_TXMAXSS = hex("wlan.ht.mcsset.txmaxss", "Maximum Number of Tx Spatial Streams Supported", 4);
    WLAN_HT_MCSSET_TXUNEQUALMOD = boolean("wlan.ht.mcsset.txunequalmod", "Unequal Modulation");
    WLAN_HT_CAPABILITIES_LDPCCODING = boolean("wlan.ht.capabilities.ldpccoding", "HT LDPC coding capability");
    WLAN_HT_CAPABILITIES_WIDTH = boolean("wlan.ht.capabilities.width", "HT Support channel width");
    WLAN_HT_CAPABILITIES_SM = hex("wlan.ht.capabilities.sm", "HT SM Power Save", 4);
    WLAN_HT_CAPABILITIES_GREEN = boolean("wlan.ht.capabilities.green", "HT Green Field");
    WLAN_HT_CAPABILITIES_SHORT20 = boolean("wlan.ht.capabilities.short20", "HT Short GI for 20MHz");
    WLAN_HT_CAPABILITIES_SHORT40 = boolean("wlan.ht.capabilities.short40", "HT Short GI for 40MHz");
    WLAN_HT_CAPABILITIES_TXSTBC = boolean("wlan.ht.capabilities.txstbc", "HT Tx STBC");
    WLAN_HT_CAPABILITIES_RXSTBC = hex("wlan.ht.capabilities.rxstbc", "HT Rx STBC", 4);
    WLAN_HT_CAPABILITIES_INFO_RESERVED_B10 = hex("wlan.ht.capabilities.info_reserved_b10", "Reserved", 4);
    WLAN_HT_CAPABILITIES_AMSDU = boolean("wlan.ht.capabilities.amsdu", "HT Max A-MSDU length");
    WLAN_HT_CAPABILITIES_DSSCCK = boolean("wlan.ht.capabilities.dsscck", "HT DSSS/CCK mode in 40MHz");
    WLAN_HT_CAPABILITIES_INFO_RESERVED_B13 = hex("wlan.ht.capabilities.info_reserved_b13", "Reserved", 4);
    WLAN_HT_CAPABILITIES_40MHZINTOLERANT = boolean("wlan.ht.capabilities.40mhzintolerant", "HT Forty MHz Intolerant");
    WLAN_HT_CAPABILITIES_INFO_RESERVED_B15 = hex("wlan.ht.capabilities.info_reserved_b15", "Reserved", 4);
    WLAN_HT_AMPDUPARAM_MAXLENGTH = hex("wlan.ht.ampduparam.maxlength", "Maximum Rx A-MPDU Length Exponent", 2);
    WLAN_HT_AMPDUPARAM_MPDU_START_SPACING = hex("wlan.ht.ampduparam.mpdu_start_spacing", "Minimum MPDU Start Spacing", 2);
    WLAN_HT_AMPDUPARAM_RESERVED = hex("wlan.ht.ampduparam.reserved", "Reserved", 2);
    WLAN_HTEX_CAPABILITIES_RESERVED_B0_B7 = hex("wlan.htex.capabilities.reserved_b0_b7", "Reserved", 4);
    WLAN_HTEX_CAPABILITIES_MCS = hex("wlan.htex.capabilities.mcs", "MCS Feedback capability", 4);
    WLAN_HTEX_CAPABILITIES_HTC = boolean("wlan.htex.capabilities.htc", "HT variant HT Control field");
    WLAN_HTEX_CAPABILITIES_RDRESPONDER = boolean("wlan.htex.capabilities.rdresponder", "Reverse Direction Responder");
    WLAN_HTEX_CAPABILITIES_RESERVED_B12_B15 = hex("wlan.htex.capabilities.reserved_b12_b15", "Reserved", 4);
    WLAN_TXBF_TXBF = boolean("wlan.txbf.txbf", "Implicit Transmit Beamforming Receiving");
    WLAN_TXBF_RXSS = boolean("wlan.txbf.rxss", "Receive Staggered Sounding");
    WLAN_TXBF_TXSS = boolean("wlan.txbf.txss", "Transmit Staggered Sounding");
    WLAN_TXBF_RXNDP = boolean("wlan.txbf.rxndp", "Receive Null Data packet (NDP)");
    WLAN_TXBF_TXNDP = boolean("wlan.txbf.txndp", "Transmit Null Data packet (NDP)");
    WLAN_TXBF_IMPLTXBF = boolean("wlan.txbf.impltxbf", "Implicit Transmit Beamforming");
    WLAN_TXBF_CALIBRATION = hex("wlan.txbf.calibration", "Calibration", 8);
    WLAN_TXBF_CSI = boolean("wlan.txbf.csi", "Explicit CSI Transmit Beamforming");
    WLAN_TXBF_FM_UNCOMPRESSED_TBF = boolean("wlan.txbf.fm.uncompressed.tbf", "Explicit Noncompressed Steering");
    WLAN_TXBF_FM_COMPRESSED_TBF = boolean("wlan.txbf.fm.compressed.tbf", "Explicit Compressed Steering");
    WLAN_TXBF_RCSI = hex("wlan.txbf.rcsi", "Explicit Transmit Beamforming CSI Feedback", 8);
    WLAN_TXBF_FM_UNCOMPRESSED_RBF = hex("wlan.txbf.fm.uncompressed.rbf", "Explicit Noncompressed Beamforming Feedback", 8);
    WLAN_TXBF_FM_COMPRESSED_BF = hex("wlan.txbf.fm.compressed.bf", "Explicit Noncompressed Beamforming Feedback", 8);
    WLAN_TXBF_MINGROUP = hex("wlan.txbf.mingroup", "Minimal Grouping", 8);
    WLAN_TXBF_CSINUMANT = hex("wlan.txbf.csinumant", "CSI Number of Beamformer Antennas", 8);
    WLAN_TXBF_FM_UNCOMPRESSED_MAXANT = hex("wlan.txbf.fm.uncompressed.maxant", "Noncompressed Steering Number of Beamformer Antennas", 8);
    WLAN_TXBF_FM_COMPRESSED_MAXANT = hex("wlan.txbf.fm.compressed.maxant", "Compressed Steering Number of Beamformer Antennas", 8);
    WLAN_TXBF_CSI_MAXROWS = hex("wlan.txbf.csi.maxrows", "CSI Max Number of Rows Beamformer", 8);
    WLAN_TXBF_CHANNELEST = hex("wlan.txbf.channelest", "Channel Estimation", 8);
    WLAN_TXBF_RESERVED = hex("wlan.txbf.reserved", "Reserved", 8);
    WLAN_ASEL_CAPABLE = boolean("wlan.asel.capable", "Antenna Selection Capable");
    WLAN_ASEL_TXCSI = boolean("wlan.asel.txcsi", "Explicit CSI Feedback Based Tx ASEL");
    WLAN_ASEL_TXIF = boolean("wlan.asel.txif", "Antenna Indices Feedback Based Tx ASEL");
    WLAN_ASEL_CSI = boolean("wlan.asel.csi", "Explicit CSI Feedback");
    WLAN_ASEL_IF = boolean("wlan.asel.if", "Antenna Indices Feedback");
    WLAN_ASEL_RX = boolean("wlan.asel.rx", "Rx ASEL");
    WLAN_ASEL_SPPDU = boolean("wlan.asel.sppdu", "Tx Sounding PPDUs");
    WLAN_ASEL_RESERVED = hex("wlan.asel.reserved", "Reserved", 2);
    WLAN_WFA_IE_WME_QOS_INFO_AP_U_APSD = boolean("wlan.wfa.ie.wme.qos_info.ap.u_apsd", "U-APSD");
    WLAN_WFA_IE_WME_QOS_INFO_AP_PARAMETER_SET_COUNT = hex("wlan.wfa.ie.wme.qos_info.ap.parameter_set_count", "Parameter Set Count", 2);
    WLAN_WFA_IE_WME_QOS_INFO_AP_RESERVED = hex("wlan.wfa.ie.wme.qos_info.ap.reserved", "Reserved", 2);
    WLAN_WFA_IE_WME_ACP_ACI_BE = uint("wlan.wfa.ie.wme.acp.aci_be", "ACI");
    WLAN_WFA_IE_WME_ACP_ACM_BE = boolean("wlan.wfa.ie.wme.acp.acm_be", "Admission Control Mandatory");
    WLAN_WFA_IE_WME_ACP_AIFSN_BE = uint("wlan.wfa.ie.wme.acp.aifsn_be", "AIFSN");
    WLAN_WFA_IE_WME_ACP_RESERVED_BE = uint("wlan.wfa.ie.wme.acp.reserved_be", "Reserved");
    WLAN_WFA_IE_WME_ACP_ACI_BK = uint("wlan.wfa.ie.wme.acp.aci_bk", "ACI");
    WLAN_WFA_IE_WME_ACP_ACM_BK = boolean("wlan.wfa.ie.wme.acp.acm_bk", "Admission Control Mandatory");
    WLAN_WFA_IE_WME_ACP_AIFSN_BK = uint("wlan.wfa.ie.wme.acp.aifsn_bk", "AIFSN");
    WLAN_WFA_IE_WME_ACP_RESERVED_BK = uint("wlan.wfa.ie.wme.acp.reserved_bk", "Reserved");
    WLAN_WFA_IE_WME_ACP_ACI_VI = uint("wlan.wfa.ie.wme.acp.aci_vi", "ACI");
    WLAN_WFA_IE_WME_ACP_ACM_VI = boolean("wlan.wfa.ie.wme.acp.acm_vi", "Admission Control Mandatory");
    WLAN_WFA_IE_WME_ACP_AIFSN_VI = uint("wlan.wfa.ie.wme.acp.aifsn_vi", "AIFSN");
    WLAN_WFA_IE_WME_ACP_RESERVED_VI = uint("wlan.wfa.ie.wme.acp.reserved_vi", "Reserved");
    WLAN_WFA_IE_WME_ACP_ACI_VO = uint("wlan.wfa.ie.wme.acp.aci_vo", "ACI");
    WLAN_WFA_IE_WME_ACP_ACM_VO = boolean("wlan.wfa.ie.wme.acp.acm_vo", "Admission Control Mandatory");
    WLAN_WFA_IE_WME_ACP_AIFSN_VO = uint("wlan.wfa.ie.wme.acp.aifsn_vo", "AIFSN");
    WLAN_WFA_IE_WME_ACP_RESERVED_VO = uint("wlan.wfa.ie.wme.acp.reserved_vo", "Reserved");
    WLAN_WFA_IE_WME_ACP_ECW_MAX_BE = uint("wlan.wfa.ie.wme.acp.ecw.max_be", "ECW Max");
    WLAN_WFA_IE_WME_ACP_ECW_MIN_BE = uint("wlan.wfa.ie.wme.acp.ecw.min_be", "ECW Min");
    WLAN_WFA_IE_WME_ACP_ECW_MAX_BK = uint("wlan.wfa.ie.wme.acp.ecw.max_bk", "ECW Max");
    WLAN_WFA_IE_WME_ACP_ECW_MIN_BK = uint("wlan.wfa.ie.wme.acp.ecw.min_bk", "ECW Min");
    WLAN_WFA_IE_WME_ACP_ECW_MAX_VI = uint("wlan.wfa.ie.wme.acp.ecw.max_vi", "ECW Max");
    WLAN_WFA_IE_WME_ACP_ECW_MIN_VI = uint("wlan.wfa.ie.wme.acp.ecw.min_vi", "ECW Min");
    WLAN_WFA_IE_WME_ACP_ECW_MAX_VO = uint("wlan.wfa.ie.wme.acp.ecw.max_vo", "ECW Max");
    WLAN_WFA_IE_WME_ACP_ECW_MIN_VO = uint("wlan.wfa.ie.wme.acp.ecw.min_vo", "ECW Min");
    EAPOL_KEYDES_KEY_INDEX_TYPE = boolean("eapol.keydes.key_index.type", "Type").vals(&[(0, "Broadcast"), (1, "Unicast")]);
    EAPOL_KEYDES_KEY_INDEX_NUMBER = uint("eapol.keydes.key_index.number", "Number");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEYDES_VERSION = uint("wlan_rsna_eapol.keydes.key_info.keydes_version", "Key Descriptor Version").vals(&[(0, "Reserved"), (1, "RC4 Cipher, HMAC-MD5 MIC"), (2, "AES Cipher, HMAC-SHA1 MIC"), (3, "AES Cipher, AES-128-CMAC MIC")]);
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_TYPE = boolean("wlan_rsna_eapol.keydes.key_info.key_type", "Key Type").flag("Pairwise Key", "Group Key");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_INDEX = uint("wlan_rsna_eapol.keydes.key_info.key_index", "Key Index");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_INSTALL = boolean("wlan_rsna_eapol.keydes.key_info.install", "Install").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_ACK = boolean("wlan_rsna_eapol.keydes.key_info.key_ack", "Key ACK").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_MIC = boolean("wlan_rsna_eapol.keydes.key_info.key_mic", "Key MIC").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_SECURE = boolean("wlan_rsna_eapol.keydes.key_info.secure", "Secure").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_ERROR = boolean("wlan_rsna_eapol.keydes.key_info.error", "Error").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_REQUEST = boolean("wlan_rsna_eapol.keydes.key_info.request", "Request").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_ENCRYPTED_KEY_DATA = boolean("wlan_rsna_eapol.keydes.key_info.encrypted_key_data", "Encrypted Key Data").flag("Set", "Not set");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_SMK_MESSAGE = boolean("wlan_rsna_eapol.keydes.key_info.smk_message", "SMK Message").flag("Set", "Not set");
    EAP_TLS_FLAGS_LEN_INCLUDED = boolean("eap.tls.flags.len_included", "Length Included");
    EAP_TLS_FLAGS_MORE_FRAGMENTS = boolean("eap.tls.flags.more_fragments", "More Fragments");
    EAP_TLS_FLAGS_START = boolean("eap.tls.flags.start", "Start");
    EAP_TLS_FLAGS_OUTER_TLV_LEN_INCLUDED = boolean("eap.tls.flags.outer_tlv_len_included", "Outer TLV Length Included");
    EAP_TLS_FLAGS_VERSION = uint("eap.tls.flags.version", "Version");
    RADIOTAP_VERSION = uint("radiotap.version", "Header revision");
    RADIOTAP_PAD = uint("radiotap.pad", "Header pad");
    RADIOTAP_LENGTH = uint("radiotap.length", "Header length");
    RADIOTAP_PRESENT_WORD = hex("radiotap.present.word", "Present flags word", 8);
    RADIOTAP_MACTIME = uint("radiotap.mactime", "MAC timestamp");
    RADIOTAP_FLAGS = hex("radiotap.flags", "Flags", 2);
    RADIOTAP_CHANNEL_FLAGS = hex("radiotap.channel.flags", "Channel flags", 4);
    RADIOTAP_FHSS_HOPSET = uint("radiotap.fhss.hopset", "FHSS Hop Set");
    RADIOTAP_FHSS_PATTERN = uint("radiotap.fhss.pattern", "FHSS Pattern");
    RADIOTAP_QUALITY = uint("radiotap.quality", "Signal Quality");
    RADIOTAP_TXATTENUATION = uint("radiotap.txattenuation", "TX attenuation");
    RADIOTAP_DB_TXATTENUATION = uint("radiotap.db_txattenuation", "dB TX attenuation").units("dB");
    RADIOTAP_ANTENNA = uint("radiotap.antenna", "Antenna");
    RADIOTAP_DB_ANTSIGNAL = uint("radiotap.db_antsignal", "dB antenna signal").units("dB");
    RADIOTAP_DB_ANTNOISE = uint("radiotap.db_antnoise", "dB antenna noise").units("dB");
    RADIOTAP_RXFLAGS = hex("radiotap.rxflags", "RX flags", 4);
    RADIOTAP_TXFLAGS = hex("radiotap.txflags", "TX flags", 4);
    RADIOTAP_DATA_RETRIES = uint("radiotap.data_retries", "data retries");
    RADIOTAP_XCHANNEL_FLAGS = hex("radiotap.xchannel.flags", "XChannel flags", 8);
    RADIOTAP_XCHANNEL_CHANNEL = uint("radiotap.xchannel.channel", "XChannel number");
    RADIOTAP_XCHANNEL_MAXPOWER = uint("radiotap.xchannel.maxpower", "XChannel Max transmit power");
    RADIOTAP_MCS_KNOWN = hex("radiotap.mcs.known", "Known MCS information", 2);
    RADIOTAP_MCS_INDEX = uint("radiotap.mcs.index", "MCS index");
    RADIOTAP_AMPDU_REFERENCE = uint("radiotap.ampdu.reference", "A-MPDU reference number");
    RADIOTAP_AMPDU_FLAGS = hex("radiotap.ampdu.flags", "A-MPDU flags", 4);
    RADIOTAP_VHT_KNOWN = hex("radiotap.vht.known", "Known VHT information", 4);
    RADIOTAP_VHT_BW = uint("radiotap.vht.bw", "Bandwidth");
    RADIOTAP_VHT_GID = uint("radiotap.vht.gid", "Group Id");
    RADIOTAP_VHT_PAID = uint("radiotap.vht.paid", "Partial AID");
    RADIOTAP_TIMESTAMP_TS = uint("radiotap.timestamp.ts", "timestamp");
    RADIOTAP_TIMESTAMP_ACCURACY = uint("radiotap.timestamp.accuracy", "accuracy");
    RADIOTAP_HE_DATA_1 = hex("radiotap.he.data_1", "HE Data 1", 4);
    RADIOTAP_HE_DATA_2 = hex("radiotap.he.data_2", "HE Data 2", 4);
    RADIOTAP_HE_DATA_3 = hex("radiotap.he.data_3", "HE Data 3", 4);
    RADIOTAP_HE_DATA_4 = hex("radiotap.he.data_4", "HE Data 4", 4);
    RADIOTAP_HE_DATA_5 = hex("radiotap.he.data_5", "HE Data 5", 4);
    RADIOTAP_HE_DATA_6 = hex("radiotap.he.data_6", "HE Data 6", 4);
    RADIOTAP_HE_MU_FLAGS_1 = hex("radiotap.he_mu.flags_1", "HE-MU Flags 1", 4);
    RADIOTAP_HE_MU_FLAGS_2 = hex("radiotap.he_mu.flags_2", "HE-MU Flags 2", 4);
    WLAN_FLAGS = hex("wlan.flags", "Flags", 2);
    WLAN_QOS = hex("wlan.qos", "Qos Control", 4);
    WLAN_WEP_IV = hex("wlan.wep.iv", "Initialization Vector", 6);
    WLAN_FIXED_LISTEN_IVAL = hex("wlan.fixed.listen_ival", "Listen Interval", 4);
    WLAN_FIXED_CURRENT_AP = mac("wlan.fixed.current_ap", "Current AP");
    WLAN_FIXED_STATUS_CODE = hex("wlan.fixed.status_code", "Status code", 4).vals(&[(0, "Successful"), (1, "Unspecified failure"), (10, "Cannot support all requested capabilities in the Capability Information field"), (12, "Association denied due to reason outside the scope of this standard"), (13, "Responding STA does not support the specified authentication algorithm"), (14, "Received an Authentication frame with authentication transaction sequence number out of expected sequence"), (15, "Authentication rejected because of challenge failure"), (17, "Association denied because AP is unable to handle additional associated STAs"), (30, "Association request rejected temporarily; try again later"), (76, "Anti-clogging token requested"), (77, "Authentication is rejected because the offered finite cyclic group is not supported"), (126, "SAE authentication uses direct hashing, instead of looping, to obtain the PWE")]);
    WLAN_FIXED_TIMESTAMP = uint("wlan.fixed.timestamp", "Timestamp");
    WLAN_FIXED_REASON_CODE = hex("wlan.fixed.reason_code", "Reason code", 4).vals(&[(1, "Unspecified reason"), (2, "Previous authentication no longer valid"), (3, "Deauthenticated because sending STA is leaving (or has left) the BSS"), (4, "Disassociated due to inactivity"), (5, "Disassociated because AP is unable to handle all currently associated STAs"), (6, "Class 2 frame received from nonauthenticated STA"), (7, "Class 3 frame received from nonassociated STA"), (8, "Disassociated because sending STA is leaving (or has left) the BSS"), (9, "STA requesting (re)association is not authenticated with responding STA"), (13, "Invalid information element"), (14, "Message integrity code (MIC) failure"), (15, "4-way handshake timeout"), (16, "Group key handshake timeout"), (17, "Element in 4-way handshake different from (Re)Association Request/Probe Response/Beacon frame"), (23, "IEEE 802.1X authentication failed")]);
    WLAN_FIXED_AUTH_ALG = uint("wlan.fixed.auth.alg", "Authentication Algorithm").vals(&[(0, "Open System"), (1, "Shared key"), (2, "Fast BSS Transition"), (3, "Simultaneous Authentication of Equals (SAE)"), (4, "FILS Shared Key authentication without PFS"), (5, "FILS Shared Key authentication with PFS"), (6, "FILS public key authentication"), (0x80, "Network EAP")]);
    WLAN_FIXED_AUTH_SEQ = hex("wlan.fixed.auth_seq", "Authentication SEQ", 4);
    WLAN_FIXED_FINITE_CYCLIC_GROUP = uint("wlan.fixed.finite_cyclic_group", "Group Id");
    WLAN_FIXED_ANTI_CLOGGING_TOKEN = bytes("wlan.fixed.anti_clogging_token", "Anti-Clogging Token");
    WLAN_FIXED_SCALAR = bytes("wlan.fixed.scalar", "Scalar");
    WLAN_FIXED_FINITE_FIELD_ELEMENT = bytes("wlan.fixed.finite_field_element", "Finite Field Element");
    WLAN_FIXED_SEND_CONFIRM = uint("wlan.fixed.send_confirm", "Send-Confirm");
    WLAN_FIXED_CONFIRM = bytes("wlan.fixed.confirm", "Confirm");
    WLAN_FIXED_CATEGORY_CODE = uint("wlan.fixed.category_code", "Category code").vals(&[(0, "Spectrum Management (SM)"), (1, "QoS"), (2, "DLS"), (3, "Block Ack"), (4, "Public Action"), (5, "Radio Measurement"), (6, "Fast BSS Transition"), (7, "High Throughput"), (8, "SA Query"), (9, "Protected Dual of Public Action"), (10, "WNM"), (11, "Unprotected WNM"), (12, "TDLS"), (13, "Mesh"), (14, "Multihop"), (15, "Self-protected"), (17, "Wi-Fi Alliance"), (21, "VHT"), (22, "S1G"), (30, "HE"), (31, "Protected HE"), (37, "Protected EHT"), (126, "Vendor-specific Protected"), (127, "Vendor Specific")]);
    WLAN_FIXED_ACTION_CODE = uint("wlan.fixed.action_code", "Action code");
    WLAN_FIXED_DIALOG_TOKEN = hex("wlan.fixed.dialog_token", "Dialog token", 2);
    WLAN_FIXED_BAPARAMS = hex("wlan.fixed.baparams", "Block Ack Parameters", 4);
    WLAN_FIXED_CAPABILITIES = hex("wlan.fixed.capabilities", "Capabilities Information", 4);
    WLAN_EXT_TAG_NUMBER = uint("wlan.ext_tag.number", "Ext Tag Number").vals(&[(32, "OWE Diffie-Hellman Parameter"), (33, "Password Identifier"), (35, "HE Capabilities"), (36, "HE Operation"), (37, "Uplink OFDMA Random Access Parameter Set"), (38, "MU EDCA Parameter Set"), (39, "Spatial Reuse Parameter Set"), (59, "HE 6 GHz Band Capabilities"), (76, "Anti-Clogging Token Container"), (92, "Rejected Groups"), (93, "Anti-Clogging Token Container"), (106, "EHT Operation (802.11be D3.0)"), (107, "Multi-Link (802.11be D3.0)"), (108, "EHT Capabilities (802.11be D3.0)"), (109, "TID-To-Link Mapping (802.11be D3.0)"), (114, "AKM Suite Selector")]);
    WLAN_TIM_DTIM_COUNT = uint("wlan.tim.dtim_count", "DTIM count");
    WLAN_TIM_DTIM_PERIOD = uint("wlan.tim.dtim_period", "DTIM period");
    WLAN_TIM_BMAPCTL = hex("wlan.tim.bmapctl", "Bitmap control", 2);
    WLAN_TIM_PARTIAL_VIRTUAL_BITMAP = bytes("wlan.tim.partial_virtual_bitmap", "Partial Virtual Bitmap");
    WLAN_COUNTRY_INFO_ENVIRONMENT = uint("wlan.country_info.environment", "Environment");
    WLAN_COUNTRY_INFO_FNM_FCN = uint("wlan.country_info.fnm.fcn", "First Channel Number");
    WLAN_COUNTRY_INFO_FNM_NC = uint("wlan.country_info.fnm.nc", "Number of Channels");
    WLAN_ERP_INFO = hex("wlan.erp_info", "ERP Information", 2);
    WLAN_RSN_VERSION = uint("wlan.rsn.version", "RSN Version");
    WLAN_RSN_CAPABILITIES = hex("wlan.rsn.capabilities", "RSN Capabilities", 4);
    WLAN_PMKID_AKMS = bytes("wlan.pmkid.akms", "PMKID");
    WLAN_MOBILITY_DOMAIN_MDID = hex("wlan.mobility_domain.mdid", "Mobility Domain Identifier", 4);
    WLAN_MOBILITY_DOMAIN_FT_CAPAB = hex("wlan.mobility_domain.ft_capab", "FT Capability and Policy", 2);
    WLAN_HT_INFO_PRIMARYCHANNEL = uint("wlan.ht.info.primarychannel", "Primary Channel");
    WLAN_HT_INFO_DELIM1 = hex("wlan.ht.info.delim1", "HT Operation Information Subset (1 of 3)", 2);
    WLAN_HT_INFO_DELIM2 = hex("wlan.ht.info.delim2", "HT Operation Information Subset (2 of 3)", 4);
    WLAN_HT_INFO_DELIM3 = hex("wlan.ht.info.delim3", "HT Operation Information Subset (3 of 3)", 4);
    WLAN_EXTCAP = hex("wlan.extcap", "Extended Capabilities", 2);
    WLAN_VHT_CAPABILITIES = hex("wlan.vht.capabilities", "VHT Capabilities Info", 8);
    WLAN_VHT_MCSSET_RXMCSMAP = hex("wlan.vht.mcsset.rxmcsmap", "Rx MCS Map", 4);
    WLAN_VHT_MCSSET_TXMCSMAP = hex("wlan.vht.mcsset.txmcsmap", "Tx MCS Map", 4);
    WLAN_VHT_OP_CHANNELWIDTH = uint("wlan.vht.op.channelwidth", "Channel Width");
    WLAN_VHT_OP_CHANNELCENTER0 = uint("wlan.vht.op.channelcenter0", "Channel Center Segment 0");
    WLAN_VHT_OP_CHANNELCENTER1 = uint("wlan.vht.op.channelcenter1", "Channel Center Segment 1");
    WLAN_VHT_OP_BASICMCSMAP = hex("wlan.vht.op.basicmcsmap", "Basic MCS Map", 4);
    WLAN_HT_CAPABILITIES = hex("wlan.ht.capabilities", "HT Capabilities Info", 4);
    WLAN_HT_AMPDUPARAM = hex("wlan.ht.ampduparam", "A-MPDU Parameters", 2);
    WLAN_HTEX_CAPABILITIES = hex("wlan.htex.capabilities", "HT Extended Capabilities", 4);
    WLAN_TXBF = hex("wlan.txbf", "Transmit Beam Forming (TxBF) Capabilities", 8);
    WLAN_ASEL = hex("wlan.asel", "Antenna Selection (ASEL) Capabilities", 2);
    WLAN_TAG_OUI = uint("wlan.tag.oui", "OUI");
    WLAN_TAG_VENDOR_OUI_TYPE = uint("wlan.tag.vendor.oui.type", "Vendor Specific OUI Type");
    WLAN_WFA_IE_TYPE = hex("wlan.wfa.ie.type", "Type", 2).vals(&[(1, "WPA Information Element"), (2, "WMM/WME"), (4, "WPS")]);
    WLAN_WFA_IE_WPA_VERSION = uint("wlan.wfa.ie.wpa.version", "WPA Version");
    WLAN_WFA_IE_WME_SUBTYPE = uint("wlan.wfa.ie.wme.subtype", "WME Subtype").vals(&[(0, "Information Element"), (1, "Parameter Element"), (2, "TSPEC Element")]);
    WLAN_WFA_IE_WME_VERSION = uint("wlan.wfa.ie.wme.version", "WME Version");
    WLAN_WFA_IE_WME_QOS_INFO = hex("wlan.wfa.ie.wme.qos_info", "WME QoS Info", 2);
    WLAN_WFA_IE_WME_RESERVED = bytes("wlan.wfa.ie.wme.reserved", "Reserved");
    WLAN_RSN_IE_PMKID = bytes("wlan.rsn.ie.pmkid", "PMKID");
    WLAN_TAG_VENDOR_DATA = bytes("wlan.tag.vendor.data", "Vendor Specific Data");
    WLAN_WFA_IE_WME_ACP_ACI_AIFSN = hex("wlan.wfa.ie.wme.acp.aci_aifsn", "ACI / AIFSN Field", 2);
    WLAN_WFA_IE_WME_ACP_ECW = hex("wlan.wfa.ie.wme.acp.ecw", "ECW", 2);
    EAPOL_VERSION = uint("eapol.version", "Version").vals(&[(1, "802.1X-2001"), (2, "802.1X-2004"), (3, "802.1X-2010")]);
    EAPOL_TYPE = uint("eapol.type", "Type").vals(&[(0, "EAP Packet"), (1, "Start"), (2, "Logoff"), (3, "Key"), (4, "Encapsulated ASF Alert"), (5, "MKA"), (6, "Announcement (Generic)"), (7, "Announcement (Specific)"), (8, "Announcement Request")]);
    EAPOL_LEN = uint("eapol.len", "Length");
    EAPOL_KEYDES_TYPE = uint("eapol.keydes.type", "Key Descriptor Type").vals(&[(1, "RC4 Descriptor"), (2, "EAPOL RSN Key"), (254, "EAPOL WPA Key")]);
    EAPOL_KEYDES_KEY_LEN = uint("eapol.keydes.key_len", "Key Length");
    EAPOL_KEYDES_REPLAY_COUNTER = uint("eapol.keydes.replay_counter", "Replay Counter");
    EAPOL_KEYDES_KEY_IV = bytes("eapol.keydes.key_iv", "Key IV");
    EAPOL_KEYDES_KEY_INDEX = hex("eapol.keydes.key_index", "Key Index", 2);
    EAPOL_KEYDES_KEY_SIGNATURE = bytes("eapol.keydes.key_signature", "Key Signature");
    EAPOL_KEYDES_KEY = bytes("eapol.keydes.key", "Key");
    EAPOL_KEYDES_BODY = bytes("eapol.keydes.body", "Key Descriptor Body");
    WLAN_RSNA_EAPOL_KEYDES_KEY_INFO = hex("wlan_rsna_eapol.keydes.key_info", "Key Information", 4);
    WLAN_RSNA_EAPOL_KEYDES_NONCE = bytes("wlan_rsna_eapol.keydes.nonce", "WPA Key Nonce");
    WLAN_RSNA_EAPOL_KEYDES_RSC = bytes("wlan_rsna_eapol.keydes.rsc", "WPA Key RSC");
    WLAN_RSNA_EAPOL_KEYDES_ID = bytes("wlan_rsna_eapol.keydes.id", "WPA Key ID");
    WLAN_RSNA_EAPOL_KEYDES_MIC = bytes("wlan_rsna_eapol.keydes.mic", "WPA Key MIC");
    WLAN_RSNA_EAPOL_KEYDES_DATA_LEN = uint("wlan_rsna_eapol.keydes.data_len", "WPA Key Data Length");
    WLAN_RSNA_EAPOL_KEYDES_DATA = bytes("wlan_rsna_eapol.keydes.data", "WPA Key Data");
    EAP_CODE = uint("eap.code", "Code").vals(&[(1, "Request"), (2, "Response"), (3, "Success"), (4, "Failure"), (5, "Initiate"), (6, "Finish")]);
    EAP_ID = uint("eap.id", "Id");
    EAP_LEN = uint("eap.len", "Length");
    EAP_TYPE = uint("eap.type", "Type").vals(&ETYPE);
    EAP_MD5_VALUE_SIZE = uint("eap.md5.value_size", "EAP-MD5 Value-Size");
    EAP_MD5_VALUE = bytes("eap.md5.value", "EAP-MD5 Value");
    EAP_MD5_EXTRA_DATA = bytes("eap.md5.extra_data", "EAP-MD5 Extra Data");
    EAP_TLS_FLAGS = hex("eap.tls.flags", "EAP-TLS Flags", 2);
    EAP_TLS_LEN = uint("eap.tls.len", "EAP-TLS Length");
    EAP_TLS_OUTER_TLVS_LEN = uint("eap.tls.outer_tlvs_len", "TEAP Outer TLVs Length");
    EAP_LEAP_VERSION = uint("eap.leap.version", "EAP-LEAP Version");
    EAP_LEAP_RESERVED = hex("eap.leap.reserved", "EAP-LEAP Reserved", 2);
    EAP_LEAP_COUNT = uint("eap.leap.count", "EAP-LEAP Count");
    EAP_LEAP_PEER_CHALLENGE = bytes("eap.leap.peer_challenge", "EAP-LEAP Peer-Challenge");
    EAP_LEAP_PEER_RESPONSE = bytes("eap.leap.peer_response", "EAP-LEAP Peer-Response");
    EAP_SIM_SUBTYPE = uint("eap.sim.subtype", "EAP-SIM Subtype");
    EAP_SIM_RESERVED = hex("eap.sim.reserved", "EAP-SIM Reserved", 4);
    EAP_AKA_SUBTYPE = uint("eap.aka.subtype", "EAP-AKA Subtype");
    EAP_AKA_RESERVED = hex("eap.aka.reserved", "EAP-AKA Reserved", 4);
    EAP_SIM_SUBTYPE_TYPE = uint("eap.sim.subtype.type", "EAP-SIM Type");
    EAP_SIM_SUBTYPE_LEN = uint("eap.sim.subtype.len", "EAP-SIM Length");
    EAP_SIM_SUBTYPE_VALUE = bytes("eap.sim.subtype.value", "EAP-SIM Value");
    EAP_AKA_SUBTYPE_TYPE = uint("eap.aka.subtype.type", "EAP-AKA Type");
    EAP_AKA_SUBTYPE_LEN = uint("eap.aka.subtype.len", "EAP-AKA Length");
    EAP_AKA_SUBTYPE_VALUE = bytes("eap.aka.subtype.value", "EAP-AKA Value");
    EAP_EXT_VENDOR_ID = hex("eap.ext.vendor_id", "EAP-EXT Vendor Id", 6);
    EAP_EXT_VENDOR_TYPE = hex("eap.ext.vendor_type", "EAP-EXT Vendor Type", 8);
    EAP_DATA = bytes("eap.data", "EAP Data");
    RADIOTAP = proto("radiotap", "IEEE 802.11 Radiotap Capture header", "802.11");
    WLAN = proto("wlan", "IEEE 802.11 wireless LAN", "802.11");
    EAPOL = proto("eapol", "802.1X Authentication", "EAPOL");
    EAP = proto("eap", "Extensible Authentication Protocol", "EAP");
    RADIOTAP_PRESENT = none("radiotap.present", "Present flags");
    RADIOTAP_DATARATE = float("radiotap.datarate", "Data rate (Mb/s)");
    RADIOTAP_CHANNEL_FREQ = uint("radiotap.channel.freq", "Channel frequency");
    RADIOTAP_DBM_ANTSIGNAL = int("radiotap.dbm_antsignal", "Antenna signal").units("dBm");
    RADIOTAP_DBM_ANTNOISE = int("radiotap.dbm_antnoise", "Antenna noise").units("dBm");
    RADIOTAP_TXPOWER = int("radiotap.txpower", "Transmit power").units("dBm");
    RADIOTAP_XCHANNEL_FREQ = uint("radiotap.xchannel.freq", "XChannel frequency");
    RADIOTAP_MCS = none("radiotap.mcs", "MCS information");
    RADIOTAP_AMPDU = none("radiotap.ampdu", "A-MPDU status");
    RADIOTAP_VHT = none("radiotap.vht", "VHT information");
    RADIOTAP_VHT_USER = none("radiotap.vht.user", "User");
    RADIOTAP_VHT_MCS_0 = uint("radiotap.vht.mcs.0", "MCS index 0");
    RADIOTAP_VHT_MCS_1 = uint("radiotap.vht.mcs.1", "MCS index 1");
    RADIOTAP_VHT_MCS_2 = uint("radiotap.vht.mcs.2", "MCS index 2");
    RADIOTAP_VHT_MCS_3 = uint("radiotap.vht.mcs.3", "MCS index 3");
    RADIOTAP_VHT_NSS_0 = uint("radiotap.vht.nss.0", "Spatial streams 0");
    RADIOTAP_VHT_NSS_1 = uint("radiotap.vht.nss.1", "Spatial streams 1");
    RADIOTAP_VHT_NSS_2 = uint("radiotap.vht.nss.2", "Spatial streams 2");
    RADIOTAP_VHT_NSS_3 = uint("radiotap.vht.nss.3", "Spatial streams 3");
    RADIOTAP_VHT_CODING_0 = uint("radiotap.vht.coding.0", "Coding 0");
    RADIOTAP_VHT_CODING_1 = uint("radiotap.vht.coding.1", "Coding 1");
    RADIOTAP_VHT_CODING_2 = uint("radiotap.vht.coding.2", "Coding 2");
    RADIOTAP_VHT_CODING_3 = uint("radiotap.vht.coding.3", "Coding 3");
    RADIOTAP_TIMESTAMP = none("radiotap.timestamp", "timestamp information");
    WLAN_RADIO = proto("wlan_radio", "802.11 radio information", "802.11");
    WLAN_RADIO_PHY = uint("wlan_radio.phy", "PHY type").vals(&[(1, "802.11 FHSS"), (2, "802.11 IR"), (3, "802.11 DSSS"), (4, "802.11b (HR/DSSS)"), (5, "802.11a (OFDM)"), (6, "802.11g (ERP)"), (7, "802.11n (HT)"), (8, "802.11ac (VHT)"), (9, "802.11ad (DMG)"), (10, "802.11ah (S1G)"), (11, "802.11ax (HE)"), (12, "802.11be (EHT)")]);
    WLAN_RADIO_SHORT_PREAMBLE = boolean("wlan_radio.short_preamble", "Short preamble");
    WLAN_RADIO_DATA_RATE = float("wlan_radio.data_rate", "Data rate");
    WLAN_RADIO_CHANNEL = uint("wlan_radio.channel", "Channel");
    WLAN_RADIO_FREQUENCY = uint("wlan_radio.frequency", "Frequency");
    WLAN_RADIO_SIGNAL_DB = uint("wlan_radio.signal_db", "Signal strength (dB)");
    WLAN_RADIO_SIGNAL_DBM = int("wlan_radio.signal_dbm", "Signal strength (dBm)");
    WLAN_RADIO_NOISE_DBM = int("wlan_radio.noise_dbm", "Noise level (dBm)");
    WLAN_RADIO_TIMESTAMP = uint("wlan_radio.timestamp", "TSF timestamp");
    WLAN_RADIO_DURATION = uint("wlan_radio.duration", "Duration");
    WLAN_RADIO_PREAMBLE = uint("wlan_radio.preamble", "Preamble");
    WLAN_RA = mac("wlan.ra", "Receiver address");
    WLAN_RA_LG = boolean("wlan.ra.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_RA_IG = boolean("wlan.ra.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_RA_OUI = uint("wlan.ra.oui", "Receiver OUI");
    WLAN_DA = mac("wlan.da", "Destination address");
    WLAN_DA_LG = boolean("wlan.da.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_DA_IG = boolean("wlan.da.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_DA_OUI = uint("wlan.da.oui", "Destination OUI");
    WLAN_TA = mac("wlan.ta", "Transmitter address");
    WLAN_TA_LG = boolean("wlan.ta.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_TA_IG = boolean("wlan.ta.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_TA_OUI = uint("wlan.ta.oui", "Transmitter OUI");
    WLAN_SA = mac("wlan.sa", "Source address");
    WLAN_SA_LG = boolean("wlan.sa.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_SA_IG = boolean("wlan.sa.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_SA_OUI = uint("wlan.sa.oui", "Source OUI");
    WLAN_BSSID = mac("wlan.bssid", "BSS Id");
    WLAN_BSSID_LG = boolean("wlan.bssid.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_BSSID_IG = boolean("wlan.bssid.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_BSSID_OUI = uint("wlan.bssid.oui", "BSS Id OUI");
    WLAN_STAA = mac("wlan.staa", "STA address");
    WLAN_STAA_LG = boolean("wlan.staa.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_STAA_IG = boolean("wlan.staa.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_STAA_OUI = uint("wlan.staa.oui", "STA OUI");
    WLAN_ADDR = mac("wlan.addr", "Hardware address");
    WLAN_ADDR_LG = boolean("wlan.addr.lg", "LG bit").flag("Locally administered address (this is NOT the factory default)", "Globally unique address (factory default)");
    WLAN_ADDR_IG = boolean("wlan.addr.ig", "IG bit").flag("Group address (multicast/broadcast)", "Individual address (unicast)");
    WLAN_OUI = uint("wlan.oui", "Hardware OUI");
    WLAN_FC_TYPE_SUBTYPE = hex("wlan.fc.type_subtype", "Type/Subtype", 4).vals(&SUB);
    WLAN_FC = hex("wlan.fc", "Frame Control Field", 4);
    WLAN_FC_TODS = boolean("wlan.fc.tods", "To DS");
    WLAN_FC_FROMDS = boolean("wlan.fc.fromds", "From DS");
    WLAN_AID = uint("wlan.aid", "Association ID");
    WLAN_DURATION = uint("wlan.duration", "Duration");
    WLAN_HTC = hex("wlan.htc", "HT Control (+HTC)", 8);
    WLAN_FCS = hex("wlan.fcs", "Frame check sequence", 8);
    WLAN_FCS_STATUS = uint("wlan.fcs.status", "FCS Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    WLAN_FLAGS_STR = string("wlan.flags.str", "WLAN Flags");
    WLAN_WEP_KEY = uint("wlan.wep.key", "Key Index");
    WLAN_WEP_ICV = hex("wlan.wep.icv", "WEP ICV", 8);
    WLAN_TKIP_EXTIV = string("wlan.tkip.extiv", "TKIP Ext. Initialization Vector");
    WLAN_CCMP_EXTIV = string("wlan.ccmp.extiv", "CCMP Ext. Initialization Vector");
    WLAN_FIXED_ALL = none("wlan.fixed.all", "Fixed parameters");
    WLAN_FIXED_AID = hex("wlan.fixed.aid", "Association ID", 4);
    WLAN_FIXED_BEACON = uint("wlan.fixed.beacon", "Beacon Interval");
    WLAN_FIXED_SAE_MESSAGE_TYPE = uint("wlan.fixed.sae_message_type", "SAE Message Type").vals(&[(1, "Commit"), (2, "Confirm")]);
    WLAN_TAGGED_ALL = none("wlan.tagged.all", "Tagged parameters");
    WLAN_EXT_TAG = none("wlan.ext_tag", "Ext Tag");
    WLAN_EXT_TAG_LENGTH = uint("wlan.ext_tag.length", "Ext Tag length");
    WLAN_TAG = none("wlan.tag", "Tag");
    WLAN_TAG_NUMBER = uint("wlan.tag.number", "Tag Number").vals(&[(0, "SSID parameter set"), (1, "Supported Rates"), (2, "FH Parameter set"), (3, "DS Parameter set"), (4, "CF Parameter set"), (5, "Traffic Indication Map (TIM)"), (6, "IBSS Parameter set"), (7, "Country Information"), (10, "Request"), (11, "QBSS Load Element"), (16, "Challenge text"), (32, "Power Constraint"), (33, "Power Capability"), (35, "TPC Report"), (36, "Supported Channels"), (37, "Channel Switch Announcement"), (38, "Measurement Request"), (39, "Measurement Report"), (40, "Quiet"), (42, "ERP Information"), (45, "HT Capabilities"), (46, "QoS Capability"), (47, "ERP Information"), (48, "RSN Information"), (50, "Extended Supported Rates"), (51, "AP Channel Report"), (52, "Neighbor Report"), (54, "Mobility Domain"), (55, "Fast BSS Transition"), (56, "Timeout Interval"), (59, "Supported Operating Classes"), (60, "Extended Channel Switch Announcement"), (61, "HT Operation"), (62, "Secondary Channel Offset"), (66, "Measurement Pilot Transmission"), (67, "BSS Available Admission Capacity"), (70, "RM Enabled Capabilities"), (71, "Multiple BSSID"), (72, "20/40 BSS Coexistence"), (74, "Overlapping BSS Scan Parameters"), (76, "Management MIC"), (90, "BSS Max Idle Period"), (101, "Link Identifier"), (107, "Interworking"), (108, "Advertisement Protocol"), (111, "Roaming Consortium"), (113, "Mesh Configuration"), (114, "Mesh ID"), (127, "Extended Capabilities"), (133, "Cisco CCX1 CKIP + Device Name"), (191, "VHT Capabilities"), (192, "VHT Operation"), (195, "Tx Power Envelope"), (199, "Operating Mode Notification"), (201, "Reduced Neighbor Report"), (221, "Vendor Specific"), (244, "RSN eXtension"), (255, "Element ID Extension")]);
    WLAN_TAG_LENGTH = uint("wlan.tag.length", "Tag length");
    WLAN_SSID = bytes("wlan.ssid", "SSID");
    WLAN_SUPPORTED_RATES = hex("wlan.supported_rates", "Supported Rates", 2);
    WLAN_EXTENDED_SUPPORTED_RATES = hex("wlan.extended_supported_rates", "Extended Supported Rates", 2);
    WLAN_DS_CURRENT_CHANNEL = uint("wlan.ds.current_channel", "Current Channel");
    WLAN_COUNTRY_INFO_CODE = string("wlan.country_info.code", "Code");
    WLAN_COUNTRY_INFO_FNM = none("wlan.country_info.fnm", "Country Info");
    WLAN_COUNTRY_INFO_FNM_MTPL = int("wlan.country_info.fnm.mtpl", "Maximum Transmit Power Level");
    WLAN_RSN_GCS = uint("wlan.rsn.gcs", "Group Cipher Suite");
    WLAN_RSN_GCS_OUI = uint("wlan.rsn.gcs.oui", "Group Cipher Suite OUI");
    WLAN_RSN_GCS_TYPE = uint("wlan.rsn.gcs.type", "Group Cipher Suite type").vals(&CIPHER);
    WLAN_RSN_PCS_COUNT = uint("wlan.rsn.pcs.count", "Pairwise Cipher Suite Count");
    WLAN_RSN_PCS_LIST = none("wlan.rsn.pcs.list", "Pairwise Cipher Suite List");
    WLAN_RSN_PCS = uint("wlan.rsn.pcs", "Pairwise Cipher Suite");
    WLAN_RSN_PCS_OUI = uint("wlan.rsn.pcs.oui", "Pairwise Cipher Suite OUI");
    WLAN_RSN_PCS_TYPE = uint("wlan.rsn.pcs.type", "Pairwise Cipher Suite type").vals(&CIPHER);
    WLAN_RSN_AKMS_COUNT = uint("wlan.rsn.akms.count", "Auth Key Management (AKM) Suite Count");
    WLAN_RSN_AKMS_LIST = none("wlan.rsn.akms.list", "Auth Key Management (AKM) List");
    WLAN_RSN_AKMS = uint("wlan.rsn.akms", "Auth Key Management (AKM) Suite");
    WLAN_RSN_AKMS_OUI = uint("wlan.rsn.akms.oui", "Auth Key Management (AKM) OUI");
    WLAN_RSN_AKMS_TYPE = uint("wlan.rsn.akms.type", "Auth Key Management (AKM) type").vals(&AKM);
    WLAN_RSN_PMKID_COUNT = uint("wlan.rsn.pmkid.count", "PMKID Count");
    WLAN_RSN_PMKID_LIST = none("wlan.rsn.pmkid.list", "PMKID List");
    WLAN_RSN_GMCS = uint("wlan.rsn.gmcs", "Group Management Cipher Suite");
    WLAN_RSN_GMCS_OUI = uint("wlan.rsn.gmcs.oui", "Group Management Cipher Suite OUI");
    WLAN_RSN_GMCS_TYPE = uint("wlan.rsn.gmcs.type", "Group Management Cipher Suite type").vals(&CIPHER);
    WLAN_VHT_MCSSET = none("wlan.vht.mcsset", "VHT Supported MCS Set");
    WLAN_VHT_OP = none("wlan.vht.op", "VHT Operation Info");
    WLAN_HT_MCSSET = none("wlan.ht.mcsset", "Rx Supported Modulation and Coding Scheme Set");
    WLAN_HT_MCSSET_RXBITMASK = none("wlan.ht.mcsset.rxbitmask", "Rx Modulation and Coding Scheme (One bit per modulation)");
    WLAN_WFA_IE_WPA_MCS = uint("wlan.wfa.ie.wpa.mcs", "Multicast Cipher Suite");
    WLAN_WFA_IE_WPA_MCS_OUI = uint("wlan.wfa.ie.wpa.mcs.oui", "Multicast Cipher Suite OUI");
    WLAN_WFA_IE_WPA_MCS_TYPE = uint("wlan.wfa.ie.wpa.mcs.type", "Multicast Cipher Suite type").vals(&CIPHER);
    WLAN_WFA_IE_WPA_UCS_COUNT = uint("wlan.wfa.ie.wpa.ucs.count", "Unicast Cipher Suite Count");
    WLAN_WFA_IE_WPA_UCS_LIST = none("wlan.wfa.ie.wpa.ucs.list", "Unicast Cipher Suite List");
    WLAN_WFA_IE_WPA_UCS = uint("wlan.wfa.ie.wpa.ucs", "Unicast Cipher Suite");
    WLAN_WFA_IE_WPA_UCS_OUI = uint("wlan.wfa.ie.wpa.ucs.oui", "Unicast Cipher Suite OUI");
    WLAN_WFA_IE_WPA_UCS_TYPE = uint("wlan.wfa.ie.wpa.ucs.type", "Unicast Cipher Suite type").vals(&CIPHER);
    WLAN_WFA_IE_WPA_AKMS_COUNT = uint("wlan.wfa.ie.wpa.akms.count", "Auth Key Management (AKM) Suite Count");
    WLAN_WFA_IE_WPA_AKMS_LIST = none("wlan.wfa.ie.wpa.akms.list", "Auth Key Management (AKM) List");
    WLAN_WFA_IE_WPA_AKMS = uint("wlan.wfa.ie.wpa.akms", "Auth Key Management (AKM) Suite");
    WLAN_WFA_IE_WPA_AKMS_OUI = uint("wlan.wfa.ie.wpa.akms.oui", "Auth Key Management (AKM) OUI");
    WLAN_WFA_IE_WPA_AKMS_TYPE = uint("wlan.wfa.ie.wpa.akms.type", "Auth Key Management (AKM) type").vals(&[(0, "NONE"), (1, "WPA"), (2, "PSK"), (3, "FT over IEEE 802.1X"), (4, "FT using PSK")]);
    WLAN_WFA_IE_WME_ACP = none("wlan.wfa.ie.wme.acp", "Ac Parameters");
    WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_BE = uint("wlan.wfa.ie.wme.acp.txop_limit_be", "TXOP Limit");
    WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_BK = uint("wlan.wfa.ie.wme.acp.txop_limit_bk", "TXOP Limit");
    WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_VI = uint("wlan.wfa.ie.wme.acp.txop_limit_vi", "TXOP Limit");
    WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_VO = uint("wlan.wfa.ie.wme.acp.txop_limit_vo", "TXOP Limit");
    WLAN_RSNA_EAPOL_KEYDES_MSGNR = uint("wlan_rsna_eapol.keydes.msgnr", "Message number");
    EAP_IDENTITY = string("eap.identity", "Identity");
    EAP_NOTIFICATION = string("eap.notification", "Notification");
    EAP_DESIRED_TYPE = uint("eap.desired_type", "Desired Auth Type").vals(&ETYPE);
    EAP_LEAP_NAME = string("eap.leap.name", "EAP-LEAP Name");
    EAP_SIM_SUBTYPE_ATTRIBUTE = none("eap.sim.subtype.attribute", "EAP-SIM Attribute");
    EAP_AKA_SUBTYPE_ATTRIBUTE = none("eap.aka.subtype.attribute", "EAP-AKA Attribute");
}
static SUB: [(u64, &str); 47] = [(0, "Association Request"), (1, "Association Response"), (2, "Reassociation Request"), (3, "Reassociation Response"), (4, "Probe Request"), (5, "Probe Response"), (6, "Timing Advertisement"), (8, "Beacon frame"), (9, "ATIM"), (10, "Disassociate"), (11, "Authentication"), (12, "Deauthentication"), (13, "Action"), (14, "Action No Ack"), (0x12, "Trigger"), (0x13, "TWT Ack"), (0x14, "Beamforming Report Poll"), (0x15, "VHT/HE/EHT/RANGING NDP Announcement"), (0x16, "Control Frame Extension"), (0x17, "Control Wrapper"), (0x18, "802.11 Block Ack Req"), (0x19, "802.11 Block Ack"), (0x1a, "Power-Save poll"), (0x1b, "Request-to-send"), (0x1c, "Clear-to-send"), (0x1d, "Acknowledgement"), (0x1e, "CF-End (Control-frame)"), (0x1f, "CF-End + CF-Ack (Control-frame)"), (0x20, "Data"), (0x21, "Data + CF-Ack"), (0x22, "Data + CF-Poll"), (0x23, "Data + CF-Ack + CF-Poll"), (0x24, "Null function (No data)"), (0x25, "Acknowledgement (No data)"), (0x26, "CF-Poll (No data)"), (0x27, "CF-Ack/Poll (No data)"), (0x28, "QoS Data"), (0x29, "QoS Data + CF-Acknowledgment"), (0x2a, "QoS Data + CF-Poll"), (0x2b, "QoS Data + CF-Ack + CF-Poll"), (0x2c, "QoS Null function (No data)"), (0x2e, "QoS CF-Poll (No Data)"), (0x2f, "QoS CF-Ack + CF-Poll (No data)"), (0x30, "DMG Beacon"), (0x31, "S1G Beacon"), (0x07, "Measurement Pilot"), (0x0f, "Reserved")];
static CIPHER: [(u64, &str); 14] = [(0, "Use group cipher suite"), (1, "WEP (40-bit)"), (2, "TKIP"), (4, "AES (CCM)"), (5, "WEP (104-bit)"), (6, "BIP (128)"), (7, "Group addressed traffic not allowed"), (8, "GCMP (128)"), (9, "GCMP (256)"), (10, "CCMP (256)"), (11, "BIP (GMAC-128)"), (12, "BIP (GMAC-256)"), (13, "BIP (CMAC-256)"), (3, "Reserved")];
static AKM: [(u64, &str); 22] = [(0, "NONE"), (1, "WPA"), (2, "PSK"), (3, "FT over IEEE 802.1X"), (4, "FT using PSK"), (5, "WPA (SHA256)"), (6, "PSK (SHA256)"), (7, "TDLS / TPK Handshake (SHA256)"), (8, "SAE (SHA256)"), (9, "FT using SAE (SHA256)"), (10, "APPeerKey (SHA256)"), (11, "WPA (SHA256-SuiteB)"), (12, "WPA (SHA384-SuiteB)"), (13, "FT over IEEE 802.1X (SHA384)"), (14, "FILS (SHA256 and AES-SIV-256)"), (15, "FILS (SHA384 and AES-SIV-512)"), (16, "FT over FILS (SHA256 and AES-SIV-256)"), (17, "FT over FILS (SHA384 and AES-SIV-512)"), (18, "Opportunistic Wireless Encryption"), (19, "FT using PSK (SHA384)"), (24, "SAE (GROUP-DEPEND)"), (25, "FT using SAE (GROUP-DEPEND)")];
static ETYPE: [(u64, &str); 27] = [(1, "Identity"), (2, "Notification"), (3, "Legacy Nak (Response Only)"), (4, "MD5-Challenge EAP (EAP-MD5-CHALLENGE)"), (5, "One-Time Password EAP (EAP-OTP)"), (6, "Generic Token Card EAP (EAP-GTC)"), (13, "TLS EAP (EAP-TLS)"), (17, "Cisco Wireless EAP / Lightweight EAP (EAP-LEAP)"), (18, "GSM Subscriber Identity Modules EAP (EAP-SIM)"), (21, "Tunneled TLS EAP (EAP-TTLS)"), (23, "UMTS Authentication and Key Agreement EAP (EAP-AKA)"), (25, "Protected EAP (EAP-PEAP)"), (26, "MS-Authentication EAP (EAP-MS-AUTH)"), (43, "Flexible Authentication via Secure Tunneling EAP (EAP-FAST)"), (46, "Password Authenticated eXchange EAP (EAP-PAX)"), (47, "Pre-Shared Key EAP (EAP-PSK)"), (48, "Shared-secret Authentication and Key Establishment EAP (EAP-SAKE)"), (49, "Internet Key Exchange v2 EAP (EAP-IKEv2)"), (50, "UMTS Authentication and Key Agreement' EAP (EAP-AKA')"), (51, "Generalized Pre-Shared Key EAP (EAP-GPSK)"), (52, "Password EAP (EAP-pwd)"), (53, "Encrypted Key Exchange EAP (EAP-EKE)"), (55, "Tunneled EAP protocol"), (254, "Expanded Type"), (255, "Experimental"), (9, "RSA Public Key Authentication EAP"), (35, "EAP-Actiontec Wireless")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RADIOTAP, radiotap).on(&[On(Dlt, 127)]), Dissector::new(&WLAN, |cx, b| wlan(cx, b, false)).on(&[On(Dlt, 105)]), Dissector::new(&EAPOL, eapol).on(&[On(Eth, 0x888e), On(Eth, 0x88c7)]), Dissector::new(&EAP, eap),
] };

fn chan(f: u32) -> u32 { match f { 2484 => 14, 2412..=2472 => (f - 2407) / 5, 5000..=5900 => (f - 5000) / 5, 4910..=4980 => (f - 4000) / 5, 5955..=7115 => (f - 5950) / 5, _ => 0 } }
#[derive(Default)] struct Rf { fl: u8, rate: Option<u8>, freq: u32, cf: u32, sig: Option<i8>, noise: Option<i8>, dbsig: Option<u8>, tsft: Option<u64>, phy: u64, ht: Option<(f64, u32)> }
fn radiotap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = b.le16(2)? as usize; let n = cx.layer(&RADIOTAP, b, l); append!(cx, n, " v{}, Length {l}", b.u8(0)?); seq_le(cx, b, 0, &[(&RADIOTAP_VERSION, 1), (&RADIOTAP_PAD, 1), (&RADIOTAP_LENGTH, 2)])?; let h = b.sub(0, l);
    let (mut words, mut o) = (0usize, 4); loop { let w = h.le32(o)?; words += 1; o += 4; if w >> 31 == 0 { break; } }
    cx.add(&RADIOTAP_PRESENT, b, 4, words * 4, Value::None); cx.open(); let mut ns = 0u8;
    for i in 0..words { let p = 4 + i * 4; let w = h.le32(p)?; seq_le(cx, h, p, &[(&RADIOTAP_PRESENT_WORD, 4)])?; cx.open();
        if ns == 0 { cx.flags_le(h, p, 4, &[(&RADIOTAP_PRESENT_TSFT, 0x1), (&RADIOTAP_PRESENT_FLAGS, 0x2), (&RADIOTAP_PRESENT_RATE, 0x4), (&RADIOTAP_PRESENT_CHANNEL, 0x8), (&RADIOTAP_PRESENT_FHSS, 0x10), (&RADIOTAP_PRESENT_DBM_ANTSIGNAL, 0x20), (&RADIOTAP_PRESENT_DBM_ANTNOISE, 0x40), (&RADIOTAP_PRESENT_LOCK_QUALITY, 0x80), (&RADIOTAP_PRESENT_TX_ATTENUATION, 0x100), (&RADIOTAP_PRESENT_DB_TX_ATTENUATION, 0x200), (&RADIOTAP_PRESENT_DBM_TX_POWER, 0x400), (&RADIOTAP_PRESENT_ANTENNA, 0x800), (&RADIOTAP_PRESENT_DB_ANTSIGNAL, 0x1000), (&RADIOTAP_PRESENT_DB_ANTNOISE, 0x2000), (&RADIOTAP_PRESENT_RXFLAGS, 0x4000), (&RADIOTAP_PRESENT_TXFLAGS, 0x8000), (&RADIOTAP_PRESENT_RESERVED16, 0x10000), (&RADIOTAP_PRESENT_DATA_RETRIES, 0x20000), (&RADIOTAP_PRESENT_XCHANNEL, 0x40000), (&RADIOTAP_PRESENT_MCS, 0x80000), (&RADIOTAP_PRESENT_AMPDU, 0x100000), (&RADIOTAP_PRESENT_VHT, 0x200000), (&RADIOTAP_PRESENT_TIMESTAMP, 0x400000), (&RADIOTAP_PRESENT_HE, 0x800000), (&RADIOTAP_PRESENT_HE_MU, 0x1000000), (&RADIOTAP_PRESENT_RESERVED25, 0x2000000), (&RADIOTAP_PRESENT_PSDU, 0x4000000), (&RADIOTAP_PRESENT_L_SIG, 0x8000000), (&RADIOTAP_PRESENT_TLV, 0x10000000)])?; }
        cx.flags_le(h, p, 4, &[(&RADIOTAP_PRESENT_RTAP_NS, 0x20000000), (&RADIOTAP_PRESENT_VENDOR_NS, 0x40000000), (&RADIOTAP_PRESENT_EXT, 0x80000000)])?; cx.close(); ns = if w & 1 << 29 != 0 { 0 } else if w & 1 << 30 != 0 { 1 } else { ns }; }
    cx.close(); let mut rf = Rf::default(); let r = rtfields(cx, h, words, o, &mut rf); let b2 = b.at(l); let (fl, fcs) = (rf.fl, rf.fl & 0x10 != 0); let _ = fl;
    radio(cx, &rf, b2); cx.protocol = "802.11"; if r.is_err() { return r; } wlan(cx, b2, fcs)
}
fn rtfields<'a>(cx: &mut Cx<'a>, h: Buf<'a>, words: usize, mut o: usize, rf: &mut Rf) -> R {
    const SZ: [(u8, u8); 29] = [(8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1), (1, 1), (2, 2), (2, 2), (2, 2), (1, 1), (1, 1), (1, 1), (1, 1), (2, 2), (2, 2), (0, 1), (1, 1), (8, 4), (3, 1), (8, 4), (12, 2), (12, 8), (12, 2), (12, 2), (0, 1), (1, 1), (4, 2), (0, 1)];
    let mut skip = 0; let mut vendor = false;
    for i in 0..words {
        let w = h.le32(4 + i * 4)?;
        if !vendor { for k in 0..29 { if w >> k & 1 == 0 { continue; } let (s, a) = (SZ[k].0 as usize, SZ[k].1 as usize); if k == 28 { return Ok(()); } if s == 0 { continue; } o = o.div_ceil(a) * a; h.bytes(o, s)?; rtone(cx, h, o, k, rf)?; o += s; } }
        if vendor && skip > 0 { o += skip; skip = 0; }
        if w & 1 << 30 != 0 { o = o.div_ceil(2) * 2; skip = h.le16(o + 4)? as usize; o += 6; vendor = true; } else if w & 1 << 29 != 0 { vendor = false; }
    }
    Ok(())
}
fn rtone<'a>(cx: &mut Cx<'a>, h: Buf<'a>, o: usize, k: usize, rf: &mut Rf) -> R {
    match k {
        0 => { rf.tsft = Some(h.le64(o)?); seq_le(cx, h, o, &[(&RADIOTAP_MACTIME, 8)])?; }
        1 => { rf.fl = h.u8(o)?; seq(cx, h, o, &[(&RADIOTAP_FLAGS, 1)])?; cx.open(); cx.flags(h, o, 1, &[(&RADIOTAP_FLAGS_CFP, 0x1), (&RADIOTAP_FLAGS_PREAMBLE, 0x2), (&RADIOTAP_FLAGS_WEP, 0x4), (&RADIOTAP_FLAGS_FRAG, 0x8), (&RADIOTAP_FLAGS_FCS, 0x10), (&RADIOTAP_FLAGS_DATAPAD, 0x20), (&RADIOTAP_FLAGS_BADFCS, 0x40), (&RADIOTAP_FLAGS_SHORTGI, 0x80)])?; cx.close(); }
        2 => { let r = h.u8(o)?; if r != 0 { rf.rate = Some(r); } let v = r as f64 / 2.0; let n = cx.add(&RADIOTAP_DATARATE, h, o, 1, Value::F(v)); label!(cx, n, "Data Rate: {v:.1} Mb/s"); }
        3 => { let f = h.le16(o)? as u32; rf.freq = f; rf.cf = h.le16(o + 2)? as u32; let n = cx.add(&RADIOTAP_CHANNEL_FREQ, h, o, 2, Value::U(f as u64)); if f != 0 { append!(cx, n, " [{} {}]", if f < 3000 { "2.4 GHz" } else if f < 5950 { "5 GHz" } else { "6 GHz" }, chan(f)); } seq_le(cx, h, o + 2, &[(&RADIOTAP_CHANNEL_FLAGS, 2)])?; cx.open(); cx.flags_le(h, o + 2, 2, &[(&RADIOTAP_CHANNEL_FLAGS_700MHZ, 0x1), (&RADIOTAP_CHANNEL_FLAGS_800MHZ, 0x2), (&RADIOTAP_CHANNEL_FLAGS_900MHZ, 0x4), (&RADIOTAP_CHANNEL_FLAGS_TURBO, 0x10), (&RADIOTAP_CHANNEL_FLAGS_CCK, 0x20), (&RADIOTAP_CHANNEL_FLAGS_OFDM, 0x40), (&RADIOTAP_CHANNEL_FLAGS_2GHZ, 0x80), (&RADIOTAP_CHANNEL_FLAGS_5GHZ, 0x100), (&RADIOTAP_CHANNEL_FLAGS_PASSIVE, 0x200), (&RADIOTAP_CHANNEL_FLAGS_DYNAMIC, 0x400), (&RADIOTAP_CHANNEL_FLAGS_GFSK, 0x800), (&RADIOTAP_CHANNEL_FLAGS_GSM, 0x1000), (&RADIOTAP_CHANNEL_FLAGS_STURBO, 0x2000), (&RADIOTAP_CHANNEL_FLAGS_HALF, 0x4000), (&RADIOTAP_CHANNEL_FLAGS_QUARTER, 0x8000)])?; cx.close(); }
        4 => { seq(cx, h, o, &[(&RADIOTAP_FHSS_HOPSET, 1), (&RADIOTAP_FHSS_PATTERN, 1)])?; }
        5 => { let v = h.u8(o)? as i8; rf.sig.get_or_insert(v); cx.add(&RADIOTAP_DBM_ANTSIGNAL, h, o, 1, Value::I(v as i64)); } 6 => { let v = h.u8(o)? as i8; rf.noise.get_or_insert(v); cx.add(&RADIOTAP_DBM_ANTNOISE, h, o, 1, Value::I(v as i64)); }
        7 => { seq_le(cx, h, o, &[(&RADIOTAP_QUALITY, 2)])?; } 8 => { seq_le(cx, h, o, &[(&RADIOTAP_TXATTENUATION, 2)])?; } 9 => { seq_le(cx, h, o, &[(&RADIOTAP_DB_TXATTENUATION, 2)])?; } 10 => { cx.add(&RADIOTAP_TXPOWER, h, o, 1, Value::I(h.u8(o)? as i8 as i64)); } 11 => { seq(cx, h, o, &[(&RADIOTAP_ANTENNA, 1)])?; }
        12 => { rf.dbsig.get_or_insert(h.u8(o)?); seq(cx, h, o, &[(&RADIOTAP_DB_ANTSIGNAL, 1)])?; } 13 => { seq(cx, h, o, &[(&RADIOTAP_DB_ANTNOISE, 1)])?; }
        14 => { seq_le(cx, h, o, &[(&RADIOTAP_RXFLAGS, 2)])?; cx.open(); cx.flags_le(h, o, 2, &[(&RADIOTAP_RXFLAGS_BADPLCP, 0x2)])?; cx.close(); } 15 => { seq_le(cx, h, o, &[(&RADIOTAP_TXFLAGS, 2)])?; cx.open(); cx.flags_le(h, o, 2, &[(&RADIOTAP_RXFLAGS_FAIL, 0x1), (&RADIOTAP_RXFLAGS_CTS, 0x2), (&RADIOTAP_RXFLAGS_RTS, 0x4), (&RADIOTAP_RXFLAGS_NOACK, 0x8), (&RADIOTAP_RXFLAGS_NOSEQNO, 0x10), (&RADIOTAP_RXFLAGS_ORDER, 0x20)])?; cx.close(); }
        17 => { seq(cx, h, o, &[(&RADIOTAP_DATA_RETRIES, 1)])?; }
        18 => { seq_le(cx, h, o, &[(&RADIOTAP_XCHANNEL_FLAGS, 4)])?; cx.open(); cx.flags_le(h, o, 4, &[(&RADIOTAP_XCHANNEL_FLAGS_TURBO, 0x10), (&RADIOTAP_XCHANNEL_FLAGS_CCK, 0x20), (&RADIOTAP_XCHANNEL_FLAGS_OFDM, 0x40), (&RADIOTAP_XCHANNEL_FLAGS_2GHZ, 0x80), (&RADIOTAP_XCHANNEL_FLAGS_5GHZ, 0x100), (&RADIOTAP_CHANNEL_XTYPE_PASSIVE, 0x200), (&RADIOTAP_XCHANNEL_FLAGS_DYNAMIC, 0x400), (&RADIOTAP_XCHANNEL_FLAGS_GFSK, 0x800), (&RADIOTAP_XCHANNEL_FLAGS_GSM, 0x1000), (&RADIOTAP_XCHANNEL_FLAGS_STURBO, 0x2000), (&RADIOTAP_XCHANNEL_FLAGS_HALF, 0x4000), (&RADIOTAP_XCHANNEL_FLAGS_QUARTER, 0x8000), (&RADIOTAP_XCHANNEL_FLAGS_HT20, 0x10000), (&RADIOTAP_XCHANNEL_FLAGS_HT40U, 0x20000), (&RADIOTAP_XCHANNEL_FLAGS_HT40D, 0x40000)])?; cx.close(); cx.le(&RADIOTAP_XCHANNEL_FREQ, h, o + 4, 2)?; seq(cx, h, o + 6, &[(&RADIOTAP_XCHANNEL_CHANNEL, 1), (&RADIOTAP_XCHANNEL_MAXPOWER, 1)])?; }
        19 => { let kn = h.u8(o)?; rf.phy = 7; cx.add(&RADIOTAP_MCS, h, o, 3, Value::None); cx.open(); seq(cx, h, o, &[(&RADIOTAP_MCS_KNOWN, 1)])?; cx.open(); cx.flags(h, o, 1, &[(&RADIOTAP_MCS_HAVE_BW, 0x1), (&RADIOTAP_MCS_HAVE_INDEX, 0x2), (&RADIOTAP_MCS_HAVE_GI, 0x4), (&RADIOTAP_MCS_HAVE_FORMAT, 0x8), (&RADIOTAP_MCS_HAVE_FEC, 0x10), (&RADIOTAP_MCS_HAVE_STBC, 0x20), (&RADIOTAP_MCS_HAVE_NESS, 0x40)])?; if kn & 0x40 != 0 { cx.flags(h, o, 1, &[(&RADIOTAP_MCS_NESS_BIT1, 0x80)])?; } cx.close();
            if kn & 1 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_BW, 0x3)])?; } if kn & 4 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_GI, 0x4)])?; } if kn & 8 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_FORMAT, 0x8)])?; } if kn & 16 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_FEC, 0x10)])?; } if kn & 32 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_STBC, 0x60)])?; } if kn & 64 != 0 { cx.flags(h, o + 1, 1, &[(&RADIOTAP_MCS_NESS_BIT0, 0x80)])?; } if kn & 2 != 0 { seq(cx, h, o + 2, &[(&RADIOTAP_MCS_INDEX, 1)])?; } if kn & 7 == 7 { let f = h.u8(o + 1)?; rf.ht = htrate(h.u8(o + 2)?, f & 3 == 1, f & 4 != 0); if let Some((v, _)) = rf.ht { let n = cx.gen(&RADIOTAP_DATARATE, Value::F((v * 10.).round() / 10.)); append!(cx, n, " Mb/s"); } } cx.close(); }
        20 => { cx.add(&RADIOTAP_AMPDU, h, o, 8, Value::None); cx.open(); seq_le(cx, h, o, &[(&RADIOTAP_AMPDU_REFERENCE, 4), (&RADIOTAP_AMPDU_FLAGS, 2)])?; cx.open(); cx.flags_le(h, o + 4, 2, &[(&RADIOTAP_AMPDU_FLAGS_REPORT_ZEROLEN, 0x1), (&RADIOTAP_AMPDU_FLAGS_IS_ZEROLEN, 0x2), (&RADIOTAP_AMPDU_FLAGS_LASTKNOWN, 0x4), (&RADIOTAP_AMPDU_FLAGS_LAST, 0x8), (&RADIOTAP_AMPDU_FLAGS_DELIM_CRC_ERROR, 0x10), (&RADIOTAP_AMPDU_FLAGS_EOF, 0x40), (&RADIOTAP_AMPDU_FLAGS_EOF_KNOWN, 0x80)])?; cx.close(); cx.close(); }
        21 => { rf.phy = 8; let kn = h.le16(o)?; cx.add(&RADIOTAP_VHT, h, o, 12, Value::None); cx.open(); seq_le(cx, h, o, &[(&RADIOTAP_VHT_KNOWN, 2)])?; cx.open(); cx.flags_le(h, o, 2, &[(&RADIOTAP_VHT_HAVE_STBC, 0x1), (&RADIOTAP_VHT_HAVE_TXOP_PS, 0x2), (&RADIOTAP_VHT_HAVE_GI, 0x4), (&RADIOTAP_VHT_HAVE_SGI_NSYM_DA, 0x8), (&RADIOTAP_VHT_LDPC_EXTRA, 0x10), (&RADIOTAP_VHT_HAVE_BEAMFORMED, 0x20)])?; cx.add(&RADIOTAP_MCS_HAVE_BW, h, o, 2, Value::B(kn & 64 != 0)); cx.flags_le(h, o, 2, &[(&RADIOTAP_MCS_HAVE_GID, 0x80), (&RADIOTAP_MCS_HAVE_PAID, 0x100)])?; cx.close();
            if kn & 1 != 0 { cx.flags(h, o + 2, 1, &[(&RADIOTAP_VHT_STBC, 0x1)])?; } if kn & 2 != 0 { cx.flags(h, o + 2, 1, &[(&RADIOTAP_VHT_TXOP_PS, 0x2)])?; } if kn & 4 != 0 { cx.flags(h, o + 2, 1, &[(&RADIOTAP_VHT_GI, 0x4)])?; } if kn & 8 != 0 { cx.flags(h, o + 2, 1, &[(&RADIOTAP_VHT_SGI_NSYM_DA, 0x8)])?; } if kn & 16 != 0 { cx.add(&RADIOTAP_VHT_LDPC_EXTRA, h, o + 2, 1, Value::B(h.u8(o + 2)? & 16 != 0)); } if kn & 32 != 0 { cx.flags(h, o + 2, 1, &[(&RADIOTAP_VHT_BEAMFORMED, 0x20)])?; } if kn & 64 != 0 { seq(cx, h, o + 3, &[(&RADIOTAP_VHT_BW, 1)])?; }
            for u in 0..4 { let m = h.u8(o + 4 + u)?; if m & 15 == 0 { continue; } cx.add(&RADIOTAP_VHT_USER, h, o + 4, 5, Value::None); cx.open(); cx.bits([&RADIOTAP_VHT_MCS_0, &RADIOTAP_VHT_MCS_1, &RADIOTAP_VHT_MCS_2, &RADIOTAP_VHT_MCS_3][u], h, o + 4 + u, 1, 0xf0)?; cx.bits([&RADIOTAP_VHT_NSS_0, &RADIOTAP_VHT_NSS_1, &RADIOTAP_VHT_NSS_2, &RADIOTAP_VHT_NSS_3][u], h, o + 4 + u, 1, 0x0f)?; cx.bits([&RADIOTAP_VHT_CODING_0, &RADIOTAP_VHT_CODING_1, &RADIOTAP_VHT_CODING_2, &RADIOTAP_VHT_CODING_3][u], h, o + 8, 1, 1 << u)?; cx.close(); }
            if kn & 128 != 0 { seq(cx, h, o + 9, &[(&RADIOTAP_VHT_GID, 1)])?; } if kn & 256 != 0 { seq_le(cx, h, o + 10, &[(&RADIOTAP_VHT_PAID, 2)])?; } cx.close(); }
        22 => { cx.add(&RADIOTAP_TIMESTAMP, h, o, 12, Value::None); cx.open(); seq_le(cx, h, o, &[(&RADIOTAP_TIMESTAMP_TS, 8)])?; if h.u8(o + 11)? & 2 != 0 { seq_le(cx, h, o + 8, &[(&RADIOTAP_TIMESTAMP_ACCURACY, 2)])?; } cx.flags(h, o + 10, 1, &[(&RADIOTAP_TIMESTAMP_UNIT, 0xf), (&RADIOTAP_TIMESTAMP_SAMPLINGPOS, 0xf0)])?; cx.flags(h, o + 11, 1, &[(&RADIOTAP_TIMESTAMP_FLAGS_32BIT, 0x1), (&RADIOTAP_TIMESTAMP_FLAGS_ACCURACY, 0x2)])?; cx.close(); }
        23 => { rf.phy = 11; text!(cx, h, o, 12, "HE information"); cx.open(); seq_le(cx, h, o, &[(&RADIOTAP_HE_DATA_1, 2), (&RADIOTAP_HE_DATA_2, 2), (&RADIOTAP_HE_DATA_3, 2), (&RADIOTAP_HE_DATA_4, 2), (&RADIOTAP_HE_DATA_5, 2), (&RADIOTAP_HE_DATA_6, 2)])?; cx.close(); }
        24 => { text!(cx, h, o, 12, "HE-MU information"); cx.open(); seq_le(cx, h, o, &[(&RADIOTAP_HE_MU_FLAGS_1, 2), (&RADIOTAP_HE_MU_FLAGS_2, 2)])?; cx.close(); }
        _ => {}
    }
    Ok(())
}
/// HT rate in Mb/s and the number of spatial streams.
fn htrate(m: u8, bw40: bool, sgi: bool) -> Option<(f64, u32)> { if m > 31 { return None; } let k = [1., 2., 3., 4., 6., 8., 9., 10.][(m & 7) as usize]; let n = (m >> 3) as u32 + 1; let r = (if bw40 { 13.5 } else { 6.5 }) * k * n as f64; Some((if sgi { r * 10. / 9. } else { r }, n)) }
fn radio<'a>(cx: &mut Cx<'a>, r: &Rf, b: Buf<'a>) {
    let ofdm = r.cf & 0x40 != 0 || r.rate.is_some_and(|x| matches!(x, 12 | 18 | 24 | 36 | 48 | 72 | 96 | 108));
    let phy = if r.phy != 0 { r.phy } else if r.freq == 0 && r.cf == 0 && r.rate.is_none() { 0 } else if r.cf & 0x100 != 0 { 5 } else if ofdm || r.cf & 0x400 != 0 { 6 } else if r.cf & 0x20 != 0 { 4 } else { 0 };
    cx.layer(&WLAN_RADIO, b, 0); let u = |cx: &mut Cx<'a>, f: &'static Field, v: u64| { cx.add(f, b, 0, 0, Value::U(v)); };
    if phy != 0 { u(cx, &WLAN_RADIO_PHY, phy); } if phy == 4 { u(cx, &WLAN_RADIO_SHORT_PREAMBLE, (r.fl >> 1 & 1) as u64); }
    let rate = r.rate.map(|x| x as f64 / 2.0); let rate = if phy == 7 { r.ht.map(|x| (x.0 * 10.).round() / 10.) } else { rate }; if let (Some(v), 4..=7) = (rate, phy) { let n = cx.add(&WLAN_RADIO_DATA_RATE, b, 0, 0, Value::F(v)); label!(cx, n, "Data rate: {v:.1} Mb/s"); }
    if r.freq != 0 { let c = chan(r.freq); if c != 0 { u(cx, &WLAN_RADIO_CHANNEL, c as u64); } let n = cx.add(&WLAN_RADIO_FREQUENCY, b, 0, 0, Value::U(r.freq as u64)); append!(cx, n, "MHz"); }
    if let Some(v) = r.dbsig { let n = cx.add(&WLAN_RADIO_SIGNAL_DB, b, 0, 0, Value::U(v as u64)); append!(cx, n, " dB"); }
    if let Some(v) = r.sig { let n = cx.add(&WLAN_RADIO_SIGNAL_DBM, b, 0, 0, Value::I(v as i64)); append!(cx, n, " dBm"); } if let Some(v) = r.noise { let n = cx.add(&WLAN_RADIO_NOISE_DBM, b, 0, 0, Value::I(v as i64)); append!(cx, n, " dBm"); }
    if let Some(t) = r.tsft { u(cx, &WLAN_RADIO_TIMESTAMP, t); }
    if let Some(v) = rate { let bits = b.len() as f64 * 8.0; let (p, d) = match phy { 4 => { let p = if r.fl & 2 != 0 { 96 } else { 192 }; (p, p + (bits / v).ceil() as u64) } 7 => match r.ht { Some((v, n)) => (32 + 4 * n as u64, 32 + 4 * n as u64 + 4 * ((bits + 22.0) / (4.0 * v)).ceil() as u64), None => return }, 5 | 6 if ofdm => (20, 20 + 4 * ((bits + 22.0) / (4.0 * v)).ceil() as u64), _ => return }; let n = cx.gen(&WLAN_RADIO_DURATION, Value::U(d)); append!(cx, n, "\u{b5}s"); cx.open(); let n = cx.gen(&WLAN_RADIO_PREAMBLE, Value::U(p)); append!(cx, n, "\u{b5}s"); cx.close(); }
}

struct A(&'static Field, &'static Field, &'static Field, &'static Field);
static RA: A = A(&WLAN_RA, &WLAN_RA_LG, &WLAN_RA_IG, &WLAN_RA_OUI); static DA: A = A(&WLAN_DA, &WLAN_DA_LG, &WLAN_DA_IG, &WLAN_DA_OUI); static TA: A = A(&WLAN_TA, &WLAN_TA_LG, &WLAN_TA_IG, &WLAN_TA_OUI); static SA: A = A(&WLAN_SA, &WLAN_SA_LG, &WLAN_SA_IG, &WLAN_SA_OUI); static BS: A = A(&WLAN_BSSID, &WLAN_BSSID_LG, &WLAN_BSSID_IG, &WLAN_BSSID_OUI); static ST: A = A(&WLAN_STAA, &WLAN_STAA_LG, &WLAN_STAA_IG, &WLAN_STAA_OUI);
static AD: A = A(&WLAN_ADDR, &WLAN_ADDR_LG, &WLAN_ADDR_IG, &WLAN_OUI);
fn addr<'a>(cx: &mut Cx<'a>, a: &'static A, b: Buf<'a>, o: usize) -> R<[u8; 6]> {
    let hide = std::ptr::eq(a, &AD); let m = b.arr(o)?; let s = cx.nodes.len(); cx.mac(a.0, b, o)?; cx.open(); cx.be(a.3, b, o, 3)?; let n = last(cx); cx.hide(n); if !hide || o == 4 || b.d[0] & 12 != 0 { cx.bits(a.1, b, o, 3, 0x20000)?; cx.bits(a.2, b, o, 3, 0x10000)?; } cx.close();
    if hide { for i in s..cx.nodes.len() { cx.hide(i); } } Ok(m)
}
fn wlan<'a>(cx: &mut Cx<'a>, b: Buf<'a>, fcs: bool) -> R {
    let (c, f) = (b.u8(0)?, b.u8(1)?); let (ver, ty, st) = (c & 3, c >> 2 & 3, c >> 4); let ts = (ty as u64) << 4 | st as u64; cx.protocol = "802.11";
    if ver != 0 { cx.layer(&WLAN, b, b.len()); cx.flags(b, 0, 1, &[(&WLAN_FC_VERSION, 0x3)])?; if cx.wants_info() { cx.info.clear(); } info!(cx, "Unknown protocol version: {ver}"); return Ok(()); }
    let end = if fcs { b.len().checked_sub(4).ok_or(Short)? } else { b.len() }; let all = b; let b = b.sub(0, end);
    let nm = SUB.iter().find(|x| x.0 == ts).map_or("Unrecognized (Reserved frame)", |x| x.1); let mut fs = String::new();
    if cx.mode != Mode::Index { for (i, ch) in "opmPRMFT".chars().enumerate() { fs.push(if f & 0x80 >> i != 0 { ch } else { '.' }); } if fcs { fs.push('C'); } }
    let qos = ty == 2 && st & 8 != 0; let ds = f & 3;
    let hl = match ty { 1 => match st { 12 | 13 => 10, 7 => 12, _ => 16 }, 0 => 24, 2 => 24 + if ds == 3 { 6 } else { 0 } + if qos { 2 } else { 0 }, _ => 10 } + if f & 0x80 != 0 && (qos || ty == 0) { 4 } else { 0 };
    let n = cx.layer(&WLAN, b, hl); label!(cx, n, "IEEE 802.11 {nm}, Flags: {fs}");
    cx.add(&WLAN_FC_TYPE_SUBTYPE, b, 0, 2, Value::U(ts)); cx.add(&WLAN_FC, b, 0, 2, Value::U((c as u64) << 8 | f as u64)); cx.open(); cx.flags(b, 0, 1, &[(&WLAN_FC_VERSION, 0x3), (&WLAN_FC_TYPE, 0xc), (&WLAN_FC_SUBTYPE, 0xf0)])?; seq(cx, b, 1, &[(&WLAN_FLAGS, 1)])?; cx.open(); cx.flags(b, 1, 1, &[(&WLAN_FC_DS, 0x3)])?;
    for (x, m) in [(&WLAN_FC_TODS, 1), (&WLAN_FC_FROMDS, 2)] { cx.bits(x, b, 1, 1, m)?; let n = last(cx); cx.hide(n); }
    cx.flags(b, 1, 1, &[(&WLAN_FC_FRAG, 0x4), (&WLAN_FC_RETRY, 0x8), (&WLAN_FC_PWRMGT, 0x10), (&WLAN_FC_MOREDATA, 0x20), (&WLAN_FC_PROTECTED, 0x40), (&WLAN_FC_ORDER, 0x80)])?; cx.close(); cx.close();
    if ty == 1 && st == 10 { cx.add(&WLAN_AID, b, 2, 2, Value::U((b.le16(2)? & 0x3fff) as u64)); } else { cx.add(&WLAN_DURATION, b, 2, 2, Value::U((b.le16(2)? & 0x7fff) as u64)); let n = last(cx); append!(cx, n, " microseconds"); }
    if cx.wants_info() { cx.info.clear(); info_add!(cx, "{nm}"); }
    let two = |cx: &mut Cx<'a>, l: &[&'static A], o: usize| -> R<[u8; 6]> { let mut m = [0; 6]; for a in l { m = addr(cx, a, b, o)?; } addr(cx, &AD, b, o)?; Ok(m) };
    let (mut o, mut fnn) = (hl, 0);
    match ty {
        1 => {
            let r = if st == 10 { two(cx, &[&RA, &BS], 4)? } else { two(cx, &[&RA], 4)? }; cx.dst = Addr::Mac(r); cx.src = Addr::None;
            if !matches!(st, 12 | 13 | 7) { let ba: &'static A = if matches!(st, 14 | 15) { &BS } else { &TA }; let t = two(cx, &[ba], 10)?; if !matches!(st, 14 | 15) { cx.src = Addr::Mac(t); } }
            info_add!(cx, ", Flags={fs}");
        }
        0 | 2 => {
            let (a1, a2, a3): (&[&A], &[&A], &[&A]) = match (ty, ds) { (0, _) | (_, 0) => (&[&RA, &DA], &[&TA, &SA], &[&BS]), (_, 1) => (&[&RA], &[&TA, &SA], &[&DA]), (_, 2) => (&[&RA, &DA], &[&TA], &[&SA]), _ => (&[&RA], &[&TA], &[&DA]) };
            let x1 = two(cx, a1, 4)?; let x2 = two(cx, a2, 10)?; let x3 = two(cx, a3, 16)?; let mut p = 24; let (mut d, mut s) = match (ty, ds) { (0, _) | (_, 0) => (x1, x2), (_, 1) => (x3, x2), (_, 2) => (x1, x3), _ => (x3, x2) };
            let _ = &mut d; if ty == 2 && ds == 3 { s = two(cx, &[&SA], 24)?; p = 30; }
            if ty == 2 { match ds { 0 => {} 1 => { addr(cx, &BS, b, 4)?; } 2 => { addr(cx, &BS, b, 10)?; } _ => {} } if ds != 3 { addr(cx, &ST, b, if ds == 2 { 4 } else { 10 })?; } }
            cx.src = Addr::Mac(s); cx.dst = Addr::Mac(d);
            cx.flags_le(b, 22, 2, &[(&WLAN_FRAG, 0xf), (&WLAN_SEQ, 0xfff0)])?; let q = b.le16(22)?; fnn = q & 15; info_add!(cx, ", SN={}, FN={fnn}, Flags={fs}", q >> 4);
            if qos { seq_le(cx, b, p, &[(&WLAN_QOS, 2)])?; cx.open(); cx.flags_le(b, p, 2, &[(&WLAN_QOS_TID, 0xf), (&WLAN_QOS_PRIORITY, 0x7)])?; if f & 2 != 0 { cx.flags_le(b, p, 2, &[(&WLAN_QOS_EOSP, 0x10)])?; } else { cx.flags_le(b, p, 2, &[(&WLAN_QOS_BIT4, 0x10)])?; } cx.flags_le(b, p, 2, &[(&WLAN_QOS_ACK, 0x60), (&WLAN_QOS_AMSDUPRESENT, 0x80)])?; if ds == 1 || ds == 0 { if b.u8(p)? & 16 != 0 { cx.flags_le(b, p, 2, &[(&WLAN_QOS_QUEUE_SIZE, 0xff00)])?; } else { cx.flags_le(b, p, 2, &[(&WLAN_QOS_TXOP_DUR_REQ, 0xff00)])?; } } cx.close(); p += 2; }
            if f & 0x80 != 0 && (qos || ty == 0) { cx.le(&WLAN_HTC, b, p, 4)?; p += 4; } o = p;
        }
        _ => { info_add!(cx, ", Flags={fs}"); }
    }
    if fcs { cx.le(&WLAN_FCS, all, end, 4)?; let n = last(cx); append!(cx, n, " [unverified]"); cx.gen(&WLAN_FCS_STATUS, Value::U(2)); } let n = cx.add_str(&WLAN_FLAGS_STR, b, 0, 0, &fs); cx.flag(n, GENERATED);
    if o >= b.len() || ty == 1 { return Ok(()); }
    let r = b.at(o); if f & 0x40 != 0 { return prot(cx, r, ty); }
    match ty { 0 => mgmt(cx, r, st), 2 if st & 4 == 0 => { if fnn != 0 || f & 4 != 0 || qos && b.u8(o - 2).is_ok_and(|q| q & 0x80 != 0 && f & 0x80 == 0) { cx.data(r); return Ok(()); } if r.len() >= 3 && (r.d[0] == 0xaa || r.d[0] & 1 == 0) { cx.protocol = "LLC"; if !cx.call_named("llc", r) { cx.data(r); } } else { cx.data(r); } Ok(()) } _ => Ok(()) }
}
fn prot<'a>(cx: &mut Cx<'a>, b: Buf<'a>, _ty: u8) -> R {
    let d = b.bytes(0, 4)?; let ext = d[3] & 0x20 != 0; let key = d[3] >> 6;
    let h = if !ext { text!(cx, b, 0, 4, "WEP parameters"); cx.open(); seq(cx, b, 0, &[(&WLAN_WEP_IV, 3)])?; cx.add(&WLAN_WEP_KEY, b, 3, 1, Value::U(key as u64)); let l = b.len(); if l >= 8 { cx.be(&WLAN_WEP_ICV, b, l - 4, 4)?; } 4 }
    else { let e = b.bytes(4, 4)?; let tkip = d[1] == (d[0] | 0x20) & 0x7f; let (x, y) = if tkip { (d[0], d[2]) } else { (d[1], d[0]) }; text!(cx, b, 0, 8, "{} parameters", if tkip { "TKIP" } else { "CCMP" }); cx.open(); cx.add_str(if tkip { &WLAN_TKIP_EXTIV } else { &WLAN_CCMP_EXTIV }, b, 0, 8, &format!("0x{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}", e[3], e[2], e[1], e[0], x, y)); cx.add(&WLAN_WEP_KEY, b, 3, 1, Value::U(key as u64)); 8 };
    cx.close(); let t = if h == 4 { 4 } else { 0 }; let l = b.len().saturating_sub(h + t); if l > 0 { let p = (cx.protocol, cx.info.clone()); cx.data(b.sub(h, l)); cx.protocol = p.0; cx.info = p.1; } Ok(())
}
fn mgmt<'a>(cx: &mut Cx<'a>, b: Buf<'a>, st: u8) -> R {
    text!(cx, b, 0, b.len(), "IEEE 802.11 Wireless Management"); let n = last(cx); if n != NOP { cx.nodes[n].depth = 0; } cx.open();
    let fixed = match st { 0 => 4, 1 | 3 => 6, 2 => 10, 4 | 9 => 0, 5 | 8 => 12, 10 | 12 => 2, 11 => 6, 13 | 14 => 0, _ => 0 };
    if fixed > 0 { cx.add(&WLAN_FIXED_ALL, b, 0, fixed, Value::None); let n = last(cx); append!(cx, n, " ({fixed} bytes)"); cx.open(); }
    match st {
        0 | 2 => { caps(cx, b, 0)?; seq_le(cx, b, 2, &[(&WLAN_FIXED_LISTEN_IVAL, 2)])?; if st == 2 { seq(cx, b, 4, &[(&WLAN_FIXED_CURRENT_AP, 6)])?; } } 1 | 3 => { caps(cx, b, 0)?; seq_le(cx, b, 2, &[(&WLAN_FIXED_STATUS_CODE, 2)])?; cx.add(&WLAN_FIXED_AID, b, 4, 2, Value::U((b.le16(4)? & 0x3fff) as u64)); }
        5 | 8 => { seq_le(cx, b, 0, &[(&WLAN_FIXED_TIMESTAMP, 8)])?; let i = b.le16(8)?; cx.add(&WLAN_FIXED_BEACON, b, 8, 2, Value::U(i as u64)); let n = last(cx); label!(cx, n, "Beacon Interval: {:.6} [Seconds]", i as f64 * 0.001024); info_add!(cx, ", BI={i}"); caps(cx, b, 10)?; }
        10 | 12 => { seq_le(cx, b, 0, &[(&WLAN_FIXED_REASON_CODE, 2)])?; }
        11 => { seq_le(cx, b, 0, &[(&WLAN_FIXED_AUTH_ALG, 2), (&WLAN_FIXED_AUTH_SEQ, 2), (&WLAN_FIXED_STATUS_CODE, 2)])?; if b.le16(0)? == 3 { return sae(cx, b); } }
        13 | 14 => return action(cx, b),
        _ => {}
    }
    if fixed > 0 { cx.close(); } if b.len() > fixed { tagged(cx, b.at(fixed))?; } Ok(())
}
fn sae<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (q, s) = (b.le16(2)?, b.le16(4)?); cx.add(&WLAN_FIXED_SAE_MESSAGE_TYPE, b, 2, 2, Value::U(q as u64)); let mut o = 6;
    if q == 1 { if !matches!(s, 0 | 76 | 126 | 127) { return Ok(()); } let g = b.le16(6)?; seq_le(cx, b, 6, &[(&WLAN_FIXED_FINITE_CYCLIC_GROUP, 2)])?; o = 8; let k = match g { 19 => 32, 20 => 48, 21 => 66, _ => 0 }; if s == 76 { if b.len() > o { seq(cx, b, o, &[(&WLAN_FIXED_ANTI_CLOGGING_TOKEN, b.len()-o)])?; } return Ok(()); } if k == 0 { return Ok(()); } seq(cx, b, o, &[(&WLAN_FIXED_SCALAR, k), (&WLAN_FIXED_FINITE_FIELD_ELEMENT, k*2)])?; o += 3 * k; }
    else if q == 2 { seq_le(cx, b, 6, &[(&WLAN_FIXED_SEND_CONFIRM, 2)])?; let k = (b.len() - 8).min(match b.len() - 8 { 32..=47 => 32, 48..=63 => 48, _ => 64 }); if k > 0 { seq(cx, b, 8, &[(&WLAN_FIXED_CONFIRM, k)])?; } o = 8 + k; }
    cx.close(); if o < b.len() { tagged(cx, b.at(o))?; } Ok(())
}
fn action<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.add(&WLAN_FIXED_ALL, b, 0, b.len(), Value::None); cx.open(); seq(cx, b, 0, &[(&WLAN_FIXED_CATEGORY_CODE, 1)])?; let (c, a) = (b.u8(0)?, b.u8(1)?);
    match c { 3 => { seq(cx, b, 1, &[(&WLAN_FIXED_ACTION_CODE, 1)])?; if a < 2 { seq(cx, b, 2, &[(&WLAN_FIXED_DIALOG_TOKEN, 1)])?; info_add!(cx, ", Dialog Token={}", b.u8(2)?); if a == 0 { seq_le(cx, b, 3, &[(&WLAN_FIXED_BAPARAMS, 2)])?; } else { seq_le(cx, b, 3, &[(&WLAN_FIXED_STATUS_CODE, 2), (&WLAN_FIXED_BAPARAMS, 2)])?; } } } _ => { seq(cx, b, 1, &[(&WLAN_FIXED_ACTION_CODE, 1)])?; } }
    cx.close(); Ok(())
}
fn caps<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    seq_le(cx, b, o, &[(&WLAN_FIXED_CAPABILITIES, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&WLAN_FIXED_CAPABILITIES_ESS, 0x1), (&WLAN_FIXED_CAPABILITIES_IBSS, 0x2), (&WLAN_FIXED_CAPABILITIES_RESERVED1, 0x4), (&WLAN_FIXED_CAPABILITIES_RESERVED2, 0x8), (&WLAN_FIXED_CAPABILITIES_PRIVACY, 0x10), (&WLAN_FIXED_CAPABILITIES_SHORT_PREAMBLE, 0x20), (&WLAN_FIXED_CAPABILITIES_CRITICAL_UPDATE_FLAG, 0x40), (&WLAN_FIXED_CAPABILITIES_NONTRAN_BSS_CRITICAL_UPDATE_FLAG, 0x80), (&WLAN_FIXED_CAPABILITIES_SPEC_MAN, 0x100), (&WLAN_FIXED_CAPABILITIES_QOS, 0x200), (&WLAN_FIXED_CAPABILITIES_SHORT_SLOT_TIME, 0x400), (&WLAN_FIXED_CAPABILITIES_APSD, 0x800), (&WLAN_FIXED_CAPABILITIES_RADIO_MEASUREMENT, 0x1000), (&WLAN_FIXED_CAPABILITIES_EPD, 0x2000), (&WLAN_FIXED_CAPABILITIES_RESERVED5, 0x4000), (&WLAN_FIXED_CAPABILITIES_RESERVED6, 0x8000)])?; cx.close(); Ok(())
}
fn tagged<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.add(&WLAN_TAGGED_ALL, b, 0, b.len(), Value::None); let n = last(cx); append!(cx, n, " ({} bytes)", b.len()); cx.open(); tags(cx, b)?; cx.close(); Ok(()) }
fn tags<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o + 2 <= b.len() {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize); let e = b.sub(o + 2, l); b.bytes(o + 2, l)?;
        if t == 255 && l > 0 { let x = b.u8(o + 2)?; let n = cx.add(&WLAN_EXT_TAG, b, o, 2 + l, Value::None); label!(cx, n, "Ext Tag: {}", name(&WLAN_EXT_TAG_NUMBER, x as u64)); cx.open(); let n = cx.add(&WLAN_EXT_TAG_LENGTH, b, o + 1, 1, Value::U(l as u64 - 1)); append!(cx, n, " (Tag len: {l})"); seq(cx, b, o + 2, &[(&WLAN_EXT_TAG_NUMBER, 1)])?; cx.close(); }
        else { let n = cx.add(&WLAN_TAG, b, o, 2 + l, Value::None); label!(cx, n, "Tag: {}", name(&WLAN_TAG_NUMBER, t as u64)); cx.open(); cx.be(&WLAN_TAG_NUMBER, b, o, 1)?; cx.be(&WLAN_TAG_LENGTH, b, o + 1, 1)?; let d = cx.depth; let r = tag(cx, e, t, l, n); cx.depth = d; cx.close(); if r.is_err() && l > 0 { cx.expert(Sev::Warn, "Malformed", "Truncated element"); } }
        o += 2 + l;
    }
    Ok(())
}
static OUIS: [(u32, &str); 3] = [(0x000fac, "00:0f:ac (Ieee 802.11)"), (0x0050f2, "00:50:f2 (Microsoft Corp.)"), (0x506f9a, "50:6f:9a (Wi-Fi Alliance)")];
fn suite<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, f: &'static Field, g: &'static Field, h: &'static Field) -> R { let v = b.be32(o)?; let n = cx.add(f, b, o, 4, Value::U(v as u64)); let u = OUIS.iter().find(|x| x.0 == v >> 8).map_or(mac_str(&v.to_be_bytes()[..3]), |x| x.1.to_string()); label!(cx, n, "{}: {u} {}", f.label, name(h, v as u64 & 255)); cx.open(); cx.be(g, b, o, 3)?; cx.be(h, b, o + 3, 1)?; cx.close(); Ok(()) }
#[allow(clippy::type_complexity)]
fn suites<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, c: &'static Field, l: &'static Field, f: (&'static Field, &'static Field, &'static Field)) -> R<usize> { let n = cx.le(c, b, o, 2)? as usize; b.bytes(o + 2, n * 4)?; cx.add(l, b, o + 2, n * 4, Value::None); cx.open(); for i in 0..n { suite(cx, b, o + 2 + i * 4, f.0, f.1, f.2)?; } cx.close(); Ok(o + 2 + n * 4) }
fn tag<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, l: usize, n: N) -> R {
    match t {
        0 => { let d = b.bytes(0, l)?; let i = cx.add(&WLAN_SSID, b, 0, l, Value::Y(d)); if l == 0 || d.iter().all(|x| *x == 0) { append!(cx, n, ": Wildcard SSID"); if l == 0 { info_add!(cx, ", SSID=Wildcard (Broadcast)"); } else { info_add!(cx, ", SSID="); } } else { let s = cx.utf8(d); label!(cx, i, "SSID: \"{s}\""); append!(cx, n, ": \"{s}\""); info_add!(cx, ", SSID=\"{s}\""); } }
        1 | 50 => { let f: &'static Field = if t == 1 { &WLAN_SUPPORTED_RATES } else { &WLAN_EXTENDED_SUPPORTED_RATES }; for i in 0..l { let v = b.u8(i)?; let i = cx.add(f, b, i, 1, Value::U(v as u64)); if cx.full() { let r = (v & 127) as f64 / 2.0; let s = format!("{r}{}", if v & 128 != 0 { "(B)" } else { "" }); label!(cx, i, "{}: {s} (0x{v:02x})", f.label); append!(cx, n, " {s},"); } } append!(cx, n, " [Mbit/sec]"); }
        3 => { let v = cx.be(&WLAN_DS_CURRENT_CHANNEL, b, 0, 1)?; append!(cx, n, ": Current Channel: {v}"); }
        5 => { seq(cx, b, 0, &[(&WLAN_TIM_DTIM_COUNT, 1), (&WLAN_TIM_DTIM_PERIOD, 1), (&WLAN_TIM_BMAPCTL, 1)])?; cx.open(); cx.flags(b, 2, 1, &[(&WLAN_TIM_BMAPCTL_MULTICAST, 0x1), (&WLAN_TIM_BMAPCTL_OFFSET, 0xfe)])?; cx.close(); if l > 3 { seq(cx, b, 3, &[(&WLAN_TIM_PARTIAL_VIRTUAL_BITMAP, l-3)])?; } append!(cx, n, ": DTIM {} of {} bitmap", b.u8(0)?, b.u8(1)?); }
        7 => { cx.str(&WLAN_COUNTRY_INFO_CODE, b, 0, 2)?; seq(cx, b, 2, &[(&WLAN_COUNTRY_INFO_ENVIRONMENT, 1)])?; append!(cx, n, ": Country Code {}, Environment {}", cx.utf8(b.bytes(0, 2)?), b.u8(2)?); let mut o = 3; while o + 3 <= l { cx.add(&WLAN_COUNTRY_INFO_FNM, b, o, 3, Value::None); cx.open(); seq(cx, b, o, &[(&WLAN_COUNTRY_INFO_FNM_FCN, 1), (&WLAN_COUNTRY_INFO_FNM_NC, 1)])?; cx.add(&WLAN_COUNTRY_INFO_FNM_MTPL, b, o + 2, 1, Value::I(b.u8(o + 2)? as i8 as i64)); cx.close(); o += 3; } }
        42 | 47 => { seq(cx, b, 0, &[(&WLAN_ERP_INFO, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&WLAN_ERP_INFO_ERP_PRESENT, 0x1), (&WLAN_ERP_INFO_USE_PROTECTION, 0x2), (&WLAN_ERP_INFO_BARKER_PREAMBLE_MODE, 0x4), (&WLAN_ERP_INFO_RESERVED, 0xf8)])?; cx.close(); }
        45 => htcap(cx, b)?,
        48 => { seq_le(cx, b, 0, &[(&WLAN_RSN_VERSION, 2)])?; if l < 6 { return Ok(()); } suite(cx, b, 2, &WLAN_RSN_GCS, &WLAN_RSN_GCS_OUI, &WLAN_RSN_GCS_TYPE)?; if l < 8 { return Ok(()); } let mut o = suites(cx, b, 6, &WLAN_RSN_PCS_COUNT, &WLAN_RSN_PCS_LIST, (&WLAN_RSN_PCS, &WLAN_RSN_PCS_OUI, &WLAN_RSN_PCS_TYPE))?; if o >= l { return Ok(()); } o = suites(cx, b, o, &WLAN_RSN_AKMS_COUNT, &WLAN_RSN_AKMS_LIST, (&WLAN_RSN_AKMS, &WLAN_RSN_AKMS_OUI, &WLAN_RSN_AKMS_TYPE))?; if o >= l { return Ok(()); }
            seq_le(cx, b, o, &[(&WLAN_RSN_CAPABILITIES, 2)])?; cx.open(); cx.flags_le(b, o, 2, &[(&WLAN_RSN_CAPABILITIES_PREAUTH, 0x1), (&WLAN_RSN_CAPABILITIES_NO_PAIRWISE, 0x2), (&WLAN_RSN_CAPABILITIES_PTKSA_REPLAY_COUNTER, 0xc), (&WLAN_RSN_CAPABILITIES_GTKSA_REPLAY_COUNTER, 0x30), (&WLAN_RSN_CAPABILITIES_MFPR, 0x40), (&WLAN_RSN_CAPABILITIES_MFPC, 0x80), (&WLAN_RSN_CAPABILITIES_JMR, 0x100), (&WLAN_RSN_CAPABILITIES_PEERKEY, 0x200), (&WLAN_RSN_CAPABILITIES_SPP_AMSDU_CAP, 0x400), (&WLAN_RSN_CAPABILITIES_SPP_AMSDU_REQ, 0x800), (&WLAN_RSN_CAPABILITIES_PBAC, 0x1000), (&WLAN_RSN_CAPABILITIES_EXTENDED_KEY_ID_IAF, 0x2000), (&WLAN_RSN_CAPABILITIES_OCVC, 0x4000)])?; cx.close(); o += 2;
            if o + 2 <= l { let c = cx.le(&WLAN_RSN_PMKID_COUNT, b, o, 2)? as usize; o += 2; if c > 0 { b.bytes(o, c * 16)?; cx.add(&WLAN_RSN_PMKID_LIST, b, o, c * 16, Value::None); cx.open(); for _ in 0..c { seq(cx, b, o, &[(&WLAN_PMKID_AKMS, 16)])?; o += 16; } cx.close(); } } if o + 4 <= l { suite(cx, b, o, &WLAN_RSN_GMCS, &WLAN_RSN_GMCS_OUI, &WLAN_RSN_GMCS_TYPE)?; } }
        54 if l >= 3 => { seq_le(cx, b, 0, &[(&WLAN_MOBILITY_DOMAIN_MDID, 2)])?; seq(cx, b, 2, &[(&WLAN_MOBILITY_DOMAIN_FT_CAPAB, 1)])?; cx.open(); cx.flags(b, 2, 1, &[(&WLAN_MOBILITY_DOMAIN_FT_CAPAB_FT_OVER_DS, 0x1), (&WLAN_MOBILITY_DOMAIN_FT_CAPAB_RESOURCE_REQ, 0x2)])?; cx.close(); }
        61 => { seq(cx, b, 0, &[(&WLAN_HT_INFO_PRIMARYCHANNEL, 1), (&WLAN_HT_INFO_DELIM1, 1)])?; cx.open(); cx.flags(b, 1, 1, &[(&WLAN_HT_INFO_SECCHANOFFSET, 0x3), (&WLAN_HT_INFO_CHANWIDTH, 0x4), (&WLAN_HT_INFO_RIFS, 0x8), (&WLAN_HT_INFO_RESERVED_B4_B7, 0xf0)])?; cx.close(); seq_le(cx, b, 2, &[(&WLAN_HT_INFO_DELIM2, 2)])?; cx.open(); cx.flags_le(b, 2, 2, &[(&WLAN_HT_INFO_HT_PROTECTION, 0x3), (&WLAN_HT_INFO_GREENFIELD, 0x4), (&WLAN_HT_INFO_RESERVED_B11, 0x8), (&WLAN_HT_INFO_OBSSNONHT, 0x10), (&WLAN_HT_INFO_CHAN_CENTER_FREQ_SEG_2, 0x1fe0), (&WLAN_HT_INFO_RESERVED_B21_B23, 0xe000)])?; cx.close(); seq_le(cx, b, 4, &[(&WLAN_HT_INFO_DELIM3, 2)])?; cx.open(); cx.flags_le(b, 4, 2, &[(&WLAN_HT_INFO_RESERVED_B24_B29, 0x3f), (&WLAN_HT_INFO_DUALBEACON, 0x40), (&WLAN_HT_INFO_DUALCTS, 0x80), (&WLAN_HT_INFO_STBCBEACON, 0x100), (&WLAN_HT_INFO_RESERVED_B33_B39, 0xfe00)])?; cx.close(); mcs(cx, b, 6)?; }
        127 => { append!(cx, n, " ({l} octet{})", if l == 1 { "" } else { "s" }); for i in 0..l.min(8) { if i == 7 && l > 8 { cx.add(&WLAN_EXTCAP, b, 7, 2, Value::U(b.le16(7)? as u64)); } else { seq(cx, b, i, &[(&WLAN_EXTCAP, 1)])?; } cx.open(); match i {
            0 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B0, 0x1), (&WLAN_EXTCAP_B1, 0x2), (&WLAN_EXTCAP_B2, 0x4), (&WLAN_EXTCAP_B3, 0x8), (&WLAN_EXTCAP_B4, 0x10), (&WLAN_EXTCAP_B5, 0x20), (&WLAN_EXTCAP_B6, 0x40), (&WLAN_EXTCAP_B7, 0x80)])?; } 1 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B8, 0x1), (&WLAN_EXTCAP_B9, 0x2), (&WLAN_EXTCAP_B10, 0x4), (&WLAN_EXTCAP_B11, 0x8), (&WLAN_EXTCAP_B12, 0x10), (&WLAN_EXTCAP_B13, 0x20), (&WLAN_EXTCAP_B14, 0x40), (&WLAN_EXTCAP_B15, 0x80)])?; } 2 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B16, 0x1), (&WLAN_EXTCAP_B17, 0x2), (&WLAN_EXTCAP_B18, 0x4), (&WLAN_EXTCAP_B19, 0x8), (&WLAN_EXTCAP_B20, 0x10), (&WLAN_EXTCAP_B21, 0x20), (&WLAN_EXTCAP_B22, 0x40), (&WLAN_EXTCAP_B23, 0x80)])?; } 3 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B24, 0x1), (&WLAN_EXTCAP_B25, 0x2), (&WLAN_EXTCAP_B26, 0x4), (&WLAN_EXTCAP_B27, 0x8), (&WLAN_EXTCAP_B28, 0x10), (&WLAN_EXTCAP_B29, 0x20), (&WLAN_EXTCAP_B30, 0x40), (&WLAN_EXTCAP_B31, 0x80)])?; }
            4 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B32, 0x1), (&WLAN_EXTCAP_B33, 0x2), (&WLAN_EXTCAP_B34, 0x4), (&WLAN_EXTCAP_B35, 0x8), (&WLAN_EXTCAP_B36, 0x10), (&WLAN_EXTCAP_B37, 0x20), (&WLAN_EXTCAP_B38, 0x40), (&WLAN_EXTCAP_B39, 0x80)])?; } 5 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B40, 0x1), (&WLAN_EXTCAP_SERV_INT_GRANULARITY, 0xe), (&WLAN_EXTCAP_B44, 0x10), (&WLAN_EXTCAP_B45, 0x20), (&WLAN_EXTCAP_B46, 0x40), (&WLAN_EXTCAP_B47, 0x80)])?; } 6 => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B48, 0x1), (&WLAN_EXTCAP_B49, 0x2), (&WLAN_EXTCAP_B50, 0x4), (&WLAN_EXTCAP_B51, 0x8), (&WLAN_EXTCAP_B52, 0x10), (&WLAN_EXTCAP_B53, 0x20), (&WLAN_EXTCAP_B54, 0x40), (&WLAN_EXTCAP_B55, 0x80)])?; } _ => { cx.flags(b, i, 1, &[(&WLAN_EXTCAP_B56, 0x1), (&WLAN_EXTCAP_B57, 0x2), (&WLAN_EXTCAP_B58, 0x4), (&WLAN_EXTCAP_B59, 0x8), (&WLAN_EXTCAP_B60, 0x10), (&WLAN_EXTCAP_B61, 0x20), (&WLAN_EXTCAP_B62, 0x40), (&WLAN_EXTCAP_B63, 0x80)])?; } } cx.close(); } }
        191 if l >= 12 => { seq_le(cx, b, 0, &[(&WLAN_VHT_CAPABILITIES, 4)])?; cx.open(); cx.flags_le(b, 0, 4, &[(&WLAN_VHT_CAPABILITIES_MAXMPDULENGTH, 0x3), (&WLAN_VHT_CAPABILITIES_SUPPORTEDCHANWIDTHSET, 0xc), (&WLAN_VHT_CAPABILITIES_RXLDPC, 0x10), (&WLAN_VHT_CAPABILITIES_SHORT80, 0x20), (&WLAN_VHT_CAPABILITIES_SHORT160, 0x40), (&WLAN_VHT_CAPABILITIES_TXSTBC, 0x80), (&WLAN_VHT_CAPABILITIES_RXSTBC, 0x700), (&WLAN_VHT_CAPABILITIES_SUBEAMFORMER, 0x800), (&WLAN_VHT_CAPABILITIES_SUBEAMFORMEE, 0x1000), (&WLAN_VHT_CAPABILITIES_BEAMFORMEE_STS_CAP, 0xe000), (&WLAN_VHT_CAPABILITIES_SOUNDINGDIMENSIONS, 0x70000), (&WLAN_VHT_CAPABILITIES_MUBEAMFORMER, 0x80000), (&WLAN_VHT_CAPABILITIES_MUBEAMFORMEE, 0x100000), (&WLAN_VHT_CAPABILITIES_VHTTXOPPS, 0x200000), (&WLAN_VHT_CAPABILITIES_VHTHTC, 0x400000), (&WLAN_VHT_CAPABILITIES_MAXAMPDU, 0x3800000), (&WLAN_VHT_CAPABILITIES_LINKADAPT, 0xc000000), (&WLAN_VHT_CAPABILITIES_RXPATCONSIST, 0x10000000), (&WLAN_VHT_CAPABILITIES_TXPATCONSIST, 0x20000000), (&WLAN_VHT_CAPABILITIES_EXT_NSS_BW_SUPPORT, 0xc0000000)])?; cx.close();
            cx.add(&WLAN_VHT_MCSSET, b, 4, 8, Value::None); cx.open(); seq_le(cx, b, 4, &[(&WLAN_VHT_MCSSET_RXMCSMAP, 2)])?; cx.open(); cx.flags_le(b, 4, 2, &[(&WLAN_VHT_MCSSET_RXMCSMAP_SS1, 0x3), (&WLAN_VHT_MCSSET_RXMCSMAP_SS2, 0xc), (&WLAN_VHT_MCSSET_RXMCSMAP_SS3, 0x30), (&WLAN_VHT_MCSSET_RXMCSMAP_SS4, 0xc0), (&WLAN_VHT_MCSSET_RXMCSMAP_SS5, 0x300), (&WLAN_VHT_MCSSET_RXMCSMAP_SS6, 0xc00), (&WLAN_VHT_MCSSET_RXMCSMAP_SS7, 0x3000), (&WLAN_VHT_MCSSET_RXMCSMAP_SS8, 0xc000)])?; cx.close(); cx.flags_le(b, 6, 2, &[(&WLAN_VHT_MCSSET_RXHIGHESTLONGGIRATE, 0x1fff), (&WLAN_VHT_MCSSET_MAX_NSTS_TOTAL, 0xe000)])?; seq_le(cx, b, 8, &[(&WLAN_VHT_MCSSET_TXMCSMAP, 2)])?; cx.open(); cx.flags_le(b, 8, 2, &[(&WLAN_VHT_MCSSET_TXMCSMAP_SS1, 0x3), (&WLAN_VHT_MCSSET_TXMCSMAP_SS2, 0xc), (&WLAN_VHT_MCSSET_TXMCSMAP_SS3, 0x30), (&WLAN_VHT_MCSSET_TXMCSMAP_SS4, 0xc0), (&WLAN_VHT_MCSSET_TXMCSMAP_SS5, 0x300), (&WLAN_VHT_MCSSET_TXMCSMAP_SS6, 0xc00), (&WLAN_VHT_MCSSET_TXMCSMAP_SS7, 0x3000), (&WLAN_VHT_MCSSET_TXMCSMAP_SS8, 0xc000)])?; cx.close(); cx.flags_le(b, 10, 2, &[(&WLAN_VHT_MCSSET_TXHIGHESTLONGGIRATE, 0x1fff), (&WLAN_VHT_MCSSET_VHT_EXT_NSS_BW_CAPABLE, 0x2000), (&WLAN_VHT_MCSSET_RESERVED, 0xc000)])?; cx.close(); }
        192 if l >= 5 => { cx.add(&WLAN_VHT_OP, b, 0, 3, Value::None); cx.open(); seq(cx, b, 0, &[(&WLAN_VHT_OP_CHANNELWIDTH, 1), (&WLAN_VHT_OP_CHANNELCENTER0, 1), (&WLAN_VHT_OP_CHANNELCENTER1, 1)])?; cx.close(); seq_le(cx, b, 3, &[(&WLAN_VHT_OP_BASICMCSMAP, 2)])?; cx.open(); cx.flags_le(b, 3, 2, &[(&WLAN_VHT_OP_BASICMCSMAP_SS1, 0x3), (&WLAN_VHT_OP_BASICMCSMAP_SS2, 0xc), (&WLAN_VHT_OP_BASICMCSMAP_SS3, 0x30), (&WLAN_VHT_OP_BASICMCSMAP_SS4, 0xc0), (&WLAN_VHT_OP_BASICMCSMAP_SS5, 0x300), (&WLAN_VHT_OP_BASICMCSMAP_SS6, 0xc00), (&WLAN_VHT_OP_BASICMCSMAP_SS7, 0x3000), (&WLAN_VHT_OP_BASICMCSMAP_SS8, 0xc000)])?; cx.close(); }
        221 if l >= 3 => vendor(cx, b, l, n)?,
        _ => {}
    }
    Ok(())
}
fn mcs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.add(&WLAN_HT_MCSSET, b, o, 16, Value::None); cx.open(); cx.add(&WLAN_HT_MCSSET_RXBITMASK, b, o, 10, Value::None); cx.open(); cx.flags_le(b, o, 4, &[(&WLAN_HT_MCSSET_RXBITMASK_0TO7, 0xff), (&WLAN_HT_MCSSET_RXBITMASK_8TO15, 0xff00), (&WLAN_HT_MCSSET_RXBITMASK_16TO23, 0xff0000), (&WLAN_HT_MCSSET_RXBITMASK_24TO31, 0xff000000)])?; cx.flags_le(b, o + 4, 4, &[(&WLAN_HT_MCSSET_RXBITMASK_32, 0x1), (&WLAN_HT_MCSSET_RXBITMASK_33TO38, 0x7e), (&WLAN_HT_MCSSET_RXBITMASK_39TO52, 0x1fff80)])?; cx.flags_le(b, o + 6, 4, &[(&WLAN_HT_MCSSET_RXBITMASK_53TO76, 0x1fffffe0)])?; cx.close();
    cx.flags_le(b, o + 10, 2, &[(&WLAN_HT_MCSSET_HIGHESTDATARATE, 0x3ff)])?; cx.flags_le(b, o + 12, 2, &[(&WLAN_HT_MCSSET_TXSETDEFINED, 0x1), (&WLAN_HT_MCSSET_TXRXMCSNOTEQUAL, 0x2), (&WLAN_HT_MCSSET_TXMAXSS, 0xc), (&WLAN_HT_MCSSET_TXUNEQUALMOD, 0x10)])?; cx.close(); Ok(())
}
fn htcap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    seq_le(cx, b, 0, &[(&WLAN_HT_CAPABILITIES, 2)])?; cx.open(); cx.flags_le(b, 0, 2, &[(&WLAN_HT_CAPABILITIES_LDPCCODING, 0x1), (&WLAN_HT_CAPABILITIES_WIDTH, 0x2), (&WLAN_HT_CAPABILITIES_SM, 0xc), (&WLAN_HT_CAPABILITIES_GREEN, 0x10), (&WLAN_HT_CAPABILITIES_SHORT20, 0x20), (&WLAN_HT_CAPABILITIES_SHORT40, 0x40), (&WLAN_HT_CAPABILITIES_TXSTBC, 0x80), (&WLAN_HT_CAPABILITIES_RXSTBC, 0x300), (&WLAN_HT_CAPABILITIES_INFO_RESERVED_B10, 0x400), (&WLAN_HT_CAPABILITIES_AMSDU, 0x800), (&WLAN_HT_CAPABILITIES_DSSCCK, 0x1000), (&WLAN_HT_CAPABILITIES_INFO_RESERVED_B13, 0x2000), (&WLAN_HT_CAPABILITIES_40MHZINTOLERANT, 0x4000), (&WLAN_HT_CAPABILITIES_INFO_RESERVED_B15, 0x8000)])?; cx.close();
    seq(cx, b, 2, &[(&WLAN_HT_AMPDUPARAM, 1)])?; cx.open(); cx.flags(b, 2, 1, &[(&WLAN_HT_AMPDUPARAM_MAXLENGTH, 0x3), (&WLAN_HT_AMPDUPARAM_MPDU_START_SPACING, 0x1c), (&WLAN_HT_AMPDUPARAM_RESERVED, 0xe0)])?; cx.close(); mcs(cx, b, 3)?;
    seq_le(cx, b, 19, &[(&WLAN_HTEX_CAPABILITIES, 2)])?; cx.open(); cx.flags_le(b, 19, 2, &[(&WLAN_HTEX_CAPABILITIES_RESERVED_B0_B7, 0xff), (&WLAN_HTEX_CAPABILITIES_MCS, 0x300), (&WLAN_HTEX_CAPABILITIES_HTC, 0x400), (&WLAN_HTEX_CAPABILITIES_RDRESPONDER, 0x800), (&WLAN_HTEX_CAPABILITIES_RESERVED_B12_B15, 0xf000)])?; cx.close();
    seq_le(cx, b, 21, &[(&WLAN_TXBF, 4)])?; cx.open(); cx.flags_le(b, 21, 4, &[(&WLAN_TXBF_TXBF, 0x1), (&WLAN_TXBF_RXSS, 0x2), (&WLAN_TXBF_TXSS, 0x4), (&WLAN_TXBF_RXNDP, 0x8), (&WLAN_TXBF_TXNDP, 0x10), (&WLAN_TXBF_IMPLTXBF, 0x20), (&WLAN_TXBF_CALIBRATION, 0xc0), (&WLAN_TXBF_CSI, 0x100), (&WLAN_TXBF_FM_UNCOMPRESSED_TBF, 0x200), (&WLAN_TXBF_FM_COMPRESSED_TBF, 0x400), (&WLAN_TXBF_RCSI, 0x1800), (&WLAN_TXBF_FM_UNCOMPRESSED_RBF, 0x6000), (&WLAN_TXBF_FM_COMPRESSED_BF, 0x18000), (&WLAN_TXBF_MINGROUP, 0x60000), (&WLAN_TXBF_CSINUMANT, 0x180000), (&WLAN_TXBF_FM_UNCOMPRESSED_MAXANT, 0x600000), (&WLAN_TXBF_FM_COMPRESSED_MAXANT, 0x1800000), (&WLAN_TXBF_CSI_MAXROWS, 0x6000000), (&WLAN_TXBF_CHANNELEST, 0x18000000), (&WLAN_TXBF_RESERVED, 0xe0000000)])?; cx.close();
    seq(cx, b, 25, &[(&WLAN_ASEL, 1)])?; cx.open(); cx.flags(b, 25, 1, &[(&WLAN_ASEL_CAPABLE, 0x1), (&WLAN_ASEL_TXCSI, 0x2), (&WLAN_ASEL_TXIF, 0x4), (&WLAN_ASEL_CSI, 0x8), (&WLAN_ASEL_IF, 0x10), (&WLAN_ASEL_RX, 0x20), (&WLAN_ASEL_SPPDU, 0x40), (&WLAN_ASEL_RESERVED, 0x80)])?; cx.close(); Ok(())
}
fn vendor<'a>(cx: &mut Cx<'a>, b: Buf<'a>, l: usize, n: N) -> R {
    let u = b.be24(0)?; seq(cx, b, 0, &[(&WLAN_TAG_OUI, 3)])?; if l < 4 { return Ok(()); } let t = b.u8(3)?; seq(cx, b, 3, &[(&WLAN_TAG_VENDOR_OUI_TYPE, 1)])?;
    match (u, t) {
        (0x0050f2, 1) => { append!(cx, n, ": Microsoft Corp.: WPA Information Element"); seq(cx, b, 3, &[(&WLAN_WFA_IE_TYPE, 1)])?; seq_le(cx, b, 4, &[(&WLAN_WFA_IE_WPA_VERSION, 2)])?; suite(cx, b, 6, &WLAN_WFA_IE_WPA_MCS, &WLAN_WFA_IE_WPA_MCS_OUI, &WLAN_WFA_IE_WPA_MCS_TYPE)?; let o = suites(cx, b, 10, &WLAN_WFA_IE_WPA_UCS_COUNT, &WLAN_WFA_IE_WPA_UCS_LIST, (&WLAN_WFA_IE_WPA_UCS, &WLAN_WFA_IE_WPA_UCS_OUI, &WLAN_WFA_IE_WPA_UCS_TYPE))?; suites(cx, b, o, &WLAN_WFA_IE_WPA_AKMS_COUNT, &WLAN_WFA_IE_WPA_AKMS_LIST, (&WLAN_WFA_IE_WPA_AKMS, &WLAN_WFA_IE_WPA_AKMS_OUI, &WLAN_WFA_IE_WPA_AKMS_TYPE))?; }
        (0x0050f2, 2) => { let s = b.u8(4)?; append!(cx, n, ": Microsoft Corp.: WMM/WME: {}", name(&WLAN_WFA_IE_WME_SUBTYPE, s as u64)); seq(cx, b, 3, &[(&WLAN_WFA_IE_TYPE, 1), (&WLAN_WFA_IE_WME_SUBTYPE, 1), (&WLAN_WFA_IE_WME_VERSION, 1)])?; if s > 1 { return Ok(()); } seq(cx, b, 6, &[(&WLAN_WFA_IE_WME_QOS_INFO, 1)])?;
            if s == 1 { cx.open(); cx.flags(b, 6, 1, &[(&WLAN_WFA_IE_WME_QOS_INFO_AP_U_APSD, 0x80), (&WLAN_WFA_IE_WME_QOS_INFO_AP_PARAMETER_SET_COUNT, 0xf), (&WLAN_WFA_IE_WME_QOS_INFO_AP_RESERVED, 0x70)])?; cx.close(); seq(cx, b, 7, &[(&WLAN_WFA_IE_WME_RESERVED, 1)])?; let mut o = 8; while o + 4 <= l { ac(cx, b, o)?; o += 4; } } }
        (0x000fac, 4) if l >= 20 => { append!(cx, n, ": Ieee 802.11: RSN PMKID"); seq(cx, b, 4, &[(&WLAN_RSN_IE_PMKID, 16)])?; }
        _ => { append!(cx, n, ": {}", OUIS.iter().find(|x| x.0 == u).map_or(mac_str(b.bytes(0, 3)?), |x| x.1.to_string())); if l > 4 && !matches!(u, 0x0050f2 | 0x506f9a | 0x000fac) { seq(cx, b, 4, &[(&WLAN_TAG_VENDOR_DATA, l-4)])?; } }
    }
    Ok(())
}
fn ac<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.add(&WLAN_WFA_IE_WME_ACP, b, o, 4, Value::None); cx.open(); seq(cx, b, o, &[(&WLAN_WFA_IE_WME_ACP_ACI_AIFSN, 1)])?; cx.open(); let k = (b.u8(o)? >> 5 & 3) as usize;
    match k { 0 => { cx.flags(b, o, 1, &[(&WLAN_WFA_IE_WME_ACP_ACI_BE, 0x60), (&WLAN_WFA_IE_WME_ACP_ACM_BE, 0x10), (&WLAN_WFA_IE_WME_ACP_AIFSN_BE, 0xf), (&WLAN_WFA_IE_WME_ACP_RESERVED_BE, 0x80)])?; } 1 => { cx.flags(b, o, 1, &[(&WLAN_WFA_IE_WME_ACP_ACI_BK, 0x60), (&WLAN_WFA_IE_WME_ACP_ACM_BK, 0x10), (&WLAN_WFA_IE_WME_ACP_AIFSN_BK, 0xf), (&WLAN_WFA_IE_WME_ACP_RESERVED_BK, 0x80)])?; } 2 => { cx.flags(b, o, 1, &[(&WLAN_WFA_IE_WME_ACP_ACI_VI, 0x60), (&WLAN_WFA_IE_WME_ACP_ACM_VI, 0x10), (&WLAN_WFA_IE_WME_ACP_AIFSN_VI, 0xf), (&WLAN_WFA_IE_WME_ACP_RESERVED_VI, 0x80)])?; } _ => { cx.flags(b, o, 1, &[(&WLAN_WFA_IE_WME_ACP_ACI_VO, 0x60), (&WLAN_WFA_IE_WME_ACP_ACM_VO, 0x10), (&WLAN_WFA_IE_WME_ACP_AIFSN_VO, 0xf), (&WLAN_WFA_IE_WME_ACP_RESERVED_VO, 0x80)])?; } } cx.close(); seq(cx, b, o + 1, &[(&WLAN_WFA_IE_WME_ACP_ECW, 1)])?; cx.open();
    match k { 0 => { cx.flags(b, o + 1, 1, &[(&WLAN_WFA_IE_WME_ACP_ECW_MAX_BE, 0xf0), (&WLAN_WFA_IE_WME_ACP_ECW_MIN_BE, 0xf)])?; } 1 => { cx.flags(b, o + 1, 1, &[(&WLAN_WFA_IE_WME_ACP_ECW_MAX_BK, 0xf0), (&WLAN_WFA_IE_WME_ACP_ECW_MIN_BK, 0xf)])?; } 2 => { cx.flags(b, o + 1, 1, &[(&WLAN_WFA_IE_WME_ACP_ECW_MAX_VI, 0xf0), (&WLAN_WFA_IE_WME_ACP_ECW_MIN_VI, 0xf)])?; } _ => { cx.flags(b, o + 1, 1, &[(&WLAN_WFA_IE_WME_ACP_ECW_MAX_VO, 0xf0), (&WLAN_WFA_IE_WME_ACP_ECW_MIN_VO, 0xf)])?; } } cx.close();
    cx.le([&WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_BE, &WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_BK, &WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_VI, &WLAN_WFA_IE_WME_ACP_TXOP_LIMIT_VO][k], b, o + 2, 2)?; cx.close(); Ok(())
}

fn eapol<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, l) = (b.u8(1)?, b.be16(2)? as usize); let n = cx.layer(&EAPOL, b, 4 + if t == 0 { 0 } else { l }); let _ = n; info!(cx, "{}", name(&EAPOL_TYPE, t as u64)); seq(cx, b, 0, &[(&EAPOL_VERSION, 1), (&EAPOL_TYPE, 1), (&EAPOL_LEN, 2)])?; let k = b.sub(4, l);
    match t { 0 => { cx.call(eap, k); Ok(()) } 3 => key(cx, k), _ => Ok(()) }
}
fn key<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?; seq(cx, b, 0, &[(&EAPOL_KEYDES_TYPE, 1)])?;
    if t == 1 { seq(cx, b, 1, &[(&EAPOL_KEYDES_KEY_LEN, 2), (&EAPOL_KEYDES_REPLAY_COUNTER, 8), (&EAPOL_KEYDES_KEY_IV, 16), (&EAPOL_KEYDES_KEY_INDEX, 1)])?; cx.open(); cx.flags(b, 27, 1, &[(&EAPOL_KEYDES_KEY_INDEX_TYPE, 0x80), (&EAPOL_KEYDES_KEY_INDEX_NUMBER, 0x7f)])?; cx.close(); seq(cx, b, 28, &[(&EAPOL_KEYDES_KEY_SIGNATURE, 16)])?; let k = b.be16(1)? as usize; if k > 0 && b.len() > 44 { seq(cx, b, 44, &[(&EAPOL_KEYDES_KEY, k)])?; } return Ok(()); }
    if !matches!(t, 2 | 254) { if b.len() > 1 { seq(cx, b, 1, &[(&EAPOL_KEYDES_BODY, b.len()-1)])?; } return Ok(()); }
    let i = b.be16(1)?; let ml = [16usize, 24, 32, 0].into_iter().find(|m| b.be16(77 + m).is_ok_and(|x| 79 + m + x as usize == b.len())).unwrap_or(16); let dl = b.be16(77 + ml)? as usize; let (ack, mic, sec, enc) = (i & 0x80 != 0, i & 0x100 != 0, i & 0x200 != 0, i & 0x1000 != 0);
    let (m, g) = if i & 8 != 0 { (if ack { if mic || ml == 0 && enc { 3 } else { 1 } } else if sec && (dl == 0 || t == 2 && !enc && b.bytes(13, 32)?.iter().all(|x| *x == 0)) || !sec && dl == 0 { 4 } else { 2 }, false) } else { (if ack { 1 } else { 2 }, true) };
    if g { info!(cx, "Key (Group Message {m} of 2)"); } else { info!(cx, "Key (Message {m} of 4)"); } let n = cx.gen(&WLAN_RSNA_EAPOL_KEYDES_MSGNR, Value::U(m)); let _ = n;
    seq(cx, b, 1, &[(&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO, 2)])?; cx.open(); cx.flags(b, 1, 2, &[(&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEYDES_VERSION, 0x7), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_TYPE, 0x8), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_INDEX, 0x30), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_INSTALL, 0x40), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_ACK, 0x80), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_KEY_MIC, 0x100), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_SECURE, 0x200), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_ERROR, 0x400), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_REQUEST, 0x800), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_ENCRYPTED_KEY_DATA, 0x1000), (&WLAN_RSNA_EAPOL_KEYDES_KEY_INFO_SMK_MESSAGE, 0x2000)])?; cx.close();
    seq(cx, b, 3, &[(&EAPOL_KEYDES_KEY_LEN, 2), (&EAPOL_KEYDES_REPLAY_COUNTER, 8), (&WLAN_RSNA_EAPOL_KEYDES_NONCE, 32), (&EAPOL_KEYDES_KEY_IV, 16), (&WLAN_RSNA_EAPOL_KEYDES_RSC, 8), (&WLAN_RSNA_EAPOL_KEYDES_ID, 8)])?; if ml > 0 { seq(cx, b, 77, &[(&WLAN_RSNA_EAPOL_KEYDES_MIC, ml)])?; } seq(cx, b, 77 + ml, &[(&WLAN_RSNA_EAPOL_KEYDES_DATA_LEN, 2)])?;
    if dl > 0 { seq(cx, b, 79 + ml, &[(&WLAN_RSNA_EAPOL_KEYDES_DATA, dl)])?; if !enc && !(t == 254 && g) { cx.open(); tags(cx, b.sub(79 + ml, dl))?; cx.close(); } } Ok(())
}
fn eap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, l) = (b.u8(0)?, b.be16(2)? as usize); cx.layer(&EAP, b, l); match EAP_CODE.lookup(c as u64) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown code (0x{c:02X})") } seq(cx, b, 0, &[(&EAP_CODE, 1), (&EAP_ID, 1), (&EAP_LEN, 2)])?;
    if c > 2 || l < 5 { return Ok(()); } let t = b.u8(4)?; seq(cx, b, 4, &[(&EAP_TYPE, 1)])?; info_add!(cx, ", {}", EAP_TYPE.lookup(t as u64).unwrap_or("Unknown type")); let n = l - 5; if n == 0 { return Ok(()); }
    match t {
        1 => { cx.str(&EAP_IDENTITY, b, 5, n)?; } 2 => { cx.str(&EAP_NOTIFICATION, b, 5, n)?; } 3 => for i in 0..n { cx.be(&EAP_DESIRED_TYPE, b, 5 + i, 1)?; },
        4 => { let v = b.u8(5)? as usize; seq(cx, b, 5, &[(&EAP_MD5_VALUE_SIZE, 1), (&EAP_MD5_VALUE, v)])?; if n > 1 + v { seq(cx, b, 6 + v, &[(&EAP_MD5_EXTRA_DATA, n-1-v)])?; } }
        13 | 21 | 25 | 43 | 55 => { let f = b.u8(5)?; seq(cx, b, 5, &[(&EAP_TLS_FLAGS, 1)])?; cx.open(); cx.flags(b, 5, 1, &[(&EAP_TLS_FLAGS_LEN_INCLUDED, 0x80), (&EAP_TLS_FLAGS_MORE_FRAGMENTS, 0x40), (&EAP_TLS_FLAGS_START, 0x20)])?; if t == 55 { cx.flags(b, 5, 1, &[(&EAP_TLS_FLAGS_OUTER_TLV_LEN_INCLUDED, 0x10)])?; } if t != 13 { cx.flags(b, 5, 1, &[(&EAP_TLS_FLAGS_VERSION, 0x7)])?; } cx.close(); let mut o = 6; if f & 0x80 != 0 { seq(cx, b, o, &[(&EAP_TLS_LEN, 4)])?; o += 4; } if f & 0x10 != 0 && t == 55 { seq(cx, b, o, &[(&EAP_TLS_OUTER_TLVS_LEN, 4)])?; o += 4; }
            if o < l && f & 0x40 == 0 && f & 0x20 == 0 && b.u8(o).is_ok_and(|x| (20..=24).contains(&x)) && b.u8(o + 1).is_ok_and(|x| x == 3) { let r = b.sub(o, l - o); if !cx.call_named("tls", r) { cx.data(r); cx.protocol = "EAP"; } } else if o < l { cx.data(b.sub(o, l - o)); cx.protocol = "EAP"; } }
        17 => { let v = b.u8(7)? as usize; seq(cx, b, 5, &[(&EAP_LEAP_VERSION, 1), (&EAP_LEAP_RESERVED, 1), (&EAP_LEAP_COUNT, 1)])?; if v > 0 { if c == 1 { seq(cx, b, 8, &[(&EAP_LEAP_PEER_CHALLENGE, v)])?; } else { seq(cx, b, 8, &[(&EAP_LEAP_PEER_RESPONSE, v)])?; } } if n > 3 + v { cx.str(&EAP_LEAP_NAME, b, 8 + v, n - 3 - v)?; } }
        18 | 23 | 50 => { let sim = t == 18; if sim { seq(cx, b, 5, &[(&EAP_SIM_SUBTYPE, 1), (&EAP_SIM_RESERVED, 2)])?; } else { seq(cx, b, 5, &[(&EAP_AKA_SUBTYPE, 1), (&EAP_AKA_RESERVED, 2)])?; } let mut o = 8; while o + 2 <= l { let k = b.u8(o + 1)? as usize * 4; if k == 0 { break; } b.bytes(o, k)?; if sim { cx.add(&EAP_SIM_SUBTYPE_ATTRIBUTE, b, o, k, Value::None); cx.open(); seq(cx, b, o, &[(&EAP_SIM_SUBTYPE_TYPE, 1), (&EAP_SIM_SUBTYPE_LEN, 1), (&EAP_SIM_SUBTYPE_VALUE, k-2)])?; } else { cx.add(&EAP_AKA_SUBTYPE_ATTRIBUTE, b, o, k, Value::None); cx.open(); seq(cx, b, o, &[(&EAP_AKA_SUBTYPE_TYPE, 1), (&EAP_AKA_SUBTYPE_LEN, 1), (&EAP_AKA_SUBTYPE_VALUE, k-2)])?; } cx.close(); o += k; } }
        254 if n >= 7 => { seq(cx, b, 5, &[(&EAP_EXT_VENDOR_ID, 3), (&EAP_EXT_VENDOR_TYPE, 4)])?; if n > 7 { seq(cx, b, 12, &[(&EAP_DATA, n-7)])?; } }
        _ => { seq(cx, b, 5, &[(&EAP_DATA, n)])?; }
    }
    Ok(())
}
