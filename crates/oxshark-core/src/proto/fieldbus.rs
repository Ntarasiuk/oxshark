//! Plant and substation networks: GOOSE, IEC 61850 sampled values, PROFINET RT / DCP, EtherCAT, KNXnet/IP with cEMI.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    PN_RT_DS_IGNORE = hex("pn_rt.ds_ignore", "Ignore (1:Ignore/0:Evaluate)", 2);
    PN_RT_DS_RESERVED_2 = hex("pn_rt.ds_Reserved_2", "Reserved_2 (should be zero)", 2);
    PN_RT_DS_OK = hex("pn_rt.ds_ok", "StationProblemIndicator (1:Ok/0:Problem)", 2);
    PN_RT_DS_OPERATE = hex("pn_rt.ds_operate", "ProviderState (1:Run/0:Stop)", 2);
    PN_RT_DS_RES3 = hex("pn_rt.ds_res3", "Reserved_3 (should be zero)", 2);
    PN_RT_DS_VALID = hex("pn_rt.ds_valid", "DataValid (1:Valid/0:Invalid)", 2);
    PN_RT_DS_REDUNDANCY = boolean("pn_rt.ds_redundancy", "Redundancy");
    PN_RT_DS_PRIMARY = hex("pn_rt.ds_primary", "State (1:Primary/0:Backup)", 2);
    PN_DCP_SERVICE_TYPE_SELECTION = uint("pn_dcp.service_type.selection", "Selection").vals(&[(0, "Request"), (1, "Response")]);
    PN_DCP_SERVICE_TYPE_RESERVED = uint("pn_dcp.service_type.reserved", "Reserved");
    PN_DCP_SERVICE_TYPE_RESPONSE = uint("pn_dcp.service_type.response", "Response").vals(&[(0, "Success"), (1, "Request not supported")]);
    PN_DCP_SERVICE_TYPE_RESERVED_1 = uint("pn_dcp.service_type.reserved_1", "Reserved");
    PN_DCP_SERVICE_TYPE_RESERVED_2 = uint("pn_dcp.service_type.reserved_2", "Reserved");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT0 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit0", "IP Stack").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT1 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit1", "CLRPC Interface").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT2 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit2", "RSI AR Interface").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT3 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit3", "RSI AR Read Implicit Interface").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT4 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit4", "RSI CIM Interface").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT5 = boolean("pn_dcp.suboption_device_rsi_properties_value.bit5", "RSI CIM Read Implicit Interface").flag("Available", "Not available");
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_OTHERBITS = hex("pn_dcp.suboption_device_rsi_properties_value.otherbits", "RsiPropertiesValue.Bit6-15", 4);
    PN_DCP_VENDOR_ID_HIGH = hex("pn_dcp.vendor_id_high", "VendorIDHigh", 4);
    PN_DCP_VENDOR_ID_LOW = hex("pn_dcp.vendor_id_low", "VendorIDLow", 4);
    PN_DCP_DEVICE_ID_HIGH = hex("pn_dcp.device_id_high", "DeviceIDHigh", 4);
    PN_DCP_DEVICE_ID_LOW = hex("pn_dcp.device_id_low", "DeviceIDLow", 4);
    ECATF_LENGTH = hex("ecatf.length", "Length", 4);
    ECATF_RESERVED = hex("ecatf.reserved", "Reserved", 4).vals(&[(0, "Valid"), (1, "Invalid (must be zero for conformance with ETG.1000.4 clause 5.3.3)")]);
    ECATF_TYPE = hex("ecatf.type", "Type", 4).vals(&[(1, "EtherCAT command"), (4, "Network variables"), (5, "Mailbox via IP")]);
    ECAT_SUBFRAME_LENGTH = uint("ecat.subframe.length", "Length");
    ECAT_SUBFRAME_RESERVED = uint("ecat.subframe.reserved", "Reserved").vals(&[(0, "Valid")]);
    ECAT_SUBFRAME_CIRCULATING = boolean("ecat.subframe.circulating", "Round trip").flag("Frame has circulated once", "Frame is not circulating");
    ECAT_SUBFRAME_MORE = boolean("ecat.subframe.more", "Last indicator").flag("More EtherCAT datagrams will follow", "Last EtherCAT datagram");
    ECAT_REG_ALSTATUS_STATUS = hex("ecat.reg.alstatus.status", "Al Status", 4).vals(&[(1, "INIT"), (2, "PREOP"), (3, "BOOTSTRAP"), (4, "SAFEOP"), (8, "OP")]);
    ECAT_REG_ALSTATUS_ERR = boolean("ecat.reg.alstatus.err", "Error").flag("True", "False");
    ECAT_REG_ALSTATUS_ID = boolean("ecat.reg.alstatus.id", "Id").flag("True", "False");
    KNXIP_MEDIUM_IP = uint("knxip.medium.ip", "IP");
    KNXIP_MEDIUM_RF = uint("knxip.medium.rf", "RF");
    KNXIP_MEDIUM_PL132 = uint("knxip.medium.pl132", "PL132");
    KNXIP_MEDIUM_PL110 = uint("knxip.medium.pl110", "PL110");
    KNXIP_MEDIUM_TP1 = uint("knxip.medium.tp1", "TP1");
    KNXIP_MEDIUM_TP0 = uint("knxip.medium.tp0", "TP0");
    KNXIP_PROGMODE = uint("knxip.progmode", "Programming Mode");
    KNXIP_PROJECT_NR = uint("knxip.project.nr", "Project Number");
    KNXIP_PROJECT_INSTALLATION = uint("knxip.project.installation", "Installation Number");
    KNXIP_IPCAPS_AUTO = boolean("knxip.ipcaps.auto", "AutoIP");
    KNXIP_IPCAPS_DHCP = boolean("knxip.ipcaps.dhcp", "DHCP");
    KNXIP_IPCAPS_BOOTP = boolean("knxip.ipcaps.bootp", "BootP");
    KNXIP_IPASSIGN_AUTO = boolean("knxip.ipassign.auto", "AutoIP");
    KNXIP_IPASSIGN_DHCP = boolean("knxip.ipassign.dhcp", "DHCP");
    KNXIP_IPASSIGN_BOOTP = boolean("knxip.ipassign.bootp", "BootP");
    KNXIP_IPASSIGN_MANUAL = boolean("knxip.ipassign.manual", "Manual");
    KNXIP_TUNNEL_USABLE = uint("knxip.tunnel.usable", "Usable");
    KNXIP_TUNNEL_AUTHORIZED = uint("knxip.tunnel.authorized", "Authorized");
    KNXIP_TUNNEL_FREE = uint("knxip.tunnel.free", "Free");
    KNXIP_SRP_MANDATORY = uint("knxip.srp.mandatory", "Mandatory");
    KNXIP_SRP_TYPE = hex("knxip.srp.type", "SRP Type", 2).vals(&[(1, "ProgMode"), (2, "MacAddr"), (3, "Service"), (4, "Dibs")]);
    CEMI_N = uint("cemi.n", "Count");
    CEMI_X = uint("cemi.x", "Index");
    CEMI_FT = uint("cemi.ft", "Frame Type").vals(&[(0, "Extended"), (1, "Standard")]);
    CEMI_REP = boolean("cemi.rep", "Repeat On Error").flag("No", "Yes");
    CEMI_BT = uint("cemi.bt", "Broadcast Type").vals(&[(0, "System"), (1, "Domain")]);
    CEMI_PRIO = uint("cemi.prio", "Priority").vals(&[(0, "System"), (1, "Normal"), (2, "Urgent"), (3, "Low")]);
    CEMI_ACK = boolean("cemi.ack", "Ack Wanted").flag("No", "Yes");
    CEMI_CE = boolean("cemi.ce", "Confirmation Error").flag("No", "Yes");
    CEMI_AT = uint("cemi.at", "Address Type").vals(&[(0, "Individual"), (1, "Group")]);
    CEMI_HC = uint("cemi.hc", "Hop Count");
    CEMI_EFF = hex("cemi.eff", "Extended Frame Format", 2);
    CEMI_TPT = uint("cemi.tpt", "Packet Type").vals(&[(0, "Data"), (1, "Control")]);
    CEMI_ST = uint("cemi.st", "Sequence Type").vals(&[(0, "Unnumbered"), (1, "Numbered")]);
    CEMI_NUM = uint("cemi.num", "Sequence Number");
    CEMI_TC = hex("cemi.tc", "Service", 2).vals(&[(0, "Connect"), (1, "Disconnect"), (2, "Ack"), (3, "Nak")]);
    CEMI_AC = hex("cemi.ac", "Service", 4).vals(&[(0, "GroupValueRead"), (1, "GroupValueResponse"), (2, "GroupValueWrite"), (3, "IndividualAddressWrite"), (4, "IndividualAddressRead"), (5, "IndividualAddressResponse"), (6, "AdcRead"), (7, "AdcResponse"), (8, "MemoryRead"), (9, "MemoryResponse"), (10, "MemoryWrite"), (11, "UserMessage"), (12, "DeviceDescriptorRead"), (13, "DeviceDescriptorResponse"), (14, "Restart"), (15, "Escape")]);
    CEMI_AD = hex("cemi.ad", "Data", 2);
    PN_RT_CYCLE_COUNTER = uint("pn_rt.cycle_counter", "CycleCounter");
    PN_RT_DS = hex("pn_rt.ds", "DataStatus", 2);
    PN_RT_TRANSFER_STATUS = uint("pn_rt.transfer_status", "TransferStatus");
    PN_DCP_SERVICE_ID = uint("pn_dcp.service_id", "ServiceID").vals(&[(3, "Get"), (4, "Set"), (5, "Identify"), (6, "Hello")]);
    PN_DCP_SERVICE_TYPE = uint("pn_dcp.service_type", "ServiceType");
    PN_DCP_XID = hex("pn_dcp.xid", "Xid", 8);
    PN_DCP_RESPONSE_DELAY = uint("pn_dcp.response_delay", "ResponseDelay");
    PN_DCP_RESERVED16 = uint("pn_dcp.reserved16", "Reserved");
    PN_DCP_DATA_LENGTH = uint("pn_dcp.data_length", "DCPDataLength");
    PN_DCP_OPTION = uint("pn_dcp.option", "Option").vals(&[(1, "IP"), (2, "Device properties"), (3, "DHCP"), (4, "Reserved"), (5, "Control"), (6, "Device Initiative"), (7, "NME Domain"), (128, "Manufacturer specific"), (255, "All Selector")]);
    PN_DCP_BLOCK_LENGTH = uint("pn_dcp.block_length", "DCPBlockLength");
    PN_DCP_SUBOPTION_IP_BLOCK_INFO = uint("pn_dcp.suboption_ip_block_info", "BlockInfo").vals(&[(0, "IP not set"), (1, "IP set"), (2, "IP set by DHCP"), (0x80, "IP not set (address conflict detected)"), (0x81, "IP set (address conflict detected)"), (0x82, "IP set by DHCP (address conflict detected)")]);
    PN_DCP_BLOCK_INFO = uint("pn_dcp.block_info", "BlockInfo");
    PN_DCP_BLOCK_QUALIFIER_RESET = uint("pn_dcp.block_qualifier_reset", "BlockQualifier: ResettoFactory");
    PN_DCP_BLOCK_QUALIFIER = uint("pn_dcp.block_qualifier", "BlockQualifier").vals(&[(0, "Use the value temporary"), (1, "Save the value permanent")]);
    PN_DCP_SUBOPTION_IP_IP = ipv4("pn_dcp.suboption_ip_ip", "IPaddress");
    PN_DCP_SUBOPTION_IP_SUBNETMASK = ipv4("pn_dcp.suboption_ip_subnetmask", "Subnetmask");
    PN_DCP_SUBOPTION_IP_STANDARD_GATEWAY = ipv4("pn_dcp.suboption_ip_standard_gateway", "StandardGateway");
    PN_DCP_SUBOPTION_VENDOR_ID = hex("pn_dcp.suboption_vendor_id", "VendorID", 4);
    PN_DCP_SUBOPTION_DEVICE_ID = hex("pn_dcp.suboption_device_id", "DeviceID", 4);
    PN_DCP_SUBOPTION_DEVICE_OEM_VEN_ID = hex("pn_dcp.suboption_device_oem_ven_id", "OEMVendorID", 4);
    PN_DCP_SUBOPTION_DEVICE_OEM_DEV_ID = hex("pn_dcp.suboption_device_oem_dev_id", "OEMDeviceID", 4);
    PN_DCP_SUBOPTION_DEVICE_ROLE = hex("pn_dcp.suboption_device_role", "DeviceRoleDetails", 2);
    PN_DCP_RESERVED8 = uint("pn_dcp.reserved8", "Reserved");
    PN_DCP_SUBOPTION_DEVICE_INSTANCE = hex("pn_dcp.suboption_device_instance", "DeviceInstanceHigh", 2);
    PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE = hex("pn_dcp.suboption_device_rsi_properties_value", "RsiPropertiesValue", 4);
    PN_DCP_SUBOPTION_DHCP_OPTION_CODE = uint("pn_dcp.suboption_dhcp_option_code", "Option-Code").vals(&[(12, "Host name"), (43, "Vendor specific"), (54, "Server identifier"), (55, "Parameter request list"), (60, "Class identifier"), (61, "DHCP client identifier"), (81, "FQDN, Fully Qualified Domain Name"), (97, "UUID/GUID-based Client Identifier"), (255, "Control DHCP for address resolution")]);
    PN_DCP_SUBOPTION_DHCP_PARAMETER_LENGTH = hex("pn_dcp.suboption_dhcp_parameter_length", "DHCP Parameter Length", 2);
    PN_DCP_SUBOPTION_DHCP_PARAMETER_DATA = hex("pn_dcp.suboption_dhcp_parameter_data", "DHCP Parameter Data", 2);
    PN_DCP_SUBOPTION_CONTROL_SIGNAL_VALUE = hex("pn_dcp.suboption_control_signal_value", "SignalValue", 4).vals(&[(0x100, "Flash Once")]);
    PN_DCP_BLOCK_ERROR = uint("pn_dcp.block_error", "BlockError").vals(&[(0, "Ok"), (1, "Option unsupp."), (2, "Suboption unsupp. or no DataSet avail."), (3, "Suboption not set"), (4, "Resource Error"), (5, "SET not possible by local reasons"), (6, "In operation, SET not possible")]);
    PN_DCP_DEVICEINITIATIVE_VALUE = uint("pn_dcp.deviceinitiative_value", "DeviceInitiativeValue").vals(&[(0, "Device does not issue a DCP-Hello-ReqPDU after power on"), (1, "Device does issue a DCP-Hello-ReqPDU after power on")]);
    PN_DCP_SUBOPTION_NME_PRIO = uint("pn_dcp.suboption_nme_prio", "NMEPrio");
    PN_DCP_INSTANCE_ID_HIGH = hex("pn_dcp.instance_id_high", "InstanceHigh", 2);
    PN_DCP_INSTANCE_ID_LOW = hex("pn_dcp.instance_id_low", "InstanceLow", 2);
    ECAT_CMD = hex("ecat.cmd", "Command", 2).vals(&[(0, "No operation"), (1, "Auto Increment Physical Read"), (2, "Auto Increment Physical Write"), (3, "Auto Increment Physical ReadWrite"), (4, "Configured address Physical Read"), (5, "Configured address Physical Write"), (6, "Configured address Physical ReadWrite"), (7, "Broadcast Read"), (8, "Broadcast Write"), (9, "Broadcast ReadWrite"), (10, "Logical Read"), (11, "Logical Write"), (12, "Logical ReadWrite"), (13, "Auto Increment Physical Read Multiple Write"), (14, "Configured Address Physical Read Multiple Write")]);
    ECAT_IDX = hex("ecat.idx", "Index", 2);
    ECAT_LAD = hex("ecat.lad", "Log Addr", 8);
    ECAT_ADP = hex("ecat.adp", "Slave Addr", 4);
    ECAT_ADO = hex("ecat.ado", "Offset Addr", 4);
    ECAT_INT = hex("ecat.int", "Interrupt", 4);
    ECAT_REG_ALSTATUS = hex("ecat.reg.alstatus", "AL Status (0x130)", 4);
    ECAT_DATA = bytes("ecat.data", "Data");
    ECAT_CNT = uint("ecat.cnt", "Working Cnt");
    ECAT_SUBFRAME_PAD_BYTES = bytes("ecat.subframe.pad_bytes", "Pad bytes");
    KNXIP_STRUCT_LENGTH = uint("knxip.struct.length", "Structure Length");
    KNXIP_HOSTPROTOCOL = hex("knxip.hostprotocol", "Host Protocol", 2).vals(&[(1, "IPv4 UDP"), (2, "IPv4 TCP")]);
    KNXIP_IPADDR = ipv4("knxip.ipaddr", "IP Address");
    KNXIP_PORT = uint("knxip.port", "Port Number");
    KNXIP_KNXADDR = hex("knxip.knxaddr", "KNX Individual Address", 4);
    KNXIP_DIBTYPE = hex("knxip.dibtype", "Description Type", 2).vals(&[(1, "Device Information"), (2, "Supported Service Families"), (3, "IP Configuration"), (4, "Current Configuration"), (5, "KNX Addresses"), (6, "Secured Service Families"), (7, "Tunneling Information"), (8, "Extended Device Information"), (0xfe, "Manufacturer Data")]);
    KNXIP_MEDIUM = hex("knxip.medium", "KNX Medium", 2).vals(&[(1, "TP0"), (2, "TP1"), (4, "PL110"), (8, "PL132"), (0x10, "RF"), (0x20, "IP")]);
    KNXIP_DEVICE_STATUS = hex("knxip.device.status", "Device Status", 2);
    KNXIP_PROJECT = hex("knxip.project", "Project Installation Identifier", 4);
    KNXIP_SERNR = hex("knxip.sernr", "KNX Serial Number", 16);
    KNXIP_MCADDR = ipv4("knxip.mcaddr", "Multicast Address");
    KNXIP_MACADDR = mac("knxip.macaddr", "MAC Address");
    KNXIP_SERVICE_FAMILY = hex("knxip.service.family", "Service Family", 2).vals(&[(2, "Core"), (3, "Device Management"), (4, "Tunneling"), (5, "Routing"), (6, "Remote Logging"), (7, "Remote Diag And Config"), (8, "Object Server"), (9, "Security")]);
    KNXIP_SERVICE_VERSION = hex("knxip.service.version", "Service Version", 2);
    KNXIP_SECURITY_VERSION = hex("knxip.security.version", "Security Version", 2);
    KNXIP_SUBNET = ipv4("knxip.subnet", "Subnet Mask");
    KNXIP_GATEWAY = ipv4("knxip.gateway", "Default Gateway");
    KNXIP_IPCAPS = hex("knxip.ipcaps", "IP Capabilities", 2);
    KNXIP_DHCP = ipv4("knxip.dhcp", "DHCP Server");
    KNXIP_IPASSIGN = hex("knxip.ipassign", "IP Assignment", 2);
    KNXIP_RESERVED = hex("knxip.reserved", "Reserved", 2);
    KNXIP_MAXAPDULENGTH = uint("knxip.maxapdulength", "Max APDU Length");
    KNXIP_MEDIUM_STATUS = hex("knxip.medium.status", "Medium Status", 2);
    KNXIP_MASK_VERSION = hex("knxip.mask.version", "Mask Version", 4);
    KNXIP_MANUFACTURER = hex("knxip.manufacturer", "KNX Manufacturer Code", 4);
    KNXIP_DATA = bytes("knxip.data", "Data");
    KNXIP_SELECTOR = hex("knxip.selector", "Selector", 2).vals(&[(1, "ProgMode"), (2, "MAC")]);
    KNXIP_CHANNEL = hex("knxip.channel", "Channel", 2);
    KNXIP_SEQCTR = uint("knxip.seqctr", "Sequence Counter");
    KNXIP_STATUS = hex("knxip.status", "Status", 2).vals(&[(0, "OK"), (1, "E_HOST_PROTOCOL_TYPE"), (2, "E_VERSION_NOT_SUPPORTED"), (4, "E_SEQUENCE_NUMBER"), (0x21, "E_CONNECTION_ID"), (0x22, "E_CONNECTION_TYPE"), (0x23, "E_CONNECTION_OPTION"), (0x24, "E_NO_MORE_CONNECTIONS"), (0x25, "E_NO_MORE_UNIQUE_CONNECTIONS"), (0x26, "E_DATA_CONNECTION"), (0x27, "E_KNX_CONNECTION"), (0x29, "E_TUNNELING_LAYER")]);
    KNXIP_HEADERLENGTH = uint("knxip.headerlength", "Header Length");
    KNXIP_VERSION = hex("knxip.version", "Protocol Version", 2);
    KNXIP_SERVICE = hex("knxip.service", "Service Identifier", 4).vals(&[(0x201, "Search Request"), (0x202, "Search Response"), (0x203, "Description Request"), (0x204, "Description Response"), (0x205, "Connect Request"), (0x206, "Connect Response"), (0x207, "Connection State Request"), (0x208, "Connection State Response"), (0x209, "Disconnect Request"), (0x20a, "Disconnect Response"), (0x20b, "Search Request Extended"), (0x20c, "Search Response Extended"), (0x310, "Configuration Request"), (0x311, "Configuration Acknowledgement"), (0x420, "Tunneling Request"), (0x421, "Tunneling Acknowledgement"), (0x422, "Tunneling Feature Get"), (0x423, "Tunneling Feature Response"), (0x424, "Tunneling Feature Set"), (0x425, "Tunneling Feature Info"), (0x530, "Routing Indication"), (0x531, "Routing Loss"), (0x532, "Routing Busy"), (0x533, "Routing System Broadcast"), (0x740, "Remote Diagnostic Request"), (0x741, "Remote Diagnostic Response"), (0x742, "Remote Configuration Request"), (0x743, "Remote Reset Request"), (0x950, "Secure Wrapper"), (0x951, "Session Request"), (0x952, "Session Response"), (0x953, "Session Authenticate"), (0x954, "Session Status"), (0x955, "Timer Notify")]);
    KNXIP_TOTALLENGTH = uint("knxip.totallength", "Total Length");
    KNXIP_CONN_TYPE = hex("knxip.conn.type", "Connection Type", 2).vals(&[(3, "Device Management Connection"), (4, "Tunneling Connection"), (6, "Remote Logging Connection"), (7, "Remote Configuration Connection"), (8, "Object Server Connection")]);
    KNXIP_TUNNEL_LAYER = hex("knxip.tunnel.layer", "KNX Layer", 2).vals(&[(2, "LinkLayer"), (4, "Raw"), (0x80, "Busmonitor")]);
    KNXIP_TUNNEL_FEATURE = hex("knxip.tunnel.feature", "Tunneling Feature Identifier", 2).vals(&[(1, "SupportedEmiType"), (2, "MaskVersion"), (3, "BusStatus"), (4, "Manufacturer"), (5, "ActiveEmiType"), (6, "IndividualAddress"), (7, "MaxApduLength"), (8, "InfoServiceEnable")]);
    KNXIP_LOSS = uint("knxip.loss", "Lost Messages");
    KNXIP_BUSY_TIME = uint("knxip.busy.time", "Wait Time").units("ms");
    KNXIP_BUSY_CONTROL = hex("knxip.busy.control", "Control", 4);
    KNXIP_RESET_COMMAND = hex("knxip.reset.command", "Command", 2).vals(&[(1, "Restart"), (2, "Master Reset")]);
    KNXIP_SESSION = hex("knxip.session", "Session", 4);
    KNXIP_TAG = hex("knxip.tag", "Tag", 4);
    KNXIP_USER = uint("knxip.user", "User");
    KNXIP_SESSION_STATUS = hex("knxip.session.status", "Status", 2).vals(&[(0, "STATUS_AUTHENTICATION_SUCCESS"), (1, "STATUS_AUTHENTICATION_FAILED"), (2, "STATUS_UNAUTHENTICATED"), (3, "STATUS_TIMEOUT"), (4, "STATUS_KEEPALIVE"), (5, "STATUS_CLOSE")]);
    CEMI_MC = hex("cemi.mc", "Message Code", 2).vals(&[(0x10, "L_Raw.req"), (0x11, "L_Data.req"), (0x13, "L_Poll_Data.req"), (0x25, "L_Poll_Data.con"), (0x29, "L_Data.ind"), (0x2b, "L_Busmon.ind"), (0x2d, "L_Raw.ind"), (0x2e, "L_Data.con"), (0x2f, "L_Raw.con"), (0x41, "T_Data_Connected.req"), (0x4a, "T_Data_Individual.req"), (0x89, "T_Data_Connected.ind"), (0x94, "T_Data_Individual.ind"), (0xf0, "M_Reset.ind"), (0xf1, "M_Reset.req"), (0xf5, "M_PropWrite.con"), (0xf6, "M_PropWrite.req"), (0xf7, "M_PropInfo.ind"), (0xf8, "M_FuncPropCommand.req"), (0xf9, "M_FuncPropStateRead.req"), (0xfa, "M_FuncPropCommand.con"), (0xfb, "M_PropRead.con"), (0xfc, "M_PropRead.req")]);
    CEMI_OT = uint("cemi.ot", "Object Type");
    CEMI_OI = uint("cemi.oi", "Object Instance");
    CEMI_PID = uint("cemi.pid", "Property ID");
    CEMI_DATA = bytes("cemi.data", "Data");
    CEMI_AI_N = uint("cemi.ai.n", "Additional Information Length");
    CEMI_SA = hex("cemi.sa", "Source", 4);
    CEMI_DA = hex("cemi.da", "Destination", 4);
    CEMI_LEN = uint("cemi.len", "Length");
    ECAT_SUB1_CMD = hex("ecat.sub1.cmd", "Command", 2);
    ECAT_SUB1_IDX = hex("ecat.sub1.idx", "Index", 2);
    ECAT_SUB1_ADP = hex("ecat.sub1.adp", "Slave Addr", 4);
    ECAT_SUB1_ADO = hex("ecat.sub1.ado", "Offset Addr", 4);
    ECAT_SUB1_LAD = hex("ecat.sub1.lad", "Log Addr", 8);
    ECAT_SUB1_DATA = bytes("ecat.sub1.data", "Data");
    ECAT_SUB1_CNT = uint("ecat.sub1.cnt", "Working Cnt");
    ECAT_SUB2_CMD = hex("ecat.sub2.cmd", "Command", 2);
    ECAT_SUB2_IDX = hex("ecat.sub2.idx", "Index", 2);
    ECAT_SUB2_ADP = hex("ecat.sub2.adp", "Slave Addr", 4);
    ECAT_SUB2_ADO = hex("ecat.sub2.ado", "Offset Addr", 4);
    ECAT_SUB2_LAD = hex("ecat.sub2.lad", "Log Addr", 8);
    ECAT_SUB2_DATA = bytes("ecat.sub2.data", "Data");
    ECAT_SUB2_CNT = uint("ecat.sub2.cnt", "Working Cnt");
    ECAT_SUB3_CMD = hex("ecat.sub3.cmd", "Command", 2);
    ECAT_SUB3_IDX = hex("ecat.sub3.idx", "Index", 2);
    ECAT_SUB3_ADP = hex("ecat.sub3.adp", "Slave Addr", 4);
    ECAT_SUB3_ADO = hex("ecat.sub3.ado", "Offset Addr", 4);
    ECAT_SUB3_LAD = hex("ecat.sub3.lad", "Log Addr", 8);
    ECAT_SUB3_DATA = bytes("ecat.sub3.data", "Data");
    ECAT_SUB3_CNT = uint("ecat.sub3.cnt", "Working Cnt");
    ECAT_SUB4_CMD = hex("ecat.sub4.cmd", "Command", 2);
    ECAT_SUB4_IDX = hex("ecat.sub4.idx", "Index", 2);
    ECAT_SUB4_ADP = hex("ecat.sub4.adp", "Slave Addr", 4);
    ECAT_SUB4_ADO = hex("ecat.sub4.ado", "Offset Addr", 4);
    ECAT_SUB4_LAD = hex("ecat.sub4.lad", "Log Addr", 8);
    ECAT_SUB4_DATA = bytes("ecat.sub4.data", "Data");
    ECAT_SUB4_CNT = uint("ecat.sub4.cnt", "Working Cnt");
    ECAT_SUB5_CMD = hex("ecat.sub5.cmd", "Command", 2);
    ECAT_SUB5_IDX = hex("ecat.sub5.idx", "Index", 2);
    ECAT_SUB5_ADP = hex("ecat.sub5.adp", "Slave Addr", 4);
    ECAT_SUB5_ADO = hex("ecat.sub5.ado", "Offset Addr", 4);
    ECAT_SUB5_LAD = hex("ecat.sub5.lad", "Log Addr", 8);
    ECAT_SUB5_DATA = bytes("ecat.sub5.data", "Data");
    ECAT_SUB5_CNT = uint("ecat.sub5.cnt", "Working Cnt");
    ECAT_SUB6_CMD = hex("ecat.sub6.cmd", "Command", 2);
    ECAT_SUB6_IDX = hex("ecat.sub6.idx", "Index", 2);
    ECAT_SUB6_ADP = hex("ecat.sub6.adp", "Slave Addr", 4);
    ECAT_SUB6_ADO = hex("ecat.sub6.ado", "Offset Addr", 4);
    ECAT_SUB6_LAD = hex("ecat.sub6.lad", "Log Addr", 8);
    ECAT_SUB6_DATA = bytes("ecat.sub6.data", "Data");
    ECAT_SUB6_CNT = uint("ecat.sub6.cnt", "Working Cnt");
    ECAT_SUB7_CMD = hex("ecat.sub7.cmd", "Command", 2);
    ECAT_SUB7_IDX = hex("ecat.sub7.idx", "Index", 2);
    ECAT_SUB7_ADP = hex("ecat.sub7.adp", "Slave Addr", 4);
    ECAT_SUB7_ADO = hex("ecat.sub7.ado", "Offset Addr", 4);
    ECAT_SUB7_LAD = hex("ecat.sub7.lad", "Log Addr", 8);
    ECAT_SUB7_DATA = bytes("ecat.sub7.data", "Data");
    ECAT_SUB7_CNT = uint("ecat.sub7.cnt", "Working Cnt");
    ECAT_SUB8_CMD = hex("ecat.sub8.cmd", "Command", 2);
    ECAT_SUB8_IDX = hex("ecat.sub8.idx", "Index", 2);
    ECAT_SUB8_ADP = hex("ecat.sub8.adp", "Slave Addr", 4);
    ECAT_SUB8_ADO = hex("ecat.sub8.ado", "Offset Addr", 4);
    ECAT_SUB8_LAD = hex("ecat.sub8.lad", "Log Addr", 8);
    ECAT_SUB8_DATA = bytes("ecat.sub8.data", "Data");
    ECAT_SUB8_CNT = uint("ecat.sub8.cnt", "Working Cnt");
    ECAT_SUB9_CMD = hex("ecat.sub9.cmd", "Command", 2);
    ECAT_SUB9_IDX = hex("ecat.sub9.idx", "Index", 2);
    ECAT_SUB9_ADP = hex("ecat.sub9.adp", "Slave Addr", 4);
    ECAT_SUB9_ADO = hex("ecat.sub9.ado", "Offset Addr", 4);
    ECAT_SUB9_LAD = hex("ecat.sub9.lad", "Log Addr", 8);
    ECAT_SUB9_DATA = bytes("ecat.sub9.data", "Data");
    ECAT_SUB9_CNT = uint("ecat.sub9.cnt", "Working Cnt");
    ECAT_SUB10_CMD = hex("ecat.sub10.cmd", "Command", 2);
    ECAT_SUB10_IDX = hex("ecat.sub10.idx", "Index", 2);
    ECAT_SUB10_ADP = hex("ecat.sub10.adp", "Slave Addr", 4);
    ECAT_SUB10_ADO = hex("ecat.sub10.ado", "Offset Addr", 4);
    ECAT_SUB10_LAD = hex("ecat.sub10.lad", "Log Addr", 8);
    ECAT_SUB10_DATA = bytes("ecat.sub10.data", "Data");
    ECAT_SUB10_CNT = uint("ecat.sub10.cnt", "Working Cnt");
    GOOSE = proto("goose", "GOOSE", "GOOSE");
    SV = proto("sv", "IEC61850 Sampled Values", "IEC61850 Sampled Values");
    PN_RT = proto("pn_rt", "PROFINET Real-Time Protocol", "PN-RT");
    PN_DCP = proto("pn_dcp", "PROFINET DCP", "PN-DCP");
    ECATF = proto("ecatf", "EtherCAT frame header", "ETHERCAT");
    ECAT = proto("ecat", "EtherCAT datagram(s)", "ECAT");
    KIP = proto("kip", "KNX/IP", "KNXnet/IP");
    CEMI = proto("cemi", "Common External Message Interface", "cEMI");
    GOOSE_APPID = uint("goose.appid", "APPID").disp(Disp::HexDec(4));
    GOOSE_LENGTH = uint("goose.length", "Length");
    GOOSE_RESERVE1 = uint("goose.reserve1", "Reserved 1").disp(Disp::HexDec(4));
    GOOSE_RESERVE1_S_BIT = boolean("goose.reserve1.s_bit", "Simulated").flag("True", "False");
    GOOSE_RESERVE2 = uint("goose.reserve2", "Reserved 2").disp(Disp::HexDec(4));
    GOOSE_GOOSEPDU_ELEMENT = none("goose.goosePdu_element", "goosePdu");
    GOOSE_GOCBREF = string("goose.gocbRef", "gocbRef");
    GOOSE_TIMEALLOWEDTOLIVE = int("goose.timeAllowedtoLive", "timeAllowedtoLive");
    GOOSE_DATSET = string("goose.datSet", "datSet");
    GOOSE_GOID = string("goose.goID", "goID");
    GOOSE_T = string("goose.t", "t");
    GOOSE_STNUM = uint("goose.stNum", "stNum");
    GOOSE_SQNUM = uint("goose.sqNum", "sqNum");
    GOOSE_SIMULATION = boolean("goose.simulation", "simulation").flag("True", "False");
    GOOSE_CONFREV = int("goose.confRev", "confRev");
    GOOSE_NDSCOM = boolean("goose.ndsCom", "ndsCom").flag("True", "False");
    GOOSE_NUMDATSETENTRIES = int("goose.numDatSetEntries", "numDatSetEntries");
    GOOSE_ALLDATA = uint("goose.allData", "allData");
    GOOSE_DATA = uint("goose.Data", "Data").vals(&[(1, "array"), (2, "structure"), (3, "boolean"), (4, "bit-string"), (5, "integer"), (6, "unsigned"), (7, "floating-point"), (8, "real"), (9, "octet-string"), (10, "visible-string"), (12, "binary-time"), (13, "bcd"), (14, "booleanArray"), (15, "objId"), (16, "mMSString"), (17, "utc-time")]);
    GOOSE_ARRAY = uint("goose.array", "array");
    GOOSE_STRUCTURE = uint("goose.structure", "structure");
    GOOSE_BOOLEAN = boolean("goose.boolean", "boolean").flag("True", "False");
    GOOSE_BIT_STRING = bytes("goose.bit_string", "bit-string");
    GOOSE_INTEGER = int("goose.integer", "integer");
    GOOSE_UNSIGNED = int("goose.unsigned", "unsigned");
    GOOSE_FLOATING_POINT = bytes("goose.floating_point", "floating-point");
    GOOSE_REAL = float("goose.real", "real");
    GOOSE_OCTET_STRING = bytes("goose.octet_string", "octet-string");
    GOOSE_VISIBLE_STRING = string("goose.visible_string", "visible-string");
    GOOSE_BINARY_TIME = bytes("goose.binary_time", "binary-time");
    GOOSE_BCD = int("goose.bcd", "bcd");
    GOOSE_BOOLEANARRAY = bytes("goose.booleanArray", "booleanArray");
    GOOSE_OBJID = string("goose.objId", "objId");
    GOOSE_MMSSTRING = string("goose.mMSString", "mMSString");
    GOOSE_UTC_TIME = string("goose.utc_time", "utc-time");
    SV_APPID = hex("sv.appid", "APPID", 4);
    SV_LENGTH = uint("sv.length", "Length");
    SV_RESERVE1 = uint("sv.reserve1", "Reserved 1").disp(Disp::HexDec(4));
    SV_RESERVE1_S_BIT = boolean("sv.reserve1.s_bit", "Simulated").flag("True", "False");
    SV_RESERVE2 = uint("sv.reserve2", "Reserved 2").disp(Disp::HexDec(4));
    SV_SAVPDU_ELEMENT = none("sv.savPdu_element", "savPdu");
    SV_NOASDU = uint("sv.noASDU", "noASDU");
    SV_SEQASDU = uint("sv.seqASDU", "seqASDU");
    SV_ASDU_ELEMENT = none("sv.ASDU_element", "ASDU");
    SV_SVID = string("sv.svID", "svID");
    SV_DATSET = string("sv.datSet", "datSet");
    SV_SMPCNT = uint("sv.smpCnt", "smpCnt");
    SV_CONFREV = uint("sv.confRev", "confRev");
    SV_REFRTM = string("sv.refrTm", "refrTm");
    SV_SMPSYNCH = int("sv.smpSynch", "smpSynch").vals(&[(0, "none"), (1, "local"), (2, "global")]);
    SV_SMPRATE = uint("sv.smpRate", "smpRate");
    SV_SEQDATA = bytes("sv.seqData", "seqData");
    SV_SMPMOD = int("sv.smpMod", "smpMod").vals(&[(0, "samplesPerNormalPeriod"), (1, "samplesPerSecond"), (2, "secondsPerSample")]);
    SV_GMIDENTITY = hex("sv.gmidentity", "gmIdentity", 16);
    SV_GMIDENTITY_MANUF = bytes("sv.gmidentity_manuf", "MAC Vendor");
    PN_RT_FRAME_ID = uint("pn_rt.frame_id", "FrameID");
    PN_DCP_BLOCK = none("pn_dcp.block", "Block");
    PN_DCP_SUBOPTION_IP = uint("pn_dcp.suboption_ip", "Suboption").vals(&[(1, "MAC address"), (2, "IP parameter"), (3, "Full IP suite")]);
    PN_DCP_SUBOPTION_DEVICE = uint("pn_dcp.suboption_device", "Suboption").vals(&[(1, "Manufacturer specific (Type of Station)"), (2, "Name of Station"), (3, "Device ID"), (4, "Device Role"), (5, "Device Options"), (6, "Alias Name"), (7, "Device Instance"), (8, "OEM Device ID"), (10, "RSI Properties")]);
    PN_DCP_SUBOPTION_DHCP = uint("pn_dcp.suboption_dhcp", "Suboption").vals(&[(12, "Host name"), (43, "Vendor specific"), (54, "Server identifier"), (55, "Parameter request list"), (60, "Class identifier"), (61, "DHCP client identifier"), (81, "FQDN, Fully Qualified Domain Name"), (97, "UUID/GUID-based Client Identifier"), (255, "Control DHCP for address resolution")]);
    PN_DCP_SUBOPTION_CONTROL = uint("pn_dcp.suboption_control", "Suboption").vals(&[(1, "Start Transaction"), (2, "End Transaction"), (3, "Signal"), (4, "Response"), (5, "Reset Factory Settings"), (6, "Reset to Factory")]);
    PN_DCP_SUBOPTION_DEVICEINITIATIVE = uint("pn_dcp.suboption_deviceinitiative", "Suboption").vals(&[(1, "Device Initiative")]);
    PN_DCP_SUBOPTION_NME = uint("pn_dcp.suboption_nme", "Suboption").vals(&[(1, "NME Domain Name"), (2, "NME Manager"), (3, "NME Paramater UUID"), (4, "NME Agent"), (5, "CIM Interface")]);
    PN_DCP_SUBOPTION_ALL = uint("pn_dcp.suboption_all", "Suboption").vals(&[(255, "ALL Selector")]);
    PN_DCP_SUBOPTION_MANUF = uint("pn_dcp.suboption_manuf", "Suboption");
    PN_DCP_SUBOPTION_IP_MAC_ADDRESS = mac("pn_dcp.suboption_ip_mac_address", "MAC Address");
    PN_DCP_SUBOPTION_DEVICE_DEVICEVENDORVALUE = string("pn_dcp.suboption_device_devicevendorvalue", "DeviceVendorValue");
    PN_DCP_SUBOPTION_DEVICE_NAMEOFSTATION = string("pn_dcp.suboption_device_nameofstation", "NameOfStation");
    PN_DCP_SUBOPTION_DEVICE_ALIASNAME = string("pn_dcp.suboption_device_aliasname", "AliasName");
    PN_DCP_SUBOPTION_DHCP_CLIENT_ID = string("pn_dcp.suboption_dhcp_client_id", "Client ID");
    PN_DCP_NME_DOMAIN_UUID = string("pn_dcp.nme_domain_uuid", "NMEDomainUUID");
    PN_DCP_SUBOPTION_NME_DOMAIN_NAME = string("pn_dcp.suboption_nme_domain_name", "NMEDomainName");
    PN_DCP_SUBOPTION_NME_PARAMETER_UUID = string("pn_dcp.suboption_nme_parameter_uuid", "NMEParameterUUID");
    PN_DCP_SUBOPTION_NME_AGENT = string("pn_dcp.suboption_nme_agent", "NMEAgent");
    KNXIP_DEVICE_NAME = string("knxip.device.name", "Friendly Name");
    KNXIP_SERVICE_TYPE = hex("knxip.service.type", "Service Type", 4).vals(&[(0x201, "Search Request"), (0x202, "Search Response"), (0x203, "Description Request"), (0x204, "Description Response"), (0x205, "Connect Request"), (0x206, "Connect Response"), (0x207, "Connection State Request"), (0x208, "Connection State Response"), (0x209, "Disconnect Request"), (0x20a, "Disconnect Response"), (0x20b, "Search Request Extended"), (0x20c, "Search Response Extended"), (0x310, "Configuration Request"), (0x311, "Configuration Acknowledgement"), (0x420, "Tunneling Request"), (0x421, "Tunneling Acknowledgement"), (0x422, "Tunneling Feature Get"), (0x423, "Tunneling Feature Response"), (0x424, "Tunneling Feature Set"), (0x425, "Tunneling Feature Info"), (0x530, "Routing Indication"), (0x531, "Routing Loss"), (0x532, "Routing Busy"), (0x533, "Routing System Broadcast"), (0x740, "Remote Diagnostic Request"), (0x741, "Remote Diagnostic Response"), (0x742, "Remote Configuration Request"), (0x743, "Remote Reset Request"), (0x950, "Secure Wrapper"), (0x951, "Session Request"), (0x952, "Session Response"), (0x953, "Session Authenticate"), (0x954, "Session Status"), (0x955, "Timer Notify")]);
}

static SUB: [[&Field; 7]; 10] = [[&ECAT_SUB1_CMD, &ECAT_SUB1_IDX, &ECAT_SUB1_ADP, &ECAT_SUB1_ADO, &ECAT_SUB1_LAD, &ECAT_SUB1_DATA, &ECAT_SUB1_CNT], [&ECAT_SUB2_CMD, &ECAT_SUB2_IDX, &ECAT_SUB2_ADP, &ECAT_SUB2_ADO, &ECAT_SUB2_LAD, &ECAT_SUB2_DATA, &ECAT_SUB2_CNT], [&ECAT_SUB3_CMD, &ECAT_SUB3_IDX, &ECAT_SUB3_ADP, &ECAT_SUB3_ADO, &ECAT_SUB3_LAD, &ECAT_SUB3_DATA, &ECAT_SUB3_CNT], [&ECAT_SUB4_CMD, &ECAT_SUB4_IDX, &ECAT_SUB4_ADP, &ECAT_SUB4_ADO, &ECAT_SUB4_LAD, &ECAT_SUB4_DATA, &ECAT_SUB4_CNT], [&ECAT_SUB5_CMD, &ECAT_SUB5_IDX, &ECAT_SUB5_ADP, &ECAT_SUB5_ADO, &ECAT_SUB5_LAD, &ECAT_SUB5_DATA, &ECAT_SUB5_CNT], [&ECAT_SUB6_CMD, &ECAT_SUB6_IDX, &ECAT_SUB6_ADP, &ECAT_SUB6_ADO, &ECAT_SUB6_LAD, &ECAT_SUB6_DATA, &ECAT_SUB6_CNT], [&ECAT_SUB7_CMD, &ECAT_SUB7_IDX, &ECAT_SUB7_ADP, &ECAT_SUB7_ADO, &ECAT_SUB7_LAD, &ECAT_SUB7_DATA, &ECAT_SUB7_CNT], [&ECAT_SUB8_CMD, &ECAT_SUB8_IDX, &ECAT_SUB8_ADP, &ECAT_SUB8_ADO, &ECAT_SUB8_LAD, &ECAT_SUB8_DATA, &ECAT_SUB8_CNT], [&ECAT_SUB9_CMD, &ECAT_SUB9_IDX, &ECAT_SUB9_ADP, &ECAT_SUB9_ADO, &ECAT_SUB9_LAD, &ECAT_SUB9_DATA, &ECAT_SUB9_CNT], [&ECAT_SUB10_CMD, &ECAT_SUB10_IDX, &ECAT_SUB10_ADP, &ECAT_SUB10_ADO, &ECAT_SUB10_LAD, &ECAT_SUB10_DATA, &ECAT_SUB10_CNT]];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&GOOSE, goose).on(&[On(Eth, 0x88b8)]), Dissector::new(&SV, sv).on(&[On(Eth, 0x88ba)]),
    Dissector::new(&PN_RT, pn_rt).on(&[On(Eth, 0x8892), On(Udp, 34962), On(Udp, 34964)]).heur(|d| d.len() > 2 && d[0] == 0xfe && d[1] >= 0xfc), Dissector::new(&PN_DCP, dcp),
    Dissector::new(&ECATF, ecatf).on(&[On(Eth, 0x88a4), On(Udp, 0x88a4)]), Dissector::new(&ECAT, ecat),
    Dissector::new(&KIP, knxip).on(&[On(Udp, 3671), On(Tcp, 3671)]).frame(|d| if d.len() < 6 { if d.first().is_some_and(|&c| c != 6) { Frame::Reject } else { Frame::Need(6) } } else { let n = u16::from_be_bytes([d[4], d[5]]) as usize; if d[0] != 6 || d[1] >> 4 > 2 || n < 6 { Frame::Reject } else { Frame::Pdu(n) } }),
    Dissector::new(&CEMI, cemi),
] };

/// BER header at `o`: tag octet, content offset, content length.
fn ber(b: Buf, o: usize) -> R<(u8, usize, usize)> {
    let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize); let (p, n) = if l < 128 { (o + 2, l) } else { let k = l & 127; if k == 0 || k > 4 { return Err(Short); } (o + 2 + k, b.be(o + 2, k)? as usize) };
    b.bytes(p, n)?; Ok((t, p, n))
}
fn bei(d: &[u8]) -> i64 { d.iter().fold(if d.first().is_some_and(|c| c & 128 != 0) { -1i64 } else { 0 }, |a, &c| a << 8 | c as i64) }
fn beu(d: &[u8]) -> u64 { d.iter().fold(0, |a, &c| a << 8 | c as u64) }
/// IEC 61850 time stamp: seconds, 24-bit fraction, quality.
fn utc<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, p: usize, n: usize) -> R {
    if n != 8 { cx.expert(Sev::Warn, "Malformed", "BER Error: malformed UTCTime encoding"); return Ok(()); }
    let (s, x) = (b.be32(p)? as i64, b.be24(p + 4)? as i64); if cx.mode != Mode::Index { let (y, m, d, h, mi, s, ns) = civil(s * 1_000_000_000 + (x * 1_000_000_000 >> 24)); let t = format!("{} {d:2}, {y} {h:02}:{mi:02}:{s:02}.{ns:09} UTC", ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m as usize + 11) % 12]); cx.add_str(f, b, p, 8, &t); } Ok(())
}
/// Shared APPID / length / reserved header; returns the body and the simulation bit.
fn apdu<'a>(cx: &mut Cx<'a>, b: Buf<'a>, f: [&'static Field; 5]) -> R<(Buf<'a>, bool)> {
    let l = b.be16(2)? as usize; cx.be(f[0], b, 0, 2)?; cx.be(f[1], b, 2, 2)?;
    let r = b.be16(4)?; cx.be(f[2], b, 4, 2)?; let n = last(cx); append!(cx, n, "{}", if r & 0x8000 != 0 { ", Simulated" } else { "" }); cx.open(); cx.bits(f[3], b, 4, 2, 0x8000)?; cx.close(); cx.be(f[4], b, 6, 2)?;
    if l < 8 { return Err(Short); } Ok((b.sub(8, l - 8), r & 0x8000 != 0))
}
fn goose<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&GOOSE, b, b.len()); cx.info.clear(); let (b, sbit) = apdu(cx, b, [&GOOSE_APPID, &GOOSE_LENGTH, &GOOSE_RESERVE1, &GOOSE_RESERVE1_S_BIT, &GOOSE_RESERVE2])?;
    let (t, mut o, n) = ber(b, 0)?; if t != 0x61 { return Ok(()); } cx.add(&GOOSE_GOOSEPDU_ELEMENT, b, o, n, Value::None); cx.open(); let e = o + n; let b = b.sub(0, e);
    while o < e {
        let (t, p, n) = ber(b, o)?; let d = b.bytes(p, n)?;
        match t & 31 {
            0 => { cx.str(&GOOSE_GOCBREF, b, p, n)?; } 1 => { cx.add(&GOOSE_TIMEALLOWEDTOLIVE, b, p, n, Value::I(bei(d))); } 2 => { cx.str(&GOOSE_DATSET, b, p, n)?; } 3 => { cx.str(&GOOSE_GOID, b, p, n)?; } 4 => utc(cx, &GOOSE_T, b, p, n)?,
            5 => { cx.add(&GOOSE_STNUM, b, p, n, Value::U(beu(d))); } 6 => { cx.add(&GOOSE_SQNUM, b, p, n, Value::U(beu(d))); } 7 => { let v = beu(d) != 0; cx.add(&GOOSE_SIMULATION, b, p, n, Value::B(v)); if sbit && !v { cx.expert(Sev::Warn, "Protocol", "Invalid GOOSE: S bit set and Simulation attribute clear"); } }
            8 => { cx.add(&GOOSE_CONFREV, b, p, n, Value::I(bei(d))); } 9 => { cx.add(&GOOSE_NDSCOM, b, p, n, Value::B(beu(d) != 0)); } 10 => { cx.add(&GOOSE_NUMDATSETENTRIES, b, p, n, Value::I(bei(d))); }
            11 => { let c = count(b, p, n)?; cx.add(&GOOSE_ALLDATA, b, p, n, Value::U(c as u64)); items(cx, c); cx.open(); data(cx, b, p, p + n, 0)?; cx.close(); } _ => {}
        }
        o = p + n;
    }
    cx.close(); Ok(())
}
fn items(cx: &mut Cx, c: usize) { let n = last(cx); append!(cx, n, " item{}", if c == 1 { "" } else { "s" }); }
fn count(b: Buf, mut o: usize, n: usize) -> R<usize> { let (e, mut c) = (o + n, 0); while o < e { let (_, p, l) = ber(b, o)?; o = p + l; c += 1; } Ok(c) }
/// MMS Data values between `o` and `e`.
fn data<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, e: usize, depth: usize) -> R {
    if depth > 20 { return Err(Short); }
    while o < e {
        let (t, p, n) = ber(b, o)?; let (t, d) = (t & 31, b.bytes(p, n)?); cx.add(&GOOSE_DATA, b, o, p + n - o, Value::U(t as u64)); cx.open();
        match t {
            1 | 2 => { let c = count(b, p, n)?; cx.add(if t == 1 { &GOOSE_ARRAY } else { &GOOSE_STRUCTURE }, b, p, n, Value::U(c as u64)); items(cx, c); cx.open(); data(cx, b, p, p + n, depth + 1)?; cx.close(); }
            3 => { cx.add(&GOOSE_BOOLEAN, b, p, n, Value::B(beu(d) != 0)); } 4 => if n > 0 { text!(cx, b, p, 1, "Padding: {}", d[0]); cx.bytes(&GOOSE_BIT_STRING, b, p + 1, n - 1)?; },
            5 => { cx.add(&GOOSE_INTEGER, b, p, n, Value::I(bei(d))); } 6 => { cx.add(&GOOSE_UNSIGNED, b, p, n, Value::I(beu(d) as i64)); }
            7 => { if n == 5 && d[0] == 8 { let v = f32::from_be_bytes(b.arr(p + 1)?); text!(cx, b, p + 1, 4, "float value: {v}"); } else if n == 9 && d[0] == 11 { let v = f64::from_be_bytes(b.arr(p + 1)?); text!(cx, b, p + 1, 8, "float value: {v}"); } cx.bytes(&GOOSE_FLOATING_POINT, b, p, n)?; }
            8 => { cx.add(&GOOSE_REAL, b, p, n, Value::F(real(d))); } 9 => { cx.bytes(&GOOSE_OCTET_STRING, b, p, n)?; } 10 => { cx.str(&GOOSE_VISIBLE_STRING, b, p, n)?; } 12 => { cx.bytes(&GOOSE_BINARY_TIME, b, p, n)?; } 13 => { cx.add(&GOOSE_BCD, b, p, n, Value::I(bei(d))); }
            14 => if n > 0 { cx.bytes(&GOOSE_BOOLEANARRAY, b, p + 1, n - 1)?; }, 15 => { if cx.mode != Mode::Index { cx.add_str(&GOOSE_OBJID, b, p, n, &oid(d)); } } 16 => { cx.str(&GOOSE_MMSSTRING, b, p, n)?; } 17 => utc(cx, &GOOSE_UTC_TIME, b, p, n)?, _ => {}
        }
        cx.close(); o = p + n;
    }
    Ok(())
}
/// BER REAL, binary encoding only.
fn real(d: &[u8]) -> f64 {
    let Some(&h) = d.first() else { return 0.0 }; if h & 128 == 0 { return match h { 0x40 => f64::INFINITY, 0x41 => f64::NEG_INFINITY, _ => std::str::from_utf8(&d[1..]).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0.0) }; }
    let k = (h & 3) as usize + 1; if k > 3 || d.len() < 1 + k { return 0.0; } let e = bei(&d[1..1 + k]) as i32; let base = [2f64, 8.0, 16.0, 2.0][(h >> 4 & 3) as usize]; let m = d[1 + k..].iter().fold(0f64, |a, &c| a * 256.0 + c as f64);
    m * (1u32 << (h >> 2 & 3)) as f64 * base.powi(e) * if h & 64 != 0 { -1.0 } else { 1.0 }
}

fn sv<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SV, b, b.len()); cx.info.clear(); let (b, _) = apdu(cx, b, [&SV_APPID, &SV_LENGTH, &SV_RESERVE1, &SV_RESERVE1_S_BIT, &SV_RESERVE2])?;
    let (t, mut o, n) = ber(b, 0)?; if t != 0x60 { return Ok(()); } cx.add(&SV_SAVPDU_ELEMENT, b, o, n, Value::None); cx.open(); let e = o + n; let b = b.sub(0, e);
    while o < e {
        let (t, p, n) = ber(b, o)?;
        if t == 0x80 { cx.add(&SV_NOASDU, b, p, n, Value::U(beu(b.bytes(p, n)?))); }
        if t == 0xa2 {
            let c = count(b, p, n)?; cx.add(&SV_SEQASDU, b, p, n, Value::U(c as u64)); items(cx, c); cx.open(); let mut q = p;
            while q < p + n {
                let (_, mut r, l) = ber(b, q)?; let end = r + l; cx.add(&SV_ASDU_ELEMENT, b, r, l, Value::None); cx.open();
                while r < end {
                    let (t, p, n) = ber(b, r)?; let d = b.bytes(p, n)?;
                    match t & 31 {
                        0 => { cx.str(&SV_SVID, b, p, n)?; } 1 => { cx.str(&SV_DATSET, b, p, n)?; } 2 => { cx.add(&SV_SMPCNT, b, p, n, Value::U(beu(d))); } 3 => { cx.add(&SV_CONFREV, b, p, n, Value::U(beu(d))); } 4 => utc(cx, &SV_REFRTM, b, p, n)?,
                        5 => { cx.add(&SV_SMPSYNCH, b, p, n, Value::I(bei(d))); } 6 => { cx.add(&SV_SMPRATE, b, p, n, Value::U(beu(d))); } 7 => { cx.bytes(&SV_SEQDATA, b, p, n)?; } 8 => { cx.add(&SV_SMPMOD, b, p, n, Value::I(bei(d))); }
                        9 => if n == 8 { cx.be(&SV_GMIDENTITY, b, p, 8)?; if d[3..5] == [0xff, 0xfe] { cx.open(); if cx.mode != Mode::Index { cx.add(&SV_GMIDENTITY_MANUF, b, p, 3, Value::Y(&d[..3])); } cx.close(); } }, _ => {}
                    }
                    r = p + n;
                }
                cx.close(); q = end;
            }
            cx.close();
        }
        o = p + n;
    }
    cx.close(); Ok(())
}

fn pn_rt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let id = b.be16(0)?; let p = cx.protocol; let i = cx.info.clone(); let ly = cx.layer(&PN_RT, b, b.len());
    let (kind, s) = match id { 0xfefc => ("acyclic", "Real-Time: DCP (Dynamic Configuration Protocol) hello"), 0xfefd => ("acyclic", "Real-Time: DCP (Dynamic Configuration Protocol) get/set"), 0xfefe => ("acyclic", "Real-Time: DCP (Dynamic Configuration Protocol) identify multicast request"), 0xfeff => ("acyclic", "Real-Time: DCP (Dynamic Configuration Protocol) identify response"), 0xfc01 => ("acyclic", "Real-Time: Acyclic PN-IO Alarm high priority"), 0xfe01 => ("acyclic", "Real-Time: Acyclic PN-IO Alarm low priority"), 0xfc00..=0xfeff => ("acyclic", "Real-Time: Reserved"), 0..=0x7fff => ("cyclic", "Real-Time(class=3)"), 0x8000..=0xbfff => ("cyclic", "Real-Time(class=2)"), 0xc000..=0xfbff => ("cyclic", "Real-Time(class=1)"), _ => ("", "Reserved") };
    label!(cx, ly, "PROFINET {kind} Real-Time, ID:0x{id:04x}, Len:{:4}", b.len() - 2); cx.be(&PN_RT_FRAME_ID, b, 0, 2)?; let n = last(cx); label!(cx, n, "FrameID: 0x{id:04x} ({s})");
    if id >= 0xfefc && id < 0xff00 { cx.protocol = p; cx.info = i; cx.call(dcp, b.at(2)); return Ok(()); }
    if id < 0xfc00 && b.len() > 6 && id >= 0x100 {
        let o = b.len() - 4; let (cc, ds, ts) = (b.be16(o)?, b.u8(o + 2)?, b.u8(o + 3)?); let c = if id >= 0xc000 { "RTC1" } else if id >= 0x8000 { "RTC2" } else { "RTC3" };
        info!(cx, "{c}, ID:0x{id:04x}, Len:{:4}, Cycle:{cc:5} ({},{},{},{})", b.len() - 2, if ds & 4 != 0 { "Valid" } else { "Invalid" }, if ds & 1 != 0 { "Primary" } else { "Backup" }, if ds & 32 != 0 { "Ok" } else { "Problem" }, if ds & 16 != 0 { "Run" } else { "Stop" });
        cx.data_keep(b.sub(2, o - 2)); seq(cx, b, o, &[(&PN_RT_CYCLE_COUNTER, 2), (&PN_RT_DS, 1)])?; cx.open(); cx.flags(b, o + 2, 1, &[(&PN_RT_DS_IGNORE, 0x80), (&PN_RT_DS_RESERVED_2, 0x40), (&PN_RT_DS_OK, 0x20), (&PN_RT_DS_OPERATE, 0x10), (&PN_RT_DS_RES3, 0x8), (&PN_RT_DS_VALID, 0x4), (&PN_RT_DS_REDUNDANCY, 0x2), (&PN_RT_DS_PRIMARY, 0x1)])?; cx.close(); seq(cx, b, o + 3, &[(&PN_RT_TRANSFER_STATUS, 1)])?; let _ = ts;
        return Ok(());
    }
    info!(cx, "{s}, ID:0x{id:04x}, Len:{:4}", b.len() - 2); cx.data_keep(b.at(2)); Ok(())
}
trait Keep<'a> { fn data_keep(&mut self, b: Buf<'a>); }
impl<'a> Keep<'a> for Cx<'a> { fn data_keep(&mut self, b: Buf<'a>) { let (p, i) = (self.protocol, self.info.clone()); self.data(b); self.protocol = p; self.info = i; } }

fn dcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (sv, ty, xid, dl) = (b.u8(0)?, b.u8(1)?, b.be32(2)?, b.be16(8)? as usize); let ly = cx.layer(&PN_DCP, b, 10 + dl); let resp = ty & 1 != 0;
    let mut i = format!("{} {}, Xid:0x{xid:x}", name(&PN_DCP_SERVICE_ID, sv as u64).replace("Identify", "Ident"), if !resp { "Req" } else if ty & 4 != 0 { "unsupported" } else { "Ok " });
    seq(cx, b, 0, &[(&PN_DCP_SERVICE_ID, 1), (&PN_DCP_SERVICE_TYPE, 1)])?; cx.open(); if resp { cx.flags(b, 1, 1, &[(&PN_DCP_SERVICE_TYPE_SELECTION, 0x1), (&PN_DCP_SERVICE_TYPE_RESERVED, 0x2), (&PN_DCP_SERVICE_TYPE_RESPONSE, 0x4), (&PN_DCP_SERVICE_TYPE_RESERVED_1, 0xf8)])?; } else { cx.flags(b, 1, 1, &[(&PN_DCP_SERVICE_TYPE_SELECTION, 0x1), (&PN_DCP_SERVICE_TYPE_RESERVED_2, 0xfe)])?; } cx.close();
    seq(cx, b, 2, &[(&PN_DCP_XID, 4)])?; if sv == 5 && !resp { seq(cx, b, 6, &[(&PN_DCP_RESPONSE_DELAY, 2)])?; } else { seq(cx, b, 6, &[(&PN_DCP_RESERVED16, 2)])?; } seq(cx, b, 8, &[(&PN_DCP_DATA_LENGTH, 2)])?;
    let b = b.sub(10, dl); let mut o = 0; let r = (|| { while o < b.len() { o = block(cx, b, o, sv, resp, &mut i)?; } Ok(()) })(); append!(cx, ly, ", {i}"); info!(cx, "{i}"); r
}
fn block<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, sv: u8, resp: bool, i: &mut String) -> R<usize> {
    let (op, su) = (b.u8(o)?, b.u8(o + 1)?); let get = sv == 3 && !resp; let l = if get { 0 } else { b.be16(o + 2)? as usize };
    let bn = if get { text!(cx, b, o, 2, "Block: ") } else { let n = cx.add(&PN_DCP_BLOCK, b, o, 4 + l, Value::None); label!(cx, n, "Block: "); n }; cx.open(); seq(cx, b, o, &[(&PN_DCP_OPTION, 1)])?;
    let f: &'static Field = match op { 1 => &PN_DCP_SUBOPTION_IP, 2 => &PN_DCP_SUBOPTION_DEVICE, 3 => &PN_DCP_SUBOPTION_DHCP, 5 => &PN_DCP_SUBOPTION_CONTROL, 6 => &PN_DCP_SUBOPTION_DEVICEINITIATIVE, 7 => &PN_DCP_SUBOPTION_NME, 255 => &PN_DCP_SUBOPTION_ALL, _ => &PN_DCP_SUBOPTION_MANUF }; cx.be(f, b, o + 1, 1)?;
    let (t, col): (&str, String) = match (op, su) {
        (1, 1) => ("IP/MAC", "MAC".into()), (1, 2) => ("IP/IP", "IP".into()), (1, 3) => ("IP/Full IP Suite", "Full IP Suite".into()), (2, 1) => ("Device/Manufacturer specific", "DeviceVendorValue".into()), (2, 2) => ("Device/NameOfStation", "NameOfStation".into()), (2, 3) => ("Device/Device ID", "Dev-ID".into()), (2, 4) => ("Device/Device Role", "Dev-Role".into()), (2, 5) => ("Device/Device Options", "Dev-Options".into()), (2, 6) => ("Device/AliasName", "AliasName".into()), (2, 7) => ("Device/Device Instance", "Dev-Instance".into()), (2, 8) => ("Device/OEM Device ID", "OEM-Dev-ID".into()), (2, 10) => ("Device/RSI Properties", "RSI-Properties".into()),
        (3, 61) => ("DHCP/Client-ID", "DHCP client identifier".into()), (3, 255) => ("DHCP/Control DHCP for address resolution", "Control DHCP for address resolution".into()), (3, s) => ("DHCP", PN_DCP_SUBOPTION_DHCP.lookup(s as u64).unwrap_or("").into()),
        (5, 1) => ("Control/Start-Transaction", "Start-Trans".into()), (5, 2) => ("Control/End-Transaction", "End-Trans".into()), (5, 3) => ("Control/Signal", "Signal".into()), (5, 4) => ("Control/Response", "Response".into()), (5, 5) => ("Control/Reset Factory Settings", "Reset FactorySettings".into()), (5, 6) => ("Reset to FactorySettings", "Reset to Factory".into()),
        (6, 1) => ("DeviceInitiative/DeviceInitiative", "DeviceInitiative".into()), (7, 1) => ("NME/NME-Domain Name", "NME-Domain Name".into()), (7, 2) => ("NME/NME-Manager", "NME-Manager".into()), (7, 3) => ("NME/NME-Parameter UUID", "NME-Parameter UUID".into()), (7, 4) => ("NME/NME-Agent", "NME-Agent".into()), (7, 5) => ("NME/CIM-Interface", "CIM-Interface".into()), (7, _) => ("NME/Reserved", "NME/Reserved".into()), (128..=254, _) => ("Manufacturer Specific", "Manufacturer Specific".into()), (4, _) => ("Reserved", "Reserved, Reserved".into()), (255, 255) => ("All/All", "All".into()), _ => ("", String::new()),
    };
    append!(cx, bn, "{t}"); if get { if let Some(x) = f.lookup(su as u64) { *i += ", "; *i += x; } cx.close(); return Ok(o + 2); }
    seq(cx, b, o + 2, &[(&PN_DCP_BLOCK_LENGTH, 2)])?; let v = b.sub(o + 4, l); b.bytes(o + 4, l)?; let mut p = 0; let known = !t.is_empty() && !matches!(op, 4 | 128..=255);
    if known && l >= 2 && (op != 5 || matches!(su, 5 | 6 | 1 | 2 | 3) && sv == 4) {
        let q = v.be16(0)?;
        if resp || sv == 6 { if op == 1 && su == 2 { seq(cx, v, 0, &[(&PN_DCP_SUBOPTION_IP_BLOCK_INFO, 2)])?; append!(cx, bn, ", BlockInfo: {}", name(&PN_DCP_SUBOPTION_IP_BLOCK_INFO, q as u64)); if q & 128 != 0 { cx.expert(Sev::Note, "Response", "IP address conflict detected!"); } } else { seq(cx, v, 0, &[(&PN_DCP_BLOCK_INFO, 2)])?; let n = last(cx); label!(cx, n, "BlockInfo: Reserved ({q})"); append!(cx, bn, ", BlockInfo: Reserved"); } p = 2; }
        else if sv == 4 { if op == 5 && su == 6 { seq(cx, v, 0, &[(&PN_DCP_BLOCK_QUALIFIER_RESET, 2)])?; } else { seq(cx, v, 0, &[(&PN_DCP_BLOCK_QUALIFIER, 2)])?; append!(cx, bn, ", BlockQualifier: {}", name(&PN_DCP_BLOCK_QUALIFIER, q as u64)); } p = 2; }
    }
    let n = l - p; let mut c = col;
    match (op, su) {
        (1, 1) if n >= 6 => { let m = cx.mac(&PN_DCP_SUBOPTION_IP_MAC_ADDRESS, v, p)?; append!(cx, bn, ", MACAddress: {}", mac_str(&m)); }
        (1, 2 | 3) if n >= 12 => { let a = [v.arr(p)?, v.arr(p + 4)?, v.arr(p + 8)?].map(v4); seq(cx, v, p, &[(&PN_DCP_SUBOPTION_IP_IP, 4), (&PN_DCP_SUBOPTION_IP_SUBNETMASK, 4), (&PN_DCP_SUBOPTION_IP_STANDARD_GATEWAY, 4)])?; append!(cx, bn, ", IP: {}, Subnet: {}, Gateway: {}", a[0], a[1], a[2]); if su == 3 { for k in 0..(n - 12) / 4 { let d = v4(v.arr(p + 12 + 4 * k)?); append!(cx, bn, ", DNSServerIP{}: {d}", k + 1); let f: &'static Field = match k { 0 => &PN_DCP_SUBOPTION_IP_IP, 1 => &PN_DCP_SUBOPTION_IP_SUBNETMASK, _ => &PN_DCP_SUBOPTION_IP_STANDARD_GATEWAY }; cx.ip4(f, v, p + 12 + 4 * k)?; } } }
        (2, 1) => { let s = cx.str(&PN_DCP_SUBOPTION_DEVICE_DEVICEVENDORVALUE, v, p, n)?; append!(cx, bn, ", DeviceVendorValue: \"{s}\""); } (2, 2) => { let s = cx.str(&PN_DCP_SUBOPTION_DEVICE_NAMEOFSTATION, v, p, n)?; append!(cx, bn, ", \"{s}\""); c = format!("NameOfStation:\"{s}\""); } (2, 6) => { let s = cx.str(&PN_DCP_SUBOPTION_DEVICE_ALIASNAME, v, p, n)?; append!(cx, bn, ", \"{s}\""); c = format!("AliasName:\"{s}\""); }
        (2, 3) if n >= 4 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_VENDOR_ID, 2), (&PN_DCP_SUBOPTION_DEVICE_ID, 2)])?; append!(cx, bn, ", VendorID: 0x{:04x} / DeviceID: 0x{:04x}", v.be16(p)?, v.be16(p + 2)?); } (2, 8) if n >= 4 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DEVICE_OEM_VEN_ID, 2), (&PN_DCP_SUBOPTION_DEVICE_OEM_DEV_ID, 2)])?; append!(cx, bn, ", OEMVendorID: 0x{:04x} / OEMDeviceID: 0x{:04x}", v.be16(p)?, v.be16(p + 2)?); }
        (2, 4) if n >= 1 => { let r = v.u8(p)?; for (m, s) in [(1, "IO-Device"), (2, "IO-Controller"), (4, "IO-Multidevice"), (8, "PN-Supervisor")] { if r & m != 0 { append!(cx, bn, ", {s}"); } } seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DEVICE_ROLE, 1)])?; if n > 1 { seq(cx, v, p + 1, &[(&PN_DCP_RESERVED8, 1)])?; } }
        (2, 5) => { let k = n / 2; append!(cx, bn, ", {k} options"); c = format!("Dev-Options({k})"); for j in 0..k { seq(cx, v, p + 2 * j, &[(&PN_DCP_OPTION, 1)])?; let f: &'static Field = match v.u8(p + 2 * j)? { 1 => &PN_DCP_SUBOPTION_IP, 2 => &PN_DCP_SUBOPTION_DEVICE, 3 => &PN_DCP_SUBOPTION_DHCP, 5 => &PN_DCP_SUBOPTION_CONTROL, 6 => &PN_DCP_SUBOPTION_DEVICEINITIATIVE, 7 => &PN_DCP_SUBOPTION_NME, 255 => &PN_DCP_SUBOPTION_ALL, _ => &PN_DCP_SUBOPTION_MANUF }; cx.be(f, v, p + 2 * j + 1, 1)?; } }
        (2, 7) if n >= 2 => { append!(cx, bn, ", InstanceHigh: {}, Instance Low: {}", v.u8(p)?, v.u8(p + 1)?); seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DEVICE_INSTANCE, 1)])?; seq(cx, v, p + 1, &[(&PN_DCP_SUBOPTION_DEVICE_INSTANCE, 1)])?; let x = last(cx); label!(cx, x, "DeviceInstanceLow: 0x{:02x}", v.u8(p + 1)?); }
        (2, 10) if n >= 2 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE, 2)])?; cx.open(); seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE, 2)])?; cx.flags(v, p, 2, &[(&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT0, 0x1), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT1, 0x2), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT2, 0x4), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT3, 0x8), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT4, 0x10), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_BIT5, 0x20), (&PN_DCP_SUBOPTION_DEVICE_RSI_PROPERTIES_VALUE_OTHERBITS, 0xffc0)])?; cx.close(); }
        (3, 61 | 255) if n >= 3 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_DHCP_OPTION_CODE, 1), (&PN_DCP_SUBOPTION_DHCP_PARAMETER_LENGTH, 1)])?; let k = v.u8(p + 2)?; if su == 61 { if v.u8(p + 1)? == 1 { seq(cx, v, p + 2, &[(&PN_DCP_SUBOPTION_DHCP_PARAMETER_DATA, 1)])?; append!(cx, bn, ", Client-ID: {}", if k == 1 { "MAC Address" } else { "Name of Station" }); } else { append!(cx, bn, ", Client-ID: Arbitrary"); if n > 3 { seq(cx, v, p + 2, &[(&PN_DCP_SUBOPTION_DHCP_PARAMETER_DATA, 1)])?; cx.str(&PN_DCP_SUBOPTION_DHCP_CLIENT_ID, v, p + 3, n - 3)?; } } } else { seq(cx, v, p + 2, &[(&PN_DCP_SUBOPTION_DHCP_PARAMETER_DATA, 1)])?; } }
        (5, 3) if n >= 2 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_CONTROL_SIGNAL_VALUE, 2)])?; }
        (5, 4) if n >= 3 => { let (ro, rs, e) = (v.u8(0)?, v.u8(1)?, v.u8(2)?); let f: &'static Field = match ro { 1 => &PN_DCP_SUBOPTION_IP, 2 => &PN_DCP_SUBOPTION_DEVICE, 3 => &PN_DCP_SUBOPTION_DHCP, 5 => &PN_DCP_SUBOPTION_CONTROL, 6 => &PN_DCP_SUBOPTION_DEVICEINITIATIVE, 7 => &PN_DCP_SUBOPTION_NME, 255 => &PN_DCP_SUBOPTION_ALL, _ => &PN_DCP_SUBOPTION_MANUF }; seq(cx, v, 0, &[(&PN_DCP_OPTION, 1)])?; cx.be(f, v, 1, 1)?; seq(cx, v, 2, &[(&PN_DCP_BLOCK_ERROR, 1)])?; append!(cx, bn, ", Status from {} - {}, BlockError: {}", name(&PN_DCP_OPTION, ro as u64), name(f, rs as u64), name(&PN_DCP_BLOCK_ERROR, e as u64)); c = format!("Response({})", name(&PN_DCP_BLOCK_ERROR, e as u64)); }
        (6, 1) if n >= 2 => { seq(cx, v, p, &[(&PN_DCP_DEVICEINITIATIVE_VALUE, 2)])?; } (7, 2) if n >= 2 => { seq(cx, v, p, &[(&PN_DCP_SUBOPTION_NME_PRIO, 2)])?; let q = v.be16(p)?; let s = match q { 0 => "Highest priority NME manager", 1..=0x3fff => "High priorities for NME manager", 0x4000..=0x9fff => "Low priorities for NME manager", 0xa000 => "Lowest priority for NME manager / Default priority for NME manager", _ => "Reserved" }; let x = last(cx); label!(cx, x, "NMEPrio: {s} ({q})"); append!(cx, bn, ", {s}"); }
        (7, 1) if n >= 16 => { guid(cx, &PN_DCP_NME_DOMAIN_UUID, v, p)?; let s = cx.str(&PN_DCP_SUBOPTION_NME_DOMAIN_NAME, v, p + 16, n - 16)?; append!(cx, bn, ", \"{s}\", {}", if v.bytes(p, 16)?.iter().all(|c| *c == 0) { "No NME domain assigned" } else { "UUID identifying a NME domain using SNMP/ LLDP/ DCP" }); c = format!("NME-Domain Name, DomainName:\"{s}\""); }
        (7, 3 | 4) if n >= 16 => { guid(cx, if su == 3 { &PN_DCP_SUBOPTION_NME_PARAMETER_UUID } else { &PN_DCP_SUBOPTION_NME_AGENT }, v, p)?; let z = v.bytes(p, 16)?.iter().all(|c| *c == 0); append!(cx, bn, ", {}", match (su, z) { (3, true) => "Unconfigured", (3, _) => "UUID identifying an NME parameter set within the TSN domain.", (_, true) => "No NME assigned", _ => "UUID identifying an NME using SNMP / LLDP / DCP" }); }
        (7, 5) if n >= 6 => { cx.flags(v, p, 2, &[(&PN_DCP_VENDOR_ID_HIGH, 0xff00), (&PN_DCP_VENDOR_ID_LOW, 0xff)])?; cx.flags(v, p + 2, 2, &[(&PN_DCP_DEVICE_ID_HIGH, 0xff00), (&PN_DCP_DEVICE_ID_LOW, 0xff)])?; seq(cx, v, p + 4, &[(&PN_DCP_INSTANCE_ID_HIGH, 1), (&PN_DCP_INSTANCE_ID_LOW, 1)])?; }
        _ => if n > 0 { text!(cx, v, p, n, "Undecoded Data: {n} bytes"); }
    }
    if !c.is_empty() { *i += ", "; *i += &c; } cx.close(); let mut e = o + 4 + l; if l % 2 == 1 && e < b.len() { text!(cx, b, e, 1, "Padding: 1 byte"); e += 1; } Ok(e)
}
fn guid<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R { let v = b.bytes(o, 16)?; if cx.mode != Mode::Index { let h = |a: usize, z: usize| v[a..z].iter().map(|c| format!("{c:02x}")).collect::<String>(); let s = format!("{}-{}-{}-{}-{}", h(0, 4), h(4, 6), h(6, 8), h(8, 10), h(10, 16)); cx.add_str(f, b, o, 16, &s); } Ok(()) }

fn ecatf<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let h = b.le16(0)?; cx.layer(&ECATF, b, 2); cx.flags_le(b, 0, 2, &[(&ECATF_LENGTH, 0x7ff), (&ECATF_RESERVED, 0x800), (&ECATF_TYPE, 0xf000)])?; let l = (h & 0x7ff) as usize;
    if h >> 12 == 1 { cx.call(ecat, b.sub(2, l)); } else { cx.data(b.at(2)); } Ok(())
}
fn ecmd(c: u8) -> String { match c { 0..=14 => ["NOP", "APRD", "APWR", "APRW", "FPRD", "FPWR", "FPRW", "BRD", "BWR", "BRW", "LRD", "LWR", "LRW", "ARMW", "FRMW"][c as usize].into(), 255 => "EXT".into(), _ => format!("<UNKNOWN: {c}>") } }
fn ecat<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    // One pass for the summary, which needs the datagram count first.
    let (mut o, mut v) = (0, vec![]); loop { let (c, lw) = (b.u8(o)?, b.le16(o + 6)?); let l = (lw & 0x7ff) as usize; let wc = b.le16(o + 10 + l)?; v.push((o, c, l, wc)); o += 12 + l; if lw & 0x8000 == 0 { break; } }
    let ly = cx.layer(&ECAT, b, o); let (n, f) = (v.len(), v[0]);
    let s = match n { 1 => format!("'{}': Len: {}, Adp 0x{:x}, Ado 0x{:x}, Wc {} ", ecmd(f.1), f.2, b.le16(2)?, b.le16(4)?, f.3), 2..=4 => format!("{n} Cmds, {}{}", v.iter().map(|x| format!("'{}': len {}", ecmd(x.1), x.2)).collect::<Vec<_>>().join(", "), if n == 2 { " " } else { "" }), _ => format!("{n} Cmds, SumLen {}, '{}'... ", v.iter().map(|x| x.2).sum::<usize>(), ecmd(f.1)) };
    info!(cx, "{s}"); append!(cx, ly, ": {s}");
    for (i, &(o, c, l, wc)) in v.iter().enumerate() {
        let lg = (10..=12).contains(&c); let sub = SUB.get(i).filter(|_| n > 1); let hid = |cx: &mut Cx<'a>, k: usize, o: usize, w: usize| -> R { if let Some(s) = sub { any(cx, s[k], b, o, w, true)?; let x = last(cx); cx.hide(x); } Ok(()) };
        if lg { text!(cx, b, o, 12 + l, "EtherCAT datagram: Cmd: '{}' ({c}), Len: {l}, Addr 0x{:x}, Cnt {wc}", ecmd(c), b.le32(o + 2)?); } else { text!(cx, b, o, 12 + l, "EtherCAT datagram: Cmd: '{}' ({c}), Len: {l}, Adp 0x{:x}, Ado 0x{:x}, Cnt {wc}", ecmd(c), b.le16(o + 2)?, b.le16(o + 4)?); } cx.open(); text!(cx, b, o, 10, "Header"); cx.open();
        seq_le(cx, b, o, &[(&ECAT_CMD, 1), (&ECAT_IDX, 1)])?; any(cx, SUB[i.min(9)][0], b, o, 1, true)?; let x = last(cx); cx.hide(x); hid(cx, 1, o + 1, 1)?; if lg { seq_le(cx, b, o + 2, &[(&ECAT_LAD, 4)])?; hid(cx, 4, o + 2, 4)?; } else { seq_le(cx, b, o + 2, &[(&ECAT_ADP, 2), (&ECAT_ADO, 2)])?; hid(cx, 2, o + 2, 2)?; hid(cx, 3, o + 4, 2)?; }
        let w = b.le16(o + 6)?; text!(cx, b, o + 6, 2, "Length     : {l} (0x{l:x}) - {} - {}", if w & 0x4000 != 0 { "Roundtrip" } else { "No Roundtrip" }, if w & 0x8000 != 0 { "More Follows..." } else { "Last Sub Command" }); cx.open(); cx.flags_le(b, o + 6, 2, &[(&ECAT_SUBFRAME_LENGTH, 0x7ff), (&ECAT_SUBFRAME_RESERVED, 0x3800), (&ECAT_SUBFRAME_CIRCULATING, 0x4000), (&ECAT_SUBFRAME_MORE, 0x8000)])?; cx.close(); seq_le(cx, b, o + 8, &[(&ECAT_INT, 2)])?; cx.close(); let p = o + 10;
        if !lg && c < 15 && c > 0 && b.le16(o + 4)? == 0x130 && l >= 2 { let a = b.le16(p)?; seq_le(cx, b, p, &[(&ECAT_REG_ALSTATUS, 2)])?; let x = last(cx); append!(cx, x, ", Al Status: {}{}{}", name(&ECAT_REG_ALSTATUS_STATUS, a as u64 & 15), if a & 16 != 0 { ", Error" } else { "" }, if a & 32 != 0 { ", Id" } else { "" }); cx.open(); cx.flags_le(b, p, 2, &[(&ECAT_REG_ALSTATUS_STATUS, 0xf), (&ECAT_REG_ALSTATUS_ERR, 0x10), (&ECAT_REG_ALSTATUS_ID, 0x20)])?; cx.close(); } else if !lg && c < 15 && c > 0 && b.le16(o + 4)? < 0x1000 { if l > 0 { text!(cx, b, p, l, "Register data ({l} bytes)"); } } else if l > 0 { seq(cx, b, p, &[(&ECAT_DATA, l)])?; hid(cx, 5, p, l)?; }
        seq_le(cx, b, p + l, &[(&ECAT_CNT, 2)])?; hid(cx, 6, p + l, 2)?; cx.close();
    }
    if o < b.len() { seq(cx, b, o, &[(&ECAT_SUBFRAME_PAD_BYTES, b.len()-o)])?; } Ok(())
}

fn ia(v: u16) -> String { format!("{}.{}.{}", v >> 12, v >> 8 & 15, v & 255) }
fn hx(d: &[u8]) -> String { d.iter().map(|c| format!("{c:02X}")).collect() }
fn spaced(d: &[u8]) -> String { d.iter().map(|c| format!(" {c:02X}")).collect() }
fn hpai<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, what: &str, i: &mut String) -> R<usize> { let (l, p, a, q) = (b.u8(o)? as usize, b.u8(o + 1)?, v4(b.arr(o + 2)?), b.be16(o + 6)?); text!(cx, b, o, l, "HPAI {what} Endpoint: {a}:{q} {}", if p == 2 { "TCP" } else { "UDP" }); cx.open(); seq(cx, b, o, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_HOSTPROTOCOL, 1), (&KNXIP_IPADDR, 4), (&KNXIP_PORT, 2)])?; cx.close(); *i += &format!(" @{a}:{q}"); Ok(o + l.max(8)) }
fn addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<String> { let s = ia(b.be16(o)?); seq(cx, b, o, &[(&KNXIP_KNXADDR, 2)])?; let n = last(cx); append!(cx, n, " = {s}"); Ok(s) }
fn flist<'a>(cx: &mut Cx<'a>, n: N, f: &[(u8, &str)], v: u8) { for (m, s) in f { if v & m != 0 { append!(cx, n, ", {s}"); } } }
/// Description information block; `(short name, device text)`.
fn dib<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(usize, &'static str, String)> {
    let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)?); if l < 2 { return Err(Short); } b.bytes(o, l)?; let d = b.sub(o, l);
    let nm = match t { 1 => "DevInfo", 2 => "SuppSvc", 3 => "IpConfig", 4 => "CurConfig", 5 => "KnxAddr", 6 => "SecSvcFam", 7 => "TunnelInfo", 8 => "ExtDevInfo", 0xfe => "MfrData", _ => "???" }; let n = text!(cx, d, 0, l, "DIB {nm}"); cx.open(); seq(cx, d, 0, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_DIBTYPE, 1)])?; let mut s = String::new();
    match t {
        1 if l >= 54 => { let m = d.u8(2)?; seq(cx, d, 2, &[(&KNXIP_MEDIUM, 1)])?; let x = last(cx); let _ = (x, m); cx.open(); cx.flags(d, 2, 1, &[(&KNXIP_MEDIUM_IP, 0x20), (&KNXIP_MEDIUM_RF, 0x10), (&KNXIP_MEDIUM_PL132, 0x8), (&KNXIP_MEDIUM_PL110, 0x4), (&KNXIP_MEDIUM_TP1, 0x2), (&KNXIP_MEDIUM_TP0, 0x1)])?; cx.close(); seq(cx, d, 3, &[(&KNXIP_DEVICE_STATUS, 1)])?; cx.open(); cx.flags(d, 3, 1, &[(&KNXIP_PROGMODE, 0x1)])?; cx.close(); let a = addr(cx, d, 4)?; let p = d.be16(6)?; seq(cx, d, 6, &[(&KNXIP_PROJECT, 2)])?; let x = last(cx); append!(cx, x, " ({}:{})", p >> 4, p & 15); cx.open(); cx.flags(d, 6, 2, &[(&KNXIP_PROJECT_NR, 0xfff0), (&KNXIP_PROJECT_INSTALLATION, 0xf)])?; cx.close(); seq(cx, d, 8, &[(&KNXIP_SERNR, 6), (&KNXIP_MCADDR, 4), (&KNXIP_MACADDR, 6)])?; let e = d.bytes(24, 30)?.iter().position(|c| *c == 0).unwrap_or(30); let nm = cx.str(&KNXIP_DEVICE_NAME, d, 24, e)?; s = format!("{a} \"{nm}\"{}", if d.u8(3)? & 1 != 0 { " PROGMODE" } else { "" }); append!(cx, n, ": {s}"); }
        2 | 6 => { let mut c = ":"; let mut o = 2; while o + 2 <= l { let (f, v) = (d.u8(o)?, d.u8(o + 1)?); let fs = KNXIP_SERVICE_FAMILY.lookup(f as u64); text!(cx, d, o, 2, "KNXnet/IP {} v{v}", fs.unwrap_or("Unknown Service Family")); cx.open(); seq(cx, d, o, &[(&KNXIP_SERVICE_FAMILY, 1)])?; if t == 2 { seq(cx, d, o + 1, &[(&KNXIP_SERVICE_VERSION, 1)])?; } else { seq(cx, d, o + 1, &[(&KNXIP_SECURITY_VERSION, 1)])?; } cx.close(); if let Some(x) = fs.filter(|_| f > 3) { append!(cx, n, "{c} {x}"); c = ","; } o += 2; } }
        3 | 4 if l >= 16 => { seq(cx, d, 2, &[(&KNXIP_IPADDR, 4), (&KNXIP_SUBNET, 4), (&KNXIP_GATEWAY, 4)])?; append!(cx, n, ": {}", v4(d.arr(2)?)); let o = if t == 3 { let v = d.u8(14)?; seq(cx, d, 14, &[(&KNXIP_IPCAPS, 1)])?; let x = last(cx); flist(cx, x, &[(4, "AutoIP"), (2, "DHCP"), (1, "BootP")], v); cx.open(); cx.flags(d, 14, 1, &[(&KNXIP_IPCAPS_AUTO, 0x4), (&KNXIP_IPCAPS_DHCP, 0x2), (&KNXIP_IPCAPS_BOOTP, 0x1)])?; cx.close(); 15 } else { seq(cx, d, 14, &[(&KNXIP_DHCP, 4)])?; 18 }; let v = d.u8(o)?; seq(cx, d, o, &[(&KNXIP_IPASSIGN, 1)])?; let x = last(cx); flist(cx, x, &[(8, "AutoIP"), (4, "DHCP"), (2, "BootP"), (1, "Manual")], v); cx.open(); cx.flags(d, o, 1, &[(&KNXIP_IPASSIGN_AUTO, 0x8), (&KNXIP_IPASSIGN_DHCP, 0x4), (&KNXIP_IPASSIGN_BOOTP, 0x2), (&KNXIP_IPASSIGN_MANUAL, 0x1)])?; cx.close(); if l > o + 1 { seq(cx, d, o + 1, &[(&KNXIP_RESERVED, 1)])?; } }
        5 => { let mut c = ":"; for o in (2..l.saturating_sub(1)).step_by(2) { let a = addr(cx, d, o)?; append!(cx, n, "{c} {a}"); c = ","; } }
        7 if l >= 4 => { seq(cx, d, 2, &[(&KNXIP_MAXAPDULENGTH, 2)])?; let mut c = ":"; for o in (4..l.saturating_sub(3)).step_by(4) { let a = ia(d.be16(o)?); let fr = d.be16(o + 2)? & 1; text!(cx, d, o, 4, "Tunneling Slot: {a} Free={fr}"); cx.open(); addr(cx, d, o)?; cx.flags(d, o + 3, 1, &[(&KNXIP_TUNNEL_USABLE, 0x4), (&KNXIP_TUNNEL_AUTHORIZED, 0x2), (&KNXIP_TUNNEL_FREE, 0x1)])?; cx.close(); if fr == 1 { append!(cx, n, "{c} {a}"); c = ","; } } }
        8 if l >= 8 => { append!(cx, n, ": MediumStatus=${:02X}", d.u8(2)?); seq(cx, d, 2, &[(&KNXIP_MEDIUM_STATUS, 1), (&KNXIP_RESERVED, 1), (&KNXIP_MAXAPDULENGTH, 2), (&KNXIP_MASK_VERSION, 2)])?; }
        0xfe if l >= 4 => { append!(cx, n, ": 0x{:04x}", d.be16(2)?); seq(cx, d, 2, &[(&KNXIP_MANUFACTURER, 2)])?; if l > 4 { seq(cx, d, 4, &[(&KNXIP_DATA, l-4)])?; } }
        _ => { if !(1..=8).contains(&t) { cx.expert(Sev::Warn, "Protocol", "Unknown DIB Type"); } if l > 2 { seq(cx, d, 2, &[(&KNXIP_DATA, l-2)])?; } }
    }
    cx.close(); Ok((o + l, nm, s))
}
fn dibs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, i: &mut String, mut sep: &str) -> R { while o < b.len() { let (e, n, _) = dib(cx, b, o)?; *i += sep; *i += n; sep = ", "; o = e; } Ok(()) }
fn selector<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, i: &mut String, sep: &str) -> R<usize> { let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)?); if l < 2 { return Err(Short); } let s = match t { 1 => "ProgMode".to_string(), 2 => format!("MAC={}", mac_str(b.bytes(o + 2, 6)?)), _ => "???".into() }; text!(cx, b, o, l, "Selector: {s}"); cx.open(); seq(cx, b, o, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_SELECTOR, 1)])?; if t == 2 { seq(cx, b, o + 2, &[(&KNXIP_MACADDR, 6)])?; } cx.close(); *i += sep; *i += &s; Ok(o + l) }
/// Connection header of tunnelling and device management messages.
fn conn<'a>(cx: &mut Cx<'a>, b: Buf<'a>, i: &mut String, ack: bool) -> R<usize> { let (l, c, q, s) = (b.u8(6)? as usize, b.u8(7)?, b.u8(8)?, b.u8(9)?); *i += &format!(" #{c:02X}:{q}"); let n = text!(cx, b, 6, 4, "Connection Header: #{c:02X}:{q}"); cx.open(); seq(cx, b, 6, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_CHANNEL, 1), (&KNXIP_SEQCTR, 1)])?; if ack { seq(cx, b, 9, &[(&KNXIP_STATUS, 1)])?; let s = name(&KNXIP_STATUS, s as u64); append!(cx, n, " {s}"); *i += " "; *i += s; } else { seq(cx, b, 9, &[(&KNXIP_RESERVED, 1)])?; } cx.close(); Ok(6 + l.max(4)) }
fn knxip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (h, sv, tl) = (b.u8(0)?, b.be16(2)?, b.be16(4)? as usize); if h != 6 || tl < 6 { return Err(Short); } let ly = cx.layer(&KIP, b, tl); let b = b.sub(0, tl); let ln = KNXIP_SERVICE.lookup(sv as u64);
    label!(cx, ly, "KNX/IP {}", ln.unwrap_or("? Unknown Service Type")); text!(cx, b, 0, 6, "KNX/IP Header: {}", ln.unwrap_or("? Unknown Service Type")); cx.open(); seq(cx, b, 0, &[(&KNXIP_HEADERLENGTH, 1), (&KNXIP_VERSION, 1)])?; let v = b.u8(1)?; let n = last(cx); label!(cx, n, "Protocol Version: {}.{}", v >> 4, v & 15); seq(cx, b, 2, &[(&KNXIP_SERVICE, 2)])?; cx.open(); cx.be(&KNXIP_SERVICE_FAMILY, b, 2, 1)?; cx.be(&KNXIP_SERVICE_TYPE, b, 2, 2)?; cx.close(); seq(cx, b, 4, &[(&KNXIP_TOTALLENGTH, 2)])?; cx.close();
    let mut i = String::from(match sv { 0x201 => "SearchReq", 0x202 => "SearchResp", 0x203 => "DescrReq", 0x204 => "DescrResp:", 0x207 => "ConnStateReq", 0x208 => "ConnStateResp", 0x209 => "DisconnectReq", 0x20a => "DisconnectResp", 0x20b => "SearchReqExt", 0x20c => "SearchRespExt", 0x310 => "ConfigReq", 0x311 => "ConfigAck", 0x420 => "TunnelReq", 0x421 => "TunnelAck", 0x422 => "TunnelFeatureGet", 0x423 => "TunnelFeatureResp", 0x424 => "TunnelFeatureSet", 0x425 => "TunnelFeatureInfo", 0x530 => "RoutingInd", 0x531 => "RoutingLoss:", 0x532 => "RoutingBusy:", 0x533 => "RoutingSBC", 0x740 => "RemoteDiagReq", 0x741 => "RemoteDiagResp", 0x742 => "RemoteConfigReq", 0x743 => "RemoteResetReq", 0x950 => "SecureWrapper", 0x951 => "SessionReq", 0x952 => "SessionResp", 0x953 => "SessionAuth", 0x954 => "SessionStatus", 0x955 => "TimerNotify", _ => "" });
    let r = kbody(cx, b, sv, &mut i); info!(cx, "{i}"); if let Ok(Some(o)) = r { let p = cx.protocol; cx.call(cemi, b.at(o)); cx.protocol = p; } r.map(|_| ())
}
fn ctype(t: u8) -> &'static str { match t { 3 => "Config ", 4 => "Tunnel ", 6 => "RemoteLogging ", 7 => "RemoteConfig ", 8 => "ObjectServer ", _ => "" } }
fn kbody<'a>(cx: &mut Cx<'a>, b: Buf<'a>, sv: u16, i: &mut String) -> R<Option<usize>> {
    let n = b.len(); let _ = n;
    match sv {
        0x201 | 0x20b => { let mut o = hpai(cx, b, 6, "Discovery", i)?; while o < b.len() { let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)? & 127); if l < 2 { return Err(Short); } let d = b.bytes(o + 2, l - 2)?; let nm = KNXIP_SRP_TYPE.lookup(t as u64).unwrap_or("???"); text!(cx, b, o, l, "SRP {nm}{}{}", if d.is_empty() { "" } else { ": $" }, spaced(d)); cx.open(); seq(cx, b, o, &[(&KNXIP_STRUCT_LENGTH, 1)])?; cx.flags(b, o + 1, 1, &[(&KNXIP_SRP_MANDATORY, 0x80), (&KNXIP_SRP_TYPE, 0x7f)])?; if !d.is_empty() { seq(cx, b, o + 2, &[(&KNXIP_DATA, l-2)])?; } cx.close(); if t <= 1 || nm != "???" { *i += &format!(" {nm}"); } if !d.is_empty() { *i += &format!("=${}", hx(d)); } o += l; } }
        0x202 | 0x20c => { let mut o = hpai(cx, b, 6, "Control", i)?; while o < b.len() { let (e, _, s) = dib(cx, b, o)?; if !s.is_empty() { *i += ", "; *i += &s; } o = e; } }
        0x203 => { hpai(cx, b, 6, "Control", i)?; } 0x204 => dibs(cx, b, 6, i, " ")?,
        0x205 => { let o = hpai(cx, b, 6, "Control", i)?; let o = hpai(cx, b, o, "Data", i)?; let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)?); *i = format!("{}{i}", ctype(t)); i.insert_str(ctype(t).len(), "ConnectReq"); let x = text!(cx, b, o, l, "CRI {}", name(&KNXIP_CONN_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_CONN_TYPE, 1)])?; if t == 4 && l >= 4 { seq(cx, b, o + 2, &[(&KNXIP_TUNNEL_LAYER, 1), (&KNXIP_RESERVED, 1)])?; append!(cx, x, ", Layer: {}", name(&KNXIP_TUNNEL_LAYER, b.u8(o + 2)? as u64)); if l >= 6 { let a = addr(cx, b, o + 4)?; *i += &format!(", {a}"); } } cx.close(); }
        0x206 => { seq(cx, b, 6, &[(&KNXIP_CHANNEL, 1), (&KNXIP_STATUS, 1)])?; let (c, s) = (b.u8(6)?, b.u8(7)?); if s != 0 { *i += &format!("ConnectResp {}", name(&KNXIP_STATUS, s as u64)); return Ok(None); } let o = hpai(cx, b, 8, "Data", i)?; let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)?); *i = format!("{}ConnectResp #{c:02X}{i}", ctype(t)); let x = text!(cx, b, o, l, "CRD {}", name(&KNXIP_CONN_TYPE, t as u64)); cx.open(); seq(cx, b, o, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_CONN_TYPE, 1)])?; if t == 4 && l >= 4 { let a = addr(cx, b, o + 2)?; append!(cx, x, ", KNX Address: {a}"); *i += &format!(", {a}"); } cx.close(); }
        0x207 | 0x209 => { seq(cx, b, 6, &[(&KNXIP_CHANNEL, 1), (&KNXIP_RESERVED, 1)])?; *i += &format!(" #{:02X}", b.u8(6)?); hpai(cx, b, 8, "Control", i)?; } 0x208 | 0x20a => { seq(cx, b, 6, &[(&KNXIP_CHANNEL, 1), (&KNXIP_STATUS, 1)])?; *i += &format!(" #{:02X} {}", b.u8(6)?, name(&KNXIP_STATUS, b.u8(7)? as u64)); }
        0x310 | 0x420 => { let o = conn(cx, b, i, false)?; return Ok(Some(o)); } 0x311 | 0x421 => { conn(cx, b, i, true)?; } 0x530 | 0x533 => return Ok(Some(6)),
        0x422..=0x425 => { let o = conn(cx, b, i, false)?; let (f, s) = (b.u8(o)?, b.u8(o + 1)?); seq(cx, b, o, &[(&KNXIP_TUNNEL_FEATURE, 1)])?; let x = last(cx); label!(cx, x, "Tunneling Feature Identifier: 0x{f:02x} = {}", name(&KNXIP_TUNNEL_FEATURE, f as u64)); *i += &format!(" {}", name(&KNXIP_TUNNEL_FEATURE, f as u64)); if sv == 0x423 { seq(cx, b, o + 1, &[(&KNXIP_STATUS, 1)])?; if s != 0 { *i += &format!(" E=${s:02X}"); } } else { seq(cx, b, o + 1, &[(&KNXIP_RESERVED, 1)])?; } let v = b.at(o + 2); if v.len() > 0 { seq(cx, v, 0, &[(&KNXIP_DATA, v.len())])?; let x = last(cx); label!(cx, x, "Feature Value: ${}", spaced(v.d)); *i += &format!(" ${}", hx(v.d)); } }
        0x531 => { let v = b.be16(8)?; text!(cx, b, 6, 4, "Loss Info: {v}"); cx.open(); seq(cx, b, 6, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_STATUS, 1), (&KNXIP_LOSS, 2)])?; cx.close(); *i += &format!(" {v}"); } 0x532 => { let v = b.be16(8)?; text!(cx, b, 6, 6, "Busy Info: {v} ms"); cx.open(); seq(cx, b, 6, &[(&KNXIP_STRUCT_LENGTH, 1), (&KNXIP_STATUS, 1), (&KNXIP_BUSY_TIME, 2), (&KNXIP_BUSY_CONTROL, 2)])?; cx.close(); *i += &format!(" {v} ms"); }
        0x740 => { let o = hpai(cx, b, 6, "Discovery", i)?; selector(cx, b, o, i, " ")?; } 0x741 => { let o = selector(cx, b, 6, i, " ")?; dibs(cx, b, o, i, ", ")?; } 0x742 => { let o = hpai(cx, b, 6, "Discovery", i)?; let o = selector(cx, b, o, i, " ")?; dibs(cx, b, o, i, ", ")?; }
        0x743 => { let o = selector(cx, b, 6, i, " ")?; let c = b.u8(o)?; seq(cx, b, o, &[(&KNXIP_RESET_COMMAND, 1)])?; if o + 1 < b.len() { seq(cx, b, o + 1, &[(&KNXIP_RESERVED, 1)])?; } *i += &format!(", {}", name(&KNXIP_RESET_COMMAND, c as u64)); }
        0x950 => { let s = b.be16(6)?; seq(cx, b, 6, &[(&KNXIP_SESSION, 2), (&KNXIP_DATA, 6), (&KNXIP_DATA, 6), (&KNXIP_TAG, 2)])?; let x = b.len() - 22; if x > 16 { seq(cx, b, 22, &[(&KNXIP_DATA, x-16), (&KNXIP_DATA, 16)])?; } if s != 0 { *i += &format!(" #{s:04X}"); } *i += &format!(" ${}.{}.{:04X}", hx(b.bytes(8, 6)?), hx(b.bytes(14, 6)?), b.be16(20)?); text!(cx, b, 22, x, "Encrypted ({x} bytes) (no key available)"); }
        0x951 => { let o = hpai(cx, b, 6, "Control", i)?; seq(cx, b, o, &[(&KNXIP_DATA, 32)])?; } 0x952 => { let s = b.be16(6)?; seq(cx, b, 6, &[(&KNXIP_SESSION, 2)])?; *i += &format!(" #{s:04X}"); if b.len() >= 56 { seq(cx, b, 8, &[(&KNXIP_DATA, 32), (&KNXIP_DATA, 16)])?; } } 0x953 => { seq(cx, b, 6, &[(&KNXIP_RESERVED, 1), (&KNXIP_USER, 1), (&KNXIP_DATA, 16)])?; *i += &format!(" User={}", b.u8(7)?); } 0x954 => { seq(cx, b, 6, &[(&KNXIP_SESSION_STATUS, 1), (&KNXIP_RESERVED, 1)])?; *i += &format!(" {}", b.u8(6)?); }
        0x955 => { seq(cx, b, 6, &[(&KNXIP_DATA, 6), (&KNXIP_DATA, 6), (&KNXIP_TAG, 2), (&KNXIP_DATA, 16)])?; *i += &format!(" ${}.{}.{:04X}", hx(b.bytes(6, 6)?), hx(b.bytes(12, 6)?), b.be16(18)?); }
        _ => { match KNXIP_SERVICE_FAMILY.lookup((sv >> 8) as u64) { Some(s) => *i += &format!("? {s}: ? Unknown Service Type"), None => *i += "? Unknown Service Family" } if b.len() > 6 { seq(cx, b, 6, &[(&KNXIP_DATA, b.len()-6)])?; } }
    }
    Ok(None)
}
fn cemi<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mc = b.u8(0)?; let p = cx.info.clone(); let ly = cx.layer(&CEMI, b, b.len()); cx.info = p; let ms = match CEMI_MC.lookup(mc as u64) { Some(s) => s.to_string(), None => format!("MsgCode=${mc:02X}") }; info_add!(cx, " {ms}"); append!(cx, ly, " {ms}"); seq(cx, b, 0, &[(&CEMI_MC, 1)])?;
    if mc >= 0xf0 {
        if mc == 0xf0 || mc == 0xf1 { return Ok(()); } let (ot, pid) = (b.be16(1)?, b.u8(4)?); info_add!(cx, " OT={ot} P={pid}"); seq(cx, b, 1, &[(&CEMI_OT, 2), (&CEMI_OI, 1), (&CEMI_PID, 1)])?; let o = if matches!(mc, 0xf8..=0xfa) { 5 } else { cx.flags(b, 5, 2, &[(&CEMI_N, 0xf0), (&CEMI_X, 0xfff)])?; 7 };
        let d = b.at(o); if d.len() > 0 { info_add!(cx, " ${}", hx(d.d)); seq(cx, d, 0, &[(&CEMI_DATA, d.len())])?; let n = last(cx); label!(cx, n, "Data: ${}", spaced(d.d)); } return Ok(());
    }
    let ai = b.u8(1)? as usize; text!(cx, b, 1, 1 + ai, "Additional Info ({ai} bytes)"); cx.open(); seq(cx, b, 1, &[(&CEMI_AI_N, 1)])?; cx.close(); if !matches!(mc, 0x11 | 0x29 | 0x2e) { return Ok(()); }
    let o = 2 + ai; let (c1, c2, l) = (b.u8(o)?, b.u8(o + 1)?, b.u8(o + 6)? as usize); let (sa, da) = (b.be16(o + 2)?, b.be16(o + 4)?); let ds = if c2 & 128 != 0 { format!("{}/{}/{}", da >> 11, da >> 8 & 7, da & 255) } else { ia(da) }; let _ = l;
    text!(cx, b, o, 1, "Ctrl1: Prio = {}", name(&CEMI_PRIO, (c1 >> 2 & 3) as u64)); cx.open(); cx.flags(b, o, 1, &[(&CEMI_FT, 0x80), (&CEMI_REP, 0x20), (&CEMI_BT, 0x10), (&CEMI_PRIO, 0xc), (&CEMI_ACK, 0x2), (&CEMI_CE, 0x1)])?; cx.close(); text!(cx, b, o + 1, 1, "Ctrl2: Hops = {}", c2 >> 4 & 7); cx.open(); cx.flags(b, o + 1, 1, &[(&CEMI_AT, 0x80), (&CEMI_HC, 0x70), (&CEMI_EFF, 0xf)])?; cx.close();
    seq(cx, b, o + 2, &[(&CEMI_SA, 2)])?; let n = last(cx); append!(cx, n, " = {}", ia(sa)); seq(cx, b, o + 4, &[(&CEMI_DA, 2)])?; let n = last(cx); append!(cx, n, " = {ds}"); seq(cx, b, o + 6, &[(&CEMI_LEN, 1)])?; info_add!(cx, " {}->{ds}", ia(sa));
    let o = o + 7; let t = b.u8(o)?; text!(cx, b, o, 1, "TPCI"); cx.open(); cx.flags(b, o, 1, &[(&CEMI_TPT, 0x80), (&CEMI_ST, 0x40)])?; if t & 64 != 0 { cx.flags(b, o, 1, &[(&CEMI_NUM, 0x3c)])?; } if t & 128 != 0 { cx.flags(b, o, 1, &[(&CEMI_TC, 0x3)])?; info_add!(cx, " {}", name(&CEMI_TC, t as u64 & 3)); } cx.close();
    if t & 128 == 0 && b.len() > o + 1 { let a = b.be16(o)?; let ac = (a >> 6 & 15) as u64; text!(cx, b, o, 2, "APCI: {}", name(&CEMI_AC, ac)); cx.open(); cx.flags(b, o, 2, &[(&CEMI_AC, 0x3c0)])?; cx.close(); info_add!(cx, " {}", name(&CEMI_AC, ac)); let r = b.at(o + 2); if r.len() == 0 { if ac == 1 || ac == 2 { cx.flags(b, o + 1, 1, &[(&CEMI_AD, 0x3f)])?; info_add!(cx, " ${:02X}", a & 63); } } else { seq(cx, r, 0, &[(&CEMI_DATA, r.len())])?; info_add!(cx, " ${}", hx(r.d)); } } Ok(())
}
