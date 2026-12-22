//! Building and factory automation: BACnet (BVLC, NPDU, APDU), EtherNet/IP and CIP.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    BACNET_CONTROL_NET = boolean("bacnet.control_net", "NSDU contains").flag("network layer message, message type field present.", "BACnet APDU, message type field absent.");
    BACNET_CONTROL_RES1 = boolean("bacnet.control_res1", "Reserved").flag("Shall be zero, but is one.", "Shall be zero and is zero.");
    BACNET_CONTROL_DEST = boolean("bacnet.control_dest", "Destination Specifier").flag("DNET, DLEN and Hop Count present. If DLEN=0: broadcast, dest. address field absent.", "DNET, DLEN, DADR and Hop Count absent.");
    BACNET_CONTROL_RES2 = boolean("bacnet.control_res2", "Reserved").flag("Shall be zero, but is one.", "Shall be zero and is zero.");
    BACNET_CONTROL_SRC = boolean("bacnet.control_src", "Source specifier").flag("SNET, SLEN and SADR present, SLEN=0 invalid, SADR specifies the length of the SADR field.", "SNET, SLEN and SADR absent");
    BACNET_CONTROL_EXPECT = boolean("bacnet.control_expect", "Expecting Reply").flag("BACnet-Confirmed-Request-APDU, a segment of a BACnet-ComplexACK-APDU or Network Message expecting a reply present.", "Other than a BacnetConfirmed-Request-APDU, segment of BACnet-ComplexACK-APDU or network layer message expecting a reply present.");
    BACNET_CONTROL_PRIO_HIGH = boolean("bacnet.control_prio_high", "Priority").flag("Life Safety or Critical Equipment message.", "Not a Life Safety or Critical Equipment message.");
    BACNET_CONTROL_PRIO_LOW = boolean("bacnet.control_prio_low", "Priority").flag("Urgent message", "Normal message");
    BACAPP_TAG_CLASS = boolean("bacapp.tag_class", "Tag Class").flag("Context Specific Tag", "Application Tag");
    BACAPP_CONTEXT_TAG_NUMBER = uint("bacapp.context_tag_number", "Context Tag Number");
    BACAPP_APPLICATION_TAG_NUMBER = uint("bacapp.application_tag_number", "Application Tag Number").vals(&[(0, "Null"), (1, "Boolean"), (2, "Unsigned Integer"), (3, "Signed Integer (2's complement notation)"), (4, "Real (ANSI/IEE-754 floating point)"), (5, "Double (ANSI/IEE-754 double precision floating point)"), (6, "Octet String"), (7, "Character String"), (8, "Bit String"), (9, "Enumerated"), (10, "Date"), (11, "Time"), (12, "BACnetObjectIdentifier")]);
    BACAPP_NAMED_TAG = uint("bacapp.named_tag", "Named Tag").vals(&[(5, "Extended Value"), (6, "Opening Tag"), (7, "Closing Tag")]);
    BACAPP_OBJECTTYPE = uint("bacapp.objectType", "Object Type").vals(&[(0, "analog-input"), (1, "analog-output"), (2, "analog-value"), (3, "binary-input"), (4, "binary-output"), (5, "binary-value"), (6, "calendar"), (7, "command"), (8, "device"), (9, "event-enrollment"), (10, "file"), (11, "group"), (12, "loop"), (13, "multi-state-input"), (14, "multi-state-output"), (15, "notification-class"), (16, "program"), (17, "schedule"), (18, "averaging"), (19, "multi-state-value"), (20, "trend-log"), (21, "life-safety-point"), (22, "life-safety-zone"), (23, "accumulator"), (24, "pulse-converter"), (25, "event-log"), (26, "global-group"), (27, "trend-log-multiple"), (28, "load-control"), (29, "structured-view"), (30, "access-door"), (31, "timer"), (32, "access-credential"), (33, "access-point"), (34, "access-rights"), (35, "access-user"), (36, "access-zone"), (37, "credential-data-input"), (38, "network-security"), (39, "bitstring-value"), (40, "characterstring-value"), (41, "date-pattern-value"), (42, "date-value"), (43, "datetime-pattern-value"), (44, "datetime-value"), (45, "integer-value"), (46, "large-analog-value"), (47, "octetstring-value"), (48, "positive-integer-value"), (49, "time-pattern-value"), (50, "time-value"), (51, "notification-forwarder"), (52, "alert-enrollment"), (53, "channel"), (54, "lighting-output"), (55, "binary-lighting-output"), (56, "network-port"), (57, "elevator-group"), (58, "escalator"), (59, "lift"), (60, "staging"), (61, "audit-log"), (62, "audit-reporter")]);
    BACAPP_INSTANCE_NUMBER = uint("bacapp.instance_number", "Instance Number");
    BACAPP_TYPE = uint("bacapp.type", "APDU Type").vals(&[(0, "Confirmed-REQ"), (1, "Unconfirmed-REQ"), (2, "Simple-ACK"), (3, "Complex-ACK"), (4, "Segment-ACK"), (5, "Error"), (6, "Reject"), (7, "Abort")]);
    BACAPP_PDUFLAGS = hex("bacapp.pduflags", "PDU Flags", 2);
    BACAPP_SEGMENTED_REQUEST = boolean("bacapp.segmented_request", "Segmented Request").flag("Segmented Request", "Unsegmented Request");
    BACAPP_MORE_SEGMENTS = boolean("bacapp.more_segments", "More Segments").flag("More Segments Follow", "No More Segments Follow");
    BACAPP_SA = boolean("bacapp.SA", "SA").flag("Segmented Response accepted", "Segmented Response not accepted");
    BACAPP_RESPONSE_SEGMENTS = uint("bacapp.response_segments", "Max Response Segments accepted").vals(&[(0, "Unspecified"), (1, "2 segments"), (2, "4 segments"), (3, "8 segments"), (4, "16 segments"), (5, "32 segments"), (6, "64 segments"), (7, "Greater than 64 segments")]);
    BACAPP_MAX_ADPU_SIZE = uint("bacapp.max_adpu_size", "Size of Maximum ADPU accepted").vals(&[(0, "Up to MinimumMessageSize (50 octets)"), (1, "Up to 128 octets"), (2, "Up to 206 octets (fits in a LonTalk frame)"), (3, "Up to 480 octets (fits in an ARCNET frame)"), (4, "Up to 1024 octets"), (5, "Up to 1476 octets (fits in an ISO 8802-3 frame)")]);
    BACAPP_NAK = boolean("bacapp.NAK", "NAK").flag("Negative ACK", "Not a Negative ACK");
    BACAPP_SRV = boolean("bacapp.SRV", "SRV").flag("Server", "Client");
    CIP_ID_OWNED = uint("cip.id.owned", "Owned");
    CIP_ID_CONF = uint("cip.id.conf", "Configured");
    CIP_ID_EXT = hex("cip.id.ext", "Extended Device Status", 4);
    CIP_ID_MINOR_FAULT1 = uint("cip.id.minor_fault1", "Minor Recoverable Fault");
    CIP_ID_MINOR_FAULT2 = uint("cip.id.minor_fault2", "Minor Unrecoverable Fault");
    CIP_ID_MAJOR_FAULT1 = uint("cip.id.major_fault1", "Major Recoverable Fault");
    CIP_ID_MAJOR_FAULT2 = uint("cip.id.major_fault2", "Major Unrecoverable Fault");
    CIP_ID_EXT2 = hex("cip.id.ext2", "Extended Device Status 2", 4);
    ENIP_SECURITY_PROFILES_EIP_INTEGRITY = boolean("enip.security_profiles.eip_integrity", "EtherNet/IP Integrity Profile").flag("Supported", "Not supported");
    ENIP_SECURITY_PROFILES_EIP_CONFIDENTIALITY = boolean("enip.security_profiles.eip_confidentiality", "EtherNet/IP Confidentiality Profile").flag("Supported", "Not supported");
    ENIP_SECURITY_PROFILES_CIP_AUTHORIZATION = boolean("enip.security_profiles.cip_authorization", "CIP Authorization Profile").flag("Supported", "Not supported");
    ENIP_SECURITY_PROFILES_CIP_USER_AUTHENTICATION = boolean("enip.security_profiles.cip_user_authentication", "CIP User Authentication Profile").flag("Supported", "Not supported");
    ENIP_SECURITY_PROFILES_RESOURCE_CONSTRAINED = boolean("enip.security_profiles.resource_constrained", "Resource-Constrained CIP Security Profile").flag("Supported", "Not supported");
    ENIP_SECURITY_PROFILES_RESERVED = hex("enip.security_profiles.reserved", "Reserved", 4);
    ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_TCP_44818 = boolean("enip.security_profiles.iana_port_state_flags.tcp_44818", "44818/tcp").flag("Open", "Closed");
    ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_44818 = boolean("enip.security_profiles.iana_port_state_flags.udp_44818", "44818/udp").flag("Open", "Closed");
    ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_2222 = boolean("enip.security_profiles.iana_port_state_flags.udp_2222", "2222/udp").flag("Open", "Closed");
    ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_TCP_2221 = boolean("enip.security_profiles.iana_port_state_flags.tcp_2221", "2221/tcp").flag("Open", "Closed");
    ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_2221 = boolean("enip.security_profiles.iana_port_state_flags.udp_2221", "2221/udp").flag("Open", "Closed");
    ENIP_IANA_PORT_STATE_FLAGS_RESERVED = hex("enip.iana_port_state_flags.reserved", "Reserved", 2);
    ENIP_LSR_CAPAFLAGS_TCP = boolean("enip.lsr.capaflags.tcp", "Supports CIP Encapsulation via TCP");
    ENIP_LSR_CAPAFLAGS_UDP = boolean("enip.lsr.capaflags.udp", "Supports CIP Class 0 or 1 via UDP");
    CIP_PATH_SEGMENT_TYPE = uint("cip.path_segment.type", "Path Segment Type").vals(&[(0, "Port Segment"), (1, "Logical Segment"), (2, "Network Segment"), (3, "Symbolic Segment"), (4, "Data Segment"), (5, "Data Type (Constructed)"), (6, "Data Type (Elementary)")]);
    CIP_EX_LINKADDRESS = boolean("cip.ex_linkaddress", "Extended Link Address");
    CIP_PORT = uint("cip.port", "Port");
    CIP_LOGICAL_SEGMENT_TYPE = uint("cip.logical_segment.type", "Logical Segment Type").vals(&[(0, "Class ID"), (1, "Instance ID"), (2, "Member ID"), (3, "Connection Point"), (4, "Attribute ID"), (5, "Special"), (6, "Service ID"), (7, "Extended Logical")]);
    CIP_EKEY_COMP_BIT = hex("cip.ekey.comp_bit", "Compatibility", 2);
    CIP_EKEY_MAJOR_REV = uint("cip.ekey.major_rev", "Major Revision");
    CIP_LOGICAL_SEGMENT_FORMAT = uint("cip.logical_segment.format", "Logical Segment Format").vals(&[(0, "8-bit Logical Segment"), (1, "16-bit Logical Segment"), (2, "32-bit Logical Segment")]);
    CIP_SYMBOL_SIZE = uint("cip.symbol.size", "Symbolic Symbol Size");
    CIP_DATA_SEGMENT_TYPE = uint("cip.data_segment.type", "Data Segment Type");
    CIP_RR = hex("cip.rr", "Request/Response", 2).vals(&[(0, "Request"), (1, "Response")]);
    CIP_SC = hex("cip.sc", "Service", 2).vals(&[(1, "Get Attributes All"), (2, "Set Attributes All"), (3, "Get Attribute List"), (4, "Set Attribute List"), (5, "Reset"), (6, "Start"), (7, "Stop"), (8, "Create"), (9, "Delete"), (10, "Multiple Service Packet"), (13, "Apply Attributes"), (14, "Get Attribute Single"), (16, "Set Attribute Single"), (17, "Find Next Object Instance"), (21, "Restore"), (22, "Save"), (23, "No Operation"), (24, "Get Member"), (25, "Set Member"), (26, "Insert Member"), (27, "Remove Member"), (28, "Group Sync")]);
    CIP_CM_SC = hex("cip.cm.sc", "Service", 2).vals(&CM_SVC);
    CIP_CM_PRIORITY = uint("cip.cm.priority", "Priority");
    CIP_CM_TICK_TIME = uint("cip.cm.tick_time", "Tick time");
    CIP_CM_LFWO_OWNER = uint("cip.cm.fwo.owner", "Redundant Owner").vals(&[(0, "Non-Redundant"), (1, "Redundant")]);
    CIP_CM_LFWO_TYPE = uint("cip.cm.fwo.type", "Connection Type").vals(&[(0, "Null"), (1, "Multicast"), (2, "Point to Point"), (3, "Reserved")]);
    CIP_CM_LFWO_PRIO = uint("cip.cm.fwo.prio", "Priority").vals(&[(0, "Low Priority"), (1, "High Priority"), (2, "Scheduled"), (3, "Urgent")]);
    CIP_CM_LFWO_F_V = uint("cip.cm.fwo.f_v", "Connection Size Type").vals(&[(0, "Fixed"), (1, "Variable")]);
    CIP_CM_LFWO_CONSIZE = uint("cip.cm.fwo.consize", "Connection Size");
    CIP_CM_FWO_OWNER = uint("cip.cm.fwo.owner", "Redundant Owner").vals(&[(0, "Non-Redundant"), (1, "Redundant")]);
    CIP_CM_FWO_TYPE = uint("cip.cm.fwo.type", "Connection Type").vals(&[(0, "Null"), (1, "Multicast"), (2, "Point to Point"), (3, "Reserved")]);
    CIP_CM_FWO_PRIO = uint("cip.cm.fwo.prio", "Priority").vals(&[(0, "Low Priority"), (1, "High Priority"), (2, "Scheduled"), (3, "Urgent")]);
    CIP_CM_FWO_F_V = uint("cip.cm.fwo.f_v", "Connection Size Type").vals(&[(0, "Fixed"), (1, "Variable")]);
    CIP_CM_FWO_CONSIZE = uint("cip.cm.fwo.consize", "Connection Size");
    CIP_CM_FWO_DIR = boolean("cip.cm.fwo.dir", "Direction").flag("Server", "Client");
    CIP_CM_FWO_TRIGGER = uint("cip.cm.fwo.trigger", "Trigger").vals(&[(0, "Cyclic"), (1, "Change-Of-State"), (2, "Application Object")]);
    CIP_CM_FWO_TRANSPORT = uint("cip.cm.fwo.transport", "Class");
    BVLC_TYPE = hex("bvlc.type", "Type", 2).vals(&[(0x81, "BACnet/IP (Annex J)"), (0x82, "BACnet/IPV6 (Annex U)")]);
    BVLC_RESULT = hex("bvlc.result", "Result", 4);
    BVLC_BDT_IP = ipv4("bvlc.bdt_ip", "IP");
    BVLC_BDT_PORT = uint("bvlc.bdt_port", "Port");
    BVLC_BDT_MASK = bytes("bvlc.bdt_mask", "Mask");
    BVLC_FWD_IP = ipv4("bvlc.fwd_ip", "IP");
    BVLC_FWD_PORT = uint("bvlc.fwd_port", "Port");
    BVLC_REG_TTL = uint("bvlc.reg_ttl", "TTL");
    BVLC_FDT_IP = ipv4("bvlc.fdt_ip", "IP");
    BVLC_FDT_PORT = uint("bvlc.fdt_port", "Port");
    BVLC_FDT_TTL = uint("bvlc.fdt_ttl", "TTL");
    BVLC_FDT_TIMEOUT = uint("bvlc.fdt_timeout", "Timeout");
    BVLC_VIRTUAL_SOURCE = uint("bvlc.virtual_source", "BVLC-Virtual-Source").disp(Disp::DecHex(6));
    BVLC_VIRTUAL_DEST = uint("bvlc.virtual_dest", "BVLC-Virtual-Destination").disp(Disp::DecHex(6));
    BVLC_ORIG_SOURCE_ADDR = ipv6("bvlc.orig_source_addr", "IP");
    BVLC_ORIG_SOURCE_PORT = uint("bvlc.orig_source_port", "Port");
    BVLC_FDT_IPV6 = ipv6("bvlc.fdt_ipv6", "IP");
    BACNET_SNET = uint("bacnet.snet", "Source Network Address");
    BACNET_SLEN = uint("bacnet.slen", "Source MAC Layer Address Length");
    BACNET_DNET = uint("bacnet.dnet", "Destination Network Address");
    BACNET_DLEN = uint("bacnet.dlen", "Destination MAC Layer Address Length");
    BACNET_SADR_ETH = mac("bacnet.sadr_eth", "SADR");
    BACNET_DADR_ETH = mac("bacnet.dadr_eth", "Destination ISO 8802-3 MAC Address");
    BACNET_SADR_MSTP = uint("bacnet.sadr_mstp", "SADR");
    BACNET_DADR_MSTP = uint("bacnet.dadr_mstp", "DADR");
    BACNET_SADR_TMP = bytes("bacnet.sadr_tmp", "Unknown Source MAC");
    BACNET_DADR_TMP = bytes("bacnet.dadr_tmp", "Unknown Destination MAC");
    BACNET_VERSION = uint("bacnet.version", "Version");
    BACNET_CONTROL = hex("bacnet.control", "Control", 2);
    BACNET_HOPC = uint("bacnet.hopc", "Hop Count");
    BACNET_MESGTYP = hex("bacnet.mesgtyp", "Network Layer Message Type", 2).vals(&[(0, "Who-Is-Router-To-Network"), (1, "I-Am-Router-To-Network"), (2, "I-Could-Be-Router-To-Network"), (3, "Reject-Message-To-Network"), (4, "Router-Busy-To-Network"), (5, "Router-Available-To-Network"), (6, "Initialize-Routing-Table"), (7, "Initialize-Routing-Table-Ack"), (8, "Establish-Connection-To-Network"), (9, "Disconnect-Connection-To-Network"), (10, "Challenge-Request"), (11, "Security-Payload"), (12, "Security-Response"), (13, "Request-Key-Update"), (14, "Update-Keyset"), (15, "Update-distribution-Key"), (16, "Request-Masterkey"), (17, "Set-Masterkey"), (18, "What-Is-Networknumber"), (19, "Networknumber-Is")]);
    BACNET_VENDOR = uint("bacnet.vendor", "Vendor ID");
    BACNET_PERF = uint("bacnet.perf", "Performance Index");
    BACNET_REJECTREASON = uint("bacnet.rejectreason", "Reject Reason").vals(&[(0, "Other error."), (1, "The router is not directly connected to DNET and cannot find a router to DNET."), (2, "The router is busy and unable to accept messages for the specified DNET."), (3, "It is an unknown network layer message type."), (4, "The message is too long to be routed to this DNET.")]);
    BACNET_TERM_TIME_VALUE = uint("bacnet.term_time_value", "Termination Time Value (seconds)");
    BACNET_NETNO_STATUS = uint("bacnet.netno_status", "Network number status (enumerated)").vals(&[(0, "learned"), (1, "configured")]);
    BACNET_RPORTNUM = uint("bacnet.rportnum", "Number of Port Mappings");
    BACNET_PORTID = hex("bacnet.portid", "Port ID", 2);
    BACNET_PINFOLEN = uint("bacnet.pinfolen", "Port Info Length");
    BACNET_PINFO = bytes("bacnet.pinfo", "Port Inf");
    BACAPP_EXTENDED_TAG_NUMBER = uint("bacapp.extended_tag_number", "Extended Tag Number");
    BACAPP_INVOKE_ID = uint("bacapp.invoke_id", "Invoke ID");
    BACAPP_SEQUENCE_NUMBER = uint("bacapp.sequence_number", "Sequence Number");
    BACAPP_WINDOW_SIZE = uint("bacapp.window_size", "Proposed Window Size");
    ENIP_COMMAND = hex("enip.command", "Command", 4).vals(&[(0, "NOP"), (4, "List Services"), (0x63, "List Identity"), (0x64, "List Interfaces"), (0x65, "Register Session"), (0x66, "Unregister Session"), (0x6f, "Send RR Data"), (0x70, "Send Unit Data")]);
    ENIP_LENGTH = uint("enip.length", "Length");
    ENIP_SESSION = hex("enip.session", "Session Handle", 8);
    ENIP_STATUS = hex("enip.status", "Status", 8).vals(&[(0, "Success"), (1, "Unsupported Command"), (2, "Insufficient Memory"), (3, "Incorrect Data"), (0x64, "Invalid Session Handle"), (0x65, "Invalid Length"), (0x69, "Unsupported Protocol Revision")]);
    ENIP_LISTID_DELAY = uint("enip.listid_delay", "Max Response Delay");
    ENIP_CONTEXT = bytes("enip.context", "Sender Context");
    ENIP_OPTIONS = hex("enip.options", "Options", 8);
    ENIP_RS_VERSION = uint("enip.rs.version", "Protocol Version");
    ENIP_RS_FLAGS = hex("enip.rs.flags", "Option Flags", 4);
    ENIP_SRRD_IFACE = hex("enip.srrd.iface", "Interface Handle", 8).vals(&[(0, "CIP")]);
    ENIP_TIMEOUT = uint("enip.timeout", "Timeout");
    ENIP_SUD_IFACE = hex("enip.sud.iface", "Interface Handle", 8).vals(&[(0, "CIP")]);
    ENIP_ENCAP_DATA = bytes("enip.encap_data", "Encap Data");
    ENIP_CPF_ITEMCOUNT = uint("enip.cpf.itemcount", "Item Count");
    ENIP_CPF_TYPEID = hex("enip.cpf.typeid", "Type ID", 4).vals(&[(0, "Null Address Item"), (0x0c, "CIP Identity"), (0x86, "CIP Security Information"), (0xa1, "Connected Address Item"), (0xb1, "Connected Data Item"), (0xb2, "Unconnected Data Item"), (0x100, "List Services Response"), (0x8000, "Socket Address Info O->T"), (0x8001, "Socket Address Info T->O"), (0x8002, "Sequenced Address Item")]);
    ENIP_CPF_LENGTH = uint("enip.cpf.length", "Length");
    ENIP_CPF_CAI_CONNID = hex("enip.cpf.cai.connid", "Connection ID", 8);
    ENIP_CPF_SAI_CONNID = hex("enip.cpf.sai.connid", "Connection ID", 8);
    ENIP_CPF_SAI_SEQ = uint("enip.cpf.sai.seq", "Encapsulation Sequence Number");
    CIP_SEQ = uint("cip.seq", "CIP Sequence Count");
    ENIP_ENCAPVER = uint("enip.encapver", "Encapsulation Protocol Version");
    ENIP_LIR_VENDOR = hex("enip.lir.vendor", "Vendor ID", 4);
    ENIP_LIR_DEVTYPE = uint("enip.lir.devtype", "Device Type");
    ENIP_LIR_PRODCODE = uint("enip.lir.prodcode", "Product Code");
    ENIP_LIR_REVISION = uint("enip.lir.revision", "Revision");
    CIP_ID_STATUS = hex("cip.id.status", "Status", 4);
    ENIP_LIR_SERIAL = hex("enip.lir.serial", "Serial Number", 8);
    ENIP_LIR_NAMELEN = uint("enip.lir.namelen", "Product Name Length");
    ENIP_LIR_NAME = string("enip.lir.name", "Product Name");
    ENIP_LIR_STATE = hex("enip.lir.state", "State", 2);
    ENIP_SECURITY_PROFILES = hex("enip.security_profiles", "Security Profiles", 4);
    ENIP_CIP_SECURITY_STATE = uint("enip.cip_security_state", "CIP Security State");
    ENIP_EIP_SECURITY_STATE = uint("enip.eip_security_state", "EtherNet/IP Security State");
    ENIP_IANA_PORT_STATE_FLAGS = hex("enip.iana_port_state_flags", "IANA Port State", 2);
    ENIP_LSR_CAPAFLAGS = hex("enip.lsr.capaflags", "Capability Flags", 4);
    ENIP_CPF_DATA = bytes("enip.cpf.data", "Data");
    CIPIO_DATA = bytes("cipio.data", "Data");
    ENIP_SINFAMILY = uint("enip.sinfamily", "sin_family");
    ENIP_SINPORT = uint("enip.sinport", "sin_port");
    ENIP_SINADDR = ipv4("enip.sinaddr", "sin_addr");
    ENIP_SINZERO = bytes("enip.sinzero", "sin_zero");
    CIP_PATH_SEGMENT = hex("cip.path_segment", "Path Segment", 2);
    CIP_LINKADDRESS_SIZE = uint("cip.linkaddress_size", "Link Address Size");
    CIP_PORT_EXTENDED = uint("cip.port", "Port Extended");
    CIP_LINKADDRESS_STRING = string("cip.linkaddress.string", "Link Address");
    CIP_LINKADDRESS_BYTE = uint("cip.linkaddress.byte", "Link Address");
    CIP_EKEY_FORMAT = hex("cip.ekey.format", "Key Format", 2);
    CIP_EKEY_VENDOR = hex("cip.ekey.vendor", "Vendor ID", 4);
    CIP_EKEY_DEVTYPE = hex("cip.ekey.devtype", "Device Type", 4);
    CIP_EKEY_PRODUCT_CODE = hex("cip.ekey.product_code", "Product Code", 4);
    CIP_EKEY_MINOR_REV = uint("cip.ekey.minor_rev", "Minor Revision");
    CIP_SYMBOL = string("cip.symbol", "ANSI Symbol");
    CIP_DATA_SEGMENT_SIZE = uint("cip.data_segment.size", "Data Size");
    CIP_DATA_SEGMENT_DATA = bytes("cip.data_segment.data", "Data");
    CIP_EPATH = bytes("cip.epath", "EPath");
    CIP_SERVICE = hex("cip.service", "Service", 2);
    CIP_GENSTAT = hex("cip.genstat", "General Status", 2).vals(&[(0, "Success"), (1, "Connection failure"), (2, "Resource unavailable"), (3, "Invalid parameter value"), (4, "Path segment error"), (5, "Path destination unknown"), (6, "Partial transfer"), (7, "Connection lost"), (8, "Service not supported"), (9, "Invalid attribute value"), (10, "Attribute list error"), (11, "Already in requested mode/state"), (12, "Object state conflict"), (13, "Object already exists"), (14, "Attribute not settable"), (15, "Privilege violation"), (16, "Device state conflict"), (17, "Reply data too large"), (18, "Fragmentation of a primitive value"), (19, "Not enough data"), (20, "Attribute not supported"), (21, "Too much data"), (22, "Object does not exist"), (23, "Service fragmentation sequence not in progress"), (24, "No stored attribute data"), (25, "Store operation failure"), (26, "Routing failure, request packet too large"), (27, "Routing failure, response packet too large"), (28, "Missing attribute list entry data"), (29, "Invalid attribute value list"), (30, "Embedded service error"), (31, "Vendor specific error"), (32, "Invalid parameter"), (0x26, "Path size invalid"), (0x27, "Unexpected attribute in list"), (0x28, "Invalid Member ID"), (0x29, "Member not settable")]);
    CIP_ADDSTAT_SIZE = uint("cip.addstat_size", "Additional Status Size");
    CIP_ADDSTAT = hex("cip.addstat", "Additional Status", 4);
    CIP_DATA = bytes("cip.data", "Data");
    CIP_REQUEST_PATH_SIZE = uint("cip.request_path_size", "Request Path Size");
    CIP_CM_CONN_SERIAL_NUM = hex("cip.cm.conn_serial_num", "Connection Serial Number", 4);
    CIP_CM_VENDOR = hex("cip.cm.vendor", "Originator Vendor ID", 4);
    CIP_CM_ORIG_SERIAL_NUM = hex("cip.cm.orig_serial_num", "Originator Serial Number", 8);
    CIP_CM_CONNPATH_SIZE = uint("cip.cm.connpath_size", "Connection Path Size");
    CIP_RESERVED = hex("cip.reserved", "Reserved", 2);
    CIP_MSP_NUM_SERVICES = uint("cip.msp.num_services", "Number of Services");
    CIP_MSP_OFFSET = uint("cip.msp.offset", "Offset");
    CIP_CM_TIMEOUT_TICK = uint("cip.cm.timeout_tick", "Time-out ticks");
    CIP_CM_MSG_REQ_SIZE = uint("cip.cm.msg_req_size", "Embedded Message Request Size");
    CIP_CM_ROUTE_PATH_SIZE = uint("cip.cm.route_path_size", "Route Path Size");
    CIP_CM_OT_CONNID = hex("cip.cm.ot_connid", "O->T Network Connection ID", 8);
    CIP_CM_TO_CONNID = hex("cip.cm.to_connid", "T->O Network Connection ID", 8);
    CIP_CM_TIMEOUT_MULTIPLIER = uint("cip.cm.timeout_multiplier", "Connection Timeout Multiplier").vals(&[(0, "*4"), (1, "*8"), (2, "*16"), (3, "*32"), (4, "*64"), (5, "*128"), (6, "*256"), (7, "*512")]);
    CIP_RESERVED3 = hex("cip.reserved", "Reserved", 6);
    CIP_CM_OTRPI = uint("cip.cm.otrpi", "O->T RPI");
    CIP_CM_TORPI = uint("cip.cm.torpi", "T->O RPI");
    CIP_CM_TRANSPORT_TYPE_TRIGGER = hex("cip.cm.transport_type_trigger", "Transport Type/Trigger", 2);
    CIP_CM_OTAPI = uint("cip.cm.otapi", "O->T API");
    CIP_CM_TOAPI = uint("cip.cm.toapi", "T->O API");
    CIP_CM_APP_REPLY_SIZE = uint("cip.cm.app_reply_size", "Application Reply Size");
    CIP_CM_APP_REPLY_DATA = bytes("cip.cm.app_reply_data", "Application Reply");
    BVLC = proto("bvlc", "BACnet Virtual Link Control", "BVLC");
    BACNET = proto("bacnet", "Building Automation and Control Network NPDU", "BACnet-NPDU");
    BACAPP = proto("bacapp", "Building Automation and Control Network APDU", "BACnet-APDU");
    ENIP = proto("enip", "EtherNet/IP (Industrial Protocol)", "ENIP");
    CIPIO = proto("cipio", "Common Industrial Protocol, I/O", "CIP I/O");
    CIP = proto("cip", "Common Industrial Protocol", "CIP");
    BVLC_FUNCTION_IPV6 = hex("bvlc.function_ipv6", "Function", 2).vals(&[(0, "BVLC-Result"), (1, "Original-Unicast-NPDU"), (2, "Original-Broadcast-NPDU"), (3, "Address-Resolution"), (4, "Forwarded-Address-Resolution"), (5, "Address-Resolution-ACK"), (6, "Virtual-Address-Resolution"), (7, "Virtual-Address-Resolution-ACK"), (8, "Forwarded-NPDU"), (9, "Register-Foreign-Device"), (10, "Delete-Foreign-Device-Table-Entry"), (11, "Secure-BVLL"), (12, "Distribute-Broadcast-To-Network")]);
    BVLC_FUNCTION = hex("bvlc.function", "Function", 2).vals(&[(0, "BVLC-Result"), (1, "Write-Broadcast-Distribution-Table"), (2, "Read-Broadcast-Distribution-Table"), (3, "Read-Broadcast-Distribution-Table-Ack"), (4, "Forwarded-NPDU"), (5, "Register-Foreign-Device"), (6, "Read-Foreign-Device-Table"), (7, "Read-Foreign-Device-Table-Ack"), (8, "Delete-Foreign-Device-Table-Entry"), (9, "Distribute-Broadcast-To-Network"), (10, "Original-Unicast-NPDU"), (11, "Original-Broadcast-NPDU"), (12, "Secured-BVLL")]);
    BVLC_LENGTH = uint("bvlc.length", "BVLC-Length");
    BACAPP_PROPERTY_IDENTIFIER = uint("bacapp.property_identifier", "Property Identifier").vals(&[(0, "acked-transitions"), (1, "ack-required"), (2, "action"), (3, "action-text"), (4, "active-text"), (5, "active-vt-sessions"), (6, "alarm-value"), (7, "alarm-values"), (8, "all"), (9, "all-writes-successful"), (10, "apdu-segment-timeout"), (11, "apdu-timeout"), (12, "application-software-version"), (13, "archive"), (14, "bias"), (15, "change-of-state-count"), (16, "change-of-state-time"), (17, "notification-class"), (19, "controlled-variable-reference"), (20, "controlled-variable-units"), (21, "controlled-variable-value"), (22, "cov-increment"), (23, "date-list"), (24, "daylight-savings-status"), (25, "deadband"), (26, "derivative-constant"), (27, "derivative-constant-units"), (28, "description"), (29, "description-of-halt"), (30, "device-address-binding"), (31, "device-type"), (32, "effective-period"), (33, "elapsed-active-time"), (34, "error-limit"), (35, "event-enable"), (36, "event-state"), (37, "event-type"), (38, "exception-schedule"), (39, "fault-values"), (40, "feedback-value"), (41, "file-access-method"), (42, "file-size"), (43, "file-type"), (44, "firmware-revision"), (45, "high-limit"), (46, "inactive-text"), (47, "in-process"), (48, "instance-of"), (49, "integral-constant"), (50, "integral-constant-units"), (51, "issue-confirmed-notifications"), (52, "limit-enable"), (53, "list-of-group-members"), (54, "list-of-object-property-references"), (55, "list-of-session-keys"), (56, "local-date"), (57, "local-time"), (58, "location"), (59, "low-limit"), (60, "manipulated-variable-reference"), (61, "maximum-output"), (62, "max-apdu-length-accepted"), (63, "max-info-frames"), (64, "max-master"), (65, "max-pres-value"), (66, "minimum-off-time"), (67, "minimum-on-time"), (68, "minimum-output"), (69, "min-pres-value"), (70, "model-name"), (71, "modification-date"), (72, "notify-type"), (73, "number-of-APDU-retries"), (74, "number-of-states"), (75, "object-identifier"), (76, "object-list"), (77, "object-name"), (78, "object-property-reference"), (79, "object-type"), (80, "optional"), (81, "out-of-service"), (82, "output-units"), (83, "event-parameters"), (84, "polarity"), (85, "present-value"), (86, "priority"), (87, "priority-array"), (88, "priority-for-writing"), (89, "process-identifier"), (90, "program-change"), (91, "program-location"), (92, "program-state"), (93, "proportional-constant"), (94, "proportional-constant-units"), (95, "protocol-conformance-class"), (96, "protocol-object-types-supported"), (97, "protocol-services-supported"), (98, "protocol-version"), (99, "read-only"), (100, "reason-for-halt"), (101, "recipient"), (102, "recipient-list"), (103, "reliability"), (104, "relinquish-default"), (105, "required"), (106, "resolution"), (107, "segmentation-supported"), (108, "setpoint"), (109, "setpoint-reference"), (110, "state-text"), (111, "status-flags"), (112, "system-status"), (113, "time-delay"), (114, "time-of-active-time-reset"), (115, "time-of-state-count-reset"), (116, "time-synchronization-recipients"), (117, "units"), (118, "update-interval"), (119, "utc-offset"), (120, "vendor-identifier"), (121, "vendor-name"), (122, "vt-classes-supported"), (123, "weekly-schedule"), (124, "attempted-samples"), (125, "average-value"), (126, "buffer-size"), (127, "client-cov-increment"), (128, "cov-resubscription-interval"), (129, "current-notify-time"), (130, "event-time-stamps"), (131, "log-buffer"), (132, "log-device-object-property"), (133, "enable"), (134, "log-interval"), (135, "maximum-value"), (136, "minimum-value"), (137, "notification-threshold"), (138, "previous-notify-time"), (139, "protocol-revision"), (140, "records-since-notification"), (141, "record-count"), (142, "start-time"), (143, "stop-time"), (144, "stop-when-full"), (145, "total-record-count"), (146, "valid-samples"), (147, "window-interval"), (148, "window-samples"), (149, "maximum-value-timestamp"), (150, "minimum-value-timestamp"), (151, "variance-value"), (152, "active-cov-subscriptions"), (153, "backup-failure-timeout"), (154, "configuration-files"), (155, "database-revision"), (156, "direct-reading"), (157, "last-restore-time"), (158, "maintenance-required"), (159, "member-of"), (160, "mode"), (161, "operation-expected"), (162, "setting"), (163, "silenced"), (164, "tracking-value"), (165, "zone-members"), (166, "life-safety-alarm-values"), (167, "max-segments-accepted"), (168, "profile-name"), (371, "property-list")]);
    BACAPP_PRESENT_VALUE_REAL = float("bacapp.present_value.real", "Present Value (real)");
    BACAPP_ERROR_CLASS = uint("bacapp.error_class", "Error Class").vals(&[(0, "device"), (1, "object"), (2, "property"), (3, "resources"), (4, "security"), (5, "services"), (6, "vt"), (7, "communication")]);
    BACAPP_ERROR_CODE = uint("bacapp.error_code", "Error Code");
    BACAPP_VENDOR_IDENTIFIER = uint("bacapp.vendor_identifier", "Vendor Identifier");
    BACAPP_LVT = uint("bacapp.LVT", "Length Value Type");
    BACAPP_DEVICEIDENTIFIER = uint("bacapp.deviceIdentifier", "Device Identifier");
    BACAPP_OBJECTIDENTIFIER = uint("bacapp.objectIdentifier", "Object Identifier");
    BACAPP_OBJECT_NAME = string("bacapp.object_name", "Object Name");
    BACAPP_UNCONFIRMED_SERVICE = uint("bacapp.unconfirmed_service", "Unconfirmed Service Choice").vals(&[(0, "i-Am"), (1, "i-Have"), (2, "unconfirmedCOVNotification"), (3, "unconfirmedEventNotification"), (4, "unconfirmedPrivateTransfer"), (5, "unconfirmedTextMessage"), (6, "timeSynchronization"), (7, "who-Has"), (8, "who-Is"), (9, "utcTimeSynchronization"), (10, "writeGroup"), (11, "unconfirmedCovNotificationMultiple"), (12, "unconfirmedAuditNotification"), (13, "who-am-I"), (14, "you-are")]);
    BACAPP_REJECT_REASON = uint("bacapp.reject_reason", "Reject Reason").vals(&[(0, "other"), (1, "buffer-overflow"), (2, "inconsistent-parameters"), (3, "invalid-parameter-data-type"), (4, "invalid-tag"), (5, "missing-required-parameter"), (6, "parameter-out-of-range"), (7, "too-many-arguments"), (8, "undefined-enumeration"), (9, "unrecognized-service")]);
    BACAPP_ABORT_REASON = uint("bacapp.abort_reason", "Abort Reason").vals(&[(0, "other"), (1, "buffer-overflow"), (2, "invalid-apdu-in-this-state"), (3, "preempted-by-higher-priority-task"), (4, "segmentation-not-supported"), (5, "security-error"), (6, "insufficient-security"), (7, "window-size-out-of-range"), (8, "application-exceeded-reply-time"), (9, "out-of-resources"), (10, "tsm-timeout"), (11, "apdu-too-long")]);
    BACAPP_CONFIRMED_SERVICE = uint("bacapp.confirmed_service", "Service Choice").vals(&[(0, "acknowledgeAlarm"), (1, "confirmedCOVNotification"), (2, "confirmedEventNotification"), (3, "getAlarmSummary"), (4, "getEnrollmentSummary"), (5, "subscribeCOV"), (6, "atomicReadFile"), (7, "atomicWriteFile"), (8, "addListElement"), (9, "removeListElement"), (10, "createObject"), (11, "deleteObject"), (12, "readProperty"), (13, "readPropertyConditional"), (14, "readPropertyMultiple"), (15, "writeProperty"), (16, "writePropertyMultiple"), (17, "deviceCommunicationControl"), (18, "confirmedPrivateTransfer"), (19, "confirmedTextMessage"), (20, "reinitializeDevice"), (21, "vtOpen"), (22, "vtClose"), (23, "vtData"), (24, "authenticate"), (25, "requestKey"), (26, "readRange"), (27, "lifeSafetyOperation"), (28, "subscribeCOVProperty"), (29, "getEventInformation"), (30, "subscribeCovPropertyMultiple"), (31, "confirmedCovNotificationMultiple"), (32, "confirmedAuditNotification"), (33, "auditLogQuery")]);
    ENIP_LSR_SERVICENAME = string("enip.lsr.servicename", "Name of Service");
    CIP_CLASS = hex("cip.class", "Class", 2).vals(CLASSES);
    CIP_CLASS16 = hex("cip.class", "Class", 4).vals(CLASSES);
    CIP_CLASS32 = hex("cip.class", "Class", 8).vals(CLASSES);
    CIP_INSTANCE = hex("cip.instance", "Instance", 2);
    CIP_INSTANCE16 = hex("cip.instance", "Instance", 4);
    CIP_INSTANCE32 = hex("cip.instance", "Instance", 8);
    CIP_MEMBER = hex("cip.member", "Member", 2);
    CIP_MEMBER16 = hex("cip.member", "Member", 4);
    CIP_MEMBER32 = hex("cip.member", "Member", 8);
    CIP_CONNPOINT = hex("cip.connpoint", "Connection Point", 2);
    CIP_CONNPOINT16 = hex("cip.connpoint", "Connection Point", 4);
    CIP_CONNPOINT32 = hex("cip.connpoint", "Connection Point", 8);
    CIP_ATTRIBUTE = uint("cip.attribute", "Attribute");
    CIP_ATTRIBUTE16 = uint("cip.attribute", "Attribute");
    CIP_ATTRIBUTE32 = uint("cip.attribute", "Attribute");
    CIP_SERVICEID = hex("cip.serviceid", "Service ID", 2);
    CIPCM = proto("cipcm", "CIP Connection Manager", "CIP CM");
    CIP_CM_TIMEOUT = uint("cip.cm.timeout", "Actual Time Out");
    CIP_CM_OT_NET_PARAMS = hex("cip.cm.ot_net_params", "O->T Network Connection Parameters", 8);
    CIP_CM_TO_NET_PARAMS = hex("cip.cm.to_net_params", "T->O Network Connection Parameters", 8);
    CIP_CM_OT_PARAMS16 = hex("cip.cm.ot_net_params", "O->T Network Connection Parameters", 4);
    CIP_CM_TO_PARAMS16 = hex("cip.cm.to_net_params", "T->O Network Connection Parameters", 4);
}

static CLASSES: &[(u64, &str)] = &[(1, "Identity"), (2, "Message Router"), (3, "DeviceNet"), (4, "Assembly"), (5, "Connection"), (6, "Connection Manager"), (7, "Register"), (8, "Discrete Input Point"), (9, "Discrete Output Point"), (10, "Analog Input Point"), (11, "Analog Output Point"), (0x37, "File"), (0x43, "Time Sync"), (0x47, "Device Level Ring (DLR)"), (0x48, "QoS"), (0x4e, "Base Energy"), (0x56, "PRP/HSR Protocol"), (0x57, "PRP/HSR Nodes Table"), (0x5d, "CIP Security"), (0x5e, "EtherNet/IP Security"), (0x5f, "Certificate Management"), (0x63, "Ingress Egress"), (0xf0, "ControlNet"), (0xf3, "Connection Configuration"), (0xf4, "Port"), (0xf5, "TCP/IP Interface"), (0xf6, "Ethernet Link"), (0x109, "LLDP Management"), (0x10a, "LLDP Data Table")];
static CM_SVC: &[(u64, &str)] = &[(0x4e, "Forward Close"), (0x52, "Unconnected Send"), (0x54, "Forward Open"), (0x56, "Get Connection Data"), (0x57, "Search Connection Data"), (0x5a, "Get Connection Owner"), (0x5b, "Large Forward Open")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&BVLC, bvlc).on(&[On(Udp, 47808)]),
    Dissector::new(&BACNET, npdu).on(&[On(Llc, 0x82)]),
    Dissector::new(&BACAPP, apdu),
    Dissector::new(&ENIP, enip).on(&[On(Tcp, 44818), On(Udp, 44818)]).frame(|d| if d.len() < 4 { Frame::Need(4) } else if d[1] != 0 { Frame::Reject } else { Frame::Pdu(u16::from_le_bytes([d[2], d[3]]) as usize + 24) }),
    Dissector::new(&CIPIO, enip_io).on(&[On(Udp, 2222)]),
    Dissector::new(&CIP, cip),
] };

fn nak(v: u64, v6: bool) -> &'static str {
    match (v, v6) {
        (0, _) => "Successful completion", (0x10, false) => "Write-Broadcast-Distribution-Table NAK", (0x20, false) => "Read-Broadcast-Distribution-Table NAK", (0x30, false) => "Register-Foreign-Device NAK",
        (0x40, false) => "Read-Foreign-Device-Table NAK", (0x50, false) => "Delete-Foreign-Device-Table-Entry NAK", (0x60, false) => "Distribute-Broadcast-To-Network NAK", (0x30, true) => "Address-Resolution NAK",
        (0x60, true) => "Virtual-Address-Resolution NAK", (0x90, true) => "Register-Foreign-Device NAK", (0xa0, true) => "Delete-Foreign-Device-Table-Entry NAK", (0xc0, true) => "Distribute-Broadcast-To-Network NAK", _ => "Unknown",
    }
}
fn bvlc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, f, l) = (b.u8(0)?, b.u8(1)?, b.be16(2)? as usize); let v6 = t == 0x82; if !(t == 0x81 || v6) { cx.data(b); return Ok(()); }
    let h = if v6 { match f { 0 | 9 => 9, 1 | 3 | 5 | 6 | 7 => 10, 2 | 12 => 7, 4 | 8 => 28, 10 => 25, _ => 4 } } else { match f { 4 => 10, 9..=11 => 4, _ => l.max(4) } };
    let ly = cx.layer(&BVLC, b, h.min(b.len())); let _ = ly;
    let fd = if v6 { &BVLC_FUNCTION_IPV6 } else { &BVLC_FUNCTION }; info!(cx, "BACnet Virtual Link Control BVLC Function {} ", fd.lookup(f as u64).unwrap_or("unknown"));
    seq(cx, b, 0, &[(&BVLC_TYPE, 1)])?; cx.be(fd, b, 1, 1)?; let bl = if v6 { l } else if matches!(f, 4 | 9..=11) { h } else { l }; cx.add(&BVLC_LENGTH, b, 2, 2, Value::U(bl as u64)); let x = last(cx); label!(cx, x, "BVLC-Length: {bl} of {} bytes BACnet packet length", b.len());
    let res = |cx: &mut Cx<'a>, o: usize| -> R { seq(cx, b, o, &[(&BVLC_RESULT, 2)])?; let (n, v) = (last(cx), b.be16(o)?); label!(cx, n, "Result: {} (0x{v:04x})", nak(v as u64, v6)); Ok(()) };
    if !v6 {
        match f {
            0 => res(cx, 4)?, 1 | 3 => { let mut o = 4; while o + 10 <= l.min(b.len()) { seq(cx, b, o, &[(&BVLC_BDT_IP, 4), (&BVLC_BDT_PORT, 2), (&BVLC_BDT_MASK, 4)])?; o += 10; } }
            4 => { seq(cx, b, 4, &[(&BVLC_FWD_IP, 4), (&BVLC_FWD_PORT, 2)])?; } 5 => { seq(cx, b, 4, &[(&BVLC_REG_TTL, 2)])?; }
            7 => { let mut o = 4; while o + 10 <= l.min(b.len()) { seq(cx, b, o, &[(&BVLC_FDT_IP, 4), (&BVLC_FDT_PORT, 2), (&BVLC_FDT_TTL, 2), (&BVLC_FDT_TIMEOUT, 2)])?; o += 10; } } 8 => { seq(cx, b, 4, &[(&BVLC_FDT_IP, 4), (&BVLC_FDT_PORT, 2)])?; } _ => {}
        }
        if !matches!(f, 4 | 9..=11) { return Ok(()); }
    } else {
        if !matches!(f, 11 | 13..) { seq(cx, b, 4, &[(&BVLC_VIRTUAL_SOURCE, 3)])?; }
        match f { 0 => res(cx, 7)?, 1 | 3 | 5 | 6 | 7 => { seq(cx, b, 7, &[(&BVLC_VIRTUAL_DEST, 3)])?; } 4 => { seq(cx, b, 7, &[(&BVLC_VIRTUAL_DEST, 3), (&BVLC_ORIG_SOURCE_ADDR, 16), (&BVLC_ORIG_SOURCE_PORT, 2)])?; } 8 => { seq(cx, b, 7, &[(&BVLC_ORIG_SOURCE_ADDR, 16), (&BVLC_ORIG_SOURCE_PORT, 2)])?; } 9 => { seq(cx, b, 7, &[(&BVLC_REG_TTL, 2)])?; } 10 => { seq(cx, b, 7, &[(&BVLC_FDT_IPV6, 16), (&BVLC_FDT_PORT, 2)])?; } _ => {} }
        if !matches!(f, 1 | 2 | 8 | 12) { return Ok(()); }
        let h = if f == 8 { 25 } else { h }; cx.set_len(ly, h); if b.len() > h { cx.call(npdu, b.at(h)); } return Ok(());
    }
    if b.len() > h { cx.call(npdu, b.at(h)); } Ok(())
}
fn mac_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, src: bool) -> R<usize> {
    let n = b.u8(o + 2)? as usize; if src { seq(cx, b, o, &[(&BACNET_SNET, 2), (&BACNET_SLEN, 1)])?; } else { seq(cx, b, o, &[(&BACNET_DNET, 2), (&BACNET_DLEN, 1)])?; } let o = o + 3;
    match (n, src) { (0, _) => {} (6, true) => { seq(cx, b, o, &[(&BACNET_SADR_ETH, 6)])?; } (6, false) => { seq(cx, b, o, &[(&BACNET_DADR_ETH, 6)])?; } (1, true) => { seq(cx, b, o, &[(&BACNET_SADR_MSTP, 1)])?; } (1, false) => { seq(cx, b, o, &[(&BACNET_DADR_MSTP, 1)])?; } (_, true) => { seq(cx, b, o, &[(&BACNET_SADR_TMP, n)])?; } _ => { seq(cx, b, o, &[(&BACNET_DADR_TMP, n)])?; } }
    Ok(o + n)
}
fn npdu<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let c = b.u8(1)?; let ly = cx.layer(&BACNET, b, b.len()); seq(cx, b, 0, &[(&BACNET_VERSION, 1), (&BACNET_CONTROL, 1)])?; cx.open();
    cx.flags(b, 1, 1, &[(&BACNET_CONTROL_NET, 0x80), (&BACNET_CONTROL_RES1, 0x40), (&BACNET_CONTROL_DEST, 0x20), (&BACNET_CONTROL_RES2, 0x10), (&BACNET_CONTROL_SRC, 0x8), (&BACNET_CONTROL_EXPECT, 0x4), (&BACNET_CONTROL_PRIO_HIGH, 0x2), (&BACNET_CONTROL_PRIO_LOW, 0x1)])?; cx.close();
    let mut o = 2; if c & 32 != 0 { o = mac_addr(cx, b, o, false)?; } if c & 8 != 0 { o = mac_addr(cx, b, o, true)?; } if c & 32 != 0 { o = seq(cx, b, o, &[(&BACNET_HOPC, 1)])?; }
    if c & 128 == 0 { cx.set_len(ly, o); if b.len() > o { cx.call(apdu, b.at(o)); } return Ok(()); }
    let t = b.u8(o)?; let nm = BACNET_MESGTYP.lookup(t as u64).unwrap_or(if t < 128 { "Reserved for Use by ASHRAE" } else { "Vendor Proprietary Message" }); info!(cx, "{nm}");
    seq(cx, b, o, &[(&BACNET_MESGTYP, 1)])?; let x = last(cx); label!(cx, x, "Network Layer Message Type: {nm} (0x{t:02x})"); o += 1; if t >= 128 { o = seq(cx, b, o, &[(&BACNET_VENDOR, 2)])?; }
    match t {
        2 => { seq(cx, b, o, &[(&BACNET_DNET, 2), (&BACNET_PERF, 1)])?; } 3 => { seq(cx, b, o, &[(&BACNET_REJECTREASON, 1), (&BACNET_DNET, 2)])?; } 8 => { seq(cx, b, o, &[(&BACNET_DNET, 2), (&BACNET_TERM_TIME_VALUE, 1)])?; } 9 => { seq(cx, b, o, &[(&BACNET_DNET, 2)])?; } 0x13 => { seq(cx, b, o, &[(&BACNET_DNET, 2), (&BACNET_NETNO_STATUS, 1)])?; }
        0 | 1 | 4 | 5 => while o + 2 <= b.len() { o = seq(cx, b, o, &[(&BACNET_DNET, 2)])?; },
        6 | 7 => if b.len() > o { let n = b.u8(o)?; o = seq(cx, b, o, &[(&BACNET_RPORTNUM, 1)])?; for _ in 0..n { let l = b.u8(o + 3)? as usize; o = seq(cx, b, o, &[(&BACNET_DNET, 2), (&BACNET_PORTID, 1), (&BACNET_PINFOLEN, 1)])?; if l > 0 { o = seq(cx, b, o, &[(&BACNET_PINFO, l)])?; } } },
        _ => if b.len() > o { cx.data(b.at(o)); info!(cx, "{nm}"); cx.protocol = "BACnet-NPDU"; }
    }
    Ok(())
}

/// Meaning of a context tag for a service, by nesting depth: device identifier, object identifier or property identifier.
#[derive(PartialEq, Clone, Copy)]
enum Role { Dev, Obj, Prop, Other }
fn role(conf: bool, ack: bool, sv: u8, stack: &[u8], t: u8) -> Role {
    use Role::*;
    let cov = conf && sv == 1 || !conf && sv == 2; let many = conf && sv == 31 || !conf && sv == 11; let ev = conf && sv == 2 || !conf && sv == 3;
    match (stack, t) { ([], 1) if cov || many => return Dev, ([], 1 | 2) if ev => return Obj, ([], 2) if cov => return Obj, ([4], 0) if cov => return Prop, ([4], 0) if many => return Obj, ([4, 1], 0) if many => return Prop, ([], 0) if conf && sv == 19 || !conf && sv == 5 => return Dev, _ => {} }
    if !conf { return if sv == 7 && stack.is_empty() && t == 2 { Obj } else { Other }; }
    match (sv, stack, t) {
        (0 | 5 | 28, [], 1) | (8 | 9 | 12 | 14 | 15 | 16 | 26, [], 0) | (10, [0], 1) | (27, [], 3) | (29, [0], 0) => Obj, (4, [1, 0], 0) => Dev,
        (8 | 9 | 12 | 15 | 26, [], 1) | (16, [1], 0) | (28, [4], 0) | (10, [1], 0) => Prop, (14, [1], 0) if !ack => Prop, (14, [1], 2) if ack => Prop, _ => Other,
    }
}
fn be_n(d: &[u8]) -> u64 { d.iter().take(8).fold(0, |a, &x| a << 8 | x as u64) }
fn objname(v: u32) -> String { let t = v >> 22; match BACAPP_OBJECTTYPE.lookup(t as u64) { Some(s) => format!("{s},{}", v & 0x3fffff), None => format!("({t}) {},{}", if t < 128 { "Reserved for Use by ASHRAE" } else { "Vendor Proprietary Value" }, v & 0x3fffff) } }
fn propname(v: u64) -> String { match BACAPP_PROPERTY_IDENTIFIER.lookup(v) { Some(s) => s.into(), None => format!("({v}) {}", if v < 512 { "Reserved for Use by ASHRAE" } else { "Vendor Proprietary Value" }) } }
fn text_val(d: &[u8]) -> String { match d.split_first() { Some((4, r)) => r.chunks(2).filter(|c| c.len() == 2).map(|c| char::from_u32(u16::from_be_bytes([c[0], c[1]]) as u32).unwrap_or('\u{fffd}')).collect(), Some((5, r)) => r.iter().map(|&c| c as char).collect(), Some((_, r)) => String::from_utf8_lossy(r).into_owned(), None => String::new() } }

/// Walks the tagged parameters of a service.
fn tags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, conf: bool, ack: bool, sv: u8, err: bool) -> R {
    let mut st: Vec<u8> = vec![]; let pt = matches!((conf, sv), (true, 18) | (false, 4)); let hush = conf && matches!(sv, 8 | 9 | 14 | 16); let (mut prop, mut nth, mut err_n) = (None::<u64>, 0, 0);
    while o < b.len() {
        let t = b.u8(o)?; let (ctx, mut num, lv, start) = (t & 8 != 0, t >> 4, (t & 7) as usize, o); o += 1; if num == 15 { num = b.u8(o)?; o += 1; }
        let named = ctx && lv >= 6; let mut n = if named { 0 } else { lv }; let mut lvt = o - 1;
        if !named && lv == 5 { lvt = o; n = b.u8(o)? as usize; o += 1; if n == 254 { n = b.be16(o)? as usize; o += 2; } else if n == 255 { n = b.be32(o)? as usize; o += 4; } }
        let boolean = !ctx && num == 1 && lv < 5; let len = if boolean { 0 } else { n }; let d = b.bytes(o, len)?; let v = be_n(d);
        let r = if ctx && !named { if err { Role::Other } else { role(conf, ack, sv, &st, num) } } else if !ctx && num == 12 { Role::Obj } else { Role::Other };
        let mut post: Option<(&'static Field, Value<'a>)> = None; let mut kids = false; let mut oname = None;
        if named { if lv == 6 { text!(cx, b, start, o - start, "{{[{num}]"); } else { text!(cx, b, start, o - start, "}}[{num}]"); } }
        else if matches!(r, Role::Obj | Role::Dev) && len == 4 { kids = true; text!(cx, b, start, o + len - start, "{} Identifier: {}", if r == Role::Dev { "Device" } else { "Object" }, objname(v as u32).replace(',', ", ")); }
        else if r == Role::Prop { prop = Some(v); text!(cx, b, start, o + len - start, "Property Identifier: {} ({v})", propname(v)); if !hush { info_add!(cx, "{} ", propname(v)); } post = Some((&BACAPP_PROPERTY_IDENTIFIER, Value::U(v))); }
        else if ctx { text!(cx, b, start, o + len - start, "Context value [{num}]: {}", if len <= 8 { v.to_string() } else { format!("{len} bytes") }); if !conf && sv == 8 { info_add!(cx, "{v} "); } if pt && num < 2 && (st.is_empty() || err && st.len() == 1) { info_add!(cx, "{}={v} ", ["V", "SN"][num as usize]); } }
        else {
            let s = match num {
                0 => "Null".into(), 1 => if n != 0 { "TRUE".into() } else { "FALSE".to_string() }, 2 | 9 => v.to_string(), 3 => { let k = 64 - 8 * len.min(8) as u32; (((v << (k & 63)) as i64) >> (k & 63)).to_string() }
                4 if len == 4 => { let f = f32::from_bits(v as u32) as f64; if prop == Some(85) { post = Some((&BACAPP_PRESENT_VALUE_REAL, Value::F(f))); } format!("{f}") } 5 if len == 8 => format!("{}", f64::from_bits(v)),
                7 => { let s = text_val(d); if prop == Some(77) || !conf && sv == 1 { oname = Some(s.clone()); } format!("'{s}'") }
                10 if len == 4 => format!("{:04}-{:02}-{:02}", 1900 + d[0] as u32, d[1], d[2]), 11 if len == 4 => format!("{:02}:{:02}:{:02}.{}", d[0], d[1], d[2], d[3]), _ => d.iter().map(|x| format!("{x:02x}")).collect(),
            };
            text!(cx, b, start, o + len - start, "{}: {s}", BACAPP_APPLICATION_TAG_NUMBER.lookup(num as u64).unwrap_or("Reserved for Use by ASHRAE"));
            if err && num == 9 && err_n < 2 { post = Some((if err_n == 0 { &BACAPP_ERROR_CLASS } else { &BACAPP_ERROR_CODE }, Value::U(v))); err_n += 1; }
            if !conf && sv == 0 && nth == 3 { post = Some((&BACAPP_VENDOR_IDENTIFIER, Value::U(v))); }
        }
        cx.open();
        if !named { if ctx { text!(cx, b, start, o - start, "Context Tag: {num}, Length/Value/Type: {n}"); } else { text!(cx, b, start, o - start, "Application Tag: {}, Length/Value/Type: {n}", name(&BACAPP_APPLICATION_TAG_NUMBER, num as u64)); } cx.open(); }
        cx.flags(b, start, 1, &[(&BACAPP_TAG_CLASS, 0x8)])?; if ctx { cx.flags(b, start, 1, &[(&BACAPP_CONTEXT_TAG_NUMBER, 0xf0)])?; } else { cx.flags(b, start, 1, &[(&BACAPP_APPLICATION_TAG_NUMBER, 0xf0)])?; } if t >> 4 == 15 { seq(cx, b, start + 1, &[(&BACAPP_EXTENDED_TAG_NUMBER, 1)])?; }
        if named || lv == 5 { cx.flags(b, start, 1, &[(&BACAPP_NAMED_TAG, 0x7)])?; } if !named { cx.add(&BACAPP_LVT, b, lvt, 1, Value::U(n as u64)); cx.close(); }
        if kids { let f = if r == Role::Dev { &BACAPP_DEVICEIDENTIFIER } else { &BACAPP_OBJECTIDENTIFIER }; cx.be(f, b, o, 4)?; cx.open(); cx.flags(b, o, 4, &[(&BACAPP_OBJECTTYPE, 0xffc00000), (&BACAPP_INSTANCE_NUMBER, 0x3fffff)])?; cx.close(); if !hush { info_add!(cx, "{} ", objname(v as u32)); } }
        if let Some(s) = oname { cx.add_str(&BACAPP_OBJECT_NAME, b, o, len, &s); } if let Some((f, v)) = post { cx.add(f, b, o, len, v); } cx.close();
        o += len; if named { if lv == 6 { st.push(num); if st.len() > 32 { return Err(Short); } } else { st.pop(); } } nth += 1;
    }
    Ok(())
}
fn apdu<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(0)?; cx.layer(&BACAPP, b, b.len()); let k = t >> 4; let Some(kn) = BACAPP_TYPE.lookup(k as u64) else { info!(cx, "# unknown APDU #"); cx.flags(b, 0, 1, &[(&BACAPP_TYPE, 0xf0)])?; if b.len() > 1 { quiet(cx, |cx| cx.data(b.at(1))); } return Ok(()); };
    info!(cx, "{kn:<16}"); cx.flags(b, 0, 1, &[(&BACAPP_TYPE, 0xf0)])?; let seg = matches!(k, 0 | 3) && t & 8 != 0;
    let svc = |cx: &mut Cx<'a>, f: &'static Field, o: usize, id: Option<u8>| -> R<u8> {
        let v = b.u8(o)?; cx.be(f, b, o, 1)?; let v = if f.lookup(v as u64).is_some() { v } else { 255 }; info_add!(cx, "{}", f.lookup(v as u64).unwrap_or("unknown service")); if let Some(i) = id { info_add!(cx, "[{i:3}]"); } info_add!(cx, " "); Ok(v)
    };
    let mut o = 1;
    match k {
        0 => { cx.flags(b, 0, 1, &[(&BACAPP_PDUFLAGS, 0xf)])?; cx.open(); cx.flags(b, 0, 1, &[(&BACAPP_SEGMENTED_REQUEST, 0x8), (&BACAPP_MORE_SEGMENTS, 0x4), (&BACAPP_SA, 0x2)])?; cx.close(); cx.flags(b, 1, 1, &[(&BACAPP_RESPONSE_SEGMENTS, 0x70), (&BACAPP_MAX_ADPU_SIZE, 0xf)])?; o = 2; }
        1 => { let s = svc(cx, &BACAPP_UNCONFIRMED_SERVICE, 1, None)?; return if s == 255 { Ok(()) } else { tags(cx, b, 2, false, false, s, false) }; }
        3 => { cx.flags(b, 0, 1, &[(&BACAPP_PDUFLAGS, 0xf)])?; cx.open(); cx.flags(b, 0, 1, &[(&BACAPP_SEGMENTED_REQUEST, 0x8), (&BACAPP_MORE_SEGMENTS, 0x4)])?; cx.close(); }
        4 => { cx.flags(b, 0, 1, &[(&BACAPP_NAK, 0x2), (&BACAPP_SRV, 0x1)])?; seq(cx, b, 1, &[(&BACAPP_INVOKE_ID, 1), (&BACAPP_SEQUENCE_NUMBER, 1), (&BACAPP_WINDOW_SIZE, 1)])?; return Ok(()); }
        7 => { cx.flags(b, 0, 1, &[(&BACAPP_SRV, 0x1)])?; } _ => {}
    }
    let id = b.u8(o)?; o = seq(cx, b, o, &[(&BACAPP_INVOKE_ID, 1)])?;
    if k >= 6 { let f = if k == 6 { &BACAPP_REJECT_REASON } else { &BACAPP_ABORT_REASON }; let v = b.u8(o)?; let s = f.lookup(v as u64).map(str::to_string).unwrap_or_else(|| format!("({v}) {}", if v < 64 { "Reserved for Use by ASHRAE" } else { "Vendor Proprietary Value" })); cx.be(f, b, o, 1)?; info_add!(cx, "{s}[{id:3}] "); return Ok(()); }
    let mut first = true; if seg { first = b.u8(o)? == 0; o = seq(cx, b, o, &[(&BACAPP_SEQUENCE_NUMBER, 1), (&BACAPP_WINDOW_SIZE, 1)])?; }
    let s = svc(cx, &BACAPP_CONFIRMED_SERVICE, o, Some(id))?; o += 1; if k == 2 || s == 255 || o >= b.len() { return Ok(()); }
    if seg && (!first || t & 4 != 0) { text!(cx, b, o, b.len() - o, "Segment data ({} bytes)", b.len() - o); return Ok(()); }
    tags(cx, b, o, true, k == 3, s, k == 5)
}

fn enip_io<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let ly = cx.layer(&ENIP, b, b.len()); label!(cx, ly, "EtherNet/IP (Industrial Protocol)"); cpf(cx, b, 0, true) }
fn enip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, s) = (b.le16(0)?, b.le32(4)?); let ly = cx.layer(&ENIP, b, b.len()); let n = 24 + b.le16(2)? as usize;
    let cn = ENIP_COMMAND.lookup(c as u64).map(str::to_string).unwrap_or_else(|| format!("Unknown Command (0x{c:04x})")); label!(cx, ly, "EtherNet/IP (Industrial Protocol), Session: 0x{s:08X}, {cn}");
    let dir = if cx.dport == cx.sport { 2 } else if cx.dport == Some(44818) { 0 } else if cx.sport == Some(44818) { 1 } else { 2 };
    info!(cx, "{cn} ({})", ["Req", "Rsp", "?"][dir]); if matches!(c, 0x65 | 0x66) { info_add!(cx, ", Session: 0x{s:08X}"); }
    text!(cx, b, 0, 24, "Encapsulation Header"); cx.open(); seq_le(cx, b, 0, &[(&ENIP_COMMAND, 2), (&ENIP_LENGTH, 2), (&ENIP_SESSION, 4), (&ENIP_STATUS, 4)])?; if c == 0x63 && dir == 0 { seq_le(cx, b, 12, &[(&ENIP_LISTID_DELAY, 2)])?; } else { seq(cx, b, 12, &[(&ENIP_CONTEXT, 8)])?; } seq_le(cx, b, 20, &[(&ENIP_OPTIONS, 4)])?; cx.close();
    if n <= 24 { return Ok(()); } let b = b.sub(0, n); text!(cx, b, 24, n - 24, "Command Specific Data"); cx.open();
    let r = match c {
        0x65 => (|| { seq_le(cx, b, 24, &[(&ENIP_RS_VERSION, 2), (&ENIP_RS_FLAGS, 2)])?; Ok(()) })(),
        0x6f | 0x70 => (|| { if c == 0x6f { seq_le(cx, b, 24, &[(&ENIP_SRRD_IFACE, 4), (&ENIP_TIMEOUT, 2)])?; } else { seq_le(cx, b, 24, &[(&ENIP_SUD_IFACE, 4), (&ENIP_TIMEOUT, 2)])?; } cpf(cx, b, 30, false) })(),
        4 | 0x63 | 0x64 => cpf(cx, b, 24, false), _ => (|| { seq(cx, b, 24, &[(&ENIP_ENCAP_DATA, n-24)])?; Ok(()) })(),
    };
    r
}
/// Common packet format: a counted list of typed items, the last of which usually carries CIP.
fn cpf<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, io: bool) -> R {
    let n = b.le16(o)?; o = seq_le(cx, b, o, &[(&ENIP_CPF_ITEMCOUNT, 2)])?; cx.open(); let (mut conn, mut sq) = (None, None); let mut inner = None;
    for _ in 0..n {
        let (t, l) = (b.le16(o)?, b.le16(o + 2)? as usize); seq_le(cx, b, o, &[(&ENIP_CPF_TYPEID, 2)])?; cx.open(); seq_le(cx, b, o + 2, &[(&ENIP_CPF_LENGTH, 2)])?; o += 4; let d = b.sub(o, l);
        match t {
            _ if l == 0 => {} 0xa1 => { conn = Some(d.le32(0)?); seq_le(cx, d, 0, &[(&ENIP_CPF_CAI_CONNID, 4)])?; } 0x8002 => { conn = Some(d.le32(0)?); sq = Some(d.le32(4)?); seq_le(cx, d, 0, &[(&ENIP_CPF_SAI_CONNID, 4), (&ENIP_CPF_SAI_SEQ, 4)])?; }
            0xb1 if !io => { seq_le(cx, d, 0, &[(&CIP_SEQ, 2)])?; inner = Some(d.at(2)); } 0xb1 => inner = Some(d), 0xb2 => inner = Some(d),
            0x0c => {
                seq_le(cx, d, 0, &[(&ENIP_ENCAPVER, 2)])?; sock(cx, d, 2)?; seq_le(cx, d, 18, &[(&ENIP_LIR_VENDOR, 2), (&ENIP_LIR_DEVTYPE, 2), (&ENIP_LIR_PRODCODE, 2)])?; let (ma, mi) = (d.u8(24)?, d.u8(25)?); seq(cx, d, 24, &[(&ENIP_LIR_REVISION, 2)])?; let x = last(cx); label!(cx, x, "Revision: {ma}.{mi:02}");
                seq_le(cx, d, 26, &[(&CIP_ID_STATUS, 2)])?; cx.open(); cx.flags_le(d, 26, 2, &[(&CIP_ID_OWNED, 0x1), (&CIP_ID_CONF, 0x4), (&CIP_ID_EXT, 0xf0), (&CIP_ID_MINOR_FAULT1, 0x100), (&CIP_ID_MINOR_FAULT2, 0x200), (&CIP_ID_MAJOR_FAULT1, 0x400), (&CIP_ID_MAJOR_FAULT2, 0x800), (&CIP_ID_EXT2, 0xf000)])?; cx.close();
                let k = d.u8(32)? as usize; seq_le(cx, d, 28, &[(&ENIP_LIR_SERIAL, 4), (&ENIP_LIR_NAMELEN, 1), (&ENIP_LIR_NAME, k), (&ENIP_LIR_STATE, 1)])?; info_add!(cx, ", {}", String::from_utf8_lossy(d.bytes(33, k)?));
            }
            0x86 => {
                seq_le(cx, d, 0, &[(&ENIP_SECURITY_PROFILES, 2)])?; cx.open(); cx.flags_le(d, 0, 2, &[(&ENIP_SECURITY_PROFILES_EIP_INTEGRITY, 0x1), (&ENIP_SECURITY_PROFILES_EIP_CONFIDENTIALITY, 0x2), (&ENIP_SECURITY_PROFILES_CIP_AUTHORIZATION, 0x4), (&ENIP_SECURITY_PROFILES_CIP_USER_AUTHENTICATION, 0x8), (&ENIP_SECURITY_PROFILES_RESOURCE_CONSTRAINED, 0x10), (&ENIP_SECURITY_PROFILES_RESERVED, 0xffe0)])?; cx.close();
                seq_le(cx, d, 2, &[(&ENIP_CIP_SECURITY_STATE, 1), (&ENIP_EIP_SECURITY_STATE, 1), (&ENIP_IANA_PORT_STATE_FLAGS, 1)])?; cx.open(); cx.flags(d, 4, 1, &[(&ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_TCP_44818, 0x1), (&ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_44818, 0x2), (&ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_2222, 0x4), (&ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_TCP_2221, 0x8), (&ENIP_SECURITY_PROFILES_IANA_PORT_STATE_FLAGS_UDP_2221, 0x10), (&ENIP_IANA_PORT_STATE_FLAGS_RESERVED, 0xe0)])?; cx.close();
            }
            0x100 => { seq_le(cx, d, 0, &[(&ENIP_ENCAPVER, 2), (&ENIP_LSR_CAPAFLAGS, 2)])?; cx.open(); cx.flags_le(d, 2, 2, &[(&ENIP_LSR_CAPAFLAGS_TCP, 0x20), (&ENIP_LSR_CAPAFLAGS_UDP, 0x100)])?; cx.close(); let s = d.bytes(4, l.saturating_sub(4).min(16))?; let k = s.iter().position(|&c| c == 0).unwrap_or(s.len()); let nm = String::from_utf8_lossy(&s[..k]).into_owned(); info_add!(cx, ", {nm}"); cx.add_str(&ENIP_LSR_SERVICENAME, d, 4, s.len(), &nm); }
            0x8000 | 0x8001 => sock(cx, d, 0)?, _ => { seq(cx, d, 0, &[(&ENIP_CPF_DATA, l)])?; }
        }
        cx.close(); o += l;
    }
    cx.close();
    if let Some(d) = inner {
        if io { cx.layer(&CIPIO, d, d.len()); info!(cx, "Connection: ID=0x{:08X}", conn.unwrap_or(0)); if let Some(s) = sq { info_add!(cx, ", SEQ={s:010}"); } if d.len() > 0 { seq(cx, d, 0, &[(&CIPIO_DATA, d.len())])?; } }
        else { cx.call(cip, d); }
    }
    Ok(())
}
fn sock<'a>(cx: &mut Cx<'a>, d: Buf<'a>, o: usize) -> R { text!(cx, d, o, 16, "Socket Address"); cx.open(); seq(cx, d, o, &[(&ENIP_SINFAMILY, 2), (&ENIP_SINPORT, 2), (&ENIP_SINADDR, 4), (&ENIP_SINZERO, 8)])?; cx.close(); Ok(()) }

/// Decodes a padded EPATH; returns the class and a description.
fn epath<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R<(Option<u32>, String)> {
    let (mut o, mut class, mut s) = (0, None, String::new()); let mut add = |x: String| { if !s.is_empty() { s += ", "; } s += &x; };
    while o < b.len() {
        let t = b.u8(o)?; let p = o; seq(cx, b, o, &[(&CIP_PATH_SEGMENT, 1)])?; let nd = last(cx); cx.open(); cx.flags(b, o, 1, &[(&CIP_PATH_SEGMENT_TYPE, 0xe0)])?;
        match t >> 5 {
            0 => {
                cx.flags(b, o, 1, &[(&CIP_EX_LINKADDRESS, 0x10), (&CIP_PORT, 0xf)])?; label!(cx, nd, "Path Segment: 0x{t:02x} (Port Segment)"); o += 1; let mut pt = (t & 15) as u16;
                let n = if t & 16 != 0 { let n = b.u8(o)? as usize; o = seq(cx, b, o, &[(&CIP_LINKADDRESS_SIZE, 1)])?; n } else { 1 }; if pt == 15 { pt = b.le16(o)?; o = seq_le(cx, b, o, &[(&CIP_PORT_EXTENDED, 2)])?; }
                if t & 16 != 0 { seq(cx, b, o, &[(&CIP_LINKADDRESS_STRING, n)])?; add(format!("Port: {pt}, Address: {}", String::from_utf8_lossy(b.bytes(o, n)?).trim_end_matches('\0'))); o += n; if o - p & 1 != 0 { o += 1; } } else { let a = b.u8(o)?; o = seq(cx, b, o, &[(&CIP_LINKADDRESS_BYTE, 1)])?; add(format!("Port: {pt}, Address: {a}")); }
            }
            1 => {
                let (lt, f) = (t >> 2 & 7, t & 3); cx.flags(b, o, 1, &[(&CIP_LOGICAL_SEGMENT_TYPE, 0x1c)])?;
                if t == 0x34 {
                    let (v, dt, c) = (b.le16(o + 2)?, b.le16(o + 4)?, b.u8(o + 8)?); seq_le(cx, b, o + 1, &[(&CIP_EKEY_FORMAT, 1), (&CIP_EKEY_VENDOR, 2), (&CIP_EKEY_DEVTYPE, 2), (&CIP_EKEY_PRODUCT_CODE, 2)])?;
                    text!(cx, b, o + 8, 1, "Compatibility: {}, Major Revision: {}", if c & 128 != 0 { "Bit Set" } else { "Bit Cleared" }, c & 127); cx.open(); cx.flags(b, o + 8, 1, &[(&CIP_EKEY_COMP_BIT, 0x80), (&CIP_EKEY_MAJOR_REV, 0x7f)])?; cx.close(); seq(cx, b, o + 9, &[(&CIP_EKEY_MINOR_REV, 1)])?;
                    label!(cx, nd, "Path Segment: 0x34 (Electronic Key Segment) (VendorID: 0x{v:04X}, DevTyp: 0x{dt:04X}, {}.{})", c & 127, b.u8(o + 9)?); add("[Key]".into()); o += 10;
                } else {
                    cx.flags(b, o, 1, &[(&CIP_LOGICAL_SEGMENT_FORMAT, 0x3)])?; let (a, n) = match f { 0 => (o + 1, 1), 1 => (o + 2, 2), 2 => (o + 2, 4), _ => return Err(Short) }; if lt == 7 { return Err(Short); }
                    let v = b.le(a, n)?; let fd: (&'static Field, &str, &str) = match lt { 0 => ([&CIP_CLASS, &CIP_CLASS16, &CIP_CLASS32][f as usize], "Class", "Class"), 1 => ([&CIP_INSTANCE, &CIP_INSTANCE16, &CIP_INSTANCE32][f as usize], "Instance", "Instance"), 2 => ([&CIP_MEMBER, &CIP_MEMBER16, &CIP_MEMBER32][f as usize], "Member", "Member"), 3 => ([&CIP_CONNPOINT, &CIP_CONNPOINT16, &CIP_CONNPOINT32][f as usize], "Connection Point", "Connection Point"), 4 => ([&CIP_ATTRIBUTE, &CIP_ATTRIBUTE16, &CIP_ATTRIBUTE32][f as usize], "Attribute", "Attribute"), _ => (&CIP_SERVICEID, "Service ID", "Service ID") };
                    cx.le(fd.0, b, a, n)?; label!(cx, nd, "Path Segment: 0x{t:02x} ({}-Bit {} Segment)", n * 8, fd.1); let w = n * 2;
                    match lt { 0 => { if class.is_none() { class = Some(v as u32); } add(CIP_CLASS.lookup(v).map(str::to_string).unwrap_or_else(|| format!("Class: 0x{v:0w$X}"))); } 4 => add(format!("Attribute: {v}")), _ => add(format!("{}: 0x{v:0w$X}", fd.2)) } o = a + n;
                }
            }
            3 if t & 31 != 0 => { let n = (t & 31) as usize; cx.flags(b, o, 1, &[(&CIP_SYMBOL_SIZE, 0x1f)])?; seq(cx, b, o + 1, &[(&CIP_SYMBOL, n)])?; add(String::from_utf8_lossy(b.bytes(o + 1, n)?).into_owned()); o += 1 + n; if n & 1 == 0 { o += 1; } }
            4 => { let n = b.u8(o + 1)? as usize; cx.flags(b, o, 1, &[(&CIP_DATA_SEGMENT_TYPE, 0x1f)])?; if t & 31 == 17 { seq(cx, b, o + 1, &[(&CIP_DATA_SEGMENT_SIZE, 1), (&CIP_SYMBOL, n)])?; add(String::from_utf8_lossy(b.bytes(o + 2, n)?).into_owned()); o += 2 + n + (n & 1); } else { seq(cx, b, o + 1, &[(&CIP_DATA_SEGMENT_SIZE, 1)])?; if n > 0 { seq(cx, b, o + 2, &[(&CIP_DATA_SEGMENT_DATA, n*2)])?; } o += 2 + n * 2; } }
            2 => o += 2, _ => { cx.close(); break; }
        }
        cx.close();
    }
    Ok((class, s))
}
fn svc_name(sc: u8, class: Option<u32>) -> String { let v = sc as u64; let cm = if class == Some(6) { CM_SVC.iter().find(|x| x.0 == v).map(|x| x.1) } else { None }; cm.or(CIP_SC.lookup(v)).map(str::to_string).unwrap_or_else(|| format!("Service (0x{sc:02x})")) }
fn path<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, words: usize, what: &str) -> R<Option<u32>> {
    let n = words * 2; if n == 0 { return Ok(None); } seq(cx, b, o, &[(&CIP_EPATH, n)])?; let x = last(cx); cx.open(); let r = epath(cx, b.sub(o, n))?; cx.close(); label!(cx, x, "{what}: {}", r.1); Ok(r.0)
}
fn cip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.info.clear(); cip_msg(cx, b, 0) }
fn cip_msg<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) -> R {
    let s = b.u8(0)?; let (rsp, sc) = (s & 128 != 0, s & 127); if depth > 8 { return Err(Short); }
    // Info built by the caller is kept: nested messages append to it.
    let (info, proto) = (cx.info.clone(), cx.protocol); let ly = cx.layer(&CIP, b, b.len()); cx.info = info; if depth > 0 { cx.protocol = proto; }
    let hdr = |cx: &mut Cx<'a>, nm: &str| -> R { seq(cx, b, 0, &[(&CIP_SERVICE, 1)])?; let x = last(cx); label!(cx, x, "Service: {nm} ({})", if rsp { "Response" } else { "Request" }); cx.open(); cx.flags(b, 0, 1, &[(&CIP_RR, 0x80), (&CIP_SC, 0x7f)])?; cx.close(); Ok(()) };
    if rsp {
        let fo = matches!(sc, 0x54 | 0x5b); let nm = svc_name(sc, fo.then_some(6)); hdr(cx, &nm)?; let (g, a) = (b.u8(2)?, b.u8(3)? as usize); let gs = CIP_GENSTAT.lookup(g as u64).unwrap_or("Unknown Response");
        text!(cx, b, 2, 2 + a * 2, "Status: {gs}"); cx.open(); let mut o = seq(cx, b, 2, &[(&CIP_GENSTAT, 1), (&CIP_ADDSTAT_SIZE, 1)])?; for _ in 0..a { o = seq_le(cx, b, o, &[(&CIP_ADDSTAT, 2)])?; } cx.close();
        info_add!(cx, "{gs}: {}{nm}", if fo { "Connection Manager - " } else { "" }); let d = b.at(o); label!(cx, ly, "Common Industrial Protocol");
        if fo && g == 0 && d.len() >= 26 { cx.set_len(ly, o); let i = cx.info.clone(); cx.layer(&CIPCM, d, d.len()); cx.info = i; cmhdr(cx, b, &nm, "Response")?; return fwd_rsp(cx, d); }
        if sc == 10 { return multi(cx, d, true, depth); } if d.len() > 0 { seq(cx, d, 0, &[(&CIP_DATA, d.len())])?; } return Ok(());
    }
    let w = b.u8(1)? as usize; let at = cx.nodes.len(); let _ = at; hdr(cx, &svc_name(sc, None))?; seq(cx, b, 1, &[(&CIP_REQUEST_PATH_SIZE, 1)])?; let x = last(cx); label!(cx, x, "Request Path Size: {w} words");
    let class = path(cx, b, 2, w, "Request Path")?; let nm = svc_name(sc, class);
    if let Some(c) = class { match CIP_CLASS.lookup(c as u64) { Some(n) => info_add!(cx, "{n} - "), None => info_add!(cx, "Class (0x{c:02x}) - ") } } info_add!(cx, "{nm}");
    let d = b.at(2 + w * 2); if d.len() == 0 { return Ok(()); }
    if class == Some(6) && matches!(sc, 0x4e | 0x52 | 0x54 | 0x5b) {
        cx.set_len(ly, 2 + w * 2); let i = cx.info.clone(); cx.layer(&CIPCM, d, d.len()); cx.info = i; cmhdr(cx, b, &nm, "Request")?;
        return match sc { 0x52 => unconnected(cx, d, depth), 0x4e => { let n = d.u8(10)? as usize; tick(cx, d)?; seq_le(cx, d, 2, &[(&CIP_CM_CONN_SERIAL_NUM, 2), (&CIP_CM_VENDOR, 2), (&CIP_CM_ORIG_SERIAL_NUM, 4), (&CIP_CM_CONNPATH_SIZE, 1), (&CIP_RESERVED, 1)])?; path(cx, d, 12, n, "Connection Path").map(|_| ()) } _ => fwd_open(cx, d, sc == 0x5b) };
    }
    if sc == 10 { return multi(cx, d, false, depth); } seq(cx, d, 0, &[(&CIP_DATA, d.len())])?; Ok(())
}
fn cmhdr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, nm: &str, dir: &str) -> R { text!(cx, b, 0, 1, "Service: {nm} ({dir})"); cx.open(); cx.flags(b, 0, 1, &[(&CIP_RR, 0x80), (&CIP_CM_SC, 0x7f)])?; cx.close(); Ok(()) }
fn multi<'a>(cx: &mut Cx<'a>, d: Buf<'a>, rsp: bool, depth: u8) -> R {
    let n = d.le16(0)? as usize; text!(cx, d, 0, d.len(), "Multiple Service Packet ({})", if rsp { "Response" } else { "Request" }); cx.open(); seq_le(cx, d, 0, &[(&CIP_MSP_NUM_SERVICES, 2)])?; let mut off = vec![]; text!(cx, d, 2, n * 2, "Offset List"); cx.open(); for i in 0..n { off.push(d.le16(2 + i * 2)? as usize); seq_le(cx, d, 2 + i * 2, &[(&CIP_MSP_OFFSET, 2)])?; } cx.close();
    for i in 0..n {
        let (a, e) = (off[i], off.get(i + 1).copied().unwrap_or(d.len()).min(d.len())); if a >= e { continue; } let m = d.sub(a, e - a); text!(cx, d, a, e - a, "Service Packet #{}", i + 1); cx.open();
        cx.info += if i == 0 { ": " } else { ", " }; let pre = cx.info.clone(); cx.info.clear(); let r = cip_msg(cx, m, depth + 1); let own = std::mem::replace(&mut cx.info, pre); cx.info += own.rsplit(if rsp { ": " } else { " - " }).next().unwrap_or(""); cx.close(); r?;
    }
    cx.close(); Ok(())
}
fn tick<'a>(cx: &mut Cx<'a>, d: Buf<'a>) -> R { let (t, k) = (d.u8(0)?, d.u8(1)?); cx.flags(d, 0, 1, &[(&CIP_CM_PRIORITY, 0x10), (&CIP_CM_TICK_TIME, 0xf)])?; seq(cx, d, 1, &[(&CIP_CM_TIMEOUT_TICK, 1)])?; cx.add(&CIP_CM_TIMEOUT, d, 0, 2, Value::U((1u64 << (t & 15)) * k as u64)); let x = last(cx); if x != NOP { cx.flag(x, GENERATED); } Ok(()) }
fn unconnected<'a>(cx: &mut Cx<'a>, d: Buf<'a>, depth: u8) -> R {
    tick(cx, d)?; let n = d.le16(2)? as usize; seq_le(cx, d, 2, &[(&CIP_CM_MSG_REQ_SIZE, 2)])?; cx.info += ": "; cx.open(); let r = cip_msg(cx, d.sub(4, n), depth + 1); cx.close(); r?;
    let o = 4 + n + (n & 1); let w = d.u8(o)? as usize; seq(cx, d, o, &[(&CIP_CM_ROUTE_PATH_SIZE, 1), (&CIP_RESERVED, 1)])?; path(cx, d, o + 2, w, "Route Path").map(|_| ())
}
fn fwd_open<'a>(cx: &mut Cx<'a>, d: Buf<'a>, large: bool) -> R {
    tick(cx, d)?; let mut o = seq_le(cx, d, 2, &[(&CIP_CM_OT_CONNID, 4), (&CIP_CM_TO_CONNID, 4), (&CIP_CM_CONN_SERIAL_NUM, 2), (&CIP_CM_VENDOR, 2), (&CIP_CM_ORIG_SERIAL_NUM, 4), (&CIP_CM_TIMEOUT_MULTIPLIER, 1), (&CIP_RESERVED3, 3)])?; let w = if large { 4 } else { 2 };
    for ot in [true, false] {
        let us = d.le32(o)?; if ot { seq_le(cx, d, o, &[(&CIP_CM_OTRPI, 4)])?; } else { seq_le(cx, d, o, &[(&CIP_CM_TORPI, 4)])?; } let x = last(cx); label!(cx, x, "{} RPI: {}ms", if ot { "O->T" } else { "T->O" }, ms(us)); o += 4;
        cx.le(match (ot, large) { (true, true) => &CIP_CM_OT_NET_PARAMS, (false, true) => &CIP_CM_TO_NET_PARAMS, (true, false) => &CIP_CM_OT_PARAMS16, _ => &CIP_CM_TO_PARAMS16 }, d, o, w)?; cx.open();
        if large { cx.flags_le(d, o, 4, &[(&CIP_CM_LFWO_OWNER, 0x80000000), (&CIP_CM_LFWO_TYPE, 0x60000000), (&CIP_CM_LFWO_PRIO, 0xc000000), (&CIP_CM_LFWO_F_V, 0x2000000), (&CIP_CM_LFWO_CONSIZE, 0xffff)])?; } else { cx.flags_le(d, o, 2, &[(&CIP_CM_FWO_OWNER, 0x8000), (&CIP_CM_FWO_TYPE, 0x6000), (&CIP_CM_FWO_PRIO, 0xc00), (&CIP_CM_FWO_F_V, 0x200), (&CIP_CM_FWO_CONSIZE, 0x1ff)])?; } cx.close(); o += w;
    }
    seq(cx, d, o, &[(&CIP_CM_TRANSPORT_TYPE_TRIGGER, 1)])?; cx.open(); cx.flags(d, o, 1, &[(&CIP_CM_FWO_DIR, 0x80), (&CIP_CM_FWO_TRIGGER, 0x70), (&CIP_CM_FWO_TRANSPORT, 0xf)])?; cx.close(); let n = d.u8(o + 1)? as usize; seq(cx, d, o + 1, &[(&CIP_CM_CONNPATH_SIZE, 1)])?; path(cx, d, o + 2, n, "Connection Path").map(|_| ())
}
fn ms(us: u32) -> String { format!("{:.3}", us as f64 / 1000.0) }
fn fwd_rsp<'a>(cx: &mut Cx<'a>, d: Buf<'a>) -> R {
    seq_le(cx, d, 0, &[(&CIP_CM_OT_CONNID, 4), (&CIP_CM_TO_CONNID, 4), (&CIP_CM_CONN_SERIAL_NUM, 2), (&CIP_CM_VENDOR, 2), (&CIP_CM_ORIG_SERIAL_NUM, 4)])?; let (a, t) = (d.le32(16)?, d.le32(20)?); seq_le(cx, d, 16, &[(&CIP_CM_OTAPI, 4)])?; let x = last(cx); label!(cx, x, "O->T API: {}ms", ms(a)); seq_le(cx, d, 20, &[(&CIP_CM_TOAPI, 4)])?; let x = last(cx); label!(cx, x, "T->O API: {}ms", ms(t));
    let n = d.u8(24)? as usize * 2; seq(cx, d, 24, &[(&CIP_CM_APP_REPLY_SIZE, 1), (&CIP_RESERVED, 1)])?; if n > 0 { seq(cx, d, 26, &[(&CIP_CM_APP_REPLY_DATA, n)])?; } Ok(())
}
