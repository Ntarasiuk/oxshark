//! IoT and automotive messaging: MQTT, MQTT-SN, CoAP, SOME/IP with service discovery, DoIP.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    MQTT_MSGTYPE = uint("mqtt.msgtype", "Message Type").vals(&[(0, "Reserved"), (1, "Connect Command"), (2, "Connect Ack"), (3, "Publish Message"), (4, "Publish Ack"), (5, "Publish Received"), (6, "Publish Release"), (7, "Publish Complete"), (8, "Subscribe Request"), (9, "Subscribe Ack"), (10, "Unsubscribe Request"), (11, "Unsubscribe Ack"), (12, "Ping Request"), (13, "Ping Response"), (14, "Disconnect Req"), (15, "Authentication Exchange")]);
    MQTT_DUPFLAG = boolean("mqtt.dupflag", "DUP Flag");
    MQTT_QOS = uint("mqtt.qos", "QoS Level").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTT_RETAIN = boolean("mqtt.retain", "Retain");
    MQTT_HDR_RESERVED = uint("mqtt.hdr_reserved", "Reserved");
    MQTT_CONFLAG_UNAME = boolean("mqtt.conflag.uname", "User Name Flag");
    MQTT_CONFLAG_PASSWD = boolean("mqtt.conflag.passwd", "Password Flag");
    MQTT_CONFLAG_RETAIN = boolean("mqtt.conflag.retain", "Will Retain");
    MQTT_CONFLAG_QOS = uint("mqtt.conflag.qos", "QoS Level").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTT_CONFLAG_WILLFLAG = boolean("mqtt.conflag.willflag", "Will Flag");
    MQTT_CONFLAG_CLEANSESS = boolean("mqtt.conflag.cleansess", "Clean Session Flag");
    MQTT_CONFLAG_RESERVED = boolean("mqtt.conflag.reserved", "(Reserved)");
    MQTT_CONACK_FLAGS_RESERVED = boolean("mqtt.conack.flags.reserved", "Reserved");
    MQTT_CONACK_FLAGS_SP = boolean("mqtt.conack.flags.sp", "Session Present");
    MQTT_SUBSCRIPTION_OPTIONS_RESERVED = hex("mqtt.subscription_options_reserved", "Reserved", 2);
    MQTT_SUBSCRIPTION_OPTIONS_RETAIN = uint("mqtt.subscription_options_retain", "Retain Handling").vals(&[(0, "Send msgs at subscription time"), (1, "Send msgs if subscription does not exist"), (2, "Do not send msgs at subscription time")]);
    MQTT_SUBSCRIPTION_OPTIONS_RAP = boolean("mqtt.subscription_options_rap", "Retain As Published");
    MQTT_SUBSCRIPTION_OPTIONS_NL = boolean("mqtt.subscription_options_nl", "No Local");
    MQTT_SUBSCRIPTION_OPTIONS_QOS = uint("mqtt.subscription_options_qos", "QoS").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTTSN_CONTROL_INFO = hex("mqttsn.control.info", "Control", 2);
    COAP_VERSION = uint("coap.version", "Version");
    COAP_TYPE = uint("coap.type", "Type").vals(&[(0, "Confirmable"), (1, "Non-Confirmable"), (2, "Acknowledgement"), (3, "Reset")]);
    COAP_TOKEN_LEN = uint("coap.token_len", "Token Length");
    COAP_OPT_DELTA = uint("coap.opt.delta", "Opt Delta");
    COAP_OPT_LENGTH = uint("coap.opt.length", "Opt Length");
    COAP_OPT_OBJECT_SECURITY_RESERVED = boolean("coap.opt.object_security_reserved", "Reserved");
    COAP_OPT_OBJECT_SECURITY_KID_CONTEXT_PRESENT = boolean("coap.opt.object_security_kid_context_present", "Key ID Context Present");
    COAP_OPT_OBJECT_SECURITY_KID_PRESENT = boolean("coap.opt.object_security_kid_present", "Key ID Present");
    COAP_OPT_OBJECT_SECURITY_PIV_LEN = uint("coap.opt.object_security_piv_len", "Partial IV Length");
    SOMEIP_MESSAGETYPE_ACK = boolean("someip.messagetype.ack", "Message Type Ack Flag").flag("True", "False");
    SOMEIP_MESSAGETYPE_TP = boolean("someip.messagetype.tp", "Message Type TP Flag").flag("True", "False");
    SOMEIP_TP_OFFSET_ENCODED = hex("someip.tp.offset_encoded", "Encoded Offset", 8);
    SOMEIP_TP_FLAGS_RESERVED = hex("someip.tp.flags.reserved", "Reserved", 8);
    SOMEIP_TP_FLAGS_MORE_SEGMENTS = boolean("someip.tp.flags.more_segments", "More Segments").flag("True", "False");
    SOMEIPSD_FLAGS_REBOOT = boolean("someipsd.flags.reboot", "Reboot Flag").flag("Session ID did not roll over since last reboot", "Session ID rolled over since last reboot");
    SOMEIPSD_FLAGS_UNICAST = boolean("someipsd.flags.unicast", "Unicast Flag").flag("Unicast messages support", "Unicast messages not supported (deprecated)");
    SOMEIPSD_FLAGS_EXP_INIT_EVENTS = boolean("someipsd.flags.exp_init_events", "Explicit Initial Events Flag").flag("Explicit Initial Event control supported", "Explicit Initial Event control not supported");
    SOMEIPSD_ENTRY_NUMOPT1 = hex("someipsd.entry.numopt1", "Number of Opts 1", 2);
    SOMEIPSD_ENTRY_NUMOPT2 = hex("someipsd.entry.numopt2", "Number of Opts 2", 2);
    SOMEIPSD_ENTRY_INITIALEVENTS = boolean("someipsd.entry.initialevents", "Initial Event Request").flag("True", "False");
    SOMEIPSD_ENTRY_RESERVED2 = hex("someipsd.entry.reserved2", "Reserved", 2);
    SOMEIPSD_ENTRY_COUNTER = hex("someipsd.entry.counter", "Counter", 2);
    MQTT_VER = uint("mqtt.ver", "Version").vals(&[(3, "MQTT v3.1"), (4, "MQTT v3.1.1"), (5, "MQTT v5.0")]);
    MQTT_CONFLAGS = hex("mqtt.conflags", "Connect Flags", 2);
    MQTT_KALIVE = uint("mqtt.kalive", "Keep Alive");
    MQTT_CONACK_FLAGS = hex("mqtt.conack.flags", "Acknowledge Flags", 2);
    MQTT_CONNACK_REASON_CODE = uint("mqtt.connack.reason_code", "Reason Code").vals(&REASON);
    MQTT_CONACK_VAL = uint("mqtt.conack.val", "Return Code").vals(&[(0, "Connection Accepted"), (1, "Connection Refused: unacceptable protocol version"), (2, "Connection Refused: identifier rejected"), (3, "Connection Refused: server unavailable"), (4, "Connection Refused: bad user name or password"), (5, "Connection Refused: not authorized")]);
    MQTT_TOPIC_LEN = uint("mqtt.topic_len", "Topic Length");
    MQTT_MSGID = uint("mqtt.msgid", "Message Identifier");
    MQTT_MSG = bytes("mqtt.msg", "Message");
    MQTT_SUBSCRIPTION_OPTIONS = hex("mqtt.subscription_options", "Subscription Options", 2);
    MQTT_SUB_QOS = uint("mqtt.sub.qos", "Requested QoS").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTT_PROPERTY_ID = hex("mqtt.property_id", "ID", 2).vals(&[(1, "Payload Format Indicator"), (2, "Publication Expiry Interval"), (3, "Content Type"), (8, "Response Topic"), (9, "Correlation Data"), (11, "Subscription Identifier"), (17, "Session Expiry Interval"), (18, "Assigned Client Identifier"), (19, "Server Keep Alive"), (21, "Authentication Method"), (22, "Authentication Data"), (23, "Request Problem Information"), (24, "Will Delay Interval"), (25, "Request Response Information"), (26, "Response Information"), (28, "Server Reference"), (31, "Reason String"), (33, "Receive Maximum"), (34, "Topic Alias Maximum"), (35, "Topic Alias"), (36, "Maximum QoS"), (37, "Retain Available"), (38, "User Property"), (39, "Maximum Packet Size"), (40, "Wildcard Subscription Available"), (41, "Subscription Identifier Available"), (42, "Shared Subscription Available")]);
    MQTTSN_MSG_TYPE = hex("mqttsn.msg.type", "Message Type", 2).vals(&[(0, "Advertise Gateway"), (1, "Search Gateway"), (2, "Gateway Info"), (4, "Connect Command"), (5, "Connect Ack"), (6, "Will Topic Request"), (7, "Will Topic"), (8, "Will Message Request"), (9, "Will Message"), (0xa, "Register"), (0xb, "Register Ack"), (0xc, "Publish Message"), (0xd, "Publish Ack"), (0xe, "Publish Complete"), (0xf, "Publish Received"), (0x10, "Publish Release"), (0x12, "Subscribe Request"), (0x13, "Subscribe Ack"), (0x14, "Unsubscribe Request"), (0x15, "Unsubscribe Ack"), (0x16, "Ping Request"), (0x17, "Ping Response"), (0x18, "Disconnect Req"), (0x1a, "Will Topic Update"), (0x1b, "Will Topic Response"), (0x1c, "Will Message Update"), (0x1d, "Will Message Response"), (0xfe, "Encapsulated Message")]);
    MQTTSN_FLAGS = hex("mqttsn.flags", "Flags", 2);
    MQTTSN_GW_ID = uint("mqttsn.gw.id", "Gateway ID");
    MQTTSN_ADV_INTERV = uint("mqttsn.adv.interv", "Advertise Interval");
    MQTTSN_RADIUS = uint("mqttsn.radius", "Broadcast Radius");
    MQTTSN_PROTOCOL_ID = hex("mqttsn.protocol.id", "Protocol ID", 2);
    MQTTSN_KEEP_ALIVE = uint("mqttsn.keep.alive", "Keep Alive");
    MQTTSN_RETURN_CODE = hex("mqttsn.return.code", "Return Code", 2).vals(&[(0, "Accepted"), (1, "Rejected: Congestion"), (2, "Rejected: invalid topic ID"), (3, "Rejected: not supported")]);
    MQTTSN_TOPIC_ID = uint("mqttsn.topic.id", "Topic ID");
    MQTTSN_MSG_ID = uint("mqttsn.msg.id", "Message ID");
    MQTTSN_SLEEP_TIMER = uint("mqttsn.sleep.timer", "Sleep Timer");
    MQTTSN_WIRELESS_NODE_ID = uint("mqttsn.wireless.node.id", "Wireless Node ID");
    COAP_CODE = uint("coap.code", "Code").vals(&[(0, "Empty Message"), (1, "GET"), (2, "POST"), (3, "PUT"), (4, "DELETE"), (5, "FETCH"), (6, "PATCH"), (7, "iPATCH"), (65, "2.01 Created"), (66, "2.02 Deleted"), (67, "2.03 Valid"), (68, "2.04 Changed"), (69, "2.05 Content"), (95, "2.31 Continue"), (128, "4.00 Bad Request"), (129, "4.01 Unauthorized"), (130, "4.02 Bad Option"), (131, "4.03 Forbidden"), (132, "4.04 Not Found"), (133, "4.05 Method Not Allowed"), (134, "4.06 Not Acceptable"), (136, "4.08 Request Entity Incomplete"), (137, "4.09 Conflict"), (140, "4.12 Precondition Failed"), (141, "4.13 Request Entity Too Large"), (143, "4.15 Unsupported Content-Format"), (150, "4.22 Unprocessable Entity"), (157, "4.29 Too Many Requests"), (160, "5.00 Internal Server Error"), (161, "5.01 Not Implemented"), (162, "5.02 Bad Gateway"), (163, "5.03 Service Unavailable"), (164, "5.04 Gateway Timeout"), (165, "5.05 Proxying Not Supported"), (168, "5.08 Hop Limit Reached"), (225, "7.01 CSM"), (226, "7.02 Ping"), (227, "7.03 Pong"), (228, "7.04 Release"), (229, "7.05 Abort")]);
    COAP_MID = uint("coap.mid", "Message ID");
    COAP_TOKEN = bytes("coap.token", "Token");
    COAP_OPT_END_MARKER = uint("coap.opt.end_marker", "End of options marker");
    COAP_OPT_OBJECT_SECURITY_PIV = bytes("coap.opt.object_security_piv", "Partial IV");
    COAP_OPT_OBJECT_SECURITY_KID_CONTEXT_LEN = uint("coap.opt.object_security_kid_context_len", "Key ID Context Length");
    COAP_OPT_OBJECT_SECURITY_KID_CONTEXT = bytes("coap.opt.object_security_kid_context", "Key ID Context");
    COAP_OPT_OBJECT_SECURITY_KID = bytes("coap.opt.object_security_kid", "Key ID");
    SOMEIP_LENGTH = uint("someip.length", "Length");
    SOMEIP_CLIENTID = hex("someip.clientid", "Client ID", 4);
    SOMEIP_SESSIONID = hex("someip.sessionid", "Session ID", 4);
    SOMEIP_PROTOVERSION = hex("someip.protoversion", "SOME/IP Version", 2);
    SOMEIP_INTERFACEVERSION = hex("someip.interfaceversion", "Interface Version", 2);
    SOMEIP_MESSAGETYPE = hex("someip.messagetype", "Message Type", 2);
    SOMEIP_RETURNCODE = hex("someip.returncode", "Return Code", 2).vals(&[(0, "Ok"), (1, "Not Ok"), (2, "Unknown Service"), (3, "Unknown Method/Event"), (4, "Not Ready"), (5, "Not Reachable (internal)"), (6, "Timeout (internal)"), (7, "Wrong Protocol Version"), (8, "Wrong Interface Version"), (9, "Malformed Message"), (0xa, "Wrong Message Type")]);
    SOMEIP_PAYLOAD = bytes("someip.payload", "Payload");
    SOMEIPSD_FLAGS = hex("someipsd.flags", "Flags", 2);
    SOMEIPSD_RESERVED = hex("someipsd.reserved", "Reserved", 6);
    SOMEIPSD_LENGTH_ENTRIESARRAY = uint("someipsd.length_entriesarray", "Length of Entries Array");
    SOMEIPSD_LENGTH_OPTIONSARRAY = uint("someipsd.length_optionsarray", "Length of Options Array");
    SOMEIPSD_ENTRY_TYPE = hex("someipsd.entry.type", "Type", 2);
    SOMEIPSD_ENTRY_INDEX1 = hex("someipsd.entry.index1", "Index 1", 2);
    SOMEIPSD_ENTRY_INDEX2 = hex("someipsd.entry.index2", "Index 2", 2);
    SOMEIPSD_ENTRY_SERVICEID = hex("someipsd.entry.serviceid", "Service ID", 4);
    SOMEIPSD_ENTRY_INSTANCEID = hex("someipsd.entry.instanceid", "Instance ID", 4);
    SOMEIPSD_ENTRY_MAJORVER = uint("someipsd.entry.majorver", "Major Version");
    SOMEIPSD_ENTRY_TTL = uint("someipsd.entry.ttl", "TTL");
    SOMEIPSD_ENTRY_RESERVED = hex("someipsd.entry.reserved", "Reserved", 2);
    SOMEIPSD_ENTRY_EVENTGROUPID = hex("someipsd.entry.eventgroupid", "Eventgroup ID", 4);
    SOMEIPSD_ENTRY_MINORVER = uint("someipsd.entry.minorver", "Minor Version");
    SOMEIPSD_OPTION_LENGTH = uint("someipsd.option.length", "Length");
    SOMEIPSD_OPTION_TYPE = uint("someipsd.option.type", "Type");
    SOMEIPSD_OPTION_RESERVED = bytes("someipsd.option.reserved", "Reserved");
    SOMEIPSD_OPTION_RESERVED2 = bytes("someipsd.option.reserved2", "Reserved 2");
    SOMEIPSD_OPTION_PROTO = uint("someipsd.option.proto", "Protocol");
    SOMEIPSD_OPTION_PORT = uint("someipsd.option.port", "Port");
    SOMEIPSD_OPTION_PRIORITY = uint("someipsd.option.priority", "Priority");
    SOMEIPSD_OPTION_WEIGHT = uint("someipsd.option.weight", "Weight");
    SOMEIPSD_OPTION_UNKNOWN_DATA = bytes("someipsd.option.unknown_data", "Unknown Data");
    DOIP_VERSION = hex("doip.version", "Version", 2).vals(&[(0, "Reserved"), (1, "DoIP ISO/DIS 13400-2:2010"), (2, "DoIP ISO 13400-2:2012"), (3, "DoIP ISO 13400-2:2019"), (4, "DoIP ISO 13400-2:2019 Amd1 (experimental)"), (0xff, "Default value for vehicle identification request messages")]);
    DOIP_INVERSE = hex("doip.inverse", "Inverse version", 2);
    DOIP_TYPE = hex("doip.type", "Type", 4).vals(&[(0, "Generic DoIP header NACK"), (1, "Vehicle identification request"), (2, "Vehicle identification request with EID"), (3, "Vehicle identification request with VIN"), (4, "Vehicle announcement message/vehicle identification response message"), (5, "Routing activation request"), (6, "Routing activation response"), (7, "Alive check request"), (8, "Alive check response"), (0x4001, "DoIP entity status request"), (0x4002, "DoIP entity status response"), (0x4003, "Diagnostic power mode information request"), (0x4004, "Diagnostic power mode information response"), (0x8001, "Diagnostic message"), (0x8002, "Diagnostic message ACK"), (0x8003, "Diagnostic message NACK")]);
    DOIP_LENGTH = uint("doip.length", "Length");
    DOIP_NACK_CODE = hex("doip.nack_code", "DoIP Header NACK code", 2).vals(&[(0, "Incorrect pattern format"), (1, "Unknown payload type"), (2, "Message too large"), (3, "Out of memory"), (4, "Invalid payload length")]);
    DOIP_EID = bytes("doip.eid", "EID");
    DOIP_LOGICAL_ADDRESS = hex("doip.logical_address", "Logical Address", 4);
    DOIP_GID = bytes("doip.gid", "GID");
    DOIP_FURTHER_ACTION = hex("doip.further_action", "Further action required", 2).vals(&[(0, "No further action required"), (0x10, "Routing activation required to initiate central security")]);
    DOIP_SYNC_STATUS = hex("doip.sync_status", "VIN/GID sync. status", 2).vals(&[(0, "VIN and/or GID are synchronized"), (0x10, "Incomplete: VIN and GID are NOT synchronized")]);
    DOIP_SOURCE_ADDRESS = hex("doip.source_address", "Source Address", 4);
    DOIP_ACTIVATION_TYPE_V1 = hex("doip.activation_type_v1", "Activation type", 4);
    DOIP_ACTIVATION_TYPE = hex("doip.activation_type", "Activation type", 2).vals(&[(0, "Default"), (1, "WWH-OBD"), (0xe0, "Central security")]);
    DOIP_RESERVED_ISO = hex("doip.reserved_iso", "Reserved by ISO", 8);
    DOIP_RESERVED_OEM = hex("doip.reserved_oem", "Reserved by OEM", 8);
    DOIP_TESTER_LOGICAL_ADDRESS = hex("doip.tester_logical_address", "Logical address of external tester", 4);
    DOIP_RESPONSE_CODE = hex("doip.response_code", "Routing activation response code", 2).vals(&[(0, "Routing activation denied due to unknown source address."), (1, "Routing activation denied because all concurrently supported TCP_DATA sockets are registered and active."), (2, "Routing activation denied because an SA different from the table connection entry was received on the already activated TCP_DATA socket."), (3, "Routing activation denied because the SA is already registered and active on a different TCP_DATA socket."), (4, "Routing activation denied due to missing authentication."), (5, "Routing activation denied due to rejected confirmation."), (6, "Routing activation denied due to unsupported routing activation type."), (7, "Routing activation denied because the specified activation type requires a secure TLS TCP_DATA socket."), (0x10, "Routing successfully activated."), (0x11, "Routing will be activated; confirmation required.")]);
    DOIP_NODE_TYPE = hex("doip.node_type", "Node type", 2).vals(&[(0, "DoIP gateway"), (1, "DoIp node")]);
    DOIP_MAX_SOCKETS = uint("doip.max_sockets", "Max concurrent sockets");
    DOIP_SOCKETS = uint("doip.sockets", "Currently open sockets");
    DOIP_MAX_DATA_SIZE = uint("doip.max_data_size", "Max data size");
    DOIP_POWER_MODE = hex("doip.power_mode", "Diagnostic power mode", 2).vals(&[(0, "not ready"), (1, "ready"), (2, "not supported")]);
    DOIP_TARGET_ADDRESS = hex("doip.target_address", "Target Address", 4);
    DOIP_DIAG_ACK_CODE = hex("doip.diag_ack_code", "ACK code", 2).vals(&[(0, "ACK")]);
    DOIP_DIAG_NACK_CODE = hex("doip.diag_nack_code", "NACK code", 2).vals(&[(2, "Invalid source address"), (3, "Unknown target address"), (4, "Diagnostic message too large"), (5, "Out of memory"), (6, "Target unreachable"), (7, "Unknown network"), (8, "Transport protocol error")]);
    DOIP_PREVIOUS = bytes("doip.previous", "Previous message");
    DOIP_DATA = bytes("doip.data", "User data");
    MQTT = proto("mqtt", "MQ Telemetry Transport Protocol", "MQTT");
    MQTTSN = proto("mqttsn", "MQ Telemetry Transport Protocol for Sensor Networks", "MQTT-SN");
    COAP = proto("coap", "Constrained Application Protocol", "CoAP");
    SOMEIP = proto("someip", "SOME/IP Protocol", "SOME/IP");
    DOIP = proto("doip", "DoIP (ISO13400) Protocol", "DoIP");
    MQTT_HDRFLAGS = hex("mqtt.hdrflags", "Header Flags", 2);
    MQTT_LEN = uint("mqtt.len", "Msg Len");
    MQTT_PROTO_LEN = uint("mqtt.proto_len", "Protocol Name Length");
    MQTT_PROTONAME = string("mqtt.protoname", "Protocol Name");
    MQTT_PROPERTIES = none("mqtt.properties", "Properties");
    MQTT_CLIENTID_LEN = uint("mqtt.clientid_len", "Client ID Length");
    MQTT_CLIENTID = string("mqtt.clientid", "Client ID");
    MQTT_WILL_PROPERTIES = none("mqtt.will_properties", "Will Properties");
    MQTT_WILLTOPIC_LEN = uint("mqtt.willtopic_len", "Will Topic Length");
    MQTT_WILLTOPIC = string("mqtt.willtopic", "Will Topic");
    MQTT_WILLMSG_LEN = uint("mqtt.willmsg_len", "Will Message Length");
    MQTT_WILLMSG = bytes("mqtt.willmsg", "Will Message");
    MQTT_USERNAME_LEN = uint("mqtt.username_len", "User Name Length");
    MQTT_USERNAME = string("mqtt.username", "User Name");
    MQTT_PASSWD_LEN = uint("mqtt.passwd_len", "Password Length");
    MQTT_PASSWD = string("mqtt.passwd", "Password");
    MQTT_TOPIC = string("mqtt.topic", "Topic");
    MQTT_PUBACK_REASON_CODE = uint("mqtt.puback.reason_code", "Reason Code").vals(&REASON);
    MQTT_PUBREC_REASON_CODE = uint("mqtt.pubrec.reason_code", "Reason Code").vals(&REASON);
    MQTT_PUBREL_REASON_CODE = uint("mqtt.pubrel.reason_code", "Reason Code").vals(&REASON);
    MQTT_PUBCOMP_REASON_CODE = uint("mqtt.pubcomp.reason_code", "Reason Code").vals(&REASON);
    MQTT_SUBACK_REASON_CODE = uint("mqtt.suback.reason_code", "Reason Code").vals(&REASON);
    MQTT_SUBACK_QOS = uint("mqtt.suback.qos", "Granted QoS").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTT_UNSUBACK_REASON_CODE = uint("mqtt.unsuback.reason_code", "Reason Code").vals(&REASON);
    MQTT_DISCONNECT_REASON_CODE = uint("mqtt.disconnect.reason_code", "Reason Code").vals(&REASON);
    MQTT_AUTH_REASON_CODE = uint("mqtt.auth.reason_code", "Reason Code").vals(&REASON);
    MQTT_PROPERTY_LEN = uint("mqtt.property_len", "Total Length");
    MQTT_PROPERTY_MAX_QOS = uint("mqtt.property.max_qos", "QoS").vals(&[(0, "At most once delivery (Fire and Forget)"), (1, "At least once delivery (Acknowledged deliver)"), (2, "Exactly once delivery (Assured Delivery)"), (3, "Reserved"), (128, "Failure")]);
    MQTT_PROPERTY_TOPIC_ALIAS = uint("mqtt.property.topic_alias", "Topic Alias");
    MQTT_PROP_NUMBER = uint("mqtt.prop_number", "Value");
    MQTT_PROPERTY_CONTENT_TYPE = string("mqtt.property.content_type", "Content Type");
    MQTT_PROP_STRING_LEN = uint("mqtt.prop_string_len", "Length");
    MQTT_PROP_STRING = string("mqtt.prop_string", "Value");
    MQTT_PROP_KEY_LEN = uint("mqtt.prop_key_len", "Key Length");
    MQTT_PROP_KEY = string("mqtt.prop_key", "Key");
    MQTT_PROP_VALUE_LEN = uint("mqtt.prop_value_len", "Value Length");
    MQTT_PROP_VALUE = string("mqtt.prop_value", "Value");
    MQTT_PROP_UNKNOWN = string("mqtt.prop_unknown", "Unknown Property");
    MQTTSN_MSG = none("mqttsn.msg", "Message");
    MQTTSN_MSG_LEN = uint("mqttsn.msg.len", "Message Length");
    MQTTSN_QOS = hex("mqttsn.qos", "QoS", 2).vals(&[(0, "Fire and Forget"), (1, "Acknowledged deliver"), (2, "Assured Delivery"), (3, "No Connection required")]);
    MQTTSN_TOPIC_ID_TYPE = hex("mqttsn.topic.id.type", "Topic ID Type", 2).vals(&[(0, "Normal ID"), (1, "Pre-defined ID"), (2, "Short Topic Name"), (3, "Reserved")]);
    MQTTSN_DUP = boolean("mqttsn.dup", "DUP").flag("Yes", "No");
    MQTTSN_RETAIN = boolean("mqttsn.retain", "Retain").flag("Yes", "No");
    MQTTSN_WILL = boolean("mqttsn.will", "Will").flag("Yes", "No");
    MQTTSN_CLEAN_SESSION = boolean("mqttsn.clean.session", "Clean Session").flag("Yes", "No");
    MQTTSN_GW_ADDR = string("mqttsn.gw.addr", "Gateway Address");
    MQTTSN_CLIENT_ID = string("mqttsn.client.id", "Client ID");
    MQTTSN_WILL_TOPIC = string("mqttsn.will.topic", "Will Topic");
    MQTTSN_WILL_MSG = string("mqttsn.will.msg", "Will Message");
    MQTTSN_TOPIC = string("mqttsn.topic", "Topic Name");
    MQTTSN_PUB_MSG = string("mqttsn.pub.msg", "Message");
    COAP_OPT_NAME = string("coap.opt.name", "Opt Name");
    COAP_OPT_DESC = string("coap.opt.desc", "Opt Desc");
    COAP_OPT_DELTA_EXT = uint("coap.opt.delta_ext", "Opt Delta extended");
    COAP_OPT_LENGTH_EXT = uint("coap.opt.length_ext", "Opt Length extended");
    COAP_OPT_IF_MATCH = bytes("coap.opt.if_match", "If-Match");
    COAP_OPT_ETAG = bytes("coap.opt.etag", "Etag");
    COAP_OPT_OPT_ECHO = bytes("coap.opt.opt_echo", "Echo");
    COAP_OPT_OPT_REQUEST_TAG = bytes("coap.opt.opt_request_tag", "Request-Tag");
    COAP_OPT_URI_HOST = string("coap.opt.uri_host", "Uri-Host");
    COAP_OPT_URI_PORT = uint("coap.opt.uri_port", "Uri-Port");
    COAP_OPT_LOCATION_PATH = string("coap.opt.location_path", "Location-Path");
    COAP_OPT_LOCATION_QUERY = string("coap.opt.location_query", "Location-Query");
    COAP_OPT_PROXY_URI = string("coap.opt.proxy_uri", "Proxy-Uri");
    COAP_OPT_PROXY_SCHEME = string("coap.opt.proxy_scheme", "Proxy-Scheme");
    COAP_OPT_URI_PATH = string("coap.opt.uri_path", "Uri-Path");
    COAP_OPT_URI_QUERY = string("coap.opt.uri_query", "Uri-Query");
    COAP_OPT_OBSERVE = uint("coap.opt.observe", "Observe");
    COAP_OPT_MAX_AGE = uint("coap.opt.max_age", "Max-age");
    COAP_OPT_HOP_LIMIT = uint("coap.opt.hop_limit", "Hop Limit");
    COAP_OPT_SIZE1 = uint("coap.opt.size1", "Size1");
    COAP_OPT_OPT_NO_RESPONSE = uint("coap.opt.opt_no_response", "No-Response");
    COAP_OPT_OPT_OCF_ACCEPT_VERSION = uint("coap.opt.opt_ocf_accept_version", "OCF-Accept-Content-Format-Version");
    COAP_OPT_OPT_OCF_VERSION = uint("coap.opt.opt_ocf_version", "OCF-Content-Format-Version");
    COAP_OPT_CTYPE = string("coap.opt.ctype", "Content-type");
    COAP_OPT_ACCEPT = string("coap.opt.accept", "Accept");
    COAP_OPT_BLOCK_NUMBER = uint("coap.opt.block_number", "Block Number");
    COAP_OPT_BLOCK_MFLAG = uint("coap.opt.block_mflag", "More Flag");
    COAP_OPT_BLOCK_SIZE = uint("coap.opt.block_size", "Encoded Block Size");
    COAP_OPT_UNKNOWN = bytes("coap.opt.unknown", "Unknown");
    COAP_OPT_URI_PATH_RECON = string("coap.opt.uri_path_recon", "Uri-Path");
    COAP_PAYLOAD = string("coap.payload", "Payload");
    COAP_PAYLOAD_DESC = string("coap.payload_desc", "Payload Desc");
    COAP_PAYLOAD_LENGTH = uint("coap.payload_length", "Payload Length");
    SOMEIP_SERVICEID = hex("someip.serviceid", "Service ID", 4);
    SOMEIP_METHODID = hex("someip.methodid", "Method ID", 4);
    SOMEIP_MESSAGEID = hex("someip.messageid", "Message ID", 8);
    SOMEIP_TP = bytes("someip.tp", "SOME/IP-TP");
    SOMEIP_TP_OFFSET = uint("someip.tp.offset", "Offset");
    SOMEIPSD = proto("someipsd", "SOME/IP Service Discovery Protocol", "SOME/IP-SD");
    SOMEIPSD_ENTRIES = none("someipsd.entries", "Entries Array");
    SOMEIPSD_OPTIONS = none("someipsd.options", "Options Array");
    SOMEIPSD_ENTRY_FINDSERVICE = hex("someipsd.entry.findservice", "Find Service", 16);
    SOMEIPSD_ENTRY_STOPOFFERSERVICE = hex("someipsd.entry.stopofferservice", "Stop Offer Service", 16);
    SOMEIPSD_ENTRY_OFFERSERVICE = hex("someipsd.entry.offerservice", "Offer Service", 16);
    SOMEIPSD_ENTRY_STOPSUBSCRIBEEVENTGROUP = hex("someipsd.entry.stopsubscribeeventgroup", "Stop Subscribe Eventgroup", 16);
    SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUP = hex("someipsd.entry.subscribeeventgroup", "Subscribe Eventgroup", 16);
    SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUPNACK = hex("someipsd.entry.subscribeeventgroupnack", "Subscribe Eventgroup NACK", 16);
    SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUPACK = hex("someipsd.entry.subscribeeventgroupack", "Subscribe Eventgroup ACK", 16);
    SOMEIPSD_ENTRY = none("someipsd.entry", "Entry");
    SOMEIPSD_ENTRY_OPTIONSREFERENCED = string("someipsd.entry.optionsreferenced", "Options referenced");
    SOMEIPSD_OPTION_IPV4ADDRESS = ipv4("someipsd.option.ipv4address", "IPv4 Address");
    SOMEIPSD_OPTION_IPV6ADDRESS = ipv6("someipsd.option.ipv6address", "IPv6 Address");
    SOMEIPSD_OPTION_CONFIG_STRING = string("someipsd.option.config_string", "Configuration String");
    SOMEIPSD_OPTION_CONFIG_STRING_ELEMENT = string("someipsd.option.config_string_element", "Configuration String Element");
    DOIP_VIN = string("doip.vin", "VIN");
}
static REASON: [(u64, &str); 43] = [(0, "Success"), (1, "Granted QoS 1"), (2, "Granted QoS 2"), (4, "Disconnect with Will Message"), (16, "No matching subscribers"), (17, "No subscription existed"), (24, "Continue authentication"), (25, "Re-authenticate"), (128, "Unspecified error"), (129, "Malformed Packet"), (130, "Protocol Error"), (131, "Implementation specific error"), (132, "Unsupported Protocol Version"), (133, "Client Identifier not valid"), (134, "Bad User Name or Password"), (135, "Not authorized"), (136, "Server unavailable"), (137, "Server busy"), (138, "Banned"), (139, "Server shutting down"), (140, "Bad authentication method"), (141, "Keep Alive timeout"), (142, "Session taken over"), (143, "Topic Filter invalid"), (144, "Topic Name invalid"), (145, "Packet Identifier in use"), (146, "Packet Identifier not found"), (147, "Receive Maximum exceeded"), (148, "Topic Alias invalid"), (149, "Packet too large"), (150, "Message rate too high"), (151, "Quota exceeded"), (152, "Administrative action"), (153, "Payload format invalid"), (154, "Retain not supported"), (155, "QoS not supported"), (156, "Use another server"), (157, "Server moved"), (158, "Shared Subscriptions not supported"), (159, "Connection rate exceeded"), (160, "Maximum connect time"), (161, "Subscription Identifiers not supported"), (162, "Wildcard Subscriptions not supported")];
static MT: [(u64, &str); 10] = [(0, "Request"), (1, "Request no response"), (2, "Notification"), (0x40, "Request Ack"), (0x41, "Request no response Ack"), (0x42, "Notification Ack"), (0x80, "Response"), (0x81, "Error"), (0xc0, "Response Ack"), (0xc1, "Error Ack")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&MQTT, mqtt).on(&[On(Tcp, 1883)]).frame(|d| match varint(d, 1) {
        _ if d.first().is_some_and(|t| t >> 4 == 0) => Frame::Reject,
        Some((n, l)) => Frame::Pdu(1 + l + n), None if d.len() < 5 => Frame::Need(d.len() + 1), None => Frame::Reject }),
    Dissector::new(&MQTTSN, sn),
    Dissector::new(&COAP, coap).on(&[On(Udp, 5683)]),
    Dissector::new(&SOMEIP, someip).frame(|d| if d.len() < 8 { Frame::Need(8) } else { let n = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize; if !(8..1 << 24).contains(&n) { Frame::Reject } else { Frame::Pdu(n + 8) } }),
    Dissector::new(&DOIP, doip).on(&[On(Udp, 13400), On(Tcp, 13400)]).frame(|d| if d.len() < 8 { Frame::Need(8) } else if d[0] ^ d[1] != 0xff { Frame::Reject } else { let n = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize; if n > 1 << 24 { Frame::Reject } else { Frame::Pdu(n + 8) } }),
] };

/// MQTT variable byte integer: value and encoded size.
fn varint(d: &[u8], o: usize) -> Option<(usize, usize)> { let mut v = 0usize; for i in 0..4 { let x = *d.get(o + i)?; v |= ((x & 127) as usize) << (7 * i); if x & 128 == 0 { return Some((v, i + 1)); } } None }
/// Length-prefixed string; returns the offset after it.
fn lstr<'a>(cx: &mut Cx<'a>, fl: &'static Field, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let n = b.be16(o)? as usize; cx.be(fl, b, o, 2)?; if f.ty == Ty::Bytes { cx.bytes(f, b, o + 2, n)?; } else { cx.str(f, b, o + 2, n)?; } Ok(o + 2 + n) }

fn mqtt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let h = b.u8(0)?; let t = h >> 4; let (n, l) = varint(b.d, 1).ok_or(Short)?; let end = (1 + l + n).min(b.len()); let ly = cx.layer(&MQTT, b, end); let tn = name(&MQTT_MSGTYPE, t as u64); append!(cx, ly, ", {tn}");
    let more = !cx.info.is_empty() && cx.stream.is_some() && MQTT_MSGTYPE_NAMES.iter().any(|x| cx.info.contains(x)); if more { info_add!(cx, ", {tn}"); } else { info!(cx, "{tn}"); }
    let x = cx.be(&MQTT_HDRFLAGS, b, 0, 1)?; let _ = x; let hn = last(cx); append!(cx, hn, ", Message Type: {tn}"); let q = h >> 1 & 3;
    let acked = t == 3; if acked { append!(cx, hn, ", QoS Level: {}", name(&MQTT_QOS, q as u64)); }
    cx.open(); cx.flags(b, 0, 1, &[(&MQTT_MSGTYPE, 0xf0)])?; if acked { cx.flags(b, 0, 1, &[(&MQTT_DUPFLAG, 0x8), (&MQTT_QOS, 0x6)])?; cx.flags(b, 0, 1, &[(&MQTT_RETAIN, 0x1)])?; } else { cx.flags(b, 0, 1, &[(&MQTT_HDR_RESERVED, 0xf)])?; } cx.close();
    cx.add(&MQTT_LEN, b, 1, l, Value::U(n as u64)); let b = b.sub(0, end); let p = 1 + l; b.bytes(p, n)?; let mut o = p;
    match t {
        1 => {
            o = lstr(cx, &MQTT_PROTO_LEN, &MQTT_PROTONAME, b, o)?; let v = b.u8(o)? & 127; let c = b.u8(o + 1)?; seq(cx, b, o, &[(&MQTT_VER, 1), (&MQTT_CONFLAGS, 1)])?; let n = last(cx);
            for (m, s) in [(128, "User Name Flag"), (64, "Password Flag"), (32, "Will Retain")] { if c & m != 0 { append!(cx, n, ", {s}"); } } append!(cx, n, ", QoS Level: {}", name(&MQTT_QOS, (c >> 3 & 3) as u64)); for (m, s) in [(4, "Will Flag"), (2, "Clean Session Flag"), (1, "(Reserved)")] { if c & m != 0 { append!(cx, n, ", {s}"); } }
            cx.open(); cx.flags(b, o + 1, 1, &[(&MQTT_CONFLAG_UNAME, 0x80), (&MQTT_CONFLAG_PASSWD, 0x40), (&MQTT_CONFLAG_RETAIN, 0x20), (&MQTT_CONFLAG_QOS, 0x18), (&MQTT_CONFLAG_WILLFLAG, 0x4), (&MQTT_CONFLAG_CLEANSESS, 0x2), (&MQTT_CONFLAG_RESERVED, 0x1)])?; cx.close(); o = seq(cx, b, o + 2, &[(&MQTT_KALIVE, 2)])?;
            if v == 5 { o = props(cx, b, o, &MQTT_PROPERTIES)?; } o = lstr(cx, &MQTT_CLIENTID_LEN, &MQTT_CLIENTID, b, o)?;
            if c & 4 != 0 { if v == 5 { o = props(cx, b, o, &MQTT_WILL_PROPERTIES)?; } o = lstr(cx, &MQTT_WILLTOPIC_LEN, &MQTT_WILLTOPIC, b, o)?; o = lstr(cx, &MQTT_WILLMSG_LEN, &MQTT_WILLMSG, b, o)?; }
            if c & 128 != 0 { o = lstr(cx, &MQTT_USERNAME_LEN, &MQTT_USERNAME, b, o)?; } if c & 64 != 0 { lstr(cx, &MQTT_PASSWD_LEN, &MQTT_PASSWD, b, o)?; }
        }
        2 => { seq(cx, b, o, &[(&MQTT_CONACK_FLAGS, 1)])?; if n > 2 { cx.open(); cx.flags(b, o, 1, &[(&MQTT_CONACK_FLAGS_RESERVED, 0xfe), (&MQTT_CONACK_FLAGS_SP, 0x1)])?; cx.close(); seq(cx, b, o + 1, &[(&MQTT_CONNACK_REASON_CODE, 1)])?; props(cx, b, o + 2, &MQTT_PROPERTIES)?; } else { cx.open(); cx.flags(b, o, 1, &[(&MQTT_CONACK_FLAGS_RESERVED, 0xfe), (&MQTT_CONACK_FLAGS_SP, 0x1)])?; cx.close(); seq(cx, b, o + 1, &[(&MQTT_CONACK_VAL, 1)])?; } }
        3 => {
            let tl = b.be16(o)? as usize; seq(cx, b, o, &[(&MQTT_TOPIC_LEN, 2)])?; let tp = cx.str(&MQTT_TOPIC, b, o + 2, tl)?; let mut e = o + 2 + tl; if q > 0 { let i = b.be16(e)?; info_add!(cx, " (id={i})"); seq(cx, b, e, &[(&MQTT_MSGID, 2)])?; e += 2; } info_add!(cx, " [{tp}]");
            if propsize(b.d, e, true).is_some() { e = props(cx, b, e, &MQTT_PROPERTIES)?; } if e < b.len() || n == 0 { seq(cx, b, e, &[(&MQTT_MSG, b.len()-e)])?; } else { cx.bytes(&MQTT_MSG, b, e, 0)?; }
        }
        4..=7 => { let i = b.be16(o)?; info_add!(cx, " (id={i})"); seq(cx, b, o, &[(&MQTT_MSGID, 2)])?; if n > 2 { let f: &'static Field = match t { 4 => &MQTT_PUBACK_REASON_CODE, 5 => &MQTT_PUBREC_REASON_CODE, 6 => &MQTT_PUBREL_REASON_CODE, _ => &MQTT_PUBCOMP_REASON_CODE }; cx.be(f, b, o + 2, 1)?; if n > 3 { props(cx, b, o + 3, &MQTT_PROPERTIES)?; } } }
        8 | 10 => {
            let i = b.be16(o)?; info_add!(cx, " (id={i})"); seq(cx, b, o, &[(&MQTT_MSGID, 2)])?; o += 2; let v5 = !topics(b.d, o, t == 8); if v5 { o = props(cx, b, o, &MQTT_PROPERTIES)?; }
            while o < b.len() { let tl = b.be16(o)? as usize; seq(cx, b, o, &[(&MQTT_TOPIC_LEN, 2)])?; let s = cx.str(&MQTT_TOPIC, b, o + 2, tl)?; if t == 8 { info_add!(cx, " [{s}]"); } o += 2 + tl; if t == 8 { if v5 { let v = b.u8(o)?; seq(cx, b, o, &[(&MQTT_SUBSCRIPTION_OPTIONS, 1)])?; let n = last(cx); append!(cx, n, ", Retain Handling: {}{}{}, QoS: {}", name(&MQTT_SUBSCRIPTION_OPTIONS_RETAIN, (v >> 4 & 3) as u64), if v & 8 != 0 { ", Retain As Published" } else { "" }, if v & 4 != 0 { ", No Local" } else { "" }, name(&MQTT_QOS, (v & 3) as u64)); cx.open(); cx.flags(b, o, 1, &[(&MQTT_SUBSCRIPTION_OPTIONS_RESERVED, 0xc0), (&MQTT_SUBSCRIPTION_OPTIONS_RETAIN, 0x30), (&MQTT_SUBSCRIPTION_OPTIONS_RAP, 0x8), (&MQTT_SUBSCRIPTION_OPTIONS_NL, 0x4), (&MQTT_SUBSCRIPTION_OPTIONS_QOS, 0x3)])?; cx.close(); } else { seq(cx, b, o, &[(&MQTT_SUB_QOS, 1)])?; } o += 1; } }
        }
        9 => { let i = b.be16(o)?; info_add!(cx, " (id={i})"); seq(cx, b, o, &[(&MQTT_MSGID, 2)])?; o += 2; let v5 = b.d[o..].iter().any(|x| !matches!(x, 0..=2 | 128)); if v5 { o = props(cx, b, o, &MQTT_PROPERTIES)?; } for i in o..b.len() { cx.be(if v5 { &MQTT_SUBACK_REASON_CODE } else { &MQTT_SUBACK_QOS }, b, i, 1)?; } }
        11 => { let i = b.be16(o)?; info_add!(cx, " (id={i})"); seq(cx, b, o, &[(&MQTT_MSGID, 2)])?; o += 2; if o < b.len() { o = props(cx, b, o, &MQTT_PROPERTIES)?; for i in o..b.len() { cx.be(&MQTT_UNSUBACK_REASON_CODE, b, i, 1)?; } } }
        14 | 15 if n > 0 => { cx.be(if t == 14 { &MQTT_DISCONNECT_REASON_CODE } else { &MQTT_AUTH_REASON_CODE }, b, o, 1)?; if n > 1 { props(cx, b, o + 1, &MQTT_PROPERTIES)?; } }
        _ => {}
    }
    Ok(())
}
static MQTT_MSGTYPE_NAMES: [&str; 15] = ["Connect Command", "Connect Ack", "Publish Message", "Publish Ack", "Publish Received", "Publish Release", "Publish Complete", "Subscribe Request", "Subscribe Ack", "Unsubscribe Request", "Unsubscribe Ack", "Ping Request", "Ping Response", "Disconnect Req", "Authentication Exchange"];
/// True if an MQTT 3 topic list fills the rest of the packet exactly; otherwise it is version 5 with properties.
fn topics(d: &[u8], mut o: usize, qos: bool) -> bool { while o < d.len() { let Some(l) = d.get(o..o + 2) else { return false }; let l = u16::from_be_bytes([l[0], l[1]]) as usize; if l == 0 { return false; } o += 2 + l; if qos { if !d.get(o).is_some_and(|q| *q < 3) { return false; } o += 1; } } o == d.len() }
/// Kind of a property value: byte, two bytes, four bytes, varint, string/data, string pair.
fn kind(id: u8) -> u8 { match id { 1 | 23 | 25 | 36 | 37 | 40..=42 => 1, 19 | 33..=35 => 2, 2 | 17 | 24 | 39 => 4, 11 => 5, 3 | 8 | 9 | 18 | 21 | 22 | 26 | 28 | 31 => 6, 38 => 7, _ => 0 } }
/// Size of a well-formed property block, used to tell version 5 packets from older ones without the CONNECT.
fn propsize(d: &[u8], o: usize, publish: bool) -> Option<usize> {
    let (n, l) = varint(d, o)?; let e = o + l + n; if e > d.len() { return None; } let mut p = o + l;
    while p < e { let id = d[p]; if publish && !matches!(id, 1 | 2 | 3 | 8 | 9 | 11 | 35 | 38) { return None; } p += 1; let s = |p: usize| d.get(p..p + 2).map(|x| 2 + u16::from_be_bytes([x[0], x[1]]) as usize); p += match kind(id) { 1 => 1, 2 => 2, 4 => 4, 5 => varint(d, p)?.1, 6 => s(p)?, 7 => { let a = s(p)?; a + s(p + a)? } _ => return None }; }
    (p == e).then_some(l + n)
}
fn props<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, f: &'static Field) -> R<usize> {
    let (n, l) = varint(b.d, o).ok_or(Short)?; let e = o + l + n; b.bytes(o, l + n)?; cx.add(f, b, o, l + n, Value::None); cx.open(); cx.add(&MQTT_PROPERTY_LEN, b, o, l, Value::U(n as u64)); let mut p = o + l; let w = b.sub(0, e);
    while p < e {
        let id = w.u8(p)?; seq(cx, w, p, &[(&MQTT_PROPERTY_ID, 1)])?; p += 1;
        match kind(id) {
            1 | 2 | 4 => { let k = kind(id) as usize; let f: &'static Field = match id { 36 => &MQTT_PROPERTY_MAX_QOS, 35 => &MQTT_PROPERTY_TOPIC_ALIAS, _ => &MQTT_PROP_NUMBER }; cx.be(f, w, p, k)?; p += k; }
            5 => { let (v, l) = varint(w.d, p).ok_or(Short)?; cx.add(&MQTT_PROP_NUMBER, w, p, l, Value::U(v as u64)); p += l; }
            6 if id == 3 => { let n = w.be16(p)? as usize; cx.str(&MQTT_PROPERTY_CONTENT_TYPE, w, p + 2, n)?; p += 2 + n; }
            6 => p = lstr(cx, &MQTT_PROP_STRING_LEN, &MQTT_PROP_STRING, w, p)?,
            7 => { p = lstr(cx, &MQTT_PROP_KEY_LEN, &MQTT_PROP_KEY, w, p)?; p = lstr(cx, &MQTT_PROP_VALUE_LEN, &MQTT_PROP_VALUE, w, p)?; }
            _ => { cx.str(&MQTT_PROP_UNKNOWN, w, p, e - p)?; p = e; }
        }
    }
    cx.close(); Ok(e)
}

fn sn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (l, h) = if b.u8(0)? == 1 { (b.be16(1)? as usize, 3) } else { (b.u8(0)? as usize, 1) }; if l < h + 1 { return Err(Short); } let t = b.u8(h)?; cx.layer(&MQTTSN, b, l); if !cx.info.starts_with("Encapsulated") { match MQTTSN_MSG_TYPE.lookup(t as u64) { Some(s) => info!(cx, "{s}"), None if matches!(t, 3 | 0x11 | 0x19) => info!(cx, "Reserved_{t:02X}"), None => info!(cx, "Unknown (0x{t:02x})") } }
    cx.add(&MQTTSN_MSG, b, 0, l, Value::None); cx.open(); seq(cx, b, h, &[(&MQTTSN_MSG_TYPE, 1)])?; cx.be(&MQTTSN_MSG_LEN, b, if h == 3 { 1 } else { 0 }, if h == 3 { 2 } else { 1 })?; let next = b.at(l); let b = b.sub(0, l); let o = h + 1; let e = b.len();
    let fl = |cx: &mut Cx<'a>, m: u8| -> R { let v = b.u8(o)?; seq(cx, b, o, &[(&MQTTSN_FLAGS, 1)])?; let n = last(cx); let mut s = String::new(); if m & v & 0x80 != 0 { s += ", DUP"; } if m & 0x60 != 0 { s = s + ", QoS: " + name(&MQTTSN_QOS, (v >> 5 & 3) as u64); } if m & v & 0x10 != 0 { s += ", Retain"; } if m & v & 8 != 0 { s += ", Will"; } if m & v & 4 != 0 { s += ", Clean Session"; } if m & 3 != 0 { s = s + ", Topic ID Type: " + name(&MQTTSN_TOPIC_ID_TYPE, (v & 3) as u64); } append!(cx, n, "{s}"); cx.open();
        for (f, k) in [(&MQTTSN_DUP, 0x80), (&MQTTSN_QOS, 0x60), (&MQTTSN_RETAIN, 0x10), (&MQTTSN_WILL, 8), (&MQTTSN_CLEAN_SESSION, 4), (&MQTTSN_TOPIC_ID_TYPE, 3)] { if m & k != 0 { cx.bits(f, b, o, 1, k as u64)?; } } cx.close(); Ok(()) };
    match t {
        0 => { seq(cx, b, o, &[(&MQTTSN_GW_ID, 1), (&MQTTSN_ADV_INTERV, 2)])?; }
        1 => { seq(cx, b, o, &[(&MQTTSN_RADIUS, 1)])?; }
        2 => { seq(cx, b, o, &[(&MQTTSN_GW_ID, 1)])?; if e > o + 1 { cx.str(&MQTTSN_GW_ADDR, b, o + 1, e - o - 1)?; } }
        4 => { fl(cx, 0x0c)?; seq(cx, b, o + 1, &[(&MQTTSN_PROTOCOL_ID, 1), (&MQTTSN_KEEP_ALIVE, 2)])?; cx.str(&MQTTSN_CLIENT_ID, b, o + 4, e.saturating_sub(o + 4))?; }
        5 | 0x1b | 0x1d => { seq(cx, b, o, &[(&MQTTSN_RETURN_CODE, 1)])?; }
        7 | 0x1a => if e > o { fl(cx, 0x70)?; cx.str(&MQTTSN_WILL_TOPIC, b, o + 1, e - o - 1)?; },
        9 | 0x1c => { cx.str(&MQTTSN_WILL_MSG, b, o, e - o)?; }
        0xa => { seq(cx, b, o, &[(&MQTTSN_TOPIC_ID, 2), (&MQTTSN_MSG_ID, 2)])?; cx.str(&MQTTSN_TOPIC, b, o + 4, e.saturating_sub(o + 4))?; }
        0xb | 0xd => { seq(cx, b, o, &[(&MQTTSN_TOPIC_ID, 2), (&MQTTSN_MSG_ID, 2), (&MQTTSN_RETURN_CODE, 1)])?; }
        0xc => { fl(cx, 0xf3)?; if b.u8(o)? & 3 == 2 { cx.str(&MQTTSN_TOPIC, b, o + 1, 2)?; } else { seq(cx, b, o + 1, &[(&MQTTSN_TOPIC_ID, 2)])?; } seq(cx, b, o + 3, &[(&MQTTSN_MSG_ID, 2)])?; cx.str(&MQTTSN_PUB_MSG, b, o + 5, e.saturating_sub(o + 5))?; }
        0xe | 0xf | 0x10 | 0x15 => { seq(cx, b, o, &[(&MQTTSN_MSG_ID, 2)])?; }
        0x12 | 0x14 => { fl(cx, if t == 0x12 { 0xe3 } else { 3 })?; seq(cx, b, o + 1, &[(&MQTTSN_MSG_ID, 2)])?; if b.u8(o)? & 3 == 1 { seq(cx, b, o + 3, &[(&MQTTSN_TOPIC_ID, 2)])?; } else { cx.str(&MQTTSN_TOPIC, b, o + 3, e.saturating_sub(o + 3))?; } }
        0x13 => { fl(cx, 0x60)?; seq(cx, b, o + 1, &[(&MQTTSN_TOPIC_ID, 2), (&MQTTSN_MSG_ID, 2), (&MQTTSN_RETURN_CODE, 1)])?; }
        0x16 => if e > o { cx.str(&MQTTSN_CLIENT_ID, b, o, e - o)?; },
        0x18 => if e >= o + 2 { seq(cx, b, o, &[(&MQTTSN_SLEEP_TIMER, 2)])?; },
        0xfe => { let k = (e - o).saturating_sub(1).min(4); cx.flags(b, o, 1, &[(&MQTTSN_CONTROL_INFO, 0x3)])?; seq(cx, b, o + 1, &[(&MQTTSN_WIRELESS_NODE_ID, k)])?; }
        _ => {}
    }
    cx.close(); if t == 0xfe && next.len() > 1 { cx.call(sn, next); } Ok(())
}

fn ctype(v: u64) -> String { let s = match v { 0 => "text/plain; charset=utf-8", 16 => "application/cose; cose-type=\"cose-encrypt0\"", 17 => "application/cose; cose-type=\"cose-mac0\"", 18 => "application/cose; cose-type=\"cose-sign1\"", 40 => "application/link-format", 41 => "application/xml", 42 => "application/octet-stream", 47 => "application/exi", 50 => "application/json", 51 => "application/json-patch+json", 52 => "application/merge-patch+json", 60 => "application/cbor", 61 => "application/cwt", 62 => "application/multipart-core", 63 => "application/cbor-seq", 96 => "application/cose; cose-type=\"cose-encrypt\"", 97 => "application/cose; cose-type=\"cose-mac\"", 98 => "application/cose; cose-type=\"cose-sign\"", 101 => "application/cose-key", 102 => "application/cose-key-set", 110 => "application/senml+json", 111 => "application/sensml+json", 112 => "application/senml+cbor", 113 => "application/sensml+cbor", 256 => "application/coap-group+json", 310 => "application/senml+xml", 311 => "application/sensml+xml", 10000 => "application/vnd.ocf+cbor", 11542 => "application/vnd.oma.lwm2m+tlv", 11543 => "application/vnd.oma.lwm2m+json", _ => return format!("Unknown Type {v}") }; s.into() }
fn spaced(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ") }
fn coap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (h, code, mid) = (b.u8(0)?, b.u8(1)?, b.be16(2)?); let tl = (h & 15) as usize; let ly = cx.layer(&COAP, b, b.len()); let cs = match COAP_CODE.lookup(code as u64) { Some(s) => s.to_string(), None => format!("Unknown {code}") };
    append!(cx, ly, ", {}, {cs}, MID:{mid}", name(&COAP_TYPE, (h >> 4 & 3) as u64)); info!(cx, "{}, MID:{mid}, {cs}", ["CON", "NON", "ACK", "RST"][(h >> 4 & 3) as usize]); cx.flags(b, 0, 1, &[(&COAP_VERSION, 0xc0), (&COAP_TYPE, 0x30), (&COAP_TOKEN_LEN, 0xf)])?; seq(cx, b, 1, &[(&COAP_CODE, 1), (&COAP_MID, 2)])?; if h >> 6 != 1 || tl > 8 { return Ok(()); }
    if tl > 0 { seq(cx, b, 4, &[(&COAP_TOKEN, tl)])?; info_add!(cx, ", TKN:{}", spaced(b.bytes(4, tl)?)); }
    let (mut o, mut num, mut i) = (4 + tl, 0usize, 0); let (mut host, mut port, mut path, mut query, mut ct, mut blk, mut any) = (None, None, String::new(), String::new(), None, None, false);
    while o < b.len() {
        let x = b.u8(o)?; if x == 0xff { seq(cx, b, o, &[(&COAP_OPT_END_MARKER, 1)])?; o += 1; break; } i += 1;
        let ext = |v: u8, p: &mut usize| -> R<usize> { Ok(match v { 13 => { *p += 1; b.u8(*p - 1)? as usize + 13 } 14 => { *p += 2; b.be16(*p - 2)? as usize + 269 } 15 => return Err(Short), v => v as usize }) };
        let (s, mut p) = (o, o + 1); let d = ext(x >> 4, &mut p)?; let dp = p; let n = ext(x & 15, &mut p)?; num += d; let v = b.bytes(p, n)?; let c = b.sub(p, n); let val = if n <= 4 { c.be(0, n).unwrap_or(0) } else { 0 };
        let st = |v: &[u8]| if v.is_empty() { "(null)".to_string() } else { String::from_utf8_lossy(v).into_owned() }; let hx = |v: &[u8]| if v.is_empty() { "(null)".to_string() } else { spaced(v) };
        let (nm, sh) = match num { 1 => ("If-Match", hx(v)), 3 => ("Uri-Host", st(v)), 4 => ("Etag", hx(v)), 5 => ("If-None-Match", String::new()), 6 => ("Observe", val.to_string()), 7 => ("Uri-Port", val.to_string()), 8 => ("Location-Path", st(v)), 9 => ("OSCORE", hx(v)), 11 => ("Uri-Path", st(v)), 12 => ("Content-Format", ctype(val)), 14 => ("Max-age", val.to_string()), 15 => ("Uri-Query", st(v)), 16 => ("Hop-Limit", val.to_string()), 17 => ("Accept", if n == 0 { "(null)".into() } else { ctype(val) }), 20 => ("Location-Query", st(v)), 21 => ("EDHOC", String::new()), 19 | 23 | 27 | 31 => { let sz = if val & 7 == 7 { 0 } else { 16u32 << (val & 7) }; (match num { 19 => "Q-Block1", 23 => "Block2", 31 => "Q-Block2", _ => "Block1" }, format!("NUM:{}, M:{}, SZX:{sz}", val >> 4, val >> 3 & 1)) } 28 => ("Size2", val.to_string()), 35 => ("Proxy-Uri", st(v)), 39 => ("Proxy-Scheme", st(v)), 60 => ("Size1", val.to_string()), 252 => ("Echo", hx(v)), 258 => ("No-Response", val.to_string()), 292 => ("Request-Tag", hx(v)), 2049 => ("OCF-Accept-Content-Format-Version", val.to_string()), 2053 => ("OCF-Content-Format-Version", val.to_string()), _ => ("Unknown Option", if n == 0 { String::new() } else { format!("{num}") }) };
        if cx.mode != Mode::Index { let t = format!("#{i}: {nm}"); let x = cx.add_str(&COAP_OPT_NAME, b, s, p + n - s, &t); if !sh.is_empty() { append!(cx, x, ": {sh}"); } cx.open(); let t = format!("Type {num}, {}, {}{}", if num & 1 != 0 { "Critical" } else { "Elective" }, if num & 2 != 0 { "Unsafe" } else { "Safe" }, if num & 0x1e == 0x1c { ", NoCacheKey" } else { "" }); cx.add_str(&COAP_OPT_DESC, b, s, p - s, &t);
            cx.flags(b, s, 1, &[(&COAP_OPT_DELTA, 0xf0), (&COAP_OPT_LENGTH, 0xf)])?; if dp > s + 1 { cx.add(&COAP_OPT_DELTA_EXT, b, s + 1, dp - s - 1, Value::U(b.be(s + 1, dp - s - 1)?)); } if p > dp { cx.add(&COAP_OPT_LENGTH_EXT, b, dp, p - dp, Value::U(b.be(dp, p - dp)?)); } }
        let nv = |cx: &mut Cx<'a>, f: &'static Field| { cx.add(f, b, p, n, Value::U(val)); };
        match num {
            1 => { cx.bytes(&COAP_OPT_IF_MATCH, b, p, n)?; } 4 => { cx.bytes(&COAP_OPT_ETAG, b, p, n)?; } 252 => { cx.bytes(&COAP_OPT_OPT_ECHO, b, p, n)?; } 292 => { cx.bytes(&COAP_OPT_OPT_REQUEST_TAG, b, p, n)?; }
            3 => { host = Some(cx.str(&COAP_OPT_URI_HOST, b, p, n)?); } 7 => { nv(cx, &COAP_OPT_URI_PORT); port = Some(val); } 8 => { cx.str(&COAP_OPT_LOCATION_PATH, b, p, n)?; } 20 => { cx.str(&COAP_OPT_LOCATION_QUERY, b, p, n)?; } 35 => { cx.str(&COAP_OPT_PROXY_URI, b, p, n)?; } 39 => { cx.str(&COAP_OPT_PROXY_SCHEME, b, p, n)?; }
            11 => { let s = cx.str(&COAP_OPT_URI_PATH, b, p, n)?; path = path + "/" + s; any = true; } 15 => { let s = cx.str(&COAP_OPT_URI_QUERY, b, p, n)?; query += if query.is_empty() { "?" } else { "&" }; query += s; }
            6 => nv(cx, &COAP_OPT_OBSERVE), 14 => nv(cx, &COAP_OPT_MAX_AGE), 16 => nv(cx, &COAP_OPT_HOP_LIMIT), 28 => {}, 60 => nv(cx, &COAP_OPT_SIZE1), 258 => nv(cx, &COAP_OPT_OPT_NO_RESPONSE), 2049 => nv(cx, &COAP_OPT_OPT_OCF_ACCEPT_VERSION), 2053 => nv(cx, &COAP_OPT_OPT_OCF_VERSION),
            12 => { ct = Some(sh.clone()); cx.add_str(&COAP_OPT_CTYPE, b, p, n, &sh); } 17 => { cx.add_str(&COAP_OPT_ACCEPT, b, p, n, &sh); }
            19 | 23 | 27 | 31 => { cx.add(&COAP_OPT_BLOCK_NUMBER, b, p, n, Value::U(val >> 4)); cx.add(&COAP_OPT_BLOCK_MFLAG, b, p, n, Value::U(val >> 3 & 1)); cx.add(&COAP_OPT_BLOCK_SIZE, b, p, n, Value::U(val & 7)); blk = Some((val >> 4, val & 8 != 0, matches!(num, 19 | 27))); }
            5 => {} 9 => oscore(cx, c)?,
            _ => if n > 0 { cx.bytes(&COAP_OPT_UNKNOWN, b, p, n)?; },
        }
        cx.close(); o = p + n;
    }
    // A request's block option is the last one unless it carries that block's data itself.
    if let Some((n, m, up)) = blk { let req = code < 32; info_add!(cx, ", {}Block #{n}", if !m && n > 0 && req == up { "End of " } else { "" }); }
    let mut uri = match host { Some(h) => { let h = if h.contains(':') { format!("[{h}]") } else { h.to_string() }; match port { Some(p) => format!("coap://{h}:{p}"), None => format!("coap://{h}") } } None => String::new() }; if any || !uri.is_empty() { uri += &path; info_add!(cx, ", {uri}{query}"); if cx.mode != Mode::Index { cx.add_str(&COAP_OPT_URI_PATH_RECON, b, 0, 0, &uri); let n = last(cx); cx.flag(n, GENERATED); } }
    if o < b.len() {
        let l = b.len() - o; let t = ct.clone().unwrap_or_else(|| if code >= 128 { "text/plain; charset=utf-8" } else { "application/octet-stream" }.into()); if cx.mode != Mode::Index { let s = format!("Payload Content-Format: {t}{}, Length: {l}", if ct.is_none() { " (no Content-Format)" } else { "" }); cx.add_str(&COAP_PAYLOAD, b, o, l, &s); cx.open(); cx.add_str(&COAP_PAYLOAD_DESC, b, o, l, &t); cx.gen(&COAP_PAYLOAD_LENGTH, Value::U(l as u64)); cx.close(); }
        let r = b.at(o); if t.starts_with("application/json") && cx.call_named("json", r) { info_add!(cx, " (application/json)"); } else { let p = cx.protocol; if t.starts_with("text/plain") { info_add!(cx, " (text/plain)"); } let s = cx.info.clone(); cx.data(r); cx.info = s; cx.protocol = p; }
    }
    Ok(())
}
fn oscore<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.is_empty() { return Ok(()); } let f = b.u8(0)?; cx.flags(b, 0, 1, &[(&COAP_OPT_OBJECT_SECURITY_RESERVED, 0xe0), (&COAP_OPT_OBJECT_SECURITY_KID_CONTEXT_PRESENT, 0x10), (&COAP_OPT_OBJECT_SECURITY_KID_PRESENT, 0x8), (&COAP_OPT_OBJECT_SECURITY_PIV_LEN, 0x7)])?; let n = (f & 7) as usize; let mut o = 1;
    if n > 0 { o = seq(cx, b, o, &[(&COAP_OPT_OBJECT_SECURITY_PIV, n)])?; } if f & 16 != 0 { let k = b.u8(o)? as usize; o = seq(cx, b, o, &[(&COAP_OPT_OBJECT_SECURITY_KID_CONTEXT_LEN, 1), (&COAP_OPT_OBJECT_SECURITY_KID_CONTEXT, k)])?; } if f & 8 != 0 && o < b.len() { seq(cx, b, o, &[(&COAP_OPT_OBJECT_SECURITY_KID, b.len()-o)])?; } Ok(())
}

fn someip<'a>(cx: &mut Cx<'a>, mut b: Buf<'a>) -> R {
    let mut first = !cx.info.contains("SOME/IP");
    while b.len() >= 8 {
        let (sv, m, l) = (b.be16(0)?, b.be16(2)?, b.be32(4)? as usize); let ly = cx.layer(&SOMEIP, b, l.saturating_add(8)); let s = format!("(Service ID: 0x{sv:04x}, Method ID: 0x{m:04x}, Length: {l})"); append!(cx, ly, " {s}"); if first { cx.info.clear(); } info_add!(cx, "SOME/IP {s}  "); first = false;
        cx.be(&SOMEIP_SERVICEID, b, 0, 2)?; cx.be(&SOMEIP_METHODID, b, 2, 2)?; cx.gen(&SOMEIP_MESSAGEID, Value::U((sv as u64) << 16 | m as u64)); let n = last(cx); cx.hide(n); seq(cx, b, 4, &[(&SOMEIP_LENGTH, 4)])?; if l < 8 { return Err(Short); }
        seq(cx, b, 8, &[(&SOMEIP_CLIENTID, 2), (&SOMEIP_SESSIONID, 2), (&SOMEIP_PROTOVERSION, 1), (&SOMEIP_INTERFACEVERSION, 1), (&SOMEIP_MESSAGETYPE, 1)])?; let t = b.u8(14)?; let n = last(cx); let base = (t & !0x20) as u64; label!(cx, n, "Message Type: 0x{t:02x} ({}){}", MT.iter().find(|x| x.0 == base).map_or("Unknown Message Type", |x| x.1), if t & 0x20 != 0 { " (SOME/IP-TP segment)" } else { "" });
        cx.open(); cx.flags(b, 14, 1, &[(&SOMEIP_MESSAGETYPE_ACK, 0x40), (&SOMEIP_MESSAGETYPE_TP, 0x20)])?; cx.close(); seq(cx, b, 15, &[(&SOMEIP_RETURNCODE, 1)])?; let p = b.sub(16, l - 8); let o = if t & 0x20 != 0 { let v = b.be32(16)?; cx.bytes(&SOMEIP_TP, b, 16, p.len())?; cx.open(); cx.add(&SOMEIP_TP_OFFSET, b, 16, 4, Value::U((v & !15) as u64)); cx.flags(b, 16, 4, &[(&SOMEIP_TP_OFFSET_ENCODED, 0xfffffff0)])?; cx.flags(b, 16, 4, &[(&SOMEIP_TP_FLAGS_RESERVED, 0xe), (&SOMEIP_TP_FLAGS_MORE_SEGMENTS, 0x1)])?; cx.close(); 4 } else { 0 };
        if sv == 0xffff && m == 0x8100 { let d = cx.depth; cx.call(sd, p); cx.depth = d; } else if p.len() > o { let k = p.len() - o; seq(cx, p, o, &[(&SOMEIP_PAYLOAD, k)])?; } b.bytes(16, l - 8)?; b = b.at(8 + l);
    }
    if first { return Err(Short); } Ok(())
}
fn any16(v: u16) -> String { if v == 0xffff { "ANY".into() } else { format!("0x{v:04x}") } }
fn sd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = b.u8(0)?; cx.layer(&SOMEIPSD, b, b.len()); info!(cx, "SOME/IP-SD "); seq(cx, b, 0, &[(&SOMEIPSD_FLAGS, 1)])?; let n = last(cx); for (m, s) in [(128, "Reboot Flag"), (64, "Unicast Flag"), (32, "Explicit Initial Events Flag")] { if f & m != 0 { append!(cx, n, ", {s}"); } } cx.open(); cx.flags(b, 0, 1, &[(&SOMEIPSD_FLAGS_REBOOT, 0x80), (&SOMEIPSD_FLAGS_UNICAST, 0x40), (&SOMEIPSD_FLAGS_EXP_INIT_EVENTS, 0x20)])?; cx.close();
    seq(cx, b, 1, &[(&SOMEIPSD_RESERVED, 3), (&SOMEIPSD_LENGTH_ENTRIESARRAY, 4)])?; let el = b.be32(4)? as usize; let mut seen = 0u8;
    if el > 0 { b.bytes(8, el)?; cx.add(&SOMEIPSD_ENTRIES, b, 8, el, Value::None); cx.open(); let mut o = 8; while o + 16 <= 8 + el { entry(cx, b.sub(o, 16), &mut seen)?; o += 16; } cx.close(); }
    for (i, s) in ["Find", "StopOffer", "Offer", "StopSubscribe", "Subscribe", "SubscribeNack", "SubscribeAck"].iter().enumerate() { if seen & 1 << i != 0 { info_add!(cx, "[{s}]"); } }
    let o = 8 + el; let ol = b.be32(o)? as usize; seq(cx, b, o, &[(&SOMEIPSD_LENGTH_OPTIONSARRAY, 4)])?; if ol == 0 { return Ok(()); } let e = (o + 4 + ol).min(b.len()); cx.add(&SOMEIPSD_OPTIONS, b, o + 4, ol, Value::None); cx.open(); let (mut o, mut i) = (o + 4, 0); while o + 3 <= e { let l = b.be16(o)? as usize; option(cx, b.sub(0, e).at(o).sub(0, l + 3), i)?; o += 3 + l; i += 1; } cx.close(); Ok(())
}
fn entry<'a>(cx: &mut Cx<'a>, b: Buf<'a>, seen: &mut u8) -> R {
    let (t, sv, inst, maj, ttl, min) = (b.u8(0)?, b.be16(4)?, b.be16(6)?, b.u8(8)?, b.be24(9)?, b.be32(12)?); let (i1, i2, c) = (b.u8(1)? as u32, b.u8(2)? as u32, b.u8(3)?); let mut r = Vec::new(); for (i, n) in [(i1, c >> 4), (i2, c & 15)] { if n > 0 { r.push(format!("{i}-{}", i + n as u32 - 1)); } } let r = if r.is_empty() { "None".to_string() } else { r.join(",") };
    let (s, g, k, h): (&str, bool, u8, Option<&'static Field>) = match (t, ttl) { (0, _) => ("Find Service", false, 0, Some(&SOMEIPSD_ENTRY_FINDSERVICE)), (1, 0) => ("Stop Offer Service", false, 1, Some(&SOMEIPSD_ENTRY_STOPOFFERSERVICE)), (1, _) => ("Offer Service", false, 2, Some(&SOMEIPSD_ENTRY_OFFERSERVICE)), (6, 0) => ("Stop Subscribe Eventgroup", true, 3, Some(&SOMEIPSD_ENTRY_STOPSUBSCRIBEEVENTGROUP)), (6, _) => ("Subscribe Eventgroup", true, 4, Some(&SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUP)), (7, 0) => ("Subscribe Eventgroup Negative Ack", true, 5, Some(&SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUPNACK)), (7, _) => ("Subscribe Eventgroup Ack", true, 6, Some(&SOMEIPSD_ENTRY_SUBSCRIBEEVENTGROUPACK)), _ => ("Unknown", false, 7, None) }; *seen |= 1 << k;
    cx.add(&SOMEIPSD_ENTRY, b, 0, 16, Value::None); let n = last(cx); let (mj, mn) = (if maj == 255 { "ANY".into() } else { maj.to_string() }, if min == u32::MAX { "ANY".into() } else { min.to_string() });
    if g { label!(cx, n, "{s} Entry (Service ID {}, Instance ID {}, Version {mj}, Eventgroup ID {}, Options: {r})", any16(sv), any16(inst), any16(min as u16)); } else { label!(cx, n, "{s} Entry (Service ID {}, Instance ID {}, Version {mj}.{mn}, Options: {r})", any16(sv), any16(inst)); }
    cx.open(); seq(cx, b, 0, &[(&SOMEIPSD_ENTRY_TYPE, 1)])?; let n = last(cx); append!(cx, n, " ({s})"); seq(cx, b, 1, &[(&SOMEIPSD_ENTRY_INDEX1, 1), (&SOMEIPSD_ENTRY_INDEX2, 1)])?; cx.flags(b, 3, 1, &[(&SOMEIPSD_ENTRY_NUMOPT1, 0xf0), (&SOMEIPSD_ENTRY_NUMOPT2, 0xf)])?; if cx.mode != Mode::Index { cx.add_str(&SOMEIPSD_ENTRY_OPTIONSREFERENCED, b, 1, 3, &r); let n = last(cx); cx.flag(n, GENERATED); } seq(cx, b, 4, &[(&SOMEIPSD_ENTRY_SERVICEID, 2), (&SOMEIPSD_ENTRY_INSTANCEID, 2), (&SOMEIPSD_ENTRY_MAJORVER, 1), (&SOMEIPSD_ENTRY_TTL, 3)])?;
    if g { seq(cx, b, 12, &[(&SOMEIPSD_ENTRY_RESERVED, 1)])?; cx.flags(b, 13, 1, &[(&SOMEIPSD_ENTRY_INITIALEVENTS, 0x80), (&SOMEIPSD_ENTRY_RESERVED2, 0x70), (&SOMEIPSD_ENTRY_COUNTER, 0xf)])?; seq(cx, b, 14, &[(&SOMEIPSD_ENTRY_EVENTGROUPID, 2)])?; } else { seq(cx, b, 12, &[(&SOMEIPSD_ENTRY_MINORVER, 4)])?; }
    if let Some(f) = h { let v = if g { (sv as u64) << 32 | (inst as u64) << 16 | min as u64 & 0xffff } else { (sv as u64) << 16 | inst as u64 }; let n = cx.gen(f, Value::U(v)); cx.hide(n); } cx.close(); Ok(())
}
fn option<'a>(cx: &mut Cx<'a>, b: Buf<'a>, i: usize) -> R {
    let (l, t) = (b.be16(0)?, b.u8(2)?); let nm = match t { 1 => "Configuration", 2 => "Load Balancing", 4 => "IPv4 Endpoint", 6 => "IPv6 Endpoint", 0x14 => "IPv4 Multicast", 0x16 => "IPv6 Multicast", 0x24 => "IPv4 SD Endpoint", 0x26 => "IPv6 SD Endpoint", _ => "Unknown" }; text!(cx, b, 0, b.len(), "{i}: {nm} Option"); let top = last(cx); cx.open(); seq(cx, b, 0, &[(&SOMEIPSD_OPTION_LENGTH, 2), (&SOMEIPSD_OPTION_TYPE, 1), (&SOMEIPSD_OPTION_RESERVED, 1)])?;
    match t & 0xf { 4 | 6 if t >> 4 < 3 && l >= if t & 2 == 0 { 9 } else { 21 } => { let n = if t & 2 == 0 { let a = cx.ip4(&SOMEIPSD_OPTION_IPV4ADDRESS, b, 4)?; append!(cx, top, " ({}", v4(a)); 4 } else { let a = cx.ip6(&SOMEIPSD_OPTION_IPV6ADDRESS, b, 4)?; append!(cx, top, " ({}", v6(a)); 16 }; seq(cx, b, 4 + n, &[(&SOMEIPSD_OPTION_RESERVED2, 1), (&SOMEIPSD_OPTION_PROTO, 1)])?; let p = match b.u8(5 + n)? { 6 => "TCP", 17 => "UDP", _ => "Unknown" }; let x = last(cx); append!(cx, x, " ({p})"); seq(cx, b, 6 + n, &[(&SOMEIPSD_OPTION_PORT, 2)])?; append!(cx, top, ":{} ({p}))", b.be16(6 + n)?); }
        2 if t == 2 && l >= 5 => { seq(cx, b, 4, &[(&SOMEIPSD_OPTION_PRIORITY, 2), (&SOMEIPSD_OPTION_WEIGHT, 2)])?; }
        1 if t == 1 => { let n = b.len().saturating_sub(4); cx.str(&SOMEIPSD_OPTION_CONFIG_STRING, b, 4, n)?; cx.open(); let mut o = 4; while o < b.len() { let k = b.u8(o)? as usize; if k == 0 || o + 1 + k > b.len() { break; } cx.str(&SOMEIPSD_OPTION_CONFIG_STRING_ELEMENT, b, o + 1, k)?; o += 1 + k; } cx.close(); }
        _ => if b.len() > 4 { seq(cx, b, 4, &[(&SOMEIPSD_OPTION_UNKNOWN_DATA, b.len()-4)])?; } }
    cx.close(); Ok(())
}

fn doip<'a>(cx: &mut Cx<'a>, mut b: Buf<'a>) -> R {
    let mut first = !cx.stream.is_some() || !cx.info.contains(" message") && !cx.info.contains(" request") && !cx.info.contains(" response") && !cx.info.contains("DoIP");
    loop {
        let (v, inv, t, l) = (b.u8(0)?, b.u8(1)?, b.be16(2)?, b.be32(4)? as usize); cx.layer(&DOIP, b, l.saturating_add(8)); let s = match DOIP_TYPE.lookup(t as u64) { _ if v ^ inv != 0xff || !matches!(v, 1..=4 | 0xff) => "Invalid/unsupported DoIP version".into(), Some(s) => s.to_string(), None => format!("0x{t:04x} Unknown Payload") }; if first { info!(cx, "{s}"); } else { info_add!(cx, " / {s}"); } first = false;
        text!(cx, b, 0, 8, "Header"); cx.open(); seq(cx, b, 0, &[(&DOIP_VERSION, 1), (&DOIP_INVERSE, 1), (&DOIP_TYPE, 2), (&DOIP_LENGTH, 4)])?; cx.close(); if v ^ inv != 0xff { return Ok(()); } let p = b.sub(8, l);
        match t {
            0 => { seq(cx, p, 0, &[(&DOIP_NACK_CODE, 1)])?; } 2 => { seq(cx, p, 0, &[(&DOIP_EID, 6)])?; } 3 => { cx.str(&DOIP_VIN, p, 0, 17)?; }
            4 => { cx.str(&DOIP_VIN, p, 0, 17)?; seq(cx, p, 17, &[(&DOIP_LOGICAL_ADDRESS, 2), (&DOIP_EID, 6), (&DOIP_GID, 6), (&DOIP_FURTHER_ACTION, 1)])?; if l > 32 { seq(cx, p, 32, &[(&DOIP_SYNC_STATUS, 1)])?; } }
            5 => { seq(cx, p, 0, &[(&DOIP_SOURCE_ADDRESS, 2)])?; let k = if v == 1 { seq(cx, p, 2, &[(&DOIP_ACTIVATION_TYPE_V1, 2)])?; 4 } else { seq(cx, p, 2, &[(&DOIP_ACTIVATION_TYPE, 1)])?; 3 }; seq(cx, p, k, &[(&DOIP_RESERVED_ISO, 4)])?; if l > k + 4 { seq(cx, p, k + 4, &[(&DOIP_RESERVED_OEM, 4)])?; } }
            6 => { seq(cx, p, 0, &[(&DOIP_TESTER_LOGICAL_ADDRESS, 2), (&DOIP_SOURCE_ADDRESS, 2), (&DOIP_RESPONSE_CODE, 1), (&DOIP_RESERVED_ISO, 4)])?; if l > 9 { seq(cx, p, 9, &[(&DOIP_RESERVED_OEM, 4)])?; } }
            8 => { seq(cx, p, 0, &[(&DOIP_SOURCE_ADDRESS, 2)])?; }
            0x4002 => { seq(cx, p, 0, &[(&DOIP_NODE_TYPE, 1), (&DOIP_MAX_SOCKETS, 1), (&DOIP_SOCKETS, 1)])?; if l > 3 { seq(cx, p, 3, &[(&DOIP_MAX_DATA_SIZE, 4)])?; } } 0x4004 => { seq(cx, p, 0, &[(&DOIP_POWER_MODE, 1)])?; }
            0x8001 => { seq(cx, p, 0, &[(&DOIP_SOURCE_ADDRESS, 2), (&DOIP_TARGET_ADDRESS, 2)])?; let u = p.at(4); if u.len() > 0 { let (a, i) = (cx.protocol, cx.info.clone()); if !cx.call_named("uds", u) { cx.data(u); cx.protocol = a; cx.info = i; } } }
            0x8002 | 0x8003 => { seq(cx, p, 0, &[(&DOIP_SOURCE_ADDRESS, 2), (&DOIP_TARGET_ADDRESS, 2)])?; if t == 0x8002 { seq(cx, p, 4, &[(&DOIP_DIAG_ACK_CODE, 1)])?; } else { seq(cx, p, 4, &[(&DOIP_DIAG_NACK_CODE, 1)])?; } if l > 5 { seq(cx, p, 5, &[(&DOIP_PREVIOUS, l-5)])?; } }
            1 | 7 | 0x4001 | 0x4003 => {} _ => if l > 0 { seq(cx, p, 0, &[(&DOIP_DATA, p.len())])?; },
        }
        b.bytes(8, l)?; b = b.at(8 + l); if b.len() < 8 { return Ok(()); }
    }
}
