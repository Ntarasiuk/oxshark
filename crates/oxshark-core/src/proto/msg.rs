//! Message brokers and RPC encodings: AMQP 0-9-1 and 1.0, Kafka, NATS, STOMP, ZooKeeper, ZMTP, OpenWire, Thrift,
//! Beanstalk and raw Protocol Buffers.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    AQ_TYPE10 = uint("amqp.type", "Type").vals(&[(0,"AMQP"),(1,"SASL")]);
    BS_ARG = string("beanstalk.argument", "Argument");
    BS_BODY = bytes("beanstalk.body", "Body");
    BS_COMMAND = string("beanstalk.command", "Command");
    KF_XCTL = int("kafka.node_id", "Controller ID");
    NA_COMMAND = string("nats.command", "Command");
    NA_ERROR = string("nats.error", "Error");
    NA_HEADER = string("nats.header", "Header");
    NA_HSIZE = uint("nats.header_size", "Header Size");
    NA_JSON = string("nats.options", "Options");
    NA_MAX = string("nats.max_msgs", "Max Messages");
    NA_PAYLOAD = bytes("nats.payload", "Payload");
    NA_QUEUE = string("nats.queue_group", "Queue Group");
    NA_REPLY = string("nats.reply_to", "Reply To");
    NA_SID = string("nats.sid", "Subscription ID");
    NA_SIZE = uint("nats.payload_size", "Payload Size");
    NA_SUBJECT = string("nats.subject", "Subject");
    SP_BODY = string("stomp.body", "Body");
    SP_COMMAND = string("stomp.command", "Command");
    SP_HEADER = string("stomp.header", "Header");
    SP_NAME = string("stomp.header.name", "Name");
    SP_VALUE = string("stomp.header.value", "Value");
    TH_CTYPE = hex("thrift.type", "Type", 2).vals(&[(0,"CT_STOP"),(1,"CT_BOOL_TRUE"),(2,"CT_BOOL_FALSE"),(3,"CT_I8"),(4,"CT_I16"),(5,"CT_I32"),(6,"CT_I64"),(7,"CT_DOUBLE"),(8,"CT_BINARY"),(9,"CT_LIST"),(10,"CT_SET"),(11,"CT_MAP"),(12,"CT_STRUCT"),(13,"CT_UUID")]);
    TH_KTYPE = hex("thrift.type", "Key Type", 2).vals(&[(2,"T_BOOL"),(3,"T_I8"),(4,"T_DOUBLE"),(6,"T_I16"),(8,"T_I32"),(10,"T_I64"),(11,"T_BINARY"),(12,"T_STRUCT"),(13,"T_MAP"),(14,"T_SET"),(15,"T_LIST"),(16,"T_UUID")]);
    TH_VTYPE = hex("thrift.type", "Value Type", 2).vals(&[(2,"T_BOOL"),(3,"T_I8"),(4,"T_DOUBLE"),(6,"T_I16"),(8,"T_I32"),(10,"T_I64"),(11,"T_BINARY"),(12,"T_STRUCT"),(13,"T_MAP"),(14,"T_SET"),(15,"T_LIST"),(16,"T_UUID")]);
    ZK_CHILD = string("zookeeper.child", "Child");
    ZK_CMD = string("zookeeper.command", "Four Letter Command");
    ZK_DATA = bytes("zookeeper.data", "Data");
    ZK_ERR = int("zookeeper.error", "Error").vals(&[(0,"Ok"),(-1i64 as u64,"SystemError"),(-2i64 as u64,"RuntimeInconsistency"),(-3i64 as u64,"DataInconsistency"),(-4i64 as u64,"ConnectionLoss"),(-5i64 as u64,"MarshallingError"),(-6i64 as u64,"Unimplemented"),(-7i64 as u64,"OperationTimeout"),(-8i64 as u64,"BadArguments"),(-101i64 as u64,"NoNode"),(-102i64 as u64,"NoAuth"),(-103i64 as u64,"BadVersion"),(-108i64 as u64,"NoChildrenForEphemerals"),(-110i64 as u64,"NodeExists"),(-111i64 as u64,"NotEmpty"),(-112i64 as u64,"SessionExpired"),(-113i64 as u64,"InvalidCallback"),(-114i64 as u64,"InvalidACL"),(-115i64 as u64,"AuthFailed"),(-118i64 as u64,"SessionMoved"),(-119i64 as u64,"NotReadOnly")]);
    ZK_ESTATE = int("zookeeper.event_state", "Event State").vals(&[(0,"Disconnected"),(3,"SyncConnected"),(4,"AuthFailed"),(5,"ConnectedReadOnly"),(6,"SaslAuthenticated"),(-112i64 as u64,"Expired")]);
    ZK_ETYPE = int("zookeeper.event_type", "Event Type").vals(&[(-1i64 as u64,"None"),(1,"NodeCreated"),(2,"NodeDeleted"),(3,"NodeDataChanged"),(4,"NodeChildrenChanged")]);
    ZK_LEN = uint("zookeeper.len", "Length");
    ZK_OP = int("zookeeper.opcode", "Operation").vals(&[(-11i64 as u64,"closeSession"),(-10i64 as u64,"createSession"),(0,"notification"),(1,"create"),(2,"delete"),(3,"exists"),(4,"getData"),(5,"setData"),(6,"getACL"),(7,"setACL"),(8,"getChildren"),(9,"sync"),(11,"ping"),(12,"getChildren2"),(13,"check"),(14,"multi"),(15,"create2"),(16,"reconfig"),(17,"checkWatches"),(18,"removeWatches"),(19,"createContainer"),(20,"deleteContainer"),(21,"createTTL"),(22,"multiRead"),(100,"auth"),(101,"setWatches"),(102,"sasl"),(103,"getEphemerals"),(104,"getAllChildrenNumber"),(105,"setWatches2"),(106,"addWatch"),(107,"whoAmI")]);
    ZK_PASSWORD = bytes("zookeeper.password", "Password");
    ZK_PATH = string("zookeeper.path", "Path");
    ZK_PROTO = int("zookeeper.protocol_version", "Protocol Version");
    ZK_READONLY = boolean("zookeeper.read_only", "Read Only");
    ZK_RESPONSE_IN = framenum("zookeeper.response_in", "Response In");
    ZK_RESPONSE_TO = framenum("zookeeper.response_to", "Response To");
    ZK_SESSION = hex("zookeeper.session_id", "Session ID", 16);
    ZK_TIME = duration("zookeeper.time", "Response Time");
    ZK_TIMEOUT = int("zookeeper.timeout", "Timeout");
    ZK_VERSION = int("zookeeper.version", "Version");
    ZK_WATCH = boolean("zookeeper.watch", "Watch");
    ZK_XID = int("zookeeper.xid", "XID");
    ZK_ZXID = int("zookeeper.zxid", "Transaction ID");
    AQ = proto("amqp", "Advanced Message Queuing Protocol", "AMQP");
    AQ_APPLICATIONPROPERTIES = none("amqp.applicationProperties", "Application-Properties");
    AQ_ARGUMENTS_OFFEREDCAPABILITIES = none("amqp.arguments.offeredCapabilities", "Offered-Capabilities");
    AQ_ARGUMENTS_OFFEREDCAPABILITIES_SYM = string("amqp.arguments.offeredCapabilities_sym", "Offered-Capabilities");
    AQ_CHANNEL = uint("amqp.channel", "Channel");
    AQ_DATA = bytes("amqp.data", "Data");
    AQ_DELIVERY_STATE_ACCEPTED = none("amqp.delivery-state.accepted", "Accepted");
    AQ_DELIVERY_STATE_MODIFIED = none("amqp.delivery-state.modified", "Modified");
    AQ_DELIVERY_STATE_RECEIVED = none("amqp.delivery-state.received", "Received");
    AQ_DELIVERY_STATE_REJECTED = none("amqp.delivery-state.rejected", "Rejected");
    AQ_DELIVERY_STATE_RELEASED = none("amqp.delivery-state.released", "Released");
    AQ_DELIVERYANNOTATIONS = none("amqp.deliveryAnnotations", "Delivery-Annotations");
    AQ_DOFF = uint("amqp.doff", "Doff");
    AQ_ERROR_CONDITION = string("amqp.error.condition", "Condition");
    AQ_ERROR_DESCRIPTION = string("amqp.error.description", "Description");
    AQ_ERROR_INFO = none("amqp.error.info", "Info");
    AQ_FIELD = none("amqp.field", "Field");
    AQ_FIELD_BOOLEAN = boolean("amqp.field.boolean", "Value");
    AQ_FIELD_BYTE = int("amqp.field.byte", "Value");
    AQ_FIELD_BYTE_ARRAY = uint("amqp.field.byte_array", "Value");
    AQ_FIELD_DECIMAL = float("amqp.field.decimal", "Value");
    AQ_FIELD_DOUBLE = float("amqp.field.double", "Value");
    AQ_FIELD_FLOAT = float("amqp.field.float", "Value");
    AQ_FIELD_INTEGER = int("amqp.field.integer", "Value");
    AQ_FIELD_LONG_INT = int("amqp.field.long_int", "Value");
    AQ_FIELD_NAME = string("amqp.field.name", "Name");
    AQ_FIELD_SHORT_INT = int("amqp.field.short_int", "Value");
    AQ_FIELD_SHORT_UINT = uint("amqp.field.short_uint", "Value");
    AQ_FIELD_STRING = uint("amqp.field.string", "Value");
    AQ_FIELD_TIMESTAMP = time("amqp.field.timestamp", "Value");
    AQ_FIELD_TYPE = hex("amqp.field.type", "Type", 2);
    AQ_FIELD_UNSIGNED_BYTE = uint("amqp.field.unsigned_byte", "Value");
    AQ_FIELD_UNSIGNED_INTEGER = uint("amqp.field.unsigned_integer", "Value");
    AQ_FOOTER = none("amqp.footer", "Footer");
    AQ_HEADER = none("amqp.header", "Message-Header");
    AQ_HEADER_BODY_SIZE = uint("amqp.header.body-size", "Body size");
    AQ_HEADER_CLASS = uint("amqp.header.class", "Class ID").vals(&[(10,"Connection"),(20,"Channel"),(30,"Access"),(40,"Exchange"),(50,"Queue"),(60,"Basic"),(70,"File"),(80,"Stream"),(85,"Confirm"),(90,"Tx"),(100,"Dtx"),(110,"Tunnel")]);
    AQ_HEADER_PROPERTIES = none("amqp.header.properties", "Properties");
    AQ_HEADER_PROPERTY_FLAGS = hex("amqp.header.property-flags", "Property flags", 4);
    AQ_HEADER_WEIGHT = uint("amqp.header.weight", "Weight");
    AQ_INIT_ID = uint("amqp.init.id", "Protocol-ID");
    AQ_INIT_ID_MAJOR = uint("amqp.init.id_major", "Protocol ID Major");
    AQ_INIT_ID_MINOR = uint("amqp.init.id_minor", "Protocol ID Minor");
    AQ_INIT_PROTOCOL = string("amqp.init.protocol", "Protocol");
    AQ_INIT_VERSION_MAJOR = uint("amqp.init.version_major", "Version Major");
    AQ_INIT_VERSION_MINOR = uint("amqp.init.version_minor", "Version Minor");
    AQ_INIT_VERSION_REVISION = uint("amqp.init.version_revision", "Version-Revision");
    AQ_LENGTH = uint("amqp.length", "Length");
    AQ_LIFETIME_POLICY_DELETEONCLOSE = none("amqp.lifetime-policy.deleteOnClose", "Delete-On-Close");
    AQ_LIFETIME_POLICY_DELETEONNOLINKS = none("amqp.lifetime-policy.deleteOnNoLinks", "Delete-On-No-Links");
    AQ_MESSAGE_CONTENTENCODING = string("amqp.message.contentEncoding", "Content-Encoding");
    AQ_MESSAGE_CONTENTTYPE = string("amqp.message.contentType", "Content-Type");
    AQ_MESSAGE_CORRELATIONID_BYTES = bytes("amqp.message.correlationId.bytes", "Correlation-Id");
    AQ_MESSAGE_CORRELATIONID_GUID = string("amqp.message.correlationId.guid", "Correlation-Id");
    AQ_MESSAGE_CORRELATIONID_STRING = string("amqp.message.correlationId.string", "Correlation-Id");
    AQ_MESSAGE_CORRELATIONID_UINT = uint("amqp.message.correlationId.uint", "Correlation-Id");
    AQ_MESSAGE_CREATIONTIME = time("amqp.message.creationTime", "Creation-Time");
    AQ_MESSAGE_DURABLE = boolean("amqp.message.durable", "Durable");
    AQ_MESSAGE_EXPIRYTIME = time("amqp.message.expiryTime", "Expiry-Time");
    AQ_MESSAGE_FIRSTACQUIRER = boolean("amqp.message.firstAcquirer", "First-Acquirer");
    AQ_MESSAGE_GROUPID = string("amqp.message.groupId", "Group-Id");
    AQ_MESSAGE_GROUPSEQUENCE = uint("amqp.message.groupSequence", "Group-Sequence");
    AQ_MESSAGE_MESSAGEID_BYTES = bytes("amqp.message.messageId.bytes", "Message-Id");
    AQ_MESSAGE_MESSAGEID_GUID = string("amqp.message.messageId.guid", "Message-Id");
    AQ_MESSAGE_MESSAGEID_STRING = string("amqp.message.messageId.string", "Message-Id");
    AQ_MESSAGE_MESSAGEID_UINT = uint("amqp.message.messageId.uint", "Message-Id");
    AQ_MESSAGE_PRIORITY = uint("amqp.message.priority", "Priority");
    AQ_MESSAGE_REPLYTO_STRING = string("amqp.message.replyTo.string", "Reply-To");
    AQ_MESSAGE_REPLYTOGROUPID = string("amqp.message.replyToGroupId", "Reply-To-Group-Id");
    AQ_MESSAGE_SUBJECT = string("amqp.message.subject", "Subject");
    AQ_MESSAGE_TO_STRING = string("amqp.message.to.string", "To");
    AQ_MESSAGE_TTL = uint("amqp.message.ttl", "Ttl");
    AQ_MESSAGE_USERID = bytes("amqp.message.userId", "User-Id");
    AQ_MESSAGEANNOTATIONS = none("amqp.messageAnnotations", "Message-Annotations");
    AQ_METHOD_ARGUMENTS = none("amqp.method.arguments", "Arguments");
    AQ_METHOD_ARGUMENTS_ACTIVE = boolean("amqp.method.arguments.active", "Active");
    AQ_METHOD_ARGUMENTS_ARGUMENTS = none("amqp.method.arguments.arguments", "Arguments");
    AQ_METHOD_ARGUMENTS_AUTO_DELETE = boolean("amqp.method.arguments.auto_delete", "Auto-Delete");
    AQ_METHOD_ARGUMENTS_CAPABILITIES = string("amqp.method.arguments.capabilities", "Capabilities");
    AQ_METHOD_ARGUMENTS_CHALLENGE = uint("amqp.method.arguments.challenge", "Challenge");
    AQ_METHOD_ARGUMENTS_CHANNEL_ID = bytes("amqp.method.arguments.channel_id", "Channel-Id");
    AQ_METHOD_ARGUMENTS_CHANNEL_MAX = uint("amqp.method.arguments.channel_max", "Channel-Max");
    AQ_METHOD_ARGUMENTS_CLASS_ID = uint("amqp.method.arguments.class_id", "Class-Id");
    AQ_METHOD_ARGUMENTS_CLIENT_PROPERTIES = none("amqp.method.arguments.client_properties", "Client-Properties");
    AQ_METHOD_ARGUMENTS_CLUSTER_ID = string("amqp.method.arguments.cluster_id", "Cluster-Id");
    AQ_METHOD_ARGUMENTS_CONSUME_RATE = uint("amqp.method.arguments.consume_rate", "Consume-Rate");
    AQ_METHOD_ARGUMENTS_CONSUMER_COUNT = uint("amqp.method.arguments.consumer_count", "Consumer-Count");
    AQ_METHOD_ARGUMENTS_CONSUMER_TAG = string("amqp.method.arguments.consumer_tag", "Consumer-Tag");
    AQ_METHOD_ARGUMENTS_CONTENT_SIZE = uint("amqp.method.arguments.content_size", "Content-Size");
    AQ_METHOD_ARGUMENTS_DELIVERY_TAG = uint("amqp.method.arguments.delivery_tag", "Delivery-Tag");
    AQ_METHOD_ARGUMENTS_DESTINATION = string("amqp.method.arguments.destination", "Destination");
    AQ_METHOD_ARGUMENTS_DTX_IDENTIFIER = string("amqp.method.arguments.dtx_identifier", "Dtx-Identifier");
    AQ_METHOD_ARGUMENTS_DURABLE = boolean("amqp.method.arguments.durable", "Durable");
    AQ_METHOD_ARGUMENTS_EXCHANGE = string("amqp.method.arguments.exchange", "Exchange");
    AQ_METHOD_ARGUMENTS_EXCLUSIVE = boolean("amqp.method.arguments.exclusive", "Exclusive");
    AQ_METHOD_ARGUMENTS_FRAME_MAX = uint("amqp.method.arguments.frame_max", "Frame-Max");
    AQ_METHOD_ARGUMENTS_GLOBAL = boolean("amqp.method.arguments.global", "Global");
    AQ_METHOD_ARGUMENTS_HEARTBEAT = uint("amqp.method.arguments.heartbeat", "Heartbeat");
    AQ_METHOD_ARGUMENTS_HOST = uint("amqp.method.arguments.host", "Host");
    AQ_METHOD_ARGUMENTS_IDENTIFIER = string("amqp.method.arguments.identifier", "Identifier");
    AQ_METHOD_ARGUMENTS_IF_EMPTY = boolean("amqp.method.arguments.if_empty", "If-Empty");
    AQ_METHOD_ARGUMENTS_IF_UNUSED = boolean("amqp.method.arguments.if_unused", "If-Unused");
    AQ_METHOD_ARGUMENTS_IMMEDIATE = boolean("amqp.method.arguments.immediate", "Immediate");
    AQ_METHOD_ARGUMENTS_INSIST = boolean("amqp.method.arguments.insist", "Insist");
    AQ_METHOD_ARGUMENTS_INTERNAL = boolean("amqp.method.arguments.internal", "Internal");
    AQ_METHOD_ARGUMENTS_KNOWN_HOSTS = string("amqp.method.arguments.known_hosts", "Known-Hosts");
    AQ_METHOD_ARGUMENTS_LOCALE = uint("amqp.method.arguments.locale", "Locale");
    AQ_METHOD_ARGUMENTS_LOCALES = bytes("amqp.method.arguments.locales", "Locales");
    AQ_METHOD_ARGUMENTS_MANDATORY = boolean("amqp.method.arguments.mandatory", "Mandatory");
    AQ_METHOD_ARGUMENTS_MECHANISM = uint("amqp.method.arguments.mechanism", "Mechanism");
    AQ_METHOD_ARGUMENTS_MECHANISMS = bytes("amqp.method.arguments.mechanisms", "Mechanisms");
    AQ_METHOD_ARGUMENTS_MESSAGE_COUNT = uint("amqp.method.arguments.message_count", "Message-Count");
    AQ_METHOD_ARGUMENTS_METHOD_ID = uint("amqp.method.arguments.method_id", "Method-Id");
    AQ_METHOD_ARGUMENTS_MULTIPLE = boolean("amqp.method.arguments.multiple", "Multiple");
    AQ_METHOD_ARGUMENTS_NO_ACK = boolean("amqp.method.arguments.no_ack", "No-Ack");
    AQ_METHOD_ARGUMENTS_NO_LOCAL = boolean("amqp.method.arguments.no_local", "No-Local");
    AQ_METHOD_ARGUMENTS_NOWAIT = boolean("amqp.method.arguments.nowait", "Nowait");
    AQ_METHOD_ARGUMENTS_OUT_OF_BAND = string("amqp.method.arguments.out_of_band", "Out-Of-Band");
    AQ_METHOD_ARGUMENTS_PASSIVE = boolean("amqp.method.arguments.passive", "Passive");
    AQ_METHOD_ARGUMENTS_PREFETCH_COUNT = uint("amqp.method.arguments.prefetch_count", "Prefetch-Count");
    AQ_METHOD_ARGUMENTS_PREFETCH_SIZE = uint("amqp.method.arguments.prefetch_size", "Prefetch-Size");
    AQ_METHOD_ARGUMENTS_QUEUE = string("amqp.method.arguments.queue", "Queue");
    AQ_METHOD_ARGUMENTS_READ = boolean("amqp.method.arguments.read", "Read");
    AQ_METHOD_ARGUMENTS_REALM = string("amqp.method.arguments.realm", "Realm");
    AQ_METHOD_ARGUMENTS_REASON = string("amqp.method.arguments.reason", "Reason");
    AQ_METHOD_ARGUMENTS_REDELIVERED = boolean("amqp.method.arguments.redelivered", "Redelivered");
    AQ_METHOD_ARGUMENTS_REPLY_CODE = uint("amqp.method.arguments.reply_code", "Reply-Code");
    AQ_METHOD_ARGUMENTS_REPLY_TEXT = uint("amqp.method.arguments.reply_text", "Reply-Text");
    AQ_METHOD_ARGUMENTS_REQUEUE = boolean("amqp.method.arguments.requeue", "Requeue");
    AQ_METHOD_ARGUMENTS_RESPONSE = uint("amqp.method.arguments.response", "Response");
    AQ_METHOD_ARGUMENTS_ROUTING_KEY = string("amqp.method.arguments.routing_key", "Routing-Key");
    AQ_METHOD_ARGUMENTS_SERVER_PROPERTIES = none("amqp.method.arguments.server_properties", "Server-Properties");
    AQ_METHOD_ARGUMENTS_SOURCE = string("amqp.method.arguments.source", "Destination");
    AQ_METHOD_ARGUMENTS_STAGED_SIZE = uint("amqp.method.arguments.staged_size", "Staged-Size");
    AQ_METHOD_ARGUMENTS_TICKET = uint("amqp.method.arguments.ticket", "Ticket");
    AQ_METHOD_ARGUMENTS_TYPE = string("amqp.method.arguments.type", "Type");
    AQ_METHOD_ARGUMENTS_VERSION_MAJOR = uint("amqp.method.arguments.version_major", "Version-Major");
    AQ_METHOD_ARGUMENTS_VERSION_MINOR = uint("amqp.method.arguments.version_minor", "Version-Minor");
    AQ_METHOD_ARGUMENTS_VIRTUAL_HOST = uint("amqp.method.arguments.virtual_host", "Virtual-Host");
    AQ_METHOD_ARGUMENTS_WRITE = boolean("amqp.method.arguments.write", "Write");
    AQ_METHOD_CLASS = uint("amqp.method.class", "Class").vals(&[(10,"Connection"),(20,"Channel"),(30,"Access"),(40,"Exchange"),(50,"Queue"),(60,"Basic"),(70,"File"),(80,"Stream"),(85,"Confirm"),(90,"Tx"),(100,"Dtx"),(110,"Tunnel")]);
    AQ_METHOD_METHOD = uint("amqp.method.method", "Method");
    AQ_METHOD_PROPERTIES_APP_ID = string("amqp.method.properties.app_id", "App-Id");
    AQ_METHOD_PROPERTIES_CLUSTER_ID = string("amqp.method.properties.cluster_id", "Cluster-Id");
    AQ_METHOD_PROPERTIES_CONTENT_ENCODING = string("amqp.method.properties.content_encoding", "Content-Encoding");
    AQ_METHOD_PROPERTIES_CONTENT_TYPE = string("amqp.method.properties.content_type", "Content-Type");
    AQ_METHOD_PROPERTIES_CORRELATION_ID = string("amqp.method.properties.correlation_id", "Correlation-Id");
    AQ_METHOD_PROPERTIES_DELIVERY_MODE = uint("amqp.method.properties.delivery_mode", "Delivery-Mode");
    AQ_METHOD_PROPERTIES_EXPIRATION = string("amqp.method.properties.expiration", "Expiration");
    AQ_METHOD_PROPERTIES_FILENAME = string("amqp.method.properties.filename", "Filename");
    AQ_METHOD_PROPERTIES_HEADERS = none("amqp.method.properties.headers", "Headers");
    AQ_METHOD_PROPERTIES_MESSAGE_ID = string("amqp.method.properties.message_id", "Message-Id");
    AQ_METHOD_PROPERTIES_PRIORITY = uint("amqp.method.properties.priority", "Priority");
    AQ_METHOD_PROPERTIES_REPLY_TO = string("amqp.method.properties.reply_to", "Reply-To");
    AQ_METHOD_PROPERTIES_TIMESTAMP = time("amqp.method.properties.timestamp", "Timestamp");
    AQ_METHOD_PROPERTIES_TYPE = string("amqp.method.properties.type", "Type");
    AQ_METHOD_PROPERTIES_USER_ID = string("amqp.method.properties.user_id", "User-Id");
    AQ_MODIFIED_DELIVERYFAILED = boolean("amqp.modified.deliveryFailed", "Delivery-Failed");
    AQ_MODIFIED_UNDELIVERABLEHERE = boolean("amqp.modified.undeliverableHere", "Undeliverable-Here");
    AQ_PAYLOAD = bytes("amqp.payload", "Payload");
    AQ_PERFORMATIVE = uint("amqp.performative", "Performative").vals(&[(0x10,"open"),(0x11,"begin"),(0x12,"attach"),(0x13,"flow"),(0x14,"transfer"),(0x15,"disposition"),(0x16,"detach"),(0x17,"end"),(0x18,"close")]);
    AQ_PERFORMATIVE_ARGUMENTS_ABORTED = boolean("amqp.performative.arguments.aborted", "Aborted");
    AQ_PERFORMATIVE_ARGUMENTS_ADDRESS_STRING = string("amqp.performative.arguments.address.string", "Address");
    AQ_PERFORMATIVE_ARGUMENTS_AVAILABLE = uint("amqp.performative.arguments.available", "Available");
    AQ_PERFORMATIVE_ARGUMENTS_BATCHABLE = boolean("amqp.performative.arguments.batchable", "Batchable");
    AQ_PERFORMATIVE_ARGUMENTS_CHANNELMAX = uint("amqp.performative.arguments.channelMax", "Channel-Max");
    AQ_PERFORMATIVE_ARGUMENTS_CLOSED = boolean("amqp.performative.arguments.closed", "Closed");
    AQ_PERFORMATIVE_ARGUMENTS_CONTAINERID = string("amqp.performative.arguments.containerId", "Container-Id");
    AQ_PERFORMATIVE_ARGUMENTS_DELIVERYCOUNT = uint("amqp.performative.arguments.deliveryCount", "Delivery-Count");
    AQ_PERFORMATIVE_ARGUMENTS_DELIVERYID = uint("amqp.performative.arguments.deliveryId", "Delivery-Id");
    AQ_PERFORMATIVE_ARGUMENTS_DELIVERYTAG = bytes("amqp.performative.arguments.deliveryTag", "Delivery-Tag");
    AQ_PERFORMATIVE_ARGUMENTS_DESIREDCAPABILITIES = none("amqp.performative.arguments.desiredCapabilities", "Desired-Capabilities");
    AQ_PERFORMATIVE_ARGUMENTS_DESIREDCAPABILITIES_SYM = string("amqp.performative.arguments.desiredCapabilities_sym", "Desired-Capabilities");
    AQ_PERFORMATIVE_ARGUMENTS_DRAIN = boolean("amqp.performative.arguments.drain", "Drain");
    AQ_PERFORMATIVE_ARGUMENTS_ECHO = boolean("amqp.performative.arguments.echo", "Echo");
    AQ_PERFORMATIVE_ARGUMENTS_ERROR = none("amqp.performative.arguments.error", "Error");
    AQ_PERFORMATIVE_ARGUMENTS_FIRST = uint("amqp.performative.arguments.first", "First");
    AQ_PERFORMATIVE_ARGUMENTS_HANDLE = uint("amqp.performative.arguments.handle", "Handle");
    AQ_PERFORMATIVE_ARGUMENTS_HANDLEMAX = uint("amqp.performative.arguments.handleMax", "Handle-Max");
    AQ_PERFORMATIVE_ARGUMENTS_HOSTNAME = string("amqp.performative.arguments.hostname", "Hostname");
    AQ_PERFORMATIVE_ARGUMENTS_IDLETIMEOUT = uint("amqp.performative.arguments.idleTimeout", "Idle-Timeout");
    AQ_PERFORMATIVE_ARGUMENTS_INCOMINGLOCALES = none("amqp.performative.arguments.incomingLocales", "Incoming-Locales");
    AQ_PERFORMATIVE_ARGUMENTS_INCOMINGLOCALES_SYM = string("amqp.performative.arguments.incomingLocales_sym", "Incoming-Locales");
    AQ_PERFORMATIVE_ARGUMENTS_INCOMINGWINDOW = uint("amqp.performative.arguments.incomingWindow", "Incoming-Window");
    AQ_PERFORMATIVE_ARGUMENTS_INCOMPLETEUNSETTLED = boolean("amqp.performative.arguments.incompleteUnsettled", "Incomplete-Unsettled");
    AQ_PERFORMATIVE_ARGUMENTS_INITDELIVERYCOUNT = uint("amqp.performative.arguments.initDeliveryCount", "Initial-Delivery-Count");
    AQ_PERFORMATIVE_ARGUMENTS_LAST = uint("amqp.performative.arguments.last", "Last");
    AQ_PERFORMATIVE_ARGUMENTS_LINKCREDIT = uint("amqp.performative.arguments.linkCredit", "Link-Credit");
    AQ_PERFORMATIVE_ARGUMENTS_MAXFRAMESIZE = uint("amqp.performative.arguments.maxFrameSize", "Max-Frame-Size");
    AQ_PERFORMATIVE_ARGUMENTS_MAXMESSAGESIZE = uint("amqp.performative.arguments.maxMessageSize", "Max-Message-Size");
    AQ_PERFORMATIVE_ARGUMENTS_MESSAGEFORMAT = uint("amqp.performative.arguments.messageFormat", "Message-Format");
    AQ_PERFORMATIVE_ARGUMENTS_MORE = boolean("amqp.performative.arguments.more", "More");
    AQ_PERFORMATIVE_ARGUMENTS_NAME = string("amqp.performative.arguments.name", "Name");
    AQ_PERFORMATIVE_ARGUMENTS_NEXTINCOMINGID = uint("amqp.performative.arguments.nextIncomingId", "Next-Incoming-Id");
    AQ_PERFORMATIVE_ARGUMENTS_NEXTOUTGOINGID = uint("amqp.performative.arguments.nextOutgoingId", "Next-Outgoing-Id");
    AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGLOCALES = none("amqp.performative.arguments.outgoingLocales", "Outgoing-Locales");
    AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGLOCALES_SYM = string("amqp.performative.arguments.outgoingLocales_sym", "Outgoing-Locales");
    AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGWINDOW = uint("amqp.performative.arguments.outgoingWindow", "Outgoing-Window");
    AQ_PERFORMATIVE_ARGUMENTS_PROPERTIES = none("amqp.performative.arguments.properties", "Properties");
    AQ_PERFORMATIVE_ARGUMENTS_RCVSETTLEMODE = uint("amqp.performative.arguments.rcvSettleMode", "Receive-Settle-Mode").vals(&[(0,"first"),(1,"second")]);
    AQ_PERFORMATIVE_ARGUMENTS_REMOTECHANNEL = uint("amqp.performative.arguments.remoteChannel", "Remote-Channel");
    AQ_PERFORMATIVE_ARGUMENTS_RESUME = boolean("amqp.performative.arguments.resume", "Resume");
    AQ_PERFORMATIVE_ARGUMENTS_ROLE = boolean("amqp.performative.arguments.role", "Role").flag("receiver", "sender");
    AQ_PERFORMATIVE_ARGUMENTS_SETTLED = boolean("amqp.performative.arguments.settled", "Settled");
    AQ_PERFORMATIVE_ARGUMENTS_SNDSETTLEMODE = uint("amqp.performative.arguments.sndSettleMode", "Send-Settle-Mode").vals(&[(0,"unsettled"),(1,"settled"),(2,"mixed")]);
    AQ_PERFORMATIVE_ARGUMENTS_SOURCE = none("amqp.performative.arguments.source", "Source");
    AQ_PERFORMATIVE_ARGUMENTS_STATE = none("amqp.performative.arguments.state", "State");
    AQ_PERFORMATIVE_ARGUMENTS_TARGET = none("amqp.performative.arguments.target", "Target");
    AQ_PERFORMATIVE_ARGUMENTS_TERMINUSDURABLE = uint("amqp.performative.arguments.terminusDurable", "Terminus-Durable").vals(&[(0,"none"),(1,"configuration"),(2,"unsettled-state")]);
    AQ_PERFORMATIVE_ARGUMENTS_UNSETTLED = none("amqp.performative.arguments.unsettled", "Unsettled");
    AQ_PROPERTIES = none("amqp.properties", "Message-Properties");
    AQ_PROPERTIES_CAPABILITIES = none("amqp.properties.capabilities", "Capabilities");
    AQ_PROPERTIES_CAPABILITIES_SYM = string("amqp.properties.capabilities_sym", "Capabilities");
    AQ_PROPERTIES_DEFAULTOUTCOME = none("amqp.properties.defaultOutcome", "Default-Outcome");
    AQ_PROPERTIES_DISTRIBUTIONMODE = string("amqp.properties.distributionMode", "Distribution-Mode");
    AQ_PROPERTIES_DYNAMIC = boolean("amqp.properties.dynamic", "Dynamic");
    AQ_PROPERTIES_DYNAMICNODEPROPERTIES = none("amqp.properties.dynamicNodeProperties", "Dynamic-Node-Properties");
    AQ_PROPERTIES_EXPIRYPOLICY = string("amqp.properties.expiryPolicy", "Expiry-Policy");
    AQ_PROPERTIES_FILTER = none("amqp.properties.filter", "Filter");
    AQ_PROPERTIES_OUTCOMES = none("amqp.properties.outcomes", "Outcomes");
    AQ_PROPERTIES_OUTCOMES_SYM = string("amqp.properties.outcomes_sym", "Outcomes");
    AQ_PROPERTIES_TIMEOUT = uint("amqp.properties.timeout", "Timeout");
    AQ_RECEIVED_SECTIONNUMBER = uint("amqp.received.sectionNumber", "Section-Number");
    AQ_RECEIVED_SECTIONOFFSET = uint("amqp.received.sectionOffset", "Section-Offset");
    AQ_SASL_ADDDATA = bytes("amqp.sasl.addData", "Additional-Data");
    AQ_SASL_CHALLENGE = bytes("amqp.sasl.challenge", "Challenge");
    AQ_SASL_INITRESPONSE = bytes("amqp.sasl.initResponse", "Init-Response");
    AQ_SASL_MECHANISM = string("amqp.sasl.mechanism", "Mechanism");
    AQ_SASL_MECHANISMS = none("amqp.sasl.mechanisms", "Mechanisms");
    AQ_SASL_MECHANISMS_SYM = string("amqp.sasl.mechanisms_sym", "Mechanisms");
    AQ_SASL_METHOD = uint("amqp.sasl.method", "SASL Method").vals(&[(0x40,"sasl.mechanisms"),(0x41,"sasl.init"),(0x42,"sasl.challenge"),(0x43,"sasl.response"),(0x44,"sasl.outcome")]);
    AQ_SASL_RESPONSE = bytes("amqp.sasl.response", "Response");
    AQ_SASL_SASLCODE = uint("amqp.sasl.saslCode", "Code").vals(&[(0,"ok"),(1,"auth"),(2,"sys"),(3,"sys-perm"),(4,"sys-temp")]);
    AQ_SEQUENCE = none("amqp.sequence", "AMQP-Sequence");
    AQ_TYPE = uint("amqp.type", "Type").vals(&[(1,"Method"),(2,"Content header"),(3,"Content body"),(8,"Heartbeat")]);
    AQ_VALUE = none("amqp.value", "AMQP-Value");
    BS = proto("beanstalk", "Beanstalk Protocol", "Beanstalk");
    KF = proto("kafka", "Kafka", "Kafka");
    KF_API_KEY = int("kafka.api_key", "API Key").vals(&[(0,"Produce"),(1,"Fetch"),(2,"Offsets"),(3,"Metadata"),(4,"LeaderAndIsr"),(5,"StopReplica"),(6,"UpdateMetadata"),(7,"ControlledShutdown"),(8,"OffsetCommit"),(9,"OffsetFetch"),(10,"FindCoordinator"),(11,"JoinGroup"),(12,"Heartbeat"),(13,"LeaveGroup"),(14,"SyncGroup"),(15,"DescribeGroups"),(16,"ListGroups"),(17,"SaslHandshake"),(18,"ApiVersions"),(19,"CreateTopics"),(20,"DeleteTopics"),(21,"DeleteRecords"),(22,"InitProducerId"),(23,"OffsetForLeaderEpoch"),(24,"AddPartitionsToTxn"),(25,"AddOffsetsToTxn"),(26,"EndTxn"),(27,"WriteTxnMarkers"),(28,"TxnOffsetCommit"),(29,"DescribeAcls"),(30,"CreateAcls"),(31,"DeleteAcls"),(32,"DescribeConfigs"),(33,"AlterConfigs"),(34,"AlterReplicaLogDirs"),(35,"DescribeLogDirs"),(36,"SaslAuthenticate"),(37,"CreatePartitions"),(38,"CreateDelegationToken"),(39,"RenewDelegationToken"),(40,"ExpireDelegationToken"),(41,"DescribeDelegationToken"),(42,"DeleteGroups"),(43,"ElectLeaders"),(44,"IncrementalAlterConfigs"),(45,"AlterPartitionReassignments"),(46,"ListPartitionReassignments"),(47,"OffsetDelete"),(48,"DescribeClientQuotas"),(49,"AlterClientQuotas"),(50,"DescribeUserScramCredentials"),(51,"AlterUserScramCredentials"),(52,"Vote"),(53,"BeginQuorumEpoch"),(54,"EndQuorumEpoch"),(55,"DescribeQuorum"),(56,"AlterPartition"),(57,"UpdateFeatures"),(58,"Envelope"),(59,"FetchSnapshot"),(60,"DescribeCluster"),(61,"DescribeProducers"),(62,"BrokerRegistration"),(63,"BrokerHeartbeat"),(64,"UnregisterBroker"),(65,"DescribeTransactions"),(66,"ListTransactions"),(67,"AllocateProducerIds"),(68,"ConsumerGroupHeartbeat"),(69,"ConsumerGroupDescribe")]);
    KF_API_VERSION = int("kafka.api_version", "API Version");
    KF_API_VERSIONS_API_KEY = int("kafka.api_versions.api_key", "API Key").vals(&[(0,"Produce"),(1,"Fetch"),(2,"Offsets"),(3,"Metadata"),(4,"LeaderAndIsr"),(5,"StopReplica"),(6,"UpdateMetadata"),(7,"ControlledShutdown"),(8,"OffsetCommit"),(9,"OffsetFetch"),(10,"FindCoordinator"),(11,"JoinGroup"),(12,"Heartbeat"),(13,"LeaveGroup"),(14,"SyncGroup"),(15,"DescribeGroups"),(16,"ListGroups"),(17,"SaslHandshake"),(18,"ApiVersions"),(19,"CreateTopics"),(20,"DeleteTopics"),(21,"DeleteRecords"),(22,"InitProducerId"),(23,"OffsetForLeaderEpoch"),(24,"AddPartitionsToTxn"),(25,"AddOffsetsToTxn"),(26,"EndTxn"),(27,"WriteTxnMarkers"),(28,"TxnOffsetCommit"),(29,"DescribeAcls"),(30,"CreateAcls"),(31,"DeleteAcls"),(32,"DescribeConfigs"),(33,"AlterConfigs"),(34,"AlterReplicaLogDirs"),(35,"DescribeLogDirs"),(36,"SaslAuthenticate"),(37,"CreatePartitions"),(38,"CreateDelegationToken"),(39,"RenewDelegationToken"),(40,"ExpireDelegationToken"),(41,"DescribeDelegationToken"),(42,"DeleteGroups"),(43,"ElectLeaders"),(44,"IncrementalAlterConfigs"),(45,"AlterPartitionReassignments"),(46,"ListPartitionReassignments"),(47,"OffsetDelete"),(48,"DescribeClientQuotas"),(49,"AlterClientQuotas"),(50,"DescribeUserScramCredentials"),(51,"AlterUserScramCredentials"),(52,"Vote"),(53,"BeginQuorumEpoch"),(54,"EndQuorumEpoch"),(55,"DescribeQuorum"),(56,"AlterPartition"),(57,"UpdateFeatures"),(58,"Envelope"),(59,"FetchSnapshot"),(60,"DescribeCluster"),(61,"DescribeProducers"),(62,"BrokerRegistration"),(63,"BrokerHeartbeat"),(64,"UnregisterBroker"),(65,"DescribeTransactions"),(66,"ListTransactions"),(67,"AllocateProducerIds"),(68,"ConsumerGroupHeartbeat"),(69,"ConsumerGroupDescribe")]);
    KF_API_VERSIONS_MAX_VERSION = int("kafka.api_versions.max_version", "Max Version");
    KF_API_VERSIONS_MIN_VERSION = int("kafka.api_versions.min_version", "Min Version");
    KF_BATCH_BASE_SEQUENCE = int("kafka.batch_base_sequence", "Base Sequence");
    KF_BATCH_CODEC = uint("kafka.batch_codec", "Compression Codec");
    KF_BATCH_CONTROL_BATCH = uint("kafka.batch_control_batch", "Control Batch");
    KF_BATCH_CRC = hex("kafka.batch_crc", "CRC32", 8);
    KF_BATCH_FIRST_TIMESTAMP = time("kafka.batch_first_timestamp", "First Timestamp");
    KF_BATCH_INDEX = uint("kafka.batch_index", "Batch Index");
    KF_BATCH_INDEX_ERROR_MESSAGE = string("kafka.batch_index_error_message", "Batch Index Error Message");
    KF_BATCH_LAST_OFFSET_DELTA = uint("kafka.batch_last_offset_delta", "Last Offset Delta");
    KF_BATCH_LAST_TIMESTAMP = time("kafka.batch_last_timestamp", "Last Timestamp");
    KF_BATCH_SIZE = uint("kafka.batch_size", "Size");
    KF_BATCH_TIMESTAMP_TYPE = uint("kafka.batch_timestamp_type", "Timestamp Type");
    KF_BATCH_TRANSACTIONAL = uint("kafka.batch_transactional", "Transactional");
    KF_CLIENT_ID = string("kafka.client_id", "Client ID");
    KF_CLIENT_SOFTWARE_NAME = string("kafka.client_software_name", "Client Software Name");
    KF_CLIENT_SOFTWARE_VERSION = string("kafka.client_software_version", "Client Software Version");
    KF_CLUSTER_AUTHORIZED_OPS = hex("kafka.cluster_authorized_ops", "Cluster Authorized Operations", 8);
    KF_CLUSTER_ID = string("kafka.cluster_id", "Cluster ID");
    KF_CORRELATION_ID = int("kafka.correlation_id", "Correlation ID");
    KF_ERROR = int("kafka.error", "Error").vals(&[(0,"No Error"),(1,"Offset Out Of Range"),(2,"Invalid Message"),(3,"Unknown Topic or Partition"),(4,"Invalid Message Size"),(5,"Leader Not Available"),(6,"Not Leader For Partition"),(7,"Request Timed Out"),(8,"Broker Not Available"),(10,"Message Size Too Large"),(15,"The Coordinator is not Available"),(16,"The Coordinator is not Available"),(17,"Invalid topic"),(22,"Specified group generation id is not valid"),(25,"Unknown member"),(27,"Rebalance In Progress"),(35,"Unsupported version"),(41,"Not controller"),(58,"SASL Authentication failed")]);
    KF_ERROR_MESSAGE = string("kafka.error_message", "Error Message");
    KF_FETCH_SESSION_EPOCH = int("kafka.fetch_session_epoch", "Fetch Session Epoch");
    KF_FETCH_SESSION_ID = int("kafka.fetch_session_id", "Fetch Session ID");
    KF_FIRST_OFFSET = int("kafka.first_offset", "First Offset");
    KF_HEADER_KEY = string("kafka.header_key", "Header Key");
    KF_HEADER_VALUE = bytes("kafka.header_value", "Header Value");
    KF_HOST = string("kafka.host", "Host");
    KF_IS_INTERNAL = boolean("kafka.is_internal", "Is Internal");
    KF_ISOLATION_LEVEL = int("kafka.isolation_level", "Isolation Level");
    KF_ISR_ID = int("kafka.isr_id", "Caught-Up Replica ID");
    KF_LAST_FETCHED_EPOCH = int("kafka.last_fetched_epoch", "Last Fetched Epoch");
    KF_LAST_STABLE_OFFSET = int("kafka.last_stable_offset", "Last Stable Offset");
    KF_LEADER_EPOCH = int("kafka.leader_epoch", "Leader Epoch");
    KF_LEADER_ID = int("kafka.leader_id", "Leader ID");
    KF_LEN = int("kafka.len", "Length");
    KF_LOG_START_OFFSET = int("kafka.log_start_offset", "Log Start Offset");
    KF_MAX_BYTES = int("kafka.max_bytes", "Max Bytes");
    KF_MAX_WAIT_TIME = int("kafka.max_wait_time", "Max Wait Time");
    KF_MESSAGE_CODEC = uint("kafka.message_codec", "Compression Codec");
    KF_MESSAGE_CRC = hex("kafka.message_crc", "CRC32", 8);
    KF_MESSAGE_KEY = bytes("kafka.message_key", "Key");
    KF_MESSAGE_MAGIC = int("kafka.message_magic", "Magic Byte");
    KF_MESSAGE_SIZE = int("kafka.message_size", "Message Size");
    KF_MESSAGE_TIMESTAMP = time("kafka.message_timestamp", "Timestamp");
    KF_MESSAGE_TIMESTAMP_TYPE = uint("kafka.message_timestamp_type", "Timestamp Type");
    KF_MESSAGE_VALUE = bytes("kafka.message_value", "Value");
    KF_MIN_BYTES = int("kafka.min_bytes", "Min Bytes");
    KF_NODE_ID = int("kafka.node_id", "Node ID");
    KF_OFFLINE_ID = int("kafka.offline_id", "Offline Replica ID");
    KF_OFFSET = int("kafka.offset", "Offset");
    KF_OFFSET_TIME = int("kafka.offset_time", "Time");
    KF_PARTITION_ID = int("kafka.partition_id", "Partition ID");
    KF_PORT = int("kafka.port", "Port");
    KF_PRODUCER_EPOCH = int("kafka.producer_epoch", "Producer Epoch");
    KF_PRODUCER_ID = int("kafka.producer_id", "Producer ID");
    KF_RACK = string("kafka.rack", "Rack");
    KF_RECORD_ATTRIBUTES = int("kafka.record_attributes", "Record Attributes (reserved)");
    KF_REPLICA_ID = int("kafka.replica_id", "Replica ID");
    KF_REQUEST_VERSION = int("kafka.request.version", "API Version");
    KF_REQUEST_FRAME = framenum("kafka.request_frame", "Request Frame");
    KF_REQUEST_KEY = int("kafka.request_key", "API Key");
    KF_REQUEST_MISSING = none("kafka.request_missing", "Request missing");
    KF_REQUIRED_ACKS = int("kafka.required_acks", "Required Acks").vals(&[(0,"Not Required"),(1,"Leader"),(-1i64 as u64,"Full ISR")]);
    KF_RESPONSE_VERSION = int("kafka.response.version", "API Version");
    KF_RESPONSE_FRAME = framenum("kafka.response_frame", "Response Frame");
    KF_RESPONSE_KEY = int("kafka.response_key", "API Key").vals(&[(0,"Produce"),(1,"Fetch"),(2,"Offsets"),(3,"Metadata"),(4,"LeaderAndIsr"),(5,"StopReplica"),(6,"UpdateMetadata"),(7,"ControlledShutdown"),(8,"OffsetCommit"),(9,"OffsetFetch"),(10,"FindCoordinator"),(11,"JoinGroup"),(12,"Heartbeat"),(13,"LeaveGroup"),(14,"SyncGroup"),(15,"DescribeGroups"),(16,"ListGroups"),(17,"SaslHandshake"),(18,"ApiVersions"),(19,"CreateTopics"),(20,"DeleteTopics"),(21,"DeleteRecords"),(22,"InitProducerId"),(23,"OffsetForLeaderEpoch"),(24,"AddPartitionsToTxn"),(25,"AddOffsetsToTxn"),(26,"EndTxn"),(27,"WriteTxnMarkers"),(28,"TxnOffsetCommit"),(29,"DescribeAcls"),(30,"CreateAcls"),(31,"DeleteAcls"),(32,"DescribeConfigs"),(33,"AlterConfigs"),(34,"AlterReplicaLogDirs"),(35,"DescribeLogDirs"),(36,"SaslAuthenticate"),(37,"CreatePartitions"),(38,"CreateDelegationToken"),(39,"RenewDelegationToken"),(40,"ExpireDelegationToken"),(41,"DescribeDelegationToken"),(42,"DeleteGroups"),(43,"ElectLeaders"),(44,"IncrementalAlterConfigs"),(45,"AlterPartitionReassignments"),(46,"ListPartitionReassignments"),(47,"OffsetDelete"),(48,"DescribeClientQuotas"),(49,"AlterClientQuotas"),(50,"DescribeUserScramCredentials"),(51,"AlterUserScramCredentials"),(52,"Vote"),(53,"BeginQuorumEpoch"),(54,"EndQuorumEpoch"),(55,"DescribeQuorum"),(56,"AlterPartition"),(57,"UpdateFeatures"),(58,"Envelope"),(59,"FetchSnapshot"),(60,"DescribeCluster"),(61,"DescribeProducers"),(62,"BrokerRegistration"),(63,"BrokerHeartbeat"),(64,"UnregisterBroker"),(65,"DescribeTransactions"),(66,"ListTransactions"),(67,"AllocateProducerIds"),(68,"ConsumerGroupHeartbeat"),(69,"ConsumerGroupDescribe")]);
    KF_THROTTLE_TIME = int("kafka.throttle_time", "Throttle time");
    KF_TIMEOUT = int("kafka.timeout", "Timeout");
    KF_TOPIC_AUTHORIZED_OPS = hex("kafka.topic_authorized_ops", "Topic Authorized Operations", 8);
    KF_TOPIC_ID = string("kafka.topic_id", "Topic ID");
    KF_TOPIC_NAME = string("kafka.topic_name", "Topic Name");
    KF_TRANSACTIONAL_ID = string("kafka.transactional_id", "Transactional ID");
    NA = proto("nats", "NATS Messaging Protocol", "NATS");
    OW = proto("openwire", "OpenWire", "OpenWire");
    OW_COMMAND = uint("openwire.command", "Command").vals(&[(1,"WireFormatInfo"),(2,"BrokerInfo"),(3,"ConnectionInfo"),(4,"SessionInfo"),(5,"ConsumerInfo"),(6,"ProducerInfo"),(7,"TransactionInfo"),(8,"DestinationInfo"),(9,"RemoveSubscriptionInfo"),(10,"KeepAliveInfo"),(11,"ShutdownInfo"),(12,"RemoveInfo"),(14,"ControlCommand"),(15,"FlushCommand"),(16,"ConnectionError"),(17,"ConsumerControl"),(18,"ConnectionControl"),(19,"ProducerAck"),(20,"MessagePull"),(21,"MessageDispatch"),(22,"MessageAck"),(23,"ActiveMQMessage"),(24,"ActiveMQBytesMessage"),(25,"ActiveMQMapMessage"),(26,"ActiveMQObjectMessage"),(27,"ActiveMQStreamMessage"),(28,"ActiveMQTextMessage"),(29,"ActiveMQBlobMessage"),(30,"Response"),(31,"ExceptionResponse"),(32,"DataResponse"),(33,"DataArrayResponse"),(34,"IntegerResponse"),(40,"DiscoveryEvent"),(50,"JournalTopicAck"),(52,"JournalQueueAck"),(53,"JournalTrace"),(54,"JournalTransaction"),(55,"SubscriptionInfo"),(60,"PartialCommand"),(61,"PartialLastCommand"),(65,"Replay")]);
    OW_COMMAND_ID = uint("openwire.command.id", "Command Id");
    OW_COMMAND_RESPONSE_REQUIRED = uint("openwire.command.response_required", "Command response required");
    OW_LENGTH = uint("openwire.length", "Length");
    OW_RESPONSE_CORRELATIONID = int("openwire.response.correlationid", "CorrelationId");
    OW_WIREFORMATINFO_DATA = uint("openwire.wireformatinfo.data", "Data");
    OW_WIREFORMATINFO_LENGTH = uint("openwire.wireformatinfo.length", "Length");
    OW_WIREFORMATINFO_MAGIC = string("openwire.wireformatinfo.magic", "Magic");
    OW_WIREFORMATINFO_VERSION = uint("openwire.wireformatinfo.version", "Version");
    PB = proto("protobuf", "Protocol Buffers", "ProtoBuf");
    PB_FIELD_NUMBER = uint("protobuf.field.number", "Field Number");
    PB_FIELD_VALUE = bytes("protobuf.field.value", "Value");
    PB_FIELD_VALUE_DOUBLE = float("protobuf.field.value.double", "Double");
    PB_FIELD_VALUE_FLOAT = float("protobuf.field.value.float", "Float");
    PB_FIELD_VALUE_LENGTH = uint("protobuf.field.value.length", "Value Length");
    PB_FIELD_VALUE_STRING = string("protobuf.field.value.string", "String");
    PB_FIELD_VALUE_UINT64 = uint("protobuf.field.value.uint64", "Uint64");
    PB_FIELD_WIRETYPE = uint("protobuf.field.wiretype", "Wire Type").vals(&[(0,"varint"),(1,"64-bit"),(2,"Length-delimited"),(3,"Start group (deprecated)"),(4,"End group (deprecated)"),(5,"32-bit")]);
    SP = proto("stomp", "Simple Text Oriented Messaging Protocol", "STOMP");
    TH = proto("thrift", "Thrift Protocol", "THRIFT");
    TH_BINARY = bytes("thrift.binary", "Binary");
    TH_BOOL = boolean("thrift.bool", "Boolean");
    TH_DOUBLE = float("thrift.double", "Double");
    TH_EXCEPTION = none("thrift.exception", "Exception");
    TH_EXCEPTION_MESSAGE = string("thrift.exception.message", "Exception Message");
    TH_EXCEPTION_TYPE = int("thrift.exception.type", "Exception Type").vals(&[(0,"Unknown (type of peer)"),(1,"Unknown method"),(2,"Invalid message type"),(3,"Wrong method name"),(4,"Bad sequence ID"),(5,"Missing result"),(6,"Internal error"),(7,"Protocol error (something went wrong during decoding)"),(8,"Invalid transform"),(9,"Invalid protocol"),(10,"Unsupported client type")]);
    TH_FID = int("thrift.fid", "Field Id");
    TH_FID_DELTA = uint("thrift.fid_delta", "Field Id Delta");
    TH_FRAME_LEN = int("thrift.frame_len", "Frame length");
    TH_I16 = int("thrift.i16", "Integer16");
    TH_I32 = int("thrift.i32", "Integer32");
    TH_I64 = int("thrift.i64", "Integer64");
    TH_I8 = int("thrift.i8", "Integer8");
    TH_LIST = none("thrift.list", "List");
    TH_MAP = none("thrift.map", "Map");
    TH_METHOD = string("thrift.method", "Method");
    TH_MTYPE = hex("thrift.mtype", "Message type", 2).vals(&[(1,"CALL"),(2,"REPLY"),(3,"EXCEPTION"),(4,"ONEWAY")]);
    TH_NUM_ITEM = hex("thrift.num_item", "More than 14 items", 2);
    TH_NUM_LIST_ITEM = int("thrift.num_list_item", "Number of List Items");
    TH_NUM_LIST_POS = uint("thrift.num_list_pos", "Number of List Items");
    TH_NUM_MAP_ITEM = int("thrift.num_map_item", "Number of Map Items");
    TH_NUM_SET_ITEM = int("thrift.num_set_item", "Number of Set Items");
    TH_NUM_SET_POS = uint("thrift.num_set_pos", "Number of Set Items");
    TH_PROTOCOL_ID = hex("thrift.protocol_id", "Protocol id", 2).vals(&[(0x80,"Strict Binary Protocol"),(0x82,"Compact Protocol")]);
    TH_SEQ_ID = int("thrift.seq_id", "Sequence Id");
    TH_SET = none("thrift.set", "Set");
    TH_STR_LEN = int("thrift.str_len", "Length");
    TH_STRING = string("thrift.string", "String");
    TH_STRUCT = none("thrift.struct", "Struct");
    TH_TYPE = hex("thrift.type", "Type", 2).vals(&[(0,"T_STOP"),(1,"T_VOID"),(2,"T_BOOL"),(3,"T_I8"),(4,"T_DOUBLE"),(6,"T_I16"),(8,"T_I32"),(10,"T_I64"),(11,"T_BINARY"),(12,"T_STRUCT"),(13,"T_MAP"),(14,"T_SET"),(15,"T_LIST"),(16,"T_UUID")]);
    TH_UUID = string("thrift.uuid", "UUID");
    TH_VERSION = uint("thrift.version", "Version");
    ZM = proto("zmtp", "ZeroMQ Message Transport Protocol", "zmtp");
    ZM_AS_SERVER = boolean("zmtp.as-server", "As-Server");
    ZM_COMMAND_NAME = string("zmtp.command-name", "command-name");
    ZM_DATA = bytes("zmtp.data", "Data");
    ZM_DATA_TEXT = string("zmtp.data.text", "Text");
    ZM_FILLER = bytes("zmtp.filler", "Filler");
    ZM_FLAGS = hex("zmtp.flags", "Flags", 2);
    ZM_FLAGS_COMMAND = hex("zmtp.flags.command", "Command", 2);
    ZM_FLAGS_LONG = hex("zmtp.flags.long", "Long", 2);
    ZM_FLAGS_MORE = hex("zmtp.flags.more", "More", 2);
    ZM_FLAGS_RESERVED = hex("zmtp.flags.reserved", "Reserved", 2);
    ZM_LENGTH = uint("zmtp.length", "Length");
    ZM_MECHANISM = string("zmtp.mechanism", "Mechanism");
    ZM_METADATA_KEY = string("zmtp.metadata.key", "Metadata key");
    ZM_METADATA_VALUE = string("zmtp.metadata.value", "Metadata value");
    ZM_PASSWORD = string("zmtp.password", "Password");
    ZM_PING_CONTEXT = string("zmtp.ping.context", "Context");
    ZM_PING_TTL = uint("zmtp.ping.ttl", "TTL");
    ZM_REASON = string("zmtp.reason", "Reason");
    ZM_SIGNATURE = bytes("zmtp.signature", "Signature");
    ZM_USERNAME = string("zmtp.username", "Username");
    ZM_VERSION_MAJOR = uint("zmtp.version.major", "Major version");
    ZM_VERSION_MINOR = uint("zmtp.version.minor", "Minor version");
    ZK = proto("zookeeper", "ZooKeeper Protocol", "ZooKeeper");
}
static KF_XREQ: Field = uint("kafka.x.request", "");
static KF_XNEW: Field = uint("kafka.x.asked", "");
static KF_TIME: Field = duration("kafka.x.time", "");
static ZK_X: Field = uint("zookeeper.x.id", "");
static ZK_XOP: Field = int("zookeeper.x.op", "");
static ZK_XREQ: Field = uint("zookeeper.x.request", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&AQ, amqp).on(&[On(Tcp, 5672)]).heur(|d| amqp_one(d) != Some(0)).frame(|d| many(d, amqp_one)),
    Dissector::new(&AQ, amqp).on(&[HeurTcp]).heur(|d| d.len() == 8 && d.starts_with(b"AMQP") && matches!(&d[4..], [0 | 2 | 3, 1, 0, 0] | [0, 0, 9, 0 | 1] | [1, 1, ..])).frame(|d| many(d, amqp_one)),
    Dissector::new(&KF, kafka).on(&[On(Tcp, 9092)]).decoder(|| Box::new(Kafka::default())),
    Dissector::new(&NA, nats).on(&[On(Tcp, 4222)]).heur(|d| nats_cmd(d).is_some()).frame(|d| many(d, nats_one)),
    Dissector::new(&NA, nats).on(&[HeurTcp]).heur(|d| d.starts_with(b"INFO {\"server_id\"")).frame(|d| many(d, nats_one)),
    Dissector::new(&SP, stomp).on(&[On(Tcp, 61613), HeurTcp]).heur(is_stomp).frame(|d| many(d, stomp_one)),
    Dissector::new(&ZK, zookeeper).on(&[On(Tcp, 2181)]).decoder(|| Box::new(Zk::default())),
    Dissector::new(&ZM, zmtp).on(&[HeurTcp]).heur(|d| d.len() >= 10 && d[0] == 0xff && d[9] == 0x7f && d[1..8].iter().all(|c| *c == 0) && (d.len() < 12 || d[10] == 3 && d[11] < 4)).decoder(|| Box::new(Zmtp::default())),
    Dissector::new(&OW, openwire).on(&[On(Tcp, 61616)]).heur(|d| d.len() < 5 || OW_COMMAND.lookup(d[4] as u64).is_some()).frame(|d| many(d, ow_one)),
    Dissector::new(&OW, openwire).on(&[HeurTcp]).heur(|d| d.len() > 13 && d[4] == 1 && &d[5..13] == b"ActiveMQ").frame(|d| many(d, ow_one)),
    Dissector::new(&TH, thrift).on(&[HeurTcp]).heur(is_thrift).frame(|d| many(d, thrift_one)),
    Dissector::new(&TH, thrift).on(&[HeurUdp]).heur(is_thrift),
    Dissector::new(&BS, beanstalk).on(&[On(Tcp, 11300)]).heur(|d| d.is_ascii()).frame(|d| many(d, beanstalk_one)),
    Dissector::new(&PB, protobuf),
] };

/// Frames every complete message at the start of `d` as one unit. `one` returns a message's size, 0 if the bytes make
/// no sense, or None if more are needed to tell.
pub fn many(d: &[u8], one: impl Fn(&[u8]) -> Option<usize>) -> Frame {
    let mut o = 0;
    while o < d.len() {
        match one(&d[o..]) {
            Some(0) => return if o > 0 { Frame::Pdu(o) } else { Frame::Reject },
            Some(n) if n > 64 << 20 => return if o > 0 { Frame::Pdu(o) } else { Frame::Reject },
            Some(n) if n <= d.len() - o => o += n,
            r => return if o > 0 { Frame::Pdu(o) } else { Frame::Need(r.unwrap_or(d.len() + 1)) },
        }
    }
    Frame::Pdu(o)
}

// ---- AMQP ----
fn amqp_one(d: &[u8]) -> Option<usize> {
    if d.starts_with(b"AMQP") { return Some(8); } if d.len() < 7 { return None; }
    if d[0] == 0 { let n = be32(d, 0)? as usize; return Some(if n < 8 || d[4] < 2 || d[5] > 1 { 0 } else { n }); }
    if !matches!(d[0], 1 | 2 | 3 | 4 | 8) { return Some(0); }
    let n = be32(d, 3)? as usize + 8; if n > 64 << 20 { return Some(0); } if d.len() >= n && d[n - 1] != 0xce { return Some(0); } Some(n)
}
/// Argument of an AMQP 0-9 method: short and long strings, 16/32/64-bit numbers, packed bits, field tables.
enum A { S(&'static Field), L(&'static Field), H(&'static Field), W(&'static Field), Q(&'static Field), B(&'static Field), T(&'static Field) }
use A::*;
type M = (u16, u16, &'static str, &'static [A]);
const CLOSE: &[A] = &[H(&AQ_METHOD_ARGUMENTS_REPLY_CODE), S(&AQ_METHOD_ARGUMENTS_REPLY_TEXT), H(&AQ_METHOD_ARGUMENTS_CLASS_ID), H(&AQ_METHOD_ARGUMENTS_METHOD_ID)];
const TICKET: A = H(&AQ_METHOD_ARGUMENTS_TICKET);
const QUEUE: A = S(&AQ_METHOD_ARGUMENTS_QUEUE);
const EXCHANGE: A = S(&AQ_METHOD_ARGUMENTS_EXCHANGE);
const KEY: A = S(&AQ_METHOD_ARGUMENTS_ROUTING_KEY);
const NOWAIT: A = B(&AQ_METHOD_ARGUMENTS_NOWAIT);
const ARGS: A = T(&AQ_METHOD_ARGUMENTS_ARGUMENTS);
const TAG: A = S(&AQ_METHOD_ARGUMENTS_CONSUMER_TAG);
const DTAG: A = Q(&AQ_METHOD_ARGUMENTS_DELIVERY_TAG);
const QOS: &[A] = &[W(&AQ_METHOD_ARGUMENTS_PREFETCH_SIZE), H(&AQ_METHOD_ARGUMENTS_PREFETCH_COUNT), B(&AQ_METHOD_ARGUMENTS_GLOBAL)];
const CONSUME: &[A] = &[TICKET, QUEUE, TAG, B(&AQ_METHOD_ARGUMENTS_NO_LOCAL), B(&AQ_METHOD_ARGUMENTS_NO_ACK), B(&AQ_METHOD_ARGUMENTS_EXCLUSIVE), NOWAIT, ARGS];
const PUBLISH: &[A] = &[TICKET, EXCHANGE, KEY, B(&AQ_METHOD_ARGUMENTS_MANDATORY), B(&AQ_METHOD_ARGUMENTS_IMMEDIATE)];
const RETURN: &[A] = &[H(&AQ_METHOD_ARGUMENTS_REPLY_CODE), S(&AQ_METHOD_ARGUMENTS_REPLY_TEXT), EXCHANGE, KEY];
const COUNTS: &[A] = &[QUEUE, W(&AQ_METHOD_ARGUMENTS_MESSAGE_COUNT), W(&AQ_METHOD_ARGUMENTS_CONSUMER_COUNT)];
const COUNT: &[A] = &[W(&AQ_METHOD_ARGUMENTS_MESSAGE_COUNT)];
const BIND: &[A] = &[TICKET, S(&AQ_METHOD_ARGUMENTS_DESTINATION), S(&AQ_METHOD_ARGUMENTS_SOURCE), KEY, NOWAIT, ARGS];
const ACTIVE: &[A] = &[B(&AQ_METHOD_ARGUMENTS_ACTIVE)];
const METHODS: &[M] = &[
    (10, 10, "Start", &[W(&AQ_X8), T(&AQ_METHOD_ARGUMENTS_SERVER_PROPERTIES), L(&AQ_METHOD_ARGUMENTS_MECHANISMS), L(&AQ_METHOD_ARGUMENTS_LOCALES)]),
    (10, 11, "Start-Ok", &[T(&AQ_METHOD_ARGUMENTS_CLIENT_PROPERTIES), S(&AQ_METHOD_ARGUMENTS_MECHANISM), L(&AQ_METHOD_ARGUMENTS_RESPONSE), S(&AQ_METHOD_ARGUMENTS_LOCALE)]),
    (10, 20, "Secure", &[L(&AQ_METHOD_ARGUMENTS_CHALLENGE)]), (10, 21, "Secure-Ok", &[L(&AQ_METHOD_ARGUMENTS_RESPONSE)]),
    (10, 30, "Tune", &[H(&AQ_METHOD_ARGUMENTS_CHANNEL_MAX), W(&AQ_METHOD_ARGUMENTS_FRAME_MAX), H(&AQ_METHOD_ARGUMENTS_HEARTBEAT)]), (10, 31, "Tune-Ok", &[H(&AQ_METHOD_ARGUMENTS_CHANNEL_MAX), W(&AQ_METHOD_ARGUMENTS_FRAME_MAX), H(&AQ_METHOD_ARGUMENTS_HEARTBEAT)]),
    (10, 40, "Open", &[S(&AQ_METHOD_ARGUMENTS_VIRTUAL_HOST), S(&AQ_METHOD_ARGUMENTS_CAPABILITIES), B(&AQ_METHOD_ARGUMENTS_INSIST)]), (10, 41, "Open-Ok", &[S(&AQ_METHOD_ARGUMENTS_KNOWN_HOSTS)]), (10, 42, "Redirect", &[S(&AQ_METHOD_ARGUMENTS_HOST), S(&AQ_METHOD_ARGUMENTS_KNOWN_HOSTS)]),
    (10, 50, "Close", CLOSE), (10, 51, "Close-Ok", &[]), (10, 60, "Blocked", &[S(&AQ_METHOD_ARGUMENTS_REASON)]), (10, 61, "Unblocked", &[]),
    (20, 10, "Open", &[S(&AQ_METHOD_ARGUMENTS_OUT_OF_BAND)]), (20, 11, "Open-Ok", &[L(&AQ_METHOD_ARGUMENTS_CHANNEL_ID)]), (20, 20, "Flow", ACTIVE), (20, 21, "Flow-Ok", ACTIVE), (20, 40, "Close", CLOSE), (20, 41, "Close-Ok", &[]),
    (20, 50, "Resume", &[L(&AQ_METHOD_ARGUMENTS_CHANNEL_ID)]), (20, 60, "Ping", &[]), (20, 70, "Pong", &[]), (20, 80, "Ok", &[]),
    (30, 10, "Request", &[S(&AQ_METHOD_ARGUMENTS_REALM), B(&AQ_METHOD_ARGUMENTS_EXCLUSIVE), B(&AQ_METHOD_ARGUMENTS_PASSIVE), B(&AQ_METHOD_ARGUMENTS_ACTIVE), B(&AQ_METHOD_ARGUMENTS_WRITE), B(&AQ_METHOD_ARGUMENTS_READ)]), (30, 11, "Request-Ok", &[TICKET]),
    (40, 10, "Declare", &[TICKET, EXCHANGE, S(&AQ_METHOD_ARGUMENTS_TYPE), B(&AQ_METHOD_ARGUMENTS_PASSIVE), B(&AQ_METHOD_ARGUMENTS_DURABLE), B(&AQ_METHOD_ARGUMENTS_AUTO_DELETE), B(&AQ_METHOD_ARGUMENTS_INTERNAL), NOWAIT, ARGS]), (40, 11, "Declare-Ok", &[]),
    (40, 20, "Delete", &[TICKET, EXCHANGE, B(&AQ_METHOD_ARGUMENTS_IF_UNUSED), NOWAIT]), (40, 21, "Delete-Ok", &[]), (40, 30, "Bind", BIND), (40, 31, "Bind-Ok", &[]), (40, 40, "Unbind", BIND), (40, 51, "Unbind-Ok", &[]),
    (50, 10, "Declare", &[TICKET, QUEUE, B(&AQ_METHOD_ARGUMENTS_PASSIVE), B(&AQ_METHOD_ARGUMENTS_DURABLE), B(&AQ_METHOD_ARGUMENTS_EXCLUSIVE), B(&AQ_METHOD_ARGUMENTS_AUTO_DELETE), NOWAIT, ARGS]), (50, 11, "Declare-Ok", COUNTS),
    (50, 20, "Bind", &[TICKET, QUEUE, EXCHANGE, KEY, NOWAIT, ARGS]), (50, 21, "Bind-Ok", &[]), (50, 50, "Unbind", &[TICKET, QUEUE, EXCHANGE, KEY, ARGS]), (50, 51, "Unbind-Ok", &[]),
    (50, 30, "Purge", &[TICKET, QUEUE, NOWAIT]), (50, 31, "Purge-Ok", COUNT), (50, 40, "Delete", &[TICKET, QUEUE, B(&AQ_METHOD_ARGUMENTS_IF_UNUSED), B(&AQ_METHOD_ARGUMENTS_IF_EMPTY), NOWAIT]), (50, 41, "Delete-Ok", COUNT),
    (60, 10, "Qos", QOS), (60, 11, "Qos-Ok", &[]), (60, 20, "Consume", CONSUME), (60, 21, "Consume-Ok", &[TAG]), (60, 30, "Cancel", &[TAG, NOWAIT]), (60, 31, "Cancel-Ok", &[TAG]), (60, 40, "Publish", PUBLISH), (60, 50, "Return", RETURN),
    (60, 60, "Deliver", &[TAG, DTAG, B(&AQ_METHOD_ARGUMENTS_REDELIVERED), EXCHANGE, KEY]), (60, 70, "Get", &[TICKET, QUEUE, B(&AQ_METHOD_ARGUMENTS_NO_ACK)]),
    (60, 71, "Get-Ok", &[DTAG, B(&AQ_METHOD_ARGUMENTS_REDELIVERED), EXCHANGE, KEY, W(&AQ_METHOD_ARGUMENTS_MESSAGE_COUNT)]), (60, 72, "Get-Empty", &[S(&AQ_METHOD_ARGUMENTS_CLUSTER_ID)]),
    (60, 80, "Ack", &[DTAG, B(&AQ_METHOD_ARGUMENTS_MULTIPLE)]), (60, 90, "Reject", &[DTAG, B(&AQ_METHOD_ARGUMENTS_REQUEUE)]), (60, 100, "Recover-Async", &[B(&AQ_METHOD_ARGUMENTS_REQUEUE)]), (60, 110, "Recover", &[B(&AQ_METHOD_ARGUMENTS_REQUEUE)]), (60, 111, "Recover-Ok", &[]),
    (60, 120, "Nack", &[DTAG, B(&AQ_METHOD_ARGUMENTS_MULTIPLE), B(&AQ_METHOD_ARGUMENTS_REQUEUE)]),
    (70, 10, "Qos", QOS), (70, 11, "Qos-Ok", &[]), (70, 20, "Consume", CONSUME), (70, 21, "Consume-Ok", &[TAG]), (70, 30, "Cancel", &[TAG, NOWAIT]), (70, 31, "Cancel-Ok", &[TAG]),
    (70, 40, "Open", &[S(&AQ_METHOD_ARGUMENTS_IDENTIFIER), Q(&AQ_METHOD_ARGUMENTS_CONTENT_SIZE)]), (70, 41, "Open-Ok", &[Q(&AQ_METHOD_ARGUMENTS_STAGED_SIZE)]), (70, 50, "Stage", &[]),
    (70, 60, "Publish", &[TICKET, EXCHANGE, KEY, B(&AQ_METHOD_ARGUMENTS_MANDATORY), B(&AQ_METHOD_ARGUMENTS_IMMEDIATE), S(&AQ_METHOD_ARGUMENTS_IDENTIFIER)]), (70, 70, "Return", RETURN),
    (70, 80, "Deliver", &[TAG, DTAG, B(&AQ_METHOD_ARGUMENTS_REDELIVERED), EXCHANGE, KEY, S(&AQ_METHOD_ARGUMENTS_IDENTIFIER)]), (70, 90, "Ack", &[DTAG, B(&AQ_METHOD_ARGUMENTS_MULTIPLE)]), (70, 100, "Reject", &[DTAG, B(&AQ_METHOD_ARGUMENTS_REQUEUE)]),
    (80, 10, "Qos", &[W(&AQ_METHOD_ARGUMENTS_PREFETCH_SIZE), H(&AQ_METHOD_ARGUMENTS_PREFETCH_COUNT), W(&AQ_METHOD_ARGUMENTS_CONSUME_RATE), B(&AQ_METHOD_ARGUMENTS_GLOBAL)]), (80, 11, "Qos-Ok", &[]), (80, 21, "Consume-Ok", &[TAG]), (80, 30, "Cancel", &[TAG, NOWAIT]), (80, 31, "Cancel-Ok", &[TAG]),
    (80, 20, "Consume", &[TICKET, QUEUE, TAG, B(&AQ_METHOD_ARGUMENTS_NO_LOCAL), B(&AQ_METHOD_ARGUMENTS_EXCLUSIVE), NOWAIT, ARGS]), (80, 40, "Publish", PUBLISH), (80, 50, "Return", RETURN), (80, 60, "Deliver", &[TAG, DTAG, EXCHANGE, QUEUE]),
    (85, 10, "Select", &[NOWAIT]), (85, 11, "Select-Ok", &[]),
    (90, 10, "Select", &[]), (90, 11, "Select-Ok", &[]), (90, 20, "Commit", &[]), (90, 21, "Commit-Ok", &[]), (90, 30, "Rollback", &[]), (90, 31, "Rollback-Ok", &[]),
    (100, 10, "Select", &[]), (100, 11, "Select-Ok", &[]), (100, 20, "Start", &[S(&AQ_METHOD_ARGUMENTS_DTX_IDENTIFIER)]), (100, 21, "Start-Ok", &[]),
];
static AQ_X8: Field = uint("amqp.x.version", "");

fn amqp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() { let n = amqp_one(&b.d[o..]).filter(|n| *n > 0).unwrap_or(b.len() - o); amqp_frame(cx, b.sub(o, n))?; o += n; } Ok(())
}
fn amqp_frame<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&AQ, b, b.len());
    if b.d.starts_with(b"AMQP") {
        let (i, v) = (b.u8(4)?, [b.u8(5)?, b.u8(6)?, b.u8(7)?]); cx.str(&AQ_INIT_PROTOCOL, b, 0, 4)?;
        if i == 1 { cx.be(&AQ_INIT_ID_MAJOR, b, 4, 1)?; cx.be(&AQ_INIT_ID_MINOR, b, 5, 1)?; cx.be(&AQ_INIT_VERSION_MAJOR, b, 6, 1)?; cx.be(&AQ_INIT_VERSION_MINOR, b, 7, 1)?; }
        else { cx.be(&AQ_INIT_ID, b, 4, 1)?; cx.be(&AQ_INIT_VERSION_MAJOR, b, 5, 1)?; cx.be(&AQ_INIT_VERSION_MINOR, b, 6, 1)?; cx.be(&AQ_INIT_VERSION_REVISION, b, 7, 1)?; }
        if i == 1 && v[2] == 10 { info_add!(cx, "Protocol-Header 0-10 "); } else if i == 1 { info_add!(cx, "Protocol-Header {i}-{}-{}", v[1], v[2]); } else { info_add!(cx, "Protocol-Header{} {}-{}-{} ", match i { 2 => "(TLS)", 3 => "(SASL)", _ => "" }, v[0], v[1], v[2]); } return Ok(());
    }
    if b.u8(0)? == 0 { return amqp10(cx, b); }
    let t = cx.be(&AQ_TYPE, b, 0, 1)?; cx.be(&AQ_CHANNEL, b, 1, 2)?; let n = cx.be(&AQ_LENGTH, b, 3, 4)? as usize; let p = b.sub(7, n);
    match t {
        1 => {
            let c = cx.be(&AQ_METHOD_CLASS, p, 0, 2)? as u16; let m = p.be16(2)?; cx.be(&AQ_METHOD_METHOD, p, 2, 2)?; let cl = AQ_METHOD_CLASS.lookup(c as u64);
            let e = METHODS.iter().find(|e| (e.0, e.1) == (c, m)); let nm = e.map_or("Unknown", |e| e.2); if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Method: {nm} ({m})"); }
            match (cl, e) { (Some(c), Some(e)) => info_add!(cx, "{c}.{} ", e.2), (Some(c), _) => info_add!(cx, "{c}.Unknown ({m}) "), _ => info_add!(cx, "Unknown ({c}) ") }
            let Some(e) = e else { return Ok(()) }; cx.add(&AQ_METHOD_ARGUMENTS, p, 4, p.len().saturating_sub(4), Value::None); cx.open();
            let mut o = 4; let mut bit = 0; let mut seen: [&str; 4] = [""; 4]; // vhost/destination, exchange/source, queue, key
            for a in e.3 {
                if bit > 0 && !matches!(a, B(_)) { o += 1; bit = 0; }
                match a {
                    S(f) => {
                        let n = p.u8(o)? as usize; let s = cx.str(f, p, o + 1, n)?; o += 1 + n;
                        let i = if std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_VIRTUAL_HOST) || std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_DESTINATION) { 0 } else if std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_EXCHANGE) || std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_SOURCE) { 1 } else if std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_QUEUE) { 2 } else if std::ptr::eq(*f, &AQ_METHOD_ARGUMENTS_ROUTING_KEY) { 3 } else { continue }; seen[i] = s;
                    }
                    L(f) => { let n = p.be32(o)? as usize; cx.bytes(f, p, o + 4, n)?; o += 4 + n; }
                    H(f) => { cx.be(f, p, o, 2)?; o += 2; } Q(f) => { cx.be(f, p, o, 8)?; o += 8; }
                    W(f) if std::ptr::eq(*f, &AQ_X8) => { cx.be(&AQ_METHOD_ARGUMENTS_VERSION_MAJOR, p, o, 1)?; cx.be(&AQ_METHOD_ARGUMENTS_VERSION_MINOR, p, o + 1, 1)?; o += 2; } W(f) => { cx.be(f, p, o, 4)?; o += 4; }
                    B(f) => { cx.bits(f, p, o, 1, 1 << bit)?; bit += 1; }
                    T(f) => { let n = p.be32(o)? as usize; cx.add(f, p, o + 4, n, Value::None); cx.open(); table(cx, p.sub(o + 4, n), true, 0)?; cx.close(); o += 4 + n; }
                }
            }
            match (c, m) {
                (10, 40) => info_add!(cx, "vhost={} ", seen[0]), (40, 10) => info_add!(cx, "x={} ", seen[1]), (40, 30 | 40) => info_add!(cx, "dx={} sx={} bk={} ", seen[0], seen[1], seen[3]),
                (50, 10 | 30 | 40) | (60, 20 | 70) => info_add!(cx, "q={} ", seen[2]), (50, 20) => info_add!(cx, "q={} x={} bk={} ", seen[2], seen[1], seen[3]), (50, 50) => info_add!(cx, "q={} x={} rk={} ", seen[2], seen[1], seen[3]),
                (60, 40 | 60 | 71) => info_add!(cx, "x={} rk={} ", seen[1], seen[3]), _ => {}
            }
            cx.close();
        }
        2 => {
            info_add!(cx, "Content-Header "); let c = cx.be(&AQ_HEADER_CLASS, p, 0, 2)?; cx.be(&AQ_HEADER_WEIGHT, p, 2, 2)?; cx.be(&AQ_HEADER_BODY_SIZE, p, 4, 8)?; let fl = cx.be(&AQ_HEADER_PROPERTY_FLAGS, p, 12, 2)?;
            cx.add(&AQ_HEADER_PROPERTIES, p, 14, p.len().saturating_sub(14), Value::None); cx.open(); let mut o = 14;
            const PR: [&Field; 14] = [&AQ_METHOD_PROPERTIES_CONTENT_TYPE, &AQ_METHOD_PROPERTIES_CONTENT_ENCODING, &AQ_METHOD_PROPERTIES_HEADERS, &AQ_METHOD_PROPERTIES_DELIVERY_MODE, &AQ_METHOD_PROPERTIES_PRIORITY, &AQ_METHOD_PROPERTIES_CORRELATION_ID, &AQ_METHOD_PROPERTIES_REPLY_TO, &AQ_METHOD_PROPERTIES_EXPIRATION, &AQ_METHOD_PROPERTIES_MESSAGE_ID, &AQ_METHOD_PROPERTIES_TIMESTAMP, &AQ_METHOD_PROPERTIES_TYPE, &AQ_METHOD_PROPERTIES_USER_ID, &AQ_METHOD_PROPERTIES_APP_ID, &AQ_METHOD_PROPERTIES_CLUSTER_ID];
            const FL: [&Field; 9] = [&AQ_METHOD_PROPERTIES_CONTENT_TYPE, &AQ_METHOD_PROPERTIES_CONTENT_ENCODING, &AQ_METHOD_PROPERTIES_HEADERS, &AQ_METHOD_PROPERTIES_PRIORITY, &AQ_METHOD_PROPERTIES_REPLY_TO, &AQ_METHOD_PROPERTIES_MESSAGE_ID, &AQ_METHOD_PROPERTIES_FILENAME, &AQ_METHOD_PROPERTIES_TIMESTAMP, &AQ_METHOD_PROPERTIES_CLUSTER_ID];
            const ST: [&Field; 5] = [&AQ_METHOD_PROPERTIES_CONTENT_TYPE, &AQ_METHOD_PROPERTIES_CONTENT_ENCODING, &AQ_METHOD_PROPERTIES_HEADERS, &AQ_METHOD_PROPERTIES_PRIORITY, &AQ_METHOD_PROPERTIES_TIMESTAMP];
            let set: &[&'static Field] = match c { 60 => &PR, 70 => &FL, 80 => &ST, _ => return Ok(()) };
            for (i, f) in set.iter().enumerate() {
                if fl & 0x8000 >> i == 0 { continue; }
                match f.ty { Ty::Str => { let n = p.u8(o)? as usize; let s = cx.str(f, p, o + 1, n)?; if i == 0 { info_add!(cx, "type={s} "); } o += 1 + n; } Ty::Time => { unix_time(cx, f, p, o, p.be64(o)? as i64, 0, 8); o += 8; } Ty::None => { let n = p.be32(o)? as usize; cx.add(f, p, o + 4, n, Value::None); cx.open(); table(cx, p.sub(o + 4, n), true, 0)?; cx.close(); o += 4 + n; } _ => { cx.be(f, p, o, 1)?; o += 1; } }
            }
            cx.close();
        }
        3 => { info_add!(cx, "Content-Body "); cx.bytes(&AQ_PAYLOAD, p, 0, n)?; }
        8 => info_add!(cx, "Heartbeat "),
        _ => {}
    }
    Ok(())
}
/// Field table (`named`) or field array.
fn table<'a>(cx: &mut Cx<'a>, b: Buf<'a>, named: bool, d: usize) -> R {
    if d > 16 { return Err(Short); } let mut o = 0; let mut i = 0;
    while o < b.len() {
        let s0 = o; let nm = if named { let n = b.u8(o)? as usize; let s = b.bytes(o + 1, n)?; o += 1 + n; String::from_utf8_lossy(s).into_owned() } else { i += 1; format!("[{}]", i - 1) };
        let t = b.u8(o)?; let v = o + 1;
        let (f, n, ty, val): (Option<&'static Field>, usize, &str, Value) = match t {
            b't' => (Some(&AQ_FIELD_BOOLEAN), 1, "boolean", Value::B(b.u8(v)? != 0)), b'b' => (Some(&AQ_FIELD_BYTE), 1, "byte", Value::I(b.u8(v)? as i8 as i64)), b'B' => (Some(&AQ_FIELD_UNSIGNED_BYTE), 1, "unsigned byte", Value::U(b.u8(v)? as u64)),
            b's' => (Some(&AQ_FIELD_SHORT_INT), 2, "short int", Value::I(b.be16(v)? as i16 as i64)), b'u' => (Some(&AQ_FIELD_SHORT_UINT), 2, "short uint", Value::U(b.be16(v)? as u64)),
            b'I' => (Some(&AQ_FIELD_INTEGER), 4, "integer", Value::I(b.be32(v)? as i32 as i64)), b'i' => (Some(&AQ_FIELD_UNSIGNED_INTEGER), 4, "unsigned integer", Value::U(b.be32(v)? as u64)), b'l' => (Some(&AQ_FIELD_LONG_INT), 8, "long int", Value::I(b.be64(v)? as i64)),
            b'f' => (Some(&AQ_FIELD_FLOAT), 4, "float", Value::F(f32::from_be_bytes(b.arr(v)?) as f64)), b'd' => (Some(&AQ_FIELD_DOUBLE), 8, "double", Value::F(f64::from_be_bytes(b.arr(v)?))), b'D' => (Some(&AQ_FIELD_DECIMAL), 5, "decimal", Value::F(b.be32(v + 1)? as i32 as f64 / 10f64.powi(b.u8(v)? as i32))),
            b'S' => { let n = b.be32(v)? as usize; b.bytes(v + 4, n)?; (Some(&AQ_FIELD_STRING), 4 + n, "string", Value::None) } b'x' => { let n = b.be32(v)? as usize; b.bytes(v + 4, n)?; (Some(&AQ_FIELD_BYTE_ARRAY), 4 + n, "byte array", Value::None) }
            b'T' => (Some(&AQ_FIELD_TIMESTAMP), 8, "timestamp", Value::T((b.be64(v)? as i64).saturating_mul(1_000_000_000))), b'F' => (None, 4 + b.be32(v)? as usize, "field table", Value::None), b'A' => (None, 4 + b.be32(v)? as usize, "array", Value::None), b'V' => (None, 0, "void", Value::None), _ => return Err(Short),
        };
        b.bytes(v, n)?; let fk = cx.add(&AQ_FIELD, b, s0, v + n - s0, Value::None); cx.open(); if named { let n = b.u8(s0)? as usize; cx.str(&AQ_FIELD_NAME, b, s0 + 1, n)?; } cx.be(&AQ_FIELD_TYPE, b, o, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Type: {ty} ('{}')", t as char); }
        let at = cx.nodes.len();
        match (t, f) { (b'S', Some(f)) => { cx.str(f, b, v + 4, n - 4)?; } (b'x', Some(f)) => { cx.bytes(f, b, v + 4, n - 4)?; } (_, Some(f)) => { cx.add(f, b, v, n, val); } (b'F' | b'A', _) => { table(cx, b.sub(v + 4, n - 4), t == b'F', d + 1)?; } _ => {} }
        if cx.full() { let s = match f { Some(f) => cx.nodes.get(at).map(|_| match t { b'S' => String::from_utf8_lossy(&b.d[v + 4..v + n]).into_owned(), b'x' => b.d[v + 4..v + n].iter().map(|c| format!("{c:02x}")).collect(), b'T' => String::new(), _ => val_text(f, val) }), _ => None }; match s { Some(s) => label!(cx, fk, "{nm} ({ty}): {s}"), None => label!(cx, fk, "{nm} ({ty})") } }
        cx.close(); o = v + n;
    }
    Ok(())
}
fn val_text(_f: &Field, v: Value) -> String { match v { Value::B(b) => if b { "true".into() } else { "false".into() }, Value::I(i) => i.to_string(), Value::U(u) => u.to_string(), Value::F(f) => f.to_string(), _ => String::new() } }

/// One decoded AMQP 1.0 value: constructor, body offset, size after it.
struct V10 { c: u8, o: usize, n: usize, w: usize }
fn v10(b: Buf, o: usize) -> R<V10> {
    let c = b.u8(o)?; let o = o + 1;
    let (w, n) = match c >> 4 { 4 => (0, 0), 5 => (0, 1), 6 => (0, 2), 7 => (0, 4), 8 => (0, 8), 9 => (0, 16), 0xa | 0xc | 0xe => (1, b.u8(o)? as usize), 0xb | 0xd | 0xf => (4, b.be32(o)? as usize), _ => return Err(Short) };
    b.bytes(o + w, n)?; Ok(V10 { c, o: o + w, n, w })
}
fn tname(c: u8) -> &'static str {
    match c { 0x40 => "null", 0x41 | 0x42 | 0x56 => "boolean", 0x43 => "uint0", 0x44 => "ulong0", 0x45 => "list0", 0x50 => "ubyte", 0x51 => "byte", 0x52 => "smalluint", 0x53 => "smallulong", 0x54 => "smallint", 0x55 => "smalllong", 0x60 => "ushort", 0x61 => "short", 0x70 => "uint", 0x71 => "int", 0x72 => "float", 0x73 => "char", 0x80 => "ulong", 0x81 => "long", 0x82 => "double", 0x83 => "timestamp", 0x98 => "uuid", 0xa0 => "vbin8", 0xa1 => "str8-utf8", 0xa3 => "sym8", 0xb0 => "vbin32", 0xb1 => "str32-utf8", 0xb3 => "sym32", 0xc0 => "list8", 0xc1 => "map8", 0xd0 => "list32", 0xd1 => "map32", 0xe0 => "array8", 0xf0 => "array32", _ => "unknown" }
}
fn vnum(b: Buf, v: &V10) -> R<(u64, i64)> {
    Ok(match v.c { 0x41 => (1, 1), 0x42..=0x45 => (0, 0), _ if v.n == 0 || v.n > 8 => (0, 0), _ => { let u = b.be(v.o, v.n)?; let s = 64 - 8 * v.n as u32; (u, ((u << s) as i64) >> s) } })
}
fn vtext(b: Buf, v: &V10) -> R<String> {
    let (u, i) = vnum(b, v)?;
    Ok(match v.c { 0x40 => "(null)".into(), 0x41 => "true".into(), 0x42 => "false".into(), 0x56 => (u != 0).to_string(), 0x51 | 0x54 | 0x55 | 0x61 | 0x71 | 0x81 | 0x83 => i.to_string(), 0x72 => f32::from_be_bytes(b.arr(v.o)?).to_string(), 0x82 => f64::from_be_bytes(b.arr(v.o)?).to_string(), 0x98 => guid_str(b.bytes(v.o, 16)?, false), 0xa1 | 0xa3 | 0xb1 | 0xb3 => String::from_utf8_lossy(b.bytes(v.o, v.n)?).into_owned(), 0xa0 | 0xb0 | 0x74 | 0x84 | 0x94 => b.bytes(v.o, v.n)?.iter().take(36).map(|c| format!("{c:02x}")).collect(), _ => u.to_string() })
}
type F = &'static Field;
/// Adds a value as `f`, or as text named `nm`. `kids` are the fields of a composite's items; `sym` names array items.
fn put10<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, f: Option<F>, nm: &str, sym: Option<F>, d: usize) -> R<usize> {
    if d > 16 { return Err(Short); }
    if b.u8(o)? == 0 { let (code, p) = desc(b, o)?; return described(cx, b, o, code, p, f, nm, d); }
    let v = v10(b, o)?; let end = v.o + v.n; if v.c == 0x40 { if nm != "" && f.is_none() { text!(cx, b, o, 1, "{nm}: (null)"); } return Ok(end); }
    match v.c {
        0x45 | 0xc0 | 0xd0 | 0xc1 | 0xd1 | 0xe0 | 0xf0 => {
            let (cnt, mut p) = if v.c == 0x45 { (0, v.o) } else { (b.be(v.o, v.w)? as usize, v.o + v.w) }; let kind = match v.c { 0xc1 | 0xd1 => "map", 0xe0 | 0xf0 => "array", _ => "list" }; let shown = if kind == "map" { cnt / 2 } else { cnt };
            let name = if nm != "" { nm } else { f.map_or("", |f| f.label) }; let s = if shown == 1 { "" } else { "s" };
            if let Some(f) = f.filter(|f| f.ty == Ty::None) { let _ = cx.add(f, b, o, end - o, Value::None); if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{name} ({kind} of {shown} element{s})"); } } else { text!(cx, b, o, end - o, "{name} ({kind} of {shown} element{s})"); }
            cx.open(); let q = b.sub(0, end);
            match kind {
                "map" => for _ in 0..shown { let k = v10(q, p)?; let ks = vtext(q, &k)?; p = put10(cx, q, k.o + k.n, None, &ks, None, d + 1)?; },
                "array" => {
                    let c = q.u8(p)?; if c == 0 { cx.close(); return Ok(end); } p += 1; let fixed = v10_size(c);
                    for _ in 0..cnt { let (n, w) = match fixed { Some(n) => (n, 0), None => match c >> 4 { 0xa | 0xc | 0xe => (q.u8(p)? as usize, 1), 0xb | 0xd | 0xf => (q.be32(p)? as usize, 4), _ => break } }; let e = V10 { c, o: p + w, n, w }; q.bytes(e.o, n)?; if n + w == 0 { break; }
                        match sym.filter(|_| matches!(c, 0xa1 | 0xa3 | 0xb1 | 0xb3)) { Some(f) => { cx.str(f, q, e.o, n)?; if cx.full() { let k = cx.nodes.len() - 1; let t = vtext(q, &e)?; label!(cx, k, "{name} ({}): {t}", tname(c)); } } None => { let t = vtext(q, &e)?; text!(cx, q, p, n + w, "{name} ({}): {t}", tname(c)); } } p = e.o + n; }
                }
                _ => for _ in 0..cnt { p = put10(cx, q, p, None, "list-item", None, d + 1)?; },
            }
            cx.close();
        }
        _ => match (f, sym) {
            (Some(f), _) if f.ty != Ty::None => scalar(cx, b, &v, f)?, (_, Some(s)) if matches!(v.c, 0xa1 | 0xa3 | 0xb1 | 0xb3) => { cx.str(s, b, v.o, v.n)?; }
            _ => { let t = vtext(b, &v)?; let name = if nm != "" { nm } else { f.map_or("", |f| f.label) }; if v.n == 0 { text!(cx, b, o, 1, "{name} ({}): {t}", tname(v.c)); } else { text!(cx, b, v.o, v.n, "{name} ({}): {t}", tname(v.c)); } }
        },
    }
    Ok(end)
}
fn v10_size(c: u8) -> Option<usize> { match c >> 4 { 4 => Some(0), 5 => Some(1), 6 => Some(2), 7 => Some(4), 8 => Some(8), 9 => Some(16), _ => None } }
fn scalar<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v: &V10, f: F) -> R {
    let (o, n) = if v.n == 0 { (v.o - 1, 1) } else { (v.o, v.n) }; let (u, i) = vnum(b, v)?;
    match f.ty { Ty::Uint => { cx.add(f, b, o, n, Value::U(u)); } Ty::Int => { cx.add(f, b, o, n, Value::I(i)); } Ty::Bool => { cx.add(f, b, o, n, Value::B(u != 0)); } Ty::Time => { cx.add(f, b, o, n, Value::T(i.saturating_mul(1_000_000))); } Ty::Bytes => { cx.bytes(f, b, v.o, v.n)?; } _ if v.c == 0x98 => { guid(cx, f, b, v.o, false)?; } _ => { cx.str(f, b, v.o, v.n)?; } } Ok(())
}
/// Descriptor code of a described value and the offset of the value itself.
fn desc(b: Buf, o: usize) -> R<(u64, usize)> { let v = v10(b, o + 1)?; if v.c == 0 { return Err(Short); } let u = if matches!(v.c, 0x53 | 0x80 | 0x44) { vnum(b, &v)?.0 } else { u64::MAX }; Ok((u, v.o + v.n)) }
#[derive(Clone, Copy)]
enum K { F(F), Y(F, F), I(F, F, F, F) }
/// Items of the composite types, by descriptor.
fn items(code: u64) -> &'static [K] {
    use K::{F, I, Y};
    const CAP: [K; 2] = [Y(&AQ_ARGUMENTS_OFFEREDCAPABILITIES, &AQ_ARGUMENTS_OFFEREDCAPABILITIES_SYM), Y(&AQ_PERFORMATIVE_ARGUMENTS_DESIREDCAPABILITIES, &AQ_PERFORMATIVE_ARGUMENTS_DESIREDCAPABILITIES_SYM)];
    const PROPS: K = F(&AQ_PERFORMATIVE_ARGUMENTS_PROPERTIES);
    match code {
        0x10 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_CONTAINERID), F(&AQ_PERFORMATIVE_ARGUMENTS_HOSTNAME), F(&AQ_PERFORMATIVE_ARGUMENTS_MAXFRAMESIZE), F(&AQ_PERFORMATIVE_ARGUMENTS_CHANNELMAX), F(&AQ_PERFORMATIVE_ARGUMENTS_IDLETIMEOUT), Y(&AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGLOCALES, &AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGLOCALES_SYM), Y(&AQ_PERFORMATIVE_ARGUMENTS_INCOMINGLOCALES, &AQ_PERFORMATIVE_ARGUMENTS_INCOMINGLOCALES_SYM), CAP[0], CAP[1], PROPS] },
        0x11 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_REMOTECHANNEL), F(&AQ_PERFORMATIVE_ARGUMENTS_NEXTOUTGOINGID), F(&AQ_PERFORMATIVE_ARGUMENTS_INCOMINGWINDOW), F(&AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGWINDOW), F(&AQ_PERFORMATIVE_ARGUMENTS_HANDLEMAX), CAP[0], CAP[1], PROPS] },
        0x12 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_NAME), F(&AQ_PERFORMATIVE_ARGUMENTS_HANDLE), F(&AQ_PERFORMATIVE_ARGUMENTS_ROLE), F(&AQ_PERFORMATIVE_ARGUMENTS_SNDSETTLEMODE), F(&AQ_PERFORMATIVE_ARGUMENTS_RCVSETTLEMODE), F(&AQ_PERFORMATIVE_ARGUMENTS_SOURCE), F(&AQ_PERFORMATIVE_ARGUMENTS_TARGET), F(&AQ_PERFORMATIVE_ARGUMENTS_UNSETTLED), F(&AQ_PERFORMATIVE_ARGUMENTS_INCOMPLETEUNSETTLED), F(&AQ_PERFORMATIVE_ARGUMENTS_INITDELIVERYCOUNT), F(&AQ_PERFORMATIVE_ARGUMENTS_MAXMESSAGESIZE), CAP[0], CAP[1], PROPS] },
        0x13 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_NEXTINCOMINGID), F(&AQ_PERFORMATIVE_ARGUMENTS_INCOMINGWINDOW), F(&AQ_PERFORMATIVE_ARGUMENTS_NEXTOUTGOINGID), F(&AQ_PERFORMATIVE_ARGUMENTS_OUTGOINGWINDOW), F(&AQ_PERFORMATIVE_ARGUMENTS_HANDLE), F(&AQ_PERFORMATIVE_ARGUMENTS_DELIVERYCOUNT), F(&AQ_PERFORMATIVE_ARGUMENTS_LINKCREDIT), F(&AQ_PERFORMATIVE_ARGUMENTS_AVAILABLE), F(&AQ_PERFORMATIVE_ARGUMENTS_DRAIN), F(&AQ_PERFORMATIVE_ARGUMENTS_ECHO), PROPS] },
        0x14 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_HANDLE), F(&AQ_PERFORMATIVE_ARGUMENTS_DELIVERYID), F(&AQ_PERFORMATIVE_ARGUMENTS_DELIVERYTAG), F(&AQ_PERFORMATIVE_ARGUMENTS_MESSAGEFORMAT), F(&AQ_PERFORMATIVE_ARGUMENTS_SETTLED), F(&AQ_PERFORMATIVE_ARGUMENTS_MORE), F(&AQ_PERFORMATIVE_ARGUMENTS_RCVSETTLEMODE), F(&AQ_PERFORMATIVE_ARGUMENTS_STATE), F(&AQ_PERFORMATIVE_ARGUMENTS_RESUME), F(&AQ_PERFORMATIVE_ARGUMENTS_ABORTED), F(&AQ_PERFORMATIVE_ARGUMENTS_BATCHABLE)] },
        0x15 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_ROLE), F(&AQ_PERFORMATIVE_ARGUMENTS_FIRST), F(&AQ_PERFORMATIVE_ARGUMENTS_LAST), F(&AQ_PERFORMATIVE_ARGUMENTS_SETTLED), F(&AQ_PERFORMATIVE_ARGUMENTS_STATE), F(&AQ_PERFORMATIVE_ARGUMENTS_BATCHABLE)] },
        0x16 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_HANDLE), F(&AQ_PERFORMATIVE_ARGUMENTS_CLOSED), F(&AQ_PERFORMATIVE_ARGUMENTS_ERROR)] }, 0x17 | 0x18 | 0x25 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_ERROR)] },
        0x1d => const { &[F(&AQ_ERROR_CONDITION), F(&AQ_ERROR_DESCRIPTION), F(&AQ_ERROR_INFO)] },
        0x23 => const { &[F(&AQ_RECEIVED_SECTIONNUMBER), F(&AQ_RECEIVED_SECTIONOFFSET)] },
        0x27 => const { &[F(&AQ_MODIFIED_DELIVERYFAILED), F(&AQ_MODIFIED_UNDELIVERABLEHERE), F(&AQ_MESSAGEANNOTATIONS)] },
        0x28 | 0x29 => const { &[F(&AQ_PERFORMATIVE_ARGUMENTS_ADDRESS_STRING), F(&AQ_PERFORMATIVE_ARGUMENTS_TERMINUSDURABLE), F(&AQ_PROPERTIES_EXPIRYPOLICY), F(&AQ_PROPERTIES_TIMEOUT), F(&AQ_PROPERTIES_DYNAMIC), F(&AQ_PROPERTIES_DYNAMICNODEPROPERTIES), F(&AQ_PROPERTIES_DISTRIBUTIONMODE), F(&AQ_PROPERTIES_FILTER), F(&AQ_PROPERTIES_DEFAULTOUTCOME), Y(&AQ_PROPERTIES_OUTCOMES, &AQ_PROPERTIES_OUTCOMES_SYM), Y(&AQ_PROPERTIES_CAPABILITIES, &AQ_PROPERTIES_CAPABILITIES_SYM)] },
        0x40 => const { &[Y(&AQ_SASL_MECHANISMS, &AQ_SASL_MECHANISMS_SYM)] }, 0x41 => const { &[F(&AQ_SASL_MECHANISM), F(&AQ_SASL_INITRESPONSE), F(&AQ_PERFORMATIVE_ARGUMENTS_HOSTNAME)] }, 0x42 => const { &[F(&AQ_SASL_CHALLENGE)] }, 0x43 => const { &[F(&AQ_SASL_RESPONSE)] }, 0x44 => const { &[F(&AQ_SASL_SASLCODE), F(&AQ_SASL_ADDDATA)] },
        0x70 => const { &[F(&AQ_MESSAGE_DURABLE), F(&AQ_MESSAGE_PRIORITY), F(&AQ_MESSAGE_TTL), F(&AQ_MESSAGE_FIRSTACQUIRER), F(&AQ_PERFORMATIVE_ARGUMENTS_DELIVERYCOUNT)] },
        0x73 => const { &[I(&AQ_MESSAGE_MESSAGEID_UINT, &AQ_MESSAGE_MESSAGEID_STRING, &AQ_MESSAGE_MESSAGEID_BYTES, &AQ_MESSAGE_MESSAGEID_GUID), F(&AQ_MESSAGE_USERID), F(&AQ_MESSAGE_TO_STRING), F(&AQ_MESSAGE_SUBJECT), F(&AQ_MESSAGE_REPLYTO_STRING), I(&AQ_MESSAGE_CORRELATIONID_UINT, &AQ_MESSAGE_CORRELATIONID_STRING, &AQ_MESSAGE_CORRELATIONID_BYTES, &AQ_MESSAGE_CORRELATIONID_GUID), F(&AQ_MESSAGE_CONTENTTYPE), F(&AQ_MESSAGE_CONTENTENCODING), F(&AQ_MESSAGE_EXPIRYTIME), F(&AQ_MESSAGE_CREATIONTIME), F(&AQ_MESSAGE_GROUPID), F(&AQ_MESSAGE_GROUPSEQUENCE), F(&AQ_MESSAGE_REPLYTOGROUPID)] },
        _ => &[],
    }
}
/// Items of the list at `o`, each shown as the field its position gives it.
fn composite<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, code: u64, d: usize) -> R {
    let v = v10(b, o)?; if !matches!(v.c, 0xc0 | 0xd0) { return Ok(()); } let n = b.be(v.o, v.w)? as usize; let q = b.sub(0, v.o + v.n); let mut p = v.o + v.w; let it = items(code); let it: &[K] = if code == 0x29 { &[it[0], it[1], it[2], it[3], it[4], it[5], it[10]] } else { it };
    for i in 0..n {
        p = match it.get(i) {
            Some(K::F(f)) => put10(cx, q, p, Some(f), "", None, d + 1)?, Some(K::Y(f, s)) => put10(cx, q, p, Some(f), "", Some(s), d + 1)?,
            Some(K::I(u, s, y, g)) => { let e = v10(q, p)?; let f = match e.c { 0xa1 | 0xb1 | 0xa3 | 0xb3 => s, 0xa0 | 0xb0 => y, 0x98 => g, _ => u }; put10(cx, q, p, Some(f), "", None, d + 1)? }
            None => put10(cx, q, p, None, "list-item", None, d + 1)?,
        };
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn described<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, code: u64, p: usize, f: Option<F>, nm: &str, d: usize) -> R<usize> {
    let g: F = match code {
        0x1d => &AQ_PERFORMATIVE_ARGUMENTS_ERROR, 0x23 => &AQ_DELIVERY_STATE_RECEIVED, 0x24 => &AQ_DELIVERY_STATE_ACCEPTED, 0x25 => &AQ_DELIVERY_STATE_REJECTED, 0x26 => &AQ_DELIVERY_STATE_RELEASED, 0x27 => &AQ_DELIVERY_STATE_MODIFIED,
        0x28 => &AQ_PERFORMATIVE_ARGUMENTS_SOURCE, 0x29 => &AQ_PERFORMATIVE_ARGUMENTS_TARGET, 0x2b => &AQ_LIFETIME_POLICY_DELETEONCLOSE, 0x2c => &AQ_LIFETIME_POLICY_DELETEONNOLINKS,
        _ => { // an annotated plain value: the descriptor is shown before the type
            let v = v10(b, o + 1)?; let ds = vtext(b, &v)?; let name = if nm != "" { nm } else { f.map_or("", |f| f.label) }; let nn = format!("{name} : {ds}"); return put10(cx, b, p, None, &nn, None, d + 1);
        }
    };
    let v = v10(b, p)?; let end = v.o + v.n; let cnt = if matches!(v.c, 0xc0 | 0xd0) { b.be(v.o, v.w)? } else { 0 };
    if cnt == 0 { let name = if nm != "" { nm } else { g.label }; cx.add(g, b, o, end - o, Value::None); if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{name} (list of 0 elements)"); } }
    else { cx.add(g, b, o, end - o, Value::None); cx.open(); composite(cx, b, p, code, d + 1)?; cx.close(); }
    Ok(end)
}
fn amqp10<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.be(&AQ_LENGTH, b, 0, 4)?; let h = cx.be(&AQ_DOFF, b, 4, 1)? as usize * 4; let t = cx.be(&AQ_TYPE10, b, 5, 1)?; if t == 0 { cx.be(&AQ_CHANNEL, b, 6, 2)?; }
    if h >= b.len() { info_add!(cx, "(empty) "); return Ok(()); }
    if b.u8(h)? != 0 { return Err(Short); } let (code, p) = desc(b, h)?; let f = if t == 1 { &AQ_SASL_METHOD } else { &AQ_PERFORMATIVE }; cx.add(f, b, p - 1, 1, Value::U(code));
    let Some(nm) = f.lookup(code) else { info_add!(cx, "Unknown AMQP performative "); return Ok(()) }; info_add!(cx, "{nm} ");
    let v = v10(b, p)?; let end = v.o + v.n; cx.add(&AQ_METHOD_ARGUMENTS, b, p, end - p, Value::None); cx.open(); composite(cx, b, p, code, 0)?; cx.close();
    let mut o = end;
    while o < b.len() { // message sections; continuation frames of a transfer don't begin with one
        if b.u8(o)? != 0 || o + 3 > b.len() { cx.bytes(&AQ_DATA, b, o, b.len() - o)?; break; } let Ok((c, p)) = desc(b, o) else { break }; let Ok(v) = v10(b, p) else { break }; let e = v.o + v.n;
        match c {
            0x70 | 0x73 => { cx.add(if c == 0x70 { &AQ_HEADER } else { &AQ_PROPERTIES }, b, o, e - o, Value::None); cx.open(); composite(cx, b, p, c, 1)?; cx.close(); }
            0x71 => { put10(cx, b, p, Some(&AQ_DELIVERYANNOTATIONS), "", None, 1)?; } 0x72 => { put10(cx, b, p, Some(&AQ_MESSAGEANNOTATIONS), "", None, 1)?; } 0x74 => { put10(cx, b, p, Some(&AQ_APPLICATIONPROPERTIES), "", None, 1)?; } 0x78 => { put10(cx, b, p, Some(&AQ_FOOTER), "", None, 1)?; }
            0x75 => { cx.bytes(&AQ_DATA, b, v.o, v.n)?; } 0x76 => { put10(cx, b, p, Some(&AQ_SEQUENCE), "", None, 1)?; }
            0x77 => { if matches!(v.c, 0x45 | 0xc0..=0xff) { put10(cx, b, p, Some(&AQ_VALUE), "", None, 1)?; } else { let t = vtext(b, &v)?; cx.add(&AQ_VALUE, b, v.o, v.n, Value::None); if cx.full() { let k = cx.nodes.len() - 1; if v.c == 0x40 { label!(cx, k, "AMQP-Value: (null)"); } else { label!(cx, k, "AMQP-Value ({}): {t}", tname(v.c)); } } } } _ => break,
        }
        o = e;
    }
    Ok(())
}

// ---- Kafka ----
#[derive(Default)]
struct Kafka { asker: Option<u8>, seq: u64, pend: Pending<u64>, ids: hashbrown::HashMap<u32, u64> }
impl Decoder for Kafka {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 4 { return Frame::Need(4); } let n = be32(d, 0).unwrap_or(0) as usize; if !(4..=100 << 20).contains(&n) { return Frame::Reject; } if d.len() < n + 4 { return Frame::Need(n + 4); }
        let id = be32(d, 4).unwrap_or(0);
        // A request starts with a known API key and version; the first message seen tells which side sends them.
        let req = match self.asker { Some(a) => a == cx.dir, None => { let q = n >= 10 && (id >> 16) < 100 && id & 0xffff < 25 && be16(d, 12).is_some_and(|l| l == 0xffff || l as usize + 14 <= n + 4); if q { self.asker = Some(cx.dir); } q } };
        if req { if let Some(c) = be32(d, 8) { self.seq += 1; self.ids.insert(c, self.seq); self.pend.put(self.seq, cx.pkt, cx.ts, id as u64); cx.meta.kv.push((&KF_XNEW, Val::U(self.seq))); } else { return Frame::Reject; } }
        else if let Some(s) = self.ids.remove(&id) { cx.meta.kv.push((&KF_XNEW, Val::U(s))); if let Some(k) = self.pend.take(s, cx.ts, &mut cx.meta, &KF_REQUEST_FRAME, &KF_TIME) { cx.meta.kv.push((&KF_XREQ, Val::U(k))); } }
        else { cx.meta.kv.push((&KF_XREQ, Val::U(u64::MAX))); }
        Frame::Pdu(n + 4)
    }
}
/// First version of each API that uses compact strings and tagged fields.
fn flex(k: u16) -> u16 {
    match k { 0 => 9, 1 => 12, 2 => 6, 3 => 9, 4 | 5 => if k == 4 { 4 } else { 2 }, 6 => 6, 7 => 3, 8 => 8, 9 => 6, 10 => 3, 11 => 6, 12 | 13 | 14 => 4, 15 | 16 => if k == 15 { 5 } else { 3 }, 18 => 3, 19 => 5, 20 => 4, 22 => 2, 23 => 4, 24 | 25 | 26 => 3, 27 => 1, 28 => 3, 29..=31 => 2, 32 => 4, 33 => 2, 34 | 35 => 2, 36 => 2, 37 | 38..=43 => 2, 44 => 1, 45 | 46 => 0, 47 => u16::MAX, 48 | 49 => 1, 50.. => 0, _ => u16::MAX }
}
fn uvar(b: Buf, o: usize) -> R<(u64, usize)> { let (mut v, mut i) = (0u64, 0); loop { let c = b.u8(o + i)?; v |= ((c & 0x7f) as u64) << (7 * i).min(63); i += 1; if c < 0x80 { return Ok((v, o + i)); } if i > 9 { return Err(Short); } } }
fn kstr<'a>(cx: &mut Cx<'a>, f: F, b: Buf<'a>, o: usize, fx: bool) -> R<usize> { let (n, o) = if fx { let (n, o) = uvar(b, o)?; (n as i64 - 1, o) } else { (b.be16(o)? as i16 as i64, o + 2) }; if n < 0 { cx.add_str(f, b, o, 0, "[ Null ]"); return Ok(o); } cx.str(f, b, o, n as usize)?; Ok(o + n as usize) }
fn ktopic<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, fx: bool, id: bool) -> R<usize> { if id { guid(cx, &KF_TOPIC_ID, b, o, false)?; Ok(o + 16) } else { kstr(cx, &KF_TOPIC_NAME, b, o, fx) } }
fn karr(b: Buf, o: usize, fx: bool) -> R<(usize, usize)> { let (n, o) = if fx { let (n, o) = uvar(b, o)?; (n as i64 - 1, o) } else { (b.be32(o)? as i32 as i64, o + 4) }; Ok((n.max(0) as usize, o)) }
fn ktags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> { let (n, mut p) = uvar(b, o)?; if n > 0 || cx.full() { text!(cx, b, o, p - o, "Tagged fields"); } for _ in 0..n { let (_, q) = uvar(b, p)?; let (l, q) = uvar(b, q)?; b.bytes(q, l as usize)?; p = q + l as usize; } Ok(p) }
fn kafka<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx); let l = cx.layer(&KF, b, b.len()); let m = kv.u(&KF_XREQ);
    if m.is_none() && kv.u(&KF_XNEW).is_some() {
        let (k, v) = (b.be16(4)?, b.be16(6)?); let nm = KF_API_KEY.lookup(k as u64).unwrap_or("Unknown"); label!(cx, l, "Kafka ({nm} v{v} Request)"); info!(cx, "Kafka {nm} v{v} Request");
        cx.be_i(&KF_LEN, b, 0, 4)?; cx.be_i(&KF_API_KEY, b, 4, 2)?; let n = cx.add(&KF_REQUEST_KEY, b, 4, 2, Value::I(k as i64)); cx.hide(n); let n = cx.add(&KF_REQUEST_VERSION, b, 6, 2, Value::I(v as i64)); cx.hide(n); cx.be_i(&KF_API_VERSION, b, 6, 2)?; cx.be_i(&KF_CORRELATION_ID, b, 8, 4)?;
        if let Some(id) = kv.u(&KF_XNEW) { response_in(cx, &KF_XNEW, id, &KF_REQUEST_FRAME, &KF_RESPONSE_FRAME); }
        if k == 7 && v == 0 { return Ok(()); } let mut o = kstr(cx, &KF_CLIENT_ID, b, 12, false)?; let fx = v >= flex(k); if fx { o = ktags(cx, b, o)?; }
        match k {
            0 if v <= 13 => {
                if v >= 3 { o = kstr(cx, &KF_TRANSACTIONAL_ID, b, o, fx)?; } cx.be_i(&KF_REQUIRED_ACKS, b, o, 2)?; cx.be_i(&KF_TIMEOUT, b, o + 2, 4)?; let (n, p) = karr(b, o + 6, fx)?; o = p;
                for _ in 0..n { text!(cx, b, o, 0, "Topic"); cx.open(); o = ktopic(cx, b, o, fx, v >= 13)?; let (n, p) = karr(b, o, fx)?; o = p; for _ in 0..n { let id = b.be32(o)?; text!(cx, b, o, 4, "Partition (ID={id})"); cx.open(); cx.be_i(&KF_PARTITION_ID, b, o, 4)?; let (n, p) = if fx { let (n, p) = uvar(b, o + 4)?; (n.saturating_sub(1) as usize, p) } else { (b.be32(o + 4)? as i32 as i64 as usize, o + 8) }; if n > b.len() { return Err(Short); } records(cx, b.sub(p, n))?; o = p + n; if fx { o = ktags(cx, b, o)?; } cx.close(); } if fx { o = ktags(cx, b, o)?; } cx.close(); }
            }
            3 if v <= 13 => { let (n, p) = karr(b, o, fx)?; o = p; for _ in 0..n { if v >= 10 { guid(cx, &KF_TOPIC_ID, b, o, false)?; o += 16; } o = kstr(cx, &KF_TOPIC_NAME, b, o, fx)?; if fx { o = ktags(cx, b, o)?; } } }
            18 if v >= 3 => { o = kstr(cx, &KF_CLIENT_SOFTWARE_NAME, b, o, true)?; kstr(cx, &KF_CLIENT_SOFTWARE_VERSION, b, o, true)?; }
            _ => {}
        }
        if k == 1 && v <= 17 { kfetch_req(cx, b, o, v, fx)?; } return Ok(());
    }
    cx.be_i(&KF_LEN, b, 0, 4)?; cx.be_i(&KF_CORRELATION_ID, b, 4, 4)?;
    let Some(m) = m.filter(|m| *m != u64::MAX) else { label!(cx, l, "Kafka (Response)"); info!(cx, "Kafka Response (Undecoded, Request Missing)"); cx.gen(&KF_REQUEST_MISSING, Value::None); return Ok(()) };
    let (k, v) = ((m >> 16) as u16, m as u16); let nm = KF_API_KEY.lookup(k as u64).unwrap_or("Unknown"); label!(cx, l, "Kafka ({nm} v{v} Response)"); info!(cx, "Kafka {nm} v{v} Response");
    kv.show(cx, &KF_REQUEST_FRAME); cx.gen(&KF_RESPONSE_KEY, Value::I(k as i64)); let n = cx.gen(&KF_API_KEY, Value::I(k as i64)); cx.hide(n); cx.gen(&KF_RESPONSE_VERSION, Value::I(v as i64)); let fx = v >= flex(k); let mut o = 8; if fx && k != 18 { o = ktags(cx, b, o)?; }
    if k == 18 {
        kerr(cx, b, o)?; let (n, p) = karr(b, o + 2, fx)?; o = p;
        for _ in 0..n { let k = b.be16(o)?; text!(cx, b, o, 6, "API Version ({})", KF_API_KEY.lookup(k as u64).unwrap_or("Unknown")); cx.open(); cx.be_i(&KF_API_VERSIONS_API_KEY, b, o, 2)?; cx.be_i(&KF_API_VERSIONS_MIN_VERSION, b, o + 2, 2)?; cx.be_i(&KF_API_VERSIONS_MAX_VERSION, b, o + 4, 2)?; cx.close(); o += 6; if fx { o = ktags(cx, b, o)?; } }
        if v >= 1 { cx.be_i(&KF_THROTTLE_TIME, b, o, 4)?; }
    }
    match k { 0 if v <= 13 => kproduce_resp(cx, b, o, v, fx), 1 if v <= 17 => kfetch_resp(cx, b, o, v, fx), 3 if v <= 13 => kmeta_resp(cx, b, o, v, fx), _ => Ok(()) }
}
fn kerr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> { let e = cx.be_i(&KF_ERROR, b, o, 2)?; if e != 0 { match KF_ERROR.lookup(e as u64) { Some(s) => info_add!(cx, " [{s}] "), None => info_add!(cx, " [Unknown {e}] ") } } Ok(o + 2) }
/// Consecutive integer fields, present from the version given.
fn kints<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, v: u16, l: &[(u16, F, usize)]) -> R<usize> { for (m, f, n) in l { if v >= *m { cx.be_i(f, b, o, *n)?; o += n; } } Ok(o) }
type Item<'x, 'a> = &'x mut dyn FnMut(&mut Cx<'a>, usize) -> R<usize>;
fn keach<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, fx: bool, one: Item<'_, 'a>) -> R<usize> { let (n, mut o) = karr(b, o, fx)?; if n > b.len() { return Err(Short); } for _ in 0..n { o = one(cx, o)?; } Ok(o) }
fn kproduce_resp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, v: u16, fx: bool) -> R {
    let o = keach(cx, b, o, fx, &mut |cx, o| {
        text!(cx, b, o, 0, "Topic"); cx.open(); let o = ktopic(cx, b, o, fx, v >= 13)?;
        let o = keach(cx, b, o, fx, &mut |cx, o| {
            let (id, of) = (b.be32(o)?, b.be64(o + 6)? as i64); text!(cx, b, o, 14, "Partition (ID={id}, Offset={of})"); cx.open(); cx.be_i(&KF_PARTITION_ID, b, o, 4)?; let p = kerr(cx, b, o + 4)?; cx.be_i(&KF_OFFSET, b, p, 8)?; let mut p = p + 8;
            if v >= 2 { let t = b.be64(p)? as i64; cx.add(&KF_OFFSET_TIME, b, p, 8, Value::I(t)); p += 8; } p = kints(cx, b, p, v, &[(5, &KF_LOG_START_OFFSET, 8)])?;
            if v >= 8 { p = keach(cx, b, p, fx, &mut |cx, o| { cx.be_i(&KF_BATCH_INDEX, b, o, 4)?; let o = kstr(cx, &KF_BATCH_INDEX_ERROR_MESSAGE, b, o + 4, fx)?; if fx { ktags(cx, b, o) } else { Ok(o) } })?; p = kstr(cx, &KF_ERROR_MESSAGE, b, p, fx)?; } if fx { p = ktags(cx, b, p)?; } cx.close(); Ok(p)
        })?;
        cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) }
    })?;
    if v >= 1 { cx.be_i(&KF_THROTTLE_TIME, b, o, 4)?; } Ok(())
}
fn kfetch_req<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, v: u16, fx: bool) -> R {
    let o = if v < 15 { kints(cx, b, o, v, &[(0, &KF_REPLICA_ID, 4)])? } else { o }; let o = kints(cx, b, o, v, &[(0, &KF_MAX_WAIT_TIME, 4), (0, &KF_MIN_BYTES, 4), (3, &KF_MAX_BYTES, 4), (4, &KF_ISOLATION_LEVEL, 1), (7, &KF_FETCH_SESSION_ID, 4), (7, &KF_FETCH_SESSION_EPOCH, 4)])?;
    text!(cx, b, o, 0, "Topics"); cx.open();
    let mut o = keach(cx, b, o, fx, &mut |cx, o| {
        text!(cx, b, o, 0, "Topic"); cx.open(); let o = ktopic(cx, b, o, fx, v >= 13)?;
        let o = keach(cx, b, o, fx, &mut |cx, o| { let id = b.be32(o)?; let of = b.be64(if v >= 9 { o + 8 } else { o + 4 })? as i64; text!(cx, b, o, 16, "Partition (ID={id}, Offset={of})"); cx.open(); let o = kints(cx, b, o, v, &[(0, &KF_PARTITION_ID, 4), (9, &KF_LEADER_EPOCH, 4), (0, &KF_OFFSET, 8), (12, &KF_LAST_FETCHED_EPOCH, 4), (5, &KF_LOG_START_OFFSET, 8), (0, &KF_MAX_BYTES, 4)])?; cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) } })?;
        cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) }
    })?;
    cx.close();
    if v >= 7 { text!(cx, b, o, 0, "Forgotten Topics"); cx.open(); o = keach(cx, b, o, fx, &mut |cx, o| { let o = ktopic(cx, b, o, fx, v >= 13)?; let o = keach(cx, b, o, fx, &mut |cx, o| { cx.be_i(&KF_PARTITION_ID, b, o, 4)?; Ok(o + 4) })?; if fx { ktags(cx, b, o) } else { Ok(o) } })?; cx.close(); }
    if v >= 11 { kstr(cx, &KF_RACK, b, o, fx)?; } Ok(())
}
fn kfetch_resp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, v: u16, fx: bool) -> R {
    let mut o = kints(cx, b, o, v, &[(1, &KF_THROTTLE_TIME, 4)])?; if v >= 7 { o = kerr(cx, b, o)?; cx.be_i(&KF_FETCH_SESSION_ID, b, o, 4)?; o += 4; } text!(cx, b, o, 0, "Topics"); cx.open();
    keach(cx, b, o, fx, &mut |cx, o| {
        text!(cx, b, o, 0, "Topic"); cx.open(); let o = ktopic(cx, b, o, fx, v >= 13)?;
        let o = keach(cx, b, o, fx, &mut |cx, o| {
            let (id, of) = (b.be32(o)?, b.be64(o + 6)? as i64); text!(cx, b, o, 14, "Partition (ID={id}, Offset={of})"); cx.open(); cx.be_i(&KF_PARTITION_ID, b, o, 4)?; let p = kerr(cx, b, o + 4)?; let mut p = kints(cx, b, p, v, &[(0, &KF_OFFSET, 8), (4, &KF_LAST_STABLE_OFFSET, 8), (5, &KF_LOG_START_OFFSET, 8)])?;
            if v >= 4 { text!(cx, b, p, 0, "Aborted Transactions"); cx.open(); p = keach(cx, b, p, fx, &mut |cx, o| { let o = kints(cx, b, o, v, &[(0, &KF_PRODUCER_ID, 8), (0, &KF_FIRST_OFFSET, 8)])?; if fx { ktags(cx, b, o) } else { Ok(o) } })?; cx.close(); } p = kints(cx, b, p, v, &[(11, &KF_REPLICA_ID, 4)])?;
            let (n, q) = karr(b, p, fx)?; b.bytes(q, n)?; records(cx, b.sub(q, n))?; p = q + n; cx.close(); if fx { ktags(cx, b, p) } else { Ok(p) }
        })?;
        cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) }
    })?;
    cx.close(); Ok(())
}
fn kmeta_resp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, v: u16, fx: bool) -> R {
    let o = kints(cx, b, o, v, &[(3, &KF_THROTTLE_TIME, 4)])?; text!(cx, b, o, 0, "Broker Metadata"); cx.open();
    let mut o = keach(cx, b, o, fx, &mut |cx, o| {
        let id = b.be32(o)? as i32; text!(cx, b, o, 0, "Broker (node {id})"); cx.open(); cx.be_i(&KF_NODE_ID, b, o, 4)?; let o = kstr(cx, &KF_HOST, b, o + 4, fx)?; cx.be_i(&KF_PORT, b, o, 4)?; let mut o = o + 4; if v >= 1 { o = kstr(cx, &KF_RACK, b, o, fx)?; } if fx { o = ktags(cx, b, o)?; } cx.close(); Ok(o)
    })?;
    cx.close(); if v >= 2 { o = kstr(cx, &KF_CLUSTER_ID, b, o, fx)?; } o = kints(cx, b, o, v, &[(1, &KF_XCTL, 4)])?; text!(cx, b, o, 0, "Topic Metadata"); cx.open();
    o = keach(cx, b, o, fx, &mut |cx, o| {
        text!(cx, b, o, 0, "Topic"); cx.open(); let o = kerr(cx, b, o)?; let mut o = kstr(cx, &KF_TOPIC_NAME, b, o, fx)?; if v >= 10 { guid(cx, &KF_TOPIC_ID, b, o, false)?; o += 16; } if v >= 1 { let i = b.u8(o)?; cx.add(&KF_IS_INTERNAL, b, o, 1, Value::B(i != 0)); o += 1; }
        o = keach(cx, b, o, fx, &mut |cx, o| {
            let id = b.be32(o + 2)?; text!(cx, b, o, 0, "Partition (ID={id})"); cx.open(); let o = kerr(cx, b, o)?; let mut o = kints(cx, b, o, v, &[(0, &KF_PARTITION_ID, 4), (0, &KF_LEADER_ID, 4), (7, &KF_LEADER_EPOCH, 4)])?;
            for (m, f, s) in [(0, &KF_REPLICA_ID, "Replicas"), (0, &KF_ISR_ID, "Caught-Up Replicas"), (5, &KF_OFFLINE_ID, "Offline Replicas")] { if v >= m { text!(cx, b, o, 0, "{s}"); cx.open(); o = keach(cx, b, o, fx, &mut |cx, o| { cx.be_i(f, b, o, 4)?; Ok(o + 4) })?; cx.close(); } }
            cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) }
        })?;
        if v >= 8 { cx.be(&KF_TOPIC_AUTHORIZED_OPS, b, o, 4)?; o += 4; } cx.close(); if fx { ktags(cx, b, o) } else { Ok(o) }
    })?;
    cx.close(); if (8..=10).contains(&v) { cx.be(&KF_CLUSTER_AUTHORIZED_OPS, b, o, 4)?; } Ok(())
}
/// Contents of a compressed message set or record batch.
fn kinflate(codec: u8, d: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read; const MAX: u64 = 32 << 20; let mut v = vec![];
    match codec { 1 => { flate2::read::GzDecoder::new(d).take(MAX).read_to_end(&mut v).ok()?; } 2 => { // plain Snappy, or the framing of the Java client
            if let Some(mut d) = d.strip_prefix(b"\x82SNAPPY\0").and_then(|d| d.get(8..)) { while let Some(n) = be32(d, 0) { v.extend(super::nosql::snappy(d.get(4..4usize.checked_add(n as usize)?)?, MAX as usize)?); if v.len() > MAX as usize { return None; } d = &d[4 + n as usize..]; } } else { v = super::nosql::snappy(d, MAX as usize)?; } }
        4 => { zstd::stream::read::Decoder::new(d).ok()?.take(MAX).read_to_end(&mut v).ok()?; } _ => return None }
    Some(v)
}
/// Record batches (magic 2) and older message sets, without looking inside compressed ones.
fn records<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { records_at(cx, b, 0) }
fn records_at<'a>(cx: &mut Cx<'a>, b: Buf<'a>, d: usize) -> R {
    let mut o = 0;
    while o + 17 <= b.len() {
        let n = b.be32(o + 8)? as usize; let mg = b.u8(o + 16)?; let e = (o + 12).saturating_add(n).min(b.len()); if n < 5 { return Ok(()); }
        if mg < 2 {
            text!(cx, b, o, e - o, "Message"); cx.open(); cx.be_i(&KF_OFFSET, b, o, 8)?; cx.be_i(&KF_MESSAGE_SIZE, b, o + 8, 4)?; cx.be(&KF_MESSAGE_CRC, b, o + 12, 4)?; cx.be_i(&KF_MESSAGE_MAGIC, b, o + 16, 1)?; cx.bits(&KF_MESSAGE_CODEC, b, o + 17, 1, 7)?; cx.bits(&KF_MESSAGE_TIMESTAMP_TYPE, b, o + 17, 1, 8)?;
            let mut p = o + 18; if mg == 1 { let t = b.be64(p)? as i64; cx.add(&KF_MESSAGE_TIMESTAMP, b, p, 8, Value::T(t.saturating_mul(1_000_000))); p += 8; } let codec = b.u8(o + 17)? & 7;
            for f in [&KF_MESSAGE_KEY, &KF_MESSAGE_VALUE] { let n = b.be32(p)? as i32; p += 4; if n >= 0 { if codec == 0 || std::ptr::eq(f, &KF_MESSAGE_KEY) { cx.bytes(f, b, p, n as usize)?; } else if d < 3 { if let Some(v) = kinflate(codec, b.bytes(p, n as usize)?) { let q = cx.source_vec("Decompressed Kafka messages", &v); text!(cx, q, 0, q.len(), "Message Set"); cx.open(); records_at(cx, q, d + 1)?; cx.close(); } } p += n as usize; } else { cx.add(f, b, p - 4, 0, Value::Y(&[])); } } cx.close();
        } else {
            text!(cx, b, o, e - o, "Record Batch"); cx.open(); cx.be_i(&KF_OFFSET, b, o, 8)?; cx.be_i(&KF_MESSAGE_SIZE, b, o + 8, 4)?; cx.be_i(&KF_LEADER_EPOCH, b, o + 12, 4)?; cx.be_i(&KF_MESSAGE_MAGIC, b, o + 16, 1)?; cx.be(&KF_BATCH_CRC, b, o + 17, 4)?; cx.bits(&KF_BATCH_CODEC, b, o + 21, 2, 7)?; cx.bits(&KF_BATCH_TIMESTAMP_TYPE, b, o + 21, 2, 8)?; cx.bits(&KF_BATCH_TRANSACTIONAL, b, o + 21, 2, 16)?; cx.bits(&KF_BATCH_CONTROL_BATCH, b, o + 21, 2, 32)?; cx.be(&KF_BATCH_LAST_OFFSET_DELTA, b, o + 23, 4)?;
            let t0 = b.be64(o + 27)? as i64; let base = b.be64(o)? as i64; for (f, p) in [(&KF_BATCH_FIRST_TIMESTAMP, o + 27), (&KF_BATCH_LAST_TIMESTAMP, o + 35)] { cx.add(f, b, p, 8, Value::T((b.be64(p)? as i64).saturating_mul(1_000_000))); }
            cx.be_i(&KF_PRODUCER_ID, b, o + 43, 8)?; cx.be_i(&KF_PRODUCER_EPOCH, b, o + 51, 2)?; cx.be_i(&KF_BATCH_BASE_SEQUENCE, b, o + 53, 4)?; let cnt = cx.be(&KF_BATCH_SIZE, b, o + 57, 4)?; let codec = b.u8(o + 22)? & 7;
            let q = if codec == 0 { Some(b.sub(o + 61, e.saturating_sub(o + 61))) } else { kinflate(codec, &b.d[(o + 61).min(e)..e]).map(|v| cx.source_vec("Decompressed Kafka records", &v)) };
            if let Some(q) = q { let mut p = 0; for _ in 0..cnt { if p >= q.len() { break; } p = record(cx, q, p, t0, base)?; } } cx.close();
        }
        o = e;
    }
    Ok(())
}

/// One record of a version 2 batch.
fn record<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, t0: i64, base: i64) -> R<usize> {
    let (n, p) = uvar(b, o)?; let end = p.checked_add(zz(n).max(0) as usize).filter(|e| *e <= b.len()).ok_or(Short)?; text!(cx, b, o, end - o, "Record"); cx.open(); cx.be(&KF_RECORD_ATTRIBUTES, b, p, 1)?;
    let (t, q) = uvar(b, p + 1)?; cx.add(&KF_MESSAGE_TIMESTAMP, b, p + 1, q - p - 1, Value::T(t0.saturating_add(zz(t)).saturating_mul(1_000_000))); let (d, mut p) = uvar(b, q)?; cx.add(&KF_OFFSET, b, q, p - q, Value::I(base.wrapping_add(zz(d))));
    let blob = |cx: &mut Cx<'a>, f: F, o: usize| -> R<usize> { let (n, p) = uvar(b, o)?; let n = zz(n); if n < 0 { cx.add(f, b, o, 0, if f.ty == Ty::Str { Value::S("") } else { Value::Y(&[]) }); return Ok(p); } if f.ty == Ty::Str { cx.str(f, b, p, n as usize)?; } else { cx.bytes(f, b, p, n as usize)?; } Ok(p + n as usize) };
    p = blob(cx, &KF_MESSAGE_KEY, p)?; p = blob(cx, &KF_MESSAGE_VALUE, p)?; let (h, mut p) = uvar(b, p)?; for _ in 0..zz(h) { if p >= end { break; } text!(cx, b, p, 0, "Header"); cx.open(); p = blob(cx, &KF_HEADER_KEY, p)?; p = blob(cx, &KF_HEADER_VALUE, p)?; cx.close(); } cx.close(); Ok(end)
}

// ---- NATS ----
const NATS: [&str; 13] = ["INFO", "CONNECT", "PUB", "HPUB", "SUB", "UNSUB", "MSG", "HMSG", "PING", "PONG", "+OK", "-ERR", ""];
fn nats_cmd(d: &[u8]) -> Option<&'static str> { let w = d.split(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')).next()?; NATS.iter().find(|k| !k.is_empty() && k.as_bytes().eq_ignore_ascii_case(w)).copied() }
fn nats_one(d: &[u8]) -> Option<usize> {
    let Some((l, n)) = line(d) else { return if d.len() > 1 << 20 { Some(0) } else { None } }; let Some(c) = nats_cmd(l) else { return Some(0) };
    Some(if matches!(c, "PUB" | "HPUB" | "MSG" | "HMSG") { let s = l.rsplit(|c| *c == b' ' || *c == b'\t').next().and_then(|s| std::str::from_utf8(s).ok()?.parse::<usize>().ok()); match s { Some(s) if s < 64 << 20 => n + s + 2, _ => 0 } } else { n })
}
fn nats<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() {
        let Some((l, h)) = line(&b.d[o..]) else { return Err(Short) }; let n = nats_one(&b.d[o..]).unwrap_or(0).max(h).min(b.len() - o); cx.layer(&NA, b.sub(o, n), n); let c = nats_cmd(l).unwrap_or(""); if o > 0 { info_add!(cx, ", "); } info_add!(cx, "{}", String::from_utf8_lossy(&l[..l.len().min(160)]));
        cx.str(&NA_COMMAND, b, o, c.len())?; let mut w = vec![]; let mut i = c.len(); while i < l.len() { if l[i] == b' ' || l[i] == b'\t' { i += 1; continue; } let e = l[i..].iter().position(|c| *c == b' ' || *c == b'\t').map_or(l.len(), |k| i + k); w.push((o + i, e - i)); i = e; }
        let k = w.len(); let fs: &[(usize, F)] = match (c, k) {
            ("PUB" | "HPUB", _) => &[(0, &NA_SUBJECT)], ("SUB", 2) => &[(0, &NA_SUBJECT), (1, &NA_SID)], ("SUB", 3) => &[(0, &NA_SUBJECT), (1, &NA_QUEUE), (2, &NA_SID)], ("UNSUB", 1) => &[(0, &NA_SID)], ("UNSUB", 2) => &[(0, &NA_SID), (1, &NA_MAX)], ("MSG" | "HMSG", _) if k > 1 => &[(0, &NA_SUBJECT), (1, &NA_SID)], _ => &[] };
        for (i, f) in fs { if let Some((o, n)) = w.get(*i) { cx.str(f, b, *o, *n)?; } }
        let num = |(o, n): (usize, usize)| std::str::from_utf8(&b.d[o..o + n]).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let hd = c.starts_with('H'); let base = if c.ends_with("PUB") { 1 } else { 2 }; let tail = if hd { 2 } else { 1 };
        if matches!(c, "PUB" | "HPUB" | "MSG" | "HMSG") {
            if k == base + tail + 1 { cx.str(&NA_REPLY, b, w[base].0, w[base].1)?; } let mut p = o + h; let end = (o + n).saturating_sub(2).max(p);
            if hd && k >= 2 { let hs = num(w[k - 2]); cx.add(&NA_HSIZE, b, w[k - 2].0, w[k - 2].1, Value::U(hs)); let he = (p + hs as usize).min(end); while p < he { let Some((l, n)) = line(&b.d[p..he]) else { break }; if !l.is_empty() { cx.str(&NA_HEADER, b, p, l.len())?; } p += n; } p = he; }
            if let Some(x) = w.last() { cx.add(&NA_SIZE, b, x.0, x.1, Value::U(num(*x))); } if end > p { cx.bytes(&NA_PAYLOAD, b, p, end - p)?; }
        } else if matches!(c, "INFO" | "CONNECT" | "-ERR") { if let Some((s, _)) = w.first() { cx.str(if c == "-ERR" { &NA_ERROR } else { &NA_JSON }, b, *s, o + l.len() - s)?; if c != "-ERR" { cx.call_named("json", b.sub(*s, o + l.len() - s)); } } }
        o += n;
    }
    Ok(())
}

// ---- STOMP ----
const STOMP: [&str; 15] = ["CONNECT", "STOMP", "CONNECTED", "SEND", "SUBSCRIBE", "UNSUBSCRIBE", "ACK", "NACK", "BEGIN", "COMMIT", "ABORT", "DISCONNECT", "MESSAGE", "RECEIPT", "ERROR"];
fn is_stomp(d: &[u8]) -> bool { let d = &d[d.iter().take_while(|c| matches!(c, b'\r' | b'\n')).count()..]; let Some((c, n)) = line(d) else { return false }; let Some((h, _)) = line(&d[n..]) else { return false }; STOMP.iter().any(|k| k.as_bytes() == c) && (h.is_empty() || h.contains(&b':')) }
fn stomp_one(d: &[u8]) -> Option<usize> {
    let z = d.iter().take_while(|c| matches!(c, b'\r' | b'\n')).count(); if z > 0 { return Some(z); } let (c, mut o) = line(d)?; if !STOMP.iter().any(|k| k.as_bytes() == c) { return Some(0); } let mut len = None;
    loop { let (l, n) = line(&d[o..])?; o += n; if l.is_empty() { break; } if let Some(v) = l.strip_prefix(b"content-length:") { if len.is_none() { len = std::str::from_utf8(v).ok()?.trim().parse::<usize>().ok().filter(|n| *n < 64 << 20); } } }
    match len { Some(n) => Some(o + n + 1), None => memchr::memchr(0, &d[o..]).map(|i| o + i + 1) }
}
fn stomp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() {
        let n = stomp_one(&b.d[o..]).filter(|n| *n > 0).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, n); cx.layer(&SP, p, n); if o > 0 { info_add!(cx, ", "); } o += n; let Some((c, mut q)) = line(p.d) else { return Err(Short) }; if c.is_empty() { info_add!(cx, "Heartbeat"); continue; }
        let c = cx.str(&SP_COMMAND, p, 0, c.len())?; info_add!(cx, "{c}");
        while let Some((l, n)) = line(&p.d[q..]) { if l.is_empty() { q += n; break; } cx.str(&SP_HEADER, p, q, l.len())?; if let Some(i) = memchr::memchr(b':', l) { cx.open(); let k = cx.str(&SP_NAME, p, q, i)?; let v = cx.str(&SP_VALUE, p, q + i + 1, l.len() - i - 1)?; if matches!(k, "destination" | "message" | "receipt-id") { info_add!(cx, " {k}={v}"); } cx.close(); } q += n; }
        let e = p.len().saturating_sub(1).max(q); if e > q { cx.str(&SP_BODY, p, q, e - q)?; }
    }
    Ok(())
}

// ---- ZooKeeper ----
#[derive(Default)]
struct Zk { asker: Option<u8>, up: [bool; 2], seq: u64, ids: hashbrown::HashMap<u32, (u64, i64)>, pend: Pending }
impl Decoder for Zk {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 4 { return Frame::Need(4); } if d[..4].iter().all(u8::is_ascii_lowercase) { return Frame::Pdu(4); }
        let n = be32(d, 0).unwrap_or(0) as usize; if !(4..=16 << 20).contains(&n) { return if self.asker.is_none() && d.is_ascii() { Frame::Pdu(d.len()) } else { Frame::Reject }; } if d.len() < n + 4 { return Frame::Need(n + 4); }
        let a = *self.asker.get_or_insert(cx.dir); let i = cx.dir as usize & 1; let id = be32(d, 4).unwrap_or(0);
        let op = if !self.up[i] && id == 0 && n > 28 { -10 } else if a == cx.dir { be32(d, 8).unwrap_or(0) as i32 as i64 } else { 0 }; self.up[i] = true;
        if a == cx.dir { self.seq += 1; self.ids.insert(id, (self.seq, op)); self.pend.put(self.seq, cx.pkt, cx.ts, ()); cx.meta.kv.push((&ZK_X, Val::U(self.seq))); cx.meta.kv.push((&ZK_XREQ, Val::U(1))); cx.meta.kv.push((&ZK_XOP, Val::D(op))); }
        else if id != u32::MAX { if let Some((s, op)) = self.ids.remove(&id) { cx.meta.kv.push((&ZK_X, Val::U(s))); self.pend.take(s, cx.ts, &mut cx.meta, &ZK_RESPONSE_TO, &ZK_TIME); cx.meta.kv.push((&ZK_XOP, Val::D(op))); } }
        Frame::Pdu(n + 4)
    }
}
fn zstr<'a>(cx: &mut Cx<'a>, f: F, b: Buf<'a>, o: usize) -> R<usize> { let n = (b.be32(o)? as i32).max(0) as usize; if f.ty == Ty::Str { let s = cx.str(f, b, o + 4, n)?; if std::ptr::eq(f, &ZK_PATH) { info_add!(cx, " {s}"); } } else if n > 0 { cx.bytes(f, b, o + 4, n)?; } Ok(o + 4 + n) }
fn zookeeper<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ZK, b, b.len()); if b.d[..b.len().min(4)].iter().all(|c| c.is_ascii_graphic() || *c == b' ') { let s = cx.str(&ZK_CMD, b, 0, b.len())?; info!(cx, "{}", s.lines().next().unwrap_or("")); return Ok(()); }
    let kv = Kv::of(cx); let rq = kv.u(&ZK_XREQ).is_some(); let op = kv.get(&ZK_XOP).and_then(|v| if let Val::D(d) = v { Some(*d) } else { None }); cx.be(&ZK_LEN, b, 0, 4)?;
    let nm = op.and_then(|o| ZK_OP.lookup(o as u64)).unwrap_or("Unknown"); info!(cx, "{}{}", nm, if rq { " Request" } else { " Response" });
    if op == Some(-10) { cx.be_i(&ZK_PROTO, b, 4, 4)?; let mut o = 8; if rq { cx.be_i(&ZK_ZXID, b, 8, 8)?; o = 16; } cx.be_i(&ZK_TIMEOUT, b, o, 4)?; cx.be(&ZK_SESSION, b, o + 4, 8)?; o = zstr(cx, &ZK_PASSWORD, b, o + 12)?; if o < b.len() { cx.be(&ZK_READONLY, b, o, 1)?; } }
    else {
        let x = cx.be_i(&ZK_XID, b, 4, 4)?;
        if rq {
            let op = cx.be_i(&ZK_OP, b, 8, 4)?; let o = 12;
            match op { 1 | 15 | 19 | 21 | 5 => { let o = zstr(cx, &ZK_PATH, b, o)?; let o = zstr(cx, &ZK_DATA, b, o)?; if op == 5 { cx.be_i(&ZK_VERSION, b, o, 4)?; } } 2 | 13 | 20 => { let o = zstr(cx, &ZK_PATH, b, o)?; cx.be_i(&ZK_VERSION, b, o, 4)?; } 3 | 4 | 8 | 12 => { let o = zstr(cx, &ZK_PATH, b, o)?; cx.be(&ZK_WATCH, b, o, 1)?; } 6 | 7 | 9 | 104 | 103 => { zstr(cx, &ZK_PATH, b, o)?; } _ => {} }
        } else {
            cx.be_i(&ZK_ZXID, b, 8, 8)?; let e = cx.be_i(&ZK_ERR, b, 16, 4)?; let o = 20; if x == -1 { info!(cx, "Watch Event"); cx.be_i(&ZK_ETYPE, b, o, 4)?; cx.be_i(&ZK_ESTATE, b, o + 4, 4)?; zstr(cx, &ZK_PATH, b, o + 8)?; }
            else if e != 0 { info_add!(cx, " {}", ZK_ERR.lookup(e as u64).unwrap_or("Error")); }
            else { match op { Some(1 | 15 | 9) => { zstr(cx, &ZK_PATH, b, o)?; } Some(4) => { zstr(cx, &ZK_DATA, b, o)?; } Some(8 | 12) => { let n = b.be32(o)?; let mut o = o + 4; for _ in 0..n { o = zstr(cx, &ZK_CHILD, b, o)?; } } _ => {} } }
        }
    }
    if rq { if let Some(id) = kv.u(&ZK_X) { response_in(cx, &ZK_X, id, &ZK_RESPONSE_TO, &ZK_RESPONSE_IN); } } else { kv.show(cx, &ZK_RESPONSE_TO); kv.show(cx, &ZK_TIME); } Ok(())
}

// ---- ZMTP ----
#[derive(Default)]
struct Zmtp { up: [bool; 2] }
impl Decoder for Zmtp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let i = cx.dir as usize & 1; if !self.up[i] { if d[0] != 0xff { return Frame::Reject; } if d.len() < 64 { return Frame::Need(64); } self.up[i] = true; return Frame::Pdu(64); }
        if d[0] & 0xf8 != 0 { return Frame::Reject; } let h = if d[0] & 2 != 0 { 9 } else { 2 }; fixed(d, h, |d| if h == 9 { be32(d, 1).filter(|x| *x == 0).and(be32(d, 5)).map(|n| n as usize + 9) } else { Some(d[1] as usize + 2) })
    }
}
fn zmtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = cx.layer(&ZM, b, b.len()); let f = b.u8(0)?;
    if f == 0xff {
        cx.be(&ZM_FLAGS, b, 0, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Flags: Greeting (0xff)"); } label!(cx, l, "ZeroMQ Message Transport Protocol (Greeting)"); cx.bytes(&ZM_SIGNATURE, b, 0, 10)?; let (a, i) = (b.u8(10)?, b.u8(11)?); text!(cx, b, 10, 2, "Version ({a}.{i})"); cx.open(); cx.be(&ZM_VERSION_MAJOR, b, 10, 1)?; cx.be(&ZM_VERSION_MINOR, b, 11, 1)?; cx.close();
        let (m, _) = cx.cstr(&ZM_MECHANISM, b.sub(0, 32), 12)?; let s = b.u8(32)? != 0; cx.be(&ZM_AS_SERVER, b, 32, 1)?; cx.bytes(&ZM_FILLER, b, 33, 31)?; info!(cx, "Greeting (version={a}.{i} mechanism={m} {})", if s { "Server" } else { "Client" }); return Ok(());
    }
    let kind = if f & 4 != 0 { "Command" } else if f & 1 != 0 { "Data(+)" } else { "Data" }; label!(cx, l, "ZeroMQ Message Transport Protocol ({kind})"); cx.be(&ZM_FLAGS, b, 0, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Flags: {kind} (0x{f:02x})"); }
    cx.open(); cx.bits(&ZM_FLAGS_RESERVED, b, 0, 1, 0xf8)?; cx.bits(&ZM_FLAGS_COMMAND, b, 0, 1, 4)?; cx.bits(&ZM_FLAGS_LONG, b, 0, 1, 2)?; cx.bits(&ZM_FLAGS_MORE, b, 0, 1, 1)?; cx.close();
    let h = if f & 2 != 0 { 9 } else { 2 }; let n = cx.be(&ZM_LENGTH, b, 1, h - 1)? as usize; let p = b.sub(h, n);
    if f & 4 != 0 {
        let k = p.u8(0)? as usize; let c = cx.str(&ZM_COMMAND_NAME, p, 1, k)?; info!(cx, "Command ({c})  "); let mut o = 1 + k;
        match c {
            "READY" | "INITIATE" => while o < n { let k = p.u8(o)? as usize; let a = cx.str(&ZM_METADATA_KEY, p, o + 1, k)?; o += 1 + k; let k = p.be32(o)? as usize; if k > 0 { let v = cx.str(&ZM_METADATA_VALUE, p, o + 4, k)?; info_add!(cx, "{a}={v} "); } else { info_add!(cx, "{a} "); } o += 4 + k; },
            "ERROR" => { let k = p.u8(o)? as usize; cx.str(&ZM_REASON, p, o + 1, k)?; } "PING" => { cx.be(&ZM_PING_TTL, p, o, 2)?; if n > o + 2 { cx.str(&ZM_PING_CONTEXT, p, o + 2, n - o - 2)?; } }
            "HELLO" if n > o => { let k = p.u8(o)? as usize; cx.str(&ZM_USERNAME, p, o + 1, k)?; o += 1 + k; let k = p.u8(o)? as usize; cx.str(&ZM_PASSWORD, p, o + 1, k)?; } _ => {}
        }
    } else if n == 0 { info!(cx, "{kind} "); } else { info!(cx, "{kind} ({n} bytes) "); if p.d.iter().all(|c| matches!(c, 0x20..=0x7e | 9 | 10 | 13)) { cx.str(&ZM_DATA_TEXT, p, 0, n)?; } else { cx.bytes(&ZM_DATA, p, 0, n)?; } }
    Ok(())
}

// ---- OpenWire ----
fn ow_one(d: &[u8]) -> Option<usize> { be32(d, 0).map(|n| if (1..64 << 20).contains(&n) { n as usize + 4 } else { 0 }) }
fn openwire<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() { let n = ow_one(&b.d[o..]).filter(|n| *n > 0).unwrap_or(b.len() - o); if o > 0 { info_add!(cx, " | "); } ow_cmd(cx, b.sub(o, n))?; o += n; } Ok(())
}
fn ow_cmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = cx.layer(&OW, b, b.len()); let c = b.u8(4)?; let nm = OW_COMMAND.lookup(c as u64).unwrap_or("Unknown"); info_add!(cx, "{nm}"); label!(cx, l, "OpenWire ({nm})"); cx.be(&OW_LENGTH, b, 0, 4)?; cx.be(&OW_COMMAND, b, 4, 1)?;
    if c == 1 { cx.str(&OW_WIREFORMATINFO_MAGIC, b, 5, 8)?; cx.be(&OW_WIREFORMATINFO_VERSION, b, 13, 4)?; if b.len() > 21 { cx.be(&OW_WIREFORMATINFO_DATA, b, 17, 1)?; cx.be(&OW_WIREFORMATINFO_LENGTH, b, 18, 4)?; let n = b.be32(22)?; text!(cx, b, 22, b.len() - 22, "Object: Map (Size : {n})"); } return Ok(()); }
    if b.len() < 10 { return Ok(()); } cx.be(&OW_COMMAND_ID, b, 5, 4)?; cx.be(&OW_COMMAND_RESPONSE_REQUIRED, b, 9, 1)?; if (30..=34).contains(&c) && b.len() >= 14 { cx.be_i(&OW_RESPONSE_CORRELATIONID, b, 10, 4)?; } else if b.len() > 10 { cx.data(b.at(10)); } Ok(())
}

// ---- Thrift ----
/// Strict binary (0x8001) or compact (0x82) message start: header size known, method name printable.
fn th_head(d: &[u8]) -> Option<(bool, u8, usize, usize)> {
    if d.len() < 4 { return None; }
    let (cp, t, o, n) = if d[0] == 0x80 && d[1] == 1 && d[2] == 0 { (false, d[3], 8, be32(d, 4)? as usize) } else if d[0] == 0x82 && d[1] & 0x1f == 1 { let mut o = 2; while *d.get(o)? & 0x80 != 0 { o += 1; if o > 7 { return None; } } let (n, o) = uvar(Buf::new(d), o + 1).ok()?; (true, d[1] >> 5, o, n as usize) } else { return None };
    if !(1..=4).contains(&t) || n > 256 || !d.get(o..o.checked_add(n)?)?.iter().all(|c| c.is_ascii_graphic()) { return None; } Some((cp, t, o, n))
}
fn is_thrift(d: &[u8]) -> bool { th_head(d).is_some() || d.len() > 8 && be32(d, 0).is_some_and(|n| (8..1 << 24).contains(&n)) && th_head(&d[4..]).is_some() }
fn thrift_one(d: &[u8]) -> Option<usize> {
    if d.len() < 8 { return None; } if d[0] < 0x80 { let n = be32(d, 0)? as usize; return Some(if n < 4 || n > 1 << 24 { 0 } else { n + 4 }); }
    let Some((cp, _, o, n)) = th_head(d) else { return Some(0) }; let b = Buf::new(d); let mut p = o + n; if !cp { p += 4; } th_skip(b, p, 12, cp, 0).ok()
}
/// Offset after a value of type `t`.
fn th_skip(b: Buf, o: usize, t: u8, cp: bool, d: usize) -> R<usize> {
    if d > 60 { return Err(Short); }
    let e = if cp { match t { 1 | 2 | 3 => o + 1, 4 | 5 | 6 => uvar(b, o)?.1, 7 => o + 8, 13 => o + 16, 8 => { let (n, o) = uvar(b, o)?; o + n as usize } 12 => { let mut o = o; loop { let h = b.u8(o)?; o += 1; if h & 15 == 0 { break o; } if h >> 4 == 0 { o = uvar(b, o)?.1; } if h & 15 > 2 { o = th_skip(b, o, h & 15, cp, d + 1)?; } } } 9 | 10 => { let h = b.u8(o)?; let (n, mut o) = if h >> 4 == 15 { uvar(b, o + 1)? } else { ((h >> 4) as u64, o + 1) }; for _ in 0..n { o = th_skip(b, o, h & 15, cp, d + 1)?; } o } 11 => { let (n, mut o) = uvar(b, o)?; if n > 0 { let h = b.u8(o)?; o += 1; for _ in 0..n { o = th_skip(b, o, h >> 4, cp, d + 1)?; o = th_skip(b, o, h & 15, cp, d + 1)?; } } o } _ => return Err(Short) } }
    else { match t { 2 | 3 => o + 1, 6 => o + 2, 8 => o + 4, 4 | 10 => o + 8, 16 => o + 16, 11 => o + 4 + b.be32(o)? as usize, 12 => { let mut o = o; loop { let t = b.u8(o)?; if t == 0 { break o + 1; } o = th_skip(b, o + 3, t, cp, d + 1)?; } } 13 => { let (k, v, n) = (b.u8(o)?, b.u8(o + 1)?, b.be32(o + 2)?); let mut o = o + 6; for _ in 0..n { o = th_skip(b, o, k, cp, d + 1)?; o = th_skip(b, o, v, cp, d + 1)?; } o } 14 | 15 => { let (k, n) = (b.u8(o)?, b.be32(o + 1)?); let mut o = o + 5; for _ in 0..n { o = th_skip(b, o, k, cp, d + 1)?; } o } _ => return Err(Short) } };
    if e > b.len() { Err(Short) } else { Ok(e) }
}
fn thrift<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() { let n = thrift_one(&b.d[o..]).filter(|n| *n > 0).unwrap_or(b.len() - o).min(b.len() - o); if o > 0 { info_add!(cx, ", "); } thrift_msg(cx, b.sub(o, n))?; o += n; } Ok(())
}
fn thrift_msg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TH, b, b.len()); let mut h = 0; if b.u8(0)? < 0x80 { cx.be_i(&TH_FRAME_LEN, b, 0, 4)?; h = 4; }
    let Some((cp, t, o, n)) = th_head(&b.d[h.min(b.len())..]) else { return Err(Short) }; let (o, mn) = (o + h, n); let m = String::from_utf8_lossy(b.bytes(o, n)?).into_owned(); let ty = TH_MTYPE.lookup(t as u64).unwrap_or("Unknown"); info_add!(cx, "{ty} {m}");
    let (seq, body) = if cp { (uvar(b, h + 2)?.0 as u32 as i32, o + n) } else { (b.be32(o + n)? as i32, o + n + 4) }; text!(cx, b, h, body - h, "{ty} [version: 1, seqid: {seq}, method: {m}]"); cx.open(); cx.be(&TH_PROTOCOL_ID, b, h, 1)?;
    let n = cx.add(&TH_VERSION, b, h + 1, 1, Value::U(1)); cx.hide(n); let n = cx.add(&TH_MTYPE, b, h + if cp { 1 } else { 3 }, 1, Value::U(t as u64)); cx.hide(n);
    if cp { let e = uvar(b, h + 2)?.1; cx.add(&TH_SEQ_ID, b, h + 2, e - h - 2, Value::I(seq as i64)); cx.add(&TH_STR_LEN, b, e, o - e, Value::I(mn as i64)); cx.str(&TH_METHOD, b, o, mn)?; } else { cx.be_i(&TH_STR_LEN, b, o - 4, 4)?; cx.str(&TH_METHOD, b, o, mn)?; cx.be_i(&TH_SEQ_ID, b, o + mn, 4)?; } cx.close();
    if t == 3 {
        cx.add(&TH_EXCEPTION, b, body, b.len() - body, Value::None); cx.open(); let r = th_struct(cx, b, body, cp, 0, true); cx.close(); return r.map(|_| ());
    }
    text!(cx, b, body, b.len() - body, "Data"); cx.open(); th_struct(cx, b, body, cp, 0, false)?; cx.close(); Ok(())
}
fn th_struct<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, cp: bool, d: usize, exc: bool) -> R<usize> {
    let mut i = 0; let mut id = 0i16;
    loop {
        let h = b.u8(o)?; let t = if cp { h & 15 } else { h }; if t == 0 { if cp { cx.bits(&TH_CTYPE, b, o, 1, 15)?; } else { cx.be(&TH_TYPE, b, o, 1)?; } return Ok(o + 1); } i += 1;
        let e = if !cp { id = b.be16(o + 1)? as i16; o + 3 } else if h >> 4 == 0 { let (z, e) = uvar(b, o + 1)?; id = zz(z) as i16; e } else { id = id.wrapping_add((h >> 4) as i16); o + 1 };
        let bl = if cp { t == 8 } else { t == 11 }; let (n, ve) = if !bl { (0, e) } else if cp { let (n, p) = uvar(b, e)?; (n as usize, p) } else { (b.be32(e)? as usize, e + 4) };
        text!(cx, b, o, ve - o, "Field Header #{i}"); cx.open(); if cp { cx.bits(&TH_FID_DELTA, b, o, 1, 0xf0)?; cx.bits(&TH_CTYPE, b, o, 1, 15)?; if h >> 4 == 0 { cx.add(&TH_FID, b, o + 1, e - o - 1, Value::I(id as i64)); } else { cx.gen(&TH_FID, Value::I(id as i64)); } } else { cx.be(&TH_TYPE, b, o, 1)?; cx.be_i(&TH_FID, b, o + 1, 2)?; }
        if bl { cx.add(&TH_STR_LEN, b, e, ve - e, Value::I(n as i64)); } cx.close();
        if cp && t < 3 { cx.add(&TH_BOOL, b, o, 1, Value::B(t == 1)); o = e; continue; }
        o = if exc && bl && id == 1 { cx.str(&TH_EXCEPTION_MESSAGE, b, ve, n)?; ve + n } else if exc && id == 2 && t == if cp { 5 } else { 8 } { let p = if cp { uvar(b, e)?.1 } else { e + 4 }; let v = if cp { zz(uvar(b, e)?.0) } else { b.be32(e)? as i32 as i64 }; cx.add(&TH_EXCEPTION_TYPE, b, e, p - e, Value::I(v)); p } else if bl { blob(cx, b, ve, n)?; ve + n } else { th_val(cx, b, e, t, cp, d + 1)? };
    }
}
fn zz(z: u64) -> i64 { (z >> 1) as i64 ^ -((z & 1) as i64) }
fn blob<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize) -> R { let d = b.bytes(o, n)?; if std::str::from_utf8(d).is_ok_and(|s| !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))) { cx.str(&TH_STRING, b, o, n)?; } else { cx.bytes(&TH_BINARY, b, o, n)?; } Ok(()) }
fn th_val<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, t: u8, cp: bool, d: usize) -> R<usize> {
    if d > 60 { return Err(Short); } let ct: F = if cp { &TH_CTYPE } else { &TH_TYPE };
    // Compact type codes, mapped to the binary protocol's.
    let k = if cp { *[0u8, 2, 2, 3, 6, 8, 10, 4, 11, 15, 14, 13, 12, 16].get(t as usize).ok_or(Short)? } else { t };
    Ok(match k {
        2 => { let v = b.u8(o)?; cx.add(&TH_BOOL, b, o, 1, Value::B(if cp { v == 1 } else { v != 0 })); o + 1 } 3 => { cx.be_i(&TH_I8, b, o, 1)?; o + 1 }
        6 | 8 | 10 if cp => { let (z, e) = uvar(b, o)?; cx.add(match k { 6 => &TH_I16, 8 => &TH_I32, _ => &TH_I64 }, b, o, e - o, Value::I(zz(z))); e }
        6 => { cx.be_i(&TH_I16, b, o, 2)?; o + 2 } 8 => { cx.be_i(&TH_I32, b, o, 4)?; o + 4 } 10 => { cx.be_i(&TH_I64, b, o, 8)?; o + 8 }
        4 => { let v: [u8; 8] = b.arr(o)?; cx.add(&TH_DOUBLE, b, o, 8, Value::F(if cp { f64::from_le_bytes(v) } else { f64::from_be_bytes(v) })); o + 8 } 16 => { guid(cx, &TH_UUID, b, o, false)?; o + 16 }
        11 => { let (n, e) = if cp { let (n, e) = uvar(b, o)?; (n as usize, e) } else { (b.be32(o)? as usize, o + 4) }; cx.add(&TH_STR_LEN, b, o, e - o, Value::I(n as i64)); blob(cx, b, e, n)?; e + n }
        12 => { let e = th_skip(b, o, t, cp, d)?; cx.add(&TH_STRUCT, b, o, e - o, Value::None); cx.open(); th_struct(cx, b, o, cp, d + 1, false)?; cx.close(); e }
        14 | 15 => {
            let end = th_skip(b, o, t, cp, d)?; cx.add(if k == 14 { &TH_SET } else { &TH_LIST }, b, o, end - o, Value::None); cx.open(); let h = b.u8(o)?; let et = if cp { h & 15 } else { h }; let nf: F = if k == 14 { &TH_NUM_SET_ITEM } else { &TH_NUM_LIST_ITEM };
            let (n, mut p) = if !cp { cx.be(ct, b, o, 1)?; let n = cx.be_i(nf, b, o + 1, 4)?; (n.max(0) as u64, o + 5) } else if h >> 4 == 15 { cx.bits(&TH_NUM_ITEM, b, o, 1, 0xf0)?; cx.bits(ct, b, o, 1, 15)?; let (n, e) = uvar(b, o + 1)?; cx.add(nf, b, o + 1, e - o - 1, Value::I(n as i64)); (n, e) } else { cx.bits(if k == 14 { &TH_NUM_SET_POS } else { &TH_NUM_LIST_POS }, b, o, 1, 0xf0)?; cx.bits(ct, b, o, 1, 15)?; ((h >> 4) as u64, o + 1) };
            for _ in 0..n { p = th_val(cx, b, p, et, cp, d + 1)?; } cx.close(); end
        }
        13 => {
            let end = th_skip(b, o, t, cp, d)?; cx.add(&TH_MAP, b, o, end - o, Value::None); cx.open(); let (kt, vt, n, mut p);
            if cp { let (c, e) = uvar(b, o)?; cx.add(&TH_NUM_MAP_ITEM, b, o, e - o, Value::I(c as i64)); n = c; p = e; if c == 0 { cx.close(); return Ok(end); } let h = b.u8(p)?; cx.bits(&TH_CTYPE, b, p, 1, 0xf0)?; cx.bits(&TH_CTYPE, b, p, 1, 15)?; kt = h >> 4; vt = h & 15; p += 1; } else { kt = cx.be(&TH_KTYPE, b, o, 1)? as u8; vt = cx.be(&TH_VTYPE, b, o + 1, 1)? as u8; n = cx.be_i(&TH_NUM_MAP_ITEM, b, o + 2, 4)?.max(0) as u64; p = o + 6; }
            for _ in 0..n { p = th_val(cx, b, p, kt, cp, d + 1)?; p = th_val(cx, b, p, vt, cp, d + 1)?; } cx.close(); end
        }
        _ => return Err(Short),
    })
}

// ---- Beanstalk ----
fn beanstalk_one(d: &[u8]) -> Option<usize> {
    let Some((l, n)) = line(d) else { return if d.len() > 512 { Some(0) } else { None } }; let w = l.split(|c| *c == b' ').next()?; let last = || l.rsplit(|c| *c == b' ').next().and_then(|s| std::str::from_utf8(s).ok()?.parse::<usize>().ok()).filter(|n| *n < 64 << 20);
    Some(if matches!(w, b"put" | b"RESERVED" | b"FOUND" | b"OK") { last().map_or(0, |s| n + s + 2) } else { n })
}
fn beanstalk<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() { let (l, h) = line(&b.d[o..]).ok_or(Short)?; let n = beanstalk_one(&b.d[o..]).unwrap_or(h).max(h).min(b.len() - o); cx.layer(&BS, b.sub(o, n), n); if o > 0 { info_add!(cx, ", "); } info_add!(cx, "{}", String::from_utf8_lossy(l)); let mut p = 0; for w in l.split(|c| *c == b' ') { cx.str(if p == 0 { &BS_COMMAND } else { &BS_ARG }, b, o + p, w.len())?; p += w.len() + 1; } if n > h + 2 { cx.bytes(&BS_BODY, b, o + h, n - h - 2)?; } o += n; } Ok(())
}

// ---- Protocol Buffers without a schema ----
/// True if `d` parses completely as a message.
fn pb_ok(b: Buf, d: usize) -> bool {
    let mut o = 0; if b.len() == 0 || d > 20 { return false; }
    while o < b.len() { let Ok((t, p)) = uvar(b, o) else { return false }; if t >> 3 == 0 || t >> 3 > 1 << 29 { return false; } o = match t & 7 { 0 => match uvar(b, p) { Ok((_, p)) => p, _ => return false }, 1 => p + 8, 5 => p + 4, 2 => match uvar(b, p) { Ok((n, p)) if n <= (b.len() - p) as u64 => p + n as usize, _ => return false }, _ => return false }; if o > b.len() { return false; } }
    true
}
fn protobuf<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&PB, b, b.len()); text!(cx, b, 0, b.len(), "Message: <UNKNOWN> Message Type"); cx.open(); pb_msg(cx, b, 0)?; cx.close(); Ok(()) }
fn pb_msg<'a>(cx: &mut Cx<'a>, b: Buf<'a>, d: usize) -> R {
    let mut o = 0;
    while o < b.len() {
        let (t, p) = uvar(b, o)?; let (fno, w) = (t >> 3, t & 7); let (vo, e) = match w { 0 => (p, uvar(b, p)?.1), 1 => (p, p + 8), 5 => (p, p + 4), 2 => { let (n, q) = uvar(b, p)?; (q, q.checked_add(n as usize).ok_or(Short)?) } _ => return Err(Short) }; let v = b.bytes(vo, e - vo)?; let txt = w == 2 && !v.is_empty() && std::str::from_utf8(v).is_ok_and(|s| !s.chars().any(char::is_control));
        text!(cx, b, o, e - o, "Field({fno}):"); cx.open(); cx.add(&PB_FIELD_NUMBER, b, o, p - o, Value::U(fno)); cx.bits(&PB_FIELD_WIRETYPE, b, o, 1, 7)?; if w == 2 { cx.add(&PB_FIELD_VALUE_LENGTH, b, p, vo - p, Value::U(v.len() as u64)); } cx.bytes(&PB_FIELD_VALUE, b, vo, v.len())?;
        match w { 0 => { cx.add(&PB_FIELD_VALUE_UINT64, b, vo, e - vo, Value::U(uvar(b, p)?.0)); } 1 => { cx.add(&PB_FIELD_VALUE_DOUBLE, b, vo, 8, Value::F(f64::from_le_bytes(b.arr(vo)?))); } 5 => { cx.add(&PB_FIELD_VALUE_FLOAT, b, vo, 4, Value::F(f32::from_le_bytes(b.arr(vo)?) as f64)); } _ => { if txt { cx.str(&PB_FIELD_VALUE_STRING, b, vo, v.len())?; } if d < 20 && pb_ok(b.sub(vo, v.len()), d) { pb_msg(cx, b.sub(vo, v.len()), d + 1)?; } } }
        cx.close(); o = e;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn framing() {
        assert_eq!(amqp_one(&[8, 0, 0, 0, 0, 0, 0, 0xce]), Some(8)); assert_eq!(amqp_one(&[8, 0, 0, 0, 0, 0, 0, 0]), Some(0)); assert_eq!(amqp_one(&[0, 0, 0, 8, 2, 0, 0, 0]), Some(8));
        assert_eq!(nats_one(b"PUB a 5\r\nhello\r\n"), Some(16)); assert_eq!(nats_one(b"PUB a"), None); assert_eq!(nats_one(b"GET / HTTP/1.1\r\n"), Some(0));
        assert_eq!(stomp_one(b"SEND\ndestination:/q\n\nhi\0"), Some(24)); assert_eq!(beanstalk_one(b"put 1 0 5 2\r\nhi\r\n"), Some(17));
    }
    #[test] fn thrift_sizes() { let m = b"\x80\x01\x00\x01\0\0\0\x04ping\0\0\0\x01\0"; assert!(is_thrift(m)); assert_eq!(thrift_one(m), Some(17)); assert!(!is_thrift(b"\x80\x01\x00\x07\0\0\0\x04ping")); }
    #[test] fn protobuf_shape() { assert!(pb_ok(Buf::new(&[8, 0x96, 1]), 0)); assert!(!pb_ok(Buf::new(&[0x0f]), 0)); }
}
