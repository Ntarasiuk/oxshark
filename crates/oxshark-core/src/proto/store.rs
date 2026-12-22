//! Cassandra's CQL native protocol, the Elasticsearch transport and Couchbase's key-value protocol.
use super::common::*;
use super::nosql::snappy;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    CB = proto("couchbase", "Couchbase Protocol", "Couchbase");
    CB_CAS = hex("couchbase.cas", "CAS", 16);
    CB_DATATYPE = hex("couchbase.datatype", "Data Type", 2);
    CB_DATATYPE_JSON = boolean("couchbase.datatype.json", "JSON");
    CB_DATATYPE_SNAPPY = boolean("couchbase.datatype.snappy", "Snappy");
    CB_DATATYPE_XATTR = boolean("couchbase.datatype.xattr", "XATTR");
    CB_EXTRAS = none("couchbase.extras", "Extras");
    CB_EXTRAS_BY_SEQNO = uint("couchbase.extras.by_seqno", "by_seqno");
    CB_EXTRAS_BYTES_TO_ACK = uint("couchbase.extras.bytes_to_ack", "bytes_to_ack");
    CB_EXTRAS_DELTA = uint("couchbase.extras.delta", "Amount to Add");
    CB_EXTRAS_EXPIRATION = uint("couchbase.extras.expiration", "Expiration");
    CB_EXTRAS_FLAGS = hex("couchbase.extras.flags", "Flags", 8);
    CB_EXTRAS_INITIAL = uint("couchbase.extras.initial", "Initial Value");
    CB_EXTRAS_LENGTH = uint("couchbase.extras.length", "Extras Length");
    CB_EXTRAS_LOCK_TIME = uint("couchbase.extras.lock_time", "lock_time");
    CB_EXTRAS_MUTATION_SEQNO = uint("couchbase.extras.mutation_seqno", "Mutation Sequence Number");
    CB_EXTRAS_NMETA = uint("couchbase.extras.nmeta", "nmeta");
    CB_EXTRAS_NRU = hex("couchbase.extras.nru", "nru", 2);
    CB_EXTRAS_RESPONSE = uint("couchbase.extras.response", "Response");
    CB_EXTRAS_REV_SEQNO = uint("couchbase.extras.rev_seqno", "rev_seqno");
    CB_EXTRAS_UNKNOWN = bytes("couchbase.extras.unknown", "Unknown");
    CB_EXTRAS_VBUCKET_UUID = hex("couchbase.extras.vbucket_uuid", "VBucket UUID", 16);
    CB_FLEX_EXTRAS = uint("couchbase.flex_extras", "Flexible Framing Extras Length");
    CB_HELLO_FEATURES = none("couchbase.hello.features", "Hello Features");
    CB_HELLO_FEATURES_FEATURE = hex("couchbase.hello.features.feature", "Feature", 4).vals(&[(1,"Datatype"),(2,"TLS"),(3,"TCP Nodelay"),(4,"Mutation Seqno"),(5,"TCP Delay"),(6,"XATTR"),(7,"Error Map"),(8,"Select Bucket"),(10,"Snappy"),(11,"JSON"),(12,"Duplex"),(13,"Clustermap Change Notification"),(14,"Unordered Execution"),(15,"Tracing"),(16,"AltRequestSupport"),(17,"SyncReplication"),(18,"Collections")]);
    CB_KEY = string("couchbase.key", "Key");
    CB_KEY_COLLECTION_ID = hex("couchbase.key.collection_id", "Collection ID", 8);
    CB_KEY_LENGTH = uint("couchbase.key.length", "Key Length");
    CB_KEY_LOGICAL_KEY = string("couchbase.key.logical_key", "Collection Logical Key");
    CB_MAGIC = hex("couchbase.magic", "Magic", 2).vals(&[(0x80,"Request"),(0x81,"Response"),(0x82,"Server Request"),(0x83,"Server Response"),(0x08,"Request with flexible framing extras"),(0x18,"Response with flexible framing extras")]);
    CB_OPAQUE = hex("couchbase.opaque", "Opaque", 8);
    CB_OPCODE = hex("couchbase.opcode", "Opcode", 2).vals(&[(0,"Get"),(1,"Set"),(2,"Add"),(3,"Replace"),(4,"Delete"),(5,"Increment"),(6,"Decrement"),(7,"Quit"),(8,"Flush"),(9,"Get Quietly"),(10,"NOOP"),(11,"Version"),(12,"Get Key"),(13,"Get Key Quietly"),(14,"Append"),(15,"Prepend"),(16,"Statistics"),(0x11,"Set Quietly"),(0x12,"Add Quietly"),(0x13,"Replace Quietly"),(0x14,"Delete Quietly"),(0x15,"Increment Quietly"),(0x16,"Decrement Quietly"),(0x17,"Quit Quietly"),(0x18,"Flush Quietly"),(0x19,"Append Quietly"),(0x1a,"Prepend Quietly"),(0x1b,"Verbosity"),(0x1c,"Touch"),(0x1d,"Get and Touch"),(0x1f,"Hello"),(0x20,"List SASL Mechanisms"),(0x21,"SASL Authenticate"),(0x22,"SASL Step"),(0x24,"IOCTL Set"),(0x27,"Audit Put"),(0x29,"Shutdown"),(0x40,"TAP Connect"),(0x41,"TAP Mutation"),(0x82,"Set Parameter"),(0xaf,"Ifconfig"),(0xda,"RangeScan Create"),(0xdb,"RangeScan Continue"),(0xdc,"RangeScan Cancel"),(0xe0,"Prepare Snapshot"),(0xe1,"Release Snapshot"),(0xe2,"Download Snapshot"),(0xe3,"Get File Fragment"),(0x3d,"Set VBucket"),(0x3e,"Get VBucket"),(0x3f,"Delete VBucket"),(0x48,"Get All VBucket Seqnos"),(0x49,"GetEx"),(0x50,"DCP Open Connection"),(0x51,"DCP Add Stream"),(0x52,"DCP Close Stream"),(0x53,"DCP Stream Request"),(0x54,"DCP Get Failover Log"),(0x55,"DCP Stream End"),(0x56,"DCP Snapshot Marker"),(0x57,"DCP (Key) Mutation"),(0x58,"DCP (Key) Deletion"),(0x59,"DCP (Key) Expiration"),(0x5a,"DCP Flush"),(0x5b,"DCP Set VBucket State"),(0x5c,"DCP NOOP"),(0x5d,"DCP Buffer Acknowledgement"),(0x5e,"DCP Control"),(0x5f,"DCP System Event"),(0x60,"DCP Prepare"),(0x61,"DCP Seqno Acknowledgement"),(0x62,"DCP Commit"),(0x63,"DCP Abort"),(0x64,"DCP Seqno Advanced"),(0x65,"DCP Out of Sequence Order Snapshot"),(0x83,"Get Replica"),(0x85,"Create Bucket"),(0x86,"Delete Bucket"),(0x87,"List Buckets"),(0x89,"Select Bucket"),(0x91,"Observe Sequence Number"),(0x92,"Observe"),(0x94,"Get Locked"),(0x95,"Unlock Key"),(0xa0,"Get Meta"),(0xa2,"Set with Meta"),(0xa8,"Delete with Meta"),(0xb5,"Get Cluster Config"),(0xb6,"Get Random Key"),(0xba,"Get Collection's Manifest"),(0xbb,"Get Collection ID"),(0xbc,"Get Scope ID"),(0xc5,"Subdoc Get"),(0xc6,"Subdoc Exists"),(0xc7,"Subdoc Dictionary Add"),(0xc8,"Subdoc Dictionary Upsert"),(0xc9,"Subdoc Delete"),(0xca,"Subdoc Replace"),(0xcb,"Subdoc Array Push Last"),(0xcc,"Subdoc Array Push First"),(0xcd,"Subdoc Array Insert"),(0xce,"Subdoc Array Add Unique"),(0xcf,"Subdoc Counter"),(0xd0,"Subdoc Multipath Lookup"),(0xd1,"Subdoc Multipath Mutation"),(0xfe,"Get Error Map")]);
    CB_STATUS = hex("couchbase.status", "Status", 4).vals(&[(0,"Success"),(1,"Key not found"),(2,"Key exists"),(3,"Too big"),(4,"Invalid"),(5,"Not stored"),(6,"Bad value to incr/decr"),(7,"Not my vBucket"),(8,"Not connected to any bucket"),(9,"Locked"),(0x20,"Authentication error"),(0x21,"Authentication continue"),(0x24,"Access error"),(0x81,"Unknown command"),(0x82,"Out of memory"),(0x83,"Not supported"),(0x84,"Internal error"),(0x85,"Too busy"),(0x86,"Temporary failure"),(0x88,"Unknown collection"),(0xc0,"Subdoc: Path not does not exist"),(0xc1,"Subdoc: Path mismatch"),(0xcc,"Subdoc: One or more paths in a multi-path command failed")]);
    CB_TOTAL_BODYLENGTH = uint("couchbase.total_bodylength", "Total Body Length");
    CB_VALUE = string("couchbase.value", "Value");
    CB_VALUE_LENGTH = uint("couchbase.value.length", "Value Length");
    CB_VBUCKET = uint("couchbase.vbucket", "VBucket").disp(Disp::DecHex(4));
    CQ = proto("cql", "Cassandra CQL Protocol", "CQL");
    CQ_ASCII = string("cql.ascii", "Ascii");
    CQ_AUTH_TOKEN = bytes("cql.auth_token", "Auth Token");
    CQ_BATCH_FLAGS = hex("cql.batch.flags", "Flags", 2);
    CQ_BATCH_FLAGS_DEFAULT_TIMESTAMP = boolean("cql.batch.flags.default_timestamp", "Default Timestamp");
    CQ_BATCH_FLAGS_SERIAL_CONSISTENCY = boolean("cql.batch.flags.serial_consistency", "Serial Consistency");
    CQ_BATCH_FLAGS_WITH_NAME_FOR_VALUES = boolean("cql.batch.flags.with_name_for_values", "With Name For Value");
    CQ_BATCH_QUERY_SIZE = uint("cql.batch_query_size", "Batch Query Size");
    CQ_BATCH_QUERY_TYPE = uint("cql.batch_query_type", "Batch query type").vals(&[(0,"QUERY"),(1,"PREPARED")]);
    CQ_BATCH_TYPE = uint("cql.batch_type", "Batch type").vals(&[(0,"LOGGED"),(1,"UNLOGGED"),(2,"COUNTER")]);
    CQ_BIGINT = int("cql.bigint", "Bigint");
    CQ_BOOLEAN = boolean("cql.boolean", "Boolean");
    CQ_BYTES = bytes("cql.bytes", "Bytes");
    CQ_BYTES_LENGTH_INT = int("cql.bytes_length.int", "Bytes length");
    CQ_BYTES_LENGTH_SHORT = uint("cql.bytes_length.short", "Bytes length");
    CQ_BYTESMAP_KEY = string("cql.bytesmap.key", "Key");
    CQ_CONSISTENCY = hex("cql.consistency", "Consistency", 4).vals(&[(0,"ANY"),(1,"ONE"),(2,"TWO"),(3,"THREE"),(4,"QUORUM"),(5,"ALL"),(6,"LOCAL_QUORUM"),(7,"EACH_QUORUM"),(8,"SERIAL"),(9,"LOCAL_SERIAL"),(10,"LOCAL_ONE")]);
    CQ_DATA_TYPE = uint("cql.data_type", "CQL Data Type").vals(&[(0,"CUSTOM"),(1,"ASCII"),(2,"BIGINT"),(3,"BLOB"),(4,"BOOLEAN"),(5,"COUNTER"),(6,"DECIMAL"),(7,"DOUBLE"),(8,"FLOAT"),(9,"INT"),(11,"TIMESTAMP"),(12,"UUID"),(13,"VARCHAR"),(14,"VARINT"),(15,"TIMEUUID"),(16,"INET"),(17,"DATE"),(18,"TIME"),(19,"SMALLINT"),(20,"TINYINT"),(32,"LIST"),(33,"MAP"),(34,"SET"),(48,"UDT"),(49,"TUPLE")]);
    CQ_DIRECTION = hex("cql.direction", "Direction", 2);
    CQ_DOUBLE = float("cql.double", "Double float");
    CQ_ERROR_CODE = hex("cql.error_code", "Error Code", 8).vals(&[(0,"Server error"),(0xa,"Protocol error"),(0x100,"Authentication error"),(0x1000,"Unavailable exception"),(0x1001,"Overloaded"),(0x1002,"Is_bootstrapping"),(0x1003,"Truncate_error"),(0x1100,"Write_timeout"),(0x1200,"Read_timeout"),(0x1300,"Read_failure"),(0x1400,"Function_failure"),(0x1500,"Write_failure"),(0x2000,"Syntax_error"),(0x2100,"Unauthorized"),(0x2200,"Invalid"),(0x2300,"Config_error"),(0x2400,"Already_exists"),(0x2500,"Unprepared")]);
    CQ_EVENT_TYPE = string("cql.event_type", "Event Type");
    CQ_FLAGS = hex("cql.flags", "Flags", 2);
    CQ_FLAGS_BETA = hex("cql.flags.beta", "Beta", 2);
    CQ_FLAGS_COMPRESSION = boolean("cql.flags.compression", "Compression");
    CQ_FLAGS_CUSTOM_PAYLOAD = boolean("cql.flags.custom_payload", "Custom Payload");
    CQ_FLAGS_RESERVED = hex("cql.flags.reserved", "Reserved", 2);
    CQ_FLAGS_TRACING = boolean("cql.flags.tracing", "Tracing");
    CQ_FLAGS_WARNING = boolean("cql.flags.warning", "Warning");
    CQ_FLOAT = float("cql.float", "Float");
    CQ_INT = int("cql.int", "Int");
    CQ_IPV4 = ipv4("cql.ipv4", "IPV4");
    CQ_IPV6 = ipv6("cql.ipv6", "IPV6");
    CQ_MESSAGE_LENGTH = uint("cql.message_length", "Message Length");
    CQ_NULL_VALUE = none("cql.null_value", "NULL value");
    CQ_OPCODE = uint("cql.opcode", "Opcode").vals(&[(0,"ERROR"),(1,"STARTUP"),(2,"READY"),(3,"AUTHENTICATE"),(5,"OPTIONS"),(6,"SUPPORTED"),(7,"QUERY"),(8,"RESULT"),(9,"PREPARE"),(10,"EXECUTE"),(11,"REGISTER"),(12,"EVENT"),(13,"BATCH"),(14,"AUTH_CHALLENGE"),(15,"AUTH_RESPONSE"),(16,"AUTH_SUCCESS")]);
    CQ_PAGE_SIZE = int("cql.page_size", "Page size");
    CQ_PAGING_STATE = bytes("cql.paging_state", "Paging State");
    CQ_PORT = uint("cql.port", "Port");
    CQ_PROTOCOL_VERSION = uint("cql.protocol_version", "Protocol version");
    CQ_QUERY_FLAGS = hex("cql.query.flags", "Flags", 2);
    CQ_QUERY_FLAGS_DEFAULT_TIMESTAMP = boolean("cql.query.flags.default_timestamp", "Default Timestamp");
    CQ_QUERY_FLAGS_PAGE_SIZE = boolean("cql.query.flags.page_size", "Page Size");
    CQ_QUERY_FLAGS_PAGING_STATE = boolean("cql.query.flags.paging_state", "Paging State");
    CQ_QUERY_FLAGS_SERIAL_CONSISTENCY = boolean("cql.query.flags.serial_consistency", "Serial Consistency");
    CQ_QUERY_FLAGS_SKIP_METADATA = boolean("cql.query.flags.skip_metadata", "Skip Metadata");
    CQ_QUERY_FLAGS_VALUE_NAMES = boolean("cql.query.flags.value_names", "Names for Values");
    CQ_QUERY_FLAGS_VALUES = boolean("cql.query.flags.values", "Values");
    CQ_QUERY_FLAGS_RESERVED = hex("cql.query_flags.reserved", "Reserved", 2);
    CQ_QUERY_ID = bytes("cql.query_id", "Query ID");
    CQ_RAW_COMPRESSED_BYTES = bytes("cql.raw_compressed_bytes", "Raw compressed bytes");
    CQ_RESPONSE_IN = framenum("cql.response_in", "Response in");
    CQ_RESPONSE_TIME = duration("cql.response_time", "Response time");
    CQ_RESPONSE_TO = framenum("cql.response_to", "Request in");
    CQ_RESULT_KIND = int("cql.result.kind", "Result Kind").vals(&[(1,"VOID"),(2,"Rows"),(3,"Set Keyspace"),(4,"Prepared"),(5,"Schema Change")]);
    CQ_RESULT_PREPARED_FLAGS = uint("cql.result.prepared.flags", "Prepared Result Flags");
    CQ_RESULT_PREPARED_PK_COUNT = int("cql.result.prepared.pk_count", "PK Count");
    CQ_RESULT_ROWS_COLUMN_COUNT = int("cql.result.rows.column_count", "Column Count");
    CQ_RESULT_ROWS_COLUMN_NAME = string("cql.result.rows.column_name", "Column Name");
    CQ_RESULT_ROWS_FLAGS = uint("cql.result.rows.flags", "Rows Result Flags");
    CQ_RESULT_ROWS_FLAGS_GLOBAL_TABLES = boolean("cql.result.rows.flags.global_tables", "Global tables spec.");
    CQ_RESULT_ROWS_FLAGS_HAS_MORE_PAGES = boolean("cql.result.rows.flags.has_more_pages", "Has More Pages");
    CQ_RESULT_ROWS_FLAGS_NO_METADATA = boolean("cql.result.rows.flags.no_metadata", "No Metadata");
    CQ_RESULT_ROWS_KEYSPACE_NAME = string("cql.result.rows.keyspace_name", "Global Spec Keyspace Name");
    CQ_RESULT_ROWS_LIST_SIZE = int("cql.result.rows.list_size", "List Size");
    CQ_RESULT_ROWS_MAP_SIZE = int("cql.result.rows.map_size", "No. of key/value pairs in map");
    CQ_RESULT_ROWS_ROW_COUNT = int("cql.result.rows.row_count", "CQL Result Rows Count");
    CQ_RESULT_ROWS_SET_SIZE = int("cql.result.rows.set_size", "Set Size");
    CQ_RESULT_ROWS_TABLE_NAME = string("cql.result.rows.table_name", "Global Spec Table Name");
    CQ_RESULT_ROWS_TUPLE_SIZE = uint("cql.result.rows.tuple_size", "Tuple Size");
    CQ_RESULT_ROWS_UDT_FIELD_NAME = string("cql.result.rows.udt_field_name", "User Defined Type field Name");
    CQ_RESULT_ROWS_UDT_NAME = string("cql.result.rows.udt_name", "User Defined Type Name");
    CQ_RESULT_ROWS_UDT_SIZE = uint("cql.result.rows.udt_size", "User Defined Type Size");
    CQ_RESULT_TIMESTAMP = int("cql.result.timestamp", "Timestamp (Epoch Time)");
    CQ_SCALE = int("cql.scale", "Scale");
    CQ_SCHEMA_CHANGE_KEYSPACE = string("cql.schema_change_keyspace", "Schema change event keyspace name");
    CQ_SCHEMA_CHANGE_OBJECT_NAME = string("cql.schema_change_object_name", "Schema change event object name");
    CQ_SCHEMA_CHANGE_TARGET = string("cql.schema_change_target", "Schema change target");
    CQ_SCHEMA_CHANGE_TYPE = string("cql.schema_change_type", "Schema change type");
    CQ_STREAM = int("cql.stream", "Stream Identifier");
    CQ_STRING = string("cql.string", "String");
    CQ_STRING_LENGTH = uint("cql.string_length", "String Length");
    CQ_STRING_LIST_SIZE = uint("cql.string_list_size", "String List Size");
    CQ_STRING_MAP_SIZE = uint("cql.string_map_size", "String Map Size");
    CQ_TIMESTAMP = time("cql.timestamp", "Timestamp");
    CQ_TIMEUUID = string("cql.timeuuid", "Time Uuid");
    CQ_TRACING_UUID = string("cql.tracing_uuid", "Tracing UUID");
    CQ_UUID = string("cql.uuid", "UUID");
    CQ_V5_CRC32 = hex("cql.v5_crc32", "CRC32", 8);
    CQ_V5_HEADER = none("cql.v5_header", "CQLv5 Header");
    CQ_V5_IS_SELF_CONTAINED = boolean("cql.v5_is_self_contained", "Self-Contained Flag");
    CQ_V5_MESSAGE_LENGTH_COMPRESSED = uint("cql.v5_message_length.compressed", "Compressed Message Length");
    CQ_V5_MESSAGE_LENGTH_UNCOMPRESSED = uint("cql.v5_message_length.uncompressed", "Uncompressed Message Length");
    CQ_VALUE_COUNT = uint("cql.value_count", "Value count");
    CQ_VARCHAR = string("cql.varchar", "Varchar");
    CQ_VARINT = uint("cql.varint", "Varint");
    CQ_VERSION = hex("cql.version", "Version", 2);
    ES = proto("elasticsearch", "Elasticsearch", "Elasticsearch");
    ES_ACTION = string("elasticsearch.action", "Action");
    ES_ADDRESS_FORMAT = uint("elasticsearch.address.format", "Format").vals(&[(0,"Numeric"),(1,"String")]);
    ES_ADDRESS_IPV4 = ipv4("elasticsearch.address.ipv4", "IP");
    ES_ADDRESS_IPV6 = ipv6("elasticsearch.address.ipv6", "IP");
    ES_ADDRESS_IPV6_SCOPE_ID = uint("elasticsearch.address.ipv6.scope_id", "IP");
    ES_ADDRESS_LENGTH = uint("elasticsearch.address.length", "Length");
    ES_ADDRESS_NAME = string("elasticsearch.address.name", "Name");
    ES_ADDRESS_PORT = uint("elasticsearch.address.port", "Port");
    ES_ADDRESS_TYPE = uint("elasticsearch.address.type", "Type").vals(&[(0,"Dummy"),(1,"Inet Socket"),(2,"Local")]);
    ES_ATTRIBUTES_LENGTH = uint("elasticsearch.attributes.length", "Attributes length");
    ES_CLUSTER_NAME = string("elasticsearch.cluster_name", "Cluster name");
    ES_DATA = none("elasticsearch.data", "Data");
    ES_DATA_COMPRESSED = none("elasticsearch.data_compressed", "Compressed data");
    ES_FEATURE = string("elasticsearch.feature", "Feature");
    ES_HEADER_KEY = string("elasticsearch.header.key", "Key");
    ES_HEADER_MESSAGE_LENGTH = uint("elasticsearch.header.message_length", "Message length");
    ES_HEADER_REQUEST = none("elasticsearch.header.request", "Request header");
    ES_HEADER_REQUEST_ID = uint("elasticsearch.header.request_id", "Request ID");
    ES_HEADER_RESPONSE = none("elasticsearch.header.response", "Response header");
    ES_HEADER_SIZE = uint("elasticsearch.header.size", "Header size");
    ES_HEADER_STATUS_FLAGS = hex("elasticsearch.header.status_flags", "Status flags", 2);
    ES_HEADER_STATUS_FLAGS_COMPRESSION = boolean("elasticsearch.header.status_flags.compression", "Compression");
    ES_HEADER_STATUS_FLAGS_ERROR = boolean("elasticsearch.header.status_flags.error", "Error");
    ES_HEADER_STATUS_FLAGS_MESSAGE_TYPE = uint("elasticsearch.header.status_flags.message_type", "Message type").vals(&[(0,"Request"),(1,"Response")]);
    ES_HEADER_TOKEN = string("elasticsearch.header.token", "Token");
    ES_HEADER_VALUE = string("elasticsearch.header.value", "Value");
    ES_HOST_ADDRESS = string("elasticsearch.host_address", "Host address");
    ES_HOST_NAME = string("elasticsearch.host_name", "Hostname");
    ES_INTERNAL_HEADER = hex("elasticsearch.internal_header", "Internal header", 8);
    ES_NODE_ID = string("elasticsearch.node_id", "Node ID");
    ES_NODE_NAME = string("elasticsearch.node_name", "Node name");
    ES_PING_REQUEST_ID = uint("elasticsearch.ping_request_id", "Ping ID");
    ES_VERSION = uint("elasticsearch.version", "Version");
}
static CQ_ID: Field = uint("cql.x.id", "");
static CQ_ALG: Field = uint("cql.x.compression", "");
static CQ_V5: Field = uint("cql.x.segment", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&CQ, cql).on(&[On(Tcp, 9042)]).heur(|d| (1..=6).contains(&(d[0] & 0x7f)) || d.len() > 5).decoder(|| Box::new(Cql::default())),
    Dissector::new(&CQ, cql).on(&[HeurTcp]).heur(|d| is_cql(d) && matches!(d[0], 3..=5) && d.len() == 9 + be32(d, 5).unwrap_or(0) as usize && (d[4] == 1 || d[4] == 5 && d[1] == 0 && d.len() == 9)).decoder(|| Box::new(Cql::default())),
    Dissector::new(&ES, es_tcp).on(&[On(Tcp, 9300), HeurTcp]).heur(|d| d.len() >= 6 && d.starts_with(b"ES") && be32(d, 2).is_some_and(|n| n == u32::MAX || n < 1 << 28)).frame(es_frame),
    Dissector::new(&ES, es_ping).on(&[On(Udp, 54328)]).heur(|d| d.starts_with(&[1, 9, 8, 4])),
    Dissector::new(&CB, couchbase).on(&[On(Tcp, 11210)]).heur(|d| matches!(d[0], 0x80..=0x83 | 8 | 0x18)).frame(|d| fixed(d, 24, |d| be32(d, 8).filter(|n| *n < 1 << 28).map(|n| n as usize + 24))),
] };

// ---- CQL ----
/// Protocol 1-5 envelope with a known opcode and a sane length (or, on the port, a v5 segment).
fn is_cql(d: &[u8]) -> bool {
    let v = d[0] & 0x7f; if d.len() < 9 || !(1..=5).contains(&v) { return false; } let h = if v < 3 { 8 } else { 9 };
    let (op, n) = (d[h - 5], be32(d, h - 4).unwrap_or(u32::MAX) as usize); let resp = matches!(op, 0 | 2 | 3 | 6 | 8 | 12 | 14 | 16);
    op <= 16 && op != 4 && resp == (d[0] & 0x80 != 0) && d[1] < 0x20 && n < 1 << 28 && d.len() <= n + h && (n == 0 || d.len() > h) && (op != 5 || n == 0) && (op != 1 || d[h..].windows(11).any(|w| w == b"CQL_VERSION"))
}
#[derive(Default)]
struct Cql { v5: [bool; 2], alg: u64, seq: u64, ids: hashbrown::HashMap<u16, u64>, pend: Pending }
impl Cql {
    /// Matches one envelope at the start of `d` with its request; returns the envelope's size.
    fn note(&mut self, d: &[u8], cx: &mut FrameCx) -> Option<usize> {
        let v = d.first()? & 0x7f; let h = if v < 3 { 8 } else { 9 }; let op = *d.get(h - 5)? & 0x7f; let n = be32(d, h - 4)? as usize; let id = if v < 3 { d[2] as u16 } else { be16(d, 2)? };
        if op == 1 { let has = |s: &[u8]| d.windows(s.len()).any(|w| w == s); self.alg = if has(b"\0\x0bCOMPRESSION\0\x03lz4") { 1 } else if has(b"\0\x0bCOMPRESSION\0\x06snappy") { 2 } else { 0 }; }
        if v == 5 { if op == 1 { self.v5[cx.dir as usize & 1] = true; } if d[0] & 0x80 != 0 && matches!(op, 2 | 3) { self.v5[cx.dir as usize & 1] = true; } }
        if d[0] & 0x80 == 0 { self.seq += 1; self.ids.insert(id, self.seq); cx.meta.kv.push((&CQ_ID, Val::U(self.seq))); self.pend.put(self.seq, cx.pkt, cx.ts, ()); }
        else if let Some(s) = self.ids.remove(&id) { cx.meta.kv.push((&CQ_ID, Val::U(s))); self.pend.take(s, cx.ts, &mut cx.meta, &CQ_RESPONSE_TO, &CQ_RESPONSE_TIME); }
        Some(n + h)
    }
}
impl Decoder for Cql {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let i = cx.dir as usize & 1;
        if self.v5[i] {
            let lz = self.alg == 1; let h = if lz { 8 } else { 6 }; if d.len() < h { return Frame::Need(h); }
            let w = d[..if lz { 5 } else { 3 }].iter().rev().fold(0u64, |a, c| a << 8 | *c as u64); let n = (w & 0x1ffff) as usize; if w >> if lz { 35 } else { 18 } != 0 { return Frame::Reject; } if d.len() < h + n + 4 { return Frame::Need(h + n + 4); }
            cx.meta.kv.push((&CQ_V5, Val::U(1 + lz as u64))); let un = if lz { (w >> 17 & 0x1ffff) as usize } else { 0 };
            if w >> if lz { 34 } else { 17 } & 1 != 0 { let raw = &d[h..h + n]; let v = if un > 0 { lz4_flex::block::decompress(raw, un).ok() } else { None }; self.note(v.as_deref().unwrap_or(raw), cx); }
            return Frame::Pdu(h + n + 4);
        }
        let h = if d[0] & 0x7f < 3 { 8 } else { 9 }; if d.len() < h { return Frame::Need(h); } let n = be32(d, h - 4).unwrap_or(0) as usize; if n > 1 << 28 || !(1..=6).contains(&(d[0] & 0x7f)) { return Frame::Reject; } if d.len() < h + n { return Frame::Need(h + n); }
        cx.meta.kv.push((&CQ_ALG, Val::U(self.alg))); self.note(d, cx); Frame::Pdu(h + n)
    }
}
fn cql<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&CQ, b, b.len()); info!(cx, "");
    let Some(m) = Kv::of(cx).u(&CQ_V5) else { return cql_env(cx, b).map(|_| ()) };
    let h = if m == 2 { 8 } else { 6 }; cx.add(&CQ_V5_HEADER, b, 0, h, Value::None); cx.open(); let w = b.le(0, h - 3)?; let n = (w & 0x1ffff) as usize; cx.add(&CQ_V5_MESSAGE_LENGTH_COMPRESSED, b, 0, 3, Value::U(n as u64)); let un = if m == 2 { (w >> 17 & 0x1ffff) as usize } else { 0 };
    if m == 2 { cx.add(&CQ_V5_MESSAGE_LENGTH_UNCOMPRESSED, b, 2, 3, Value::U(un as u64)); } let own = w >> if m == 2 { 34 } else { 17 } & 1 != 0; cx.add(&CQ_V5_IS_SELF_CONTAINED, b, h - 4, 1, Value::B(own)); cx.le(&CQ_V5_CRC32, b, h + n, 4)?; cx.close();
    let mut p = b.sub(h, n); if un > 0 { match lz4_flex::block::decompress(p.d, un) { Ok(v) => p = cx.source_vec("Decompressed CQL", &v), Err(_) => { cx.bytes(&CQ_RAW_COMPRESSED_BYTES, p, 0, n)?; return Ok(()); } } }
    if !own { info!(cx, "CQL segment"); cx.data(p); return Ok(()); }
    let mut o = 0; while o < p.len() { if o > 0 { info_add!(cx, ", "); } text!(cx, p, o, p.len() - o, "Cassandra CQL Protocol"); cx.open(); let r = cql_env(cx, p.at(o)); cx.close(); o += r?; }
    Ok(())
}
fn cql_env<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R<usize> {
    let v = b.u8(0)?; let rs = v & 0x80 != 0; let h = if v & 0x7f < 3 { 8 } else { 9 }; let op = b.u8(h - 5)? & 0x7f; let n = b.be32(h - 4)? as usize;
    cx.be(&CQ_VERSION, b, 0, 1)?; cx.open(); cx.bits(&CQ_PROTOCOL_VERSION, b, 0, 1, 0xf)?; cx.bits(&CQ_DIRECTION, b, 0, 1, 0xf0)?; cx.close();
    let f = cx.be(&CQ_FLAGS, b, 1, 1)?; if cx.full() { let k = cx.nodes.len() - 1; for (m, s) in [(1, "Compression"), (2, "Tracing"), (4, "Custom Payload"), (8, "Warning")] { if f & m != 0 { append!(cx, k, ", {s}"); } } }
    let pv = v & 0x7f; cx.open(); cx.bits(&CQ_FLAGS_COMPRESSION, b, 1, 1, 1)?; cx.bits(&CQ_FLAGS_TRACING, b, 1, 1, 2)?; if pv >= 4 { cx.bits(&CQ_FLAGS_CUSTOM_PAYLOAD, b, 1, 1, 4)?; cx.bits(&CQ_FLAGS_WARNING, b, 1, 1, 8)?; } if pv == 5 { cx.bits(&CQ_FLAGS_BETA, b, 1, 1, 16)?; } else { cx.bits(&CQ_FLAGS_RESERVED, b, 1, 1, if pv >= 4 { 0xf0 } else { 0xfc })?; } cx.close();
    cx.be_i(&CQ_STREAM, b, 2, h - 7)?; cx.bits(&CQ_OPCODE, b, h - 5, 1, 0x7f)?; cx.be(&CQ_MESSAGE_LENGTH, b, h - 4, 4)?;
    let kv = Kv::of(cx); if rs { kv.show(cx, &CQ_RESPONSE_TO); kv.show(cx, &CQ_RESPONSE_TIME); } else if let Some(id) = kv.u(&CQ_ID) { response_in(cx, &CQ_ID, id, &CQ_RESPONSE_TO, &CQ_RESPONSE_IN); }
    let nm = CQ_OPCODE.lookup(op as u64); info_add!(cx, "v{} {} Type ", v & 0xf, if rs { "S->C" } else { "C->S" }); match nm { Some(s) => info_add!(cx, "{s}"), None => info_add!(cx, "Unknown (0x{op:02x})") }
    let mut p = b.sub(h, n); let all = h + n; if n == 0 { return Ok(all); }
    if f & 1 != 0 && pv < 5 {
        cx.bytes(&CQ_RAW_COMPRESSED_BYTES, p, 0, n)?; let alg = kv.u(&CQ_ALG).unwrap_or(0); let v = match alg { 2 => snappy(p.d, 64 << 20), _ => be32(p.d, 0).filter(|u| *u < 64 << 20).and_then(|u| lz4_flex::block::decompress(&p.d[4..], u as usize).ok()).or_else(|| snappy(p.d, 64 << 20)) };
        match v { Some(v) => p = cx.source_vec("Decompressed CQL", &v), None => return Ok(all) }
    }
    let mut o = 0; if rs && f & 2 != 0 { guid(cx, &CQ_TRACING_UUID, p, 0, false)?; o = 16; }
    text!(cx, p, o, p.len() - o, "{}{}", if matches!(op, 7) { "" } else { "Message " }, if op == 7 { "Query" } else { nm.unwrap_or("Unknown") }); cx.open(); cql_body(cx, p, o, op, f, pv)?; cx.close(); Ok(all)
}
fn sh<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let n = cx.be(&CQ_STRING_LENGTH, b, o, 2)? as usize; cx.str(f, b, o + 2, n)?; Ok(o + 2 + n) }
fn by<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let n = cx.be_i(&CQ_BYTES_LENGTH_INT, b, o, 4)?; if n > 0 { cx.bytes(f, b, o + 4, n as usize)?; } Ok(o + 4 + n.max(0) as usize) }
fn sb<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let n = cx.be(&CQ_BYTES_LENGTH_SHORT, b, o, 2)? as usize; if f.ty == Ty::Str { cx.str(f, b, o + 2, n)?; } else { cx.bytes(f, b, o + 2, n)?; } Ok(o + 2 + n) }
/// Query parameters shared by QUERY and EXECUTE.
fn params<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, pv: u8) -> R<usize> {
    cx.be(&CQ_CONSISTENCY, b, o, 2)?; o += 2; if pv < 2 || o >= b.len() { return Ok(o); } let w = if pv >= 5 { 4 } else { 1 }; let w = if w == 4 && b.len() - o < 4 { 1 } else { w }; let q = o + w - 1; o += w;
    let f = cx.be(&CQ_QUERY_FLAGS, b, q, 1)?; const N: [&str; 7] = ["Values", "Skip Metadata", "Page Size", "Paging State", "Serial Consistency", "Default Timestamp", "Names for Values"];
    if cx.full() { let k = cx.nodes.len() - 1; for (i, s) in N.iter().enumerate() { if f >> i & 1 != 0 { append!(cx, k, ", {s}"); } } }
    cx.open(); for (i, g) in [&CQ_QUERY_FLAGS_VALUES, &CQ_QUERY_FLAGS_SKIP_METADATA, &CQ_QUERY_FLAGS_PAGE_SIZE, &CQ_QUERY_FLAGS_PAGING_STATE, &CQ_QUERY_FLAGS_SERIAL_CONSISTENCY, &CQ_QUERY_FLAGS_DEFAULT_TIMESTAMP, &CQ_QUERY_FLAGS_VALUE_NAMES].into_iter().enumerate() { cx.bits(g, b, q, 1, 1 << i)?; } cx.bits(&CQ_QUERY_FLAGS_RESERVED, b, q, 1, 0x80)?; cx.close();
    if f & 1 != 0 { let n = cx.be(&CQ_VALUE_COUNT, b, o, 2)?; o += 2; for _ in 0..n { if f & 0x40 != 0 { o = sh(cx, &CQ_STRING, b, o)?; } o = by(cx, &CQ_BYTES, b, o)?; } }
    if f & 4 != 0 { cx.be_i(&CQ_PAGE_SIZE, b, o, 4)?; o += 4; } if f & 8 != 0 { o = by(cx, &CQ_BYTES, b, o)?; } if f & 16 != 0 { cx.be(&CQ_CONSISTENCY, b, o, 2)?; o += 2; }
    if f & 32 != 0 { let t = b.be64(o)? as i64; unix_time(cx, &CQ_TIMESTAMP, b, o, t.div_euclid(1_000_000), t.rem_euclid(1_000_000) * 1000, 8); o += 8; } Ok(o)
}
enum T { P(u16), L(Box<T>), M(Box<(T, T)>), S(Box<T>), U(Vec<T>) }
/// Column type option; collection types nest.
fn ctype<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize) -> R<(T, usize)> {
    let t = cx.be(&CQ_DATA_TYPE, b, o, 2)? as u16; let mut o = o + 2; if d > 20 { return Err(Short); }
    Ok(match t {
        0x20 => { let (t, o) = ctype(cx, b, o, d + 1)?; (T::L(t.into()), o) } 0x22 => { let (t, o) = ctype(cx, b, o, d + 1)?; (T::S(t.into()), o) }
        0x21 => { let (k, o) = ctype(cx, b, o, d + 1)?; let (v, o) = ctype(cx, b, o, d + 1)?; (T::M(Box::new((k, v))), o) }
        0x30 => { o = sh(cx, &CQ_RESULT_ROWS_KEYSPACE_NAME, b, o)?; o = sh(cx, &CQ_RESULT_ROWS_UDT_NAME, b, o)?; let n = cx.be(&CQ_RESULT_ROWS_UDT_SIZE, b, o, 2)?; o += 2; let mut v = vec![]; for _ in 0..n { o = sh(cx, &CQ_RESULT_ROWS_UDT_FIELD_NAME, b, o)?; let (t, p) = ctype(cx, b, o, d + 1)?; v.push(t); o = p; } (T::U(v), o) }
        0x31 => { let n = cx.be(&CQ_RESULT_ROWS_TUPLE_SIZE, b, o, 2)?; o += 2; let mut v = vec![]; for _ in 0..n { let (t, p) = ctype(cx, b, o, d + 1)?; v.push(t); o = p; } (T::U(v), o) }
        0 => { o = sh(cx, &CQ_STRING, b, o)?; (T::P(0), o) } _ => (T::P(t), o),
    })
}
fn cval<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, t: &T) -> R<usize> {
    let n = cx.be_i(&CQ_BYTES_LENGTH_INT, b, o, 4)?; let o = o + 4; if n == -1 { cx.add(&CQ_NULL_VALUE, b, o, 0, Value::None); } if n <= 0 { return Ok(o); } let n = n as usize; let v = b.sub(o, n); b.bytes(o, n)?;
    match t {
        T::P(1) => { cx.str(&CQ_ASCII, v, 0, n)?; } T::P(13 | 10) => { cx.str(&CQ_VARCHAR, v, 0, n)?; } T::P(2 | 5) if n == 8 => { cx.be_i(&CQ_BIGINT, v, 0, 8)?; } T::P(4) => { cx.add(&CQ_BOOLEAN, v, 0, 1, Value::B(v.u8(0)? != 0)); }
        T::P(6) if n > 4 => { cx.be_i(&CQ_SCALE, v, 0, 4)?; if n <= 12 { cx.be(&CQ_VARINT, v, 4, n - 4)?; } } T::P(14) if n <= 8 => { cx.be(&CQ_VARINT, v, 0, n)?; } T::P(7) => { cx.add(&CQ_DOUBLE, v, 0, 8, Value::F(f64::from_be_bytes(v.arr(0)?))); } T::P(8) => { cx.add(&CQ_FLOAT, v, 0, 4, Value::F(f32::from_be_bytes(v.arr(0)?) as f64)); }
        T::P(9) if n == 4 => { cx.be_i(&CQ_INT, v, 0, 4)?; } T::P(19) if n == 2 => { cx.be_i(&CQ_INT, v, 0, 2)?; } T::P(20) if n == 1 => { cx.be_i(&CQ_INT, v, 0, 1)?; } T::P(11) if n == 8 => { cx.be_i(&CQ_RESULT_TIMESTAMP, v, 0, 8)?; } T::P(12) if n == 16 => { guid(cx, &CQ_UUID, v, 0, false)?; } T::P(15) if n == 16 => { guid(cx, &CQ_TIMEUUID, v, 0, false)?; }
        T::P(16) => match n { 4 | 8 => { cx.ip4(&CQ_IPV4, v, 0)?; if n == 8 { cx.be(&CQ_PORT, v, 4, 4)?; } } 16 | 20 => { cx.ip6(&CQ_IPV6, v, 0)?; if n == 20 { cx.be(&CQ_PORT, v, 16, 4)?; } } _ => {} },
        T::P(_) => { cx.bytes(&CQ_BYTES, v, 0, n)?; }
        T::L(t) => { let c = cx.be_i(&CQ_RESULT_ROWS_LIST_SIZE, v, 0, 4)?; let mut p = 4; for _ in 0..c { p = cval(cx, v, p, t)?; } }
        T::S(t) => { text!(cx, v, 0, n, "Set"); cx.open(); let c = cx.be_i(&CQ_RESULT_ROWS_SET_SIZE, v, 0, 4)?; let mut p = 4; for _ in 0..c { p = cval(cx, v, p, t)?; } cx.close(); }
        T::M(kv) => { let c = v.be32(0)?; text!(cx, v, 0, n, "Map with {c} element(s)"); cx.open(); cx.be_i(&CQ_RESULT_ROWS_MAP_SIZE, v, 0, 4)?; let mut p = 4; for _ in 0..c { p = cval(cx, v, p, &kv.0)?; p = cval(cx, v, p, &kv.1)?; } cx.close(); }
        T::U(ts) => { let mut p = 0; for t in ts { if p >= n { break; } p = cval(cx, v, p, t)?; } }
    }
    Ok(o + n)
}
/// Rows metadata; returns the column types, the offset after it and the number of columns.
fn metadata<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, prep: bool, pv: u8) -> R<(Vec<T>, usize, usize)> {
    text!(cx, b, o, 1, "{}", if prep { "Prepared Metadata" } else { "Rows Result Metadata" }); cx.open(); let f = cx.be(if prep { &CQ_RESULT_PREPARED_FLAGS } else { &CQ_RESULT_ROWS_FLAGS }, b, o, 4)?; cx.open(); cx.bits(&CQ_RESULT_ROWS_FLAGS_GLOBAL_TABLES, b, o, 4, 1)?; if !prep { cx.bits(&CQ_RESULT_ROWS_FLAGS_HAS_MORE_PAGES, b, o, 4, 2)?; cx.bits(&CQ_RESULT_ROWS_FLAGS_NO_METADATA, b, o, 4, 4)?; } cx.close(); o += 4;
    let c = cx.be_i(&CQ_RESULT_ROWS_COLUMN_COUNT, b, o, 4)?.max(0) as usize; o += 4; if prep && pv >= 4 { let n = cx.be_i(&CQ_RESULT_PREPARED_PK_COUNT, b, o, 4)?; o += 4; for _ in 0..n { b.be16(o)?; o += 2; } }
    if !prep && f & 2 != 0 { o = by(cx, &CQ_PAGING_STATE, b, o)?; } let mut ts = vec![]; if f & 4 != 0 && !prep { cx.close(); return Ok((ts, o, c)); }
    if f & 1 != 0 { o = sh(cx, &CQ_RESULT_ROWS_KEYSPACE_NAME, b, o)?; o = sh(cx, &CQ_RESULT_ROWS_TABLE_NAME, b, o)?; }
    for i in 0..c { text!(cx, b, o, 1, "Column # {} specification", i + 1); cx.open(); if f & 1 == 0 { o = sh(cx, &CQ_RESULT_ROWS_KEYSPACE_NAME, b, o)?; o = sh(cx, &CQ_RESULT_ROWS_TABLE_NAME, b, o)?; } o = sh(cx, &CQ_RESULT_ROWS_COLUMN_NAME, b, o)?; let (t, p) = ctype(cx, b, o, 0)?; o = p; ts.push(t); cx.close(); }
    cx.close(); Ok((ts, o, c))
}
fn schema<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let o = sb(cx, &CQ_SCHEMA_CHANGE_TYPE, b, o)?; let tn = b.be16(o)? as usize; let t = b.bytes(o + 2, tn)?; let o = sb(cx, &CQ_SCHEMA_CHANGE_TARGET, b, o)?; let mut o = sb(cx, &CQ_SCHEMA_CHANGE_KEYSPACE, b, o)?;
    if t != b"KEYSPACE" { o = sb(cx, &CQ_SCHEMA_CHANGE_OBJECT_NAME, b, o)?; } if matches!(t, b"FUNCTION" | b"AGGREGATE") { let n = cx.be(&CQ_STRING_LIST_SIZE, b, o, 2)?; o += 2; for _ in 0..n { o = sh(cx, &CQ_STRING, b, o)?; } } Ok(())
}
fn cql_body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, op: u8, f: u64, pv: u8) -> R {
    if f & 8 != 0 && pv >= 4 { let n = cx.be(&CQ_STRING_LIST_SIZE, b, o, 2)?; o += 2; for _ in 0..n { o = sh(cx, &CQ_STRING, b, o)?; } }
    if f & 4 != 0 && pv >= 4 { text!(cx, b, o, 2, "Custom Payload"); cx.open(); let n = cx.be(&CQ_VALUE_COUNT, b, o, 2)?; o += 2; for _ in 0..n { o = sh(cx, &CQ_BYTESMAP_KEY, b, o)?; o = by(cx, &CQ_BYTES, b, o)?; } cx.close(); }
    match op {
        0 => { let c = cx.be(&CQ_ERROR_CODE, b, o, 4)?; info_add!(cx, ": {} (0x{c:x})", CQ_ERROR_CODE.lookup(c).unwrap_or("Unknown")); sh(cx, &CQ_STRING, b, o + 4)?; }
        1 => { let n = cx.be(&CQ_STRING_MAP_SIZE, b, o, 2)?; o += 2; for _ in 0..n * 2 { o = sh(cx, &CQ_STRING, b, o)?; } }
        3 => { sh(cx, &CQ_STRING, b, o)?; }
        6 => { let n = cx.be(&CQ_VALUE_COUNT, b, o, 2)?; o += 2; for _ in 0..n { o = sh(cx, &CQ_STRING, b, o)?; let m = cx.be(&CQ_STRING_LIST_SIZE, b, o, 2)?; o += 2; for _ in 0..m { o = sh(cx, &CQ_STRING, b, o)?; } } }
        7 | 9 => { let n = cx.be(&CQ_STRING_LENGTH, b, o, 4)? as usize; let s = cx.str(&CQ_STRING, b, o + 4, n)?; if op == 7 { info_add!(cx, ": {s}"); params(cx, b, o + 4 + n, pv)?; } }
        10 => { o = sb(cx, &CQ_QUERY_ID, b, o)?; if pv >= 5 && b.len() - o > 18 { o = sb(cx, &CQ_QUERY_ID, b, o)?; } params(cx, b, o, pv)?; }
        11 => { let n = cx.be(&CQ_STRING_LIST_SIZE, b, o, 2)?; o += 2; for _ in 0..n { o = sh(cx, &CQ_STRING, b, o)?; } }
        12 => { let n = b.be16(o)? as usize; let t = b.bytes(o + 2, n)?; o = sh(cx, &CQ_EVENT_TYPE, b, o)?; if t == b"SCHEMA_CHANGE" { schema(cx, b, o)?; } else { o = sh(cx, &CQ_STRING, b, o)?; let n = b.u8(o)?; if n == 16 { cx.ip6(&CQ_IPV6, b, o + 1)?; } else { cx.ip4(&CQ_IPV4, b, o + 1)?; } cx.be(&CQ_PORT, b, o + 1 + n as usize, 4)?; } }
        13 => {
            cx.be(&CQ_BATCH_TYPE, b, o, 1)?; let n = cx.be(&CQ_BATCH_QUERY_SIZE, b, o + 1, 2)?; o += 3;
            for _ in 0..n { let k = cx.be(&CQ_BATCH_QUERY_TYPE, b, o, 1)?; o += 1; match k { 0 => { let m = cx.be(&CQ_STRING_LENGTH, b, o, 4)? as usize; cx.str(&CQ_STRING, b, o + 4, m)?; o += 4 + m; } 1 => o = sb(cx, &CQ_QUERY_ID, b, o)?, _ => {} } let v = cx.be(&CQ_VALUE_COUNT, b, o, 2)?; o += 2; for _ in 0..v { o = by(cx, &CQ_BYTES, b, o)?; } }
            cx.be(&CQ_CONSISTENCY, b, o, 2)?; o += 2; if o < b.len() { let q = if pv >= 5 && b.len() - o >= 4 { o + 3 } else { o }; cx.be(&CQ_BATCH_FLAGS, b, q, 1)?; cx.open(); cx.bits(&CQ_BATCH_FLAGS_SERIAL_CONSISTENCY, b, q, 1, 16)?; cx.bits(&CQ_BATCH_FLAGS_DEFAULT_TIMESTAMP, b, q, 1, 32)?; cx.bits(&CQ_BATCH_FLAGS_WITH_NAME_FOR_VALUES, b, q, 1, 64)?; cx.close(); }
        }
        14..=16 => { by(cx, &CQ_AUTH_TOKEN, b, o)?; }
        8 => {
            let k = cx.be(&CQ_RESULT_KIND, b, o, 4)?; o += 4; let s = CQ_RESULT_KIND.lookup(k).unwrap_or("Unknown kind"); info_add!(cx, ": {s}");
            match k {
                3 => { sh(cx, &CQ_STRING, b, o)?; } 5 => schema(cx, b, o)?,
                4 => { o = sb(cx, &CQ_QUERY_ID, b, o)?; if pv >= 5 { o = sb(cx, &CQ_QUERY_ID, b, o)?; } let (_, p, _) = metadata(cx, b, o, true, pv)?; if pv >= 2 && p < b.len() { metadata(cx, b, p, false, pv)?; } }
                2 => {
                    let (ts, p, c) = metadata(cx, b, o, false, pv)?; o = p; text!(cx, b, o, b.len() - o, "Rows"); cx.open(); let n = cx.be_i(&CQ_RESULT_ROWS_ROW_COUNT, b, o, 4)?; info_add!(cx, " ({n} rows)"); o += 4; let raw = T::P(3);
                    for i in 0..n.max(0) { if o >= b.len() { break; } text!(cx, b, o, 1, "Data (columns) for row # {}", i + 1); cx.open(); for j in 0..c { o = cval(cx, b, o, ts.get(j).unwrap_or(&raw))?; } cx.close(); if c == 0 { break; } } cx.close();
                }
                _ => {}
            }
        }
        _ => {}
    }
    Ok(())
}

// ---- Elasticsearch ----
fn es_frame(d: &[u8]) -> Frame { let one = |d: &[u8]| be32(d, 2).map(|n| if n == u32::MAX { 6 } else { n as usize + 6 }); let Some(n) = one(d) else { return Frame::Need(6) }; if !d.starts_with(b"ES") || n > 1 << 28 { return Frame::Reject; } if d.len() < n { return Frame::Need(n); } let mut o = n; while d[o..].starts_with(b"ES") { match one(&d[o..]) { Some(n) if d.len() - o >= n => o += n, _ => break } } Frame::Pdu(o) }
fn vint(b: Buf, o: usize) -> R<(usize, usize)> { let (mut v, mut o) = (0u64, o); for i in 0..5 { let c = b.u8(o)?; o += 1; v |= ((c & 0x7f) as u64) << (7 * i); if c < 0x80 { break; } } Ok((v as usize, o)) }
fn vs<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> { let (n, p) = vint(b, o)?; Ok((cx.str(f, b, p, n)?, p + n)) }
fn es_ver<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize, v: u64) { let k = cx.add(&ES_VERSION, b, o, n, Value::U(v)); label!(cx, k, "Version: {}.{}.{} ({v})", v / 1_000_000 % 1000, v / 10_000 % 100, v / 100 % 100); }
fn es_ping<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ES, b, b.len()); cx.be(&ES_INTERNAL_HEADER, b, 0, 4)?; let (v, o) = vint(b, 4)?; es_ver(cx, b, 4, o - 4, v as u64); cx.be(&ES_PING_REQUEST_ID, b, o, 4)?; let (cl, o) = vs(cx, &ES_CLUSTER_NAME, b, o + 4)?;
    text!(cx, b, o, b.len() - o, "Node"); cx.open(); let (n, o) = vs(cx, &ES_NODE_NAME, b, o)?; let (_, o) = vs(cx, &ES_NODE_ID, b, o)?; let (_, o) = vs(cx, &ES_HOST_NAME, b, o)?; let (_, mut o) = vs(cx, &ES_HOST_ADDRESS, b, o)?;
    text!(cx, b, o, 1, "Address"); cx.open(); cx.be(&ES_ADDRESS_TYPE, b, o, 2)?; let f = cx.be(&ES_ADDRESS_FORMAT, b, o + 2, 1)?; o += 3;
    if f == 0 { let n = cx.be(&ES_ADDRESS_LENGTH, b, o, 1)?; o += 1; if n == 16 { cx.ip6(&ES_ADDRESS_IPV6, b, o)?; cx.be(&ES_ADDRESS_IPV6_SCOPE_ID, b, o + 16, 4)?; o += 20; } else { cx.ip4(&ES_ADDRESS_IPV4, b, o)?; o += 4; } } else { o = vs(cx, &ES_ADDRESS_NAME, b, o)?.1; }
    cx.be(&ES_ADDRESS_PORT, b, o, 4)?; cx.close(); o += 4; let (c, mut p) = vint(b, o)?; cx.add(&ES_ATTRIBUTES_LENGTH, b, o, p - o, Value::U(c as u64)); for _ in 0..c * 2 { let (n, q) = vint(b, p)?; b.bytes(q, n)?; p = q + n; } cx.close();
    let (v, q) = vint(b, p)?; es_ver(cx, b, p, q - p, v as u64); info!(cx, "Zen Ping: cluster={cl}, name={n}, version={}.{}.{}", v / 1_000_000, v / 10_000 % 100, v / 100 % 100); Ok(())
}
fn es_tcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ES, b, b.len()); info!(cx, ""); let mut o = 0;
    while o < b.len() { let n = b.be32(o + 2)?; let n = if n == u32::MAX { 6 } else { n as usize + 6 }; es_msg(cx, b.sub(o, n))?; o += n; } Ok(())
}
fn es_msg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.str(&ES_HEADER_TOKEN, b, 0, 2)?; cx.be(&ES_HEADER_MESSAGE_LENGTH, b, 2, 4)?; let l = b.len(); if l < 19 { return Ok(()); } let id = cx.be(&ES_HEADER_REQUEST_ID, b, 6, 8)?; let f = cx.be(&ES_HEADER_STATUS_FLAGS, b, 14, 1)?;
    cx.open(); cx.add(&ES_HEADER_STATUS_FLAGS_MESSAGE_TYPE, b, 14, 1, Value::U(f & 1)); cx.add(&ES_HEADER_STATUS_FLAGS_ERROR, b, 14, 1, Value::B(f & 2 != 0)); cx.add(&ES_HEADER_STATUS_FLAGS_COMPRESSION, b, 14, 1, Value::B(f & 4 != 0)); cx.close();
    let v = b.be32(15)? as u64; es_ver(cx, b, 15, 4, v); let mut o = 19; if v >= 7_060_000 { cx.be(&ES_HEADER_SIZE, b, o, 4)?; o += 4; } let rs = f & 1 != 0; info_add!(cx, "{}: ", if rs { "Response" } else { "Request" }); if rs { info_add!(cx, "[{}], ", if f & 2 != 0 { "ERROR" } else { "OK" }); }
    if f & 4 != 0 { info_add!(cx, "[COMPRESSED], request_id={id} "); cx.add(&ES_DATA_COMPRESSED, b, o, l - o, Value::None); return Ok(()); }
    if v >= 5_030_000 {
        let (n, p) = vint(b, o)?; o = p; for _ in 0..n { let k = cx.add(&ES_HEADER_REQUEST, b, o, 1, Value::None); let s = o; cx.open(); let (a, p) = vs(cx, &ES_HEADER_KEY, b, o)?; let (c, p) = vs(cx, &ES_HEADER_VALUE, b, p)?; cx.close(); append!(cx, k, ": {a}: {c}"); cx.set_len(k, p - s); o = p; }
        let (n, p) = vint(b, o)?; o = p; for _ in 0..n { let k = cx.add(&ES_HEADER_RESPONSE, b, o, 1, Value::None); let s = o; cx.open(); let (a, p) = vs(cx, &ES_HEADER_KEY, b, o)?; append!(cx, k, ": {a}"); let (m, mut p) = vint(b, p)?; for i in 0..m { let (c, q) = vs(cx, &ES_HEADER_VALUE, b, p)?; append!(cx, k, "{}{c}", if i > 0 { ", " } else { "" }); p = q; } cx.close(); cx.set_len(k, p - s); o = p; }
    }
    if !rs { if v >= 6_030_000 && v < 8_000_000 { let (n, p) = vint(b, o)?; o = p; for _ in 0..n { o = vs(cx, &ES_FEATURE, b, o)?.1; } } let (a, p) = vs(cx, &ES_ACTION, b, o)?; info_add!(cx, "action={a}, "); o = p; }
    info_add!(cx, "request_id={id} "); cx.add(&ES_DATA, b, o, l - o, Value::None); Ok(())
}

// ---- Couchbase ----
fn couchbase<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let k = cx.layer(&CB, b, b.len()); let m = b.u8(0)?; let (rq, flex, srv) = (matches!(m, 0x80 | 0x82 | 8), matches!(m, 8 | 0x18), matches!(m, 0x82 | 0x83)); let op = b.u8(1)?;
    let nm = if srv { match op { 1 => "ClustermapChangeNotification", 2 => "Authenticate", 3 => "ActiveExternalUsers", 4 => "GetAuthorization", _ => "Unknown opcode" } } else { CB_OPCODE.lookup(op as u64).unwrap_or("Unknown opcode") };
    let vb = b.be16(6)?; let fx = if flex { " with flexible framing extras" } else { "" }; let w = if srv { if rq { "Server Request" } else { "Server Response" } } else if rq { "Request" } else { "Response" }; info!(cx, "{nm} {w}{fx}, Opcode: 0x{op:x}"); if rq && !matches!(op, 0x1f..=0x22 | 0x89 | 7 | 0x0a | 0x0b | 0x1b | 0x85..=0x87 | 0x24 | 0x27 | 0x29 | 0xaf | 0x92 | 0xbb | 0xbc) { info_add!(cx, ", vb:{vb}"); }
    if cx.full() { let s = cx.info.clone(); append!(cx, k, ", {s}"); }
    cx.be(&CB_MAGIC, b, 0, 1)?; let j = cx.nodes.len(); cx.be(&CB_OPCODE, b, 1, 1)?; if srv && cx.full() { label!(cx, j, "Opcode: {nm} (0x{op:02x})"); }
    let (fl, kl) = if flex { let f = cx.be(&CB_FLEX_EXTRAS, b, 2, 1)?; (f as usize, cx.be(&CB_KEY_LENGTH, b, 3, 1)? as usize) } else { (0, cx.be(&CB_KEY_LENGTH, b, 2, 2)? as usize) };
    let xl = cx.be(&CB_EXTRAS_LENGTH, b, 4, 1)? as usize; let dt = cx.be(&CB_DATATYPE, b, 5, 1)?; if cx.full() { let k = cx.nodes.len() - 1; for (m, s) in [(1, "JSON"), (2, "Snappy"), (4, "XATTR")] { if dt & m != 0 { append!(cx, k, ", {s}"); } } }
    cx.open(); cx.flags(b, 5, 1, &[(&CB_DATATYPE_JSON, 1), (&CB_DATATYPE_SNAPPY, 2), (&CB_DATATYPE_XATTR, 4)])?; cx.close(); cx.be(if rq { &CB_VBUCKET } else { &CB_STATUS }, b, 6, 2)?;
    let tl = b.be32(8)? as usize; let vl = tl.saturating_sub(fl + kl + xl); cx.gen(&CB_VALUE_LENGTH, Value::U(vl as u64)); cx.be(&CB_TOTAL_BODYLENGTH, b, 8, 4)?; cx.le(&CB_OPAQUE, b, 12, 4)?; cx.be(&CB_CAS, b, 16, 8)?;
    let mut o = 24; if fl > 0 { let k = text!(cx, b, o, fl, "Flexible Framing Extras"); let _ = k; o += fl; }
    if xl > 0 {
        let x = b.sub(o, xl); b.bytes(o, xl)?; cx.add(&CB_EXTRAS, b, o, xl, Value::None); cx.open(); let u = |cx: &mut Cx<'a>, l: &[(&'static Field, usize)]| -> R { let mut p = 0; for (f, n) in l { if p + n > xl { break; } cx.be(f, x, p, *n)?; p += n; } Ok(()) };
        match (rq, op) {
            (true, 1..=3 | 0x11..=0x13) if xl == 8 => u(cx, &[(&CB_EXTRAS_FLAGS, 4), (&CB_EXTRAS_EXPIRATION, 4)])?, (true, 5 | 6 | 0x15 | 0x16) if xl == 20 => u(cx, &[(&CB_EXTRAS_DELTA, 8), (&CB_EXTRAS_INITIAL, 8), (&CB_EXTRAS_EXPIRATION, 4)])?, (true, 0x1c | 0x1d) if xl == 4 => u(cx, &[(&CB_EXTRAS_EXPIRATION, 4)])?,
            (false, 0 | 9 | 0x0c | 0x0d | 0x1d | 0x83 | 0x94 | 0xb6) if xl == 4 => u(cx, &[(&CB_EXTRAS_FLAGS, 4)])?, (false, 1..=6 | 0x0e | 0x0f | 0x11..=0x16 | 0x19 | 0x1a | 0xc7..=0xcf | 0xd1 | 0xa2 | 0xa8) if xl == 16 => u(cx, &[(&CB_EXTRAS_VBUCKET_UUID, 8), (&CB_EXTRAS_MUTATION_SEQNO, 8)])?,
            (true, 0x57) if xl >= 31 => u(cx, &[(&CB_EXTRAS_BY_SEQNO, 8), (&CB_EXTRAS_REV_SEQNO, 8), (&CB_EXTRAS_FLAGS, 4), (&CB_EXTRAS_EXPIRATION, 4), (&CB_EXTRAS_LOCK_TIME, 4), (&CB_EXTRAS_NMETA, 2), (&CB_EXTRAS_NRU, 1)])?, (true, 0x58 | 0x59) if xl == 18 => u(cx, &[(&CB_EXTRAS_BY_SEQNO, 8), (&CB_EXTRAS_REV_SEQNO, 8), (&CB_EXTRAS_NMETA, 2)])?, (true, 0x5d) => u(cx, &[(&CB_EXTRAS_BYTES_TO_ACK, 4)])?,
            _ => { cx.bytes(&CB_EXTRAS_UNKNOWN, x, 0, xl)?; }
        }
        cx.close(); o += xl;
    }
    if kl > 0 {
        cx.str(&CB_KEY, b, o, kl)?; if rq && matches!(op, 0..=6 | 9 | 0x0c..=0x0f | 0x11..=0x16 | 0x19 | 0x1a | 0x1c | 0x1d | 0x49 | 0x57..=0x59 | 0x60 | 0x62 | 0x63 | 0x83 | 0x94 | 0x95 | 0xa0 | 0xa2 | 0xa8 | 0xc5..=0xd1) { cx.open(); let (c, p) = vint(b, o)?; if p - o < kl { cx.add(&CB_KEY_COLLECTION_ID, b, o, p - o, Value::U(c as u64)); cx.str(&CB_KEY_LOGICAL_KEY, b, p, o + kl - p)?; } cx.close(); } o += kl;
    }
    if vl > 0 {
        if op == 0x1f { cx.add(&CB_HELLO_FEATURES, b, o, vl, Value::None); cx.open(); for i in 0..vl / 2 { cx.be(&CB_HELLO_FEATURES_FEATURE, b, o + i * 2, 2)?; } cx.close(); }
        else if !rq && matches!(op, 5 | 6 | 0x15 | 0x16) && vl == 8 && vb == 0 { cx.be(&CB_EXTRAS_RESPONSE, b, o, 8)?; } else { cx.str(&CB_VALUE, b, o, vl)?; }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn heuristic() { assert!(is_cql(&[4, 0, 0, 0, 5, 0, 0, 0, 0])); assert!(!is_cql(&[4, 0, 0, 0, 6, 0, 0, 0, 0])); assert!(!is_cql(&[4, 1, 0, 80, 1, 2, 3, 4, 0])); }
    #[test] fn es() { assert!(matches!(es_frame(b"ES\0\0\0\x01x"), Frame::Pdu(7))); assert!(matches!(es_frame(b"ES\xff\xff\xff\xff"), Frame::Pdu(6))); }
}
