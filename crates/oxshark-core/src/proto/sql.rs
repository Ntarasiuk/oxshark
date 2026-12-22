//! MySQL client/server protocol and the PostgreSQL frontend/backend protocol.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    MY_CAPS_AL = boolean("mysql.caps.cd", "Plugin Auth LENENC Client Data");
    PG_GSSLEN = uint("pgsql.length", "Length");
    MY = proto("mysql", "MySQL Protocol", "MySQL");
    MY_AFFECTED_ROWS = uint("mysql.affected_rows", "Affected Rows");
    MY_AUTH_PLUGIN = string("mysql.auth_plugin", "Authentication Plugin");
    MY_AUTH_PLUGIN_LENGTH = uint("mysql.auth_plugin.length", "Authentication Plugin Length");
    MY_AUTH_SWITCH_REQUEST_DATA = bytes("mysql.auth_switch_request.data", "Auth Method Data");
    MY_AUTH_SWITCH_REQUEST_NAME = string("mysql.auth_switch_request.name", "Auth Method Name");
    MY_AUTH_SWITCH_REQUEST_STATUS = hex("mysql.auth_switch_request.status", "Status", 2);
    MY_AUTH_SWITCH_RESPONSE_DATA = bytes("mysql.auth_switch_response.data", "Auth Method Data");
    MY_BINLOG_FILE_NAME = string("mysql.binlog.file_name", "Binlog file name");
    MY_BINLOG_FLAGS = hex("mysql.binlog.flags", "Binlog Flags", 4);
    MY_BINLOG_POSITION = uint("mysql.binlog.position", "Binlog Position");
    MY_BINLOG_SERVER_ID = uint("mysql.binlog.server_id", "Binlog server id");
    MY_CAPS_CA = boolean("mysql.caps.ca", "Connect attrs");
    MY_CAPS_CAP_EXT = boolean("mysql.caps.cap_ext", "Capability Extension");
    MY_CAPS_CD = boolean("mysql.caps.cd", "Connect With Database");
    MY_CAPS_CLIENT = hex("mysql.caps.client", "Client Capabilities", 4);
    MY_CAPS_COMPRESS_ZSD = boolean("mysql.caps.compress_zsd", "ZSTD Compression Algorithm");
    MY_CAPS_CP = boolean("mysql.caps.cp", "Can use compression protocol");
    MY_CAPS_CU = boolean("mysql.caps.cu", "Speaks 4.1 protocol (new flag)");
    MY_CAPS_DEPRECATE_EOF = boolean("mysql.caps.deprecate_eof", "Deprecate EOF");
    MY_CAPS_EP = boolean("mysql.caps.ep", "Client can handle expired passwords");
    MY_CAPS_FR = boolean("mysql.caps.fr", "Found Rows");
    MY_CAPS_IA = boolean("mysql.caps.ia", "Interactive Client");
    MY_CAPS_II = boolean("mysql.caps.ii", "Ignore sigpipes");
    MY_CAPS_IS = boolean("mysql.caps.is", "Ignore Spaces before '('");
    MY_CAPS_LF = boolean("mysql.caps.lf", "Long Column Flags");
    MY_CAPS_LI = boolean("mysql.caps.li", "Can Use LOAD DATA LOCAL");
    MY_CAPS_LP = boolean("mysql.caps.lp", "Long Password");
    MY_CAPS_MF_AUTH = boolean("mysql.caps.mf_auth", "Multifactor Authentication");
    MY_CAPS_MR = boolean("mysql.caps.mr", "Multiple results");
    MY_CAPS_MS = boolean("mysql.caps.ms", "Multiple statements");
    MY_CAPS_NS = boolean("mysql.caps.ns", "Don't Allow database.table.column");
    MY_CAPS_OB = boolean("mysql.caps.ob", "ODBC Client");
    MY_CAPS_OPTIONAL_METADATA = boolean("mysql.caps.optional_metadata", "Client can handle optional resultset metadata");
    MY_CAPS_PA = boolean("mysql.caps.pa", "Plugin Auth");
    MY_CAPS_PM = boolean("mysql.caps.pm", "PS Multiple results");
    MY_CAPS_QUERY_ATTRS = boolean("mysql.caps.query_attrs", "Query Attributes");
    MY_CAPS_RS = boolean("mysql.caps.rs", "Speaks 4.1 protocol (old flag)");
    MY_CAPS_SC = boolean("mysql.caps.sc", "Can do 4.1 authentication");
    MY_CAPS_SERVER = hex("mysql.caps.server", "Server Capabilities", 4);
    MY_CAPS_SESSION_TRACK = boolean("mysql.caps.session_track", "Session variable tracking");
    MY_CAPS_SL = boolean("mysql.caps.sl", "Switch to SSL after handshake");
    MY_CAPS_TA = boolean("mysql.caps.ta", "Knows about transactions");
    MY_CAPS_UNUSED = hex("mysql.caps.unused", "Unused", 4);
    MY_CAPS_VC = boolean("mysql.caps.vc", "Client verifies server's TLS/SSL certificate");
    MY_CLIENT_AUTH_PLUGIN = string("mysql.client_auth_plugin", "Client Auth Plugin");
    MY_COLLATION = uint("mysql.collation", "Collation").vals_fn(charset);
    MY_COMMAND = uint("mysql.command", "Command").vals(&[(0,"SLEEP"),(1,"Quit"),(2,"Use Database"),(3,"Query"),(4,"Show Fields"),(5,"Create Database"),(6,"Drop Database"),(7,"Refresh"),(8,"Shutdown"),(9,"Statistics"),(10,"Process List"),(11,"Connect"),(12,"Kill Server Thread"),(13,"Dump Debuginfo"),(14,"Ping"),(15,"Time"),(16,"Insert Delayed"),(17,"Change User"),(18,"Send Binlog"),(19,"Send Table"),(20,"Slave Connect"),(21,"Register Slave"),(22,"Prepare Statement"),(23,"Execute Statement"),(24,"Send BLOB"),(25,"Close Statement"),(26,"Reset Statement"),(27,"Set Option"),(28,"Fetch Data"),(29,"Daemon"),(30,"Send Binlog GTID"),(31,"Reset Connection"),(32,"Clone")]);
    MY_CONNATTRS = none("mysql.connattrs", "Connection Attributes");
    MY_CONNATTRS_ATTR = none("mysql.connattrs.attr", "Connection Attribute");
    MY_CONNATTRS_LENGTH = uint("mysql.connattrs.length", "Connection Attributes length");
    MY_CONNATTRS_NAME = string("mysql.connattrs.name", "Connection Attribute Name");
    MY_CONNATTRS_NAME_LENGTH = uint("mysql.connattrs.name.length", "Connection Attribute Name Length");
    MY_CONNATTRS_VALUE = string("mysql.connattrs.value", "Connection Attribute Value");
    MY_CONNATTRS_VALUE_LENGTH = uint("mysql.connattrs.value.length", "Connection Attribute Value Length");
    MY_EOF = uint("mysql.eof", "EOF marker");
    MY_ERROR_MESSAGE = string("mysql.error.message", "Error message");
    MY_ERROR_CODE = uint("mysql.error_code", "Error Code");
    MY_EXEC_FIELD_BLOB = bytes("mysql.exec.field.blob", "Value (BLOB)");
    MY_EXEC_FIELD_BLOB_LENGTH = uint("mysql.exec.field.blob.length", "Length (BLOB)");
    MY_EXEC_FIELD_DATETIME_LENGTH = int("mysql.exec.field.datetime.length", "Length");
    MY_EXEC_FIELD_DAY = int("mysql.exec.field.day", "Day");
    MY_EXEC_FIELD_DOUBLE = float("mysql.exec.field.double", "Value (Double)");
    MY_EXEC_FIELD_FLOAT = float("mysql.exec.field.float", "Value (Float)");
    MY_EXEC_FIELD_HOUR = int("mysql.exec.field.hour", "Hour");
    MY_EXEC_FIELD_LONG = int("mysql.exec.field.long", "Value (INT32)");
    MY_EXEC_FIELD_LONGLONG = int("mysql.exec.field.longlong", "Value (INT64)");
    MY_EXEC_FIELD_MINUTE = int("mysql.exec.field.minute", "Minute");
    MY_EXEC_FIELD_MONTH = int("mysql.exec.field.month", "Month");
    MY_EXEC_FIELD_NULL = none("mysql.exec.field.null", "Value: -NULL-");
    MY_EXEC_FIELD_SECOND = int("mysql.exec.field.second", "Second");
    MY_EXEC_FIELD_SECONDB = int("mysql.exec.field.secondb", "Billionth of a second");
    MY_EXEC_FIELD_SHORT = int("mysql.exec.field.short", "Value (INT16)");
    MY_EXEC_FIELD_STRING = string("mysql.exec.field.string", "Value (String)");
    MY_EXEC_FIELD_STRING_LENGTH = uint("mysql.exec.field.string.length", "Length (String)");
    MY_EXEC_FIELD_TIME_DAYS = int("mysql.exec.field.time.days", "Days");
    MY_EXEC_FIELD_TIME_LENGTH = int("mysql.exec.field.time.length", "Length");
    MY_EXEC_FIELD_TIME_SIGN = uint("mysql.exec.field.time.sign", "Flags");
    MY_EXEC_FIELD_TINY = int("mysql.exec.field.tiny", "Value (INT8)");
    MY_EXEC_FIELD_UNSIGNED_LONG = uint("mysql.exec.field.unsigned_long", "Value (UINT32)");
    MY_EXEC_FIELD_UNSIGNED_LONGLONG = uint("mysql.exec.field.unsigned_longlong", "Value (UINT64)");
    MY_EXEC_FIELD_UNSIGNED_SHORT = uint("mysql.exec.field.unsigned_short", "Value (UINT16)");
    MY_EXEC_FIELD_UNSIGNED_TINY = uint("mysql.exec.field.unsigned_tiny", "Value (UINT8)");
    MY_EXEC_FIELD_YEAR = int("mysql.exec.field.year", "Year");
    MY_EXEC_UNSIGNED = uint("mysql.exec.unsigned", "Unsigned");
    MY_EXEC_FLAGS = uint("mysql.exec_flags", "Flags (unused)").vals(&[(0,"Defaults"),(1,"Read-only cursor"),(2,"Cursor for update"),(4,"Scrollable cursor"),(8,"Parameter Count Available")]);
    MY_EXEC_ITER = uint("mysql.exec_iter", "Iterations (unused)");
    MY_EXEC_PARAM = none("mysql.exec_param", "Parameter");
    MY_EXTCAPS_CLIENT = hex("mysql.extcaps.client", "Extended Client Capabilities", 4);
    MY_EXTCAPS_SERVER = hex("mysql.extcaps.server", "Extended Server Capabilities", 4);
    MY_FIELD_CATALOG = string("mysql.field.catalog", "Catalog");
    MY_FIELD_CHARSETNR = uint("mysql.field.charsetnr", "Charset number").vals_fn(charset);
    MY_FIELD_DB = string("mysql.field.db", "Database");
    MY_FIELD_DECIMALS = uint("mysql.field.decimals", "Decimals");
    MY_FIELD_DEFAULT = string("mysql.field.default", "Default");
    MY_FIELD_FLAGS = hex("mysql.field.flags", "Flags", 4);
    MY_FIELD_FLAGS_AUTO_INCREMENT = boolean("mysql.field.flags.auto_increment", "Auto increment");
    MY_FIELD_FLAGS_BLOB = boolean("mysql.field.flags.blob", "Blob");
    MY_FIELD_FLAGS_ENUM = boolean("mysql.field.flags.enum", "Enum");
    MY_FIELD_FLAGS_MULTIPLE_KEY = boolean("mysql.field.flags.multiple_key", "Multiple key");
    MY_FIELD_FLAGS_NOT_NULL = boolean("mysql.field.flags.not_null", "Not null");
    MY_FIELD_FLAGS_PRIMARY_KEY = boolean("mysql.field.flags.primary_key", "Primary key");
    MY_FIELD_FLAGS_SET = boolean("mysql.field.flags.set", "Set");
    MY_FIELD_FLAGS_TIMESTAMP = boolean("mysql.field.flags.timestamp", "Timestamp");
    MY_FIELD_FLAGS_UNIQUE_KEY = boolean("mysql.field.flags.unique_key", "Unique key");
    MY_FIELD_FLAGS_UNSIGNED = boolean("mysql.field.flags.unsigned", "Unsigned");
    MY_FIELD_FLAGS_ZERO_FILL = boolean("mysql.field.flags.zero_fill", "Zero fill");
    MY_FIELD_LENGTH = uint("mysql.field.length", "Length");
    MY_FIELD_NAME = string("mysql.field.name", "Name");
    MY_FIELD_ORG_NAME = string("mysql.field.org_name", "Original name");
    MY_FIELD_ORG_TABLE = string("mysql.field.org_table", "Original table");
    MY_FIELD_TABLE = string("mysql.field.table", "Table");
    MY_FIELD_TYPE = uint("mysql.field.type", "Type").vals(&[(0,"FIELD_TYPE_DECIMAL"),(1,"FIELD_TYPE_TINY"),(2,"FIELD_TYPE_SHORT"),(3,"FIELD_TYPE_LONG"),(4,"FIELD_TYPE_FLOAT"),(5,"FIELD_TYPE_DOUBLE"),(6,"FIELD_TYPE_NULL"),(7,"FIELD_TYPE_TIMESTAMP"),(8,"FIELD_TYPE_LONGLONG"),(9,"FIELD_TYPE_INT24"),(10,"FIELD_TYPE_DATE"),(11,"FIELD_TYPE_TIME"),(12,"FIELD_TYPE_DATETIME"),(13,"FIELD_TYPE_YEAR"),(14,"FIELD_TYPE_NEWDATE"),(15,"FIELD_TYPE_VARCHAR"),(16,"FIELD_TYPE_BIT"),(242,"FIELD_TYPE_VECTOR"),(245,"FIELD_TYPE_JSON"),(246,"FIELD_TYPE_NEWDECIMAL"),(247,"FIELD_TYPE_ENUM"),(248,"FIELD_TYPE_SET"),(249,"FIELD_TYPE_TINY_BLOB"),(250,"FIELD_TYPE_MEDIUM_BLOB"),(251,"FIELD_TYPE_LONG_BLOB"),(252,"FIELD_TYPE_BLOB"),(253,"FIELD_TYPE_VAR_STRING"),(254,"FIELD_TYPE_STRING"),(255,"FIELD_TYPE_GEOMETRY")]);
    MY_PUBKEY = string("mysql.hf_mysql_pubkey", "Public Key");
    MY_SHA2_NAME = string("mysql.hf_mysql_sha2_auth.name", "SHA2 Auth State");
    MY_INSERT_ID = uint("mysql.insert_id", "Last INSERT ID");
    MY_LOAD_DATA_FILENAME = string("mysql.load_data.filename", "LOCAL INFILE Filename");
    MY_LOAD_DATA_PAYLOAD = bytes("mysql.load_data.payload", "LOCAL INFILE Payload");
    MY_LOGIN_REQUEST = none("mysql.login_request", "Login Request");
    MY_MAX_PACKET = uint("mysql.max_packet", "MAX Packet");
    MY_MESSAGE = string("mysql.message", "Message");
    MY_NEW_PARAMETER_BOUND_FLAG = uint("mysql.new_parameter_bound_flag", "New parameter bound flag").vals(&[(0,"Subsequent call"),(1,"First call or rebound")]);
    MY_NUM_FIELDS = uint("mysql.num_fields", "Number of fields");
    MY_NUM_PARAMS = uint("mysql.num_params", "Number of parameter");
    MY_NUM_ROWS = uint("mysql.num_rows", "Rows to fetch");
    MY_OPTION = uint("mysql.option", "Option").vals(&[(0,"multi statements on"),(1,"multi statements off")]);
    MY_PACKET_LENGTH = uint("mysql.packet_length", "Packet Length");
    MY_PACKET_NUMBER = uint("mysql.packet_number", "Packet Number");
    MY_PARAM = uint("mysql.param", "Parameter");
    MY_PASSWD = bytes("mysql.passwd", "Password");
    MY_PAYLOAD = bytes("mysql.payload", "Payload");
    MY_PROTOCOL = uint("mysql.protocol", "Protocol");
    MY_QUERY = string("mysql.query", "Statement");
    MY_REFRESH = hex("mysql.refresh", "Refresh Option", 2);
    MY_REQUEST = none("mysql.request", "Request Command");
    MY_RESPONSE_CODE = hex("mysql.response_code", "Response Code", 2).vals(&[(0,"OK Packet"),(1,"Extra Auth Packet"),(0xfb,"LOCAL INFILE Packet"),(0xfe,"EOF Packet"),(0xff,"ERR Packet")]);
    MY_RFSH_GRANTS = boolean("mysql.rfsh.grants", "reload permissions");
    MY_RFSH_HOSTS = boolean("mysql.rfsh.hosts", "flush hosts");
    MY_RFSH_LOG = boolean("mysql.rfsh.log", "flush logfiles");
    MY_RFSH_MASTER = boolean("mysql.rfsh.master", "flush master status");
    MY_RFSH_SLAVE = boolean("mysql.rfsh.slave", "flush slave status");
    MY_RFSH_STATUS = boolean("mysql.rfsh.status", "reset statistics");
    MY_RFSH_TABLES = boolean("mysql.rfsh.tables", "flush tables");
    MY_RFSH_THREADS = boolean("mysql.rfsh.threads", "empty thread cache");
    MY_ROW_NULLBUFFER = bytes("mysql.row.nullbuffer", "Row null buffer");
    MY_ROW_TEXT = string("mysql.row.text", "text");
    MY_SALT = string("mysql.salt", "Salt");
    MY_SALT2 = string("mysql.salt2", "Salt");
    MY_SCHEMA = string("mysql.schema", "Schema");
    MY_SERVER_GREETING = none("mysql.server_greeting", "Server Greeting");
    MY_SERVER_LANGUAGE = uint("mysql.server_language", "Server Language").vals_fn(charset);
    MY_SERVER_STATUS = hex("mysql.server_status", "Server Status", 4);
    MY_SHUTDOWN = uint("mysql.shutdown", "Shutdown Level").vals(&[(0,"default"),(1,"wait for connections to finish"),(2,"wait for transactions to finish"),(8,"wait for updates to finish"),(16,"wait flush all buffers"),(17,"wait flush critical buffers"),(254,"kill running queries"),(255,"kill connections")]);
    MY_SQLSTATE = string("mysql.sqlstate", "SQL state");
    MY_STAT_AC = boolean("mysql.stat.ac", "AUTO_COMMIT");
    MY_STAT_BI = boolean("mysql.stat.bi", "Bad index used");
    MY_STAT_BS = boolean("mysql.stat.bs", "No backslash escapes");
    MY_STAT_CR = boolean("mysql.stat.cr", "Cursor exists");
    MY_STAT_DR = boolean("mysql.stat.dr", "Database dropped");
    MY_STAT_IT = boolean("mysql.stat.it", "In transaction");
    MY_STAT_LR = boolean("mysql.stat.lr", "Last row sent");
    MY_STAT_MC = boolean("mysql.stat.mc", "Metadata changed");
    MY_STAT_MR = boolean("mysql.stat.mr", "More results");
    MY_STAT_MU = boolean("mysql.stat.mu", "Multi query / Unused");
    MY_STAT_NI = boolean("mysql.stat.ni", "No index used");
    MY_STAT_PS_OUT_PARAMS = boolean("mysql.stat.ps_out_params", "PS Out Params");
    MY_STAT_QUERY_WAS_SLOW = boolean("mysql.stat.query_was_slow", "Query was slow");
    MY_STAT_SESSION_STATE_CHANGED = boolean("mysql.stat.session_state_changed", "Session state changed");
    MY_STAT_TRANS_READONLY = boolean("mysql.stat.trans_readonly", "In Trans Readonly");
    MY_STMT_ID = uint("mysql.stmt_id", "Statement ID");
    MY_TABLE_NAME = string("mysql.table_name", "Table Name");
    MY_THREAD_ID = uint("mysql.thread_id", "Thread ID");
    MY_UNUSED = bytes("mysql.unused", "Unused");
    MY_USER = string("mysql.user", "Username");
    MY_VERSION = string("mysql.version", "Version");
    MY_WARNINGS = uint("mysql.warnings", "Warnings");
    PG = proto("pgsql", "PostgreSQL", "PGSQL");
    PG_AUTH_GSSAPI_SSPI_DATA = bytes("pgsql.auth.gssapi_sspi.data", "GSSAPI or SSPI authentication data");
    PG_AUTH_SASL_DATA = bytes("pgsql.auth.sasl.data", "SASL authentication data");
    PG_AUTH_SASL_DATA_LENGTH = int("pgsql.auth.sasl.data.length", "SASL authentication data length");
    PG_AUTH_SASL_MECH = string("pgsql.auth.sasl.mech", "SASL authentication mechanism");
    PG_AUTHTYPE = uint("pgsql.authtype", "Authentication type").vals(&[(0,"Success"),(1,"Kerberos V4"),(2,"Kerberos V5"),(3,"Plaintext password"),(4,"crypt()'ed password"),(5,"MD5 password"),(6,"SCM credentials"),(7,"GSSAPI"),(8,"GSSAPI/SSPI continue"),(9,"SSPI"),(10,"SASL"),(11,"SASL continue"),(12,"SASL complete")]);
    PG_CODE = string("pgsql.code", "Code");
    PG_COL_INDEX = uint("pgsql.col.index", "Column index");
    PG_COL_NAME = string("pgsql.col.name", "Column name");
    PG_COL_TYPEMOD = int("pgsql.col.typemod", "Type modifier");
    PG_COLUMN_NAME = string("pgsql.column_name", "Column");
    PG_CONDITION = string("pgsql.condition", "Condition");
    PG_CONSTRAINT_NAME = string("pgsql.constraint_name", "Constraint");
    PG_COPYDATA = bytes("pgsql.copydata", "Copy data");
    PG_COPYDATA_TYPE = string("pgsql.copydata_type", "Copy data type");
    PG_DETAIL = string("pgsql.detail", "Detail");
    PG_ERROR = string("pgsql.error", "Error");
    PG_FIELD_COUNT = uint("pgsql.field.count", "Field count");
    PG_FILE = string("pgsql.file", "File");
    PG_FORMAT = uint("pgsql.format", "Format").vals(&[(0,"Text"),(1,"Binary")]);
    PG_FRONTEND = boolean("pgsql.frontend", "Frontend");
    PG_GSSAPI_ENCRYPTED_PAYLOAD = bytes("pgsql.gssapi.encrypted_payload", "GSS-API encrypted payload");
    PG_GSSENC_RESPONSE = hex("pgsql.gssenc_response", "GSSAPI Encrypt Response", 2).vals(&[(71,"Willing to perform GSSAPI encryption"),(78,"Unwilling to perform GSSAPI encryption")]);
    PG_HINT = string("pgsql.hint", "Hint");
    PG_INTERNAL_POSITION = string("pgsql.internal_position", "Position (Internal)");
    PG_INTERNAL_QUERY = string("pgsql.internal_query", "Query (Internal)");
    PG_KEY = uint("pgsql.key", "Key");
    PG_LENGTH = uint("pgsql.length", "Length");
    PG_LINE = string("pgsql.line", "Line");
    PG_MESSAGE = string("pgsql.message", "Message");
    PG_NONSUPPORTED_OPTION = string("pgsql.nonsupported_option", "Nonsupported option");
    PG_NUMBER_NONSUPPORTED_OPTIONS = int("pgsql.number_nonsupported_options", "Number nonsupported options");
    PG_OID = uint("pgsql.oid", "OID");
    PG_OID_TABLE = uint("pgsql.oid.table", "Table OID");
    PG_OID_TYPE = uint("pgsql.oid.type", "Type OID");
    PG_PARAMETER_NAME = string("pgsql.parameter_name", "Parameter name");
    PG_PARAMETER_VALUE = string("pgsql.parameter_value", "Parameter value");
    PG_PASSWORD = string("pgsql.password", "Password");
    PG_PID = uint("pgsql.pid", "PID");
    PG_PORTAL = string("pgsql.portal", "Portal");
    PG_POSITION = string("pgsql.position", "Position");
    PG_QUERY = string("pgsql.query", "Query");
    PG_REQUEST_CODE = uint("pgsql.request_code", "Request code").vals(&[(80877102,"CancelRequest"),(80877103,"SSLRequest"),(80877104,"GSSENCRequest")]);
    PG_RETURNS = uint("pgsql.returns", "Returns");
    PG_ROUTINE = string("pgsql.routine", "Routine");
    PG_SALT = bytes("pgsql.salt", "Salt value");
    PG_SCHEMA_NAME = string("pgsql.schema_name", "Schema");
    PG_SEVERITY = string("pgsql.severity", "Severity");
    PG_SSL_RESPONSE = hex("pgsql.ssl_response", "SSL Response", 2).vals(&[(78,"Unwilling to perform SSL"),(83,"Willing to perform SSL")]);
    PG_STANDBY_CATALOG_XMIN = uint("pgsql.standby.catalog_xmin", "catalog xmin");
    PG_STANDBY_CATALOG_XMIN_EPOCH = uint("pgsql.standby.catalog_xmin_epoch", "catalog xmin epoch");
    PG_STANDBY_IMMEDIATE_ACK = boolean("pgsql.standby.immediate_ack", "Immediate ack");
    PG_STANDBY_LAST_WAL_APPLIED = hex("pgsql.standby.last_wal_applied", "Last WAL applied", 16);
    PG_STANDBY_LAST_WAL_FLUSHED = hex("pgsql.standby.last_wal_flushed", "Last WAL flushed", 16);
    PG_STANDBY_LAST_WAL_WRITTEN = hex("pgsql.standby.last_wal_written", "Last WAL written", 16);
    PG_STANDBY_XMIN = uint("pgsql.standby.xmin", "xmin");
    PG_STANDBY_XMIN_EPOCH = uint("pgsql.standby.xmin_epoch", "xmin epoch");
    PG_STATEMENT = string("pgsql.statement", "Statement");
    PG_STATUS = uint("pgsql.status", "Status").vals(&[(73,"Idle"),(84,"In a transaction"),(69,"In a failed transaction")]);
    PG_TABLE_NAME = string("pgsql.table_name", "Table");
    PG_TAG = string("pgsql.tag", "Tag");
    PG_TEXT = string("pgsql.text", "Text");
    PG_TYPE = string("pgsql.type", "Type");
    PG_TYPE_NAME = string("pgsql.type_name", "Type");
    PG_VAL_DATA = bytes("pgsql.val.data", "Data");
    PG_VAL_LENGTH = int("pgsql.val.length", "Column length");
    PG_VERSION_MAJOR = uint("pgsql.version_major", "Protocol major version");
    PG_VERSION_MINOR = uint("pgsql.version_minor", "Protocol minor version");
    PG_VERSION_SUPPORTED_MINOR = uint("pgsql.version_supported_minor", "Supported minor version");
    PG_WHERE = string("pgsql.where", "Context");
    PG_XLOG_TS = time("pgsql.xlog_ts", "Server time");
    PG_XLOG_WAL_END = hex("pgsql.xlog_wal_end", "WAL end", 16);
    PG_XLOG_WAL_START = hex("pgsql.xlog_wal_start", "WAL start", 16);
    PG_XLOGDATA = bytes("pgsql.xlogdata", "XLog data");
}
static MY_K: Field = bytes("mysql.x.kinds", "");
static PG_K: Field = uint("pgsql.x.kind", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&MY, mysql).on(&[On(Tcp, 3306)]).heur(is_mysql).decoder(|| Box::new(My::default())),
    Dissector::new(&MY, mysql).on(&[HeurTcp]).heur(is_greeting).decoder(|| Box::new(My::default())),
    Dissector::new(&PG, pgsql).on(&[On(Tcp, 5432)]).heur(is_pg).decoder(|| Box::new(Pg::default())),
] };

// ---- MySQL ----
fn le24(d: &[u8]) -> usize { d[0] as usize | (d[1] as usize) << 8 | (d[2] as usize) << 16 }
/// Server greeting: protocol 10, sequence 0 and a printable version string starting with a digit.
fn is_greeting(d: &[u8]) -> bool { d.len() > 40 && d[3] == 0 && d[4] == 10 && d.len() == le24(d) + 4 && d[5].is_ascii_digit() && d[5..].iter().position(|b| *b == 0).is_some_and(|i| (4..80).contains(&i) && d[5..5 + i].iter().all(|b| (0x20..0x7f).contains(b))) }
fn is_mysql(d: &[u8]) -> bool { d.len() < 5 || le24(d) < 1 << 24 && !(d[0] == 0x16 && d[1] == 3) && (d[3] <= 8 || d.len() >= le24(d) + 4) }
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
enum K { Greet, Login, AuthReq, AuthResp, Cmd, Ok, Err, Eof, Cols, Field, Row, BinRow, Prep, Infile, InfileData, Text, Other, PubKey }
#[derive(Default)]
struct My { st: u8, caps: u32, cmd: u8, left: u64, bin: bool, types: Vec<u8>, stmts: hashbrown::HashMap<u32, u16>, prep: (u16, u16), tls: bool, srv: Option<u8>, scaps: u16 }
/// Response states: 3 idle or awaiting a first reply, 4 column definitions, 5 rows, 6 prepare parameters, 7 prepare columns, 8 field list, 9 local infile upload.
impl My {
    fn step(&mut self, d: &[u8], srv: bool, seq: u8) -> (K, Vec<u8>) {
        let dep = self.caps >> 24 & 1 != 0; let c = d.first().copied().unwrap_or(0);
        let none = Vec::new;
        if self.st == 0 && srv { if c == 10 { self.st = 1; self.scaps = d.iter().skip(1).position(|b| *b == 0).and_then(|i| le16(d, i + 2 + 13 + 5)).unwrap_or(0); return (K::Greet, none()); } if c == 0xff { return (K::Err, none()); } self.st = 3; }
        if self.st <= 1 && !srv { if seq == 0 { self.st = 3; } else {
            self.caps = le32(d, 0).unwrap_or(0); if d.len() == 32 && self.caps & 0x800 != 0 { self.tls = true; } else { self.st = 2; } return (K::Login, none()); } }
        if self.st == 2 {
            if !srv { return (K::AuthResp, none()); }
            return match c { 0 => { self.st = 3; (K::Ok, none()) } 0xff => (K::Err, none()), 0xfe => (K::AuthReq, none()), 1 => (if d.len() > 2 { K::PubKey } else { K::AuthResp }, none()), _ => (K::Other, none()) };
        }
        if !srv {
            if self.st == 9 { if d.is_empty() { self.st = 3; } return (K::InfileData, none()); }
            self.cmd = c; self.st = 3; if c == 17 { self.st = 2; }
            let mut aux = vec![(self.caps >> 27 & 1 & (self.scaps >> 11) as u32) as u8];
            if c == 23 { let n = le32(d, 1).and_then(|s| self.stmts.get(&s).copied()).map_or(0xffff, |x| x); aux.extend(n.to_le_bytes()); }
            return (K::Cmd, aux);
        }
        if c == 0xff { self.st = 3; return (K::Err, none()); }
        let eof = c == 0xfe && d.len() < 9;
        match self.st {
            4 | 8 => {
                if eof && !dep || self.st == 8 && c == 0xfe && d.len() < 9 { if self.st == 8 { self.st = 3; } else { self.st = 5; } return (K::Eof, none()); }
                if self.st == 4 { if self.left == 0 { self.st = 5; return self.step(d, srv, seq); } self.left -= 1; self.types.push(field_type(d)); if self.left == 0 && dep { self.st = 5; } }
                (K::Field, none())
            }
            5 => if c == 0xfe && (dep && d.len() < 0xff_ffff || eof) { self.st = 3; (if dep { K::Ok } else { K::Eof }, none()) } else if self.bin { (K::BinRow, self.types.clone()) } else { (K::Row, none()) },
            6 | 7 => {
                let (p, q) = self.prep;
                if eof { if self.st == 6 && q > 0 { self.st = 7; } else { self.st = 3; } return (K::Eof, none()); }
                if self.st == 6 { self.prep.0 = p.saturating_sub(1); if self.prep.0 == 0 && dep { self.st = if q > 0 { 7 } else { 3 }; } } else { self.prep.1 = q.saturating_sub(1); if self.prep.1 == 0 && dep { self.st = 3; } }
                (K::Field, none())
            }
            _ => match (self.cmd, c) {
                (9, _) if c != 0 || d.len() > 11 => (K::Text, none()),
                (4, _) if !eof => { self.st = 8; (K::Field, none()) }
                (22, 0) if d.len() >= 9 => { let (s, q, p) = (le32(d, 1).unwrap_or(0), le16(d, 5).unwrap_or(0), le16(d, 7).unwrap_or(0)); if self.stmts.len() < 1 << 16 { self.stmts.insert(s, p); } self.prep = (p, q); self.st = if p > 0 { 6 } else if q > 0 { 7 } else { 3 }; (K::Prep, none()) }
                (28, _) if c != 0xfe => (if self.types.is_empty() { K::Other } else { K::BinRow }, self.types.clone()),
                (_, 0) => (K::Ok, none()),
                (_, 0xfe) => (K::Eof, none()),
                (3, 0xfb) => { self.st = 9; (K::Infile, none()) }
                (3 | 23 | 10, _) if d.len() <= 9 && !d.is_empty() => { let n = lenenc(d, 0).map_or(0, |x| x.0); if n == 0 || n > 4096 { return (K::Other, none()); } self.left = n; self.types.clear(); self.bin = self.cmd == 23; self.st = 4; (K::Cols, none()) }
                _ => (K::Other, none()),
            },
        }
    }
}
fn lenenc(d: &[u8], o: usize) -> Option<(u64, usize)> {
    Some(match *d.get(o)? { c @ 0..=250 => (c as u64, o + 1), 251 => (u64::MAX, o + 1), 252 => (le16(d, o + 1)? as u64, o + 3), 253 => (le24(d.get(o + 1..o + 4)?) as u64, o + 4), _ => (le64(d, o + 1)?, o + 9) })
}
fn field_type(d: &[u8]) -> u8 { let mut o = 0; for _ in 0..6 { match lenenc(d, o) { Some((n, p)) if n < 1 << 20 => o = p + n as usize, _ => return 253 } } d.get(o + 7).copied().unwrap_or(253) }
impl Decoder for My {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        // The first complete packet tells which side is the server: clients number their commands from 0.
        let mut o = 0; let mut ks: Vec<u8> = vec![];
        while o < d.len() {
            if d.len() - o < 4 { return if o > 0 { fin(cx, ks, o) } else { Frame::Need(4) }; }
            let n = le24(&d[o..]); if d.len() - o < n + 4 { return if o > 0 { fin(cx, ks, o) } else { Frame::Need(n + 4) }; }
            let srv = cx.dir == *self.srv.get_or_insert(if d[o + 3] == 0 && d.get(o + 4) != Some(&10) || d[o + 3] == 1 && n > 32 && d[o + 11..].first() == Some(&0) && d[o + 13..].iter().take(20).all(|b| *b == 0) { 1 - cx.dir } else { cx.dir });
            let (k, aux) = self.step(&d[o + 4..o + 4 + n], srv, d[o + 3]);
            ks.push(k as u8); ks.push(aux.len().min(255) as u8); ks.extend(&aux[..aux.len().min(255)]);
            o += n + 4;
            if self.tls { cx.switch = REG.by_name.get("tls").copied(); break; }
            if ks.len() > 1 << 16 { break; }
        }
        fin(cx, ks, o)
    }
}
fn fin(cx: &mut FrameCx, ks: Vec<u8>, o: usize) -> Frame { cx.meta.kv.push((&MY_K, Val::Y(ks.into()))); Frame::Pdu(o) }
fn charset(v: u64) -> Option<&'static str> {
    Some(match v { 8 => "latin1 COLLATE latin1_swedish_ci", 28 => "gbk COLLATE gbk_chinese_ci", 33 => "utf8mb3 COLLATE utf8mb3_general_ci", 45 => "utf8mb4 COLLATE utf8mb4_general_ci", 46 => "utf8mb4 COLLATE utf8mb4_bin", 47 => "latin1 COLLATE latin1_bin", 63 => "binary COLLATE binary", 83 => "utf8mb3 COLLATE utf8mb3_bin", 192 => "utf8mb3 COLLATE utf8mb3_unicode_ci", 224 => "utf8mb4 COLLATE utf8mb4_unicode_ci", 255 => "utf8mb4 COLLATE utf8mb4_0900_ai_ci", _ => return None })
}
fn lstr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let (n, p) = lenenc(b.d, o).ok_or(Short)?; if n == u64::MAX { cx.add_str(f, b, o, 1, "NULL"); return Ok(p); } let n = n as usize; cx.str(f, b, p, n)?; Ok(p.saturating_add(n)) }
fn lint<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(u64, usize)> { let (n, p) = lenenc(b.d, o).ok_or(Short)?; cx.add(f, b, o, p - o, Value::U(n)); Ok((n, p)) }
fn my_status<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.le(&MY_SERVER_STATUS, b, o, 2)?; cx.open();
    for (i, f) in [&MY_STAT_IT, &MY_STAT_AC, &MY_STAT_MR, &MY_STAT_MU, &MY_STAT_BI, &MY_STAT_NI, &MY_STAT_CR, &MY_STAT_LR, &MY_STAT_DR, &MY_STAT_BS, &MY_STAT_MC, &MY_STAT_QUERY_WAS_SLOW, &MY_STAT_PS_OUT_PARAMS, &MY_STAT_TRANS_READONLY, &MY_STAT_SESSION_STATE_CHANGED].into_iter().enumerate() { cx.bits_le(f, b, o, 2, 1 << i)?; }
    cx.close(); Ok(())
}
fn caps<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R { cx.le(f, b, o, 2)?; cx.open(); for (i, f) in [&MY_CAPS_LP, &MY_CAPS_FR, &MY_CAPS_LF, &MY_CAPS_CD, &MY_CAPS_NS, &MY_CAPS_CP, &MY_CAPS_OB, &MY_CAPS_LI, &MY_CAPS_IS, &MY_CAPS_CU, &MY_CAPS_IA, &MY_CAPS_SL, &MY_CAPS_II, &MY_CAPS_TA, &MY_CAPS_RS, &MY_CAPS_SC].into_iter().enumerate() { cx.bits_le(f, b, o, 2, 1 << i)?; } cx.close(); Ok(()) }
fn ecaps<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R {
    cx.le(f, b, o, 2)?; cx.open();
    for (i, f) in [&MY_CAPS_MS, &MY_CAPS_MR, &MY_CAPS_PM, &MY_CAPS_PA, &MY_CAPS_CA, &MY_CAPS_AL, &MY_CAPS_EP, &MY_CAPS_SESSION_TRACK, &MY_CAPS_DEPRECATE_EOF, &MY_CAPS_OPTIONAL_METADATA, &MY_CAPS_COMPRESS_ZSD, &MY_CAPS_QUERY_ATTRS, &MY_CAPS_MF_AUTH, &MY_CAPS_CAP_EXT, &MY_CAPS_VC].into_iter().enumerate() { cx.bits_le(f, b, o, 2, 1 << i)?; }
    cx.bits_le(&MY_CAPS_UNUSED, b, o, 2, 0x8000)?; cx.close(); Ok(())
}
fn attrs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    if o >= b.len() { return Ok(()); }
    cx.add(&MY_CONNATTRS, b, o, b.len() - o, Value::None); cx.open(); let (n, mut o) = lint(cx, &MY_CONNATTRS_LENGTH, b, o)?; let e = o.saturating_add(n as usize).min(b.len());
    while o < e {
        let (kl, kp) = lenenc(b.d, o).ok_or(Short)?; let ke = kp.saturating_add(kl as usize); let (vl, vp) = lenenc(b.d, ke).ok_or(Short)?; let ve = vp.saturating_add(vl as usize);
        let k = cx.add(&MY_CONNATTRS_ATTR, b, o, ve - o, Value::None); let (ks, vs) = (cx.utf8(b.bytes(kp, kl as usize)?), cx.utf8(b.bytes(vp, vl as usize)?)); append!(cx, k, " - {ks}: {vs}"); cx.open();
        lint(cx, &MY_CONNATTRS_NAME_LENGTH, b, o)?; cx.str(&MY_CONNATTRS_NAME, b, kp, kl as usize)?; lint(cx, &MY_CONNATTRS_VALUE_LENGTH, b, ke)?; cx.str(&MY_CONNATTRS_VALUE, b, vp, vl as usize)?; cx.close(); o = ve;
    }
    cx.close(); Ok(())
}
/// One binary-protocol value of type `t` at `o`.
fn value<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, t: u8, uns: bool) -> R<usize> {
    let mut int = |s: &'static Field, u: &'static Field, n: usize| -> R<usize> { if uns { cx.le(u, b, o, n)?; } else { cx.le_i(s, b, o, n)?; } Ok(o + n) };
    Ok(match t {
        1 => int(&MY_EXEC_FIELD_TINY, &MY_EXEC_FIELD_UNSIGNED_TINY, 1)?, 2 => int(&MY_EXEC_FIELD_SHORT, &MY_EXEC_FIELD_UNSIGNED_SHORT, 2)?, 3 | 9 => int(&MY_EXEC_FIELD_LONG, &MY_EXEC_FIELD_UNSIGNED_LONG, 4)?, 8 => int(&MY_EXEC_FIELD_LONGLONG, &MY_EXEC_FIELD_UNSIGNED_LONGLONG, 8)?,
        4 => { cx.add(&MY_EXEC_FIELD_FLOAT, b, o, 4, Value::F(f32::from_le_bytes(b.arr(o)?) as f64)); o + 4 } 5 => { cx.add(&MY_EXEC_FIELD_DOUBLE, b, o, 8, Value::F(f64::from_le_bytes(b.arr(o)?))); o + 8 }
        13 => { cx.le(&MY_EXEC_FIELD_YEAR, b, o, 2)?; o + 2 }
        7 | 10 | 12 => { let n = cx.be(&MY_EXEC_FIELD_DATETIME_LENGTH, b, o, 1)? as usize; if n >= 4 { cx.le(&MY_EXEC_FIELD_YEAR, b, o + 1, 2)?; cx.be(&MY_EXEC_FIELD_MONTH, b, o + 3, 1)?; cx.be(&MY_EXEC_FIELD_DAY, b, o + 4, 1)?; } if n >= 7 { cx.be(&MY_EXEC_FIELD_HOUR, b, o + 5, 1)?; cx.be(&MY_EXEC_FIELD_MINUTE, b, o + 6, 1)?; cx.be(&MY_EXEC_FIELD_SECOND, b, o + 7, 1)?; } if n >= 11 { cx.le(&MY_EXEC_FIELD_SECONDB, b, o + 8, 4)?; } o + 1 + n }
        11 => { let n = cx.be(&MY_EXEC_FIELD_TIME_LENGTH, b, o, 1)? as usize; if n >= 8 { cx.be(&MY_EXEC_FIELD_TIME_SIGN, b, o + 1, 1)?; cx.le(&MY_EXEC_FIELD_TIME_DAYS, b, o + 2, 4)?; cx.be(&MY_EXEC_FIELD_HOUR, b, o + 6, 1)?; cx.be(&MY_EXEC_FIELD_MINUTE, b, o + 7, 1)?; cx.be(&MY_EXEC_FIELD_SECOND, b, o + 8, 1)?; } if n >= 12 { cx.le(&MY_EXEC_FIELD_SECONDB, b, o + 9, 4)?; } o + 1 + n }
        6 => { cx.add(&MY_EXEC_FIELD_NULL, b, o, 0, Value::None); o }
        249..=252 => { let (n, p) = lint(cx, &MY_EXEC_FIELD_BLOB_LENGTH, b, o)?; if n > 0 { cx.bytes(&MY_EXEC_FIELD_BLOB, b, p, n as usize)?; } p.saturating_add(n as usize) }
        _ => { let (_, _) = lint(cx, &MY_EXEC_FIELD_STRING_LENGTH, b, o)?; let (n, p) = lenenc(b.d, o).ok_or(Short)?; if n > 0 { cx.str(&MY_EXEC_FIELD_STRING, b, p, n as usize)?; } p.saturating_add(n as usize) }
    })
}
fn mysql<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let ks: &[u8] = match Kv::of(cx).get(&MY_K) { Some(Val::Y(k)) => k, _ => &[] };
    info!(cx, "");
    let (mut o, mut i) = (0, 0); let mut r = Ok(());
    while o + 4 <= b.len() && i + 1 < ks.len() {
        let n = le24(b.bytes(o, 3)?); let p = b.sub(o, n + 4); let al = ks[i + 1] as usize; let aux = ks.get(i + 2..i + 2 + al).unwrap_or(&[]);
        if let Err(e) = my_one(cx, p, ks[i], aux) { r = Err(e); }
        o += n + 4; i += 2 + al;
    }
    r
}
fn my_one<'a>(cx: &mut Cx<'a>, p: Buf<'a>, k: u8, aux: &[u8]) -> R {
    let n = cx.layer(&MY, p, p.len()); cx.le(&MY_PACKET_LENGTH, p, 0, 3)?; cx.be(&MY_PACKET_NUMBER, p, 3, 1)?;
    let b = p.at(4); let l = b.len(); let is = |x: K| k == x as u8;
    macro_rules! resp { () => { if cx.wants_info() && !cx.info.ends_with("Response ") { cx.info.push_str("Response "); } }; }
    if is(K::Greet) {
        cx.add(&MY_SERVER_GREETING, b, 0, l, Value::None); cx.open(); let v = cx.be(&MY_PROTOCOL, b, 0, 1)?; let (s, e) = cx.cstr(&MY_VERSION, b, 1)?; info!(cx, "Server Greeting  proto={v} version={} ", s.strip_prefix("5.5.5-").unwrap_or(s));
        let mut o = 1 + e; cx.le(&MY_THREAD_ID, b, o, 4)?; o += 4; o += cx.cstr(&MY_SALT, b, o)?.1; if o >= l { cx.close(); return Ok(()); } caps(cx, &MY_CAPS_SERVER, b, o)?; o += 2; if o >= l { cx.close(); return Ok(()); }
        cx.be(&MY_SERVER_LANGUAGE, b, o, 1)?; my_status(cx, b, o + 1)?; ecaps(cx, &MY_EXTCAPS_SERVER, b, o + 3)?; cx.be(&MY_AUTH_PLUGIN_LENGTH, b, o + 5, 1)?; cx.bytes(&MY_UNUSED, b, o + 6, 10)?; o += 16;
        if o < l { o += cx.cstr(&MY_SALT2, b, o)?.1; } if o < l { cx.cstr(&MY_AUTH_PLUGIN, b, o).or_else(|_| cx.str(&MY_AUTH_PLUGIN, b, o, l - o).map(|s| (s, 0)))?; } cx.close();
    } else if is(K::Login) {
        let c = b.le32(0)?;
        cx.add(&MY_LOGIN_REQUEST, b, 0, l, Value::None); cx.open(); info!(cx, "Login Request "); caps(cx, &MY_CAPS_CLIENT, b, 0)?; let mut o;
        if c & 0x200 != 0 { ecaps(cx, &MY_EXTCAPS_CLIENT, b, 2)?; cx.le(&MY_MAX_PACKET, b, 4, 4)?; cx.be(&MY_COLLATION, b, 8, 1)?; cx.bytes(&MY_UNUSED, b, 9, 23)?; o = 32; } else { cx.le(&MY_MAX_PACKET, b, 2, 3)?; o = 5; }
        if o >= l { cx.close(); return Ok(()); }
        let (u, e) = cx.cstr(&MY_USER, b, o)?; o += e; info_add!(cx, "user={u} ");
        if c & 0x8000 != 0 { let n = b.u8(o)? as usize; if n > 0 { cx.bytes(&MY_PASSWD, b, o + 1, n)?; } o += 1 + n; } else { let (_, e) = cx.cstr(&MY_PASSWD, b, o)?; o += e; }
        if c & 8 != 0 && o < l { let (s, e) = cx.cstr(&MY_SCHEMA, b, o)?; o += e; info_add!(cx, "db={s} "); }
        if c >> 19 & 1 != 0 && o < l { let (_, e) = cx.cstr(&MY_CLIENT_AUTH_PLUGIN, b, o)?; o += e; }
        if c >> 20 & 1 != 0 { attrs(cx, b, o)?; } cx.close();
    } else if is(K::Cmd) { my_cmd(cx, b, aux)?;
    } else if is(K::InfileData) { info!(cx, "Request LOCAL INFILE Payload"); if l > 0 { cx.bytes(&MY_LOAD_DATA_PAYLOAD, b, 0, l)?; }
    } else if is(K::AuthReq) && l > 1 { info!(cx, "Auth Switch Request "); cx.be(&MY_AUTH_SWITCH_REQUEST_STATUS, b, 0, 1)?; let (_, e) = cx.cstr(&MY_AUTH_SWITCH_REQUEST_NAME, b, 1)?; let o = 1 + e; if o < l { cx.bytes(&MY_AUTH_SWITCH_REQUEST_DATA, b, o, l - o - (b.d[l - 1] == 0) as usize)?; }
    } else if is(K::AuthResp) {
        let s = match (l, b.d.first(), b.d.get(1)) { (2, Some(1), Some(3)) => "fast_auth_success", (2, Some(1), Some(4)) => "perform_full_authentication", (2, Some(1), _) => "unknown", (1, Some(2), _) => "request_public_key", _ => "" };
        if s.is_empty() { info!(cx, "Auth Switch Response "); if l > 0 { cx.bytes(&MY_AUTH_SWITCH_RESPONSE_DATA, b, 0, l)?; } } else { info!(cx, "Caching_sha2_password {s}"); cx.add_str(&MY_SHA2_NAME, b, 0, l, s); }
    } else if is(K::PubKey) { info!(cx, "Public key "); cx.str(&MY_PUBKEY, b, 1, l - 1)?;
    } else {
        resp!();
        let code = |cx: &mut Cx<'a>| cx.be(&MY_RESPONSE_CODE, b, 0, 1);
        match k {
            _ if is(K::Ok) || is(K::Eof) && l >= 7 => {
                append!(cx, n, " - response OK"); info_add!(cx, " OK "); let c = code(cx)?; if c == 0xfe { cx.be(&MY_EOF, b, 0, 1)?; }
                let (_, o) = lint(cx, &MY_AFFECTED_ROWS, b, 1)?; let (_, o) = lint(cx, &MY_INSERT_ID, b, o)?; if o + 2 <= l { my_status(cx, b, o)?; } if o + 4 <= l { cx.le(&MY_WARNINGS, b, o + 2, 2)?; }
                if o + 4 < l { let (n, q) = lenenc(b.d, o + 4).ok_or(Short)?; if q as u64 + n <= l as u64 { cx.str(&MY_MESSAGE, b, q, n as usize)?; } else { cx.str(&MY_MESSAGE, b, o + 4, l - o - 4)?; } }
            }
            _ if is(K::Eof) => { append!(cx, n, " - response EOF"); code(cx)?; cx.be(&MY_EOF, b, 0, 1)?; if l >= 5 { cx.le(&MY_WARNINGS, b, 1, 2)?; my_status(cx, b, 3)?; } }
            _ if is(K::Err) => { append!(cx, n, " - response ERROR"); code(cx)?; let e = cx.le(&MY_ERROR_CODE, b, 1, 2)?; info_add!(cx, " Error {e} "); let mut o = 3; if b.d.get(3) == Some(&b'#') { cx.str(&MY_SQLSTATE, b, 4, 5)?; o = 9; } cx.str(&MY_ERROR_MESSAGE, b, o, l.saturating_sub(o))?; }
            _ if is(K::Cols) => { append!(cx, n, " - column count"); info_add!(cx, "TABULAR "); lint(cx, &MY_NUM_FIELDS, b, 0)?; }
            _ if is(K::Field) => {
                append!(cx, n, " - field packet"); let mut o = 0;
                for f in [&MY_FIELD_CATALOG, &MY_FIELD_DB, &MY_FIELD_TABLE, &MY_FIELD_ORG_TABLE, &MY_FIELD_NAME, &MY_FIELD_ORG_NAME] { text!(cx, b, o, 1, "{}", f.label); cx.open(); o = lstr(cx, f, b, o)?; cx.close(); }
                o += 1; cx.le(&MY_FIELD_CHARSETNR, b, o, 2)?; cx.le(&MY_FIELD_LENGTH, b, o + 2, 4)?; cx.be(&MY_FIELD_TYPE, b, o + 6, 1)?; cx.le(&MY_FIELD_FLAGS, b, o + 7, 2)?; cx.open();
                cx.flags_le(b, o + 7, 2, &[(&MY_FIELD_FLAGS_NOT_NULL, 1), (&MY_FIELD_FLAGS_PRIMARY_KEY, 2), (&MY_FIELD_FLAGS_UNIQUE_KEY, 4), (&MY_FIELD_FLAGS_MULTIPLE_KEY, 8), (&MY_FIELD_FLAGS_BLOB, 16), (&MY_FIELD_FLAGS_UNSIGNED, 32), (&MY_FIELD_FLAGS_ZERO_FILL, 64), (&MY_FIELD_FLAGS_ENUM, 256), (&MY_FIELD_FLAGS_AUTO_INCREMENT, 512), (&MY_FIELD_FLAGS_TIMESTAMP, 1024), (&MY_FIELD_FLAGS_SET, 2048)])?; cx.close(); cx.be(&MY_FIELD_DECIMALS, b, o + 9, 1)?;
                if o + 12 < l { lstr(cx, &MY_FIELD_DEFAULT, b, o + 12)?; }
            }
            _ if is(K::Row) => { append!(cx, n, " - row packet"); let mut o = 0; while o < l { text!(cx, b, o, 1, "text"); cx.open(); o = lstr(cx, &MY_ROW_TEXT, b, o)?; cx.close(); } }
            _ if is(K::BinRow) => {
                append!(cx, n, " - row packet"); code(cx)?; let nb = (aux.len() + 9) / 8; cx.bytes(&MY_ROW_NULLBUFFER, b, 1, nb)?; let mut o = 1 + nb;
                for (i, t) in aux.iter().enumerate() { let null = b.u8(1 + (i + 2) / 8)? >> ((i + 2) % 8) & 1 != 0; if null { cx.add(&MY_EXEC_FIELD_NULL, b, o, 0, Value::None); } else { o = value(cx, b, o, *t, false)?; } }
            }
            _ if is(K::Prep) => { append!(cx, n, " - response to PREPARE"); code(cx)?; cx.le(&MY_STMT_ID, b, 1, 4)?; cx.le(&MY_NUM_FIELDS, b, 5, 2)?; cx.le(&MY_NUM_PARAMS, b, 7, 2)?; if l >= 12 { cx.le(&MY_WARNINGS, b, 10, 2)?; } }
            _ if is(K::Infile) => { append!(cx, n, " - local infile"); info_add!(cx, " LOCAL INFILE"); code(cx)?; cx.str(&MY_LOAD_DATA_FILENAME, b, 1, l - 1)?; }
            _ if is(K::Text) => { cx.str(&MY_MESSAGE, b, 0, l)?; }
            _ => if l > 0 { cx.bytes(&MY_PAYLOAD, b, 0, l)?; },
        }
    }
    Ok(())
}
/// The bound parameters of an execute or an attributed query: null bitmap, types and values.
fn params<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, n: usize, named: bool) -> R<usize> {
    let nul = o; if n > b.len() * 8 { return Err(Short); } o += n.div_ceil(8); let f = cx.be(&MY_NEW_PARAMETER_BOUND_FLAG, b, o, 1)?; o += 1; if f != 1 { return Ok(o); }
    let mut ts = vec![]; for _ in 0..n { ts.push((b.u8(o)?, b.u8(o + 1)?, o)); o += 2; if named { let (x, p) = lenenc(b.d, o).ok_or(Short)?; o = p.saturating_add(x as usize); } }
    for (i, (t, u, to)) in ts.into_iter().enumerate() { cx.add(&MY_EXEC_PARAM, b, to, 2, Value::None); cx.open(); cx.be(&MY_FIELD_TYPE, b, to, 1)?; cx.be(&MY_EXEC_UNSIGNED, b, to + 1, 1)?; if b.u8(nul + i / 8)? >> (i % 8) & 1 != 0 { cx.add(&MY_EXEC_FIELD_NULL, b, o, 0, Value::None); } else { o = value(cx, b, o, t, u & 0x80 != 0)?; } cx.close(); }
    Ok(o)
}
fn my_cmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>, aux: &[u8]) -> R {
    let l = b.len(); if l == 0 { info!(cx, "Request"); return Ok(()); }
    let c = b.u8(0)? as u64; let nm = MY_COMMAND.lookup(c); let k = cx.add(&MY_REQUEST, b, 0, l, Value::None); append!(cx, k, " {}", nm.unwrap_or("Unknown")); cx.open(); cx.be(&MY_COMMAND, b, 0, 1)?;
    if let Some(n) = nm { info!(cx, "Request {n}"); } else { info!(cx, "Request Unknown ({c}) "); }
    let rest = |cx: &mut Cx<'a>, f: &'static Field, o: usize| -> R { if o < l { if f.ty == Ty::Str { cx.str(f, b, o, l - o)?; } else { cx.bytes(f, b, o, l - o)?; } } Ok(()) };
    match c {
        2 | 5 | 6 => rest(cx, &MY_SCHEMA, 1)?,
        3 | 22 => { let mut o = 1; if c == 3 && aux.first() == Some(&1) { let (n, p) = lint(cx, &MY_NUM_PARAMS, b, 1)?; o = lenenc(b.d, p).ok_or(Short)?.1; if n > 0 { o = params(cx, b, o, n as usize, true)?; } } rest(cx, &MY_QUERY, o)? }
        4 => { let e = b.find(1, 0).unwrap_or(l); cx.str(&MY_TABLE_NAME, b, 1, e - 1)?; }
        7 => { cx.be(&MY_REFRESH, b, 1, 1)?; cx.open(); for (i, f) in [&MY_RFSH_GRANTS, &MY_RFSH_LOG, &MY_RFSH_TABLES, &MY_RFSH_HOSTS, &MY_RFSH_STATUS, &MY_RFSH_THREADS, &MY_RFSH_SLAVE, &MY_RFSH_MASTER].into_iter().enumerate() { cx.bits(f, b, 1, 1, 1 << i)?; } cx.close(); }
        8 => { if l > 1 { cx.be(&MY_SHUTDOWN, b, 1, 1)?; } }
        12 => { cx.le(&MY_THREAD_ID, b, 1, 4)?; }
        17 => {
            let (u, e) = cx.cstr(&MY_USER, b, 1)?; let _ = u; let mut o = 1 + e; let n = b.u8(o)? as usize; if n > 0 { cx.bytes(&MY_PASSWD, b, o + 1, n)?; } o += 1 + n; o += cx.cstr(&MY_SCHEMA, b, o)?.1;
            if o + 2 <= l { cx.le(&MY_COLLATION, b, o, 2)?; o += 2; } if o < l { o += cx.cstr(&MY_CLIENT_AUTH_PLUGIN, b, o)?.1; attrs(cx, b, o)?; }
        }
        23 => {
            cx.le(&MY_STMT_ID, b, 1, 4)?; let fl = cx.be(&MY_EXEC_FLAGS, b, 5, 1)?; cx.le(&MY_EXEC_ITER, b, 6, 4)?; let mut n = aux.get(1..3).map_or(0xffff, |x| u16::from_le_bytes([x[0], x[1]])) as usize; let mut o = 10; if n == 0xffff { cx.close(); return Ok(()); }
            let named = aux[0] == 1; if fl & 8 != 0 && named { let (v, p) = lint(cx, &MY_NUM_PARAMS, b, o)?; n = v as usize; o = p; }
            if n > 0 && n <= l * 8 {
                params(cx, b, o, n, named)?;
            }
        }
        24 => { cx.le(&MY_STMT_ID, b, 1, 4)?; cx.le(&MY_PARAM, b, 5, 2)?; rest(cx, &MY_PAYLOAD, 7)?; }
        25 | 26 => { cx.le(&MY_STMT_ID, b, 1, 4)?; }
        28 => { cx.le(&MY_STMT_ID, b, 1, 4)?; cx.le(&MY_NUM_ROWS, b, 5, 4)?; }
        27 => { cx.le(&MY_OPTION, b, 1, 2)?; }
        18 => { cx.le(&MY_BINLOG_POSITION, b, 1, 4)?; cx.le(&MY_BINLOG_FLAGS, b, 5, 2)?; cx.le(&MY_BINLOG_SERVER_ID, b, 7, 4)?; rest(cx, &MY_BINLOG_FILE_NAME, 11)?; }
        1 | 9 | 10 | 13 | 14 | 31 => {}
        _ => rest(cx, &MY_PAYLOAD, 1)?,
    }
    cx.close(); Ok(())
}

// ---- PostgreSQL ----
fn is_pg(d: &[u8]) -> bool { if d.len() == 1 { return matches!(d[0], b'S' | b'N' | b'G'); } d.len() < 5 || d[0] == 0 && d[1] == 0 || d[0].is_ascii_alphanumeric() && be32(d, 1).is_some_and(|n| (4..1 << 26).contains(&n)) }
#[derive(Default)]
struct Pg { ssl: Option<(u8, bool)>, repl: bool, auth: u8, gss: bool }
/// Flags kept per message group: 1 encryption answer, 2 GSSAPI, 4 replication stream, auth type from bit 8.
impl Decoder for Pg {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if self.gss { cx.meta.kv.push((&PG_K, Val::U(16))); return fixed(d, 4, |d| Some(be32(d, 0)? as usize + 4)); }
        if let Some((dir, g)) = self.ssl { if dir != cx.dir && matches!(d[0], b'S' | b'N' | b'G') && d.len() == 1 {
            self.ssl = None; cx.meta.kv.push((&PG_K, Val::U(1 | (g as u64) << 1))); if d[0] == b'S' { cx.switch = REG.by_name.get("tls").copied(); } else if d[0] == b'G' { self.gss = true; } return Frame::Pdu(1);
        } }
        let k = (self.repl as u64) << 2 | (self.auth as u64) << 8; let mut o = 0;
        while o < d.len() {
            let (h, l) = if d[o] == 0 { (0, be32(d, o)) } else { (1, be32(d, o + 1)) };
            let Some(l) = l else { if o == 0 { return Frame::Need(4 + h); } break };
            let l = l as usize; if l < 4 || l > 1 << 28 { if o == 0 { return Frame::Reject; } break; }
            if d.len() - o < h + l { if o == 0 { return Frame::Need(h + l); } break; }
            match (d[o], l) {
                (0, 8) => match be32(d, o + 4) { Some(80877103) => self.ssl = Some((cx.dir, false)), Some(80877104) => self.ssl = Some((cx.dir, true)), _ => {} },
                (b'R', 8..) => if let Some(t) = be32(d, o + 5) { if t != 0 { self.auth = t as u8; } },
                (b'W', _) => self.repl = true, (b'Z', _) => self.repl = false, _ => {}
            }
            o += h + l;
        }
        cx.meta.kv.push((&PG_K, Val::U(k))); Frame::Pdu(o)
    }
}
fn pg_name(t: u8, fe: bool) -> &'static str {
    if fe { match t { b'p' => "Password message", b'Q' => "Simple query", b'P' => "Parse", b'B' => "Bind", b'E' => "Execute", b'D' => "Describe", b'C' => "Close", b'H' => "Flush", b'S' => "Sync", b'F' => "Function call", b'd' => "Copy data", b'c' => "Copy completion", b'f' => "Copy failure", b'X' => "Termination", _ => "Unknown" } }
    else { match t { b'R' => "Authentication request", b'K' => "Backend key data", b'S' => "Parameter status", b'1' => "Parse completion", b'2' => "Bind completion", b'3' => "Close completion", b'C' => "Command completion", b't' => "Parameter description", b'T' => "Row description", b'D' => "Data row", b'I' => "Empty query", b'n' => "No data", b'E' => "Error", b'N' => "Notice", b's' => "Portal suspended", b'Z' => "Ready for query", b'A' => "Notification", b'V' => "Function call response", b'G' => "CopyIn response", b'H' => "CopyOut response", b'd' => "Copy data", b'c' => "Copy completion", b'v' => "Negotiate protocol version", _ => "Unknown" } }
}
fn pgsql<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let k = Kv::of(cx).u(&PG_K).unwrap_or(0);
    let (sp, dp) = cx.stream.map_or((0, 0), |s| if cx.dir == 0 { (s.a.1, s.b.1) } else { (s.b.1, s.a.1) }); let fe = if sp == 5432 { false } else if dp == 5432 { true } else { cx.dir == 0 };
    info!(cx, "{}", if fe { '>' } else { '<' });
    if k & 16 != 0 { cx.layer(&PG, b, b.len()); info!(cx, "GSS-API encrypted message"); cx.be(&PG_GSSLEN, b, 0, 4)?; cx.bytes(&PG_GSSAPI_ENCRYPTED_PAYLOAD, b, 4, b.len().saturating_sub(4))?; return Ok(()); }
    if k & 1 != 0 { cx.layer(&PG, b, 1); let g = k & 2 != 0; cx.add_str(&PG_TYPE, b, 0, 1, if g { "GSS encrypt response" } else { "SSL response" }); cx.be(if g { &PG_GSSENC_RESPONSE } else { &PG_SSL_RESPONSE }, b, 0, 1)?; return Ok(()); }
    let mut o = 0; let mut r = Ok(());
    while o + 4 < b.len() {
        let h = (b.d[o] != 0) as usize; let l = b.be32(o + h)? as usize; let m = b.sub(o, h + l);
        info_add!(cx, "{}{}", if o > 0 { "/" } else { "" }, if h == 0 { '?' } else { b.d[o] as char });
        if let Err(e) = pg_one(cx, m, h, fe, k) { r = Err(e); }
        o += h + l.max(4);
    }
    r
}
fn pg_one<'a>(cx: &mut Cx<'a>, m: Buf<'a>, h: usize, fe: bool, k: u64) -> R {
    cx.layer(&PG, m, m.len()); let auth = k >> 8;
    let fr = |cx: &mut Cx<'a>| { let n = cx.gen(&PG_FRONTEND, Value::B(fe)); cx.hide(n); };
    let len = |cx: &mut Cx<'a>| cx.be(&PG_LENGTH, m, h, 4);
    if h == 0 {
        let c = m.be32(4)?;
        if m.len() == 8 || c >> 16 == 1234 {
            let n = match c { 80877103 => "SSL request", 80877104 => "GSS encrypt request", 80877102 => "Cancel request", _ => "Unknown" };
            cx.add_str(&PG_TYPE, m, 0, 0, n); len(cx)?; fr(cx); cx.be(&PG_REQUEST_CODE, m, 4, 4)?; if c == 80877102 { cx.be(&PG_PID, m, 8, 4)?; if m.len() == 16 { cx.be(&PG_KEY, m, 12, 4)?; } else { cx.bytes(&PG_KEY, m, 12, m.len() - 12)?; } }
        } else {
            cx.add_str(&PG_TYPE, m, 0, 0, "Startup message"); len(cx)?; fr(cx); cx.be(&PG_VERSION_MAJOR, m, 4, 2)?; cx.be(&PG_VERSION_MINOR, m, 6, 2)?; let mut o = 8;
            while m.d.get(o).is_some_and(|c| *c != 0) { o += cx.cstr(&PG_PARAMETER_NAME, m, o)?.1; o += cx.cstr(&PG_PARAMETER_VALUE, m, o)?.1; }
        }
        return Ok(());
    }
    let t = m.u8(0)?;
    let nm = if fe && t == b'p' { match auth { 10 => "SASLInitialResponse message", 11 => "SASLResponse message", 7..=9 => "GSSResponse message", _ => "Password message" } } else { pg_name(t, fe) };
    cx.add_str(&PG_TYPE, m, 0, 1, nm); len(cx)?; fr(cx);
    let b = m.at(5); let l = b.len(); let mut o = 0;
    macro_rules! s { ($f:ident) => {{ let (s, e) = cx.cstr(&$f, b, o)?; o += e; s }}; }
    macro_rules! u { ($($f:ident:$n:literal)*) => { $(cx.be(&$f, b, o, $n)?; o += $n;)* }; }
    macro_rules! vals { ($n:expr) => { for _ in 0..$n { let v = cx.be_i(&PG_VAL_LENGTH, b, o, 4)?; o += 4; if v > 0 { cx.bytes(&PG_VAL_DATA, b, o, v as usize)?; o += v as usize; } } }; }
    macro_rules! list { ($t:literal, $f:ident, $n:literal) => {{ let c = b.be16(o)?; text!(cx, b, o, 2, "{}: {c}", $t); o += 2; cx.open(); for _ in 0..c { u!($f: $n); } cx.close(); }}; }
    match (t, fe) {
        (b'p', _) => match auth {
            10 => { s!(PG_AUTH_SASL_MECH); let n = cx.be_i(&PG_AUTH_SASL_DATA_LENGTH, b, o, 4)?; if n > 0 { cx.bytes(&PG_AUTH_SASL_DATA, b, o + 4, n as usize)?; } }
            11 => { cx.bytes(&PG_AUTH_SASL_DATA, b, 0, l)?; }
            7..=9 => { cx.bytes(&PG_AUTH_GSSAPI_SSPI_DATA, b, 0, l)?; super::winauth::blob(cx, b); }
            _ => { s!(PG_PASSWORD); }
        },
        (b'Q', true) => { s!(PG_QUERY); }
        (b'P', true) => { s!(PG_STATEMENT); s!(PG_QUERY); list!("Parameters", PG_OID_TYPE, 4); }
        (b'B', true) => { s!(PG_PORTAL); s!(PG_STATEMENT); list!("Parameter formats", PG_FORMAT, 2); let c = b.be16(o)?; text!(cx, b, o, 2, "Parameter values: {c}"); o += 2; cx.open(); vals!(c); cx.close(); list!("Result formats", PG_FORMAT, 2); }
        (b'E', true) => { s!(PG_PORTAL); let n = cx.be(&PG_RETURNS, b, o, 4)?; let j = cx.nodes.len().wrapping_sub(1); if cx.full() { if n == 0 { label!(cx, j, "Returns: all rows"); } else { label!(cx, j, "Returns: {n} rows"); } } }
        (b'D' | b'C', true) => { o = 1; if b.u8(0)? == b'P' { s!(PG_PORTAL); } else { s!(PG_STATEMENT); } }
        (b'F', true) => { u!(PG_OID: 4); list!("Parameter formats", PG_FORMAT, 2); let c = b.be16(o)?; text!(cx, b, o, 2, "Parameter values: {c}"); o += 2; cx.open(); vals!(c); cx.close(); u!(PG_FORMAT: 2); }
        (b'f', _) => { s!(PG_ERROR); }
        (b'd', _) => {
            let c = if l > 0 { b.u8(0)? } else { 0 };
            if k & 4 != 0 && matches!(c, b'w' | b'k' | b'r' | b'h') || c == b'w' && l > 25 && b.be32(1)? < 0x1000 {
                info_add!(cx, "/{}", c as char); o = 1; cx.add_str(&PG_COPYDATA_TYPE, b, 0, 1, match c { b'w' => "XLogData", b'k' => "Primary Keepalive Message", b'r' => "Standby status update", _ => "Hot standby feedback" });
                let ts = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.be64(o)? as i64; unix_time(cx, &PG_XLOG_TS, b, o, 946_684_800i64.saturating_add(v.div_euclid(1_000_000)), v.rem_euclid(1_000_000) * 1000, 8); Ok(()) };
                match c {
                    b'w' => { u!(PG_XLOG_WAL_START: 8 PG_XLOG_WAL_END: 8); ts(cx, o)?; o += 8; if o < l && b.d[o].is_ascii_alphabetic() { info_add!(cx, "/{}", b.d[o] as char); } if o < l { cx.bytes(&PG_XLOGDATA, b, o, l - o)?; } }
                    b'k' => { u!(PG_XLOG_WAL_END: 8); ts(cx, o)?; o += 8; u!(PG_STANDBY_IMMEDIATE_ACK: 1); }
                    b'r' => { u!(PG_STANDBY_LAST_WAL_WRITTEN: 8 PG_STANDBY_LAST_WAL_FLUSHED: 8 PG_STANDBY_LAST_WAL_APPLIED: 8); ts(cx, o)?; o += 8; u!(PG_STANDBY_IMMEDIATE_ACK: 1); }
                    _ => { ts(cx, o)?; o += 8; u!(PG_STANDBY_XMIN: 4 PG_STANDBY_XMIN_EPOCH: 4 PG_STANDBY_CATALOG_XMIN: 4 PG_STANDBY_CATALOG_XMIN_EPOCH: 4); }
                }
            } else if l > 0 { cx.bytes(&PG_COPYDATA, b, 0, l)?; }
        }
        (b'R', false) => { let a = cx.be(&PG_AUTHTYPE, b, 0, 4)?; o = 4; match a { 4 => { cx.bytes(&PG_SALT, b, 4, 2)?; } 5 => { cx.bytes(&PG_SALT, b, 4, 4)?; } 8 => { cx.bytes(&PG_AUTH_GSSAPI_SSPI_DATA, b, 4, l - 4)?; } 10 => while o < l && b.d[o] != 0 { s!(PG_AUTH_SASL_MECH); }, 11 | 12 => { cx.bytes(&PG_AUTH_SASL_DATA, b, 4, l - 4)?; } _ => {} } }
        (b'S', false) => { s!(PG_PARAMETER_NAME); s!(PG_PARAMETER_VALUE); }
        (b'K', false) => { u!(PG_PID: 4); if l == 8 { u!(PG_KEY: 4); } else { cx.bytes(&PG_KEY, b, 4, l - 4)?; } }
        (b'C', false) => { s!(PG_TAG); }
        (b'Z', false) => { u!(PG_STATUS: 1); }
        (b't', false) => list!("Parameters", PG_OID_TYPE, 4),
        (b'T', false) => {
            let c = cx.be(&PG_FIELD_COUNT, b, 0, 2)?; o = 2; cx.open();
            for _ in 0..c { s!(PG_COL_NAME); cx.open(); u!(PG_OID_TABLE: 4 PG_COL_INDEX: 2 PG_OID_TYPE: 4); cx.be_i(&PG_VAL_LENGTH, b, o, 2)?; cx.be_i(&PG_COL_TYPEMOD, b, o + 2, 4)?; o += 6; u!(PG_FORMAT: 2); cx.close(); } cx.close();
        }
        (b'D', false) => { let c = cx.be(&PG_FIELD_COUNT, b, 0, 2)?; o = 2; cx.open(); vals!(c); cx.close(); }
        (b'A', false) => { u!(PG_PID: 4); s!(PG_CONDITION); if o < l && b.d[o] != 0 { s!(PG_TEXT); } }
        (b'E' | b'N', false) => while o < l && b.d[o] != 0 {
            let f: &'static Field = match b.d[o] { b'S' => &PG_SEVERITY, b'V' => &PG_TEXT, b'C' => &PG_CODE, b'M' => &PG_MESSAGE, b'D' => &PG_DETAIL, b'H' => &PG_HINT, b'P' => &PG_POSITION, b'p' => &PG_INTERNAL_POSITION, b'q' => &PG_INTERNAL_QUERY, b'W' => &PG_WHERE, b's' => &PG_SCHEMA_NAME, b't' => &PG_TABLE_NAME, b'c' => &PG_COLUMN_NAME, b'd' => &PG_TYPE_NAME, b'n' => &PG_CONSTRAINT_NAME, b'F' => &PG_FILE, b'L' => &PG_LINE, b'R' => &PG_ROUTINE, _ => &PG_TEXT };
            o += 1; o += cx.cstr(f, b, o)?.1;
        },
        (b'V', false) => { vals!(1); }
        (b'G' | b'H' | b'W', false) => { cx.be(&PG_FORMAT, b, 0, 1)?; o = 1; let c = b.be16(1)?; text!(cx, b, 1, 2, "Columns: {c}"); o += 2; cx.open(); for _ in 0..c { u!(PG_FORMAT: 2); } cx.close(); }
        (b'v', false) => { u!(PG_VERSION_SUPPORTED_MINOR: 4); let c = cx.be_i(&PG_NUMBER_NONSUPPORTED_OPTIONS, b, o, 4)?; o += 4; for _ in 0..c { s!(PG_NONSUPPORTED_OPTION); } }
        _ => {}
    }
    let _ = o; Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn length_encoding() { assert_eq!(lenenc(&[250], 0), Some((250, 1))); assert_eq!(lenenc(&[252, 1, 2], 0), Some((0x201, 3))); assert_eq!(lenenc(&[254, 1], 0), None); }
    #[test] fn prepare_then_rows() {
        let mut m = My { st: 3, cmd: 22, ..Default::default() };
        assert_eq!(m.step(&[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0], true, 1).0, K::Prep); assert_eq!(m.st, 6); assert_eq!(m.stmts[&1], 2);
    }
}
