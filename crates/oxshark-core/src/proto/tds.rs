//! Tabular Data Stream (SQL Server / Sybase), its session multiplexing layer and Oracle's TNS.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    SP = proto("smp", "Session Multiplex Protocol", "SMP");
    SP_FLAGS = hex("smp.flags", "Flags", 2);
    SP_FLAGS_ACK = boolean("smp.flags.ack", "Ack");
    SP_FLAGS_DATA = boolean("smp.flags.data", "Data");
    SP_FLAGS_FIN = boolean("smp.flags.fin", "Fin");
    SP_FLAGS_SYN = boolean("smp.flags.syn", "Syn");
    SP_LENGTH = uint("smp.length", "Length");
    SP_SEQNUM = hex("smp.seqnum", "SeqNum", 8);
    SP_SID = uint("smp.sid", "SID");
    SP_SMID = hex("smp.smid", "Smid", 2);
    SP_WNDW = hex("smp.wndw", "Wndw", 8);
    TD = proto("tds", "Tabular Data Stream", "TDS");
    TD_7LOGIN_APPNAME = string("tds.7login.appname", "App name");
    TD_7LOGIN_CLIENT_PID = uint("tds.7login.client_pid", "Client PID");
    TD_7LOGIN_CLIENT_VERSION = uint("tds.7login.client_version", "Client version");
    TD_7LOGIN_CLIENTNAME = string("tds.7login.clientname", "Client name");
    TD_7LOGIN_COLLATION = hex("tds.7login.collation", "Collation", 8);
    TD_7LOGIN_CONNECTION_ID = uint("tds.7login.connection_id", "Connection ID");
    TD_7LOGIN_DATABASENAME = string("tds.7login.databasename", "Database name");
    TD_7LOGIN_LENGTH = hex("tds.7login.length", "Length", 4);
    TD_7LOGIN_LIBRARYNAME = string("tds.7login.libraryname", "Library name");
    TD_7LOGIN_LOCALE = string("tds.7login.locale", "Locale");
    TD_7LOGIN_OFFSET = hex("tds.7login.offset", "Offset", 4);
    TD_7LOGIN_OPTION_FLAGS1 = hex("tds.7login.option_flags1", "Option Flags 1", 2);
    TD_7LOGIN_OPTION_FLAGS2 = hex("tds.7login.option_flags2", "Option Flags 2", 2);
    TD_7LOGIN_PACKET_SIZE = uint("tds.7login.packet_size", "Packet Size");
    TD_7LOGIN_PASSWORD = string("tds.7login.password", "Password");
    TD_7LOGIN_RESERVED_FLAGS = hex("tds.7login.reserved_flags", "Reserved Flags", 2);
    TD_7LOGIN_SERVERNAME = string("tds.7login.servername", "Server name");
    TD_7LOGIN_SQL_TYPE_FLAGS = hex("tds.7login.sql_type_flags", "SQL Type Flags", 2);
    TD_7LOGIN_TIME_ZONE = hex("tds.7login.time_zone", "Time Zone", 8);
    TD_7LOGIN_TOTAL_LEN = uint("tds.7login.total_len", "Total Packet Length");
    TD_7LOGIN_USERNAME = string("tds.7login.username", "Username");
    TD_7LOGIN_VERSION = hex("tds.7login.version", "TDS version", 8);
    TD_ALL_HEADERS = none("tds.all_headers", "Packet data stream headers");
    TD_ALL_HEADERS_HEADER_LENGTH = uint("tds.all_headers.header.length", "Length");
    TD_ALL_HEADERS_HEADER_REQUEST_CNT = uint("tds.all_headers.header.request_cnt", "Outstanding request count");
    TD_ALL_HEADERS_HEADER_TRANS_DESCR = uint("tds.all_headers.header.trans_descr", "Transaction descriptor");
    TD_ALL_HEADERS_HEADER_TYPE = hex("tds.all_headers.header.type", "Type", 4).vals(&[(1,"Query notifications"),(2,"Transaction descriptor"),(3,"Trace activity")]);
    TD_ALL_HEADERS_TOTAL_LENGTH = uint("tds.all_headers.total_length", "Total length");
    TD_CHANNEL = uint("tds.channel", "Channel");
    TD_COLMETADATA = none("tds.colmetadata", "Token - ColumnMetaData");
    TD_COLMETADATA_ASSEMBLYQUALIFIEDNAME = string("tds.colmetadata.assemblyqualifiedname", "Assembly qualified name");
    TD_COLMETADATA_ASSEMBLYQUALIFIEDNAME_LENGTH = uint("tds.colmetadata.assemblyqualifiedname_length", "Assembly qualified name length");
    TD_COLMETADATA_COLLATE_CHARSET_ID = uint("tds.colmetadata.collate_charset_id", "Collate charset ID");
    TD_COLMETADATA_COLLATE_CODEPAGE = uint("tds.colmetadata.collate_codepage", "Collate codepage");
    TD_COLMETADATA_COLLATE_FLAGS = hex("tds.colmetadata.collate_flags", "Collate flags", 4);
    TD_COLMETADATA_COLNAME = string("tds.colmetadata.colname", "Column Name");
    TD_COLMETADATA_COLNAME_LENGTH = uint("tds.colmetadata.colname_length", "Column name length");
    TD_COLMETADATA_COLUMNS = uint("tds.colmetadata.columns", "Columns");
    TD_COLMETADATA_DBNAME = string("tds.colmetadata.dbname", "Database name length");
    TD_COLMETADATA_DBNAME_LENGTH = uint("tds.colmetadata.dbname_length", "Database name length");
    TD_COLMETADATA_FIELD = none("tds.colmetadata.field", "Field");
    TD_COLMETADATA_FLAGS_CASESEN = boolean("tds.colmetadata.flags.casesen", "Case sensitive");
    TD_COLMETADATA_FLAGS_COMPUTED = boolean("tds.colmetadata.flags.computed", "Computed");
    TD_COLMETADATA_FLAGS_ENCRYPTED = boolean("tds.colmetadata.flags.encrypted", "Encrypted");
    TD_COLMETADATA_FLAGS_FIXEDLENCLRTYPE = boolean("tds.colmetadata.flags.fixedlenclrtype", "Fixed length CLR type");
    TD_COLMETADATA_FLAGS_HIDDEN = boolean("tds.colmetadata.flags.hidden", "Hidden");
    TD_COLMETADATA_FLAGS_IDENTITY = boolean("tds.colmetadata.flags.identity", "Identity");
    TD_COLMETADATA_FLAGS_KEY = boolean("tds.colmetadata.flags.key", "Flags");
    TD_COLMETADATA_FLAGS_NULLABLE = boolean("tds.colmetadata.flags.nullable", "Nullable");
    TD_COLMETADATA_FLAGS_NULLABLEUNKNOWN = boolean("tds.colmetadata.flags.nullableunknown", "Nullable unknown");
    TD_COLMETADATA_FLAGS_SPARSECOLUMNSET = boolean("tds.colmetadata.flags.sparsecolumnset", "Sparse column set");
    TD_COLMETADATA_FLAGS_UPDATEABLE = boolean("tds.colmetadata.flags.updateable", "Updateable");
    TD_COLMETADATA_LARGE_TYPE_SIZE = hex("tds.colmetadata.large_type_size", "Large type size", 4);
    TD_COLMETADATA_MAXBYTESIZE = uint("tds.colmetadata.maxbytesize", "Max byte size");
    TD_COLMETADATA_OWNINGSCHEMA = string("tds.colmetadata.owningschema", "Owning schema name");
    TD_COLMETADATA_OWNINGSCHEMA_LENGTH = uint("tds.colmetadata.owningschema_length", "Owning schema name length");
    TD_COLMETADATA_PRECISION = uint("tds.colmetadata.precision", "Precision");
    TD_COLMETADATA_RESULTS_TOKEN_FLAGS = hex("tds.colmetadata.results_token_flags", "Flags", 4);
    TD_COLMETADATA_RESULTS_TOKEN_TYPE = uint("tds.colmetadata.results_token_type", "Type").vals(&[(31,"NULLTYPE - Null (no data associated with this type)"),(34,"IMAGETYPE - Image"),(35,"TEXTTYPE - Text"),(36,"GUIDTYPE - UniqueIdentifier"),(37,"VARBINARYTYPE - VarBinary (TDS 4/5)"),(38,"INTNTYPE"),(39,"VARCHARTYPE - VarChar (TDS 4/5)"),(40,"DATENTYPE - (introduced in TDS 7.3)"),(41,"TIMENTYPE - (introduced in TDS 7.3)"),(42,"DATETIME2NTYPE - (introduced in TDS 7.3)"),(43,"DATETIMEOFFSETNTYPE - (introduced in TDS 7.3)"),(45,"BINARYTYPE - Binary (TDS 4/5)"),(47,"CHARTYPE - Char (TDS 4/5)"),(48,"INT1TYPE - TinyInt (1 byte data representation)"),(50,"BITTYPE - Bit (1 byte data representation)"),(52,"INT2TYPE - SmallInt (2 byte data representation)"),(55,"DECIMALTYPE - Decimal (TDS 4/5)"),(56,"INT4TYPE - Int (4 byte data representation)"),(58,"DATETIME4TYPE - SmallDateTime (4 byte data representation)"),(59,"FLT4TYPE - Real (4 byte data representation)"),(60,"MONEYTYPE - Money (8 byte data representation)"),(61,"DATETIMETYPE - DateTime (8 byte data representation)"),(62,"FLT8TYPE - Float (8 byte data representation)"),(63,"NUMERICTYPE - Numeric (TDS 4/5)"),(98,"SSVARIANTTYPE - Sql_Variant (introduced in TDS 7.2)"),(99,"NTEXTTYPE - NText"),(104,"BITNTYPE"),(106,"DECIMALNTYPE - Decimal"),(108,"NUMERICNTYPE - Numeric"),(109,"FLTNTYPE"),(110,"MONEYNTYPE"),(111,"DATETIMNTYPE"),(122,"MONEY4TYPE - SmallMoney (4 byte data representation)"),(127,"INT8TYPE - BigInt (8 byte data representation)"),(165,"BIGVARBINTYPE - VarBinary"),(167,"BIGVARCHRTYPE - VarChar"),(173,"BIGBINARYTYPE - Binary"),(175,"BIGCHARTYPE - Char"),(231,"NVARCHARTYPE - NVarChar"),(239,"NCHARTYPE - NChar"),(240,"UDTTYPE - CLR-UDT (introduced in TDS 7.2)"),(241,"XMLTYPE - XML (introduced in TDS 7.2)")]);
    TD_COLMETADATA_SCALE = uint("tds.colmetadata.scale", "Scale");
    TD_COLMETADATA_SCHEMANAME = string("tds.colmetadata.schemaname", "Schema name");
    TD_COLMETADATA_SCHEMANAME_LENGTH = uint("tds.colmetadata.schemaname_length", "Schema name length");
    TD_COLMETADATA_TABLE_NAME = string("tds.colmetadata.table_name", "Table name");
    TD_COLMETADATA_TABLE_NAME_LENGTH = uint("tds.colmetadata.table_name_length", "Table name length");
    TD_COLMETADATA_TABLE_NAME_PARTS = uint("tds.colmetadata.table_name_parts", "Table name parts");
    TD_COLMETADATA_TYPE_SIZE = uint("tds.colmetadata.type_size", "Type size");
    TD_COLMETADATA_TYPENAME = string("tds.colmetadata.typename", "Type name");
    TD_COLMETADATA_TYPENAME_LENGTH = uint("tds.colmetadata.typename_length", "Type name length");
    TD_COLMETADATA_USERTYPE = uint("tds.colmetadata.usertype", "Usertype");
    TD_COLMETADATA_XMLSCHEMACOLLECTION = string("tds.colmetadata.xmlschemacollection", "XML schema collection");
    TD_COLMETADATA_XMLSCHEMACOLLECTION_LENGTH = uint("tds.colmetadata.xmlschemacollection_length", "XML schema collection length");
    TD_DONE = none("tds.done", "Token - Done");
    TD_DONE_CURCMD = hex("tds.done.curcmd", "Operation", 4);
    TD_DONE_DONEROWCOUNT = uint("tds.done.donerowcount", "Row count");
    TD_DONE_DONEROWCOUNT64 = uint("tds.done.donerowcount64", "Row count");
    TD_DONE_STATUS = hex("tds.done.status", "Status flags", 4);
    TD_DONE_STATUS_ATTN = boolean("tds.done.status.attn", "Acknowledge ATTN");
    TD_DONE_STATUS_COUNT = boolean("tds.done.status.count", "Row count valid");
    TD_DONE_STATUS_ERROR = boolean("tds.done.status.error", "Error");
    TD_DONE_STATUS_EVENT = boolean("tds.done.status.event", "Event");
    TD_DONE_STATUS_INXACT = boolean("tds.done.status.inxact", "In Transaction");
    TD_DONE_STATUS_MORE = boolean("tds.done.status.more", "More");
    TD_DONE_STATUS_PROC = boolean("tds.done.status.proc", "Procedure");
    TD_DONE_STATUS_RPCINBATCH = boolean("tds.done.status.rpcinbatch", "RPC in batch");
    TD_DONE_STATUS_SRVERROR = boolean("tds.done.status.srverror", "Server Error");
    TD_DONEINPROC = none("tds.doneinproc", "Token - DoneInProc");
    TD_DONEINPROC_CURCMD = hex("tds.doneinproc.curcmd", "Operation", 4);
    TD_DONEINPROC_DONEROWCOUNT = uint("tds.doneinproc.donerowcount", "Row count");
    TD_DONEINPROC_DONEROWCOUNT64 = uint("tds.doneinproc.donerowcount64", "Row count");
    TD_DONEINPROC_STATUS = hex("tds.doneinproc.status", "Status flags", 4);
    TD_DONEPROC = none("tds.doneproc", "Token - DoneProc");
    TD_DONEPROC_CURCMD = hex("tds.doneproc.curcmd", "Operation", 4);
    TD_DONEPROC_DONEROWCOUNT = uint("tds.doneproc.donerowcount", "Row count");
    TD_DONEPROC_DONEROWCOUNT64 = uint("tds.doneproc.donerowcount64", "Row count");
    TD_DONEPROC_STATUS = hex("tds.doneproc.status", "Status flags", 4);
    TD_ENVCHANGE = none("tds.envchange", "Token - EnvChange");
    TD_ENVCHANGE_COLLATE_CHARSET_ID = uint("tds.envchange.collate_charset_id", "Collate charset ID");
    TD_ENVCHANGE_COLLATE_CODEPAGE = uint("tds.envchange.collate_codepage", "Collate codepage");
    TD_ENVCHANGE_COLLATE_FLAGS = hex("tds.envchange.collate_flags", "Collate flags", 4);
    TD_ENVCHANGE_LENGTH = uint("tds.envchange.length", "Token length");
    TD_ENVCHANGE_NEWVALUE = bytes("tds.envchange.newvalue", "New Value");
    TD_ENVCHANGE_NEWVALUE_LENGTH = uint("tds.envchange.newvalue_length", "New Value Length");
    TD_ENVCHANGE_NEWVALUE_STRING = string("tds.envchange.newvalue_string", "New Value");
    TD_ENVCHANGE_OLDVALUE = bytes("tds.envchange.oldvalue", "Old Value");
    TD_ENVCHANGE_OLDVALUE_LENGTH = uint("tds.envchange.oldvalue_length", "Old Value Length");
    TD_ENVCHANGE_OLDVALUE_STRING = string("tds.envchange.oldvalue_string", "Old Value");
    TD_ENVCHANGE_TYPE = uint("tds.envchange.type", "Type").vals(&[(1,"Database"),(2,"Language"),(3,"Character set"),(4,"Packet size"),(5,"Unicode data sorting local id"),(6,"Unicode data sorting comparison flags"),(7,"SQL Collation"),(8,"Begin Transaction (described in [MSDN-BEGIN])"),(9,"Commit Transaction (described in [MSDN-COMMIT])"),(10,"Rollback Transaction"),(11,"Enlist DTC Transaction"),(12,"Defect Transaction"),(13,"Database Mirroring Partner"),(15,"Promote Transaction"),(16,"Transaction Manager Address"),(17,"Transaction Ended"),(18,"Reset connection acknowledgement"),(19,"User instance name"),(20,"Routing information")]);
    TD_ERROR = none("tds.error", "Token - Error");
    TD_ERROR_CLASS = uint("tds.error.class", "Class (Severity)");
    TD_ERROR_LENGTH = uint("tds.error.length", "Token length");
    TD_ERROR_LINENUMBER = uint("tds.error.linenumber", "Line number");
    TD_ERROR_MSGTEXT = string("tds.error.msgtext", "Error message");
    TD_ERROR_MSGTEXT_LENGTH = uint("tds.error.msgtext_length", "Error message length");
    TD_ERROR_NUMBER = uint("tds.error.number", "SQL Error Number");
    TD_ERROR_PROCNAME = string("tds.error.procname", "Process name");
    TD_ERROR_PROCNAME_LENGTH = uint("tds.error.procname_length", "Process name length");
    TD_ERROR_SERVERNAME = string("tds.error.servername", "Server name");
    TD_ERROR_SERVERNAME_LENGTH = uint("tds.error.servername_length", "Server name length");
    TD_ERROR_STATE = uint("tds.error.state", "State");
    TD_FEATUREEXTACK = none("tds.featureextack", "Token - FeatureExtAct");
    TD_FEATUREEXTACK_FEATURE = none("tds.featureextack.feature", "Feature");
    TD_FEATUREEXTACK_FEATUREACKDATA = bytes("tds.featureextack.featureackdata", "Feature data");
    TD_FEATUREEXTACK_FEATUREACKDATALEN = uint("tds.featureextack.featureackdatalen", "Feature length");
    TD_FEATUREEXTACK_FEATUREID = uint("tds.featureextack.featureid", "Feature ID").vals(&[(1,"SessionRecovery"),(2,"FedAuth"),(4,"ColumnEncryption"),(5,"GlobalTransactions"),(8,"AzureSQLSupport"),(9,"DataClassification"),(10,"UTF8Support"),(255,"Terminator")]);
    TD_INFO = none("tds.info", "Token - Info");
    TD_INFO_CLASS = uint("tds.info.class", "Class (Severity)");
    TD_INFO_LENGTH = uint("tds.info.length", "Token length");
    TD_INFO_LINENUMBER = uint("tds.info.linenumber", "Line number");
    TD_INFO_MSGTEXT = string("tds.info.msgtext", "Error message");
    TD_INFO_MSGTEXT_LENGTH = uint("tds.info.msgtext_length", "Error message length");
    TD_INFO_NUMBER = uint("tds.info.number", "SQL Error Number");
    TD_INFO_PROCNAME = string("tds.info.procname", "Process name");
    TD_INFO_PROCNAME_LENGTH = uint("tds.info.procname_length", "Process name length");
    TD_INFO_SERVERNAME = string("tds.info.servername", "Server name");
    TD_INFO_SERVERNAME_LENGTH = uint("tds.info.servername_length", "Server name length");
    TD_INFO_STATE = uint("tds.info.state", "State");
    TD_LENGTH = uint("tds.length", "Length");
    TD_LOGIN = none("tds.login", "Hostname length");
    TD_LOGIN_APPNAME = string("tds.login.appname", "Application name");
    TD_LOGIN_APPNAME_LENGTH = uint("tds.login.appname_length", "Application name length");
    TD_LOGIN_CHARSET = string("tds.login.charset", "Character set");
    TD_LOGIN_CHARSET_LENGTH = uint("tds.login.charset_length", "Character set name length");
    TD_LOGIN_HOSTNAME = string("tds.login.hostname", "Hostname");
    TD_LOGIN_HOSTNAME_LENGTH = uint("tds.login.hostname_length", "Hostname length");
    TD_LOGIN_HOSTPROCESS_LENGTH = uint("tds.login.hostprocess_length", "Host Process Id length");
    TD_LOGIN_LANGUAGE = string("tds.login.language", "Language");
    TD_LOGIN_LANGUAGE_LENGTH = uint("tds.login.language_length", "Language name length");
    TD_LOGIN_OPTION_CHAR = uint("tds.login.option.char", "Character set");
    TD_LOGIN_OPTION_DATE = uint("tds.login.option.date", "Long (8 byte) date format");
    TD_LOGIN_OPTION_FLOAT = uint("tds.login.option.float", "Double (8 byte) float format");
    TD_LOGIN_OPTION_INT2 = uint("tds.login.option.int2", "Short (2-byte) integer format");
    TD_LOGIN_OPTION_INT4 = uint("tds.login.option.int4", "Long (4-byte) integer format");
    TD_LOGIN_PACKETSIZE = string("tds.login.packetsize", "Packet size");
    TD_LOGIN_PACKETSIZE_LENGTH = uint("tds.login.packetsize_length", "Packet size length");
    TD_LOGIN_PASSWORD = string("tds.login.password", "Password");
    TD_LOGIN_PASSWORD_LENGTH = uint("tds.login.password_length", "Password length");
    TD_LOGIN_PID = string("tds.login.pid", "Host Process Id");
    TD_LOGIN_PROGNAME = string("tds.login.progname", "Program name");
    TD_LOGIN_PROGNAME_LENGTH = uint("tds.login.progname_length", "Program name length");
    TD_LOGIN_PROGVERSION = hex("tds.login.progversion", "Program version", 8);
    TD_LOGIN_PROTOVERSION = hex("tds.login.protoversion", "Protocol version", 8);
    TD_LOGIN_SERVERNAME_LENGTH = uint("tds.login.servername_length", "Server name length");
    TD_LOGIN_SERVNAME = string("tds.login.servname", "Server name");
    TD_LOGIN_USERNAME = string("tds.login.username", "Username");
    TD_LOGIN_USERNAME_LENGTH = uint("tds.login.username_length", "Username length");
    TD_LOGINACK = none("tds.loginack", "Token - LoginAck");
    TD_LOGINACK_INTERFACE = uint("tds.loginack.interface", "Interface");
    TD_LOGINACK_LENGTH = uint("tds.loginack.length", "Token length");
    TD_LOGINACK_PROGNAME = string("tds.loginack.progname", "Server name");
    TD_LOGINACK_PROGVERSION = uint("tds.loginack.progversion", "Server Version");
    TD_LOGINACK_TDSVERSION = hex("tds.loginack.tdsversion", "TDS version", 8);
    TD_NBCROW = none("tds.nbcrow", "Token - NBCRow");
    TD_OFFSET = none("tds.offset", "Token - Offset");
    TD_OFFSET_ID = uint("tds.offset.id", "Offset ID");
    TD_OFFSET_LEN = uint("tds.offset.len", "Offset length");
    TD_ORDER = none("tds.order", "Token - Order");
    TD_ORDER_COLNUM = uint("tds.order.colnum", "Order column");
    TD_ORDER_LENGTH = uint("tds.order.length", "Token length");
    TD_PACKET_NUMBER = uint("tds.packet_number", "Packet Number");
    TD_PRELOGIN = none("tds.prelogin", "Pre-Login Message");
    TD_PRELOGIN_OPTION_ENCRYPTION = uint("tds.prelogin.option.encryption", "Encryption").vals(&[(0,"Encryption is available but off"),(1,"Encryption is available and on"),(2,"Encryption is not available"),(3,"Encryption is required")]);
    TD_PRELOGIN_OPTION_FEDAUTHREQUIRED = uint("tds.prelogin.option.fedauthrequired", "FedAuthRequired");
    TD_PRELOGIN_OPTION_INSTOPT = string("tds.prelogin.option.instopt", "InstOpt");
    TD_PRELOGIN_OPTION_LENGTH = uint("tds.prelogin.option.length", "Option length");
    TD_PRELOGIN_OPTION_MARS = uint("tds.prelogin.option.mars", "MARS").vals(&[(0,"Off"),(1,"On")]);
    TD_PRELOGIN_OPTION_NONCEOPT = bytes("tds.prelogin.option.nonceopt", "NonceOpt");
    TD_PRELOGIN_OPTION_OFFSET = uint("tds.prelogin.option.offset", "Option offset");
    TD_PRELOGIN_OPTION_SUBBUILD = uint("tds.prelogin.option.subbuild", "Sub-build");
    TD_PRELOGIN_OPTION_THREADID = uint("tds.prelogin.option.threadid", "ThreadID");
    TD_PRELOGIN_OPTION_TOKEN = uint("tds.prelogin.option.token", "Option Token").vals(&[(0,"Version"),(1,"Encryption"),(2,"InstOpt"),(3,"ThreadID"),(4,"MARS"),(5,"TraceID"),(6,"FedAuthRequired"),(7,"NonceOpt"),(255,"Terminator")]);
    TD_PRELOGIN_OPTION_TRACEID = bytes("tds.prelogin.option.traceid", "TraceID");
    TD_PRELOGIN_OPTION_VERSION = uint("tds.prelogin.option.version", "Version");
    TD_PROCID = none("tds.procid", "Token - Procid");
    TD_PROCID_VALUE = bytes("tds.procid.value", "Procid Value");
    TD_QUERY = string("tds.query", "Query");
    TD_RETURNSTATUS = none("tds.returnstatus", "Token - ReturnStatus");
    TD_RETURNSTATUS_VALUE = uint("tds.returnstatus.value", "Value");
    TD_ROW = none("tds.row", "Token - Row");
    TD_ROW_FIELD = none("tds.row.field", "Field");
    TD_RPC = none("tds.rpc", "Remote Procedure Call");
    TD_RPC_NAME = string("tds.rpc.name", "Procedure name");
    TD_RPC_NAME_LENGTH = uint("tds.rpc.name_length", "Procedure name length");
    TD_RPC_OPTIONS = hex("tds.rpc.options", "Option flags", 4);
    TD_RPC_OPTIONS_NO_METADATA = boolean("tds.rpc.options.no_metadata", "No metadata");
    TD_RPC_OPTIONS_REUSE_METADATA = boolean("tds.rpc.options.reuse_metadata", "Reuse metadata");
    TD_RPC_OPTIONS_WITH_RECOMP = boolean("tds.rpc.options.with_recomp", "With recompile");
    TD_RPC_PARAMETER = none("tds.rpc.parameter", "Parameter");
    TD_RPC_PARAMETER_NAME = string("tds.rpc.parameter.name", "Name");
    TD_RPC_PARAMETER_NAME_LENGTH = uint("tds.rpc.parameter.name_length", "Name length");
    TD_RPC_PARAMETER_STATUS = hex("tds.rpc.parameter.status", "Status flags", 2);
    TD_RPC_PARAMETER_STATUS_BY_REF = boolean("tds.rpc.parameter.status.by_ref", "By reference");
    TD_RPC_PARAMETER_STATUS_DEFAULT = boolean("tds.rpc.parameter.status.default", "Default value");
    TD_RPC_PARAMETER_VALUE = none("tds.rpc.parameter.value", "Value");
    TD_RPC_PROC_ID = uint("tds.rpc.proc_id", "Stored procedure ID").vals(&[(1,"sp_cursor"),(2,"sp_cursoropen"),(3,"sp_cursorprepare"),(4,"sp_cursorexecute"),(5,"sp_cursorprepexec"),(6,"sp_cursorunprepare"),(7,"sp_cursorfetch"),(8,"sp_cursoroption"),(9,"sp_cursorclose"),(10,"sp_executesql"),(11,"sp_prepare"),(12,"sp_execute"),(13,"sp_prepexec"),(14,"sp_prepexecrpc"),(15,"sp_unprepare")]);
    TD_RPC_SEPARATOR = uint("tds.rpc.separator", "RPC batch separator").vals(&[(0x80,"Batch flag"),(0xff,"Batch flag 7.2"),(0xfe,"No exec flag")]);
    TD_SESSIONSTATE = none("tds.sessionstate", "Token - Session state");
    TD_SESSIONSTATE_LENGTH = uint("tds.sessionstate.length", "Token length");
    TD_SESSIONSTATE_SEQNO = uint("tds.sessionstate.seqno", "Sequence number");
    TD_SESSIONSTATE_STATEID = uint("tds.sessionstate.stateid", "State ID");
    TD_SESSIONSTATE_STATELEN = uint("tds.sessionstate.statelen", "State Length");
    TD_SESSIONSTATE_STATEVALUE = bytes("tds.sessionstate.statevalue", "State Value");
    TD_SESSIONSTATE_STATUS = uint("tds.sessionstate.status", "Status");
    TD_SSPI = none("tds.sspi", "Token - SSPI");
    TD_STATUS = hex("tds.status", "Status", 2);
    TD_STATUS_EOM = boolean("tds.status.eom", "End of message");
    TD_STATUS_EVENT_NOTIF = boolean("tds.status.event_notif", "Event notification");
    TD_STATUS_IGNORE = boolean("tds.status.ignore", "Ignore this event");
    TD_STATUS_RESET_CONN = boolean("tds.status.reset_conn", "Reset connection");
    TD_STATUS_RESET_CONN_SKIP_TRAN = boolean("tds.status.reset_conn_skip_tran", "Reset connection keeping transaction state");
    TD_TRANSMGR = uint("tds.transmgr", "Transaction Manager Request").vals(&[(0,"TM_GET_DTC_ADDRESS"),(1,"TM_PROPAGATE_XACT"),(5,"TM_BEGIN_XACT"),(6,"TM_PROMOTE_XACT"),(7,"TM_COMMIT_XACT"),(8,"TM_ROLLBACK_XACT"),(9,"TM_SAVE_XACT")]);
    TD_TRANSMGR_PAYLOAD = none("tds.transmgr.payload", "Payload");
    TD_TYPE = uint("tds.type", "Type").vals(&[(1,"SQL batch"),(2,"TDS4/5 login"),(3,"Remote Procedure Call"),(4,"Response"),(5,"Unused"),(6,"Attention"),(7,"Bulk load data"),(8,"Federated Authentication Token"),(14,"Transaction Manager Request"),(15,"TDS5 query"),(16,"TDS7 login"),(17,"SSPI message"),(18,"TDS7 pre-login message")]);
    TD_TYPE_INFO = none("tds.type_info", "Type info");
    TD_TYPE_INFO_COLLATION = none("tds.type_info.collation", "Collation");
    TD_TYPE_INFO_COLLATION_BINARY = boolean("tds.type_info.collation.binary", "Binary");
    TD_TYPE_INFO_COLLATION_IGNORE_ACCENT = boolean("tds.type_info.collation.ignore_accent", "Ignore accent");
    TD_TYPE_INFO_COLLATION_IGNORE_CASE = boolean("tds.type_info.collation.ignore_case", "Ignore case");
    TD_TYPE_INFO_COLLATION_IGNORE_KANA = boolean("tds.type_info.collation.ignore_kana", "Ignore kana");
    TD_TYPE_INFO_COLLATION_IGNORE_WIDTH = boolean("tds.type_info.collation.ignore_width", "Ignore width");
    TD_TYPE_INFO_COLLATION_LCID = hex("tds.type_info.collation.lcid", "LCID", 8);
    TD_TYPE_INFO_COLLATION_SORTID = uint("tds.type_info.collation.sortid", "SortId");
    TD_TYPE_INFO_COLLATION_VERSION = uint("tds.type_info.collation.version", "Version");
    TD_TYPE_INFO_PRECISION = uint("tds.type_info.precision", "Precision");
    TD_TYPE_INFO_SCALE = uint("tds.type_info.scale", "Scale");
    TD_TYPE_INFO_TYPE = hex("tds.type_info.type", "Type", 2);
    TD_TYPE_INFO_VARLEN = uint("tds.type_info.varlen", "Maximal length");
    TD_TYPE_VARBYTE_DATA_BOOL = boolean("tds.type_varbyte.data.bool", "Data");
    TD_TYPE_VARBYTE_DATA_BYTES = bytes("tds.type_varbyte.data.bytes", "Data");
    TD_TYPE_VARBYTE_DATA_DATETIME = time("tds.type_varbyte.data.datetime", "Data");
    TD_TYPE_VARBYTE_DATA_FLOAT = float("tds.type_varbyte.data.float", "Data");
    TD_TYPE_VARBYTE_DATA_GUID = string("tds.type_varbyte.data.guid", "Data");
    TD_TYPE_VARBYTE_DATA_INT = int("tds.type_varbyte.data.int", "Data");
    TD_TYPE_VARBYTE_DATA_INT64 = int("tds.type_varbyte.data.int64", "Data");
    TD_TYPE_VARBYTE_DATA_NULL = none("tds.type_varbyte.data.null", "Data: NULL");
    TD_TYPE_VARBYTE_DATA_SIGN = boolean("tds.type_varbyte.data.sign", "Sign");
    TD_TYPE_VARBYTE_DATA_STRING = string("tds.type_varbyte.data.string", "Data");
    TD_TYPE_VARBYTE_DATA_TEXT_TS = bytes("tds.type_varbyte.data.text_ts", "Data Text timestamp");
    TD_TYPE_VARBYTE_DATA_TEXTPTR = bytes("tds.type_varbyte.data.textptr", "Data Textptr");
    TD_TYPE_VARBYTE_DATA_TIME = duration("tds.type_varbyte.data.time", "Time");
    TD_TYPE_VARBYTE_DATA_UINT_BYTES = uint("tds.type_varbyte.data.uint_bytes", "Data");
    TD_TYPE_VARBYTE_DATA_UINT_STRING = uint("tds.type_varbyte.data.uint_string", "Data");
    TD_TYPE_VARBYTE_LENGTH = uint("tds.type_varbyte.length", "Length");
    TD_TYPE_VARBYTE_PLP_CHUNK = bytes("tds.type_varbyte.plp_chunk", "PLP chunk");
    TD_TYPE_VARBYTE_PLP_CHUNK_LEN = uint("tds.type_varbyte.plp_chunk_len", "PLP chunk length");
    TD_TYPE_VARBYTE_PLP_LEN = int("tds.type_varbyte.plp_len", "PLP length");
    TD_TYPE_VARBYTE_TEXTPTR_LEN = uint("tds.type_varbyte.textptr_len", "Data Textptr Len");
    TD_UNKNOWN_TDS_PACKET = bytes("tds.unknown_tds_packet", "TDS Packet");
    TD_UNKNOWN_TDS_TOKEN = none("tds.unknown_tds_token", "Token - Unknown");
    TD_WINDOW = uint("tds.window", "Window");
    TN = proto("tns", "Transparent Network Substrate Protocol", "TNS");
    TN_ABORT_DATA = string("tns.abort_data", "Abort Data");
    TN_ABORT_REASON_SYSTEM = hex("tns.abort_reason_system", "Abort Reason (User)", 2);
    TN_ABORT_REASON_USER = hex("tns.abort_reason_user", "Abort Reason (User)", 2);
    TN_ACCEPT_DATA = string("tns.accept_data", "Accept Data");
    TN_ACCEPT_DATA_LENGTH = uint("tns.accept_data_length", "Accept Data Length");
    TN_ACCEPT_DATA_OFFSET = uint("tns.accept_data_offset", "Offset to Accept Data");
    TN_COMPAT_VERSION = uint("tns.compat_version", "Version (Compatible)");
    TN_CONNECT_DATA = string("tns.connect_data", "Connect Data");
    TN_CONNECT_DATA_NEXT_PACKET = none("tns.connect_data.next_packet", "Long Connect Data (> 221 bytes) carried in subsequent Data packet");
    TN_CONNECT_DATA_LENGTH = uint("tns.connect_data_length", "Length of Connect Data");
    TN_CONNECT_DATA_MAX = uint("tns.connect_data_max", "Maximum Receivable Connect Data");
    TN_CONNECT_DATA_OFFSET = uint("tns.connect_data_offset", "Offset to Connect Data");
    TN_CONNECT_FLAGS_ENABLENA = boolean("tns.connect_flags.enablena", "NA services enabled");
    TN_CONNECT_FLAGS_ICHG = boolean("tns.connect_flags.ichg", "Interchange is involved");
    TN_CONNECT_FLAGS_NALINK = boolean("tns.connect_flags.nalink", "NA services linked in");
    TN_CONNECT_FLAGS_NAREQ = boolean("tns.connect_flags.nareq", "NA services required");
    TN_CONNECT_FLAGS_WANTNA = boolean("tns.connect_flags.wantna", "NA services wanted");
    TN_CONNECT_FLAGS0 = hex("tns.connect_flags0", "Connect Flags 0", 2);
    TN_CONNECT_FLAGS1 = hex("tns.connect_flags1", "Connect Flags 1", 2);
    TN_CONTROL_CMD = hex("tns.control.cmd", "Control Command", 4);
    TN_CONTROL_DATA = bytes("tns.control.data", "Control Data");
    TN_DATA_DESCRIPTOR_ROW_COUNT = uint("tns.data_descriptor.row_count", "Row Count");
    TN_DATA_DESCRIPTOR_ROW_SIZE = uint("tns.data_descriptor.row_size", "Row Size");
    TN_DATA_FLAG = hex("tns.data_flag", "Data Flag", 4);
    TN_DATA_FLAG_C = boolean("tns.data_flag.c", "Confirmation");
    TN_DATA_FLAG_DIC = boolean("tns.data_flag.dic", "Do Immediate Confirmation");
    TN_DATA_FLAG_EOF = boolean("tns.data_flag.eof", "End of File");
    TN_DATA_FLAG_MORE = boolean("tns.data_flag.more", "More Data to Come");
    TN_DATA_FLAG_RC = boolean("tns.data_flag.rc", "Request Confirmation");
    TN_DATA_FLAG_RESERVED = boolean("tns.data_flag.reserved", "Reserved");
    TN_DATA_FLAG_RTS = boolean("tns.data_flag.rts", "Request To Send");
    TN_DATA_FLAG_SEND = boolean("tns.data_flag.send", "Send Token");
    TN_DATA_FLAG_SNTT = boolean("tns.data_flag.sntt", "Send NT Trailer");
    TN_DATA_ID = hex("tns.data_id", "Data ID", 8).vals(&[(1,"Set Protocol"),(2,"Set Datatypes"),(3,"User OCI Functions"),(4,"Return Status"),(6,"Row Transfer Header"),(7,"Row Transfer Data"),(8,"Return OPI Parameter"),(9,"Function Complete"),(11,"Sending I/O Vec only for fast UPI"),(13,"Invoke user callback"),(14,"LOB/FILE data follows"),(15,"Warning messages - may be a set of them"),(16,"Describe Information"),(17,"Piggy back function follow"),(19,"Flush Out Bind data in DML/w RETURN when error"),(0xdeadbeef,"Secure Network Services")]);
    TN_DATA_LENGTH = uint("tns.data_length", "Data Length");
    TN_DATA_OCI_ID = hex("tns.data_oci.id", "Call ID", 2).vals(&[(4,"Execute a Row"),(5,"Fetch a Row"),(9,"Logoff off of Oracle"),(14,"Commit"),(15,"Rollback"),(0x3b,"Get Oracle version-date string in new format"),(0x4e,"Execute and Fetch"),(0x5e,"Bundled execution call (V7)"),(0x60,"LOB and FILE related calls"),(0x67,"Transaction start, attach, detach"),(0x68,"Transaction commit, rollback, recover"),(0x69,"Cursor close all"),(0x73,"Generic authentication call"),(0x76,"Get the session key"),(0x79,"AQ Enqueue"),(0x7a,"AQ Dequeue"),(0x87,"Client ID propagation"),(0x91,"AQ batch enqueue dequeue"),(0x9a,"Key/Value pair"),(0xa3,"Session RLS")]);
    TN_DATA_PIGGYBACK_ID = hex("tns.data_piggyback.id", "Call ID", 2).vals(&[(0x60,"LOB and FILE related calls"),(0x69,"Cursor close all"),(0x87,"Client ID propagation"),(0x9a,"Key/Value pair")]);
    TN_DATA_SETP_REQ_ACC_VERS = uint("tns.data_setp_req.acc_vers", "Accepted Version");
    TN_DATA_SETP_REQ_CLI_PLAT = string("tns.data_setp_req.cli_plat", "Client Platform");
    TN_DATA_SETP_RESP_BANNER = string("tns.data_setp_resp.banner", "Server Banner");
    TN_DATA_SETP_RESP_VERSION = uint("tns.data_setp_resp.version", "Version");
    TN_DATA_SNS_CLI_VERS = uint("tns.data_sns.cli_vers", "Client Version");
    TN_DATA_SNS_SRV_VERS = uint("tns.data_sns.srv_vers", "Server Version");
    TN_DATA_SNS_SRVCNT = uint("tns.data_sns.srvcnt", "Services");
    TN_HEADER_CHECKSUM = hex("tns.header_checksum", "Header Checksum", 4);
    TN_LENGTH = uint("tns.length", "Packet Length");
    TN_LINE_TURNAROUND = uint("tns.line_turnaround", "Line Turnaround Value");
    TN_MARKER_DATABYTE = hex("tns.marker.databyte", "Marker Data Byte", 2);
    TN_MARKER_TYPE = hex("tns.marker.type", "Marker Type", 2).vals(&[(0,"Data Marker - 0 Data Bytes"),(1,"Data Marker - 1 Data Bytes"),(2,"Attention Marker")]);
    TN_MAX_TDU_SIZE = uint("tns.max_tdu_size", "Maximum Transmission Data Unit Size");
    TN_NT_PROTO_CHARACTERISTICS = hex("tns.nt_proto_characteristics", "NT Protocol Characteristics", 4);
    TN_NTP_FLAG_ASIO = boolean("tns.ntp_flag.asio", "ASync IO Supported");
    TN_NTP_FLAG_CBIO = boolean("tns.ntp_flag.cbio", "Callback IO supported");
    TN_NTP_FLAG_CREL = boolean("tns.ntp_flag.crel", "Confirmed release");
    TN_NTP_FLAG_DFIO = boolean("tns.ntp_flag.dfio", "Full duplex IO supported");
    TN_NTP_FLAG_DTEST = boolean("tns.ntp_flag.dtest", "Data test");
    TN_NTP_FLAG_GRANT = boolean("tns.ntp_flag.grant", "Can grant connection to another");
    TN_NTP_FLAG_HANDOFF = boolean("tns.ntp_flag.handoff", "Can handoff connection to another");
    TN_NTP_FLAG_HANGON = boolean("tns.ntp_flag.hangon", "Hangon to listener connect");
    TN_NTP_FLAG_PIO = boolean("tns.ntp_flag.pio", "Packet oriented IO");
    TN_NTP_FLAG_SIGIO = boolean("tns.ntp_flag.sigio", "Generate SIGIO signal");
    TN_NTP_FLAG_SIGPIPE = boolean("tns.ntp_flag.sigpipe", "Generate SIGPIPE signal");
    TN_NTP_FLAG_SIGURG = boolean("tns.ntp_flag.sigurg", "Generate SIGURG signal");
    TN_NTP_FLAG_SRUN = boolean("tns.ntp_flag.srun", "Spawner running");
    TN_NTP_FLAG_TDUIO = boolean("tns.ntp_flag.tduio", "TDU based IO");
    TN_NTP_FLAG_TESTOP = boolean("tns.ntp_flag.testop", "Test operation");
    TN_NTP_FLAG_URGENTIO = boolean("tns.ntp_flag.urgentio", "Urgent IO supported");
    TN_PACKET_CHECKSUM = hex("tns.packet_checksum", "Packet Checksum", 4);
    TN_REDIRECT_DATA = string("tns.redirect_data", "Redirect Data");
    TN_REDIRECT_DATA_LENGTH = uint("tns.redirect_data_length", "Redirect Data Length");
    TN_REFUSE_DATA = string("tns.refuse_data", "Refuse Data");
    TN_REFUSE_DATA_LENGTH = uint("tns.refuse_data_length", "Refuse Data Length");
    TN_REFUSE_REASON_SYSTEM = hex("tns.refuse_reason_system", "Refuse Reason (System)", 2);
    TN_REFUSE_REASON_USER = hex("tns.refuse_reason_user", "Refuse Reason (User)", 2);
    TN_REQUEST = boolean("tns.request", "Request");
    TN_RESERVED_BYTE = bytes("tns.reserved_byte", "Reserved Byte");
    TN_RESPONSE = boolean("tns.response", "Response");
    TN_SDU_SIZE = uint("tns.sdu_size", "Session Data Unit Size");
    TN_SERVICE_OPTIONS = hex("tns.service_options", "Service Options", 4);
    TN_SO_FLAG_AP = boolean("tns.so_flag.ap", "Attention Processing");
    TN_SO_FLAG_BCONN = boolean("tns.so_flag.bconn", "Broken Connect Notify");
    TN_SO_FLAG_DC1 = boolean("tns.so_flag.dc1", "Don't Care");
    TN_SO_FLAG_DC2 = boolean("tns.so_flag.dc2", "Don't Care");
    TN_SO_FLAG_DIO = boolean("tns.so_flag.dio", "Direct IO to Transport");
    TN_SO_FLAG_FD = boolean("tns.so_flag.fd", "Full Duplex");
    TN_SO_FLAG_HC = boolean("tns.so_flag.hc", "Header Checksum");
    TN_SO_FLAG_HD = boolean("tns.so_flag.hd", "Half Duplex");
    TN_SO_FLAG_PC = boolean("tns.so_flag.pc", "Packet Checksum");
    TN_SO_FLAG_RA = boolean("tns.so_flag.ra", "Can Receive Attention");
    TN_SO_FLAG_SA = boolean("tns.so_flag.sa", "Can Send Attention");
    TN_TRACE_CF1 = hex("tns.trace_cf1", "Trace Cross Facility Item 1", 8);
    TN_TRACE_CF2 = hex("tns.trace_cf2", "Trace Cross Facility Item 2", 8);
    TN_TRACE_CID = hex("tns.trace_cid", "Trace Unique Connection ID", 16);
    TN_TYPE = uint("tns.type", "Packet Type").vals(&[(1,"Connect"),(2,"Accept"),(3,"Acknowledge"),(4,"Refuse"),(5,"Redirect"),(6,"Data"),(7,"Null"),(9,"Abort"),(11,"Resend"),(12,"Marker"),(13,"Attention"),(14,"Control"),(15,"Data Descriptor")]);
    TN_VALUE_OF_ONE = bytes("tns.value_of_one", "Value of 1 in Hardware");
    TN_VERSION = uint("tns.version", "Version");
}
static TD_BODY: Field = bytes("tds.x.body", "");
static TD_VER: Field = uint("tds.x.version", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&TD, tds).on(&[On(Tcp, 1433), On(Tcp, 2433)]).heur(is_tds).decoder(|| Box::new(Tds::default())),
    // Elsewhere only a login or pre-login that starts the connection counts.
    Dissector::new(&TD, tds).on(&[HeurTcp]).heur(is_tds_login).decoder(|| Box::new(Tds::default())),
    Dissector::new(&TN, tns).on(&[On(Tcp, 1521)]).heur(|d| d.len() < 8 || matches!(d[4], 1..=19) && tns_len(d) >= 8).frame(tns_frame),
    Dissector::new(&TN, tns).on(&[HeurTcp]).heur(is_tns_connect).frame(tns_frame),
] };

// ---- TDS ----
fn is_tds_login(d: &[u8]) -> bool {
    let Some(n) = be16(d, 2).map(|n| n as usize) else { return false }; if d.len() < 14 || d[1] > 1 || n < 14 || d.len() > n || d[4..6] != [0; 2] || d[7] != 0 { return false; }
    match d[0] { 0x12 => d[8] == 0 && be16(d, 9).is_some_and(|o| o >= 11 && o % 5 == 1 && 8 + o as usize <= n) && d[11..13] == [0, 6], 0x10 => le32(d, 8).is_some_and(|l| l as usize == n - 8 || n == 4096 && l > 4088) && d.len() > 16 && matches!(le32(d, 12), Some(0x7000_0000..=0x7500_0000)), _ => false }
}
fn is_tds(d: &[u8]) -> bool {
    if Tls::is(d) || d[0] == 0x53 && d.len() >= 16 && le32(d, 4).is_some_and(|n| (16..1 << 20).contains(&n)) && matches!(d[1], 1 | 2 | 4 | 8) { return d.len() >= 8; }
    d.len() >= 8 && matches!(d[0], 1..=8 | 14..=18) && d[1] < 0x20 && d[7] == 0 && be16(d, 2).is_some_and(|n| (8..=32768).contains(&n) && (d.len() <= n as usize || d[n as usize..].len() < 8 || matches!(d[n as usize], 1..=18))) && be16(d, 4).is_some()
}
#[derive(Default)]
struct Tds { tls: Tls, buf: [Vec<u8>; 2], ver: u32 }
impl Decoder for Tds {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if Tls::is(d) { return self.tls.frame(d, cx); }
        let smp = d[0] == 0x53; if smp { let f = fixed(d, 16, |d| le32(d, 4).filter(|n| (16..1 << 20).contains(n)).map(|n| n as usize)); let Frame::Pdu(n) = f else { return f }; if n > 24 && n <= d.len() { cx.meta.kv.push((&TD_VER, Val::U(self.ver as u64))); } return f; }
        let n = match be16(d, 2) { Some(n) => n as usize, None => return Frame::Need(8) }; if n < 8 || !matches!(d[0], 1..=31) { return Frame::Reject; } if d.len() < n { return Frame::Need(n); }
        let i = cx.dir as usize & 1; let body = &d[8..n];
        if self.buf[i].len() < 16 << 20 { self.buf[i].extend_from_slice(body); }
        if d[1] & 1 != 0 {
            let v = std::mem::take(&mut self.buf[i]);
            match d[0] { 16 => self.ver = le32(&v, 4).unwrap_or(0), 2 | 15 => self.ver = 0x0500_0000, 4 => if let Some(x) = login_version(&v) { self.ver = x; }, _ => {} }
            if v.len() != body.len() { cx.meta.kv.push((&TD_BODY, Val::Y(v.into()))); }
        }
        cx.meta.kv.push((&TD_VER, Val::U(self.ver as u64))); Frame::Pdu(n)
    }
}
/// The version a LoginAck token announces, when the response starts with length-prefixed tokens.
fn login_version(d: &[u8]) -> Option<u32> { let mut o = 0; loop { match *d.get(o)? { 0xad => return be32(d, o + 4), 0xe3 | 0xaa | 0xab | 0xed | 0xe5 | 0xe2 => o += 3 + le16(d, o + 1)? as usize, _ => return None } } }
#[derive(Clone, Copy)]
struct Ty7 { t: u8, size: usize, scale: u8 }
fn tds<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if Tls::show(cx, b) { return Ok(()); }
    if b.u8(0)? == 0x53 {
        cx.layer(&SP, b, 16); cx.be(&SP_SMID, b, 0, 1)?; let f = cx.be(&SP_FLAGS, b, 1, 1)?; cx.open(); cx.flags(b, 1, 1, &[(&SP_FLAGS_SYN, 1), (&SP_FLAGS_ACK, 2), (&SP_FLAGS_FIN, 4), (&SP_FLAGS_DATA, 8)])?; cx.close();
        let s = cx.le(&SP_SID, b, 2, 2)?; cx.le(&SP_LENGTH, b, 4, 4)?; cx.le(&SP_SEQNUM, b, 8, 4)?; cx.le(&SP_WNDW, b, 12, 4)?;
        info!(cx, "SID: {s}"); for (m, n) in [(1, "Syn"), (2, "Ack"), (4, "Fin"), (8, "Data")] { if f & m != 0 { info_add!(cx, ", {n}"); } }
        if b.len() < 24 { return Ok(()); } return tds_packet(cx, b.at(16));
    }
    tds_packet(cx, b)
}
fn tds_packet<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx); let ver = kv.u(&TD_VER).filter(|v| *v != 0).unwrap_or(0x7400_0004) as u32;
    cx.layer(&TD, b, b.len()); let t = cx.be(&TD_TYPE, b, 0, 1)?; let st = cx.be(&TD_STATUS, b, 1, 1)?;
    if cx.full() { let k = cx.nodes.len() - 1; for (m, n) in [(1, "End of message"), (2, "Ignore this event"), (4, "Event notification"), (8, "Reset connection"), (16, "Reset connection keeping transaction state")] { if st & m != 0 { append!(cx, k, ", {n}"); } } }
    cx.open(); cx.flags(b, 1, 1, &[(&TD_STATUS_EOM, 1), (&TD_STATUS_IGNORE, 2), (&TD_STATUS_EVENT_NOTIF, 4), (&TD_STATUS_RESET_CONN, 8), (&TD_STATUS_RESET_CONN_SKIP_TRAN, 16)])?; cx.close();
    cx.be(&TD_LENGTH, b, 2, 2)?; cx.be(&TD_CHANNEL, b, 4, 2)?; cx.be(&TD_PACKET_NUMBER, b, 6, 1)?; cx.be(&TD_WINDOW, b, 7, 1)?;
    match TD_TYPE.lookup(t) { Some(n) => info!(cx, "{n}"), None => info!(cx, "Unknown Packet Type: {t}") }
    let mut p = b.at(8); if st & 1 == 0 { info_add!(cx, " (Not last buffer)"); cx.data(p); return Ok(()); }
    if let Some(Val::Y(v)) = kv.get(&TD_BODY) { p = cx.source("Reassembled TDS", v); } if p.len() == 0 { return Ok(()); }
    match t {
        1 => { let o = headers(cx, p)?; cx.utf16(&TD_QUERY, p, o, p.len() - o)?; Ok(()) }
        3 => rpc(cx, p, ver), 4 => tokens(cx, p, ver), 16 => login7(cx, p), 17 => { super::winauth::blob(cx, p); Ok(()) } 18 => prelogin(cx, p),
        14 => { let o = headers(cx, p)?; cx.le(&TD_TRANSMGR, p, o, 2)?; if o + 2 < p.len() { cx.add(&TD_TRANSMGR_PAYLOAD, p, o + 2, p.len() - o - 2, Value::None); } Ok(()) }
        2 => login4(cx, p),
        _ => { cx.bytes(&TD_UNKNOWN_TDS_PACKET, p, 0, p.len())?; Ok(()) }
    }
}
fn prelogin<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.d[0] == 0x16 { if !cx.call_named("tls", b) { cx.data(b); } return Ok(()); }
    cx.add(&TD_PRELOGIN, b, 0, b.len(), Value::None); cx.open(); let mut o = 0;
    loop {
        let t = cx.be(&TD_PRELOGIN_OPTION_TOKEN, b, o, 1)?; if t == 255 { break; }
        cx.open(); let p = cx.be(&TD_PRELOGIN_OPTION_OFFSET, b, o + 1, 2)? as usize; let n = cx.be(&TD_PRELOGIN_OPTION_LENGTH, b, o + 3, 2)? as usize; o += 5;
        if n > 0 { match t {
            0 => { let v = b.be32(p)?; let s = cx.arena.alloc_str(&format!("{}.{}.{}", v >> 24, v >> 16 & 255, v & 0xffff)); let k = cx.be(&TD_PRELOGIN_OPTION_VERSION, b, p, 4)?; let _ = k; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Version: {s}"); } cx.le(&TD_PRELOGIN_OPTION_SUBBUILD, b, p + 4, 2)?; }
            1 => { cx.be(&TD_PRELOGIN_OPTION_ENCRYPTION, b, p, 1)?; } 2 => { cx.cstr(&TD_PRELOGIN_OPTION_INSTOPT, b, p)?; } 3 => { cx.be(&TD_PRELOGIN_OPTION_THREADID, b, p, 4)?; } 4 => { cx.be(&TD_PRELOGIN_OPTION_MARS, b, p, 1)?; }
            5 => { cx.bytes(&TD_PRELOGIN_OPTION_TRACEID, b, p, n)?; } 6 => { cx.be(&TD_PRELOGIN_OPTION_FEDAUTHREQUIRED, b, p, 1)?; } 7 => { cx.bytes(&TD_PRELOGIN_OPTION_NONCEOPT, b, p, n)?; } _ => {}
        } }
        cx.close();
    }
    cx.close(); Ok(())
}
fn login7<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    text!(cx, b, 0, b.len(), "TDS7 Login Packet"); cx.open(); text!(cx, b, 0, 36, "Login Packet Header"); cx.open();
    cx.le(&TD_7LOGIN_TOTAL_LEN, b, 0, 4)?; cx.le(&TD_7LOGIN_VERSION, b, 4, 4)?; cx.le(&TD_7LOGIN_PACKET_SIZE, b, 8, 4)?; cx.be(&TD_7LOGIN_CLIENT_VERSION, b, 12, 4)?;
    if cx.full() { let k = cx.nodes.len() - 1; let v = b.bytes(12, 4)?; label!(cx, k, "Client version: {}.{}.{}", v[3], v[2], u16::from_le_bytes([v[0], v[1]])); }
    cx.le(&TD_7LOGIN_CLIENT_PID, b, 16, 4)?; cx.le(&TD_7LOGIN_CONNECTION_ID, b, 20, 4)?;
    cx.be(&TD_7LOGIN_OPTION_FLAGS1, b, 24, 1)?; cx.be(&TD_7LOGIN_OPTION_FLAGS2, b, 25, 1)?; cx.be(&TD_7LOGIN_SQL_TYPE_FLAGS, b, 26, 1)?; cx.be(&TD_7LOGIN_RESERVED_FLAGS, b, 27, 1)?; cx.le(&TD_7LOGIN_TIME_ZONE, b, 28, 4)?; cx.le(&TD_7LOGIN_COLLATION, b, 32, 4)?; cx.close();
    text!(cx, b, 36, 36, "Lengths and offsets"); cx.open(); const N: [&str; 9] = ["Client Name", "Username", "Password", "App Name", "Server Name", "Unknown1", "Library Name", "Locale", "Database Name"];
    for (i, n) in N.iter().enumerate() { for (j, f, w) in [(0, &TD_7LOGIN_OFFSET, "offset"), (2, &TD_7LOGIN_LENGTH, "length")] { let v = cx.le(f, b, 36 + i * 4 + j, 2)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{n} {w}: {v}"); } } } cx.close();
    let fs: [Option<&'static Field>; 9] = [Some(&TD_7LOGIN_CLIENTNAME), Some(&TD_7LOGIN_USERNAME), None, Some(&TD_7LOGIN_APPNAME), Some(&TD_7LOGIN_SERVERNAME), None, Some(&TD_7LOGIN_LIBRARYNAME), Some(&TD_7LOGIN_LOCALE), Some(&TD_7LOGIN_DATABASENAME)];
    for (i, f) in fs.into_iter().enumerate() {
        let (o, n) = (b.le16(36 + i * 4)? as usize, b.le16(38 + i * 4)? as usize * 2); if n == 0 { continue; }
        if let Some(f) = f { cx.utf16(f, b, o, n)?; } else if i == 2 { let v: Vec<u8> = b.bytes(o, n)?.iter().map(|c| (c ^ 0xa5).rotate_left(4)).collect(); let s = cx.arena.alloc_str(&utf16s(&v)); cx.add_str(&TD_7LOGIN_PASSWORD, b, o, n, s); }
    }
    let (o, n) = (b.le16(78)? as usize, b.le16(80)? as usize); if n > 0 { super::winauth::blob(cx, b.sub(o, n)); } cx.close(); Ok(())
}
/// TDS 4.2/5.0 login record: fixed-width names each followed by their length.
fn login4<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.add(&TD_LOGIN, b, 0, b.len(), Value::None); cx.open();
    let s = |cx: &mut Cx<'a>, lf: &'static Field, f: &'static Field, o: usize, w: usize| -> R { let n = cx.be(lf, b, o + w, 1)? as usize; if n > 0 { cx.str(f, b, o, n.min(w))?; } Ok(()) };
    s(cx, &TD_LOGIN_HOSTNAME_LENGTH, &TD_LOGIN_HOSTNAME, 0, 30)?; s(cx, &TD_LOGIN_USERNAME_LENGTH, &TD_LOGIN_USERNAME, 31, 30)?; s(cx, &TD_LOGIN_PASSWORD_LENGTH, &TD_LOGIN_PASSWORD, 62, 30)?; s(cx, &TD_LOGIN_HOSTPROCESS_LENGTH, &TD_LOGIN_PID, 93, 30)?;
    for (i, f) in [&TD_LOGIN_OPTION_INT2, &TD_LOGIN_OPTION_INT4, &TD_LOGIN_OPTION_CHAR, &TD_LOGIN_OPTION_FLOAT, &TD_LOGIN_OPTION_DATE].into_iter().enumerate() { cx.be(f, b, 124 + i, 1)?; }
    s(cx, &TD_LOGIN_APPNAME_LENGTH, &TD_LOGIN_APPNAME, 140, 30)?; s(cx, &TD_LOGIN_SERVERNAME_LENGTH, &TD_LOGIN_SERVNAME, 171, 30)?;
    cx.be(&TD_LOGIN_PROTOVERSION, b, 458, 4)?; s(cx, &TD_LOGIN_PROGNAME_LENGTH, &TD_LOGIN_PROGNAME, 462, 10)?; cx.be(&TD_LOGIN_PROGVERSION, b, 473, 4)?; s(cx, &TD_LOGIN_LANGUAGE_LENGTH, &TD_LOGIN_LANGUAGE, 480, 30)?;
    if b.len() >= 563 { s(cx, &TD_LOGIN_CHARSET_LENGTH, &TD_LOGIN_CHARSET, 525, 30)?; s(cx, &TD_LOGIN_PACKETSIZE_LENGTH, &TD_LOGIN_PACKETSIZE, 557, 6)?; } cx.close(); Ok(())
}
/// The ALL_HEADERS block of TDS 7.2+ requests, if present.
fn headers<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R<usize> {
    let Some(t) = le32(b.d, 0).map(|n| n as usize) else { return Ok(0) }; if t < 10 || t > b.len() || t > 0x10000 || le32(b.d, 4).is_none_or(|n| n as usize + 4 > t || n < 6) { return Ok(0); }
    cx.add(&TD_ALL_HEADERS, b, 0, t, Value::None); cx.open(); cx.le(&TD_ALL_HEADERS_TOTAL_LENGTH, b, 0, 4)?; let mut o = 4;
    while o + 6 <= t { let n = b.le32(o)? as usize; text!(cx, b, o, n, "Header"); cx.open(); cx.le(&TD_ALL_HEADERS_HEADER_LENGTH, b, o, 4)?; if cx.le(&TD_ALL_HEADERS_HEADER_TYPE, b, o + 4, 2)? == 2 && n >= 18 { cx.le(&TD_ALL_HEADERS_HEADER_TRANS_DESCR, b, o + 6, 8)?; cx.le(&TD_ALL_HEADERS_HEADER_REQUEST_CNT, b, o + 14, 4)?; } cx.close(); if n < 6 { break; } o += n; }
    cx.close(); Ok(t)
}
/// Counted UTF-16 string with an 8- or 16-bit character count.
fn vstr<'a>(cx: &mut Cx<'a>, lf: &'static Field, f: &'static Field, b: Buf<'a>, o: usize, w: usize, unit: bool) -> R<(&'a str, usize)> {
    let n = cx.le(lf, b, o, w)? as usize; if unit && cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " character{}", if n == 1 { "" } else { "s" }); }
    let s = if n > 0 { cx.utf16(f, b, o + w, n * 2)? } else { "" }; Ok((s, o + w + n * 2))
}
fn rpc<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ver: u32) -> R {
    cx.add(&TD_RPC, b, 0, b.len(), Value::None); cx.open(); let mut o = headers(cx, b)?;
    while o < b.len() {
        let n = cx.le(&TD_RPC_NAME_LENGTH, b, o, 2)? as usize; o += 2; if n == 0xffff { cx.le(&TD_RPC_PROC_ID, b, o, 2)?; o += 2; } else { if n > 0 { cx.utf16(&TD_RPC_NAME, b, o, n * 2)?; } o += n * 2; }
        cx.le(&TD_RPC_OPTIONS, b, o, 2)?; cx.open(); cx.bits_le(&TD_RPC_OPTIONS_WITH_RECOMP, b, o, 2, 1)?; cx.bits_le(&TD_RPC_OPTIONS_NO_METADATA, b, o, 2, 2)?; cx.bits_le(&TD_RPC_OPTIONS_REUSE_METADATA, b, o, 2, 4)?; cx.close(); o += 2;
        while o < b.len() && b.d[o] < 0x80 {
            let k = cx.add(&TD_RPC_PARAMETER, b, o, 1, Value::None); let s0 = o; cx.open(); let (_, p) = vstr(cx, &TD_RPC_PARAMETER_NAME_LENGTH, &TD_RPC_PARAMETER_NAME, b, o, 1, false)?; o = p;
            cx.be(&TD_RPC_PARAMETER_STATUS, b, o, 1)?; cx.open(); cx.flags(b, o, 1, &[(&TD_RPC_PARAMETER_STATUS_BY_REF, 1), (&TD_RPC_PARAMETER_STATUS_DEFAULT, 2)])?; cx.close(); o += 1;
            let t = b.u8(o)?; let i = cx.add(&TD_TYPE_INFO, b, o, 1, Value::None); if let Some(n) = TD_COLMETADATA_RESULTS_TOKEN_TYPE.lookup(t as u64) { append!(cx, i, " ({n})"); }
            cx.open(); cx.be(&TD_TYPE_INFO_TYPE, b, o, 1)?; let (ty, p) = type_info(cx, b, o, ver, false)?; cx.close(); o = p;
            let v = cx.add(&TD_RPC_PARAMETER_VALUE, b, o, 0, Value::None); cx.open(); let p = value(cx, b, o, ty, v)?; cx.close(); cx.set_len(v, p - o); o = p; cx.close(); cx.set_len(k, o - s0);
        }
        if o < b.len() { cx.be(&TD_RPC_SEPARATOR, b, o, 1)?; o += 1; }
    }
    cx.close(); Ok(())
}
/// Type information after the type byte at `o`, for a column (`col`) or an RPC parameter.
fn type_info<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, ver: u32, col: bool) -> R<(Ty7, usize)> {
    let t = b.u8(o)?; let mut o = o + 1; let mut r = Ty7 { t, size: 0, scale: 0 };
    let sized = |cx: &mut Cx<'a>, o: usize, w: usize| if col { cx.le(match w { 1 => &TD_COLMETADATA_TYPE_SIZE, _ => &TD_COLMETADATA_LARGE_TYPE_SIZE }, b, o, w) } else { cx.le(&TD_TYPE_INFO_VARLEN, b, o, w) };
    let coll = |cx: &mut Cx<'a>, o: usize| -> R<usize> {
        if ver < 0x7100_0000 && !matches!(ver >> 16, 0x7100) { return Ok(o); }
        if col { cx.le(&TD_COLMETADATA_COLLATE_CODEPAGE, b, o, 2)?; cx.le(&TD_COLMETADATA_COLLATE_FLAGS, b, o + 2, 2)?; cx.be(&TD_COLMETADATA_COLLATE_CHARSET_ID, b, o + 4, 1)?; }
        else { cx.add(&TD_TYPE_INFO_COLLATION, b, o, 5, Value::None); cx.open(); cx.bits_le(&TD_TYPE_INFO_COLLATION_LCID, b, o, 4, 0xfffff)?; for (i, f) in [&TD_TYPE_INFO_COLLATION_IGNORE_CASE, &TD_TYPE_INFO_COLLATION_IGNORE_ACCENT, &TD_TYPE_INFO_COLLATION_IGNORE_WIDTH, &TD_TYPE_INFO_COLLATION_IGNORE_KANA, &TD_TYPE_INFO_COLLATION_BINARY].into_iter().enumerate() { cx.bits_le(f, b, o, 4, 1 << (20 + i))?; } cx.bits_le(&TD_TYPE_INFO_COLLATION_VERSION, b, o, 4, 0xf000_0000)?; cx.be(&TD_TYPE_INFO_COLLATION_SORTID, b, o + 4, 1)?; cx.close(); }
        Ok(o + 5)
    };
    match t {
        0x24 | 0x26 | 0x68 | 0x6d | 0x6e | 0x6f | 0x2f | 0x27 | 0x2d | 0x25 => { r.size = sized(cx, o, 1)? as usize; o += 1; }
        0x37 | 0x3f | 0x6a | 0x6c => { sized(cx, o, 1)?; cx.be(if col { &TD_COLMETADATA_PRECISION } else { &TD_TYPE_INFO_PRECISION }, b, o + 1, 1)?; r.scale = cx.be(if col { &TD_COLMETADATA_SCALE } else { &TD_TYPE_INFO_SCALE }, b, o + 2, 1)? as u8; o += 3; }
        0x29..=0x2b => { r.scale = cx.be(if col { &TD_COLMETADATA_SCALE } else { &TD_TYPE_INFO_SCALE }, b, o, 1)? as u8; o += 1; }
        0xa5 | 0xad => { r.size = sized(cx, o, 2)? as usize; o += 2; }
        0xa7 | 0xaf | 0xe7 | 0xef => { r.size = sized(cx, o, 2)? as usize; o = coll(cx, o + 2)?; }
        0x22 | 0x62 => { sized(cx, o, 4)?; o += 4; } 0x23 | 0x63 => { sized(cx, o, 4)?; o = coll(cx, o + 4)?; }
        0xf0 => {
            r.size = 0xffff; if col { cx.le(&TD_COLMETADATA_MAXBYTESIZE, b, o, 2)?; o += 2; }
            o = vstr(cx, &TD_COLMETADATA_DBNAME_LENGTH, &TD_COLMETADATA_DBNAME, b, o, 1, false)?.1; o = vstr(cx, &TD_COLMETADATA_SCHEMANAME_LENGTH, &TD_COLMETADATA_SCHEMANAME, b, o, 1, false)?.1; o = vstr(cx, &TD_COLMETADATA_TYPENAME_LENGTH, &TD_COLMETADATA_TYPENAME, b, o, 1, false)?.1;
            if col { o = vstr(cx, &TD_COLMETADATA_ASSEMBLYQUALIFIEDNAME_LENGTH, &TD_COLMETADATA_ASSEMBLYQUALIFIEDNAME, b, o, 2, false)?.1; }
        }
        0xf1 => { r.size = 0xffff; let p = b.u8(o)?; o += 1; if p != 0 { o = vstr(cx, &TD_COLMETADATA_DBNAME_LENGTH, &TD_COLMETADATA_DBNAME, b, o, 1, false)?.1; o = vstr(cx, &TD_COLMETADATA_OWNINGSCHEMA_LENGTH, &TD_COLMETADATA_OWNINGSCHEMA, b, o, 1, false)?.1; o = vstr(cx, &TD_COLMETADATA_XMLSCHEMACOLLECTION_LENGTH, &TD_COLMETADATA_XMLSCHEMACOLLECTION, b, o, 2, false)?.1; } }
        0 | 0x1f | 0x28 | 0x30 | 0x32 | 0x34 | 0x38 | 0x3a..=0x3e | 0x7a | 0x7f => {} _ => return Err(Short),
    }
    Ok((r, o))
}
/// One data value of type `t`; `k` is the enclosing node, whose label shows short values.
fn value<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, t: Ty7, k: N) -> R<usize> {
    let null = |cx: &mut Cx<'a>, o: usize| { cx.add(&TD_TYPE_VARBYTE_DATA_NULL, b, o, 0, Value::None); };
    let day = |cx: &mut Cx<'a>, o: usize, n: usize| -> R { let (s, ns) = if n == 8 { let q = b.le32(o + 4)? as i64; (b.le32(o)? as i32 as i64 * 86400 + q / 300, q % 300 * 10_000_000 / 3) } else { (b.le16(o)? as i64 * 86400 + b.le16(o + 2)? as i64 * 60, 0) }; unix_time(cx, &TD_TYPE_VARBYTE_DATA_DATETIME, b, o, s - 2_208_988_800, ns, n); Ok(()) };
    let money = |cx: &mut Cx<'a>, o: usize, n: usize| -> R { let v = if n == 8 { ((b.le32(o)? as u64) << 32 | b.le32(o + 4)? as u64) as i64 } else { b.le32(o)? as i32 as i64 }; cx.add(&TD_TYPE_VARBYTE_DATA_FLOAT, b, o, n, Value::F(v as f64 / 10000.0)); Ok(()) };
    let int = |cx: &mut Cx<'a>, o: usize, n: usize| -> R { let u = b.le(o, n)?; let v = if n == 1 { u as i8 as i64 } else { let s = 64 - 8 * n as u32; ((u << s) as i64) >> s }; cx.add(if n == 8 { &TD_TYPE_VARBYTE_DATA_INT64 } else { &TD_TYPE_VARBYTE_DATA_INT }, b, o, n, Value::I(v)); append!(cx, k, " ({v})"); Ok(()) };
    let float = |cx: &mut Cx<'a>, o: usize, n: usize| -> R { let v = if n == 8 { f64::from_le_bytes(b.arr(o)?) } else { f32::from_le_bytes(b.arr(o)?) as f64 }; cx.add(&TD_TYPE_VARBYTE_DATA_FLOAT, b, o, n, Value::F(v)); append!(cx, k, " ({v:.6})"); Ok(()) };
    let len1 = |cx: &mut Cx<'a>| -> R<usize> { Ok(cx.be(&TD_TYPE_VARBYTE_LENGTH, b, o, 1)? as usize) }; let p = o + 1;
    let string = |cx: &mut Cx<'a>, v: Buf<'a>, wide: bool| -> R { let n = v.len(); if wide { let s = cx.utf16(&TD_TYPE_VARBYTE_DATA_STRING, v, 0, n)?; append!(cx, k, " ({s})"); } else { cx.str(&TD_TYPE_VARBYTE_DATA_STRING, v, 0, n)?; if cx.full() { let s = cx.utf8(v.d); append!(cx, k, " ({s})"); } } Ok(()) };
    Ok(match t.t {
        0x1f => o, 0x30 => { int(cx, o, 1)?; o + 1 } 0x34 => { int(cx, o, 2)?; o + 2 } 0x38 => { int(cx, o, 4)?; o + 4 } 0x7f => { int(cx, o, 8)?; o + 8 } 0x32 => { cx.add(&TD_TYPE_VARBYTE_DATA_BOOL, b, o, 1, Value::B(b.u8(o)? != 0)); o + 1 }
        0x3a => { day(cx, o, 4)?; o + 4 } 0x3d => { day(cx, o, 8)?; o + 8 } 0x3b => { float(cx, o, 4)?; o + 4 } 0x3e => { float(cx, o, 8)?; o + 8 } 0x3c => { money(cx, o, 8)?; o + 8 } 0x7a => { money(cx, o, 4)?; o + 4 }
        0x24 => { let n = len1(cx)?; if n == 16 { guid(cx, &TD_TYPE_VARBYTE_DATA_GUID, b, p, true)?; } else { null(cx, p); } p + n }
        0x26 => { let n = len1(cx)?; if matches!(n, 1 | 2 | 4 | 8) { int(cx, p, n)?; } else { null(cx, p); } p + n }
        0x68 => { let n = len1(cx)?; if n == 1 { cx.add(&TD_TYPE_VARBYTE_DATA_BOOL, b, p, 1, Value::B(b.u8(p)? != 0)); } else { null(cx, p); } p + n }
        0x6d => { let n = len1(cx)?; if matches!(n, 4 | 8) { float(cx, p, n)?; } else { null(cx, p); } p + n } 0x6e => { let n = len1(cx)?; if matches!(n, 4 | 8) { money(cx, p, n)?; } p + n } 0x6f => { let n = len1(cx)?; if matches!(n, 4 | 8) { day(cx, p, n)?; } p + n }
        0x37 | 0x3f | 0x6a | 0x6c => {
            let n = len1(cx)?; if n < 2 { null(cx, p); return Ok(p + n); } let neg = b.u8(p)? == 0; cx.add(&TD_TYPE_VARBYTE_DATA_SIGN, b, p, 1, Value::B(!neg)); let i = cx.nodes.len(); cx.bytes(&TD_TYPE_VARBYTE_DATA_BYTES, b, p + 1, n - 1)?;
            if n <= 9 && cx.full() { let v = b.le(p + 1, n - 1)?; let d = 10u64.checked_pow(t.scale as u32).unwrap_or(1); let s = if neg { "-" } else { "" }; if t.scale > 0 { append!(cx, i, " ({s}{}.{:0w$})", v / d, v % d, w = t.scale as usize); } else { append!(cx, i, " ({s}{v})"); } } p + n
        }
        0x28..=0x2b => {
            let n = len1(cx)?; if n == 0 { null(cx, p); return Ok(p); } let zone = if t.t == 0x2b { 2 } else { 0 }; let dn = if t.t == 0x29 { 0 } else { 3 }; let tn = n.checked_sub(zone + dn).ok_or(Short)?; let e = 10i64.pow(9 - t.scale.min(7) as u32);
            let ns = if tn > 0 { (b.le(p, tn.min(8))? as i64).saturating_mul(e) } else { 0 }; if t.t == 0x29 { cx.add(&TD_TYPE_VARBYTE_DATA_TIME, b, p, tn, Value::D(ns)); return Ok(p + n); }
            let d = b.le(p + tn, 3)? as i64; unix_time(cx, &TD_TYPE_VARBYTE_DATA_DATETIME, b, p, (d - 719_162) * 86400 + ns / 1_000_000_000, ns % 1_000_000_000, n); p + n
        }
        0x2f | 0x27 => { let n = b.u8(o)? as usize; if n > 1 && b.u8(p + 1)? == 0 { cx.utf16(&TD_TYPE_VARBYTE_DATA_UINT_STRING, b, p, n)?; } else { cx.str(&TD_TYPE_VARBYTE_DATA_UINT_STRING, b, p, n)?; } p + n } 0x2d | 0x25 => { let n = b.u8(o)? as usize; cx.bytes(&TD_TYPE_VARBYTE_DATA_UINT_BYTES, b, p, n)?; p + n }
        0xa5 | 0xa7 | 0xe7 | 0xf0 | 0xf1 if t.size == 0xffff => {
            let n = cx.le_i(&TD_TYPE_VARBYTE_PLP_LEN, b, o, 8)?; if cx.full() && n < 0 { let k = cx.nodes.len() - 1; append!(cx, k, " ({})", if n == -1 { "PLP_NULL" } else { "UNKNOWN_PLP_LEN" }); } let mut p = o + 8; if n == -1 { return Ok(p); }
            let mut v: Vec<u8> = vec![]; let mut first = None; let mut c = 0;
            loop { let m = cx.le(&TD_TYPE_VARBYTE_PLP_CHUNK_LEN, b, p, 4)? as usize; p += 4; if m == 0 { if cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " (PLP_TERMINATOR)"); } break; } let d = cx.bytes(&TD_TYPE_VARBYTE_PLP_CHUNK, b, p, m)?; let _ = d; if cx.full() { v.extend_from_slice(b.bytes(p, m)?); } first.get_or_insert(p); c += 1; p += m; }
            let whole = match (c, first) { (1, Some(f)) => b.sub(f, v.len()), (0, _) => b.sub(p, 0), _ => cx.source_vec("Reassembled PLP", &v) };
            if matches!(t.t, 0xa7 | 0xe7) { if whole.len() > 0 { string(cx, whole, t.t == 0xe7)?; } else { cx.add_str(&TD_TYPE_VARBYTE_DATA_STRING, b, p, 0, ""); } } else { cx.bytes(&TD_TYPE_VARBYTE_DATA_BYTES, whole, 0, whole.len())?; } p
        }
        0xa5 | 0xad | 0xa7 | 0xaf | 0xe7 | 0xef => {
            let n = b.le16(o)? as usize; cx.le(&TD_TYPE_VARBYTE_LENGTH, b, o, 2)?; let p = o + 2; if n == 0xffff { null(cx, p); return Ok(p); } let v = b.sub(p, n); b.bytes(p, n)?;
            if matches!(t.t, 0xa5 | 0xad) { cx.bytes(&TD_TYPE_VARBYTE_DATA_BYTES, v, 0, n)?; } else if n == 0 { cx.add_str(&TD_TYPE_VARBYTE_DATA_STRING, b, p, 0, ""); } else { string(cx, v, t.t >= 0xe7)?; } p + n
        }
        0x22 | 0x23 | 0x63 => {
            let n = b.u8(o)? as usize; let i = cx.nodes.len(); cx.be(&TD_TYPE_VARBYTE_TEXTPTR_LEN, b, o, 1)?; if n == 0 { if cx.full() { append!(cx, i, " (NULL)"); } return Ok(p); }
            cx.bytes(&TD_TYPE_VARBYTE_DATA_TEXTPTR, b, p, n)?; cx.bytes(&TD_TYPE_VARBYTE_DATA_TEXT_TS, b, p + n, 8)?; let q = p + n + 8; let m = cx.le(&TD_TYPE_VARBYTE_LENGTH, b, q, 4)? as usize; let v = b.sub(q + 4, m); b.bytes(q + 4, m)?;
            if t.t == 0x22 { cx.bytes(&TD_TYPE_VARBYTE_DATA_BYTES, v, 0, m)?; } else { string(cx, v, t.t == 0x63)?; } q + 4 + m
        }
        0x62 => { let n = cx.le(&TD_TYPE_VARBYTE_LENGTH, b, o, 4)? as usize; if n == 0 { null(cx, o + 4); } else { cx.bytes(&TD_TYPE_VARBYTE_DATA_BYTES, b, o + 4, n)?; } o + 4 + n }
        _ => return Err(Short),
    })
}
fn tokens<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ver: u32) -> R {
    let mut cols: Vec<Ty7> = vec![]; let v72 = ver >= 0x7200_0000; let mut o = 0;
    while o < b.len() {
        let t = b.u8(o)?; let s0 = o; macro_rules! tok { ($f:ident) => {{ let k = cx.add(&$f, b, o, 1, Value::None); cx.open(); k }}; }
        let lp = |o: usize| -> R<usize> { Ok(b.le16(o + 1)? as usize + 3) };
        let k = match t {
            0xe3 => {
                let k = tok!(TD_ENVCHANGE); let e = o + lp(o)?; cx.le(&TD_ENVCHANGE_LENGTH, b, o + 1, 2)?; let y = cx.be(&TD_ENVCHANGE_TYPE, b, o + 3, 1)?; let mut p = o + 4;
                for new in [true, false] {
                    if p >= e { break; } let n = cx.be(if new { &TD_ENVCHANGE_NEWVALUE_LENGTH } else { &TD_ENVCHANGE_OLDVALUE_LENGTH }, b, p, 1)? as usize; p += 1; if n == 0 { continue; }
                    match y { 1..=6 | 13 | 18 | 19 => { cx.utf16(if new { &TD_ENVCHANGE_NEWVALUE_STRING } else { &TD_ENVCHANGE_OLDVALUE_STRING }, b, p, n * 2)?; p += n * 2; }
                        7 if new && n >= 5 => { cx.le(&TD_ENVCHANGE_COLLATE_CODEPAGE, b, p, 2)?; cx.le(&TD_ENVCHANGE_COLLATE_FLAGS, b, p + 2, 2)?; cx.be(&TD_ENVCHANGE_COLLATE_CHARSET_ID, b, p + 4, 1)?; p += n; }
                        _ => { cx.bytes(if new { &TD_ENVCHANGE_NEWVALUE } else { &TD_ENVCHANGE_OLDVALUE }, b, p, n)?; p += n; } }
                }
                o = e; k
            }
            0xaa | 0xab => {
                let f: [&'static Field; 13] = if t == 0xaa { [&TD_ERROR, &TD_ERROR_LENGTH, &TD_ERROR_NUMBER, &TD_ERROR_STATE, &TD_ERROR_CLASS, &TD_ERROR_MSGTEXT_LENGTH, &TD_ERROR_MSGTEXT, &TD_ERROR_SERVERNAME_LENGTH, &TD_ERROR_SERVERNAME, &TD_ERROR_PROCNAME_LENGTH, &TD_ERROR_PROCNAME, &TD_ERROR_LINENUMBER, &TD_ERROR] } else { [&TD_INFO, &TD_INFO_LENGTH, &TD_INFO_NUMBER, &TD_INFO_STATE, &TD_INFO_CLASS, &TD_INFO_MSGTEXT_LENGTH, &TD_INFO_MSGTEXT, &TD_INFO_SERVERNAME_LENGTH, &TD_INFO_SERVERNAME, &TD_INFO_PROCNAME_LENGTH, &TD_INFO_PROCNAME, &TD_INFO_LINENUMBER, &TD_INFO] };
                let k = cx.add(f[0], b, o, 1, Value::None); cx.open(); let e = o + lp(o)?; cx.le(f[1], b, o + 1, 2)?; cx.le(f[2], b, o + 3, 4)?; cx.be(f[3], b, o + 7, 1)?; cx.be(f[4], b, o + 8, 1)?;
                let p = vstr(cx, f[5], f[6], b, o + 9, 2, true)?.1; let p = vstr(cx, f[7], f[8], b, p, 1, true)?.1; let p = vstr(cx, f[9], f[10], b, p, 1, true)?.1; cx.le(f[11], b, p, if e - p.min(e) >= 4 { 4 } else { 2 })?; o = e; k
            }
            0xad => {
                let k = tok!(TD_LOGINACK); let e = o + lp(o)?; cx.le(&TD_LOGINACK_LENGTH, b, o + 1, 2)?; cx.be(&TD_LOGINACK_INTERFACE, b, o + 3, 1)?; let v = cx.be(&TD_LOGINACK_TDSVERSION, b, o + 4, 4)?; let n = b.u8(o + 8)? as usize;
                if v >> 24 >= 7 && o + 9 + n * 2 + 4 <= e { cx.utf16(&TD_LOGINACK_PROGNAME, b, o + 9, n * 2)?; } else { cx.str(&TD_LOGINACK_PROGNAME, b, o + 9, n)?; } cx.be(&TD_LOGINACK_PROGVERSION, b, e - 4, 4)?; if cx.full() { let k = cx.nodes.len() - 1; let v = b.bytes(e - 4, 4)?; label!(cx, k, "Server Version: {}.{}.{}", v[0], v[1], u16::from_be_bytes([v[2], v[3]])); } o = e; k
            }
            0xae => { let k = tok!(TD_FEATUREEXTACK); o += 1; loop { let i = b.u8(o)?; let n = if i == 255 { 0 } else { b.le32(o + 1)? as usize }; cx.add(&TD_FEATUREEXTACK_FEATURE, b, o, if i == 255 { 1 } else { n + 5 }, Value::None); cx.open(); cx.be(&TD_FEATUREEXTACK_FEATUREID, b, o, 1)?; if i == 255 { cx.close(); o += 1; break; } cx.le(&TD_FEATUREEXTACK_FEATUREACKDATALEN, b, o + 1, 4)?; if n > 0 { cx.bytes(&TD_FEATUREEXTACK_FEATUREACKDATA, b, o + 5, n)?; } cx.close(); o += 5 + n; } k }
            0xe4 => { let k = tok!(TD_SESSIONSTATE); let e = o + 5 + cx.le(&TD_SESSIONSTATE_LENGTH, b, o + 1, 4)? as usize; cx.le(&TD_SESSIONSTATE_SEQNO, b, o + 5, 4)?; cx.be(&TD_SESSIONSTATE_STATUS, b, o + 9, 1)?; let mut p = o + 10; while p < e { cx.be(&TD_SESSIONSTATE_STATEID, b, p, 1)?; let mut n = b.u8(p + 1)? as usize; let mut w = 1; if n == 255 { n = b.le32(p + 2)? as usize; w = 5; } cx.add(&TD_SESSIONSTATE_STATELEN, b, p + 1, w, Value::U(n as u64)); cx.bytes(&TD_SESSIONSTATE_STATEVALUE, b, p + 1 + w, n)?; p += 1 + w + n; } o = e; k }
            0xed => { let k = tok!(TD_SSPI); let n = lp(o)?; super::winauth::blob(cx, b.sub(o + 3, n - 3)); o += n; k }
            0xfd..=0xff => {
                let f: [&'static Field; 5] = match t { 0xfd => [&TD_DONE, &TD_DONE_STATUS, &TD_DONE_CURCMD, &TD_DONE_DONEROWCOUNT64, &TD_DONE_DONEROWCOUNT], 0xfe => [&TD_DONEPROC, &TD_DONEPROC_STATUS, &TD_DONEPROC_CURCMD, &TD_DONEPROC_DONEROWCOUNT64, &TD_DONEPROC_DONEROWCOUNT], _ => [&TD_DONEINPROC, &TD_DONEINPROC_STATUS, &TD_DONEINPROC_CURCMD, &TD_DONEINPROC_DONEROWCOUNT64, &TD_DONEINPROC_DONEROWCOUNT] };
                let k = cx.add(f[0], b, o, 1, Value::None); cx.open(); cx.bits_le(f[1], b, o + 1, 2, if t == 0xfd { 0x17f } else { 0x1ff })?; cx.open();
                for (g, m) in [(&TD_DONE_STATUS_MORE, 1u64), (&TD_DONE_STATUS_ERROR, 2), (&TD_DONE_STATUS_INXACT, 4), (&TD_DONE_STATUS_PROC, 8), (&TD_DONE_STATUS_COUNT, 16), (&TD_DONE_STATUS_ATTN, 32), (&TD_DONE_STATUS_EVENT, 64), (&TD_DONE_STATUS_RPCINBATCH, 128), (&TD_DONE_STATUS_SRVERROR, 256)] { if m == 128 && t != 0xfe || m == 8 && t == 0xff { continue; } cx.bits_le(g, b, o + 1, 2, m)?; } cx.close();
                cx.le(f[2], b, o + 3, 2)?; let n = if v72 { 8 } else { 4 }; cx.le(f[if v72 { 3 } else { 4 }], b, o + 5, n)?; o += 5 + n; k
            }
            0x79 => { let k = tok!(TD_RETURNSTATUS); cx.le(&TD_RETURNSTATUS_VALUE, b, o + 1, 4)?; o += 5; k }
            0x7c => { let k = tok!(TD_PROCID); cx.bytes(&TD_PROCID_VALUE, b, o + 1, 8)?; o += 9; k }
            0x78 => { let k = tok!(TD_OFFSET); cx.le(&TD_OFFSET_ID, b, o + 1, 2)?; cx.le(&TD_OFFSET_LEN, b, o + 3, 2)?; o += 5; k }
            0xa9 => { let k = tok!(TD_ORDER); let e = o + lp(o)?; cx.le(&TD_ORDER_LENGTH, b, o + 1, 2)?; let mut p = o + 3; while p + 1 < e { cx.le(&TD_ORDER_COLNUM, b, p, 2)?; p += 2; } o = e; k }
            0x81 if ver >= 0x0700_0000 => {
                let k = tok!(TD_COLMETADATA); let n = cx.le(&TD_COLMETADATA_COLUMNS, b, o + 1, 2)? as usize; o += 3; if n != 0xffff { cols.clear(); }
                for i in 0..if n == 0xffff { 0 } else { n } {
                    let s = o; let c = cx.add(&TD_COLMETADATA_FIELD, b, o, 1, Value::None); label!(cx, c, "Column {}", i + 1); cx.open(); let w = if v72 { 4 } else { 2 }; cx.le(&TD_COLMETADATA_USERTYPE, b, o, w)?; o += w;
                    cx.le(&TD_COLMETADATA_RESULTS_TOKEN_FLAGS, b, o, 2)?; cx.open(); for (f, m, v) in [(&TD_COLMETADATA_FLAGS_NULLABLE, 0x1, 0u32), (&TD_COLMETADATA_FLAGS_CASESEN, 0x2, 0), (&TD_COLMETADATA_FLAGS_UPDATEABLE, 0xc, 0), (&TD_COLMETADATA_FLAGS_IDENTITY, 0x10, 0), (&TD_COLMETADATA_FLAGS_COMPUTED, 0x20, 0x7100_0000), (&TD_COLMETADATA_FLAGS_FIXEDLENCLRTYPE, 0x100, 0x7200_0000), (&TD_COLMETADATA_FLAGS_SPARSECOLUMNSET, 0x400, 0x7300_0000), (&TD_COLMETADATA_FLAGS_ENCRYPTED, 0x800, 0x7400_0000), (&TD_COLMETADATA_FLAGS_HIDDEN, 0x2000, 0x7200_0000), (&TD_COLMETADATA_FLAGS_KEY, 0x4000, 0x7200_0000), (&TD_COLMETADATA_FLAGS_NULLABLEUNKNOWN, 0x8000, 0x7200_0000)] { if ver >= v { cx.bits_le(f, b, o, 2, m)?; } } cx.close(); o += 2;
                    let t = cx.be(&TD_COLMETADATA_RESULTS_TOKEN_TYPE, b, o, 1)? as u8; let (ty, p) = type_info(cx, b, o, ver, true)?; o = p; cols.push(ty);
                    if matches!(t, 0x22 | 0x23 | 0x63) { let parts = if v72 { let n = cx.be(&TD_COLMETADATA_TABLE_NAME_PARTS, b, o, 1)?; o += 1; n } else { 1 }; for _ in 0..parts { o = vstr(cx, &TD_COLMETADATA_TABLE_NAME_LENGTH, &TD_COLMETADATA_TABLE_NAME, b, o, 2, false)?.1; } }
                    o = vstr(cx, &TD_COLMETADATA_COLNAME_LENGTH, &TD_COLMETADATA_COLNAME, b, o, 1, false)?.1; cx.close(); cx.set_len(c, o - s);
                }
                k
            }
            0xd1 | 0xd2 => {
                let k = if t == 0xd1 { tok!(TD_ROW) } else { tok!(TD_NBCROW) }; o += 1; let nul = o; if t == 0xd2 { o += cols.len().div_ceil(8); } if cols.is_empty() { cx.close(); return Err(Short); }
                for (i, c) in cols.iter().enumerate() { if t == 0xd2 && b.u8(nul + i / 8)? >> (i % 8) & 1 != 0 { continue; } let f = cx.add(&TD_ROW_FIELD, b, o, 0, Value::None); label!(cx, f, "Field {}", i + 1); cx.open(); let p = value(cx, b, o, *c, f)?; cx.close(); cx.set_len(f, p - o); o = p; } k
            }
            0xa4 | 0xa5 | 0xe5 | 0xe2 => { let n = lp(o)?; let k = text!(cx, b, o, n, "Token 0x{t:02x}"); cx.open(); o += n; k }
            _ => { cx.add(&TD_UNKNOWN_TDS_TOKEN, b, o, b.len() - o, Value::None); return Ok(()); }
        };
        cx.close(); cx.set_len(k, o - s0);
    }
    Ok(())
}

// ---- TNS ----
fn tns_frame(d: &[u8]) -> Frame { fixed(d, 8, |d| Some(tns_len(d)).filter(|n| (8..1 << 24).contains(n))) }
fn tns_len(d: &[u8]) -> usize { match be16(d, 0) { Some(0) => be32(d, 0).unwrap_or(0) as usize, Some(n) => n as usize, None => 0 } }
/// A connect packet with sane protocol versions.
fn is_tns_connect(d: &[u8]) -> bool { d.len() >= 34 && d[4] == 1 && d[2..4] == [0; 2] && d[6..8] == [0; 2] && be16(d, 0).is_some_and(|n| n >= 34 && d.len() <= n as usize) && be16(d, 8).zip(be16(d, 10)).is_some_and(|(v, c)| (300..=330).contains(&v) && (100..=v).contains(&c)) }
fn tns<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&TN, b, b.len()); let rq = cx.stream.map_or(true, |s| if cx.dir == 0 { s.a.1 != 1521 } else { s.b.1 != 1521 && s.a.1 == 1521 });
    let n = cx.gen(if rq { &TN_REQUEST } else { &TN_RESPONSE }, Value::B(true)); cx.hide(n); let wide = b.be16(0)? == 0; if wide { cx.be(&TN_LENGTH, b, 0, 4)?; } else { cx.be(&TN_LENGTH, b, 0, 2)?; cx.be(&TN_PACKET_CHECKSUM, b, 2, 2)?; }
    let t = cx.be(&TN_TYPE, b, 4, 1)?; cx.bytes(&TN_RESERVED_BYTE, b, 5, 1)?; cx.be(&TN_HEADER_CHECKSUM, b, 6, 2)?; let nm = TN_TYPE.lookup(t).unwrap_or("Unknown"); info!(cx, "{}, {nm} ({t})", if rq { "Request" } else { "Response" });
    let l = b.len(); if l <= 8 { return Ok(()); }
    if TN_TYPE.lookup(t).is_none() { cx.data(b.at(8)); return Ok(()); }
    text!(cx, b, 8, l - 8, "{nm}"); cx.open();
    let cf = |cx: &mut Cx<'a>, o: usize| -> R { for (i, f) in [&TN_CONNECT_FLAGS0, &TN_CONNECT_FLAGS1].into_iter().enumerate() { cx.be(f, b, o + i, 1)?; cx.open(); cx.flags(b, o + i, 1, &[(&TN_CONNECT_FLAGS_NAREQ, 16), (&TN_CONNECT_FLAGS_NALINK, 8), (&TN_CONNECT_FLAGS_ENABLENA, 4), (&TN_CONNECT_FLAGS_ICHG, 2), (&TN_CONNECT_FLAGS_WANTNA, 1)])?; cx.close(); } Ok(()) };
    let so = |cx: &mut Cx<'a>, o: usize| -> R { cx.be(&TN_SERVICE_OPTIONS, b, o, 2)?; cx.open(); cx.flags(b, o, 2, &[(&TN_SO_FLAG_BCONN, 0x2000), (&TN_SO_FLAG_PC, 0x1000), (&TN_SO_FLAG_HC, 0x800), (&TN_SO_FLAG_FD, 0x400), (&TN_SO_FLAG_HD, 0x200), (&TN_SO_FLAG_DC1, 0x100), (&TN_SO_FLAG_DC2, 0x80), (&TN_SO_FLAG_DIO, 0x10), (&TN_SO_FLAG_AP, 8), (&TN_SO_FLAG_RA, 4), (&TN_SO_FLAG_SA, 2)])?; cx.close(); Ok(()) };
    let bytes = |cx: &mut Cx<'a>| { if cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " bytes"); } };
    match t {
        1 => {
            cx.be(&TN_VERSION, b, 8, 2)?; cx.be(&TN_COMPAT_VERSION, b, 10, 2)?; so(cx, 12)?; cx.be(&TN_SDU_SIZE, b, 14, 2)?; cx.be(&TN_MAX_TDU_SIZE, b, 16, 2)?; cx.be(&TN_NT_PROTO_CHARACTERISTICS, b, 18, 2)?; cx.open();
            cx.flags(b, 18, 2, &[(&TN_NTP_FLAG_HANGON, 0x8000), (&TN_NTP_FLAG_CREL, 0x4000), (&TN_NTP_FLAG_TDUIO, 0x2000), (&TN_NTP_FLAG_SRUN, 0x1000), (&TN_NTP_FLAG_DTEST, 0x800), (&TN_NTP_FLAG_CBIO, 0x400), (&TN_NTP_FLAG_ASIO, 0x200), (&TN_NTP_FLAG_PIO, 0x100), (&TN_NTP_FLAG_GRANT, 0x80), (&TN_NTP_FLAG_HANDOFF, 0x40), (&TN_NTP_FLAG_SIGIO, 0x20), (&TN_NTP_FLAG_SIGPIPE, 0x10), (&TN_NTP_FLAG_SIGURG, 8), (&TN_NTP_FLAG_URGENTIO, 4), (&TN_NTP_FLAG_DFIO, 2), (&TN_NTP_FLAG_TESTOP, 1)])?; cx.close();
            cx.be(&TN_LINE_TURNAROUND, b, 20, 2)?; cx.bytes(&TN_VALUE_OF_ONE, b, 22, 2)?; let n = cx.be(&TN_CONNECT_DATA_LENGTH, b, 24, 2)? as usize; bytes(cx); let o = cx.be(&TN_CONNECT_DATA_OFFSET, b, 26, 2)? as usize; cx.be(&TN_CONNECT_DATA_MAX, b, 28, 4)?; cf(cx, 32)?;
            if o >= 50 { cx.be(&TN_TRACE_CF1, b, 34, 4)?; cx.be(&TN_TRACE_CF2, b, 38, 4)?; cx.be(&TN_TRACE_CID, b, 42, 8)?; }
            if n > 0 { if o + n <= l { cx.str(&TN_CONNECT_DATA, b, o, n)?; } else { cx.add(&TN_CONNECT_DATA_NEXT_PACKET, b, l, 0, Value::None); } }
        }
        2 => { cx.be(&TN_VERSION, b, 8, 2)?; so(cx, 10)?; cx.be(&TN_SDU_SIZE, b, 12, 2)?; cx.be(&TN_MAX_TDU_SIZE, b, 14, 2)?; cx.bytes(&TN_VALUE_OF_ONE, b, 16, 2)?; let n = cx.be(&TN_ACCEPT_DATA_LENGTH, b, 18, 2)? as usize; bytes(cx); let o = cx.be(&TN_ACCEPT_DATA_OFFSET, b, 20, 2)? as usize; cf(cx, 22)?; if n > 0 { cx.str(&TN_ACCEPT_DATA, b, o, n)?; } }
        4 => { cx.be(&TN_REFUSE_REASON_USER, b, 8, 1)?; cx.be(&TN_REFUSE_REASON_SYSTEM, b, 9, 1)?; let n = cx.be(&TN_REFUSE_DATA_LENGTH, b, 10, 2)? as usize; bytes(cx); if n > 0 { cx.str(&TN_REFUSE_DATA, b, 12, n.min(l - 12))?; } }
        5 => { let n = cx.be(&TN_REDIRECT_DATA_LENGTH, b, 8, 2)? as usize; bytes(cx); if n > 0 && l > 10 { cx.str(&TN_REDIRECT_DATA, b, 10, n.min(l - 10))?; } }
        9 => { cx.be(&TN_ABORT_REASON_USER, b, 8, 1)?; cx.be(&TN_ABORT_REASON_SYSTEM, b, 9, 1)?; if l > 10 { cx.str(&TN_ABORT_DATA, b, 10, l - 10)?; } }
        12 | 13 => { cx.be(&TN_MARKER_TYPE, b, 8, 1)?; for o in 9..l.min(11) { cx.be(&TN_MARKER_DATABYTE, b, o, 1)?; } }
        14 => { cx.be(&TN_CONTROL_CMD, b, 8, 2)?; if l > 10 { cx.bytes(&TN_CONTROL_DATA, b, 10, l - 10)?; } }
        15 => { if l >= 20 { cx.be(&TN_DATA_LENGTH, b, 12, 4)?; bytes(cx); let n = cx.be(&TN_DATA_DESCRIPTOR_ROW_COUNT, b, 16, 4)?; for i in 0..n.min(1000) as usize { if 22 + i * 2 > l { break; } cx.be(&TN_DATA_DESCRIPTOR_ROW_SIZE, b, 20 + i * 2, 2)?; } } }
        6 => {
            cx.be(&TN_DATA_FLAG, b, 8, 2)?; cx.open(); cx.flags(b, 8, 2, &[(&TN_DATA_FLAG_SEND, 1), (&TN_DATA_FLAG_RC, 2), (&TN_DATA_FLAG_C, 4), (&TN_DATA_FLAG_RESERVED, 8), (&TN_DATA_FLAG_MORE, 0x20), (&TN_DATA_FLAG_EOF, 0x40), (&TN_DATA_FLAG_DIC, 0x80), (&TN_DATA_FLAG_RTS, 0x100), (&TN_DATA_FLAG_SNTT, 0x200)])?; cx.close();
            if l == 10 { cx.close(); return Ok(()); } let sns = be32(b.d, 10) == Some(0xdead_beef); let id = if sns { 0xdead_beef } else { b.u8(10)? as u64 };
            let Some(nm) = TN_DATA_ID.lookup(id) else { if b.d[10] == b'(' { info_add!(cx, ", Connect Data"); cx.str(&TN_CONNECT_DATA, b, 10, l - 10)?; } else { info_add!(cx, ", unknown"); cx.data(b.at(10)); } cx.close(); return Ok(()); };
            info_add!(cx, ", {nm}"); cx.be(&TN_DATA_ID, b, 10, if sns { 4 } else { 1 })?; let mut o = 11;
            match id {
                1 if rq => { let e = b.find(o, 0).ok_or(Short)?; text!(cx, b, o, e - o, "Accepted Versions"); cx.open(); for i in o..e { cx.be(&TN_DATA_SETP_REQ_ACC_VERS, b, i, 1)?; } cx.close(); if e + 1 <= l { if e + 1 < l { cx.cstr(&TN_DATA_SETP_REQ_CLI_PLAT, b, e + 1)?; } else { cx.add_str(&TN_DATA_SETP_REQ_CLI_PLAT, b, l, 0, ""); } } o = l; }
                1 => { let e = b.find(o, 0).ok_or(Short)?; text!(cx, b, o, e - o, "Versions"); cx.open(); for i in o..e { cx.be(&TN_DATA_SETP_RESP_VERSION, b, i, 1)?; } cx.close(); o = e + 1; if o < l { o += cx.cstr(&TN_DATA_SETP_RESP_BANNER, b, o)?.1; } }
                3 if l > 11 => { cx.be(&TN_DATA_OCI_ID, b, 11, 1)?; o = 12; } 17 if l > 11 => { cx.be(&TN_DATA_PIGGYBACK_ID, b, 11, 1)?; o = 12; }
                0xdead_beef => { o = l; if l >= 21 { cx.be(if rq { &TN_DATA_SNS_CLI_VERS } else { &TN_DATA_SNS_SRV_VERS }, b, 16, 4)?; cx.be(&TN_DATA_SNS_SRVCNT, b, 20, 2)?; } }
                _ => {}
            }
            if o < l { cx.data(b.at(o)); }
        }
        _ => {}
    }
    cx.close(); Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn heuristics() { assert!(is_tds(&[0x12, 1, 0, 9, 0, 0, 1, 0, 0xff][..])); assert!(!is_tds_login(&[3, 0, 0, 22, 17, 0, 0, 0, 1, 0, 0xc0, 1, 13, 0xc1])); assert!(!is_tds(b"GET / HTTP/1.1")); assert!(!is_tns_connect(&[0; 40])); let mut c = [0u8; 40]; c[1] = 40; c[4] = 1; c[8..12].copy_from_slice(&[1, 57, 1, 44]); assert!(is_tns_connect(&c)); }
    #[test] fn loginack() { assert_eq!(login_version(&[0xe3, 1, 0, 9, 0xad, 5, 0, 1, 0x74, 0, 0, 4]), Some(0x7400_0004)); assert_eq!(login_version(&[0xe3]), None); }
}
