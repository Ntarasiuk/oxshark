//! Storage and source-control protocols: iSCSI, NBD, NVMe/TCP, Ceph, rsync, git, Subversion and 9P.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    P9 = proto("9p", "Plan 9", "9P");
    P9_AFID = uint("9p.afid", "Afid");
    P9_ANAME = string("9p.aname", "Aname");
    P9_COUNT = uint("9p.count", "Count");
    P9_ENAME = string("9p.ename", "Ename");
    P9_ENUM = uint("9p.enum", "Enum");
    P9_FID = uint("9p.fid", "Fid");
    P9_FILENAME = string("9p.filename", "File name");
    P9_IOUNIT = uint("9p.iounit", "I/O Unit");
    P9_MAXSIZE = uint("9p.maxsize", "Max msg size");
    P9_MODE = hex("9p.mode", "Mode", 2);
    P9_MSGLEN = uint("9p.msglen", "Msg length");
    P9_MSGTYPE = uint("9p.msgtype", "Msg Type").vals_fn(p9_name);
    P9_NEWFID = uint("9p.newfid", "New fid");
    P9_NQID = uint("9p.nqid", "Nr Qids");
    P9_NWALK = uint("9p.nwalk", "Nr Walks");
    P9_OFFSET = uint("9p.offset", "Offset");
    P9_OLDTAG = uint("9p.oldtag", "Old tag");
    P9_PARAMSZ = uint("9p.paramsz", "Param length");
    P9_PERM = uint("9p.perm", "Permissions").disp(Disp::Oct);
    P9_QIDPATH = uint("9p.qidpath", "Qid path");
    P9_QIDTYPE = hex("9p.qidtype", "Qid type", 2);
    P9_QIDVERS = uint("9p.qidvers", "Qid version");
    P9_TAG = uint("9p.tag", "Tag");
    P9_UNAME = string("9p.uname", "Uname");
    P9_VERSION = string("9p.version", "Version");
    P9_WNAME = string("9p.wname", "Wname");
    NB_LEN64 = uint("nbd.len", "Length");
    NV_CID = hex("nvme.cmd.cid", "Command Identifier", 4);
    NV_NSID = uint("nvme.cmd.nsid", "Namespace Identifier");
    NV_OPC = hex("nvme.cmd.opc", "Opcode", 2);
    SVN = proto("svn", "Subversion Protocol", "SVN");
    SVN_CMD = string("svn.command", "Command");
    SVN_DATA = string("svn.item", "Item");
    CE = proto("ceph", "Ceph", "Ceph");
    CE_ACK = uint("ceph.ack", "Acknowledgment");
    CE_AF = hex("ceph.af", "Address Family", 4).vals(&[(0,"Unknown"),(2,"IPv4"),(10,"IPv6")]);
    CE_CLIENT_IP4 = ipv4("ceph.client.ip4", "IPv4 Address");
    CE_CLIENT_IP6_ = ipv6("ceph.client.ipv6", "IPv6 Address");
    CE_CLIENT_PORT = uint("ceph.client.port", "Port");
    CE_CLIENT_INFO = none("ceph.client_info", "Client's Identity");
    CE_COMPAT_VERSION = uint("ceph.compat_version", "Compatibility Version");
    CE_CONNECT = none("ceph.connect", "Connection Negotiation");
    CE_CONNECT_AUTH = bytes("ceph.connect.auth", "Authentication");
    CE_CONNECT_AUTH_PROTO = uint("ceph.connect.auth.proto", "Authentication Protocol");
    CE_CONNECT_AUTH_SIZE = uint("ceph.connect.auth.size", "Authentication Size");
    CE_CONNECT_FEATURES_HIGH = hex("ceph.connect.features.high", "Features", 8);
    CE_CONNECT_FEATURES_LOW = hex("ceph.connect.features.low", "Features", 8);
    CE_CONNECT_FLAGS = hex("ceph.connect.flags", "Flags", 2);
    CE_CONNECT_GLOBAL_SEQ = uint("ceph.connect.global_seq", "Global Sequence Number");
    CE_CONNECT_HOST = hex("ceph.connect.host", "Host Type", 8).vals(&[(0,"Unknown"),(1,"Monitor"),(2,"Meta Data Server"),(4,"Object Storage Daemon"),(8,"Client"),(0x10,"Manager"),(0x20,"Authentication Server")]);
    CE_CONNECT_SEQ = uint("ceph.connect.seq", "Sequence Number");
    CE_CONNECT_VER = uint("ceph.connect.ver", "Protocol Version");
    CE_CONNECT_REPLY = none("ceph.connect_reply", "Connection Negotiation Reply");
    CE_CRC = hex("ceph.crc", "CRC Checksum", 8);
    CE_DATA_SIZE = uint("ceph.data.size", "Size");
    CE_DATA_OFF = uint("ceph.data_off", "Data Offset");
    CE_DST = string("ceph.dst", "Destination Node Name");
    CE_DST_TYPE = hex("ceph.dst.type", "Destination Node Type", 2).vals(&[(0,"unknown"),(1,"mon"),(2,"mds"),(4,"osd"),(8,"client"),(0x10,"mgr"),(0x20,"auth")]);
    CE_FEATURES_BACKFILL_RESERVATION = boolean("ceph.features.backfill_reservation", "BACKFILL_RESERVATION");
    CE_FEATURES_CHUNKY_SCRUB = boolean("ceph.features.chunky_scrub", "CHUNKY_SCRUB");
    CE_FEATURES_CREATEPOOLID = boolean("ceph.features.createpoolid", "CREATEPOOLID");
    CE_FEATURES_CRUSH_TUNABLES = boolean("ceph.features.crush_tunables", "CRUSH_TUNABLES");
    CE_FEATURES_CRUSH_TUNABLES2 = boolean("ceph.features.crush_tunables2", "CRUSH_TUNABLES2");
    CE_FEATURES_CRUSH_TUNABLES3 = boolean("ceph.features.crush_tunables3", "CRUSH_TUNABLES3");
    CE_FEATURES_CRUSH_V2 = boolean("ceph.features.crush_v2", "CRUSH_V2");
    CE_FEATURES_DIRLAYOUTHASH = boolean("ceph.features.dirlayouthash", "DIRLAYOUTHASH");
    CE_FEATURES_EXPORT_PEER = boolean("ceph.features.export_peer", "EXPORT_PEER");
    CE_FEATURES_FLOCK = boolean("ceph.features.flock", "FLOCK");
    CE_FEATURES_INCSUBOSDMAP = boolean("ceph.features.incsubosdmap", "INCSUBOSDMAP");
    CE_FEATURES_INDEP_PG_MAP = boolean("ceph.features.indep_pg_map", "INDEP_PG_MAP");
    CE_FEATURES_MDS_INLINE_DATA = boolean("ceph.features.mds_inline_data", "MDS_INLINE_DATA");
    CE_FEATURES_MDSENC = boolean("ceph.features.mdsenc", "MDSENC");
    CE_FEATURES_MON_GV = boolean("ceph.features.mon_gv", "MON_GV");
    CE_FEATURES_MON_NULLROUTE = boolean("ceph.features.mon_nullroute", "MON_NULLROUTE");
    CE_FEATURES_MON_SCRUB = boolean("ceph.features.mon_scrub", "MON_SCRUB");
    CE_FEATURES_MON_SINGLE_PAXOS = boolean("ceph.features.mon_single_paxos", "MON_SINGLE_PAXOS");
    CE_FEATURES_MONCLOCKCHECK = boolean("ceph.features.monclockcheck", "MONCLOCKCHECK");
    CE_FEATURES_MONENC = boolean("ceph.features.monenc", "MONENC");
    CE_FEATURES_MONNAMES = boolean("ceph.features.monnames", "MONNAMES");
    CE_FEATURES_MSG_AUTH = boolean("ceph.features.msg_auth", "MSG_AUTH");
    CE_FEATURES_MSGR_KEEPALIVE2 = boolean("ceph.features.msgr_keepalive2", "MSGR_KEEPALIVE2");
    CE_FEATURES_NOSRCADDR = boolean("ceph.features.nosrcaddr", "NOSRCADDR");
    CE_FEATURES_OBJECTLOCATOR = boolean("ceph.features.objectlocator", "OBJECTLOCATOR");
    CE_FEATURES_OMAP = boolean("ceph.features.omap", "OMAP");
    CE_FEATURES_OSD_CACHEPOOL = boolean("ceph.features.osd_cachepool", "OSD_CACHEPOOL");
    CE_FEATURES_OSD_ERASURE_CODES = boolean("ceph.features.osd_erasure_codes", "OSD_ERASURE_CODES");
    CE_FEATURES_OSD_HBMSGS = boolean("ceph.features.osd_hbmsgs", "OSD_HBMSGS");
    CE_FEATURES_OSD_PACKED_RECOVERY = boolean("ceph.features.osd_packed_recovery", "OSD_PACKED_RECOVERY");
    CE_FEATURES_OSD_PRIMARY_AFFINITY = boolean("ceph.features.osd_primary_affinity", "OSD_PRIMARY_AFFINITY");
    CE_FEATURES_OSD_SNAPMAPPER = boolean("ceph.features.osd_snapmapper", "OSD_SNAPMAPPER");
    CE_FEATURES_OSD_TMAP2OMAP = boolean("ceph.features.osd_tmap2omap", "OSD_TMAP2OMAP");
    CE_FEATURES_OSDENC = boolean("ceph.features.osdenc", "OSDENC");
    CE_FEATURES_OSDHASHPSPOOL = boolean("ceph.features.osdhashpspool", "OSDHASHPSPOOL");
    CE_FEATURES_OSDMAP_ENC = boolean("ceph.features.osdmap_enc", "OSDMAP_ENC");
    CE_FEATURES_OSDREPLYMUX = boolean("ceph.features.osdreplymux", "OSDREPLYMUX");
    CE_FEATURES_PGID64 = boolean("ceph.features.pgid64", "PGID64");
    CE_FEATURES_PGPOOL3 = boolean("ceph.features.pgpool3", "PGPOOL3");
    CE_FEATURES_QUERY_T = boolean("ceph.features.query_t", "QUERY_T");
    CE_FEATURES_RECONNECT_SEQ = boolean("ceph.features.reconnect_seq", "RECONNECT_SEQ");
    CE_FEATURES_RECOVERY_RESERVATION = boolean("ceph.features.recovery_reservation", "RECOVERY_RESERVATION");
    CE_FEATURES_REPLY_CREATE_INODE = boolean("ceph.features.reply_create_inode", "REPLY_CREATE_INODE");
    CE_FEATURES_RESERVED = boolean("ceph.features.reserved", "RESERVED");
    CE_FEATURES_SUBSCRIBE2 = boolean("ceph.features.subscribe2", "SUBSCRIBE2");
    CE_FEATURES_UID = boolean("ceph.features.uid", "UID");
    CE_FILTER = none("ceph.filter", "Filter Data");
    CE_FLAGS_LOSSY = boolean("ceph.flags.lossy", "Lossy");
    CE_FOOT = none("ceph.foot", "Message Footer");
    CE_FOOT_DATA_CRC = hex("ceph.foot.data_crc", "Data Checksum", 8);
    CE_FOOT_FRONT_CRC = hex("ceph.foot.front_crc", "Front Checksum", 8);
    CE_FOOT_MIDDLE_CRC = hex("ceph.foot.middle_crc", "Middle Checksum", 8);
    CE_FOOT_SIGNATURE = hex("ceph.foot.signature", "Signature", 16);
    CE_FRONT_SIZE = uint("ceph.front_size", "Front Size");
    CE_HEAD = none("ceph.head", "Message Header");
    CE_HEAD_VERSION = uint("ceph.head_version", "Version");
    CE_KEEPALIVE_TIME = time("ceph.keepalive.time", "Timestamp");
    CE_MIDDLE_SIZE = uint("ceph.middle_size", "Middle Size");
    CE_MSG_AUTH = none("ceph.msg.auth", "Auth Message");
    CE_MSG_AUTH_PROTO = hex("ceph.msg.auth.proto", "Protocol", 8);
    CE_MSG_AUTH_REPLY = none("ceph.msg.auth_reply", "Auth Reply Message");
    CE_MSG_AUTH_REPLY_ID = hex("ceph.msg.auth_reply.id", "Global ID", 16);
    CE_MSG_AUTH_REPLY_MSG = string("ceph.msg.auth_reply.msg", "Message");
    CE_MSG_AUTH_REPLY_PROTO = hex("ceph.msg.auth_reply.proto", "Protocol", 8);
    CE_MSG_AUTH_REPLY_RESULT = int("ceph.msg.auth_reply.result", "Result");
    CE_MSG_MON_SUB = none("ceph.msg.mon_sub", "Mon Subscribe Message");
    CE_MSG_MON_SUB_FLAGS = hex("ceph.msg.mon_sub.flags", "Flags", 2);
    CE_MSG_MON_SUB_FLAGS_ONETIME = boolean("ceph.msg.mon_sub.flags.onetime", "One Time");
    CE_MSG_MON_SUB_ITEM = none("ceph.msg.mon_sub.item", "Subscription Item");
    CE_MSG_MON_SUB_ITEM_LEN = uint("ceph.msg.mon_sub.item_len", "Number of items");
    CE_MSG_MON_SUB_START = uint("ceph.msg.mon_sub.start", "Start Time");
    CE_MSG_MON_SUB_WHAT = string("ceph.msg.mon_sub.what", "What");
    CE_MSG_MON_SUB_ACK = none("ceph.msg.mon_sub_ack", "Subscription Acknowledgment");
    CE_MSG_MON_SUB_ACK_FSID = string("ceph.msg.mon_sub_ack.fsid", "FSID");
    CE_MSG_MON_SUB_ACK_INTERVAL = uint("ceph.msg.mon_sub_ack.interval", "Interval");
    CE_NODE = none("ceph.node", "Source Name");
    CE_NODE_ID = uint("ceph.node_id", "ID");
    CE_NODE_NONCE = hex("ceph.node_nonce", "Nonce", 8);
    CE_NODE_TYPE = hex("ceph.node_type", "Source Node Type", 8).vals(&[(0,"Unknown"),(1,"Monitor"),(2,"Meta Data Server"),(4,"Object Storage Daemon"),(8,"Client"),(0x10,"Manager"),(0x20,"Authentication Server")]);
    CE_PAXOS = none("ceph.paxos", "Paxos Message");
    CE_PAXOS_MON = int("ceph.paxos.mon", "Mon");
    CE_PAXOS_TID = uint("ceph.paxos.tid", "Mon Transaction ID");
    CE_PAXOS_VER = uint("ceph.paxos.ver", "Paxos Version");
    CE_PRIORITY = uint("ceph.priority", "Priority");
    CE_RESERVED = hex("ceph.reserved", "Reserved", 4);
    CE_SEQ = uint("ceph.seq", "Sequence Number");
    CE_SEQ_EXISTING_NEW = uint("ceph.seq_existing", "Existing Sequence Number");
    CE_SERVER_INFO = none("ceph.server_info", "Server's Identity");
    CE_SOCKADDR = none("ceph.sockaddr", "Network Address");
    CE_SRC = string("ceph.src", "Source Node Name");
    CE_SRC_TYPE = hex("ceph.src.type", "Source Node Type", 2).vals(&[(0,"unknown"),(1,"mon"),(2,"mds"),(4,"osd"),(8,"client"),(0x10,"mgr"),(0x20,"auth")]);
    CE_STRING_DATA = string("ceph.string.data", "Data");
    CE_STRING_SIZE = uint("ceph.string.size", "Size");
    CE_TAG = hex("ceph.tag", "Tag", 2).vals(&[(1,"server->client: ready for messages"),(2,"server->client: reset, try again"),(3,"server->client: wait for racing incoming connection"),(4,"server->client, cseq retry"),(5,"server->client, gseq retry"),(6,"closing pipe"),(7,"message"),(8,"message ack"),(9,"keepalive"),(10,"bad protocol version"),(11,"bad authorizer"),(12,"insufficient features"),(13,"64-bit int follows with seen seq number"),(14,"keepalive2"),(15,"keepalive2 reply"),(16,"cephx v2 doing server challenge")]);
    CE_TID = uint("ceph.tid", "Transaction ID");
    CE_TYPE = hex("ceph.type", "Type", 4);
    CE_VER = string("ceph.ver", "Version");
    GI = proto("git", "Git Smart Protocol", "Git");
    GI_DATA = bytes("git.data", "Packet data");
    GI_LENGTH = hex("git.length", "Packet length", 4);
    GI_PACKET_TYPE = uint("git.packet_type", "Git Packet Type").vals(&[(0,"Flush"),(1,"Delimiter"),(2,"Response end")]);
    GI_SIDEBAND_CONTROL_CODE = hex("git.sideband_control_code", "Sideband control code", 2).vals(&[(1,"Git packfile data"),(2,"Git progress data"),(3,"Git error data")]);
    GI_VERSION = uint("git.version", "Git Protocol Version").vals(&[(1,"Git protocol version 1"),(2,"Git protocol version 2")]);
    IS = proto("iscsi", "iSCSI", "iSCSI");
    IS_I = boolean("iscsi.I", "I");
    IS_AHS_BIDIR_LENGTH = uint("iscsi.ahs.bidir.length", "Bidirectional Read Data Length");
    IS_AHS_EXTENDED_CDB = bytes("iscsi.ahs.extended_cdb", "AHS Extended CDB");
    IS_AHS_LENGTH = uint("iscsi.ahs.length", "AHS Length");
    IS_AHS_TYPE = uint("iscsi.ahs.type", "AHS Type").vals(&[(1,"Extended CDB"),(2,"Expected Bidirection Read Data Length")]);
    IS_AHS_UNKNOWN_BLOB = bytes("iscsi.ahs.unknown_blob", "Unknown AHS blob");
    IS_ASYNCEVENT = hex("iscsi.asyncevent", "AsyncEvent", 2).vals(&[(0,"A SCSI asynchronous event is reported in the sense data"),(1,"Target requests logout"),(2,"Target will/has dropped connection"),(3,"Target will/has dropped all connections"),(4,"Target requests parameter negotiation"),(255,"Vendor specific")]);
    IS_ASYNCEVENTDATA = bytes("iscsi.asynceventdata", "AsyncEventData");
    IS_BUFFEROFFSET = uint("iscsi.bufferOffset", "BufferOffset").disp(Disp::DecHex(8));
    IS_CID = hex("iscsi.cid", "CID", 4);
    IS_CMDSN = uint("iscsi.cmdsn", "CmdSN").disp(Disp::DecHex(8));
    IS_DATA_IN_FRAME = framenum("iscsi.data_in_frame", "Data In in");
    IS_DATA_OUT_FRAME = framenum("iscsi.data_out_frame", "Final Data Out in");
    IS_DATADIGEST32 = hex("iscsi.datadigest32", "DataDigest", 8);
    IS_DATASEGMENTLENGTH = uint("iscsi.datasegmentlength", "DataSegmentLength").disp(Disp::DecHex(8));
    IS_DATASN = uint("iscsi.datasn", "DataSN").disp(Disp::DecHex(8));
    IS_DESIREDDATALENGTH = uint("iscsi.desireddatalength", "DesiredDataLength").disp(Disp::DecHex(8));
    IS_ERROR_RECOVERY_LEVEL = uint("iscsi.error_recovery_level", "Error Recovery Level").vals(&[(0,"Session recovery class"),(1,"Digest failure recovery"),(2,"Connection recovery class")]);
    IS_EVENTVENDORCODE = hex("iscsi.eventvendorcode", "EventVendorCode", 2);
    IS_EXPCMDSN = uint("iscsi.expcmdsn", "ExpCmdSN").disp(Disp::DecHex(8));
    IS_EXPDATASN = hex("iscsi.expdatasn", "ExpDataSN", 8);
    IS_EXPSTATSN = uint("iscsi.expstatsn", "ExpStatSN").disp(Disp::DecHex(8));
    IS_FLAGS = hex("iscsi.flags", "Flags", 2);
    IS_HEADERDIGEST32 = hex("iscsi.headerdigest32", "HeaderDigest", 8);
    IS_IMMEDIATEDATA = bytes("iscsi.immediatedata", "ImmediateData");
    IS_INITIATORTASKTAG = hex("iscsi.initiatortasktag", "InitiatorTaskTag", 8);
    IS_ISID = bytes("iscsi.isid", "ISID");
    IS_ISID_A = hex("iscsi.isid.a", "ISID_a", 2);
    IS_ISID_B = hex("iscsi.isid.b", "ISID_b", 4);
    IS_ISID_C = hex("iscsi.isid.c", "ISID_c", 2);
    IS_ISID_D = hex("iscsi.isid.d", "ISID_d", 4);
    IS_ISID_T = hex("iscsi.isid.t", "ISID_t", 2);
    IS_KEYVALUE = string("iscsi.keyvalue", "KeyValue");
    IS_LOGIN_C = boolean("iscsi.login.C", "C");
    IS_LOGIN_T = boolean("iscsi.login.T", "T");
    IS_LOGIN_AUTH_METHOD = string("iscsi.login.auth_method", "Auth Method");
    IS_LOGIN_CHAP_A = uint("iscsi.login.chap_a", "CHAP_A").vals(&[(5,"CHAP with MD5"),(7,"CHAP with SHA1")]);
    IS_LOGIN_CHAP_C = string("iscsi.login.chap_c", "CHAP_C");
    IS_LOGIN_CHAP_I = uint("iscsi.login.chap_i", "CHAP_I");
    IS_LOGIN_CHAP_N = string("iscsi.login.chap_n", "CHAP_N");
    IS_LOGIN_CHAP_R = string("iscsi.login.chap_r", "CHAP_R");
    IS_LOGIN_CSG = hex("iscsi.login.csg", "CSG", 2).vals(&[(0,"Security negotiation"),(1,"Operational negotiation"),(3,"Full feature phase")]);
    IS_LOGIN_DATA_DIGEST = string("iscsi.login.data_digest", "Data Digest");
    IS_LOGIN_DATA_PDU_IN_ORDER = string("iscsi.login.data_pdu_in_order", "Data Pdu In Order");
    IS_LOGIN_DATA_SEQUENCE_IN_ORDER = string("iscsi.login.data_sequence_in_order", "Data Sequence In Order");
    IS_LOGIN_DEFAULT_TIME_TO_RETAIN = uint("iscsi.login.default_time_to_retain", "Default Time To Retain");
    IS_LOGIN_DEFAULT_TIME_TO_WAIT = uint("iscsi.login.default_time_to_wait", "Default Time To Wait");
    IS_LOGIN_FIRST_BURST_LENGTH = uint("iscsi.login.first_burst_length", "First Burst Length");
    IS_LOGIN_HEADER_DIGEST = string("iscsi.login.header_digest", "Header Digest");
    IS_LOGIN_IF_MARKER = string("iscsi.login.if_marker", "IF Marker");
    IS_LOGIN_IMMEDIATE_DATA = string("iscsi.login.immediate_data", "Immediate Data");
    IS_LOGIN_INITIALR2T = string("iscsi.login.initialr2t", "Initial R2T");
    IS_LOGIN_INITIATOR_NAME = string("iscsi.login.initiator_name", "Initiator Name");
    IS_LOGIN_MAX_BURST_LENGTH = uint("iscsi.login.max_burst_length", "Max Burst Length");
    IS_LOGIN_MAX_CONNECTIONS = uint("iscsi.login.max_connections", "Max Connections");
    IS_LOGIN_MAX_OUTSTANDING_R2T = uint("iscsi.login.max_outstanding_r2t", "Max Outstanding R2T");
    IS_LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH = uint("iscsi.login.max_recv_data_segment_length", "Max Recv Data Segment Length");
    IS_LOGIN_NSG = hex("iscsi.login.nsg", "NSG", 2).vals(&[(0,"Security negotiation"),(1,"Operational negotiation"),(3,"Full feature phase")]);
    IS_LOGIN_OF_MARKER = string("iscsi.login.of_marker", "OF Marker");
    IS_LOGIN_SEND_TARGETS = string("iscsi.login.send_targets", "Send Targets");
    IS_LOGIN_SESSION_TYPE = string("iscsi.login.session_type", "Session Type");
    IS_LOGIN_STATUS = hex("iscsi.login.status", "Status", 4).vals(&[(0,"Success"),(0x101,"Target moved temporarily"),(0x102,"Target moved permanently"),(0x200,"Initiator error"),(0x201,"Authentication failure"),(0x202,"Authorization failure"),(0x203,"Target not found"),(0x204,"Target removed"),(0x205,"Unsupported version"),(0x206,"Too many connections"),(0x207,"Missing parameter"),(0x208,"Can't include in session"),(0x209,"Session type not supported"),(0x20a,"Session does not exist"),(0x20b,"Invalid request during login"),(0x300,"Target error"),(0x301,"Service unavailable"),(0x302,"Out of resources")]);
    IS_LOGIN_TARGET_ADDRESS = string("iscsi.login.target_address", "Target Address");
    IS_LOGIN_TARGET_ALIAS = string("iscsi.login.target_alias", "Target Alias");
    IS_LOGIN_TARGET_NAME = string("iscsi.login.target_name", "Target Name");
    IS_LOGIN_TARGET_PORTAL_GROUP_TAG = uint("iscsi.login.target_portal_group_tag", "Target Portal Group Tag");
    IS_LOGOUT_REASON = hex("iscsi.logout.reason", "Reason", 2).vals(&[(0,"Close session"),(1,"Close connection"),(2,"Remove connection for recovery")]);
    IS_LOGOUT_RESPONSE = hex("iscsi.logout.response", "Response", 2).vals(&[(0,"Connection closed successfully"),(1,"CID not found"),(2,"Connection recovery not supported"),(3,"Cleanup failed for various reasons")]);
    IS_MAXCMDSN = uint("iscsi.maxcmdsn", "MaxCmdSN").disp(Disp::DecHex(8));
    IS_OPCODE = hex("iscsi.opcode", "Opcode", 2).vals(&[(0,"NOP Out"),(1,"SCSI Command"),(2,"Task Management Function"),(3,"Login Command"),(4,"Text Command"),(5,"SCSI Data Out"),(6,"Logout Command"),(0x10,"SNACK Request"),(0x1c,"Vendor Specific I0"),(0x1d,"Vendor Specific I1"),(0x1e,"Vendor Specific I2"),(0x20,"NOP In"),(0x21,"SCSI Response"),(0x22,"Task Management Function Response"),(0x23,"Login Response"),(0x24,"Text Response"),(0x25,"SCSI Data In"),(0x26,"Logout Response"),(0x31,"Ready To Transfer"),(0x32,"Asynchronous Message"),(0x3c,"Vendor Specific T0"),(0x3d,"Vendor Specific T1"),(0x3e,"Vendor Specific T2"),(0x3f,"Reject")]);
    IS_PADDING = bytes("iscsi.padding", "Padding");
    IS_PARAMETER1 = hex("iscsi.parameter1", "Parameter1", 4);
    IS_PARAMETER2 = hex("iscsi.parameter2", "Parameter2", 4);
    IS_PARAMETER3 = hex("iscsi.parameter3", "Parameter3", 4);
    IS_PINGDATA = bytes("iscsi.pingdata", "PingData");
    IS_R2T_FRAME = framenum("iscsi.r2t_frame", "Ready To Transfer");
    IS_R2T_TIME = duration("iscsi.r2t_time", "Time from request to R2T");
    IS_R2TSN = uint("iscsi.r2tsn", "R2TSN").disp(Disp::DecHex(8));
    IS_REFCMDSN = uint("iscsi.refcmdsn", "RefCmdSN").disp(Disp::DecHex(8));
    IS_REJECT_REASON = hex("iscsi.reject.reason", "Reason", 2).vals(&[(2,"Data (payload) digest error"),(3,"Data SNACK reject (data digest error retry)"),(4,"Protocol error"),(5,"Command not supported"),(6,"Immediate command rejected (too many immediate commands)"),(7,"Task in progress"),(8,"Invalid Data Ack"),(9,"Invalid PDU field"),(0xa,"Long operation reject"),(0xb,"Negotiation reset"),(0xc,"Waiting for logout")]);
    IS_REQUEST_FRAME = framenum("iscsi.request_frame", "Request in");
    IS_RESPONSE_FRAME = framenum("iscsi.response_frame", "Response in");
    IS_SCSICOMMAND_F = boolean("iscsi.scsicommand.F", "F");
    IS_SCSICOMMAND_R = boolean("iscsi.scsicommand.R", "R");
    IS_SCSICOMMAND_W = boolean("iscsi.scsicommand.W", "W");
    IS_SCSICOMMAND_ATTR = hex("iscsi.scsicommand.attr", "Attr", 2).vals(&[(0,"Untagged"),(1,"Simple"),(2,"Ordered"),(3,"Head of Queue"),(4,"ACA")]);
    IS_SCSICOMMAND_EXPECTEDDATATRANSFERLENGTH = uint("iscsi.scsicommand.expecteddatatransferlength", "ExpectedDataTransferLength").disp(Disp::DecHex(8));
    IS_SCSIDATA_A = boolean("iscsi.scsidata.A", "A");
    IS_SCSIDATA_F = boolean("iscsi.scsidata.F", "F");
    IS_SCSIDATA_O = boolean("iscsi.scsidata.O", "O");
    IS_SCSIDATA_S = boolean("iscsi.scsidata.S", "S");
    IS_SCSIDATA_U = boolean("iscsi.scsidata.U", "U");
    IS_SCSIDATA_READRESIDUALCOUNT = uint("iscsi.scsidata.readresidualcount", "ResidualCount").disp(Disp::DecHex(8));
    IS_SCSIRESPONSE_O = boolean("iscsi.scsiresponse.O", "O");
    IS_SCSIRESPONSE_U = boolean("iscsi.scsiresponse.U", "U");
    IS_SCSIRESPONSE_BIDIREADRESIDUALCOUNT = uint("iscsi.scsiresponse.bidireadresidualcount", "BidiReadResidualCount").disp(Disp::DecHex(8));
    IS_SCSIRESPONSE_O_ = boolean("iscsi.scsiresponse.o", "o");
    IS_SCSIRESPONSE_RESIDUALCOUNT = uint("iscsi.scsiresponse.residualcount", "ResidualCount").disp(Disp::DecHex(8));
    IS_SCSIRESPONSE_RESPONSE = hex("iscsi.scsiresponse.response", "Response", 2).vals(&[(0,"Command completed at target"),(1,"Response does not contain SCSI status")]);
    IS_SCSIRESPONSE_SENSELENGTH = uint("iscsi.scsiresponse.senselength", "SenseLength").disp(Disp::DecHex(4));
    IS_SCSIRESPONSE_STATUS = hex("iscsi.scsiresponse.status", "Status", 2).vals(&[(0,"Good"),(2,"Check Condition"),(4,"Condition Met"),(8,"Busy"),(0x18,"Reservation Conflict"),(0x28,"Task Set Full"),(0x30,"ACA Active"),(0x40,"Task Aborted")]);
    IS_SCSIRESPONSE_U_ = boolean("iscsi.scsiresponse.u", "u");
    IS_SNACK_BEGRUN = hex("iscsi.snack.begrun", "BegRun", 8);
    IS_SNACK_RUNLENGTH = uint("iscsi.snack.runlength", "RunLength").disp(Disp::DecHex(8));
    IS_SNACK_TYPE = uint("iscsi.snack.type", "S").vals(&[(0,"Data/R2T"),(1,"Status"),(2,"Data ACK"),(3,"R-Data")]);
    IS_STATSN = uint("iscsi.statsn", "StatSN").disp(Disp::DecHex(8));
    IS_TARGETTRANSFERTAG = hex("iscsi.targettransfertag", "TargetTransferTag", 8);
    IS_TASKMANFUN_FUNCTION = hex("iscsi.taskmanfun.function", "Function", 2).vals(&[(1,"Abort Task"),(2,"Abort Task Set"),(3,"Clear ACA"),(4,"Clear Task Set"),(5,"Logical Unit Reset"),(6,"Target Warm Reset"),(7,"Target Cold Reset"),(8,"Target Task Reassign")]);
    IS_TASKMANFUN_REFERENCEDTASKTAG = hex("iscsi.taskmanfun.referencedtasktag", "ReferencedTaskTag", 8);
    IS_TASKMANFUN_RESPONSE = hex("iscsi.taskmanfun.response", "Response", 2).vals(&[(0,"Function complete"),(1,"Task not in task set"),(2,"LUN does not exist"),(3,"Task still allegiant"),(4,"Task allegiance reassignment not supported"),(5,"Task management function not supported"),(6,"Function authorisation failed"),(255,"Function rejected")]);
    IS_TEXT_C = boolean("iscsi.text.C", "C");
    IS_TEXT_F = boolean("iscsi.text.F", "F");
    IS_TIME = duration("iscsi.time", "Time from request");
    IS_TIME2RETAIN = hex("iscsi.time2retain", "Time2Retain", 4);
    IS_TIME2WAIT = hex("iscsi.time2wait", "Time2Wait", 4);
    IS_TOTALAHSLENGTH = uint("iscsi.totalahslength", "TotalAHSLength").disp(Disp::DecHex(2));
    IS_TSIH = hex("iscsi.tsih", "TSIH", 4);
    IS_VENDORSPECIFICDATA = bytes("iscsi.vendorspecificdata", "VendorSpecificData");
    IS_VERSIONACTIVE = hex("iscsi.versionactive", "VersionActive", 2);
    IS_VERSIONMAX = hex("iscsi.versionmax", "VersionMax", 2);
    IS_VERSIONMIN = hex("iscsi.versionmin", "VersionMin", 2);
    NB = proto("nbd", "Network Block Device", "NBD");
    NB_BLOCK_SIZE_MIN = uint("nbd.block_size.min", "Minimum Block Size");
    NB_BLOCK_SIZE_PREFER = uint("nbd.block_size.prefer", "Preferred Block Size");
    NB_CLI_FLAGS = hex("nbd.cli.flags", "Client Flags", 8);
    NB_CLI_FLAGS_FIXED_NEW = boolean("nbd.cli.flags.fixed_new", "Fixed Newstyle");
    NB_CLI_FLAGS_NO_ZEROES = boolean("nbd.cli.flags.no_zeroes", "No Zeroes");
    NB_CMD_FLAGS = hex("nbd.cmd.flags", "Command Flags", 4);
    NB_CMD_FLAGS_DF = boolean("nbd.cmd.flags.df", "Don't Fragment");
    NB_CMD_FLAGS_FAST_ZERO = boolean("nbd.cmd.flags.fast_zero", "Fast Zero");
    NB_CMD_FLAGS_FUA = boolean("nbd.cmd.flags.fua", "Forced Unit Access");
    NB_CMD_FLAGS_NO_HOLE = boolean("nbd.cmd.flags.no_hole", "No Hole");
    NB_CMD_FLAGS_PAYLOAD_LEN = boolean("nbd.cmd.flags.payload_len", "Payload Len");
    NB_CMD_FLAGS_REQ_ONE = boolean("nbd.cmd.flags.req_one", "Request One");
    NB_DATA = bytes("nbd.data", "Data");
    NB_ERROR = uint("nbd.error", "Error").vals(&[(0,"Success"),(1,"Operation not permitted"),(5,"Input/output error"),(12,"Cannot allocate memory"),(22,"Invalid argument"),(28,"No space left on device"),(75,"Value too large"),(95,"Operation not supported"),(108,"Server is in the process of being shut down")]);
    NB_ERROR_MSG = string("nbd.error_msg", "Error Message");
    NB_ERROR_MSG_LEN = uint("nbd.error_msg.len", "Message Length");
    NB_EXPORT_DESCRIPTION = string("nbd.export.description", "Export Description");
    NB_EXPORT_NAME = string("nbd.export.name", "Export Name");
    NB_EXPORT_NAME_LEN = uint("nbd.export.name.len", "Export Name Length");
    NB_EXPORT_SIZE = uint("nbd.export.size", "Export Size").units(" bytes");
    NB_EXPORT_TRANS_FLAGS = hex("nbd.export.trans.flags", "Transmission Flags", 4);
    NB_FROM = hex("nbd.from", "From", 16);
    NB_HANDLE = hex("nbd.handle", "Handle", 16);
    NB_HND_FLAGS = hex("nbd.hnd.flags", "Handshake Flags", 4);
    NB_HND_FLAGS_FIXED_NEW = boolean("nbd.hnd.flags.fixed_new", "Fixed Newstyle");
    NB_HND_FLAGS_NO_ZEROES = boolean("nbd.hnd.flags.no_zeroes", "No Zeroes");
    NB_HND_MAGIC = hex("nbd.hnd.magic", "Magic", 16);
    NB_HND_OPT = hex("nbd.hnd.opt", "Option", 8).vals(&[(1,"Export Name"),(2,"Abort"),(3,"List"),(4,"Peek Export"),(5,"STARTTLS"),(6,"Info"),(7,"Go"),(8,"Structured Reply"),(9,"List Metadata Contexts"),(10,"Set Metadata Contexts"),(11,"Extended Headers")]);
    NB_HND_REPLY = hex("nbd.hnd.reply", "Reply", 8).vals(&[(1,"ACK"),(2,"Server"),(3,"Information"),(4,"Metadata Context"),(0x80000001,"Unknown option"),(0x80000002,"Forbidden by policy"),(0x80000003,"Syntactically or semantically invalid"),(0x80000004,"Unsupported by platform or as compiled"),(0x80000005,"TLS required"),(0x80000006,"Export not available"),(0x80000007,"Server shutdown in process"),(0x80000008,"Export requires negotiating non-default block size support"),(0x80000009,"Request or reply too large to process"),(0x8000000a,"Export requires negotiating extended header support")]);
    NB_HOLE_SIZE = uint("nbd.hole_size", "Hole Size");
    NB_INFO = uint("nbd.info", "Information Type").vals(&[(0,"Export"),(1,"Name"),(2,"Description"),(3,"Block Size")]);
    NB_INFO_NUM = uint("nbd.info.num", "Number of Information Requests");
    NB_LEN = uint("nbd.len", "Length");
    NB_MAGIC = hex("nbd.magic", "Magic", 8);
    NB_META_CONTEXT_ID = uint("nbd.meta_context.id", "Metadata Context ID");
    NB_META_CONTEXT_NAME = string("nbd.meta_context.name", "Metadata Context Name");
    NB_PAYLOAD_SIZE_MAX = uint("nbd.payload_size.max", "Maximum Payload Size");
    NB_QUERY = uint("nbd.query", "Query");
    NB_QUERY_NUM = uint("nbd.query.num", "Number of Queries");
    NB_REPLY_FLAGS = hex("nbd.reply.flags", "Reply Flags", 4);
    NB_REPLY_FLAGS_DONE = boolean("nbd.reply.flags.done", "Done");
    NB_REPLY_TYPE = uint("nbd.reply.type", "Reply Type").vals(&[(0,"NBD_REPLY_NONE"),(1,"NBD_REPLY_OFFSET_DATA"),(2,"NBD_REPLY_OFFSET_HOLE"),(5,"NBD_REPLY_BLOCK_STATUS"),(6,"NBD_REPLY_BLOCK_STATUS_EXT"),(32769,"NBD_REPLY_ERROR"),(32770,"NBD_REPLY_ERROR_OFFSET")]);
    NB_RESERVED = bytes("nbd.reserved", "Reserved (Zeroes)");
    NB_RESPONSE_IN = framenum("nbd.response_in", "Response In");
    NB_RESPONSE_TO = framenum("nbd.response_to", "Request In");
    NB_STATUS_FLAGS = uint("nbd.status_flags", "Block Status Flags");
    NB_TIME = duration("nbd.time", "Time");
    NB_TRANS_FLAGS_BLOCK_STATUS_PAYLOAD = boolean("nbd.trans.flags.block_status_payload", "Block Status Payload");
    NB_TRANS_FLAGS_CACHE = boolean("nbd.trans.flags.cache", "Cache");
    NB_TRANS_FLAGS_DF = boolean("nbd.trans.flags.df", "Don't Fragment");
    NB_TRANS_FLAGS_FAST_ZERO = boolean("nbd.trans.flags.fast_zero", "Fast Zeroes");
    NB_TRANS_FLAGS_FLUSH = boolean("nbd.trans.flags.flush", "Flush");
    NB_TRANS_FLAGS_FUA = boolean("nbd.trans.flags.fua", "Forced Unit Access");
    NB_TRANS_FLAGS_HAS_FLAGS = boolean("nbd.trans.flags.has_flags", "Has Flags");
    NB_TRANS_FLAGS_MULTI_CONN = boolean("nbd.trans.flags.multi_conn", "Multiple Connections");
    NB_TRANS_FLAGS_READ_ONLY = boolean("nbd.trans.flags.read_only", "Read Only");
    NB_TRANS_FLAGS_RESIZE = boolean("nbd.trans.flags.resize", "Resize");
    NB_TRANS_FLAGS_ROTATIONAL = boolean("nbd.trans.flags.rotational", "Rotational");
    NB_TRANS_FLAGS_TRIM = boolean("nbd.trans.flags.trim", "Trim");
    NB_TRANS_FLAGS_WRITE_ZEROES = boolean("nbd.trans.flags.write_zeroes", "Write Zeroes");
    NB_TYPE = uint("nbd.type", "Type").vals(&[(0,"Read"),(1,"Write"),(2,"Disconnect"),(3,"Flush"),(4,"Trim"),(5,"Cache"),(6,"Write Zeroes"),(7,"Block Status"),(8,"Resize")]);
    NV = proto("nvme", "NVM Express", "NVMe");
    NT = proto("nvme-tcp", "NVM Express Fabrics TCP", "NVMe/TCP");
    NT_C2HTERMREQ = none("nvme-tcp.c2htermreq", "C2HTermReq");
    NT_C2HTERMREQ_DATA = none("nvme-tcp.c2htermreq.data", "Terminated PDU header");
    NT_C2HTERMREQ_FES = hex("nvme-tcp.c2htermreq.fes", "Fatal error status", 4).vals(&[(1,"Invalid PDU Header Field"),(2,"PDU Sequence Error"),(3,"Header Digest Error"),(4,"Data Transfer Out of Range"),(5,"R2T Limit Exceeded"),(6,"Unsupported Parameter")]);
    NT_C2HTERMREQ_PHD = hex("nvme-tcp.c2htermreq.phd", "PDU header digest", 8);
    NT_C2HTERMREQ_PHFO = hex("nvme-tcp.c2htermreq.phfo", "PDU header field offset", 8);
    NT_C2HTERMREQ_RESERVED = hex("nvme-tcp.c2htermreq.reserved", "Reserved", 8);
    NT_C2HTERMREQ_UPFO = hex("nvme-tcp.c2htermreq.upfo", "Unsupported parameter field offset", 8);
    NT_CMD_CID = hex("nvme-tcp.cmd.cid", "Command ID", 4);
    NT_CMD_DATA = none("nvme-tcp.cmd.data", "Data");
    NT_CMD_QID = hex("nvme-tcp.cmd.qid", "Cmd Qid", 4).vals(&[(0,"AQ"),(1,"IOQ")]);
    NT_CMD_PKT = framenum("nvme-tcp.cmd_pkt", "Cmd in");
    NT_DATA = none("nvme-tcp.data", "NVMe/TCP Data PDU");
    NT_DATA_LENGTH = uint("nvme-tcp.data.length", "Data Length");
    NT_DATA_OFFSET = uint("nvme-tcp.data.offset", "Data Offset");
    NT_DATA_RSVD = bytes("nvme-tcp.data.rsvd", "Reserved");
    NT_DDGST = hex("nvme-tcp.ddgst", "PDU Data Digest", 8);
    NT_DDGST_STATUS = uint("nvme-tcp.ddgst.status", "Data Digest Status");
    NT_FLAGS = hex("nvme-tcp.flags", "Pdu Specific Flags", 2);
    NT_FLAGS_PDU_DATA_LAST = boolean("nvme-tcp.flags.pdu.data_last", "PDU Data Last");
    NT_FLAGS_PDU_DATA_SUCCESS = boolean("nvme-tcp.flags.pdu.data_success", "PDU Data Success");
    NT_FLAGS_PDU_DDGST = boolean("nvme-tcp.flags.pdu.ddgst", "PDU Data Digest");
    NT_FLAGS_PDU_HDGST = boolean("nvme-tcp.flags.pdu.hdgst", "PDU Header Digest");
    NT_H2CTERMREQ = none("nvme-tcp.h2ctermreq", "H2CTermReq");
    NT_H2CTERMREQ_DATA = none("nvme-tcp.h2ctermreq.data", "Terminated PDU header");
    NT_H2CTERMREQ_FES = hex("nvme-tcp.h2ctermreq.fes", "Fatal error status", 4).vals(&[(1,"Invalid PDU Header Field"),(2,"PDU Sequence Error"),(3,"Header Digest Error"),(4,"Data Transfer Out of Range"),(5,"Data Transfer Limit Exceeded"),(6,"Unsupported Parameter")]);
    NT_H2CTERMREQ_PHD = hex("nvme-tcp.h2ctermreq.phd", "PDU header digest", 8);
    NT_H2CTERMREQ_PHFO = hex("nvme-tcp.h2ctermreq.phfo", "PDU header field offset", 8);
    NT_H2CTERMREQ_RESERVED = hex("nvme-tcp.h2ctermreq.reserved", "Reserved", 8);
    NT_H2CTERMREQ_UPFO = hex("nvme-tcp.h2ctermreq.upfo", "Unsupported parameter field offset", 8);
    NT_HDGST = hex("nvme-tcp.hdgst", "PDU Header Digest", 8);
    NT_HDGST_STATUS = uint("nvme-tcp.hdgst.status", "Header Digest Status");
    NT_HLEN = uint("nvme-tcp.hlen", "Pdu Header Length");
    NT_ICREQ = none("nvme-tcp.icreq", "ICReq");
    NT_ICREQ_DIGEST = uint("nvme-tcp.icreq.digest", "Digest Types Enabled");
    NT_ICREQ_HPDA = uint("nvme-tcp.icreq.hpda", "Host Pdu data alignment");
    NT_ICREQ_MAXR2T = uint("nvme-tcp.icreq.maxr2t", "Maximum r2ts per request");
    NT_ICREQ_PFV = uint("nvme-tcp.icreq.pfv", "Pdu Version Format");
    NT_ICRESP = none("nvme-tcp.icresp", "ICResp");
    NT_ICRESP_CPDA = uint("nvme-tcp.icresp.cpda", "Controller Pdu data alignment");
    NT_ICRESP_DIGEST = uint("nvme-tcp.icresp.digest", "Digest types enabled");
    NT_ICRESP_MAXDATA = uint("nvme-tcp.icresp.maxdata", "Maximum data capsules per r2t supported");
    NT_ICRESP_PFV = uint("nvme-tcp.icresp.pfv", "Pdu Version Format");
    NT_PDO = uint("nvme-tcp.pdo", "Pdu Data Offset");
    NT_PLEN = uint("nvme-tcp.plen", "Packet Length");
    NT_R2T = none("nvme-tcp.r2t", "R2T");
    NT_R2T_LENGTH = uint("nvme-tcp.r2t.length", "R2T Length");
    NT_R2T_OFFSET = uint("nvme-tcp.r2t.offset", "R2T Offset");
    NT_R2T_RSVD = bytes("nvme-tcp.r2t.rsvd", "Reserved");
    NT_TTAG = hex("nvme-tcp.ttag", "Transfer Tag", 4);
    NT_TYPE = uint("nvme-tcp.type", "Pdu Type").vals(&[(0,"ICReq"),(1,"ICResp"),(2,"H2CTermReq"),(3,"C2HTermReq"),(4,"CapsuleCommand"),(5,"CapsuleResponse"),(6,"H2CData"),(7,"C2HData"),(9,"Ready To Transfer"),(10,"KDReq"),(11,"KDResp")]);
    NT_UNKNOWN_DATA = bytes("nvme-tcp.unknown_data", "Unknown Data");
    NV_CMD_SGL_SUBTYPE = hex("nvme.cmd.sgl.subtype", "Descriptor Sub Type", 2);
    NV_CMD_SGL_TYPE = hex("nvme.cmd.sgl.type", "Descriptor Type", 2);
    NV_CMD_SGL1_ADDR = hex("nvme.cmd.sgl1.addr", "Address", 16);
    NV_CMD_SGL1_LEN = uint("nvme.cmd.sgl1.len", "Length");
    NV_CMD_SGL1_RSVD = bytes("nvme.cmd.sgl1.rsvd", "Reserved");
    NV_CQE_CID = hex("nvme.cqe.cid", "Command Identifier", 4);
    NV_CQE_SQHD = hex("nvme.cqe.sqhd", "SQ Head Pointer", 4);
    NV_CQE_SQID = hex("nvme.cqe.sqid", "SQ Identifier", 4);
    NV_CQE_STATUS = hex("nvme.cqe.status", "Status Field", 4);
    NV_CQE_STATUS_CRD = hex("nvme.cqe.status.crd", "Command Retry Delay", 4);
    NV_CQE_STATUS_DNR = boolean("nvme.cqe.status.dnr", "Do not Retry");
    NV_CQE_STATUS_M = boolean("nvme.cqe.status.m", "More Information in Log Page");
    NV_CQE_STATUS_RSVD = hex("nvme.cqe.status.rsvd", "Reserved", 4);
    NV_CQE_STATUS_SC = hex("nvme.cqe.status.sc", "Status Code", 4);
    NV_CQE_STATUS_SCT = hex("nvme.cqe.status.sct", "Status Code Type", 4);
    NV_CQE_PKT = framenum("nvme.cqe_pkt", "Cqe in");
    NV_FABRICS_CMD = none("nvme.fabrics.cmd", "Cmd");
    NV_FABRICS_CMD_CID = hex("nvme.fabrics.cmd.cid", "Command Identifier", 4);
    NV_FABRICS_CMD_CONNECT_CATTR = hex("nvme.fabrics.cmd.connect.cattr", "Connect Attributes", 2);
    NV_FABRICS_CMD_CONNECT_CATTR_DFC = hex("nvme.fabrics.cmd.connect.cattr.dfc", "Disable SQ Flow Control", 2);
    NV_FABRICS_CMD_CONNECT_CATTR_DIOQ = hex("nvme.fabrics.cmd.connect.cattr.dioq", "Support Deletion of IO Queues", 2);
    NV_FABRICS_CMD_CONNECT_CATTR_PC = hex("nvme.fabrics.cmd.connect.cattr.pc", "Priority Class", 2).vals(&[(0,"Urgent"),(1,"High"),(2,"Medium"),(3,"Low")]);
    NV_FABRICS_CMD_CONNECT_CATTR_RSVD = hex("nvme.fabrics.cmd.connect.cattr.rsvd", "Reserved", 2);
    NV_FABRICS_CMD_CONNECT_DATA_CNTRLID = hex("nvme.fabrics.cmd.connect.data.cntrlid", "Controller ID", 4);
    NV_FABRICS_CMD_CONNECT_DATA_HOSTID = bytes("nvme.fabrics.cmd.connect.data.hostid", "Host Identifier");
    NV_FABRICS_CMD_CONNECT_DATA_HOSTNQN = string("nvme.fabrics.cmd.connect.data.hostnqn", "Host NQN");
    NV_FABRICS_CMD_CONNECT_DATA_RSVD0 = bytes("nvme.fabrics.cmd.connect.data.rsvd0", "Reserved");
    NV_FABRICS_CMD_CONNECT_DATA_RSVD1 = bytes("nvme.fabrics.cmd.connect.data.rsvd1", "Reserved");
    NV_FABRICS_CMD_CONNECT_DATA_SUBNQN = string("nvme.fabrics.cmd.connect.data.subnqn", "Subsystem NQN");
    NV_FABRICS_CMD_CONNECT_KATO = uint("nvme.fabrics.cmd.connect.kato", "Keep Alive Timeout");
    NV_FABRICS_CMD_CONNECT_QID = uint("nvme.fabrics.cmd.connect.qid", "Queue ID");
    NV_FABRICS_CMD_CONNECT_RECFMT = uint("nvme.fabrics.cmd.connect.recfmt", "Record Format");
    NV_FABRICS_CMD_CONNECT_RSVD1 = bytes("nvme.fabrics.cmd.connect.rsvd1", "Reserved");
    NV_FABRICS_CMD_CONNECT_RSVD2 = bytes("nvme.fabrics.cmd.connect.rsvd2", "Reserved");
    NV_FABRICS_CMD_CONNECT_RSVD3 = bytes("nvme.fabrics.cmd.connect.rsvd3", "Reserved");
    NV_FABRICS_CMD_CONNECT_SGL1 = none("nvme.fabrics.cmd.connect.sgl1", "SGL1");
    NV_FABRICS_CMD_CONNECT_SQSIZE = uint("nvme.fabrics.cmd.connect.sqsize", "Submission Queue Size");
    NV_FABRICS_CMD_FCTYPE = hex("nvme.fabrics.cmd.fctype", "Fabric Command Type", 2).vals(&[(0,"Property Set"),(1,"Connect"),(4,"Property Get"),(5,"Authentication Send"),(6,"Authentication Recv"),(8,"Disconnect")]);
    NV_FABRICS_CMD_OPC = bytes("nvme.fabrics.cmd.opc", "Opcode");
    NV_FABRICS_CMD_PROP_GET_RSVD2 = bytes("nvme.fabrics.cmd.prop_get.rsvd2", "Reserved");
    NV_FABRICS_CMD_PROP_GET_SET_ATTRIB = hex("nvme.fabrics.cmd.prop_get_set.attrib", "Attributes", 2);
    NV_FABRICS_CMD_PROP_GET_SET_ATTRIB_RSVD = hex("nvme.fabrics.cmd.prop_get_set.attrib.rsvd", "Reserved", 2);
    NV_FABRICS_CMD_PROP_GET_SET_ATTRIB_SIZE = hex("nvme.fabrics.cmd.prop_get_set.attrib.size", "Property Size", 2).vals(&[(0,"4 bytes"),(1,"8 bytes")]);
    NV_FABRICS_CMD_PROP_GET_SET_OFFSET = hex("nvme.fabrics.cmd.prop_get_set.offset", "Offset", 8).vals(&[(0,"Controller Capabilities"),(8,"Version"),(0xc,"Reserved"),(0x10,"Reserved"),(0x14,"Controller Configuration"),(0x18,"Reserved"),(0x1c,"Controller Status"),(0x20,"NVM Subsystem Reset")]);
    NV_FABRICS_CMD_PROP_GET_SET_RSVD0 = bytes("nvme.fabrics.cmd.prop_get_set.rsvd0", "Reserved");
    NV_FABRICS_CMD_PROP_GET_SET_RSVD1 = bytes("nvme.fabrics.cmd.prop_get_set.rsvd1", "Reserved");
    NV_FABRICS_CMD_RSVD = hex("nvme.fabrics.cmd.rsvd", "Reserved", 2);
    NV_FABRICS_CMD_LATENCY = float("nvme.fabrics.cmd_latency", "Cmd Latency");
    NV_FABRICS_CMD_PKT = framenum("nvme.fabrics.cmd_pkt", "Fabric Cmd in");
    NV_FABRICS_CQE = none("nvme.fabrics.cqe", "Cqe");
    NV_FABRICS_CQE_CONNECT_AUTHREQ = hex("nvme.fabrics.cqe.connect.authreq", "Authentication Required", 4);
    NV_FABRICS_CQE_CONNECT_CNTRLID = hex("nvme.fabrics.cqe.connect.cntrlid", "Controller ID", 4);
    NV_FABRICS_CQE_CONNECT_RSVD = bytes("nvme.fabrics.cqe.connect.rsvd", "Reserved");
    NV_FABRICS_CQE_PKT = framenum("nvme.fabrics.cqe_pkt", "Fabric Cqe in");
    NV_FABRICS_PROP_GET_SET_DATA = bytes("nvme.fabrics.prop_get_set.data", "Property Data");
    RS = proto("rsync", "RSYNC File Synchroniser", "RSYNC");
    RS_COMMAND = string("rsync.command", "Client Command String");
    RS_DATA = bytes("rsync.data", "rsync data");
    RS_HDR_MAGIC = string("rsync.hdr_magic", "Magic Header");
    RS_HDR_VERSION = string("rsync.hdr_version", "Header Version");
    RS_MODULE_LIST = string("rsync.module_list", "Server Module List");
    RS_MOTD = string("rsync.motd", "Server MOTD String");
    RS_QUERY = string("rsync.query", "Client Query String");
    RS_RESPONSE = string("rsync.response", "RSYNCD Response String");
}
static IS_ID: Field = uint("iscsi.x.itt", "");
static IS_CDB: Field = uint("iscsi.x.cdb", "");
static IS_LU: Field = uint("iscsi.x.lun", "");
static IS_DG: Field = uint("iscsi.x.digest", "");
static NB_KIND: Field = uint("nbd.x.kind", "");
static NB_ID: Field = uint("nbd.x.id", "");
static NB_RT: Field = uint("nbd.x.type", "");
static NT_ID: Field = uint("nvme.x.id", "");
static NT_REQ: Field = uint("nvme.x.req", "");
static CE_KIND: Field = uint("ceph.x.kind", "");
static CE_SN: Field = string("ceph.x.src", "");
static CE_DN: Field = string("ceph.x.dst", "");
static RS_KIND: Field = uint("rsync.x.kind", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&IS, iscsi).on(&[On(Tcp, 3260), HeurTcp]).heur(is_iscsi).decoder(|| Box::new(Iscsi::default())),
    Dissector::new(&NB, nbd).on(&[On(Tcp, 10809), HeurTcp]).heur(is_nbd).decoder(|| Box::new(Nbd::default())),
    Dissector::new(&NT, nvme_tcp).on(&[On(Tcp, 4420), On(Tcp, 8009)]).heur(|d| d[0] <= 11 && d.get(1).is_none_or(|f| f & 0xf0 == 0)).decoder(|| Box::new(Nvme::default())),
    Dissector::new(&CE, ceph).on(&[On(Tcp, 6789), HeurTcp]).heur(|d| d.starts_with(b"ceph v")).decoder(|| Box::new(Ceph::default())),
    Dissector::new(&RS, rsync).on(&[On(Tcp, 873), HeurTcp]).heur(|d| d.starts_with(b"@RSYNCD: ")).decoder(|| Box::new(Rsync::default())),
    Dissector::new(&GI, git).on(&[On(Tcp, 9418)]).frame(git_frame),
    Dissector::new(&SVN, svn).on(&[On(Tcp, 3690)]).heur(|d| d.starts_with(b"( ")).frame(svn_frame),
    Dissector::new(&P9, p9).on(&[On(Tcp, 564), On(Tcp, 5640)]).heur(|d| d.len() < 5 || (100..=127).contains(&d[4]) || d[4] < 76).frame(|d| fixed(d, 7, |d| Some(le32(d, 0)? as usize))),
] };

// ---- iSCSI (RFC 7143) ----
fn is_iscsi(d: &[u8]) -> bool {
    if d.len() < 48 || d[0] & 0x80 != 0 { return false; }
    let op = d[0] & 0x3f;
    match op { 3 => d[0] == 0x43 && d[2] == 0 && d[3] == 0 && d[8] & 0xc0 <= 0x80 && d[4] == 0 && d[1] & 0x30 == 0, 0x23 => d[0] == 0x23 && d[2] == 0 && d[3] == 0 && d[1] & 0x30 == 0 && d[37] <= 0x11 && d[36] <= 3, _ => false }
}
#[derive(Default)]
struct Iscsi { cmds: hashbrown::HashMap<u32, Task>, dig: u8, on: u8 }
#[derive(Clone, Copy, Default)]
struct Task { pkt: u32, ts: i64, cdb: u16, lun: u16, din: u32, r2t: u32, dout: u32 }
fn lun(d: &[u8]) -> u16 { match d.first().map_or(0, |b| b >> 6) { 0 => *d.get(1).unwrap_or(&0) as u16, _ => be16(d, 0).unwrap_or(0) & 0x3fff } }
impl Decoder for Iscsi {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 48 { return Frame::Need(48); }
        let op = d[0] & 0x3f;
        if d[0] & 0x80 != 0 || IS_OPCODE.lookup(op as u64).is_none() { return Frame::Reject; }
        let (ahs, ds) = (d[4] as usize * 4, (be32(d, 4).unwrap_or(0) & 0xff_ffff) as usize);
        let dg = if matches!(op, 3 | 0x23) { 0 } else { self.on };
        let n = 48 + ahs + (dg & 1) as usize * 4 + ds.next_multiple_of(4) + if ds > 0 { (dg >> 1) as usize * 4 } else { 0 };
        if d.len() < n { return Frame::Need(n); }
        let m = &mut cx.meta.kv;
        let itt = be32(d, 16).unwrap_or(0);
        m.push((&IS_DG, Val::U(dg as u64)));
        match op {
            1 => { if self.cmds.len() < 1 << 16 { self.cmds.insert(itt, Task { pkt: cx.pkt + 1, ts: cx.ts, cdb: be16(d, 32).unwrap_or(0) | 0x8000 >> 15 & 0, lun: lun(&d[8..]), ..Default::default() }); } }
            0x23 => {
                for kv in d[48 + ahs..].split(|b| *b == 0) { match kv { b"HeaderDigest=CRC32C" => self.dig |= 1, b"DataDigest=CRC32C" => self.dig |= 2, b"HeaderDigest=None" => self.dig &= 2, b"DataDigest=None" => self.dig &= 1, _ => {} } }
                if d[1] & 0x83 == 0x83 && d[36] == 0 { self.on = self.dig; }
            }
            5 | 0x21 | 0x25 | 0x31 => if let Some(t) = self.cmds.get_mut(&itt) {
                m.push((&IS_REQUEST_FRAME, Val::U(t.pkt as u64)));
                m.push((&IS_CDB, Val::U((t.cdb >> 8) as u64))); m.push((&IS_LU, Val::U(t.lun as u64)));
                let el = Val::D(cx.ts - t.ts);
                match op {
                    0x31 => { m.push((&IS_R2T_TIME, el)); t.r2t = cx.pkt + 1; if t.dout > 0 { m.push((&IS_DATA_OUT_FRAME, Val::U(t.dout as u64))); } }
                    5 => { if d[1] & 0x80 != 0 { t.dout = cx.pkt + 1; } if t.r2t > 0 { m.push((&IS_R2T_FRAME, Val::U(t.r2t as u64))); } }
                    _ => {
                        m.push((&IS_TIME, el));
                        if op == 0x21 { for (f, v) in [(&IS_DATA_IN_FRAME, t.din), (&IS_R2T_FRAME, t.r2t), (&IS_DATA_OUT_FRAME, t.dout)] { if v > 0 { m.push((f, Val::U(v as u64))); } } }
                        if op == 0x25 && d[1] & 0x80 != 0 { t.din = cx.pkt + 1; }
                        if op == 0x21 || d[1] & 1 != 0 { m.push((&IS_ID, Val::U(itt as u64))); m.push((&IS_REQUEST_FRAME, Val::U(t.pkt as u64))); if op == 0x21 { self.cmds.remove(&itt); } }
                    }
                }
            },
            _ => {}
        }
        Frame::Pdu(n)
    }
}
fn cdb_name(op: u8) -> Option<&'static str> {
    Some(match op {
        0 => "Test Unit Ready", 1 => "Rezero Unit", 3 => "Request Sense", 4 => "Format Unit", 7 => "Reassign Blocks", 8 => "Read(6)", 0xa => "Write(6)", 0xb => "Seek(6)", 0x12 => "Inquiry", 0x15 => "Mode Select(6)", 0x16 => "Reserve(6)", 0x17 => "Release(6)",
        0x1a => "Mode Sense(6)", 0x1b => "Start Stop Unit", 0x1c => "Receive Diagnostic Results", 0x1d => "Send Diagnostic", 0x1e => "Prevent/Allow Medium Removal", 0x25 => "Read Capacity(10)", 0x28 => "Read(10)", 0x2a => "Write(10)", 0x2e => "Write and Verify(10)", 0x2f => "Verify(10)",
        0x35 => "Synchronize Cache(10)", 0x37 => "Read Defect Data(10)", 0x3b => "Write Buffer", 0x3c => "Read Buffer(10)", 0x41 => "Write Same(10)", 0x42 => "Unmap", 0x4c => "Log Select", 0x4d => "Log Sense", 0x55 => "Mode Select(10)", 0x56 => "Reserve(10)", 0x57 => "Release(10)", 0x5a => "Mode Sense(10)",
        0x5e => "Persistent Reserve In", 0x5f => "Persistent Reserve Out", 0x7f => "Variable Length CDB", 0x88 => "Read(16)", 0x89 => "Compare And Write", 0x8a => "Write(16)", 0x8f => "Verify(16)", 0x91 => "Synchronize Cache(16)", 0x93 => "Write Same(16)", 0x9e => "Service Action In(16)",
        0xa0 => "Report LUNs", 0xa3 => "Maintenance In", 0xa4 => "Maintenance Out", 0xa8 => "Read(12)", 0xaa => "Write(12)", _ => return None,
    })
}
static IS_KEYS: &[(&str, &Field)] = &[
    ("InitiatorName", &IS_LOGIN_INITIATOR_NAME), ("TargetName", &IS_LOGIN_TARGET_NAME), ("TargetAlias", &IS_LOGIN_TARGET_ALIAS), ("TargetAddress", &IS_LOGIN_TARGET_ADDRESS), ("SessionType", &IS_LOGIN_SESSION_TYPE), ("AuthMethod", &IS_LOGIN_AUTH_METHOD),
    ("SendTargets", &IS_LOGIN_SEND_TARGETS), ("CHAP_A", &IS_LOGIN_CHAP_A), ("CHAP_I", &IS_LOGIN_CHAP_I), ("CHAP_C", &IS_LOGIN_CHAP_C), ("CHAP_N", &IS_LOGIN_CHAP_N), ("CHAP_R", &IS_LOGIN_CHAP_R), ("TargetPortalGroupTag", &IS_LOGIN_TARGET_PORTAL_GROUP_TAG), ("HeaderDigest", &IS_LOGIN_HEADER_DIGEST), ("DataDigest", &IS_LOGIN_DATA_DIGEST),
    ("DefaultTime2Wait", &IS_LOGIN_DEFAULT_TIME_TO_WAIT), ("DefaultTime2Retain", &IS_LOGIN_DEFAULT_TIME_TO_RETAIN), ("ErrorRecoveryLevel", &IS_ERROR_RECOVERY_LEVEL), ("FirstBurstLength", &IS_LOGIN_FIRST_BURST_LENGTH), ("IFMarker", &IS_LOGIN_IF_MARKER), ("OFMarker", &IS_LOGIN_OF_MARKER), ("ImmediateData", &IS_LOGIN_IMMEDIATE_DATA),
    ("InitialR2T", &IS_LOGIN_INITIALR2T), ("MaxBurstLength", &IS_LOGIN_MAX_BURST_LENGTH), ("MaxConnections", &IS_LOGIN_MAX_CONNECTIONS), ("MaxOutstandingR2T", &IS_LOGIN_MAX_OUTSTANDING_R2T), ("MaxRecvDataSegmentLength", &IS_LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH), ("DataPDUInOrder", &IS_LOGIN_DATA_PDU_IN_ORDER), ("DataSequenceInOrder", &IS_LOGIN_DATA_SEQUENCE_IN_ORDER),
];
fn is_text<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.is_empty() { return Ok(()); }
    text!(cx, b, 0, b.len(), "Key/Value Pairs"); cx.open();
    let mut o = 0;
    while o < b.len() {
        let e = b.find(o, 0).unwrap_or(b.len()); let s = cx.utf8(b.bytes(o, e - o)?);
        if let Some((k, v)) = s.split_once('=') {
            match IS_KEYS.iter().find(|x| x.0 == k) {
                Some((_, f)) if f.ty == Ty::Uint => { let n = match v.strip_prefix("0x") { Some(h) => u64::from_str_radix(h, 16).ok(), None => v.parse().ok() }; cx.add(f, b, o + k.len() + 1, v.len(), Value::U(n.unwrap_or(0))); }
                Some((_, f)) => { cx.add_str(f, b, o + k.len() + 1, v.len(), v); }
                None => { cx.add_str(&IS_KEYVALUE, b, o, e - o, s); }
            }
        } else if !s.is_empty() { cx.add_str(&IS_KEYVALUE, b, o, e - o, s); }
        o = e + 1;
    }
    cx.close();
    Ok(())
}
fn iscsi<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx);
    let op = b.u8(0)? & 0x3f; let f1 = b.u8(1)?;
    let n = cx.layer(&IS, b, b.len());
    let nm = IS_OPCODE.lookup(op as u64).unwrap_or("Unknown");
    append!(cx, n, " ({nm}) ");
    info!(cx, "{nm}");
    cx.bits(&IS_OPCODE, b, 0, 1, 0x3f)?;
    if op < 0x20 && op != 5 && op != 0x10 { cx.bits(&IS_I, b, 0, 1, 0x40)?; }
    let ahs = b.u8(4)? as usize * 4; let ds = b.be24(5)? as usize;
    let dg = kv.u(&IS_DG).unwrap_or(0);
    let hd = 48 + ahs; let body = hd + (dg & 1) as usize * 4;
    let lens = |cx: &mut Cx<'a>| -> R { cx.be(&IS_TOTALAHSLENGTH, b, 4, 1)?; cx.be(&IS_DATASEGMENTLENGTH, b, 5, 3)?; Ok(()) };
    let itt = |cx: &mut Cx<'a>| cx.be(&IS_INITIATORTASKTAG, b, 16, 4);
    let cl = |cx: &mut Cx<'a>, l: &[(&'static Field, usize)]| -> R { for (f, o) in l { cx.be(f, b, *o, 4)?; } Ok(()) };
    let stat = |cx: &mut Cx<'a>| cl(cx, &[(&IS_STATSN, 24), (&IS_EXPCMDSN, 28), (&IS_MAXCMDSN, 32)]);
    let lu = lun(b.bytes(8, 8)?);
    let nlu = kv.u(&IS_LU).unwrap_or(0);
    let isid = |cx: &mut Cx<'a>| -> R { cx.bytes(&IS_ISID, b, 8, 6)?; cx.open(); cx.bits(&IS_ISID_T, b, 8, 1, 0xc0)?; cx.bits(&IS_ISID_A, b, 8, 1, 0x3f)?; cx.be(&IS_ISID_B, b, 9, 2)?; cx.be(&IS_ISID_C, b, 11, 1)?; cx.be(&IS_ISID_D, b, 12, 2)?; cx.close(); cx.be(&IS_TSIH, b, 14, 2)?; Ok(()) };
    let data = b.sub(body, ds);
    let mut raw: Option<&'static Field> = None;
    match op {
        3 | 0x23 => {
            cx.flags(b, 1, 1, &[(&IS_LOGIN_T, 0x80), (&IS_LOGIN_C, 0x40), (&IS_LOGIN_CSG, 0xc)])?; if f1 & 0x80 != 0 { cx.bits(&IS_LOGIN_NSG, b, 1, 1, 3)?; }
            cx.be(&IS_VERSIONMAX, b, 2, 1)?; cx.be(if op == 3 { &IS_VERSIONMIN } else { &IS_VERSIONACTIVE }, b, 3, 1)?; lens(cx)?; isid(cx)?; itt(cx)?;
            if op == 3 { cx.be(&IS_CID, b, 20, 2)?; cl(cx, &[(&IS_CMDSN, 24), (&IS_EXPSTATSN, 28)])?; }
            else { stat(cx)?; let s = cx.be(&IS_LOGIN_STATUS, b, 36, 2)?; info_add!(cx, " ({}) ", IS_LOGIN_STATUS.lookup(s).unwrap_or("Unknown")); }
            is_text(cx, data)?;
        }
        4 | 0x24 => {
            cx.flags(b, 1, 1, &[(&IS_TEXT_F, 0x80), (&IS_TEXT_C, 0x40)])?; lens(cx)?; itt(cx)?; cx.be(&IS_TARGETTRANSFERTAG, b, 20, 4)?;
            if op == 4 { cl(cx, &[(&IS_CMDSN, 24), (&IS_EXPSTATSN, 28)])?; } else { stat(cx)?; }
            is_text(cx, data)?;
        }
        1 => {
            let k = cx.nodes.len(); cx.be(&IS_FLAGS, b, 1, 1)?; if cx.full() { append!(cx, k, "{}{}{}, Attr: {}", if f1 & 0x80 != 0 { ", F" } else { "" }, if f1 & 0x40 != 0 { ", R" } else { "" }, if f1 & 0x20 != 0 { ", W" } else { "" }, IS_SCSICOMMAND_ATTR.lookup(f1 as u64 & 7).unwrap_or("Unknown")); }
            cx.open(); cx.flags(b, 1, 1, &[(&IS_SCSICOMMAND_F, 0x80), (&IS_SCSICOMMAND_R, 0x40), (&IS_SCSICOMMAND_W, 0x20), (&IS_SCSICOMMAND_ATTR, 7)])?; cx.close();
            lens(cx)?; text!(cx, b, 8, 8, "LUN: {lu}"); let id = itt(cx)?; let l = cx.be(&IS_SCSICOMMAND_EXPECTEDDATATRANSFERLENGTH, b, 20, 4)?; cl(cx, &[(&IS_CMDSN, 24), (&IS_EXPSTATSN, 28)])?;
            let mut o = 48; while o + 4 <= hd {
                let al = cx.be(&IS_AHS_LENGTH, b, o, 2)? as usize; let t = cx.be(&IS_AHS_TYPE, b, o + 2, 1)?;
                match t { 1 => { cx.bytes(&IS_AHS_EXTENDED_CDB, b, o + 4, al.saturating_sub(1))?; } 2 => { cx.be(&IS_AHS_BIDIR_LENGTH, b, o + 4, 4)?; } _ => { cx.bytes(&IS_AHS_UNKNOWN_BLOB, b, o + 4, al.saturating_sub(1).min(hd - o - 4))?; } }
                o += (al + 3).next_multiple_of(4);
            }
            let c = b.sub(32, 16); let co = c.u8(0)?;
            text!(cx, b, 32, 16, "SCSI CDB {}", cdb_name(co).unwrap_or("Unknown"));
            info!(cx, "SCSI {} LUN: 0x{lu:02x} ", cdb_name(co).unwrap_or("Unknown"));
            let rw = match co { 8 | 0xa => Some((c.be24(1)? as u64 & 0x1fffff, c.u8(4)? as u64)), 0x28 | 0x2a | 0x2e => Some((c.be32(2)? as u64, c.be16(7)? as u64)), 0xa8 | 0xaa => Some((c.be32(2)? as u64, c.be32(6)? as u64)), 0x88 | 0x8a => Some((c.be64(2)?, c.be32(10)? as u64)), _ => None };
            if let Some((lba, bl)) = rw { info_add!(cx, "{l} bytes ({bl} blocks) at LBA: 0x{lba:08x} "); }
            response_in(cx, &IS_ID, id, &IS_REQUEST_FRAME, &IS_RESPONSE_FRAME);
            raw = Some(&IS_IMMEDIATEDATA);
        }
        0x21 => {
            cx.be(&IS_FLAGS, b, 1, 1)?; cx.open(); cx.flags(b, 1, 1, &[(&IS_SCSIRESPONSE_O_, 0x10), (&IS_SCSIRESPONSE_U_, 8), (&IS_SCSIRESPONSE_O, 4), (&IS_SCSIRESPONSE_U, 2)])?; cx.close();
            cx.be(&IS_SCSIRESPONSE_RESPONSE, b, 2, 1)?; let s = cx.be(&IS_SCSIRESPONSE_STATUS, b, 3, 1)?; lens(cx)?; itt(cx)?; stat(cx)?; cl(cx, &[(&IS_EXPDATASN, 36), (&IS_SCSIRESPONSE_BIDIREADRESIDUALCOUNT, 40), (&IS_SCSIRESPONSE_RESIDUALCOUNT, 44)])?;
            for f in [&IS_REQUEST_FRAME, &IS_TIME, &IS_DATA_IN_FRAME, &IS_R2T_FRAME, &IS_DATA_OUT_FRAME] { kv.show(cx, f); }
            info_add!(cx, " ({}) ", IS_SCSIRESPONSE_STATUS.lookup(s).unwrap_or("Unknown")); if s == 2 { info_add!(cx, " LUN:0x{nlu:02x} "); }
            if ds >= 2 { cx.be(&IS_SCSIRESPONSE_SENSELENGTH, data, 0, 2)?; cx.data(data.at(2)); }
        }
        0 | 0x20 => { lens(cx)?; text!(cx, b, 8, 8, "LUN"); itt(cx)?; cx.be(&IS_TARGETTRANSFERTAG, b, 20, 4)?; if op == 0 { cl(cx, &[(&IS_CMDSN, 24), (&IS_EXPSTATSN, 28)])?; } else { stat(cx)?; } raw = Some(&IS_PINGDATA); }
        2 => { let t = cx.bits(&IS_TASKMANFUN_FUNCTION, b, 1, 1, 0x7f)?; lens(cx)?; text!(cx, b, 8, 8, "LUN"); itt(cx)?; cl(cx, &[(&IS_TASKMANFUN_REFERENCEDTASKTAG, 20), (&IS_CMDSN, 24), (&IS_EXPSTATSN, 28), (&IS_REFCMDSN, 32), (&IS_EXPDATASN, 36)])?; info_add!(cx, " ({}) ", IS_TASKMANFUN_FUNCTION.lookup(t).unwrap_or("Unknown")); }
        0x22 => { let t = cx.be(&IS_TASKMANFUN_RESPONSE, b, 2, 1)?; lens(cx)?; itt(cx)?; stat(cx)?; info_add!(cx, " ({}) ", IS_TASKMANFUN_RESPONSE.lookup(t).unwrap_or("Unknown")); }
        5 => {
            cx.be(&IS_FLAGS, b, 1, 1)?; cx.open(); cx.bits(&IS_SCSIDATA_F, b, 1, 1, 0x80)?; cx.close(); lens(cx)?; text!(cx, b, 8, 8, "LUN"); itt(cx)?; cl(cx, &[(&IS_TARGETTRANSFERTAG, 20), (&IS_EXPSTATSN, 28), (&IS_DATASN, 36), (&IS_BUFFEROFFSET, 40)])?;
            kv.show(cx, &IS_REQUEST_FRAME); kv.show(cx, &IS_R2T_FRAME);
            if kv.u(&IS_LU).is_some() { info_add!(cx, " LUN: 0x{nlu:02x}, wrote {ds} bytes ({} blocks) ", ds / 512); } cx.data(data);
        }
        0x25 => {
            cx.be(&IS_FLAGS, b, 1, 1)?; cx.open(); cx.flags(b, 1, 1, &[(&IS_SCSIDATA_F, 0x80), (&IS_SCSIDATA_A, 0x40), (&IS_SCSIDATA_O, 4), (&IS_SCSIDATA_U, 2), (&IS_SCSIDATA_S, 1)])?; cx.close();
            let mut s = None; if f1 & 1 != 0 { s = Some(cx.be(&IS_SCSIRESPONSE_STATUS, b, 3, 1)?); } lens(cx)?; itt(cx)?; if f1 & 1 == 0 { cx.be(&IS_TARGETTRANSFERTAG, b, 20, 4)?; } else { cx.be(&IS_STATSN, b, 24, 4)?; }
            cl(cx, &[(&IS_EXPCMDSN, 28), (&IS_MAXCMDSN, 32), (&IS_DATASN, 36), (&IS_BUFFEROFFSET, 40), (&IS_SCSIDATA_READRESIDUALCOUNT, 44)])?;
            kv.show(cx, &IS_REQUEST_FRAME); kv.show(cx, &IS_TIME);
            if let Some(s) = s { info_add!(cx, " ({}) ", IS_SCSIRESPONSE_STATUS.lookup(s).unwrap_or("Unknown")); }
            info_add!(cx, " LUN: {nlu}, read {ds} bytes ({} blocks) ", ds / 512); cx.data(data);
        }
        0x31 => {
            lens(cx)?; text!(cx, b, 8, 8, "LUN"); itt(cx)?; cl(cx, &[(&IS_TARGETTRANSFERTAG, 20), (&IS_STATSN, 24), (&IS_EXPCMDSN, 28), (&IS_MAXCMDSN, 32), (&IS_R2TSN, 36), (&IS_BUFFEROFFSET, 40)])?; let l = cx.be(&IS_DESIREDDATALENGTH, b, 44, 4)?;
            for f in [&IS_REQUEST_FRAME, &IS_R2T_TIME, &IS_DATA_OUT_FRAME] { kv.show(cx, f); }
            if kv.u(&IS_LU).is_some() { info_add!(cx, " LUN: 0x{nlu:02x}, OK to write {l} bytes ({} blocks) ", l / 512); } else { info_add!(cx, " <missing request> "); }
        }
        6 => { let r = cx.bits(&IS_LOGOUT_REASON, b, 1, 1, 0x7f)?; lens(cx)?; itt(cx)?; cx.be(&IS_CID, b, 20, 2)?; cl(cx, &[(&IS_CMDSN, 24), (&IS_EXPSTATSN, 28)])?; info_add!(cx, " ({}) ", IS_LOGOUT_REASON.lookup(r).unwrap_or("Unknown")); }
        0x26 => { cx.be(&IS_LOGOUT_RESPONSE, b, 2, 1)?; lens(cx)?; itt(cx)?; stat(cx)?; cx.be(&IS_TIME2WAIT, b, 40, 2)?; cx.be(&IS_TIME2RETAIN, b, 42, 2)?; }
        0x10 => { cx.bits(&IS_SNACK_TYPE, b, 1, 1, 0xf)?; lens(cx)?; text!(cx, b, 8, 8, "LUN"); itt(cx)?; cl(cx, &[(&IS_TARGETTRANSFERTAG, 20), (&IS_EXPSTATSN, 28), (&IS_SNACK_BEGRUN, 40), (&IS_SNACK_RUNLENGTH, 44)])?; }
        0x32 => { lens(cx)?; text!(cx, b, 8, 8, "LUN"); stat(cx)?; let e = cx.be(&IS_ASYNCEVENT, b, 36, 1)?; cx.be(&IS_EVENTVENDORCODE, b, 37, 1)?; cx.be(&IS_PARAMETER1, b, 38, 2)?; cx.be(&IS_PARAMETER2, b, 40, 2)?; cx.be(&IS_PARAMETER3, b, 42, 2)?; raw = Some(&IS_ASYNCEVENTDATA); info_add!(cx, " ({}) ", IS_ASYNCEVENT.lookup(e).unwrap_or("Unknown")); if e == 0 { info_add!(cx, " LUN:0x{lu:02x} "); } }
        0x3f => { let r = cx.be(&IS_REJECT_REASON, b, 2, 1)?; lens(cx)?; stat(cx)?; cx.be(&IS_DATASN, b, 36, 4)?; info_add!(cx, " ({}) ", IS_REJECT_REASON.lookup(r).unwrap_or("Unknown")); if ds >= 48 { text!(cx, data, 0, ds, "Header of rejected message"); } }
        _ => { lens(cx)?; raw = Some(&IS_VENDORSPECIFICDATA); }
    }
    if dg & 1 != 0 { cx.be(&IS_HEADERDIGEST32, b, hd, 4)?; }
    if ds > 0 { if let Some(f) = raw { cx.bytes(f, data, 0, data.len())?; } if ds % 4 != 0 { cx.bytes(&IS_PADDING, b, body + ds, 4 - ds % 4)?; } }
    if dg & 2 != 0 && ds > 0 { cx.be(&IS_DATADIGEST32, b, body + ds.next_multiple_of(4), 4)?; }
    Ok(())
}

// ---- NBD ----
const IHAVEOPT: u64 = 0x4948_4156_454f_5054; const NBDMAGIC: u64 = 0x4e42_444d_4147_4943; const OLDSTYLE: u64 = 0x4202_8186_1253; const REPLY: u64 = 0x0003_e889_0455_65a9;
fn is_nbd(d: &[u8]) -> bool { be64(d) == Some(NBDMAGIC) || d.len() == 16 && be32(d, 0) == Some(0x67446698) && be32(d, 4).is_some_and(|e| e < 200) || d.len() == 28 && be32(d, 0) == Some(0x25609513) && be16(d, 6).is_some_and(|t| t < 9) }
fn be64(d: &[u8]) -> Option<u64> { Some(u64::from_be_bytes(d.get(..8)?.try_into().ok()?)) }
#[derive(Default)]
struct Nbd { greet: u8, cli: bool, export: bool, opts: Pending, reqs: Pending<(u16, u64)> }
impl Decoder for Nbd {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let kv = &mut cx.meta.kv;
        macro_rules! need { ($n:expr) => { if d.len() < $n { return Frame::Need($n); } }; }
        if self.greet == 3 && d.len() >= 2 { self.greet = 2; kv.push((&NB_KIND, Val::U(4))); return Frame::Pdu(2); }
        need!(4);
        let mut kind = |k: u64| kv.push((&NB_KIND, Val::U(k)));
        match be32(d, 0) {
            Some(m @ (0x25609513 | 0x21e41c71)) => {
                let x = if m == 0x25609513 { 28 } else { 32 }; need!(x);
                let t = be16(d, 6).unwrap_or(0); let l = if x == 28 { be32(d, 24).unwrap_or(0) as u64 } else { be64(&d[24..]).unwrap_or(0) };
                let n = x + if t == 1 { l.min(64 << 20) as usize } else { 0 }; need!(n);
                kind(1); if t != 2 { self.reqs.put(be64(&d[8..]).unwrap_or(0), cx.pkt, cx.ts, (t, l)); } return Frame::Pdu(n);
            }
            Some(0x67446698) => {
                need!(16); let id = be64(&d[8..]).unwrap_or(0); let r = self.reqs.0.get(&id).map(|x| x.2);
                let n = 16 + match r { Some((0, l)) if be32(d, 4) == Some(0) => l.min(64 << 20) as usize, _ => 0 }; need!(n);
                kind(2); kv.push((&NB_ID, Val::U(id))); if let Some((t, _)) = self.reqs.take(id, cx.ts, &mut cx.meta, &NB_RESPONSE_TO, &NB_TIME) { cx.meta.kv.push((&NB_RT, Val::U(t as u64))); } return Frame::Pdu(n);
            }
            Some(m @ (0x668e33ef | 0x6e8a278c)) => {
                let x = if m == 0x668e33ef { 20 } else { 32 }; need!(x); let n = x + be32(d, x - 4).unwrap_or(0) as usize; if n > 64 << 20 { return Frame::Reject; } need!(n);
                let id = be64(&d[8..]).unwrap_or(0); kind(3); kv.push((&NB_ID, Val::U(id)));
                if let Some((p, t, r)) = self.reqs.0.get(&id).copied() { kv.push((&NB_RESPONSE_TO, Val::U(p as u64 + 1))); kv.push((&NB_TIME, Val::D(cx.ts - t))); kv.push((&NB_RT, Val::U(r.0 as u64))); if d[5] & 1 != 0 { self.reqs.0.remove(&id); } }
                return Frame::Pdu(n);
            }
            _ => {}
        }
        if self.greet == 2 && !self.cli && d.len() >= 4 && d[..3] == [0, 0, 0] && d[3] < 4 && be64(d) != Some(IHAVEOPT) { self.cli = true; kind(5); return Frame::Pdu(4); }
        if self.greet == 1 && be64(d) == Some(IHAVEOPT) { self.greet = 3; kind(0); return Frame::Pdu(8); }
        need!(8);
        match be64(d) {
            Some(NBDMAGIC) => {
                if d.len() >= 18 && be64(&d[8..]) == Some(IHAVEOPT) { self.greet = 2; kind(6); return Frame::Pdu(18); }
                if be64(&d[8.min(d.len())..]) == Some(OLDSTYLE) { need!(152); kind(7); return Frame::Pdu(152); }
                self.greet = 1; kind(0); Frame::Pdu(8)
            }
            Some(IHAVEOPT) => {
                need!(16); let n = 16 + be32(d, 12).unwrap_or(0) as usize; if n > 1 << 20 { return Frame::Reject; } need!(n);
                let o = be32(d, 8).unwrap_or(0); self.export = o == 1; self.opts.put(o as u64, cx.pkt, cx.ts, ()); kind(8); Frame::Pdu(n)
            }
            Some(REPLY) => {
                need!(20); let n = 20 + be32(d, 16).unwrap_or(0) as usize; if n > 1 << 20 { return Frame::Reject; } need!(n);
                let o = be32(d, 8).unwrap_or(0) as u64; kind(9); kv.push((&NB_ID, Val::U(o)));
                if let Some((p, t, _)) = self.opts.0.get(&o) { kv.push((&NB_RESPONSE_TO, Val::U(*p as u64 + 1))); kv.push((&NB_TIME, Val::D(cx.ts - t))); } Frame::Pdu(n)
            }
            _ if self.export => { let n = if d.len() >= 134 && d[10..134].iter().all(|b| *b == 0) { 134 } else { need!(10); 10 }; self.export = false; kind(10); Frame::Pdu(n) }
            _ => Frame::Reject,
        }
    }
}
fn nb_flags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.be(&NB_EXPORT_TRANS_FLAGS, b, o, 2)?; cx.open();
    cx.flags(b, o, 2, &[(&NB_TRANS_FLAGS_HAS_FLAGS, 1), (&NB_TRANS_FLAGS_READ_ONLY, 2), (&NB_TRANS_FLAGS_FLUSH, 4), (&NB_TRANS_FLAGS_FUA, 8), (&NB_TRANS_FLAGS_ROTATIONAL, 16), (&NB_TRANS_FLAGS_TRIM, 32), (&NB_TRANS_FLAGS_WRITE_ZEROES, 64), (&NB_TRANS_FLAGS_DF, 128), (&NB_TRANS_FLAGS_MULTI_CONN, 256), (&NB_TRANS_FLAGS_RESIZE, 512), (&NB_TRANS_FLAGS_CACHE, 1024), (&NB_TRANS_FLAGS_FAST_ZERO, 2048), (&NB_TRANS_FLAGS_BLOCK_STATUS_PAYLOAD, 4096)])?;
    cx.close(); Ok(())
}
fn nbd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx);
    cx.layer(&NB, b, b.len());
    let show = |cx: &mut Cx<'a>| { kv.show(cx, &NB_RESPONSE_TO); kv.show(cx, &NB_TIME); };
    let cmd = |t: u64| NB_TYPE.lookup(t).map_or_else(|| format!("Unknown ({t})"), str::to_string);
    let rest = |cx: &mut Cx<'a>, o: usize| -> R { if o < b.len() { cx.bytes(&NB_DATA, b, o, b.len() - o)?; } Ok(()) };
    match kv.u(&NB_KIND).unwrap_or(99) {
        1 => {
            let x = b.be32(0)? != 0x25609513;
            cx.be(&NB_MAGIC, b, 0, 4)?; cx.be(&NB_CMD_FLAGS, b, 4, 2)?; cx.open(); cx.flags(b, 4, 2, &[(&NB_CMD_FLAGS_FUA, 1), (&NB_CMD_FLAGS_NO_HOLE, 2), (&NB_CMD_FLAGS_DF, 4), (&NB_CMD_FLAGS_REQ_ONE, 8), (&NB_CMD_FLAGS_FAST_ZERO, 16), (&NB_CMD_FLAGS_PAYLOAD_LEN, 32)])?; cx.close();
            let t = cx.be(&NB_TYPE, b, 6, 2)?; let id = cx.be(&NB_HANDLE, b, 8, 8)?; response_in(cx, &NB_ID, id, &NB_RESPONSE_TO, &NB_RESPONSE_IN);
            let f = cx.be(&NB_FROM, b, 16, 8)?; let l = cx.be(if x { &NB_LEN64 } else { &NB_LEN }, b, 24, if x { 8 } else { 4 })?;
            info!(cx, "{} Request", cmd(t)); if !matches!(t, 2 | 3 | 8) { info_add!(cx, "  Offset:0x{f:x} Length:{l}"); }
            rest(cx, if x { 32 } else { 28 })?;
        }
        2 => {
            cx.be(&NB_MAGIC, b, 0, 4)?; show(cx); let t = kv.u(&NB_RT).unwrap_or(65535); if kv.u(&NB_RT).is_some() { cx.gen(&NB_TYPE, Value::U(t)); }
            let e = cx.be(&NB_ERROR, b, 4, 4)?; cx.be(&NB_HANDLE, b, 8, 8)?; info!(cx, "{} Response  {}", cmd(t), NB_ERROR.lookup(e).map_or_else(|| format!("Unknown error ({e})"), str::to_string)); rest(cx, 16)?;
        }
        3 => {
            let x = b.be32(0)? != 0x668e33ef;
            cx.be(&NB_MAGIC, b, 0, 4)?; cx.be(&NB_REPLY_FLAGS, b, 4, 2)?; cx.open(); cx.bits(&NB_REPLY_FLAGS_DONE, b, 4, 2, 1)?; cx.close(); let t = cx.be(&NB_REPLY_TYPE, b, 6, 2)?; show(cx); cx.be(&NB_HANDLE, b, 8, 8)?;
            let mut o = 16; if x { cx.be(&NB_FROM, b, 16, 8)?; o = 24; } cx.be(if x { &NB_LEN64 } else { &NB_LEN }, b, o, if x { 8 } else { 4 })?; o = if x { 32 } else { 20 };
            match t {
                1 => { cx.be(&NB_FROM, b, o, 8)?; rest(cx, o + 8)?; }
                2 => { cx.be(&NB_FROM, b, o, 8)?; cx.be(&NB_HOLE_SIZE, b, o + 8, 4)?; }
                5 => { cx.be(&NB_META_CONTEXT_ID, b, o, 4)?; o += 4; while o + 8 <= b.len() { cx.be(&NB_LEN, b, o, 4)?; cx.be(&NB_STATUS_FLAGS, b, o + 4, 4)?; o += 8; } }
                32769 | 32770 => { cx.be(&NB_ERROR, b, o, 4)?; let l = cx.be(&NB_ERROR_MSG_LEN, b, o + 4, 2)? as usize; cx.str(&NB_ERROR_MSG, b, o + 6, l)?; if t == 32770 { cx.be(&NB_FROM, b, o + 6 + l, 8)?; } }
                _ => rest(cx, o)?,
            }
        }
        4 | 6 => {
            let o = if b.len() == 18 { cx.be(&NB_HND_MAGIC, b, 0, 8)?; cx.be(&NB_HND_MAGIC, b, 8, 8)?; info!(cx, "Newstyle Handshake"); 16 } else { info!(cx, "Handshake Flags"); 0 };
            cx.be(&NB_HND_FLAGS, b, o, 2)?; cx.open(); cx.flags(b, o, 2, &[(&NB_HND_FLAGS_FIXED_NEW, 1), (&NB_HND_FLAGS_NO_ZEROES, 2)])?; cx.close();
        }
        5 => { cx.be(&NB_CLI_FLAGS, b, 0, 4)?; cx.open(); cx.flags(b, 0, 4, &[(&NB_CLI_FLAGS_FIXED_NEW, 1), (&NB_CLI_FLAGS_NO_ZEROES, 2)])?; cx.close(); info!(cx, "Client Flags"); }
        7 => { cx.be(&NB_HND_MAGIC, b, 0, 8)?; cx.be(&NB_HND_MAGIC, b, 8, 8)?; cx.be(&NB_EXPORT_SIZE, b, 16, 8)?; cx.be(&NB_HND_FLAGS, b, 24, 2)?; nb_flags(cx, b, 26)?; cx.bytes(&NB_RESERVED, b, 28, 124)?; info!(cx, "Oldstyle Handshake"); }
        10 => { cx.be(&NB_EXPORT_SIZE, b, 0, 8)?; nb_flags(cx, b, 8)?; if b.len() > 10 { cx.bytes(&NB_RESERVED, b, 10, 124)?; } info!(cx, "Transmission Flags"); }
        k @ (8 | 9) => {
            cx.be(&NB_HND_MAGIC, b, 0, 8)?; if k == 9 { show(cx); }
            let op = cx.be(&NB_HND_OPT, b, 8, 4)?; info!(cx, "{}", NB_HND_OPT.lookup(op).map_or_else(|| format!("Unknown ({op})"), str::to_string));
            if k == 8 { response_in(cx, &NB_ID, op, &NB_RESPONSE_TO, &NB_RESPONSE_IN); }
            let mut r = 0; let mut o = 12;
            if k == 9 { r = cx.be(&NB_HND_REPLY, b, 12, 4)?; o = 16; info_add!(cx, ", {}", NB_HND_REPLY.lookup(r).map_or_else(|| format!("Unknown ({})", r as i32), str::to_string)); if r >> 31 != 0 { cx.expert(Sev::Note, "Response", "Reply Error"); } }
            let l = cx.be(&NB_LEN, b, o, 4)? as usize; o += 4;
            let name = |cx: &mut Cx<'a>, o: usize| -> R<usize> { let n = cx.be(&NB_EXPORT_NAME_LEN, b, o, 4)? as usize; cx.str(&NB_EXPORT_NAME, b, o + 4, n)?; Ok(o + 4 + n) };
            match (k, op, r) {
                (8, 1, _) => { let s = cx.str(&NB_EXPORT_NAME, b, o, l)?; info_add!(cx, ":{s}"); }
                (8, 6 | 7, _) => { o = name(cx, o)?; let c = cx.be(&NB_INFO_NUM, b, o, 2)?; o += 2; for _ in 0..c { cx.be(&NB_INFO, b, o, 2)?; o += 2; } }
                (8, 9 | 10, _) => { o = name(cx, o)?; let c = cx.be(&NB_QUERY_NUM, b, o, 4)?; o += 4; for _ in 0..c { let n = b.be32(o)? as usize; cx.str(&NB_QUERY, b, o + 4, n)?; o += 4 + n; } }
                (9, _, 2) => { o = name(cx, o)?; if o < b.len() { cx.str(&NB_EXPORT_DESCRIPTION, b, o, b.len() - o)?; } }
                (9, _, 3) => match cx.be(&NB_INFO, b, o, 2)? { 0 => { cx.be(&NB_EXPORT_SIZE, b, o + 2, 8)?; nb_flags(cx, b, o + 10)?; } 1 => { cx.str(&NB_EXPORT_NAME, b, o + 2, l.saturating_sub(2))?; } 2 => { cx.str(&NB_EXPORT_DESCRIPTION, b, o + 2, l.saturating_sub(2))?; } 3 => { cx.be(&NB_BLOCK_SIZE_MIN, b, o + 2, 4)?; cx.be(&NB_BLOCK_SIZE_PREFER, b, o + 6, 4)?; cx.be(&NB_PAYLOAD_SIZE_MAX, b, o + 10, 4)?; } _ => rest(cx, o + 2)? },
                (9, _, 4) => { cx.be(&NB_META_CONTEXT_ID, b, o, 4)?; cx.str(&NB_META_CONTEXT_NAME, b, o + 4, l.saturating_sub(4))?; }
                (9, ..) if r >> 31 != 0 => { if l > 0 { cx.str(&NB_ERROR_MSG, b, o, l)?; } }
                _ => rest(cx, o)?,
            }
        }
        _ => { if b.len() >= 8 { let m = cx.be(&NB_HND_MAGIC, b, 0, 8)?; info!(cx, "{}", if m == NBDMAGIC { "Handshake Start" } else { "Newstyle Handshake" }); } }
    }
    Ok(())
}

// ---- NVMe/TCP ----
#[derive(Default)]
struct Nvme { cmds: hashbrown::HashMap<u16, (u32, i64, u32, bool)>, qid: Option<u16> }
impl Decoder for Nvme {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 8 { return Frame::Need(8); }
        let n = le32(d, 4).unwrap_or(0) as usize;
        if d[0] > 11 || n < 8 || n > 64 << 20 { return Frame::Reject; }
        if d.len() < n { return Frame::Need(n); }
        let m = &mut cx.meta.kv; if d[0] > 3 && !(d[0] == 4 && n >= 72 && d[8] == 0x7f && d[12] == 1) { m.push((&NT_CMD_QID, Val::U(self.qid.unwrap_or(0) as u64))); }
        let cid = match d[0] { 4 if n >= 72 => le16(d, 10), 5 if n >= 24 => le16(d, 20), 6 | 7 | 9 if n >= 24 => le16(d, 8), _ => None };
        let Some(cid) = cid else { return Frame::Pdu(n) };
        if d[0] == 4 {
            let r = if d[8] == 0x7f { 0x7f | (d[12] as u32) << 8 | (le32(d, 52).unwrap_or(0) & 0xff) << 16 | ((d[48] & 7) as u32) << 24 } else { d[8] as u32 | match d[8] { 6 => (d[48] as u32) << 8, 2 => (d[48] as u32) << 8, _ => 0 } };
            if d[8] == 0x7f && d[12] == 1 { self.qid = le16(d, 50); }
            if self.cmds.len() < 1 << 15 { self.cmds.insert(cid, (cx.pkt, cx.ts, r, false)); }
        } else if let Some((p, t, r, _)) = self.cmds.get(&cid).copied() {
            m.push((&NT_REQ, Val::U(r as u64)));
            if d[0] == 5 { m.push((&NV_FABRICS_CMD_LATENCY, Val::D(cx.ts - t))); m.push((&NT_ID, Val::U(cid as u64))); m.push((&NV_FABRICS_CMD_PKT, Val::U(p as u64 + 1))); self.cmds.remove(&cid); } else { m.push((&NT_CMD_PKT, Val::U(p as u64 + 1))); }
        }
        Frame::Pdu(n)
    }
}
fn nv_prop(o: u32) -> &'static str { NV_FABRICS_CMD_PROP_GET_SET_OFFSET.lookup(o as u64).unwrap_or("Unknown Property") }
/// Name of the command packed by the decoder (opcode, fabrics type or log page, property offset); true when it is a fabrics one.
fn nv_name(r: u32, io: bool) -> (bool, String) {
    let sub = r >> 8 & 0xff;
    if r & 0xff == 0x7f { return (true, match NV_FABRICS_CMD_FCTYPE.lookup(sub as u64) { None => "Unknown Command".into(), Some(s) if matches!(sub, 0 | 4) => format!("{s} {}", nv_prop(r >> 16 & 0xff)), Some(s) => s.into() }); }
    let s = if io { match r & 0xff { 0 => "Flush", 1 => "Write", 2 => "Read", 4 => "Write Uncorrectable", 5 => "Compare", 8 => "Write Zero", 9 => "Dataset Management", 0xc => "Verify", 0xd => "Reservation Register", 0xe => "Reservation Report", 0x11 => "Reservation Acquire", 0x12 => "I/O Management Receive", 0x15 => "Reservation Release", 0x18 => "Cancel", 0x19 => "Copy", 0x1d => "I/O Management Send", _ => "Unknown Command" } } else {
        match r & 0xff {
            0 => "Delete SQ", 1 => "Create SQ", 4 => "Delete CQ", 5 => "Create CQ", 8 => "Abort", 9 => "Set Features", 0xa => "Get Features", 0xc => "Async Event Request", 0xd => "Namespace Management", 0x10 => "Firmware Commit", 0x11 => "Firmware Image Download", 0x14 => "Device Self-test", 0x15 => "Namespace Attach", 0x18 => "Keep Alive",
            0x19 => "Directive Send", 0x1a => "Directive Recv", 0x1c => "Virtualization Management", 0x1d => "NVMe-MI Send", 0x1e => "NVMe-MI Recv", 0x7c => "Doorbell Buffer Config", 0x80 => "Format NVM", 0x81 => "Security Send", 0x82 => "Security Recv", 0x84 => "Sanitize", 0x86 => "Get LBA Status",
            6 => return (false, format!("Identify {}", match sub { 0 => "Namespace", 1 => "Controller", 2 => "Active Namespace List", 3 => "Namespace Identification Descriptor", 4 => "NVM Set List", _ => "Unknown" })),
            2 => return (false, format!("Get Log Page {}", match sub { 0 => "Supported Log Pages", 1 => "Error Information", 2 => "SMART/Health Information", 3 => "Firmware Slot Information", 4 => "Changed Namespace List", 5 => "Commands Supported and Effects", 6 => "Device Self-test", 7 => "Telemetry Host-Initiated", 8 => "Telemetry Controller-Initiated", 9 => "Endurance Group Information", 0xc => "Asymmetric Namespace Access", 0xd => "Persistent Event Log", 0x70 => "NVMeOF Discovery", _ => "Reserved Page Name" })),
            _ => "Unknown Command",
        }
    };
    (false, s.into())
}
fn nv_sgl<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.bits(&NV_CMD_SGL_TYPE, b, o + 15, 1, 0xf0)?; cx.bits(&NV_CMD_SGL_SUBTYPE, b, o + 15, 1, 0xf)?;
    cx.le(&NV_CMD_SGL1_ADDR, b, o, 8)?; if b.u8(o + 15)? >> 4 == 4 { cx.le(&NV_CMD_SGL1_LEN, b, o + 8, 3)?; } else { cx.le(&NV_CMD_SGL1_LEN, b, o + 8, 4)?; cx.bytes(&NV_CMD_SGL1_RSVD, b, o + 12, 3)?; }
    Ok(())
}
fn nvme_tcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx);
    let t = b.u8(0)?; let hl = b.u8(2)? as usize; let fl = b.u8(1)?;
    let n = cx.layer(&NT, b, b.len()); info!(cx, "");
    let qid = kv.u(&NT_CMD_QID); let io = qid.is_some_and(|q| q != 0);
    if let Some(q) = qid { let k = cx.gen(&NT_CMD_QID, Value::U(q)); if q > 1 { label!(cx, k, "[Cmd Qid: {q} (IOQ)]"); } }
    cx.be(&NT_TYPE, b, 0, 1)?; cx.be(&NT_FLAGS, b, 1, 1)?; cx.open(); cx.flags(b, 1, 1, &[(&NT_FLAGS_PDU_HDGST, 1), (&NT_FLAGS_PDU_DDGST, 2), (&NT_FLAGS_PDU_DATA_LAST, 4), (&NT_FLAGS_PDU_DATA_SUCCESS, 8)])?; cx.close();
    cx.be(&NT_HLEN, b, 2, 1)?; let pdo = cx.be(&NT_PDO, b, 3, 1)? as usize; let pl = cx.le(&NT_PLEN, b, 4, 4)? as usize;
    let dd = if fl & 2 != 0 && t > 3 { 4 } else { 0 };
    let hdgst = |cx: &mut Cx<'a>| -> R { if fl & 1 != 0 { cx.be(&NT_HDGST, b, hl, 4)?; cx.open(); cx.gen(&NT_HDGST_STATUS, Value::U(2)); cx.close(); } Ok(()) };
    let ddgst = |cx: &mut Cx<'a>| -> R { if dd > 0 && pl > hl + 4 { cx.be(&NT_DDGST, b, pl - 4, 4)?; cx.open(); cx.gen(&NT_DDGST_STATUS, Value::U(2)); cx.close(); } Ok(()) };
    match t {
        0 | 1 => {
            let f = if t == 0 { [&NT_ICREQ, &NT_ICREQ_PFV, &NT_ICREQ_HPDA, &NT_ICREQ_DIGEST, &NT_ICREQ_MAXR2T] } else { [&NT_ICRESP, &NT_ICRESP_PFV, &NT_ICRESP_CPDA, &NT_ICRESP_DIGEST, &NT_ICRESP_MAXDATA] };
            info!(cx, "Initialize Connection {}", if t == 0 { "Request" } else { "Response" });
            cx.add(f[0], b, 8, 8, Value::None); cx.open(); cx.le(f[1], b, 8, 2)?; cx.le(f[2], b, 10, 1)?; cx.le(f[3], b, 11, 1)?; cx.le(f[4], b, 12, 4)?; cx.close();
        }
        2 | 3 => {
            let f = if t == 2 { [&NT_H2CTERMREQ, &NT_H2CTERMREQ_FES, &NT_H2CTERMREQ_PHFO, &NT_H2CTERMREQ_PHD, &NT_H2CTERMREQ_UPFO, &NT_H2CTERMREQ_RESERVED, &NT_H2CTERMREQ_DATA] } else { [&NT_C2HTERMREQ, &NT_C2HTERMREQ_FES, &NT_C2HTERMREQ_PHFO, &NT_C2HTERMREQ_PHD, &NT_C2HTERMREQ_UPFO, &NT_C2HTERMREQ_RESERVED, &NT_C2HTERMREQ_DATA] };
            info!(cx, "{} Termination Request", if t == 2 { "Host to Controller" } else { "Controller to Host" });
            cx.add(f[0], b, 8, 16, Value::None); cx.open(); let s = cx.le(f[1], b, 8, 2)?; cx.le(match s { 1 => f[2], 3 => f[3], 6 => f[4], _ => f[5] }, b, 10, 4)?; cx.add(f[6], b, 24, b.len().saturating_sub(24), Value::None); cx.close();
        }
        4 => {
            let c = b.sub(8, 64); let op = c.u8(0)?; let cid = c.le16(2)?;
            let r = op as u32 | match op { 0x7f => (c.u8(4)? as u32) << 8 | (c.u8(44)? as u32) << 16, 2 | 6 => (c.u8(40)? as u32) << 8, _ => 0 };
            let (fab, name) = nv_name(r, io); let ft = c.u8(4)?;
            if fab {
                append!(cx, n, ", Fabrics Type: {} (0x{ft:02x}) Cmd ID: 0x{cid:04x}", NV_FABRICS_CMD_FCTYPE.lookup(ft as u64).unwrap_or("Unknown")); info!(cx, "NVMeOF {name}");
                cx.add(&NV_FABRICS_CMD, c, 0, 64, Value::None); cx.open();
                let k = cx.bytes(&NV_FABRICS_CMD_OPC, c, 0, 1).map(|_| cx.nodes.len().wrapping_sub(1))?; label!(cx, k, "Opcode: 0x7f (Fabric Command)"); response_in(cx, &NT_ID, cid as u64, &NV_FABRICS_CMD_PKT, &NV_FABRICS_CQE_PKT);
                cx.be(&NV_FABRICS_CMD_RSVD, c, 1, 1)?; cx.le(&NV_FABRICS_CMD_CID, c, 2, 2)?; cx.be(&NV_FABRICS_CMD_FCTYPE, c, 4, 1)?;
                match ft {
                    1 => {
                        cx.bytes(&NV_FABRICS_CMD_CONNECT_RSVD1, c, 5, 19)?; cx.add(&NV_FABRICS_CMD_CONNECT_SGL1, c, 24, 16, Value::None); cx.open(); nv_sgl(cx, c, 24)?; cx.close();
                        cx.le(&NV_FABRICS_CMD_CONNECT_RECFMT, c, 40, 2)?; cx.le(&NV_FABRICS_CMD_CONNECT_QID, c, 42, 2)?; cx.le(&NV_FABRICS_CMD_CONNECT_SQSIZE, c, 44, 2)?; cx.le(&NV_FABRICS_CMD_CONNECT_CATTR, c, 46, 1)?;
                        cx.open(); cx.flags(c, 46, 1, &[(&NV_FABRICS_CMD_CONNECT_CATTR_PC, 3), (&NV_FABRICS_CMD_CONNECT_CATTR_DFC, 4), (&NV_FABRICS_CMD_CONNECT_CATTR_DIOQ, 8), (&NV_FABRICS_CMD_CONNECT_CATTR_RSVD, 0xf0)])?; cx.close();
                        cx.bytes(&NV_FABRICS_CMD_CONNECT_RSVD2, c, 47, 1)?; cx.le(&NV_FABRICS_CMD_CONNECT_KATO, c, 48, 4)?; cx.bytes(&NV_FABRICS_CMD_CONNECT_RSVD3, c, 52, 12)?;
                    }
                    0 | 4 => {
                        cx.bytes(&NV_FABRICS_CMD_PROP_GET_SET_RSVD0, c, 5, 35)?; cx.be(&NV_FABRICS_CMD_PROP_GET_SET_ATTRIB, c, 40, 1)?; cx.open(); cx.bits(&NV_FABRICS_CMD_PROP_GET_SET_ATTRIB_SIZE, c, 40, 1, 7)?; cx.bits(&NV_FABRICS_CMD_PROP_GET_SET_ATTRIB_RSVD, c, 40, 1, 0xf8)?; cx.close();
                        cx.bytes(&NV_FABRICS_CMD_PROP_GET_SET_RSVD1, c, 41, 3)?; cx.le(&NV_FABRICS_CMD_PROP_GET_SET_OFFSET, c, 44, 4)?;
                        if ft == 4 { cx.bytes(&NV_FABRICS_CMD_PROP_GET_RSVD2, c, 48, 16)?; } else { cx.bytes(&NV_FABRICS_PROP_GET_SET_DATA, c, 48, if c.u8(40)? & 7 == 1 { 8 } else { 4 })?; }
                    }
                    _ => {}
                }
                cx.close();
            } else {
                append!(cx, n, " Cmd ID: 0x{cid:04x}"); let k = cx.layer(&NV, c, 64); append!(cx, k, " (Cmd)"); info!(cx, "NVMe {name}");
                cx.le(&NV_OPC, c, 0, 1)?; response_in(cx, &NT_ID, cid as u64, &NV_FABRICS_CMD_PKT, &NV_CQE_PKT); cx.le(&NV_CID, c, 2, 2)?; cx.le(&NV_NSID, c, 4, 4)?; nv_sgl(cx, c, 24)?;
            }
            hdgst(cx)?;
            if pdo > 0 && pdo < pl {
                let p = b.sub(pdo, pl.saturating_sub(pdo + dd)); cx.add(&NT_CMD_DATA, p, 0, p.len(), Value::None); cx.open();
                if fab && ft == 1 && p.len() >= 1024 { cx.bytes(&NV_FABRICS_CMD_CONNECT_DATA_HOSTID, p, 0, 16)?; cx.le(&NV_FABRICS_CMD_CONNECT_DATA_CNTRLID, p, 16, 2)?; cx.bytes(&NV_FABRICS_CMD_CONNECT_DATA_RSVD0, p, 18, 238)?; for (f, o) in [(&NV_FABRICS_CMD_CONNECT_DATA_SUBNQN, 256), (&NV_FABRICS_CMD_CONNECT_DATA_HOSTNQN, 512)] { let s = cx.utf8(p.bytes(o, 256)?.split(|c| *c == 0).next().unwrap_or(&[])); cx.add_str(f, p, o, 256, s); } cx.bytes(&NV_FABRICS_CMD_CONNECT_DATA_RSVD1, p, 768, 256)?; }
                else { cx.bytes(&NT_UNKNOWN_DATA, p, 0, p.len())?; }
                cx.close(); ddgst(cx)?;
            }
        }
        5 => {
            let c = b.sub(8, 16); let r = kv.u(&NT_REQ); let cid = c.le16(12)?; let (fab, name) = r.map_or((false, "Unknown Command".into()), |r| nv_name(r as u32, io));
            let ft = r.unwrap_or(0) >> 8 & 0xff;
            if fab {
                append!(cx, n, ", Cqe Fabrics Cmd: {} (0x{ft:02x}) Cmd ID: 0x{cid:04x}", NV_FABRICS_CMD_FCTYPE.lookup(ft).unwrap_or("Unknown")); info!(cx, "NVMeOF CQE for {name}");
                let k = cx.add(&NV_FABRICS_CQE, c, 0, 16, Value::None); append!(cx, k, " (For Cmd: {})", NV_FABRICS_CMD_FCTYPE.lookup(ft).unwrap_or("Unknown")); cx.open(); kv.show(cx, &NV_FABRICS_CMD_PKT); kv.show(cx, &NV_FABRICS_CMD_LATENCY);
                match ft { 1 => { cx.le(&NV_FABRICS_CQE_CONNECT_CNTRLID, c, 0, 2)?; cx.le(&NV_FABRICS_CQE_CONNECT_AUTHREQ, c, 2, 2)?; cx.bytes(&NV_FABRICS_CQE_CONNECT_RSVD, c, 4, 4)?; } 4 => { cx.bytes(&NV_FABRICS_PROP_GET_SET_DATA, c, 0, if r.unwrap_or(0) >> 24 & 7 == 1 { 8 } else { 4 })?; } _ => {} }
            } else { append!(cx, n, " Cmd ID: 0x{cid:04x}"); let k = cx.layer(&NV, c, 16); append!(cx, k, " (Cqe)"); info!(cx, "NVMe CQE for {name}"); }
            cx.le(&NV_CQE_SQHD, c, 8, 2)?; cx.le(&NV_CQE_SQID, c, 10, 2)?; cx.le(&NV_CQE_CID, c, 12, 2)?; cx.le(&NV_CQE_STATUS, c, 14, 2)?; cx.open(); if fab { cx.bits_le(&NV_CQE_STATUS_RSVD, c, 14, 2, 1)?; }
            cx.flags_le(c, 14, 2, &[(&NV_CQE_STATUS_SC, 0x1fe), (&NV_CQE_STATUS_SCT, 0xe00), (&NV_CQE_STATUS_CRD, 0x3000), (&NV_CQE_STATUS_M, 0x4000), (&NV_CQE_STATUS_DNR, 0x8000)])?; cx.close(); if fab { cx.close(); }
            hdgst(cx)?;
        }
        6 | 7 | 9 => {
            let r = kv.u(&NT_REQ); let name = r.map(|r| nv_name(r as u32, io).1).unwrap_or_else(|| "Unknown Command".into());
            cx.add(if t == 9 { &NT_R2T } else { &NT_DATA }, b, 8, 16, Value::None); cx.open(); cx.le(&NT_CMD_CID, b, 8, 2)?; cx.le(&NT_TTAG, b, 10, 2)?; kv.show(cx, &NT_CMD_PKT);
            let f = if t == 9 { [&NT_R2T_OFFSET, &NT_R2T_LENGTH, &NT_R2T_RSVD] } else { [&NT_DATA_OFFSET, &NT_DATA_LENGTH, &NT_DATA_RSVD] };
            let o = cx.le(f[0], b, 12, 4)?; let l = cx.le(f[1], b, 16, 4)? as usize; cx.bytes(f[2], b, 20, 4)?; cx.close(); hdgst(cx)?;
            if t == 9 { info!(cx, "Ready To Transfer"); } else { info!(cx, "NVMeOF Data for {name}"); if name != "Unknown Command" && t == 7 { info_add!(cx, ", offset {o}"); } let p = b.sub(pdo, l); if r.is_some() { cx.layer(&NV, p, p.len()); } cx.data(p); ddgst(cx)?; }
        }
        _ => {}
    }
    Ok(())
}

// ---- Ceph messenger v1 ----
#[derive(Default)]
struct Ceph { st: [u8; 2], srv: u8, names: [Option<Box<str>>; 2] }
fn ce_ent(t: u8, id: u64) -> String { format!("{}{id}", CE_SRC_TYPE.lookup(t as u64).unwrap_or("unknown")) }
impl Decoder for Ceph {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        macro_rules! need { ($n:expr) => { if d.len() < $n { return Frame::Need($n); } }; }
        let w = cx.dir as usize;
        let (k, n) = match self.st[w] {
            0 => {
                need!(9); if !d.starts_with(b"ceph v") { return Frame::Reject; }
                need!(154); if d[153] == 0 { need!(281); self.srv = cx.dir; self.st[w] = 1; (1, 281) }
                else { self.srv = 1 - cx.dir; need!(178); let n = 178 + le32(d, 173).unwrap_or(0) as usize; if n > 1 << 16 { return Frame::Reject; } need!(n); self.st[w] = 1; (2, n) }
            }
            1 if cx.dir != self.srv && d[0] != 7 && d[0] != 8 || self.st[w] == 1 && cx.dir != self.srv && self.st[1 - w] == 1 => { need!(33); let n = 33 + le32(d, 28).unwrap_or(0) as usize; if n > 1 << 16 { return Frame::Reject; } need!(n); (3, n) }
            1 if cx.dir == self.srv => { need!(26); let n = 26 + le32(d, 21).unwrap_or(0) as usize; if n > 1 << 16 { return Frame::Reject; } need!(n); match d[0] { 1 => self.st = [2, 2], 13 => self.st = [3, 3], _ => {} } (4, n) }
            3 => { need!(8); self.st[w] = 2; (6, 8) }
            _ => match d[0] {
                7 => {
                    need!(54); let l: u64 = [23, 27, 31].iter().map(|o| le32(d, *o).unwrap_or(0) as u64).sum(); let n = 54 + l as usize + 21; if l > 64 << 20 { return Frame::Reject; } need!(n);
                    self.names[w] = Some(ce_ent(d[37], le64(d, 38).unwrap_or(0)).into()); (5, n)
                }
                8 | 14 | 15 => { need!(9); (5, 9) }
                1..=16 => (5, 1),
                _ => return Frame::Reject,
            },
        };
        let m = &mut cx.meta.kv; m.push((&CE_KIND, Val::U(k)));
        if let Some(s) = &self.names[w] { m.push((&CE_SN, Val::S(s.clone()))); } if let Some(s) = &self.names[1 - w] { m.push((&CE_DN, Val::S(s.clone()))); }
        Frame::Pdu(n)
    }
}
fn ce_type(t: u64) -> Option<(&'static str, &'static str)> {
    Some(match t {
        1 => ("CEPH_MSG_SHUTDOWN", "Shutdown"), 2 => ("CEPH_MSG_PING", "Ping"), 4 => ("CEPH_MSG_MON_MAP", "Mon Map"), 5 => ("CEPH_MSG_MON_GET_MAP", "Mon Get Map"), 13 => ("CEPH_MSG_STATFS", "Stat FS"), 14 => ("CEPH_MSG_STATFS_REPLY", "Stat FS Reply"), 15 => ("CEPH_MSG_MON_SUBSCRIBE", "Mon Subscribe"), 16 => ("CEPH_MSG_MON_SUBSCRIBE_ACK", "Mon Subscribe Ack"),
        17 => ("CEPH_MSG_AUTH", "Auth"), 18 => ("CEPH_MSG_AUTH_REPLY", "Auth Reply"), 19 => ("CEPH_MSG_MON_GET_VERSION", "Monitor Get Version"), 20 => ("CEPH_MSG_MON_GET_VERSION_REPLY", "Monitor Get Version Reply"), 21 => ("CEPH_MSG_MDS_MAP", "MDS Map"), 22 => ("CEPH_MSG_CLIENT_SESSION", "Client Session"), 23 => ("CEPH_MSG_CLIENT_RECONNECT", "Client Reconnect"), 24 => ("CEPH_MSG_CLIENT_REQUEST", "Client Request"),
        25 => ("CEPH_MSG_CLIENT_REQUEST_FORWARD", "Client Request Forward"), 26 => ("CEPH_MSG_CLIENT_REPLY", "Client Reply"), 41 => ("CEPH_MSG_OSD_MAP", "OSD Map"), 42 => ("CEPH_MSG_OSD_OP", "OSD Operation"), 43 => ("CEPH_MSG_OSD_OPREPLY", "OSD Operation Reply"), 44 => ("CEPH_MSG_WATCH_NOTIFY", "Watch Notify"), 48 => ("CEPH_MSG_POOLOP_REPLY", "Pool Operation Reply"), 49 => ("CEPH_MSG_POOLOP", "Pool Operation"),
        50 => ("MSG_MON_COMMAND", "Mon Command"), 51 => ("MSG_MON_COMMAND_ACK", "Mon Command Result"), 58 => ("MSG_GETPOOLSTATS", "Pool Stats"), 59 => ("MSG_GETPOOLSTATSREPLY", "Pool Stats Reply"), 60 => ("MSG_MON_GLOBAL_ID", "Mon Global ID"), 65 => ("MSG_MON_ELECTION", "Mon Election"), 66 => ("MSG_MON_PAXOS", "Mon Paxos"), 67 => ("MSG_MON_PROBE", "Mon Probe"),
        70 => ("MSG_OSD_PING", "OSD Ping"), 71 => ("MSG_OSD_BOOT", "OSD Boot"), 80 => ("MSG_OSD_PG_NOTIFY", "C_MSG_OSD_PG_NOTIFY"), 87 => ("MSG_PGSTATS", "PG Stats"), 89 => ("MSG_OSD_PG_CREATE", "OSD PG Create"), 0x310 => ("CEPH_MSG_CLIENT_CAPS", "Client Capabilities"), 0x313 => ("CEPH_MSG_CLIENT_CAPRELEASE", "Client Cap Release"), 0x600 => ("MSG_TIMECHECK", "Time Check"), _ => return None,
    })
}
fn ce_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, f: &'static Field) -> R {
    cx.add(f, b, o, 136, Value::None); let k = cx.nodes.len().wrapping_sub(1); cx.open();
    let t = cx.le(&CE_NODE_TYPE, b, o, 4)?; cx.le(&CE_NODE_NONCE, b, o + 4, 4)?; let s = cx.add(&CE_SOCKADDR, b, o + 8, 128, Value::None); cx.open();
    let af = cx.be(&CE_AF, b, o + 8, 2)?; let mut a = "Unknown".to_string();
    match af { 2 => { let p = cx.be(&CE_CLIENT_PORT, b, o + 10, 2)?; let i = cx.ip4(&CE_CLIENT_IP4, b, o + 12)?; a = format!("{}:{p}", std::net::Ipv4Addr::from(i)); } 10 => { let p = cx.be(&CE_CLIENT_PORT, b, o + 10, 2)?; let i = cx.ip6(&CE_CLIENT_IP6_, b, o + 16)?; a = format!("{}:{p}", std::net::Ipv6Addr::from(i)); } _ => {} }
    cx.close(); cx.close();
    label!(cx, s, "Network Address: {a}"); if cx.full() { append!(cx, k, ", Type: {}, Address: {a}", CE_NODE_TYPE.lookup(t).unwrap_or("Unknown")); }
    Ok(())
}
fn ce_feat<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.le(&CE_CONNECT_FEATURES_LOW, b, o, 4)?; cx.open();
    static LO: [&Field; 32] = [&CE_FEATURES_UID, &CE_FEATURES_NOSRCADDR, &CE_FEATURES_MONCLOCKCHECK, &CE_FEATURES_FLOCK, &CE_FEATURES_SUBSCRIBE2, &CE_FEATURES_MONNAMES, &CE_FEATURES_RECONNECT_SEQ, &CE_FEATURES_DIRLAYOUTHASH, &CE_FEATURES_OBJECTLOCATOR, &CE_FEATURES_PGID64, &CE_FEATURES_INCSUBOSDMAP, &CE_FEATURES_PGPOOL3, &CE_FEATURES_OSDREPLYMUX, &CE_FEATURES_OSDENC, &CE_FEATURES_OMAP, &CE_FEATURES_MONENC,
        &CE_FEATURES_QUERY_T, &CE_FEATURES_INDEP_PG_MAP, &CE_FEATURES_CRUSH_TUNABLES, &CE_FEATURES_CHUNKY_SCRUB, &CE_FEATURES_MON_NULLROUTE, &CE_FEATURES_MON_GV, &CE_FEATURES_BACKFILL_RESERVATION, &CE_FEATURES_MSG_AUTH, &CE_FEATURES_RECOVERY_RESERVATION, &CE_FEATURES_CRUSH_TUNABLES2, &CE_FEATURES_CREATEPOOLID, &CE_FEATURES_REPLY_CREATE_INODE, &CE_FEATURES_OSD_HBMSGS, &CE_FEATURES_MDSENC, &CE_FEATURES_OSDHASHPSPOOL, &CE_FEATURES_MON_SINGLE_PAXOS];
    for (i, f) in LO.iter().enumerate() { cx.bits_le(f, b, o, 4, 1 << i)?; }
    cx.close(); cx.le(&CE_CONNECT_FEATURES_HIGH, b, o + 4, 4)?; cx.open();
    static HI: [(&Field, u64); 14] = [(&CE_FEATURES_OSD_SNAPMAPPER, 1), (&CE_FEATURES_MON_SCRUB, 2), (&CE_FEATURES_OSD_PACKED_RECOVERY, 4), (&CE_FEATURES_OSD_CACHEPOOL, 8), (&CE_FEATURES_CRUSH_V2, 0x10), (&CE_FEATURES_EXPORT_PEER, 0x20), (&CE_FEATURES_OSD_ERASURE_CODES, 0x40), (&CE_FEATURES_OSD_TMAP2OMAP, 0x40), (&CE_FEATURES_OSDMAP_ENC, 0x80), (&CE_FEATURES_MDS_INLINE_DATA, 0x100), (&CE_FEATURES_CRUSH_TUNABLES3, 0x200), (&CE_FEATURES_OSD_PRIMARY_AFFINITY, 0x200), (&CE_FEATURES_MSGR_KEEPALIVE2, 0x400), (&CE_FEATURES_RESERVED, 0x8000_0000)];
    for (f, m) in HI { cx.bits_le(f, b, o + 4, 4, m)?; }
    cx.close(); Ok(())
}
fn ce_str<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> { let l = cx.le(&CE_STRING_SIZE, b, o, 4)? as usize; let s = cx.str(&CE_STRING_DATA, b, o + 4, l)?; Ok((s, o + 4 + l)) }
fn ceph<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx); let k = kv.u(&CE_KIND).unwrap_or(5);
    let n = cx.layer(&CE, b, b.len());
    let t = b.u8(0)?;
    cx.add(&CE_FILTER, b, 0, 0, Value::None); cx.open();
    let nm = |f| kv.s(f).unwrap_or("Unknown"); let ty = |f| kv.s(f).map_or(0, |s| [(1, "mon"), (2, "mds"), (4, "osd"), (8, "client"), (16, "mgr"), (32, "auth")].iter().find(|x| s.starts_with(x.1)).map_or(0, |x| x.0));
    cx.gen(&CE_SRC, Value::S(nm(&CE_SN))); cx.gen(&CE_SRC_TYPE, Value::U(ty(&CE_SN))); cx.gen(&CE_DST, Value::S(nm(&CE_DN))); cx.gen(&CE_DST_TYPE, Value::U(ty(&CE_DN))); cx.close();
    let conn = |cx: &mut Cx<'a>, o: usize| -> R { cx.add(&CE_CONNECT, b, o, b.len() - o, Value::None); cx.open(); ce_feat(cx, b, o)?; cx.le(&CE_CONNECT_HOST, b, o + 8, 4)?; cx.le(&CE_CONNECT_GLOBAL_SEQ, b, o + 12, 4)?; cx.le(&CE_CONNECT_SEQ, b, o + 16, 4)?; cx.le(&CE_CONNECT_VER, b, o + 20, 4)?; cx.le(&CE_CONNECT_AUTH_PROTO, b, o + 24, 4)?; let l = cx.le(&CE_CONNECT_AUTH_SIZE, b, o + 28, 4)? as usize; cx.le(&CE_CONNECT_FLAGS, b, o + 32, 1)?; cx.open(); cx.bits(&CE_FLAGS_LOSSY, b, o + 32, 1, 1)?; cx.close(); cx.bytes(&CE_CONNECT_AUTH, b, o + 33, l)?; cx.close(); Ok(()) };
    match k {
        1 | 2 => { append!(cx, n, " Connect"); info!(cx, "Connect"); cx.str(&CE_VER, b, 0, 9)?; if k == 1 { ce_addr(cx, b, 9, &CE_SERVER_INFO)?; ce_addr(cx, b, 145, &CE_CLIENT_INFO)?; } else { ce_addr(cx, b, 9, &CE_CLIENT_INFO)?; conn(cx, 145)?; } }
        3 => { append!(cx, n, " Connect"); info!(cx, "Connect"); conn(cx, 0)?; }
        4 => { append!(cx, n, " Connect Reply"); info!(cx, "Connect Reply"); cx.add(&CE_CONNECT_REPLY, b, 0, b.len(), Value::None); cx.open(); cx.be(&CE_TAG, b, 0, 1)?; ce_feat(cx, b, 1)?; cx.le(&CE_CONNECT_GLOBAL_SEQ, b, 9, 4)?; cx.le(&CE_CONNECT_SEQ, b, 13, 4)?; cx.le(&CE_CONNECT_VER, b, 17, 4)?; let l = cx.le(&CE_CONNECT_AUTH_SIZE, b, 21, 4)? as usize; cx.le(&CE_CONNECT_FLAGS, b, 25, 1)?; cx.open(); cx.bits(&CE_FLAGS_LOSSY, b, 25, 1, 1)?; cx.close(); cx.bytes(&CE_CONNECT_AUTH, b, 26, l)?; cx.close(); }
        6 => { append!(cx, n, " Sequence Number"); info!(cx, "Sequence Number"); cx.le(&CE_SEQ_EXISTING_NEW, b, 0, 8)?; }
        _ => {
            cx.be(&CE_TAG, b, 0, 1)?;
            match t {
                7 => {
                    let mt = b.le16(17)? as u64; let (tn, inf) = ce_type(mt).unwrap_or(("Unknown", "Unknown")); let src = ce_ent(b.u8(37)?, b.le64(38)?); let fs = b.le32(23)? as usize;
                    append!(cx, n, " {inf}"); info!(cx, "{inf}");
                    let h = cx.add(&CE_HEAD, b, 1, 53, Value::None); append!(cx, h, ", Type: C_{tn}, From: {src}, Front Len: {fs}"); cx.open();
                    for (f, o, l) in [(&CE_SEQ, 1, 8), (&CE_TID, 9, 8), (&CE_TYPE, 17, 2), (&CE_PRIORITY, 19, 2), (&CE_HEAD_VERSION, 21, 2), (&CE_FRONT_SIZE, 23, 4), (&CE_MIDDLE_SIZE, 27, 4), (&CE_DATA_SIZE, 31, 4), (&CE_DATA_OFF, 35, 2)] { cx.le(f, b, o, l)?; }
                    let s = cx.add(&CE_NODE, b, 37, 9, Value::None); label!(cx, s, "Source Name: {src}"); cx.open(); cx.le(&CE_NODE_TYPE, b, 37, 1)?; cx.le(&CE_NODE_ID, b, 38, 8)?; cx.close(); cx.le(&CE_COMPAT_VERSION, b, 46, 2)?; cx.le(&CE_RESERVED, b, 48, 2)?; cx.le(&CE_CRC, b, 50, 4)?; cx.close();
                    let f = b.sub(54, fs); let r = ce_body(cx, f, mt);
                    let e = b.len().saturating_sub(21); if e > 54 + fs { cx.data(b.sub(54 + fs, e - 54 - fs)); }
                    cx.add(&CE_FOOT, b, e, 21, Value::None); cx.open(); for (f, o, l) in [(&CE_FOOT_FRONT_CRC, 0, 4), (&CE_FOOT_MIDDLE_CRC, 4, 4), (&CE_FOOT_DATA_CRC, 8, 4), (&CE_FOOT_SIGNATURE, 12, 8), (&CE_CONNECT_FLAGS, 20, 1)] { cx.le(f, b, e + o, l)?; } cx.open(); cx.bits(&CE_FLAGS_LOSSY, b, e + 20, 1, 1)?; cx.close(); cx.close();
                    r?;
                }
                8 => { let a = cx.le(&CE_ACK, b, 1, 8)?; append!(cx, n, " ACK, Seq: {a}"); info!(cx, "ACK"); }
                14 | 15 => { let s = b.le32(1)? as i64; let ns = b.le32(5)? as i64; unix_time(cx, &CE_KEEPALIVE_TIME, b, 1, s, ns, 8); let x = if t == 14 { "KEEPALIVE2" } else { "KEEPALIVE2 | ACK" }; append!(cx, n, " {x}"); info!(cx, "{x}"); }
                _ => { let x = match t { 9 => "KEEPALIVE", 6 => "CLOSE", 1 => "READY", _ => "" }; append!(cx, n, " {x}"); info!(cx, "{x}"); }
            }
        }
    }
    Ok(())
}
fn ce_body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u64) -> R {
    let paxos = |cx: &mut Cx<'a>| -> R { cx.add(&CE_PAXOS, b, 0, 18, Value::None); cx.open(); cx.le(&CE_PAXOS_VER, b, 0, 8)?; cx.le_i(&CE_PAXOS_MON, b, 8, 2)?; cx.le(&CE_PAXOS_TID, b, 10, 8)?; cx.close(); Ok(()) };
    match t {
        2 => {}
        15 => { cx.add(&CE_MSG_MON_SUB, b, 0, b.len(), Value::None); cx.open(); let c = cx.le(&CE_MSG_MON_SUB_ITEM_LEN, b, 0, 4)?; let mut o = 4; for _ in 0..c { cx.add(&CE_MSG_MON_SUB_ITEM, b, o, 0, Value::None); cx.open(); let l = b.le32(o)? as usize; cx.str(&CE_MSG_MON_SUB_WHAT, b, o + 4, l)?; o += 4 + l; cx.le(&CE_MSG_MON_SUB_START, b, o, 8)?; cx.le(&CE_MSG_MON_SUB_FLAGS, b, o + 8, 1)?; cx.open(); cx.bits(&CE_MSG_MON_SUB_FLAGS_ONETIME, b, o + 8, 1, 1)?; cx.close(); o += 9; cx.close(); } cx.close(); }
        16 => { cx.add(&CE_MSG_MON_SUB_ACK, b, 0, b.len(), Value::None); cx.open(); cx.le(&CE_MSG_MON_SUB_ACK_INTERVAL, b, 0, 4)?; guid(cx, &CE_MSG_MON_SUB_ACK_FSID, b, 4, false)?; cx.close(); }
        17 => { paxos(cx)?; cx.add(&CE_MSG_AUTH, b, 18, b.len().saturating_sub(18), Value::None); cx.open(); cx.le(&CE_MSG_AUTH_PROTO, b, 18, 4)?; cx.data(b.at(22)); cx.close(); }
        18 => { cx.add(&CE_MSG_AUTH_REPLY, b, 0, b.len(), Value::None); cx.open(); cx.le(&CE_MSG_AUTH_REPLY_PROTO, b, 0, 4)?; cx.le_i(&CE_MSG_AUTH_REPLY_RESULT, b, 4, 4)?; cx.le(&CE_MSG_AUTH_REPLY_ID, b, 8, 8)?; let l = b.le32(16)? as usize; if l > 0 { cx.data(b.sub(20, l)); } if 20 + l + 4 <= b.len() { let m = b.le32(20 + l)? as usize; cx.str(&CE_MSG_AUTH_REPLY_MSG, b, 20 + l, 4 + m)?; cx.open(); ce_str(cx, b, 20 + l)?; cx.close(); } cx.close(); }
        13 | 49 | 50 | 58 => { paxos(cx)?; cx.data(b.at(18)); }
        _ => cx.data(b),
    }
    Ok(())
}

// ---- rsync daemon protocol ----
#[derive(Default)]
struct Rsync { init: [bool; 2], srv: Option<u8>, st: u8 }
impl Decoder for Rsync {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let w = cx.dir as usize;
        if !self.init[w] && !d.starts_with(b"@RSYNCD: ") { return if b"@RSYNCD: ".starts_with(d) { Frame::Need(9) } else { Frame::Reject }; }
        let srv = *self.srv.get_or_insert(cx.dir);
        let k = if !self.init[w] { self.init[w] = true; if cx.dir == srv { 1 } else { 2 } }
            else if cx.dir != srv { if self.st == 0 { self.st = if d.trim_ascii().is_empty() { 1 } else { 2 }; 3 } else { 4 } }
            else if d.starts_with(b"@RSYNCD: AUTHREQD") { self.st = 2; 8 }
            else { match self.st { 0 => 5, 1 => if d.windows(13).any(|s| s == b"@RSYNCD: EXIT") { self.st = 2; 7 } else { 6 }, _ => 9 } };
        cx.meta.kv.push((&RS_KIND, Val::U(k))); Frame::Pdu(d.len())
    }
}
fn rsync<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RS, b, b.len()); let l = b.len();
    match Kv::of(cx).u(&RS_KIND).unwrap_or(9) {
        k @ (1 | 2) => { cx.str(&RS_HDR_MAGIC, b, 0, 8)?; let v = cx.str(&RS_HDR_VERSION, b, 9, l.saturating_sub(9))?; info!(cx, "{} Initialisation (Version {})", if k == 1 { "Server" } else { "Client" }, v.trim_end_matches('\n').replace('\r', "\\r")); }
        3 => { cx.str(&RS_QUERY, b, 0, l)?; info!(cx, "Client Query"); }
        4 => { cx.str(&RS_COMMAND, b, 0, l)?; info!(cx, "Client Command"); }
        5 => { cx.str(&RS_MOTD, b, 0, l)?; info!(cx, "Server MOTD"); }
        k @ (6 | 7) => { cx.str(&RS_MODULE_LIST, b, 0, l)?; info!(cx, "{}", if k == 6 { "Module list" } else { "Final module list" }); }
        8 => { cx.str(&RS_RESPONSE, b, 0, l)?; info!(cx, "Authentication"); }
        _ => { cx.bytes(&RS_DATA, b, 0, l)?; info!(cx, "Data"); }
    }
    Ok(())
}

// ---- git pkt-line ----
fn hex4(d: &[u8]) -> Option<usize> { usize::from_str_radix(std::str::from_utf8(d.get(..4)?).ok()?, 16).ok() }
fn git_frame(d: &[u8]) -> Frame {
    let mut o = 0;
    while o < d.len() {
        if d.len() - o < 4 { return if o > 0 { Frame::Pdu(o) } else { Frame::Need(4) }; }
        let Some(n) = hex4(&d[o..]) else { return if o > 0 { Frame::Pdu(o) } else { Frame::Reject } };
        let n = n.max(4); if d.len() - o < n { return if o > 0 { Frame::Pdu(o) } else { Frame::Need(n) }; }
        o += n;
    }
    Frame::Pdu(o)
}
fn git<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0; info!(cx, "Git Smart Protocol");
    while o < b.len() {
        let n = hex4(b.bytes(o, 4)?).ok_or(Short)?; cx.layer(&GI, b.sub(o, n.max(4)), n.max(4));
        if n < 4 { cx.add(&GI_PACKET_TYPE, b, o, 4, Value::U(n as u64)); o += 4; continue; }
        cx.add(&GI_LENGTH, b, o, 4, Value::U(n as u64)); if n == 4 { return Err(Short); }
        let d = b.bytes(o + 4, n - 4)?; let mut s = 0;
        if d.starts_with(b"version ") { cx.add(&GI_VERSION, b, o + 4, n - 4, Value::U(d.get(8).map_or(0, |c| c.wrapping_sub(b'0')) as u64)); } else if d[0] <= 3 && d[0] > 0 { cx.be(&GI_SIDEBAND_CONTROL_CODE, b, o + 4, 1)?; s = 1; }
        if n > 4 + s { cx.bytes(&GI_DATA, b, o + 4 + s, n - 4 - s)?; }
        o += n;
    }
    Ok(())
}

// ---- Subversion ----
/// Length of one parenthesised item, honouring `n:` counted strings.
fn svn_len(d: &[u8]) -> Option<usize> {
    let (mut o, mut depth) = (0, 0usize);
    while o < d.len() {
        match d[o] {
            b'(' => depth += 1,
            b')' => { depth = depth.checked_sub(1)?; if depth == 0 { return Some((o + 1 + d.get(o + 1).is_some_and(|c| c.is_ascii_whitespace()) as usize).min(d.len())); } }
            b'0'..=b'9' if o == 0 || d[o - 1].is_ascii_whitespace() => { let e = d[o..].iter().position(|c| !c.is_ascii_digit())? + o; if d[e] == b':' { o = e.checked_add(std::str::from_utf8(&d[o..e]).ok()?.parse::<usize>().ok()?)?; } else { o = e - 1; } }
            _ => {}
        }
        o += 1;
    }
    None
}
fn svn_frame(d: &[u8]) -> Frame { if d[0] != b'(' { return Frame::Reject; } match svn_len(d) { Some(n) => Frame::Pdu(n), None if d.len() < 1 << 20 => Frame::Need(d.len() + 1), None => Frame::Reject } }
fn svn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SVN, b, b.len()); let s = cx.str(&SVN_DATA, b, 0, b.len())?;
    let c = s.trim_start_matches(['(', ' ']).split_ascii_whitespace().next().unwrap_or(""); if c.starts_with(|c: char| c.is_ascii_alphabetic()) { cx.add_str(&SVN_CMD, b, 0, b.len(), c); }
    info!(cx, "{}", s.trim_end().chars().take(120).collect::<String>()); Ok(())
}

// ---- 9P2000 / .u / .L ----
fn p9_name(t: u64) -> Option<&'static str> {
    Some(match t {
        6 => "Tlerror", 7 => "Rlerror", 8 => "Tstatfs", 9 => "Rstatfs", 12 => "Tlopen", 13 => "Rlopen", 14 => "Tlcreate", 15 => "Rlcreate", 16 => "Tsymlink", 17 => "Rsymlink", 18 => "Tmknod", 19 => "Rmknod", 20 => "Trename", 21 => "Rrename", 22 => "Treadlink", 23 => "Rreadlink", 24 => "Tgetattr", 25 => "Rgetattr", 26 => "Tsetattr", 27 => "Rsetattr",
        30 => "Txattrwalk", 31 => "Rxattrwalk", 32 => "Txattrcreate", 33 => "Rxattrcreate", 40 => "Treaddir", 41 => "Rreaddir", 50 => "Tfsync", 51 => "Rfsync", 52 => "Tlock", 53 => "Rlock", 54 => "Tgetlock", 55 => "Rgetlock", 70 => "Tlink", 71 => "Rlink", 72 => "Tmkdir", 73 => "Rmkdir", 74 => "Trenameat", 75 => "Rrenameat", 76 => "Tunlinkat", 77 => "Runlinkat",
        100 => "Tversion", 101 => "Rversion", 102 => "Tauth", 103 => "Rauth", 104 => "Tattach", 105 => "Rattach", 106 => "Terror", 107 => "Rerror", 108 => "Tflush", 109 => "Rflush", 110 => "Twalk", 111 => "Rwalk", 112 => "Topen", 113 => "Ropen", 114 => "Tcreate", 115 => "Rcreate", 116 => "Tread", 117 => "Rread", 118 => "Twrite", 119 => "Rwrite", 120 => "Tclunk", 121 => "Rclunk", 122 => "Tremove", 123 => "Rremove", 124 => "Tstat", 125 => "Rstat", 126 => "Twstat", 127 => "Rwstat", _ => return None,
    })
}
fn p9<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&P9, b, b.len());
    cx.le(&P9_MSGLEN, b, 0, 4)?; let t = cx.le(&P9_MSGTYPE, b, 4, 1)?; let tag = cx.le(&P9_TAG, b, 5, 2)?;
    info!(cx, "{} Tag={tag}", p9_name(t).unwrap_or("Unknown"));
    let mut o = 7;
    macro_rules! u { ($($f:ident:$n:literal),*) => { $(cx.le(&$f, b, o, $n)?; o += $n;)* }; }
    macro_rules! s { ($f:ident) => {{ let n = cx.le(&P9_PARAMSZ, b, o, 2)? as usize; let v = cx.str(&$f, b, o + 2, n)?; o += 2 + n; v }}; }
    let qid = |cx: &mut Cx<'a>, o: usize| -> R { cx.le(&P9_QIDTYPE, b, o, 1)?; cx.le(&P9_QIDVERS, b, o + 1, 4)?; cx.le(&P9_QIDPATH, b, o + 5, 8)?; Ok(()) };
    match t {
        100 | 101 => { u!(P9_MAXSIZE: 4); let v = s!(P9_VERSION); info_add!(cx, " {v}"); }
        102 | 104 => { if t == 104 { u!(P9_FID: 4); } u!(P9_AFID: 4); let v = s!(P9_UNAME); info_add!(cx, " {v}"); s!(P9_ANAME); }
        103 | 105 | 19 | 73 | 17 => qid(cx, o)?,
        107 => { let v = s!(P9_ENAME); info_add!(cx, " Error={v}"); }
        7 => { u!(P9_ENUM: 4); }
        108 => { u!(P9_OLDTAG: 2); }
        110 => { u!(P9_FID: 4, P9_NEWFID: 4); let n = cx.le(&P9_NWALK, b, o, 2)?; o += 2; for i in 0..n { let v = s!(P9_WNAME); info_add!(cx, "{}{v}", if i == 0 { " " } else { "/" }); } }
        111 => { let n = cx.le(&P9_NQID, b, o, 2)?; o += 2; for _ in 0..n { qid(cx, o)?; o += 13; } }
        112 => { u!(P9_FID: 4, P9_MODE: 1); }
        113 | 115 | 13 | 15 => { qid(cx, o)?; o += 13; u!(P9_IOUNIT: 4); }
        114 => { u!(P9_FID: 4); let v = s!(P9_FILENAME); info_add!(cx, " {v}"); u!(P9_PERM: 4, P9_MODE: 1); }
        116 | 40 | 118 => { u!(P9_FID: 4, P9_OFFSET: 8, P9_COUNT: 4); if t == 118 { cx.data(b.at(o)); } }
        117 | 41 => { u!(P9_COUNT: 4); cx.data(b.at(o)); }
        119 => { u!(P9_COUNT: 4); }
        12 | 24 | 120 | 122 | 124 | 8 | 22 | 50 => { u!(P9_FID: 4); }
        _ => {}
    }
    let _ = o; Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn svn_items() { assert_eq!(svn_len(b"( 2 ( a ) 3:)() ) x"), Some(18)); assert_eq!(svn_len(b"( 2 "), None); assert_eq!(svn_len(b"( 99999999999999999999:"), None); }
    #[test] fn git_lines() { assert!(matches!(git_frame(b"0006a\n0000"), Frame::Pdu(10))); assert!(matches!(git_frame(b"00"), Frame::Need(4))); assert!(matches!(git_frame(b"zzzz"), Frame::Reject)); }
}
