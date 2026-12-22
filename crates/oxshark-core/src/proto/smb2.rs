//! SMB2/SMB3 (MS-SMB2): all commands, compounds, request matching and tree/file tracking.
use super::common::*;
use super::smb::{access_mask, create_options, share_access};
use crate::dissect::*;
use crate::field::*;
use crate::stream::{FrameCx, Meta, Val};
use hashbrown::HashMap;

const YN: [&str; 2] = ["Yes", "No"];
fields! {
    SMB2 = proto("smb2", "SMB2 (Server Message Block Protocol version 2)", "SMB2");
    H_ID = hex("smb2.protocol_id", "ProtocolId", 8);
    H_LEN = uint("smb2.header_len", "Header Length");
    H_CHARGE = uint("smb2.credit.charge", "Credit Charge");
    H_CHSEQ = uint("smb2.channel_sequence", "Channel Sequence");
    RSVD = bytes("smb2.reserved", "Reserved");
    CMD = uint("smb2.cmd", "Command").vals_fn(cmd_name);
    CR_REQ = uint("smb2.credits.requested", "Credits requested");
    CR_GRANT = uint("smb2.credits.granted", "Credits granted");
    STATUS = hex("smb2.nt_status", "NT Status", 8).vals_fn(ntstatus);
    FLAGS = hex("smb2.flags", "Flags", 8);
    F_RESP = boolean("smb2.flags.response", "Response").flag("This is a RESPONSE", "This is a REQUEST");
    F_ASYNC = boolean("smb2.flags.async", "Async command").flag("This is an ASYNC command", "This is a SYNC command");
    F_CHAIN = boolean("smb2.flags.chained", "Chained").flag("This pdu is a CHAINED command", "This pdu is NOT a chained command");
    F_SIGN = boolean("smb2.flags.signature", "Signing").flag("This pdu is SIGNED", "This pdu is NOT signed");
    F_PRIO = boolean("smb2.flags.priority_mask", "Priority").flag("This pdu contains a PRIORITY", "This pdu does NOT contain a PRIORITY");
    F_DFS = boolean("smb2.flags.dfs", "DFS operation").flag("This is a DFS OPERATION", "This is a normal operation");
    F_REPLAY = boolean("smb2.flags.replay", "Replay operation").flag("This is a REPLAY OPERATION", "This is NOT a replay operation");
    H_NEXT = hex("smb2.chain_offset", "Chain Offset", 8);
    MSGID = uint("smb2.msg_id", "Message ID");
    H_RSVD = hex("smb2.header_reserved", "Reserved", 8);
    H_ASYNC = hex("smb2.aid", "Async Id", 16);
    TID = hex("smb2.tid", "Tree Id", 8);
    SESID = hex("smb2.sesid", "Session Id", 16);
    SIG = bytes("smb2.signature", "Signature");
    RESP_IN = framenum("smb2.response_in", "Response in");
    RESP_TO = framenum("smb2.response_to", "Response to");
    TIME = duration("smb2.time", "Time from request");
    ACCT = string("smb2.acct", "Account");
    DOMAIN = string("smb2.domain", "Domain");
    HOST = string("smb2.host", "Host");
    AUTH_FR = framenum("smb2.auth_frame", "Authenticated in Frame");
    TREE = string("smb2.tree", "Tree");
    TCON_FR = framenum("smb2.tcon_frame", "Connected in Frame");
    BCODE = hex("smb2.buffer_code", "StructureSize", 4);
    BC_LEN = uint("smb2.buffer_code.length", "Fixed Part Length");
    BC_DYN = boolean("smb2.buffer_code.dynamic", "Dynamic Part").flag("True", "False");
    OLB_OFF = hex("smb2.olb.offset", "Blob Offset", 8);
    OLB_LEN = uint("smb2.olb.length", "Blob Length");
    DIALECTS = uint("smb2.dialect_count", "Dialect count");
    DIALECT = hex("smb2.dialect", "Dialect", 4).vals(&[(0x202, "SMB 2.0.2"), (0x210, "SMB 2.1"), (0x222, "SMB 2.2.2 (deprecated; should be 3.0)"), (0x2ff, "SMB2 wildcard"), (0x300, "SMB 3.0"), (0x302, "SMB 3.0.2"), (0x310, "SMB 3.1.0 (deprecated; should be 3.1.1)"), (0x311, "SMB 3.1.1")]);
    SECMODE = hex("smb2.sec_mode", "Security mode", 2);
    SM_EN = boolean("smb2.sec_mode.sign_enabled", "Signing enabled").flag("True", "False");
    SM_REQ = boolean("smb2.sec_mode.sign_required", "Signing required").flag("True", "False");
    CAPS = hex("smb2.capabilities", "Capabilities", 8);
    C_DFS = boolean("smb2.capabilities.dfs", "DFS").flag("This host supports DFS", "This host does NOT support DFS");
    C_LEASE = boolean("smb2.capabilities.leasing", "LEASING").flag("This host supports LEASING", "This host does NOT support LEASING");
    C_MTU = boolean("smb2.capabilities.large_mtu", "LARGE MTU").flag("This host supports LARGE_MTU", "This host does NOT support LARGE_MTU");
    C_MC = boolean("smb2.capabilities.multi_channel", "MULTI CHANNEL").flag("This host supports MULTI CHANNEL", "This host does NOT support MULTI CHANNEL");
    C_PH = boolean("smb2.capabilities.persistent_handles", "PERSISTENT HANDLES").flag("This host supports PERSISTENT HANDLES", "This host does NOT support PERSISTENT HANDLES");
    C_DL = boolean("smb2.capabilities.directory_leasing", "DIRECTORY LEASING").flag("This host supports DIRECTORY LEASING", "This host does NOT support DIRECTORY LEASING");
    C_ENC = boolean("smb2.capabilities.encryption", "ENCRYPTION").flag("This host supports ENCRYPTION", "This host does NOT support ENCRYPTION");
    C_NOT = boolean("smb2.capabilities.notifications", "NOTIFICATIONS").flag("This host supports receiving NOTIFICATIONS", "This host does NOT support receiving NOTIFICATIONS");
    CGUID = string("smb2.client_guid", "Client Guid");
    SGUID = string("smb2.server_guid", "Server Guid");
    NC_OFF = hex("smb2.negotiate_context.offset", "NegotiateContextOffset", 8);
    NC_CNT = uint("smb2.negotiate_context.count", "NegotiateContextCount");
    NC_TYPE = hex("smb2.negotiate_context.type", "Type", 4).vals(&[(1, "SMB2_PREAUTH_INTEGRITY_CAPABILITIES"), (2, "SMB2_ENCRYPTION_CAPABILITIES"), (3, "SMB2_COMPRESSION_CAPABILITIES"), (5, "SMB2_NETNAME_NEGOTIATE_CONTEXT_ID"), (6, "SMB2_TRANSPORT_CAPABILITIES"), (7, "SMB2_RDMA_TRANSFORM_CAPABILITIES"), (8, "SMB2_SIGNING_CAPABILITIES"), (0x100, "SMB2_POSIX_EXTENSIONS_CAPABILITIES")]);
    NC_LEN = uint("smb2.negotiate_context.data_length", "DataLength");
    NC_HC = uint("smb2.negotiate_context.hash_alg_count", "HashAlgorithmCount");
    NC_SL = uint("smb2.negotiate_context.salt_length", "SaltLength");
    NC_HA = hex("smb2.negotiate_context.hash_algorithm", "HashAlgorithm", 4).vals(&[(1, "SHA-512")]);
    NC_SALT = bytes("smb2.negotiate_context.salt", "Salt");
    NC_CC = uint("smb2.negotiate_context.cipher_count", "CipherCount");
    NC_CID = hex("smb2.negotiate_context.cipher_id", "CipherId", 4).vals(&[(1, "AES-128-CCM"), (2, "AES-128-GCM"), (3, "AES-256-CCM"), (4, "AES-256-GCM")]);
    NC_CAC = uint("smb2.negotiate_context.comp_alg_count", "CompressionAlgorithmCount");
    NC_CAF = hex("smb2.negotiate_context.comp_alg_flags", "Flags", 8);
    NC_CAI = hex("smb2.negotiate_context.comp_alg_id", "CompressionAlgorithmId", 4).vals(&[(0, "None"), (1, "LZNT1"), (2, "LZ77"), (3, "LZ77+Huffman"), (4, "Pattern_V1"), (5, "LZ4")]);
    NC_SC = uint("smb2.negotiate_context.signing_alg_count", "SigningAlgorithmCount");
    NC_SID = hex("smb2.negotiate_context.signing_id", "SigningAlgorithmId", 4).vals(&[(0, "HMAC-SHA256"), (1, "AES-CMAC"), (2, "AES-GMAC")]);
    NC_NET = string("smb2.negotiate_context.netname", "Netname");
    MAX_TX = uint("smb2.max_trans_size", "Max Transaction Size");
    MAX_RD = uint("smb2.max_read_size", "Max Read Size");
    MAX_WR = uint("smb2.max_write_size", "Max Write Size");
    CURTIME = time("smb2.current_time", "Current Time");
    BOOTTIME = time("smb2.boot_time", "Boot Time");
    SECBLOB = bytes("smb2.security_blob", "Security Blob");
    SSF = uint("smb2.ses_req_flags", "Flags");
    SSF_BIND = boolean("smb2.ses_req_flags.session_binding", "Session Binding Request").flag("True", "False");
    CHANNEL = hex("smb2.channel", "Channel", 8).vals(&[(0, "None"), (1, "RDMA V1"), (2, "RDMA V1_INVALIDATE")]);
    PREVSES = hex("smb2.previous_sesid", "Previous Session Id", 16);
    SF = hex("smb2.session_flags", "Session Flags", 4);
    SF_GUEST = boolean("smb2.ses_flags.guest", "Guest").flag("True", "False");
    SF_NULL = boolean("smb2.ses_flags.null", "Null").flag("True", "False");
    SF_ENC = boolean("smb2.ses_flags.encrypt", "Encrypt").flag("True", "False");
    TCF = hex("smb2.tc.flags", "Flags", 4);
    TCF_CR = boolean("smb2.tc.cluster_reconnect", "Cluster Reconnect");
    TCF_RO = boolean("smb2.tc.redirect_to_owner", "Redirect To Owner");
    TCF_EXT = boolean("smb2.tc.extension_present", "Extension Present");
    TCF_RSVD = hex("smb2.tc.reserved", "Reserved", 4);
    SHTYPE = hex("smb2.share_type", "Share Type", 2).vals(&[(1, "Physical disk"), (2, "Named pipe"), (3, "Printer")]);
    SHF = hex("smb2.share_flags", "Share flags", 8);
    SHF_DFS = boolean("smb2.share_flags.dfs", "DFS").flag("True", "False");
    SHF_DFSR = boolean("smb2.share_flags.dfs_root", "DFS root").flag("True", "False");
    SHF_REO = boolean("smb2.share_flags.restrict_exclusive_opens", "Restrict exclusive opens").flag("True", "False");
    SHF_FSD = boolean("smb2.share_flags.force_shared_delete", "Force shared delete").flag("True", "False");
    SHF_ANC = boolean("smb2.share_flags.allow_namespace_caching", "Allow namespace caching").flag("True", "False");
    SHF_ABE = boolean("smb2.share_flags.access_based_dir_enum", "Access based directory enum").flag("True", "False");
    SHF_L2 = boolean("smb2.share_flags.force_levelii_oplock", "Force level II oplock").flag("True", "False");
    SHF_H1 = boolean("smb2.share_flags.enable_hash_v1", "Enable hash V1").flag("True", "False");
    SHF_H2 = boolean("smb2.share_flags.enable_hash_v2", "Enable hash V2").flag("True", "False");
    SHF_ENC = boolean("smb2.share_flags.encrypt_data", "Encrypted data required").flag("True", "False");
    SHF_IR = boolean("smb2.share_flags.identity_remoting", "Identity Remoting").flag("True", "False");
    SHF_CMP = boolean("smb2.share_flags.compress_data", "Compressed IO").flag("True", "False");
    SHF_ISO = boolean("smb2.share_flags.isolated_transport", "Isolated Transport").flag("True", "False");
    SHF_CACHE = hex("smb2.share.caching", "Caching policy", 8).vals(&[(0, "Manual caching"), (1, "Auto caching"), (2, "VDO caching"), (3, "No caching")]);
    SHC = hex("smb2.share_caps", "Share Capabilities", 8);
    SHC_DFS = boolean("smb2.share_caps.dfs", "DFS").flag("True", "False");
    SHC_CA = boolean("smb2.share_caps.continuous_availability", "CONTINUOUS AVAILABILITY").flag("True", "False");
    SHC_SO = boolean("smb2.share_caps.scaleout", "SCALEOUT").flag("True", "False");
    SHC_CL = boolean("smb2.share_caps.cluster", "CLUSTER").flag("True", "False");
    SHC_AS = boolean("smb2.share_caps.asymmetric", "ASYMMETRIC").flag("True", "False");
    SHC_RO = boolean("smb2.share_caps.redirect_to_owner", "REDIRECT_TO_OWNER").flag("True", "False");
    OPLOCK = hex("smb2.create.oplock", "Oplock", 2).vals(&[(0, "No oplock"), (1, "Level2 oplock"), (8, "Exclusive oplock"), (9, "Batch oplock"), (0xff, "Lease")]);
    IMPERS = uint("smb2.impersonation.level", "Impersonation level").vals(&[(0, "Anonymous"), (1, "Identification"), (2, "Impersonation"), (3, "Delegate")]);
    CRFLAGS = hex("smb2.create_flags", "Create Flags", 16);
    DISP = uint("smb2.create.disposition", "Disposition").vals(&super::smb::DISPOSITION);
    FATTR = hex("smb2.file_attribute", "File Attributes", 8);
    A_RO = boolean("smb2.file_attribute.read_only", "Read Only").flag(YN[0], YN[1]);
    A_HID = boolean("smb2.file_attribute.hidden", "Hidden").flag(YN[0], YN[1]);
    A_SYS = boolean("smb2.file_attribute.system", "System").flag(YN[0], YN[1]);
    A_DIR = boolean("smb2.file_attribute.directory", "Directory").flag(YN[0], YN[1]);
    A_ARC = boolean("smb2.file_attribute.archive", "Requires archived").flag(YN[0], YN[1]);
    A_NORM = boolean("smb2.file_attribute.normal", "Normal").flag(YN[0], YN[1]);
    A_TMP = boolean("smb2.file_attribute.temporary", "Temporary").flag(YN[0], YN[1]);
    A_SPARSE = boolean("smb2.file_attribute.sparse", "Sparse").flag(YN[0], YN[1]);
    A_REP = boolean("smb2.file_attribute.reparse", "Reparse Point").flag("Has an associated REPARSE POINT", "Does NOT have an associated reparse point");
    A_CMP = boolean("smb2.file_attribute.compressed", "Compressed").flag("COMPRESSED", "Uncompressed");
    A_OFF = boolean("smb2.file_attribute.offline", "Offline").flag("OFFLINE", "Online");
    A_NCI = boolean("smb2.file_attribute.not_content_indexed", "Not Content Indexed").flag("Is NOT indexed by the content indexing service", "Is indexed by the content indexing service");
    A_ENC = boolean("smb2.file_attribute.encrypted", "Encrypted").flag(YN[0], YN[1]);
    A_INT = boolean("smb2.file_attribute.integrity_stream", "Integrity Stream").flag("Has Integrity Support", "Does NOT have Integrity Support");
    A_NSD = boolean("smb2.file_attribute.no_scrub_data", "No Scrub Data").flag("Is excluded from the data integrity scan", "Is not excluded from the data integrity scan");
    A_ROO = boolean("smb2.file_attribute.recall_on_open", "Recall on open").flag("Remote only until opened", "Not remote only");
    A_PIN = boolean("smb2.file_attribute.pinned", "Pinned").flag("Kept local", "Not kept local");
    A_UNPIN = boolean("smb2.file_attribute.unpinned", "Unpinned").flag("Not kept fully local", "May be kept fully local");
    A_RODA = boolean("smb2.file_attribute.recall_on_data_access", "Recall on data access").flag("Fetched on access", "Local");
    FID = string("smb2.fid", "File Id");
    FID_OPEN = framenum("smb2.frame_handle_opened", "Frame handle opened");
    FNAME = string("smb2.filename", "Filename");
    EXTRA = none("smb2.create.extrainfo", "ExtraInfo");
    CC_NEXT = hex("smb2.create.chain_offset", "Chain Offset", 8);
    CC_TAG = string("smb2.tag", "Tag");
    CC_DATA = none("smb2.create.chain_data", "Data");
    ALLOC = uint("smb2.allocation_size", "Allocation Size");
    EOF = uint("smb2.eof", "End Of File");
    CRFL = hex("smb2.create.rep_flags", "Response Flags", 2);
    CRFL_RP = boolean("smb2.create.rep_flags.reparse_point", "ReparsePoint").flag("True", "False");
    CACT = uint("smb2.create.action", "Create Action").vals(&super::smb::CREATE_ACTION);
    T_CR = time("smb2.create.time", "Create");
    T_ACC = time("smb2.last_access.time", "Last Access");
    T_WR = time("smb2.last_write.time", "Last Write");
    T_CH = time("smb2.last_change.time", "Last Change");
    TWRP = time("smb2.twrp_timestamp", "Timestamp");
    MXAC = hex("smb2.mxac_status", "Query Status", 8).vals_fn(ntstatus);
    DH_TMO = uint("smb2.dh2x.timeout", "Timeout");
    DH_FL = hex("smb2.dh2x.flags", "Flags", 8);
    DH_GUID = string("smb2.dh2x.create_guid", "Create Guid");
    L_KEY = string("smb2.lease.lease_key", "Lease Key");
    L_STATE = hex("smb2.lease.lease_state", "Lease State", 8);
    L_R = boolean("smb2.lease.lease_state.read_caching", "Read Caching").flag("True", "False");
    L_H = boolean("smb2.lease.lease_state.handle_caching", "Handle Caching").flag("True", "False");
    L_W = boolean("smb2.lease.lease_state.write_caching", "Write Caching").flag("True", "False");
    L_FL = hex("smb2.lease.lease_flags", "Lease Flags", 8);
    L_BA = boolean("smb2.lease.lease_state.break_ack_required", "Break Ack Required").flag("True", "False");
    L_BIP = boolean("smb2.lease.lease_state.break_in_progress", "Break In Progress").flag("True", "False");
    L_PK = boolean("smb2.lease.lease_state.parent_lease_key_set", "Parent Lease Key Set").flag("True", "False");
    L_DUR = hex("smb2.lease.lease_duration", "Lease Duration", 16);
    L_PKEY = string("smb2.lease.parent_lease_key", "Parent Lease Key");
    L_EPOCH = hex("smb2.lease.lease_oplock", "Lease Epoch", 4);
    CLOSEF = hex("smb2.close.flags", "Close Flags", 4);
    CLOSE_PQ = boolean("smb2.close.pq_attrib", "PostQuery Attrib").flag("True", "False");
    R_PAD = hex("smb2.read_padding", "Padding", 2);
    R_FL = hex("smb2.read_flags", "Flags", 2);
    R_UNB = boolean("smb2.read_flags.unbuffered", "Unbuffered").flag("Client is asking for UNBUFFERED read", "Client is NOT asking for UNBUFFERED read");
    R_CMP = boolean("smb2.read_flags.compressed", "Compressed").flag("Client is asking for COMPRESSED data", "Client is NOT asking for COMPRESSED data");
    R_LEN = uint("smb2.read_length", "Read Length");
    R_REM = uint("smb2.read_remaining", "Read Remaining");
    R_BLOB = bytes("smb2.read.blob", "Info");
    MINCNT = uint("smb2.min_count", "Min Count");
    REMAIN = uint("smb2.remaining_bytes", "Remaining Bytes");
    CHBLOB = none("smb2.channel_info_blob", "Channel Info Blob");
    OFFSET = uint("smb2.file_offset", "File Offset");
    W_DOFF = hex("smb2.data_offset", "Data Offset", 4);
    W_LEN = uint("smb2.write_length", "Write Length");
    W_FL = hex("smb2.write.flags", "Write Flags", 8);
    W_WT = boolean("smb2.write.flags.write_through", "Write through").flag("Client is asking for WRITE_THROUGH", "Client is NOT asking for WRITE_THROUGH");
    W_UNB = boolean("smb2.write.flags.unbuffered", "Unbuffered").flag("Client is asking for UNBUFFERED write", "Client is NOT asking for UNBUFFERED write");
    W_CNT = uint("smb2.write.count", "Write Count");
    W_REM = uint("smb2.write.remaining", "Write Remaining");
    CH_OFF = uint("smb2.channel_info_offset", "Channel Info Offset");
    CH_LEN = uint("smb2.channel_info_length", "Channel Info Length");
    LK_CNT = uint("smb2.lock_count", "Lock Count");
    LK_SN = uint("smb2.lock_sequence_number", "Lock Sequence Number");
    LK_SI = uint("smb2.lock_sequence_index", "Lock Sequence Index");
    LK_INFO = none("smb2.lock_info", "Lock Info");
    LK_LEN = uint("smb2.lock_length", "Length");
    LK_FL = hex("smb2.lock_flags", "Flags", 8);
    LK_SH = boolean("smb2.lock_flags.shared", "Shared").flag("True", "False");
    LK_EX = boolean("smb2.lock_flags.exclusive", "Exclusive").flag("True", "False");
    LK_UN = boolean("smb2.lock_flags.unlock", "Unlock").flag("True", "False");
    LK_FI = boolean("smb2.lock_flags.fail_immediately", "Fail Immediately").flag("True", "False");
    IO_FN = hex("smb2.ioctl.function", "Function", 8).vals_fn(fsctl);
    IO_DEV = hex("smb2.ioctl.function.device", "Device", 8).vals(&[(6, "DFS"), (9, "FILE_SYSTEM"), (0x11, "NAMED_PIPE"), (0x14, "NETWORK_FILE_SYSTEM"), (0x1b, "PHYSICAL_NETCARD"), (0x12, "NETWORK"), (0x2d, "MASS_STORAGE")]);
    IO_ACC = hex("smb2.ioctl.function.access", "Access", 8).vals(&[(0, "FILE_ANY_ACCESS"), (1, "FILE_READ_ACCESS"), (2, "FILE_WRITE_ACCESS"), (3, "FILE_READ_WRITE_ACCESS")]);
    IO_FUN = hex("smb2.ioctl.function.function", "Function", 8);
    IO_MET = hex("smb2.ioctl.function.method", "Method", 8).vals(&[(0, "METHOD_BUFFERED"), (1, "METHOD_IN_DIRECT"), (2, "METHOD_OUT_DIRECT"), (3, "METHOD_NEITHER")]);
    IO_MIN = uint("smb2.max_ioctl_in_size", "Max Ioctl In Size");
    IO_MOUT = uint("smb2.max_ioctl_out_size", "Max Ioctl Out Size");
    IO_FL = hex("smb2.ioctl.flags", "Flags", 8);
    IO_FS = boolean("smb2.ioctl.is_fsctl", "Is FSCTL").flag("True", "False");
    IO_OUT = none("smb2.ioctl.out", "Out Data");
    IO_IN = none("smb2.ioctl.in", "In Data");
    FS_MRL = uint("smb2.fsctl.max_referral_level", "Max referral level");
    Q_CLASS = hex("smb2.class", "Class", 2).vals(&CLASSES);
    Q_FILE = hex("smb2.file_info.infolevel", "InfoLevel", 2).vals_fn(file_info);
    Q_FS = hex("smb2.fs_info.infolevel", "InfoLevel", 2).vals_fn(fs_info);
    Q_SEC = hex("smb2.sec_info.infolevel", "InfoLevel", 2).vals(&[(0, "SMB2_SEC_INFO_00")]);
    Q_OTHER = hex("smb2.infolevel", "InfoLevel", 2);
    Q_MAX = uint("smb2.max_response_size", "Max Response Size");
    Q_IOFF = hex("smb2.getinfo_input_offset", "Getinfo Input Offset", 4);
    Q_ISZ = uint("smb2.getinfo_input_size", "Getinfo Input Size");
    Q_ADD = hex("smb2.getsetinfo_additional", "Additional Info", 8);
    Q_ADDS = hex("smb2.getsetinfo_additionals", "Additional Info", 8);
    Q_FL = hex("smb2.getinfo_flags", "Flags", 8);
    S_SIZE = uint("smb2.setinfo_size", "Setinfo Size");
    S_OFF = hex("smb2.setinfo_offset", "Setinfo Offset", 4);
    S_RSVD = uint("smb2.setinfo_reserved", "Reserved");
    FNLEN = uint("smb2.filename.len", "Filename Length");
    EASIZE = uint("smb2.ea_size", "EA Size");
    NLINKS = uint("smb2.nlinks", "Number of Links");
    FILEID = hex("smb2.file_id", "File Id", 16);
    DELPEND = uint("smb2.delete_pending", "Delete Pending");
    ISDIR = uint("smb2.is_directory", "Is Directory");
    DELCLOSE = boolean("smb2.disposition.delete_on_close", "Delete on close").flag("DELETE this file when closed", "Normal access, do not delete on close");
    REPLACE = boolean("smb2.rename.replace_if", "Replace If").flag("Replace the target if it exists", "Fail if the target exists");
    RSVD_RND = bytes("smb2.reserved.random", "Reserved (Random)");
    ROOTDIR = bytes("smb2.root_directory", "Root Dir Handle (MBZ)");
    FI_LVL = uint("smb2.find.infolevel", "Info Level").vals(&FIND);
    FI_FL = hex("smb2.find.flags", "Find Flags", 2);
    FI_RS = boolean("smb2.find.restart_scans", "Restart Scans").flag("True", "False");
    FI_SE = boolean("smb2.find.single_entry", "Single Entry").flag("True", "False");
    FI_IS = boolean("smb2.find.index_specified", "Index Specified").flag("True", "False");
    FI_RO = boolean("smb2.find.reopen", "Reopen").flag("True", "False");
    FI_IDX = hex("smb2.file_index", "File Index", 8);
    FI_PAT = string("smb2.find.pattern", "Search Pattern");
    FI_BLOB = bytes("smb2.find.info_blob", "Info");
    FI_N = uint("smb2.num_matched", "Matched").units("names");
    OUTLEN = uint("smb2.output_buffer_len", "Output Buffer Length");
    NEXT = uint("smb2.next_offset", "Next Offset");
    SNLEN = uint("smb2.short_name_len", "Short Name Length");
    SNAME = string("smb2.shortname", "Short Name");
    FD1 = none("smb2.find.file_directory_info", "FileDirectoryInfo");
    FD2 = none("smb2.find.full_directory_info", "FullDirectoryInfo");
    FD3 = none("smb2.find.both_directory_info", "FileBothDirectoryInfo");
    FD4 = none("smb2.find.id_both_directory_info", "FileIdBothDirectoryInfo");
    N_FL = hex("smb2.notify.flags", "Notify Flags", 4);
    N_TREE = boolean("smb2.notify.watch_tree", "Watch Tree").flag("True", "False");
    E_CNT = uint("smb2.error.context_count", "Error Context Count");
    E_RSVD = hex("smb2.error.reserved", "Reserved", 2);
    E_BC = uint("smb2.error.byte_count", "Byte Count");
    E_DATA = bytes("smb2.error.data", "Error Data");
    T_SIG = bytes("smb2.header.transform.signature", "Signature");
    T_NONCE = bytes("smb2.header.transform.nonce", "Nonce");
    T_SIZE = uint("smb2.header.transform.msg_size", "Message size");
    T_RSVD = bytes("smb2.header.transform.reserved", "Reserved");
    T_FL = hex("smb2.header.transform.flags", "Flags", 4);
    T_DATA = bytes("smb2.header.transform.enc_data", "Encrypted SMB3 data");
}
// Decoder results that are not registered fields.
static X_INFO: Field = uint("smb2.x.info", "");
static X_CLASS: Field = uint("smb2.x.class", "");
static X_PAT: Field = string("smb2.x.pattern", "");
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&SMB2, smb2)] };
static CLASSES: [(u64, &str); 4] = [(1, "FILE_INFO"), (2, "FS_INFO"), (3, "SEC_INFO"), (4, "QUOTA_INFO")];
static FIND: [(u64, &str); 8] = [(1, "SMB2_FIND_DIRECTORY_INFO"), (2, "SMB2_FIND_FULL_DIRECTORY_INFO"), (3, "SMB2_FIND_BOTH_DIRECTORY_INFO"), (4, "SMB2_FIND_INDEX_SPECIFIED"), (12, "SMB2_FIND_NAME_INFO"), (37, "SMB2_FIND_ID_BOTH_DIRECTORY_INFO"), (38, "SMB2_FIND_ID_FULL_DIRECTORY_INFO"), (100, "SMB2_FIND_POSIX_INFO")];
fn cmd_name(v: u64) -> Option<&'static str> { ["Negotiate Protocol", "Session Setup", "Session Logoff", "Tree Connect", "Tree Disconnect", "Create", "Close", "Flush", "Read", "Write", "Lock", "Ioctl", "Cancel", "KeepAlive", "Find", "Notify", "GetInfo", "SetInfo", "Break", "Server notification"].get(v as usize).copied() }
fn file_info(v: u64) -> Option<&'static str> { Some(match v { 4 => "SMB2_FILE_BASIC_INFO", 5 => "SMB2_FILE_STANDARD_INFO", 6 => "SMB2_FILE_INTERNAL_INFO", 7 => "SMB2_FILE_EA_INFO", 8 => "SMB2_FILE_ACCESS_INFO", 10 => "SMB2_FILE_RENAME_INFO", 11 => "SMB2_FILE_LINK_INFO", 13 => "SMB2_FILE_DISPOSITION_INFO", 14 => "SMB2_FILE_POSITION_INFO", 15 => "SMB2_FILE_FULL_EA_INFO", 16 => "SMB2_FILE_MODE_INFO", 17 => "SMB2_FILE_ALIGNMENT_INFO", 18 => "SMB2_FILE_ALL_INFO", 19 => "SMB2_FILE_ALLOCATION_INFO", 20 => "SMB2_FILE_ENDOFFILE_INFO", 21 => "SMB2_FILE_ALTERNATE_NAME_INFO", 22 => "SMB2_FILE_STREAM_INFO", 23 => "SMB2_FILE_PIPE_INFO", 24 => "SMB2_FILE_PIPE_LOCAL_INFO", 25 => "SMB2_FILE_PIPE_REMOTE_INFO", 28 => "SMB2_FILE_COMPRESSION_INFO", 34 => "SMB2_FILE_NETWORK_OPEN_INFO", 35 => "SMB2_FILE_ATTRIBUTE_TAG_INFO", 48 => "SMB2_FILE_NORMALIZED_NAME_INFO", 100 => "SMB2_FILE_POSIX_INFO", _ => return None }) }
fn fs_info(v: u64) -> Option<&'static str> { Some(match v { 1 => "FileFsVolumeInformation", 2 => "FileFsLabelInformation", 3 => "FileFsSizeInformation", 4 => "FileFsDeviceInformation", 5 => "FileFsAttributeInformation", 6 => "FileFsControlInformation", 7 => "FileFsFullSizeInformation", 8 => "FileFsObjectIdInformation", 9 => "FileFsDriverPathInformation", 10 => "FileFsVolumeFlagsInformation", 11 => "FileFsSectorSizeInformation", 100 => "FileFsPosixInformation", _ => return None }) }
pub fn fsctl(v: u64) -> Option<&'static str> { Some(match v {
    0x60194 => "FSCTL_DFS_GET_REFERRALS", 0x601b0 => "FSCTL_DFS_GET_REFERRALS_EX", 0x90000 => "FSCTL_REQUEST_OPLOCK_LEVEL_1", 0x90004 => "FSCTL_REQUEST_OPLOCK_LEVEL_2", 0x90008 => "FSCTL_REQUEST_BATCH_OPLOCK", 0x9003c => "FSCTL_GET_COMPRESSION", 0x9c040 => "FSCTL_SET_COMPRESSION",
    0x90060 => "FSCTL_FILESYSTEM_GET_STATS", 0x90064 => "FSCTL_GET_NTFS_VOLUME_DATA", 0x9006f => "FSCTL_GET_VOLUME_BITMAP", 0x90073 => "FSCTL_GET_RETRIEVAL_POINTERS", 0x9009c => "FSCTL_GET_OBJECT_ID", 0x90098 => "FSCTL_SET_OBJECT_ID", 0x900c0 => "FSCTL_CREATE_OR_GET_OBJECT_ID", 0x900a4 => "FSCTL_SET_REPARSE_POINT", 0x900a8 => "FSCTL_GET_REPARSE_POINT", 0x900ac => "FSCTL_DELETE_REPARSE_POINT",
    0x900c4 => "FSCTL_SET_SPARSE", 0x980c8 => "FSCTL_SET_ZERO_DATA", 0x940cf => "FSCTL_QUERY_ALLOCATED_RANGES", 0x90284 => "FSCTL_QUERY_FILE_REGIONS", 0x9027c => "FSCTL_GET_INTEGRITY_INFORMATION", 0x9c280 => "FSCTL_SET_INTEGRITY_INFORMATION", 0x94264 => "FSCTL_OFFLOAD_READ", 0x98268 => "FSCTL_OFFLOAD_WRITE", 0x98208 => "FSCTL_FILE_LEVEL_TRIM", 0x98344 => "FSCTL_DUPLICATE_EXTENTS_TO_FILE",
    0x90304 => "FSCTL_SVHDX_SYNC_TUNNEL_REQUEST", 0x90300 => "FSCTL_QUERY_SHARED_VIRTUAL_DISK_SUPPORT", 0x90364 => "FSCTL_SVHDX_ASYNC_TUNNEL_REQUEST", 0x90350 => "FSCTL_STORAGE_QOS_CONTROL", 0x90440 => "FSCTL_REFS_STREAM_SNAPSHOT_MANAGEMENT",
    0x110018 => "FSCTL_PIPE_WAIT", 0x11400c => "FSCTL_PIPE_PEEK", 0x11c017 => "FSCTL_PIPE_TRANSCEIVE", 0x144064 => "FSCTL_SRV_ENUMERATE_SNAPSHOTS", 0x140078 => "FSCTL_SRV_REQUEST_RESUME_KEY", 0x1440bb => "FSCTL_SRV_READ_HASH", 0x1401d4 => "FSCTL_LMR_REQUEST_RESILIENCY", 0x1401fc => "FSCTL_QUERY_NETWORK_INTERFACE_INFO", 0x140200 => "FSCTL_VALIDATE_NEGOTIATE_INFO_224", 0x140204 => "FSCTL_VALIDATE_NEGOTIATE_INFO", 0x1440f2 => "FSCTL_SRV_COPYCHUNK", 0x1480f2 => "FSCTL_SRV_COPYCHUNK_WRITE", _ => return None }) }

struct Req { cmd: u16, tid: u32, name: Option<Box<str>>, fid: [u8; 16], info: u32, class: u8, pat: Option<Box<str>>, tree: Option<Box<str>> }
struct Tree { name: Box<str>, pkt: u32, kind: u8 }
struct File { name: Box<str>, pkt: u32, dce: super::dcerpc::State }
struct Sess { user: [Box<str>; 3], pkt: u32 }
/// What has been learned about one SMB2 connection.
#[derive(Default)]
pub struct State { reqs: Pending<Req>, trees: HashMap<(u64, u32), Tree>, files: HashMap<[u8; 16], File>, sess: HashMap<u64, Sess> }
impl State {
    /// Follows every command in a (possibly compounded) message.
    pub fn track(&mut self, d: &[u8], cx: &mut FrameCx) {
        let mut o = 0;
        for _ in 0..64 {
            let Some(h) = d.get(o..).filter(|h| h.len() >= 66 && h.starts_with(b"\xfeSMB")) else { return };
            let next = le32(h, 20).unwrap_or(0) as usize;
            let m = if next >= 64 && next < h.len() { &h[..next] } else { h };
            self.one(m, cx);
            if next < 64 { return; }
            o += next;
        }
    }
    fn one(&mut self, m: &[u8], cx: &mut FrameCx) -> Option<()> {
        let (cmd, fl, id, sid) = (le16(m, 12)?, le32(m, 16)?, le64(m, 24)?, le64(m, 40)?);
        let tid = if fl & 2 == 0 { le32(m, 36)? } else { 0 };
        let (b, st) = (&m[64..], le32(m, 8)?);
        cx.meta.kv.push((&MSGID, Val::U(id)));
        let arr = |o: usize| -> Option<[u8; 16]> { b.get(o..o + 16)?.try_into().ok() };
        let at = |off: usize, len: usize| m.get(off..(off + len).min(m.len())).unwrap_or(&[]);
        let fid_at = match (cmd, fl & 1) { (6 | 7, 0) => 8, (8 | 9, 0) => 16, (10, 0) => 8, (11, 0) => 8, (14, 0) | (15, 0) => 8, (16, 0) => 24, (17, 0) => 16, (11, _) => 8, _ => 0 };
        let mut fid = if fid_at > 0 { arr(fid_at).unwrap_or([0; 16]) } else { [0; 16] };
        if fl & 1 == 0 {
            let mut r = Req { cmd, tid, name: None, fid, info: 0, class: 0, pat: None, tree: None };
            match cmd {
                1 => if let Some(i) = memchr::memmem::find(b, b"NTLMSSP\0\x03\0\0\0") {
                    let n = &b[i..];
                    let s = |o: usize| -> Box<str> { let (l, p) = (le16(n, o).unwrap_or(0) as usize, le32(n, o + 4).unwrap_or(0) as usize); if l == 0 { "NULL".into() } else { utf16s(n.get(p..p.saturating_add(l)).unwrap_or(&[])).into() } };
                    self.sess.insert(sid, Sess { user: [s(36), s(28), s(44)], pkt: cx.pkt });
                },
                3 => r.tree = Some(utf16s(at(le16(b, 4)? as usize, le16(b, 6)? as usize)).into()),
                5 => { let l = le16(b, 46)? as usize; r.name = Some(utf16s(at(le16(b, 44)? as usize, l)).into()); }
                11 => r.info = le32(b, 4)?,
                14 => { r.info = *b.get(2)? as u32; r.pat = Some(utf16s(at(le16(b, 24)? as usize, le16(b, 26)? as usize)).into()); }
                16 | 17 => { r.class = *b.get(2)?; r.info = *b.get(3)? as u32; }
                _ => {}
            }
            self.context(cx, sid, tid, &fid, cmd);
            // Named pipe payloads.
            let pay = match cmd { 9 => at(le16(b, 2)? as usize, le32(b, 4)? as usize), 11 if r.info == 0x11c017 => at(le32(b, 24)? as usize, le32(b, 28)? as usize), _ => &[] };
            self.pipe(sid, tid, &fid, pay, cx);
            if cmd != 12 { self.reqs.put(id, cx.pkt, cx.ts, r); }
            return Some(());
        }
        if st == 0x103 {
            // Interim response: the final one is matched to the same request.
            if let Some((p, t, r)) = self.reqs.0.get(&id) { cx.meta.kv.push((&RESP_TO, Val::U(*p as u64 + 1))); cx.meta.kv.push((&TIME, Val::D(cx.ts - t))); extra(&mut cx.meta, r); }
            return Some(());
        }
        let Some(r) = self.reqs.take(id, cx.ts, &mut cx.meta, &RESP_TO, &TIME) else { self.context(cx, sid, tid, &fid, cmd); return Some(()) };
        extra(&mut cx.meta, &r);
        let tid = if fl & 2 != 0 { r.tid } else { tid };
        if fid == [0; 16] { fid = r.fid; }
        match cmd {
            3 if st == 0 => { self.trees.insert((sid, tid), Tree { name: r.tree?, pkt: cx.pkt, kind: *b.get(2)? }); }
            5 if st == 0 => { fid = arr(64)?; if self.files.len() < 1 << 16 { self.files.insert(fid, File { name: r.name?, pkt: cx.pkt, dce: Default::default() }); } }
            _ => {}
        }
        self.context(cx, sid, tid, &fid, cmd);
        let pay = match cmd { 8 if st == 0 || st == 0x80000005 => at(*b.get(2)? as usize, le32(b, 4)? as usize), 11 if r.info == 0x11c017 => at(le32(b, 32)? as usize, le32(b, 36)? as usize), _ => &[] };
        self.pipe(sid, tid, &fid, pay, cx);
        Some(())
    }
    /// Attaches the names behind the numeric ids of a command.
    fn context(&self, cx: &mut FrameCx, sid: u64, tid: u32, fid: &[u8; 16], _cmd: u16) {
        let m = &mut cx.meta.kv;
        if let Some(s) = self.sess.get(&sid) { for (f, v) in [&ACCT, &DOMAIN, &HOST].into_iter().zip(&s.user) { m.push((f, Val::S(v.clone()))); } m.push((&AUTH_FR, Val::U(s.pkt as u64 + 1))); }
        if let Some(t) = self.trees.get(&(sid, tid)) { m.push((&TREE, Val::S(t.name.clone()))); m.push((&SHTYPE, Val::U(t.kind as u64))); m.push((&TCON_FR, Val::U(t.pkt as u64 + 1))); }
        if let Some(f) = self.files.get(fid) { m.push((&FNAME, Val::S(f.name.clone()))); m.push((&FID_OPEN, Val::U(f.pkt as u64 + 1))); }
    }
    fn pipe(&mut self, sid: u64, tid: u32, fid: &[u8; 16], pay: &[u8], cx: &mut FrameCx) {
        if pay.is_empty() || self.trees.get(&(sid, tid)).is_some_and(|t| t.kind != 2) { return; }
        if let Some(f) = self.files.get_mut(fid) { f.dce.track(pay, cx); }
    }
}
fn extra(m: &mut Meta, r: &Req) {
    let _ = (r.cmd, r.tid);
    if let Some(n) = &r.name { m.kv.push((&FNAME, Val::S(n.clone()))); }
    if let Some(n) = &r.pat { m.kv.push((&X_PAT, Val::S(n.clone()))); }
    m.kv.push((&X_INFO, Val::U(r.info as u64))); m.kv.push((&X_CLASS, Val::U(r.class as u64)));
}

fn file_attr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.le(&FATTR, b, o, 4)?; cx.open();
    cx.flags_le(b, o, 4, &[(&A_RO, 1), (&A_HID, 2), (&A_SYS, 4), (&A_DIR, 0x10), (&A_ARC, 0x20), (&A_NORM, 0x80), (&A_TMP, 0x100), (&A_SPARSE, 0x200), (&A_REP, 0x400), (&A_CMP, 0x800), (&A_OFF, 0x1000), (&A_NCI, 0x2000), (&A_ENC, 0x4000),
        (&A_INT, 0x8000), (&A_NSD, 0x20000), (&A_ROO, 0x40000), (&A_PIN, 0x80000), (&A_UNPIN, 0x100000), (&A_RODA, 0x400000)])?;
    cx.close(); Ok(())
}
fn times<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { for (i, f) in [&T_CR, &T_ACC, &T_WR, &T_CH].into_iter().enumerate() { nttime(cx, f, b, o + i * 8)?; } Ok(()) }
/// Offset/length pair and the message bytes it describes.
fn olb<'a>(cx: &mut Cx<'a>, m: Buf<'a>, o: usize, ow: usize, lw: usize, gap: usize) -> R<Buf<'a>> {
    let (a, l) = (m.le(o, ow)? as usize, m.le(o + ow + gap, lw)? as usize);
    cx.le(&OLB_OFF, m, o, ow)?; cx.le(&OLB_LEN, m, o + ow + gap, lw)?;
    Ok(m.sub(a, l))
}
fn fid<'a>(cx: &mut Cx<'a>, m: Buf<'a>, o: usize, kv: Kv<'a>) -> R {
    guid(cx, &FID, m, o, true)?;
    cx.open(); kv.show(cx, &FID_OPEN); kv.show(cx, &FNAME); cx.close();
    if m.bytes(o, 16)?.iter().any(|c| *c != 0xff) { if let Some(n) = kv.s(&FNAME) { info_add!(cx, ", File: {}", if n.is_empty() { "<share>" } else { n }); } }
    Ok(())
}
fn lease_state<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { cx.le(&L_STATE, b, o, 4)?; cx.open(); cx.flags_le(b, o, 4, &[(&L_R, 1), (&L_H, 2), (&L_W, 4)])?; cx.close(); Ok(()) }
fn lease_flags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { cx.le(&L_FL, b, o, 4)?; cx.open(); cx.flags_le(b, o, 4, &[(&L_BA, 1), (&L_BIP, 2), (&L_PK, 4)])?; cx.close(); Ok(()) }

/// Entry point for one NetBIOS message holding SMB2, a transformed SMB3 message or a compressed one.
pub fn smb2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (mut o, all) = (0, Kv::of(cx));
    cx.info.clear();
    for i in 0..64 {
        let h = b.at(o);
        if i > 0 { info_add!(cx, "; "); }
        let sig = h.be32(0)?;
        if sig == 0xfd534d42 {
            let sz = h.le32(36)? as usize;
            let n = cx.layer(&SMB2, h, 52 + sz); let _ = n;
            cx.be(&H_ID, h, 0, 4)?;
            cx.bytes(&T_SIG, h, 4, 16)?; cx.bytes(&T_NONCE, h, 20, 16)?; cx.le(&T_SIZE, h, 36, 4)?; cx.bytes(&T_RSVD, h, 40, 2)?; cx.le(&T_FL, h, 42, 2)?; cx.le(&SESID, h, 44, 8)?;
            info_add!(cx, "Encrypted SMB3");
            let e = h.sub(52, sz); cx.add(&T_DATA, e, 0, e.len(), Value::Y(e.d));
            o += 52 + sz;
            if o + 52 > b.len() { return Ok(()); }
            continue;
        }
        if sig == 0xfc534d42 { cx.layer(&SMB2, h, h.len()); cx.be(&H_ID, h, 0, 4)?; info_add!(cx, "Comp. SMB3"); return Ok(()); }
        if sig != 0xfe534d42 { return if i == 0 { Err(Short) } else { Ok(()) }; }
        let next = h.le32(20)? as usize;
        let m = if next >= 64 { h.sub(0, next) } else { h };
        one(cx, m, all)?;
        if next < 64 { return Ok(()); }
        o += next;
    }
    Ok(())
}
fn one<'a>(cx: &mut Cx<'a>, m: Buf<'a>, all: Kv<'a>) -> R {
    let n = cx.layer(&SMB2, m, m.len());
    let (cmd, fl, id) = (m.le16(12)?, m.le32(16)?, m.le64(24)?);
    let kv = all.part(&MSGID, id);
    let resp = fl & 1 == 1;
    let name = match cmd_name(cmd as u64) { Some(s) => s, None => bump_fmt!(cx, "unknown-0x{cmd:02x}") };
    append!(cx, n, ", {name} {}, MessageId {id}", if resp { "Response" } else { "Request" });
    text!(cx, m, 0, 64, "SMB2 Header"); cx.open();
    cx.be(&H_ID, m, 0, 4)?; cx.le(&H_LEN, m, 4, 2)?; cx.le(&H_CHARGE, m, 6, 2)?;
    let mut st = 0;
    if resp { st = cx.le(&STATUS, m, 8, 4)?; } else { cx.le(&H_CHSEQ, m, 8, 2)?; cx.bytes(&RSVD, m, 10, 2)?; }
    cx.le(&CMD, m, 12, 2)?; cx.le(if resp { &CR_GRANT } else { &CR_REQ }, m, 14, 2)?;
    cx.le(&FLAGS, m, 16, 4)?; cx.open();
    cx.flags_le(m, 16, 4, &[(&F_RESP, 1), (&F_ASYNC, 2), (&F_CHAIN, 4), (&F_SIGN, 8), (&F_PRIO, 0x70), (&F_DFS, 1 << 28), (&F_REPLAY, 1 << 29)])?; cx.close();
    cx.le(&H_NEXT, m, 20, 4)?; cx.le(&MSGID, m, 24, 8)?;
    if fl & 2 != 0 { cx.le(&H_ASYNC, m, 32, 8)?; } else {
        cx.le(&H_RSVD, m, 32, 4)?; let k = cx.le(&TID, m, 36, 4)?; let _ = k;
        cx.open(); for f in [&TREE, &SHTYPE, &TCON_FR] { kv.show(cx, f); } cx.close();
    }
    cx.le(&SESID, m, 40, 8)?;
    cx.open(); for f in [&ACCT, &DOMAIN, &HOST, &AUTH_FR] { kv.show(cx, f); } cx.close();
    cx.bytes(&SIG, m, 48, 16)?;
    if resp { kv.show(cx, &RESP_TO); kv.show(cx, &TIME); }
    else if let Some((p, r)) = reply(cx, &MSGID, id, &RESP_TO) { cx.gen(&RESP_IN, Value::U(p.pkt as u64 + 1)); if let Some(Val::D(d)) = r.get(&TIME) { cx.gen(&TIME, Value::D(*d)); } }
    cx.close();
    info_add!(cx, "{name} {}", if resp { "Response" } else { "Request" });
    let err = resp && st != 0;
    if err { match ntstatus(st) { Some(s) => info_add!(cx, ", Error: {s}"), None => info_add!(cx, ", Error: Unknown (0x{st:08x})") } }
    text!(cx, m, 64, m.len() - 64, "{name} {} (0x{cmd:02x})", if resp { "Response" } else { "Request" }); cx.open();
    let sz = cx.le(&BCODE, m, 64, 2)?; cx.open(); cx.bits_le(&BC_LEN, m, 64, 2, 0xfffe)?; cx.bits_le(&BC_DYN, m, 64, 2, 1)?; cx.close();
    // Failures carry the short error body, except where partial results are defined.
    let ok = !err || sz != 9 || (cmd == 1 && st == 0xc0000016) || (matches!(cmd, 8 | 11 | 16) && st == 0x80000005);
    let after = if ok { body(cx, m, cmd, resp, kv)? } else { error(cx, m)?; if cmd == 14 { find_info(cx, kv); } None };
    cx.close();
    match after { Some(Next::Auth(b)) => super::winauth::blob(cx, b), Some(Next::Pipe(b)) => if super::dcerpc::whole(b.d) { cx.call(super::dcerpc::dcerpc, b); } , None => {} }
    Ok(())
}
enum Next<'a> { Auth(Buf<'a>), Pipe(Buf<'a>) }
fn error<'a>(cx: &mut Cx<'a>, m: Buf<'a>) -> R {
    cx.le(&E_CNT, m, 66, 1)?; cx.le(&E_RSVD, m, 67, 1)?; let n = cx.le(&E_BC, m, 68, 4)? as usize;
    let l = n.max(1).min(m.len().saturating_sub(72)); if l > 0 { cx.bytes(&E_DATA, m, 72, l)?; }
    Ok(())
}
fn find_info(cx: &mut Cx, kv: Kv) { if let Some(l) = kv.u(&X_INFO).filter(|_| kv.s(&X_PAT).is_some()) { match FI_LVL.lookup(l) { Some(s) => info_add!(cx, ", {s}"), None => info_add!(cx, ", (Level:0x{l:02x})") } info_add!(cx, ", Pattern: {}", kv.s(&X_PAT).unwrap_or("")); } }
fn level(cx: &mut Cx, class: u64, lvl: u64) {
    match CLASSES.iter().find(|c| c.0 == class) { Some(c) => info_add!(cx, " {}/", c.1), None => info_add!(cx, " (Class:0x{class:02x})/") }
    match match class { 1 => file_info(lvl), 2 => fs_info(lvl), 3 => Q_SEC.lookup(lvl), _ => None } { Some(s) => info_add!(cx, "{s}"), None => info_add!(cx, "(Level:0x{lvl:02x})") }
}
fn level_node<'a>(cx: &mut Cx<'a>, m: Buf<'a>) -> R<(u64, u64)> {
    let c = cx.le(&Q_CLASS, m, 66, 1)?;
    Ok((c, cx.le(match c { 1 => &Q_FILE, 2 => &Q_FS, 3 => &Q_SEC, _ => &Q_OTHER }, m, 67, 1)?))
}
fn caps<'a>(cx: &mut Cx<'a>, m: Buf<'a>, o: usize) -> R {
    cx.le(&CAPS, m, o, 4)?; cx.open();
    cx.flags_le(m, o, 4, &[(&C_DFS, 1), (&C_LEASE, 2), (&C_MTU, 4), (&C_MC, 8), (&C_PH, 16), (&C_DL, 32), (&C_ENC, 64), (&C_NOT, 128)])?; cx.close(); Ok(())
}
fn sec_mode<'a>(cx: &mut Cx<'a>, m: Buf<'a>, o: usize) -> R { cx.le(&SECMODE, m, o, 1)?; cx.open(); cx.flags(m, o, 1, &[(&SM_EN, 1), (&SM_REQ, 2)])?; cx.close(); Ok(()) }
fn neg_contexts<'a>(cx: &mut Cx<'a>, m: Buf<'a>, mut o: usize, n: u64) -> R {
    for _ in 0..n.min(64) {
        let (t, l) = (m.le16(o)?, m.le16(o + 2)? as usize);
        text!(cx, m, o, 8 + l, "Negotiate Context: {} ", NC_TYPE.lookup(t as u64).unwrap_or("Unknown Type")); cx.open();
        cx.le(&NC_TYPE, m, o, 2)?; cx.le(&NC_LEN, m, o + 2, 2)?; cx.bytes(&RSVD, m, o + 4, 4)?;
        let d = m.sub(o + 8, l);
        let list = |cx: &mut Cx<'a>, f: &'static Field, o: usize, n: u64| -> R { for i in 0..n as usize { cx.le(f, d, o + i * 2, 2)?; } Ok(()) };
        match t {
            1 => { let n = cx.le(&NC_HC, d, 0, 2)?; let s = cx.le(&NC_SL, d, 2, 2)? as usize; list(cx, &NC_HA, 4, n)?; if s > 0 { cx.bytes(&NC_SALT, d, 4 + n as usize * 2, s)?; } }
            2 => { let n = cx.le(&NC_CC, d, 0, 2)?; list(cx, &NC_CID, 2, n)?; }
            3 => { let n = cx.le(&NC_CAC, d, 0, 2)?; cx.bytes(&RSVD, d, 2, 2)?; cx.le(&NC_CAF, d, 4, 4)?; list(cx, &NC_CAI, 8, n)?; }
            5 => { cx.utf16(&NC_NET, d, 0, d.len())?; }
            8 => { let n = cx.le(&NC_SC, d, 0, 2)?; list(cx, &NC_SID, 2, n)?; }
            _ => {}
        }
        cx.close();
        o += (8 + l).next_multiple_of(8);
    }
    Ok(())
}
fn create_contexts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, resp: bool) -> R {
    cx.add(&EXTRA, b, 0, b.len(), Value::None);
    let mut o = 0;
    cx.open();
    while o + 16 <= b.len() {
        let next = b.le32(o)? as usize;
        let e = if next >= 16 { b.sub(o, next) } else { b.at(o) };
        let (no, nl, dof, dl) = (e.le16(4)? as usize, e.le16(6)? as usize, e.le16(10)? as usize, e.le32(12)? as usize);
        let tag = if e.bytes(no, nl)?.iter().all(|c| c.is_ascii_graphic()) { cx.str(&CC_TAG, e, no, nl)? } else { "" };
        cx.open();
        cx.le(&CC_NEXT, e, 0, 4)?; cx.le(&OLB_OFF, e, 4, 2)?; cx.le(&OLB_LEN, e, 6, 2)?; cx.le(&OLB_OFF, e, 10, 2)?; cx.le(&OLB_LEN, e, 12, 4)?;
        let d = e.sub(dof, dl);
        cx.add(&CC_DATA, d, 0, d.len(), Value::None); cx.open();
        match (tag, resp) {
            ("AlSi", _) if d.len() == 8 => { cx.le(&ALLOC, d, 0, 8)?; }
            ("TWrp", false) if d.len() == 8 => nttime(cx, &TWRP, d, 0)?,
            ("MxAc", true) if d.len() == 8 => { cx.le(&MXAC, d, 0, 4)?; access_mask(cx, d, 4)?; }
            ("DHnC", false) if d.len() >= 16 => { guid(cx, &FID, d, 0, true)?; }
            ("DH2Q", false) if d.len() >= 32 => { cx.le(&DH_TMO, d, 0, 4)?; cx.le(&DH_FL, d, 4, 4)?; cx.bytes(&RSVD, d, 8, 8)?; guid(cx, &DH_GUID, d, 16, true)?; }
            ("DH2Q", true) if d.len() >= 8 => { cx.le(&DH_TMO, d, 0, 4)?; cx.le(&DH_FL, d, 4, 4)?; }
            ("DH2C", false) if d.len() >= 36 => { guid(cx, &FID, d, 0, true)?; guid(cx, &DH_GUID, d, 16, true)?; cx.le(&DH_FL, d, 32, 4)?; }
            ("RqLs", _) if d.len() == 32 || d.len() == 52 => {
                guid(cx, &L_KEY, d, 0, true)?; lease_state(cx, d, 16)?; lease_flags(cx, d, 20)?; cx.le(&L_DUR, d, 24, 8)?;
                if d.len() == 52 { guid(cx, &L_PKEY, d, 32, true)?; cx.le(&L_EPOCH, d, 48, 2)?; }
            }
            _ => {}
        }
        cx.close(); cx.close();
        if next < 16 { break; }
        o += next;
    }
    cx.close();
    Ok(())
}
fn is_pipe(kv: Kv) -> bool { kv.u(&SHTYPE).is_none_or(|t| t == 2) }
fn body<'a>(cx: &mut Cx<'a>, m: Buf<'a>, cmd: u16, resp: bool, kv: Kv<'a>) -> R<Option<Next<'a>>> {
    let h = 64;
    match (cmd, resp) {
        (0, false) => {
            let n = cx.le(&DIALECTS, m, h + 2, 2)? as usize; sec_mode(cx, m, h + 4)?; cx.bytes(&RSVD, m, h + 5, 1)?; cx.bytes(&RSVD, m, h + 6, 2)?; caps(cx, m, h + 8)?; guid(cx, &CGUID, m, h + 12, true)?;
            let v311 = (0..n).any(|i| m.le16(h + 36 + i * 2) == Ok(0x311));
            let (mut co, mut cn) = (0, 0);
            if v311 { co = cx.le(&NC_OFF, m, h + 28, 4)? as usize; cn = cx.le(&NC_CNT, m, h + 32, 2)?; cx.bytes(&RSVD, m, h + 34, 2)?; } else { nttime(cx, &BOOTTIME, m, h + 28)?; }
            for i in 0..n { cx.le(&DIALECT, m, h + 36 + i * 2, 2)?; }
            if v311 { neg_contexts(cx, m, co, cn)?; }
        }
        (0, true) => {
            sec_mode(cx, m, h + 2)?; cx.bytes(&RSVD, m, h + 3, 1)?; let d = cx.le(&DIALECT, m, h + 4, 2)?;
            let v311 = d == 0x311;
            let cn = if v311 { cx.le(&NC_CNT, m, h + 6, 2)? } else { cx.bytes(&RSVD, m, h + 6, 2)?; 0 };
            guid(cx, &SGUID, m, h + 8, true)?; caps(cx, m, h + 24)?;
            cx.le(&MAX_TX, m, h + 28, 4)?; cx.le(&MAX_RD, m, h + 32, 4)?; cx.le(&MAX_WR, m, h + 36, 4)?; nttime(cx, &CURTIME, m, h + 40)?; nttime(cx, &BOOTTIME, m, h + 48)?;
            let s = olb(cx, m, h + 56, 2, 2, 0)?; cx.add(&SECBLOB, s, 0, s.len(), Value::Y(s.d));
            if v311 { let co = cx.le(&NC_OFF, m, h + 60, 4)? as usize; neg_contexts(cx, m, co, cn)?; }
            return Ok(Some(Next::Auth(s)));
        }
        (1, false) => {
            cx.le(&SSF, m, h + 2, 1)?; cx.open(); cx.bits(&SSF_BIND, m, h + 2, 1, 1)?; cx.close(); sec_mode(cx, m, h + 3)?; caps(cx, m, h + 4)?; cx.le(&CHANNEL, m, h + 8, 4)?;
            let s = olb(cx, m, h + 12, 2, 2, 0)?; cx.le(&PREVSES, m, h + 16, 8)?; cx.add(&SECBLOB, s, 0, s.len(), Value::Y(s.d));
            return Ok(Some(Next::Auth(s)));
        }
        (1, true) => {
            cx.le(&SF, m, h + 2, 2)?; cx.open(); cx.flags_le(m, h + 2, 2, &[(&SF_GUEST, 1), (&SF_NULL, 2), (&SF_ENC, 4)])?; cx.close();
            let s = olb(cx, m, h + 4, 2, 2, 0)?; cx.add(&SECBLOB, s, 0, s.len(), Value::Y(s.d));
            return Ok(Some(Next::Auth(s)));
        }
        (2 | 13 | 12, _) => { cx.bytes(&RSVD, m, h + 2, 2)?; }
        (4, _) => { cx.bytes(&RSVD, m, h + 2, 2)?; }
        (3, false) => {
            cx.le(&TCF, m, h + 2, 2)?; cx.open(); cx.flags_le(m, h + 2, 2, &[(&TCF_CR, 1), (&TCF_RO, 2), (&TCF_EXT, 4), (&TCF_RSVD, 0xfff8)])?; cx.close();
            let s = olb(cx, m, h + 4, 2, 2, 0)?; let t = cx.utf16(&TREE, s, 0, s.len())?; info_add!(cx, ", Tree: '{t}'");
        }
        (3, true) => {
            cx.le(&SHTYPE, m, h + 2, 1)?; cx.bytes(&RSVD, m, h + 3, 1)?;
            cx.le(&SHF, m, h + 4, 4)?; cx.open();
            cx.flags_le(m, h + 4, 4, &[(&SHF_DFS, 1), (&SHF_DFSR, 2), (&SHF_REO, 0x100), (&SHF_FSD, 0x200), (&SHF_ANC, 0x400), (&SHF_ABE, 0x800), (&SHF_L2, 0x1000), (&SHF_H1, 0x2000), (&SHF_H2, 0x4000), (&SHF_ENC, 0x8000), (&SHF_IR, 0x40000), (&SHF_CMP, 0x100000), (&SHF_ISO, 0x200000), (&SHF_CACHE, 0x30)])?;
            cx.close();
            cx.le(&SHC, m, h + 8, 4)?; cx.open(); cx.flags_le(m, h + 8, 4, &[(&SHC_DFS, 8), (&SHC_CA, 0x10), (&SHC_SO, 0x20), (&SHC_CL, 0x40), (&SHC_AS, 0x80), (&SHC_RO, 0x100)])?; cx.close();
            access_mask(cx, m, h + 12)?;
        }
        (5, false) => {
            cx.bytes(&RSVD, m, h + 2, 1)?; cx.le(&OPLOCK, m, h + 3, 1)?; cx.le(&IMPERS, m, h + 4, 4)?; cx.le(&CRFLAGS, m, h + 8, 8)?; cx.bytes(&RSVD, m, h + 16, 8)?;
            access_mask(cx, m, h + 24)?; file_attr(cx, m, h + 28)?; share_access(cx, m, h + 32)?; cx.le(&DISP, m, h + 36, 4)?;
            let opt = create_options(cx, m, h + 40)?;
            let s = olb(cx, m, h + 44, 2, 2, 0)?; let f = cx.utf16(&FNAME, s, 0, s.len())?;
            if opt & 0x1000 != 0 { info_add!(cx, ", (delete on close)"); }
            info_add!(cx, ", File: {}", if s.is_empty() { "<share>" } else { f });
            let c = olb(cx, m, h + 48, 4, 4, 0)?; create_contexts(cx, c, false)?;
        }
        (5, true) => {
            cx.le(&OPLOCK, m, h + 2, 1)?; cx.le(&CRFL, m, h + 3, 1)?; cx.open(); cx.bits(&CRFL_RP, m, h + 3, 1, 1)?; cx.close(); cx.le(&CACT, m, h + 4, 4)?;
            times(cx, m, h + 8)?; cx.le(&ALLOC, m, h + 40, 8)?; cx.le(&EOF, m, h + 48, 8)?; file_attr(cx, m, h + 56)?; cx.bytes(&RSVD, m, h + 60, 4)?;
            fid(cx, m, h + 64, kv)?;
            let c = olb(cx, m, h + 80, 4, 4, 0)?; create_contexts(cx, c, true)?;
        }
        (6, _) => {
            cx.le(&CLOSEF, m, h + 2, 2)?; cx.open(); cx.bits_le(&CLOSE_PQ, m, h + 2, 2, 1)?; cx.close(); cx.bytes(&RSVD, m, h + 4, 4)?;
            if !resp { fid(cx, m, h + 8, kv)?; } else { times(cx, m, h + 8)?; cx.le(&ALLOC, m, h + 40, 8)?; cx.le(&EOF, m, h + 48, 8)?; file_attr(cx, m, h + 56)?; }
        }
        (7, false) => { cx.bytes(&RSVD, m, h + 2, 2)?; cx.bytes(&RSVD, m, h + 4, 4)?; fid(cx, m, h + 8, kv)?; }
        (8, false) => {
            cx.le(&R_PAD, m, h + 2, 1)?; cx.le(&R_FL, m, h + 3, 1)?; cx.open(); cx.flags(m, h + 3, 1, &[(&R_UNB, 1), (&R_CMP, 2)])?; cx.close();
            let l = cx.le(&R_LEN, m, h + 4, 4)?; let o = cx.le(&OFFSET, m, h + 8, 8)?;
            info_add!(cx, " Len:{l} Off:{o}");
            fid(cx, m, h + 16, kv)?; cx.le(&MINCNT, m, h + 32, 4)?; cx.le(&CHANNEL, m, h + 36, 4)?; cx.le(&REMAIN, m, h + 40, 4)?;
            let c = olb(cx, m, h + 44, 2, 2, 0)?; cx.add(&CHBLOB, c, 0, c.len(), Value::None);
        }
        (8, true) => {
            let l = m.le32(h + 4)? as usize; let d = m.sub(m.u8(h + 2)? as usize, l);
            cx.le(&W_DOFF, m, h + 2, 1)?; cx.bytes(&RSVD, m, h + 3, 1)?; cx.le(&R_LEN, m, h + 4, 4)?; cx.le(&R_REM, m, h + 8, 4)?; cx.bytes(&RSVD, m, h + 12, 4)?;
            cx.add(&R_BLOB, d, 0, d.len(), Value::Y(d.d));
            if is_pipe(kv) { return Ok(Some(Next::Pipe(d))); }
        }
        (9, false) => {
            let d = m.sub(m.le16(h + 2)? as usize, m.le32(h + 4)? as usize);
            cx.le(&W_DOFF, m, h + 2, 2)?; let l = cx.le(&W_LEN, m, h + 4, 4)?; let o = cx.le(&OFFSET, m, h + 8, 8)?;
            info_add!(cx, " Len:{l} Off:{o}");
            fid(cx, m, h + 16, kv)?; cx.le(&CHANNEL, m, h + 32, 4)?; cx.le(&REMAIN, m, h + 36, 4)?;
            let c = olb(cx, m, h + 40, 2, 2, 0)?; cx.le(&W_FL, m, h + 44, 4)?; cx.open(); cx.flags_le(m, h + 44, 4, &[(&W_WT, 1), (&W_UNB, 2)])?; cx.close();
            cx.add(&CHBLOB, c, 0, c.len(), Value::None);
            if is_pipe(kv) { return Ok(Some(Next::Pipe(d))); }
            text!(cx, d, 0, d.len(), "Data ({} bytes)", d.len());
        }
        (9, true) => { cx.bytes(&RSVD, m, h + 2, 2)?; cx.le(&W_CNT, m, h + 4, 4)?; cx.le(&W_REM, m, h + 8, 4)?; cx.le(&CH_OFF, m, h + 12, 2)?; cx.le(&CH_LEN, m, h + 14, 2)?; }
        (10, false) => {
            let n = cx.le(&LK_CNT, m, h + 2, 2)? as usize; cx.bits_le(&LK_SN, m, h + 4, 4, 0xf)?; cx.bits_le(&LK_SI, m, h + 4, 4, 0xfffffff0)?; fid(cx, m, h + 8, kv)?;
            for i in 0..n {
                let o = h + 24 + i * 24; m.le64(o)?;
                cx.add(&LK_INFO, m, o, 24, Value::None); cx.open(); cx.le(&OFFSET, m, o, 8)?; cx.le(&LK_LEN, m, o + 8, 8)?; cx.le(&LK_FL, m, o + 16, 4)?; cx.open(); cx.flags_le(m, o + 16, 4, &[(&LK_SH, 1), (&LK_EX, 2), (&LK_UN, 4), (&LK_FI, 16)])?; cx.close(); cx.bytes(&RSVD, m, o + 20, 4)?; cx.close();
            }
        }
        (7 | 10, true) => { cx.bytes(&RSVD, m, h + 2, 2)?; }
        (11, _) => {
            cx.bytes(&RSVD, m, h + 2, 2)?;
            let f = cx.le(&IO_FN, m, h + 4, 4)?; cx.open(); cx.bits_le(&IO_DEV, m, h + 4, 4, 0xffff0000)?; cx.bits_le(&IO_ACC, m, h + 4, 4, 0xc000)?; cx.bits_le(&IO_FUN, m, h + 4, 4, 0x3ffc)?; cx.bits_le(&IO_MET, m, h + 4, 4, 3)?; cx.close();
            match fsctl(f) { Some(s) => info_add!(cx, " {s}"), None => info_add!(cx, " Unknown (0x{f:08x})") }
            let l = cx.info.len(); fid(cx, m, h + 8, kv)?; cx.info.truncate(l);
            let i = olb(cx, m, h + 24, 4, 4, 0)?;
            let o;
            if resp { o = olb(cx, m, h + 32, 4, 4, 0)?; cx.bytes(&RSVD, m, h + 40, 4)?; cx.bytes(&RSVD, m, h + 44, 4)?; }
            else { cx.le(&IO_MIN, m, h + 32, 4)?; o = olb(cx, m, h + 36, 4, 4, 0)?; cx.le(&IO_MOUT, m, h + 44, 4)?; cx.le(&IO_FL, m, h + 48, 4)?; cx.open(); cx.bits_le(&IO_FS, m, h + 48, 4, 1)?; cx.close(); cx.bytes(&RSVD, m, h + 52, 4)?; }
            for (x, d) in [(&IO_OUT, o), (&IO_IN, i)] {
                let k = cx.add(x, d, 0, d.len(), Value::None); if d.is_empty() { append!(cx, k, ": NO DATA"); continue; }
                cx.open();
                match f { 0x60194 if !resp && std::ptr::eq(x, &IO_IN) => { cx.le(&FS_MRL, d, 0, 2)?; if d.len() > 2 { let n = cx.utf16(&super::smb::FILE, d, 2, d.len() - 2)?; info_add!(cx, ", Path: {n}"); } }
                    0x140204 if d.len() >= 24 => { caps(cx, d, 0)?; guid(cx, if resp { &SGUID } else { &CGUID }, d, 4, true)?; sec_mode(cx, d, 20)?; if resp { cx.le(&DIALECT, d, 22, 2)?; } else { let n = cx.le(&DIALECTS, d, 22, 2)?; for i in 0..n as usize { cx.le(&DIALECT, d, 24 + i * 2, 2)?; } } }
                    _ => {} }
                cx.close();
            }
            if f == 0x11c017 { return Ok(Some(Next::Pipe(if resp { o } else { i }))); }
        }
        (14, false) => {
            let l = cx.le(&FI_LVL, m, h + 2, 1)?; cx.le(&FI_FL, m, h + 3, 1)?; cx.open(); cx.flags(m, h + 3, 1, &[(&FI_RS, 1), (&FI_SE, 2), (&FI_IS, 4), (&FI_RO, 0x10)])?; cx.close(); cx.le(&FI_IDX, m, h + 4, 4)?;
            fid(cx, m, h + 8, kv)?;
            let s = olb(cx, m, h + 24, 2, 2, 0)?; cx.le(&OUTLEN, m, h + 28, 4)?; let p = cx.utf16(&FI_PAT, s, 0, s.len())?;
            match FI_LVL.lookup(l) { Some(s) => info_add!(cx, ", {s}"), None => info_add!(cx, ", (Level:0x{l:02x})") } info_add!(cx, ", Pattern: {p}");
        }
        (14, true) => {
            let d = olb(cx, m, h + 2, 2, 4, 0)?; cx.add(&FI_BLOB, d, 0, d.len(), Value::Y(d.d));
            find_info(cx, kv);
            let n = find_entries(cx, d, kv.u(&X_INFO).unwrap_or(0))?;
            info_add!(cx, ", {n} matches"); cx.gen(&FI_N, Value::U(n));
        }
        (15, false) => { cx.le(&N_FL, m, h + 2, 2)?; cx.open(); cx.bits_le(&N_TREE, m, h + 2, 2, 1)?; cx.close(); cx.le(&OUTLEN, m, h + 4, 4)?; let l = cx.info.len(); fid(cx, m, h + 8, kv)?; cx.info.truncate(l); cx.bytes(&RSVD, m, h + 28, 4)?; }
        (15, true) => { olb(cx, m, h + 2, 2, 4, 0)?; }
        (16, false) => {
            let (c, l) = level_node(cx, m)?; level(cx, c, l);
            cx.le(&Q_MAX, m, h + 4, 4)?; cx.le(&Q_IOFF, m, h + 8, 2)?; cx.bytes(&RSVD, m, h + 10, 2)?; cx.le(&Q_ISZ, m, h + 12, 4)?;
            cx.le(if c == 3 { &Q_ADDS } else { &Q_ADD }, m, h + 16, 4)?; cx.le(&Q_FL, m, h + 20, 4)?; fid(cx, m, h + 24, kv)?;
        }
        (16, true) => {
            let (c, l) = (kv.u(&X_CLASS).unwrap_or(0), kv.u(&X_INFO).unwrap_or(0));
            if c != 0 { cx.gen(&Q_CLASS, Value::U(c)); cx.gen(match c { 1 => &Q_FILE, 2 => &Q_FS, 3 => &Q_SEC, _ => &Q_OTHER }, Value::U(l)); }
            let d = olb(cx, m, h + 2, 2, 4, 0)?; if c == 1 { file_info_body(cx, d, l)?; }
        }
        (17, false) => {
            let (c, l) = level_node(cx, m)?; level(cx, c, l);
            let d = m.sub(m.le16(h + 8)? as usize, m.le32(h + 4)? as usize);
            cx.le(&S_SIZE, m, h + 4, 4)?; cx.le(&S_OFF, m, h + 8, 2)?; cx.le(&S_RSVD, m, h + 10, 2)?; cx.le(if c == 3 { &Q_ADDS } else { &Q_ADD }, m, h + 12, 4)?;
            // The Info column of tshark leaves the file out here.
            guid(cx, &FID, m, h + 16, true)?; cx.open(); kv.show(cx, &FID_OPEN); kv.show(cx, &FNAME); cx.close();
            if c == 1 { file_info_body(cx, d, l)?; }
        }
        (18, _) => {
            let lease = matches!(m.le16(h)?, 36 | 44);
            let kind = match (resp, cx.dir) { (false, _) => "Acknowledgment", (true, _) if m.le64(24)? == u64::MAX => "Notification", _ => "Response" };
            if cx.wants_info() { let l = cx.info.rfind("; ").map_or(0, |i| i + 2); cx.info.truncate(l); }
            info_add!(cx, "{} Break {kind}", if lease { "Lease" } else { "Oplock" });
            if !lease { cx.le(&OPLOCK, m, h + 2, 1)?; cx.bytes(&RSVD, m, h + 3, 1)?; cx.bytes(&RSVD, m, h + 4, 4)?; guid(cx, &FID, m, h + 8, true)?; }
            else if m.le16(h)? == 44 { cx.le(&L_EPOCH, m, h + 2, 2)?; lease_flags(cx, m, h + 4)?; guid(cx, &L_KEY, m, h + 8, true)?; lease_state(cx, m, h + 24)?; lease_state(cx, m, h + 28)?; }
            else { cx.bytes(&RSVD, m, h + 2, 2)?; lease_flags(cx, m, h + 4)?; guid(cx, &L_KEY, m, h + 8, true)?; lease_state(cx, m, h + 24)?; cx.le(&L_DUR, m, h + 28, 8)?; }
        }
        _ => {}
    }
    Ok(None)
}
fn file_info_body<'a>(cx: &mut Cx<'a>, d: Buf<'a>, l: u64) -> R {
    if d.is_empty() { return Ok(()); }
    text!(cx, d, 0, d.len(), "{}", file_info(l).unwrap_or("Unknown")); cx.open();
    match l {
        4 | 18 => {
            times(cx, d, 0)?; file_attr(cx, d, 32)?; if d.len() >= 40 { cx.bytes(&RSVD, d, 36, 4)?; }
            if l == 18 { cx.le(&ALLOC, d, 40, 8)?; cx.le(&EOF, d, 48, 8)?; cx.le(&NLINKS, d, 56, 4)?; cx.le(&DELPEND, d, 60, 1)?; cx.le(&ISDIR, d, 61, 1)?; cx.le(&FILEID, d, 64, 8)?; cx.le(&EASIZE, d, 72, 4)?; access_mask(cx, d, 76)?; let n = cx.le(&FNLEN, d, 96, 4)? as usize; cx.utf16(&FNAME, d, 100, n)?; }
        }
        5 => { cx.le(&ALLOC, d, 0, 8)?; cx.le(&EOF, d, 8, 8)?; cx.le(&NLINKS, d, 16, 4)?; cx.le(&DELPEND, d, 20, 1)?; cx.le(&ISDIR, d, 21, 1)?; }
        6 => { cx.le(&FILEID, d, 0, 8)?; } 7 => { cx.le(&EASIZE, d, 0, 4)?; } 8 => access_mask(cx, d, 0)?,
        10 | 11 => {
            cx.bits(&REPLACE, d, 0, 1, 0xff)?; cx.bytes(&RSVD_RND, d, 1, 7)?; cx.bytes(&ROOTDIR, d, 8, 8)?; let n = cx.le(&FNLEN, d, 16, 4)? as usize;
            let s = cx.utf16(&FNAME, d, 20, n)?; info_add!(cx, " {}:{s}", if l == 10 { "NewName" } else { "NewLink" });
        }
        13 => { cx.bits(&DELCLOSE, d, 0, 1, 1)?; } 19 => { cx.le(&ALLOC, d, 0, 8)?; } 20 => { cx.le(&EOF, d, 0, 8)?; }
        21 | 48 => { let n = cx.le(&FNLEN, d, 0, 4)? as usize; cx.utf16(&FNAME, d, 4, n)?; }
        34 => { times(cx, d, 0)?; cx.le(&ALLOC, d, 32, 8)?; cx.le(&EOF, d, 40, 8)?; file_attr(cx, d, 48)?; cx.bytes(&RSVD, d, 52, 4)?; }
        _ => {}
    }
    cx.close();
    Ok(())
}
fn find_entries<'a>(cx: &mut Cx<'a>, d: Buf<'a>, lvl: u64) -> R<u64> {
    let (mut o, mut n) = (0, 0);
    if FI_LVL.lookup(lvl).is_none() { return Ok(0); }
    while o + 12 <= d.len() {
        let next = d.le32(o)? as usize;
        n += 1;
        let e = d.at(o);
        // Offset of the name-length field and of the name, per level.
        let (lo, no) = match lvl { 1 => (60, 64), 2 => (60, 68), 3 => (60, 94), 37 => (60, 104), 38 => (60, 80), 12 => (8, 12), _ => (0, 0) };
        if lo > 0 {
            let nl = e.le32(lo)? as usize;
            let k = match lvl { 1 => cx.add(&FD1, e, 0, no + nl, Value::None), 2 => cx.add(&FD2, e, 0, no + nl, Value::None), 3 => cx.add(&FD3, e, 0, no + nl, Value::None), 37 => cx.add(&FD4, e, 0, no + nl, Value::None), _ => text!(cx, e, 0, no + nl, "Entry") };
            if cx.full() { let s = utf16s(e.bytes(no, nl)?); append!(cx, k, ": {s}"); }
            cx.open(); cx.le(&NEXT, e, 0, 4)?; cx.le(&FI_IDX, e, 4, 4)?;
            if lvl != 12 { times(cx, e, 8)?; cx.le(&EOF, e, 40, 8)?; cx.le(&ALLOC, e, 48, 8)?; file_attr(cx, e, 56)?; }
            cx.le(&FNLEN, e, lo, 4)?;
            if matches!(lvl, 2 | 3 | 37 | 38) { cx.le(&EASIZE, e, 64, 4)?; }
            if matches!(lvl, 3 | 37) { let s = cx.le(&SNLEN, e, 68, 1)? as usize; if s > 0 { cx.utf16(&SNAME, e, 70, s.min(24))?; } }
            match lvl { 37 => { cx.le(&FILEID, e, 96, 8)?; } 38 => { cx.le(&FILEID, e, 72, 8)?; } _ => {} }
            cx.utf16(&FNAME, e, no, nl)?;
            cx.close();
        }
        if next == 0 { break; }
        o = o.checked_add(next).ok_or(Short)?;
    }
    Ok(n)
}
