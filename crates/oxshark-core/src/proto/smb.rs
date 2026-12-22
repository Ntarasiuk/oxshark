//! NetBIOS session/datagram services (RFC 1001/1002), SMB1 (MS-CIFS), mailslots and the browser protocol (MS-BRWS).
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use hashbrown::HashMap;

fields! {
    NBSS = proto("nbss", "NetBIOS Session Service", "NBSS");
    NB_TYPE = hex("nbss.type", "Message Type", 2).vals(&[(0, "Session message"), (0x81, "Session request"), (0x82, "Positive session response"), (0x83, "Negative session response"), (0x84, "Retarget session response"), (0x85, "Session keep-alive")]);
    NB_LEN = uint("nbss.length", "Length");
    NB_CALLED = string("nbss.called_name", "Called name");
    NB_CALLING = string("nbss.calling_name", "Calling name");
    NB_ERR = hex("nbss.error_code", "Error code", 2).vals(&[(0x80, "Not listening on called name"), (0x81, "Not listening for calling name"), (0x82, "Called name not present"), (0x83, "Called name present, but insufficient resources"), (0x8f, "Unspecified error")]);
    DGM = proto("nbdgm", "NetBIOS Datagram Service", "NBDS");
    D_TYPE = uint("nbdgm.type", "Message Type").vals(&[(16, "Direct_unique datagram"), (17, "Direct_group datagram"), (18, "Broadcast datagram"), (19, "Datagram error"), (20, "Datagram query request"), (21, "Datagram positive query response"), (22, "Datagram negative query response")]);
    D_FLAGS = hex("nbdgm.flags", "Flags", 2);
    D_NEXT = boolean("nbdgm.next", "More fragments follow").flag("Yes", "No");
    D_FIRST = boolean("nbdgm.first", "This is first fragment").flag("Yes", "No");
    D_NODE = uint("nbdgm.node_type", "Node Type").vals(&[(0, "B node"), (1, "P node"), (2, "M node"), (3, "NBDD")]);
    D_ID = hex("nbdgm.dgram_id", "Datagram ID", 4);
    D_SIP = ipv4("nbdgm.src.ip", "Source IP");
    D_SPORT = uint("nbdgm.src.port", "Source Port");
    D_LEN = uint("nbdgm.dgram_len", "Datagram length").units("bytes");
    D_OFF = uint("nbdgm.pkt_offset", "Packet offset").units("bytes");
    D_SNAME = string("nbdgm.source_name", "Source name");
    D_DNAME = string("nbdgm.destination_name", "Destination name");
    D_ERR = hex("nbdgm.error_code", "Error code", 2).vals(&[(0x82, "Destination name not present"), (0x83, "Invalid source name format"), (0x84, "Invalid destination name format")]);
    SMB = proto("smb", "SMB (Server Message Block Protocol)", "SMB");
    S_COMP = hex("smb.server_component", "Server Component", 8);
    S_CMD = hex("smb.cmd", "SMB Command", 2).vals_fn(cmd_name);
    S_STATUS = hex("smb.nt_status", "NT Status", 8).vals_fn(ntstatus);
    S_ECLASS = hex("smb.error_class", "Error Class", 2).vals(&[(0, "Success"), (1, "DOS Error"), (2, "Server Error"), (3, "Hardware Error"), (0xff, "Command Error")]);
    S_ECODE = hex("smb.error_code", "Error Code", 4);
    S_RSVD = bytes("smb.reserved", "Reserved");
    S_FLAGS = hex("smb.flags", "Flags", 2);
    F_RESP = boolean("smb.flags.response", "Request/Response").flag("Message is a response to the client/redirector", "Message is a request to the server");
    F_NOTIFY = boolean("smb.flags.notify", "Notify").flag("Notify client on any change", "Notify client only on open");
    F_OPLOCK = boolean("smb.flags.oplock", "Oplocks").flag("OpLock requested/granted", "OpLock not requested/granted");
    F_CANON = boolean("smb.flags.canon", "Canonicalized Pathnames").flag("Pathnames are canonicalized", "Pathnames are not canonicalized");
    F_CASE = boolean("smb.flags.caseless", "Case Sensitivity").flag("Path names are caseless", "Path names are case sensitive");
    F_RECV = boolean("smb.flags.receive_buffer", "Receive Buffer Posted").flag("Receive buffer has been posted", "Receive buffer has not been posted");
    F_LOCK = boolean("smb.flags.lock", "Lock and Read").flag("Lock&Read, Write&Unlock are supported", "Lock&Read, Write&Unlock are not supported");
    S_FLAGS2 = hex("smb.flags2", "Flags2", 4);
    G_STR = boolean("smb.flags2.string", "Unicode Strings").flag("Strings are Unicode", "Strings are ASCII");
    G_ERR = boolean("smb.flags2.nt_error", "Error Code Type").flag("Error codes are NT error codes", "Error codes are DOS error codes");
    G_ROE = boolean("smb.flags2.roe", "Execute-only Reads").flag("Permit reads if execute-only", "Don't permit reads if execute-only");
    G_DFS = boolean("smb.flags2.dfs", "Dfs").flag("Resolve pathnames with Dfs", "Don't resolve pathnames with Dfs");
    G_ESN = boolean("smb.flags2.esn", "Extended Security Negotiation").flag("Extended security negotiation is supported", "Extended security negotiation is not supported");
    G_REP = boolean("smb.flags2.reparse_path", "Reparse Path").flag("The request uses a @GMT reparse path", "The request does not use a @GMT reparse path");
    G_LNU = boolean("smb.flags2.long_names_used", "Long Names Used").flag("Path names in request are long file names", "Path names in request are not long file names");
    G_SSR = boolean("smb.flags2.sec_sig_required", "Security Signatures Required").flag("Security signatures are required", "Security signatures are not required");
    G_CMP = boolean("smb.flags2.compressed", "Compressed").flag("Compression is requested", "Compression is not requested");
    G_SS = boolean("smb.flags2.sec_sig", "Security Signatures").flag("Security signatures are supported", "Security signatures are not supported");
    G_EA = boolean("smb.flags2.ea", "Extended Attributes").flag("Extended attributes are supported", "Extended attributes are not supported");
    G_LNA = boolean("smb.flags2.long_names_allowed", "Long Names Allowed").flag("Long file names are allowed in the response", "Long file names are not allowed in the response");
    S_PIDH = uint("smb.pid.high", "Process ID High");
    S_SIG = bytes("smb.signature", "Signature");
    S_TID = uint("smb.tid", "Tree ID");
    S_PATH = string("smb.path", "Path");
    S_PID = uint("smb.pid", "Process ID");
    S_UID = uint("smb.uid", "User ID");
    S_MID = uint("smb.mid", "Multiplex ID");
    S_WCT = uint("smb.wct", "Word Count (WCT)");
    S_BCC = uint("smb.bcc", "Byte Count (BCC)");
    RESP_IN = framenum("smb.response_in", "Response in");
    RESP_TO = framenum("smb.response_to", "Response to");
    TIME = duration("smb.time", "Time from request");
    ANDXOFF = uint("smb.andxoffset", "AndXOffset").disp(Disp::DecHex(4));
    BUFFMT = uint("smb.buffer_format", "Buffer Format").vals(&[(1, "Data Block"), (2, "Dialect"), (3, "Pathname"), (4, "ASCII"), (5, "Variable Block")]);
    DIALECT = string("smb.dialect", "Dialect");
    DIALECTN = string("smb.dialect.name", "Name");
    DIALECTI = uint("smb.dialect.index", "Selected Index");
    SM = hex("smb.sm", "Security Mode", 2);
    SM_MODE = boolean("smb.sm.mode", "Mode").flag("USER security mode", "SHARE security mode");
    SM_PW = boolean("smb.sm.password", "Password").flag("ENCRYPTED password. Use challenge/response", "PLAINTEXT password");
    SM_SIG = boolean("smb.sm.signatures", "Signatures").flag("Security signatures ENABLED", "Security signatures NOT enabled");
    SM_REQ = boolean("smb.sm.sig_required", "Sig Req").flag("Security signatures REQUIRED", "Security signatures NOT required");
    MAXMPX = uint("smb.max_mpx_count", "Max Mpx Count");
    MAXVCS = uint("smb.max_vcs", "Max VCs");
    MAXBUFS = uint("smb.max_bufsize", "Max Buffer Size");
    MAXRAW = uint("smb.max_raw", "Max Raw Buffer");
    SESSKEY = hex("smb.session_key", "Session Key", 8);
    CAP = hex("smb.server_cap", "Capabilities", 8);
    CAP_RAW = boolean("smb.server_cap.raw_mode", "Raw Mode");
    CAP_MPX = boolean("smb.server_cap.mpx_mode", "MPX Mode");
    CAP_UNI = boolean("smb.server_cap.unicode", "Unicode");
    CAP_LF = boolean("smb.server_cap.large_files", "Large Files");
    CAP_NT = boolean("smb.server_cap.nt_smbs", "NT SMBs");
    CAP_RPC = boolean("smb.server_cap.rpc_remote_apis", "RPC Remote APIs");
    CAP_ST = boolean("smb.server_cap.nt_status", "NT Status Codes");
    CAP_L2 = boolean("smb.server_cap.level_2_oplocks", "Level 2 Oplocks");
    CAP_LR = boolean("smb.server_cap.lock_and_read", "Lock and Read");
    CAP_NF = boolean("smb.server_cap.nt_find", "NT Find");
    CAP_DFS = boolean("smb.server_cap.dfs", "Dfs");
    CAP_PT = boolean("smb.server_cap.infolevel_passthru", "Infolevel Passthru");
    CAP_LRX = boolean("smb.server_cap.large_readx", "Large ReadX");
    CAP_LWX = boolean("smb.server_cap.large_writex", "Large WriteX");
    CAP_LWIO = boolean("smb.server_cap.lwio", "LWIO");
    CAP_UX = boolean("smb.server_cap.unix", "UNIX");
    CAP_CMP = boolean("smb.server_cap.compressed_data", "Compressed Data");
    CAP_DR = boolean("smb.server_cap.dynamic_reauth", "Dynamic Reauth");
    CAP_ES = boolean("smb.server_cap.extended_security", "Extended Security");
    SYSTIME = time("smb.system.time", "System Time");
    TZ = int("smb.server_timezone", "Server Time Zone");
    CHALLEN = uint("smb.challenge_length", "Challenge Length");
    CHAL = bytes("smb.challenge", "Challenge");
    SGUID = string("smb.server_guid", "Server GUID");
    PDOMAIN = string("smb.primary_domain", "Primary Domain");
    SERVER = string("smb.server", "Server");
    MAXBUF = uint("smb.max_buf", "Max Buffer");
    VC = uint("smb.vc", "VC Number");
    APWLEN = uint("smb.ansi_pwlen", "ANSI Password Length");
    UPWLEN = uint("smb.unicode_pwlen", "Unicode Password Length");
    APW = bytes("smb.ansi_password", "ANSI Password");
    UPW = bytes("smb.unicode_password", "Unicode Password");
    ACCOUNT = string("smb.account", "Account");
    NOS = string("smb.native_os", "Native OS");
    NLM = string("smb.native_lanman", "Native LAN Manager");
    NFS = string("smb.native_fs", "Native File System");
    BLOBLEN = uint("smb.security_blob_len", "Security Blob Length");
    BLOB = bytes("smb.security_blob", "Security Blob");
    ACTION = hex("smb.setup.action", "Action", 4);
    ACTION_G = boolean("smb.setup.action.guest", "Guest").flag("Logged in as GUEST", "Not logged in as GUEST");
    CFLAGS = hex("smb.connect.flags", "Flags", 4);
    CF_DTID = boolean("smb.connect.flags.dtid", "Disconnect TID").flag("DISCONNECT TID", "Do NOT disconnect TID");
    CF_ES = boolean("smb.connect.flags.extendedsig", "Extended Signature").flag("Extended Signature", "NOT Extended Signature");
    CF_ER = boolean("smb.connect.flags.extendedresp", "Extended Response").flag("Extended Response", "NOT Extended Response");
    PWLEN = uint("smb.pwlen", "Password Length");
    PASSWORD = bytes("smb.password", "Password");
    SERVICE = string("smb.service", "Service");
    SUPPORT = hex("smb.connect.support", "Optional Support", 4);
    SUP_S = boolean("smb.connect.support.search", "Search Bits").flag("Exclusive search bits supported", "Exclusive search bits not supported");
    SUP_D = boolean("smb.connect.support.dfs", "In Dfs").flag("Share is in Dfs", "Share isn't in Dfs");
    SUP_C = uint("smb.connect.support.cscmask", "CSC Mask");
    SUP_U = boolean("smb.connect.support.uniqfilename", "Unique File Name");
    SUP_X = boolean("smb.connect.support.extendedsig", "Extended Signatures");
    DIRNAME = string("smb.dir_name", "Directory");
    FILE = string("smb.file", "File Name");
    FID = hex("smb.fid", "FID", 4);
    FID_OPEN = framenum("smb.fid.opened_in", "Opened in");
    OFFSET = uint("smb.offset", "Offset");
    OFFHIGH = uint("smb.offset_high", "High Offset");
    COUNT = uint("smb.count", "Count");
    REMAIN = uint("smb.remaining", "Remaining");
    DATALEN = uint("smb.data_len", "Data Length");
    FILEDATA = bytes("smb.file_data", "File Data");
    MAXCLO = uint("smb.maxcount_low", "Max Count Low");
    MINCNT = uint("smb.mincount", "Min Count");
    DCM = uint("smb.dcm", "Data Compaction Mode");
    DLLO = uint("smb.data_len_low", "Data Length Low");
    DLHI = uint("smb.data_len_high", "Data Length High (multiply with 64K)");
    DOFF = uint("smb.data_offset", "Data Offset");
    TIMEOUT = uint("smb.timeout", "Timeout");
    WMODE = hex("smb.write.mode", "Write Mode", 4);
    CNTLO = uint("smb.count_low", "Count Low");
    CNTHI = uint("smb.count_high", "Count High (multiply with 64K)");
    ECHOC = uint("smb.echo.count", "Echo Count");
    ECHOD = bytes("smb.echo.data", "Echo Data");
    ECHOS = uint("smb.echo.seq_num", "Echo Seq Num");
    FNLEN = uint("smb.file_name_len", "File Name Len");
    CRFLAGS = hex("smb.create_flags", "Create Flags", 8);
    RFID = hex("smb.rfid", "Root FID", 8);
    ALLOC64 = uint("smb.alloc_size64", "Allocation Size");
    SHACC = hex("smb.share_access", "Share Access", 8);
    SHACC_R = boolean("smb.share.access.read", "Read").flag("Object can be shared for READ", "Object can NOT be shared for read");
    SHACC_W = boolean("smb.share.access.write", "Write").flag("Object can be shared for WRITE", "Object can NOT be shared for write");
    SHACC_D = boolean("smb.share.access.delete", "Delete").flag("Object can be shared for DELETE", "Object can NOT be shared for delete");
    DISP = uint("smb.create.disposition", "Disposition").vals(&DISPOSITION);
    CROPT = hex("smb.create_options", "Create Options", 8);
    O_DIR = boolean("smb.nt.create_options.directory", "Directory").flag("File being created/opened must be a directory", "File being created/opened must not be a directory");
    O_WT = boolean("smb.nt.create_options.write_through", "Write Through").flag("Writes should flush buffered data before completing", "Writes need not flush buffered data before completing");
    O_SEQ = boolean("smb.nt.create_options.sequential_only", "Sequential Only").flag("The file will only be accessed sequentially", "The file might not only be accessed sequentially");
    O_IB = boolean("smb.nt.create_options.intermediate_buffering", "Intermediate Buffering").flag("NO intermediate buffering is allowed", "Intermediate buffering is allowed");
    O_SA = boolean("smb.nt.create_options.sync_io_alert", "Sync I/O Alert");
    O_SNA = boolean("smb.nt.create_options.sync_io_nonalert", "Sync I/O Nonalert");
    O_ND = boolean("smb.nt.create_options.non_directory", "Non-Directory").flag("File being created/opened must not be a directory", "File being created/opened must be a directory");
    O_CTC = boolean("smb.nt.create_options.create_tree_connection", "Create Tree Connection");
    O_CIO = boolean("smb.nt.create_options.complete_if_oplocked", "Complete If Oplocked");
    O_NEA = boolean("smb.nt.create_options.no_ea_knowledge", "No EA Knowledge");
    O_OFR = boolean("smb.nt.create_options.file_open_for_recovery", "Opened for recovery");
    O_RA = boolean("smb.nt.create_options.random_access", "Random Access").flag("The file will be accessed randomly", "The file will not be accessed randomly");
    O_DOC = boolean("smb.nt.create_options.delete_on_close", "Delete On Close").flag("The file should be deleted when it is closed", "The file should not be deleted when it is closed");
    O_ID = boolean("smb.nt.create_options.open_by_fileid", "Open By FileID");
    O_BI = boolean("smb.nt.create_options.backup_intent", "Backup Intent").flag("This is a create with BACKUP INTENT", "This is a normal create");
    O_NC = boolean("smb.nt.create_options.no_compression", "No Compression").flag("Open/Create with NO Compression", "Compression is allowed for Open/Create");
    O_ROF = boolean("smb.nt.create_options.reserve_opfilter", "Reserve Opfilter");
    O_RP = boolean("smb.nt.create_options.open_reparse_point", "Open Reparse Point").flag("Open a REPARSE POINT", "Normal open");
    O_NR = boolean("smb.nt.create_options.open_no_recall", "Open No Recall");
    O_FSQ = boolean("smb.nt.create_options.open_for_free_space_query", "Open For Free Space query");
    IMPERS = uint("smb.impersonation.level", "Impersonation").vals(&[(0, "Anonymous"), (1, "Identification"), (2, "Impersonation"), (3, "Delegation")]);
    SECFL = hex("smb.security.flags", "Security Flags", 2);
    SECFL_C = boolean("smb.security.flags.context_tracking", "Context Tracking").flag("Security tracking mode is DYNAMIC", "Security tracking mode is STATIC");
    SECFL_E = boolean("smb.security.flags.effective_only", "Effective Only");
    OPLOCK = uint("smb.oplock.level", "Oplock level").vals(&[(0, "No oplock granted"), (1, "Exclusive oplock granted"), (2, "Batch oplock granted"), (3, "Level II oplock granted")]);
    CACTION = uint("smb.create.action", "Create action").vals(&CREATE_ACTION);
    T_CR = time("smb.create.time", "Created");
    T_ACC = time("smb.access.time", "Last Access");
    T_WR = time("smb.last_write.time", "Last Write");
    T_CH = time("smb.change.time", "Change");
    EOF = uint("smb.end_of_file", "End Of File");
    FTYPE = uint("smb.file_type", "File Type").vals(&[(0, "Disk file or directory"), (1, "Named pipe in byte mode"), (2, "Named pipe in message mode"), (3, "Spooled printer")]);
    ISDIR = uint("smb.is_directory", "Is Directory").vals(&[(0, "This is NOT a directory"), (1, "This is a DIRECTORY")]);
    FATTR = hex("smb.file_attribute", "File Attributes", 8);
    ACC = hex("smb.access_mask", "Access Mask", 8);
    A_R = boolean("smb.access.read", "Read").flag("READ access", "NO read access");
    A_W = boolean("smb.access.write", "Write").flag("WRITE access", "NO write access");
    A_AP = boolean("smb.access.append", "Append").flag("APPEND access", "NO append access");
    A_RE = boolean("smb.access.read_ea", "Read EA").flag("READ EXTENDED ATTRIBUTES access", "NO read extended attributes access");
    A_WE = boolean("smb.access.write_ea", "Write EA").flag("WRITE EXTENDED ATTRIBUTES access", "NO write extended attributes access");
    A_X = boolean("smb.access.execute", "Execute").flag("EXECUTE access", "NO execute access");
    A_DC = boolean("smb.access.delete_child", "Delete Child").flag("DELETE CHILD access", "NO delete child access");
    A_RA = boolean("smb.access.read_attributes", "Read Attributes").flag("READ ATTRIBUTES access", "NO read attributes access");
    A_WA = boolean("smb.access.write_attributes", "Write Attributes").flag("WRITE ATTRIBUTES access", "NO write attributes access");
    A_D = boolean("smb.access.delete", "Delete").flag("DELETE access", "NO delete access");
    A_RC = boolean("smb.access.read_control", "Read Control").flag("READ ACCESS to owner, group and ACL of the SID", "Read access is NOT granted to owner, group and ACL of the SID");
    A_WD = boolean("smb.access.write_dac", "Write DAC").flag("OWNER may WRITE the DAC", "Owner may NOT write to the DAC");
    A_WO = boolean("smb.access.write_owner", "Write Owner").flag("Can WRITE OWNER (take ownership)", "Can NOT write owner (take ownership)");
    A_SY = boolean("smb.access.synchronize", "Synchronize").flag("Can wait on handle to SYNCHRONIZE on completion of I/O", "Can NOT wait on handle to synchronize on completion of I/O");
    A_SS = boolean("smb.access.system_security", "System Security").flag("SYSTEM SECURITY is set", "System security is NOT set");
    A_MA = boolean("smb.access.maximum_allowed", "Maximum Allowed").flag("MAXIMUM ALLOWED is set", "Maximum allowed is NOT set");
    A_GA = boolean("smb.access.generic_all", "Generic All").flag("GENERIC ALL is set", "Generic all is NOT set");
    A_GX = boolean("smb.access.generic_execute", "Generic Execute").flag("GENERIC EXECUTE is set", "Generic execute is NOT set");
    A_GW = boolean("smb.access.generic_write", "Generic Write").flag("GENERIC WRITE is set", "Generic write is NOT set");
    A_GR = boolean("smb.access.generic_read", "Generic Read").flag("GENERIC READ is set", "Generic read is NOT set");
    TPC = uint("smb.tpc", "Total Parameter Count");
    TDC = uint("smb.tdc", "Total Data Count");
    MPC = uint("smb.mpc", "Max Parameter Count");
    MDC = uint("smb.mdc", "Max Data Count");
    MSC = uint("smb.msc", "Max Setup Count");
    TFL = hex("smb.transaction.flags", "Flags", 4);
    TFL_O = boolean("smb.transaction.flags.owt", "One Way Transaction").flag("One Way Transaction (NO RESPONSE)", "Two way transaction");
    TFL_D = boolean("smb.transaction.flags.dtid", "Disconnect TID").flag("Also DISCONNECT TID", "Do NOT disconnect TID");
    PC = uint("smb.pc", "Parameter Count");
    PO = uint("smb.po", "Parameter Offset");
    PD = uint("smb.pd", "Parameter Displacement");
    DC = uint("smb.dc", "Data Count");
    DD = uint("smb.data_disp", "Data Displacement");
    SC = uint("smb.sc", "Setup Count");
    NTFN = uint("smb.nt.function", "Function").vals(&[(1, "NT CREATE"), (2, "NT IOCTL"), (3, "NT SET SECURITY DESC"), (4, "NT NOTIFY"), (5, "NT RENAME"), (6, "NT QUERY SECURITY DESC"), (7, "NT GET USER QUOTA"), (8, "NT SET USER QUOTA")]);
    T2CMD = hex("smb.trans2.cmd", "Subcommand", 4).vals(&TRANS2);
    TNAME = string("smb.trans_name", "Transaction Name");
    PATTERN = string("smb.search_pattern", "Search Pattern");
    FF2LOI = hex("smb.ff2_loi", "Level of Interest", 4);
    QPILOI = hex("smb.qpi_loi", "Level of Interest", 4);
    QFSLOI = hex("smb.qfsi_loi", "Level of Interest", 4);
    SPILOI = hex("smb.spi_loi", "Level of Interest", 4);
    SCMAX = uint("smb.search_count_max", "Search Count Max");
    SID = hex("smb.search_id", "Search ID", 4);
    SCFOUND = uint("smb.search_count_found", "Search Count Found");
    EOS = uint("smb.end_of_search", "End Of Search");
    LKTYPE = hex("smb.lock.type", "Lock Type", 2);
    LKOP = uint("smb.locking.oplock.level", "Oplock Level");
    LKNU = uint("smb.locking.num_unlocks", "Number of Unlocks");
    LKNL = uint("smb.locking.num_locks", "Number of Locks");
    PIPE = proto("smb_pipe", "SMB Pipe Protocol", "SMB Pipe");
    PIPE_FN = hex("smb_pipe.function", "Function", 4).vals(&[(1, "SetNmPHandState"), (0x11, "RawReadNmPipe"), (0x21, "QNmPHandState"), (0x22, "QNmPipeInfo"), (0x23, "PeekNamedPipe"), (0x26, "TransactNmPipe"), (0x31, "RawWriteNmPipe"), (0x36, "ReadNmPipe"), (0x37, "WriteNmPipe"), (0x53, "WaitNamedPipe"), (0x54, "CallNamedPipe")]);
    MS = proto("mailslot", "SMB MailSlot Protocol", "SMB Mailslot");
    MS_OP = uint("mailslot.opcode", "Opcode").vals(&[(1, "Write Mail Slot")]);
    MS_PRI = uint("mailslot.priority", "Priority");
    MS_CLS = uint("mailslot.class", "Class").vals(&[(1, "Reliable"), (2, "Unreliable & Broadcast")]);
    MS_SZ = uint("mailslot.size", "Size");
    MS_NAME = string("mailslot.name", "Mailslot Name");
    BR = proto("browser", "Microsoft Windows Browser Protocol", "BROWSER");
    B_CMD = hex("browser.command", "Command", 2).vals(&[(1, "Host Announcement"), (2, "Request Announcement"), (8, "Browser Election Request"), (9, "Get Backup List Request"), (10, "Get Backup List Response"), (11, "Become Backup Browser"), (12, "Domain/Workgroup Announcement"), (13, "Master Announcement"), (14, "Reset Browser State Announcement"), (15, "Local Master Announcement")]);
    B_UPD = uint("browser.update_count", "Update Count");
    B_PER = uint("browser.period", "Update Periodicity");
    B_SRV = string("browser.server", "Server Name");
    B_OSMA = uint("browser.os_major", "OS Major Version");
    B_OSMI = uint("browser.os_minor", "OS Minor Version");
    B_TYPE = hex("browser.server_type", "Server Type", 8);
    B0 = boolean("browser.server_type.workstation", "Workstation").flag("This is a Workstation", "This is NOT a Workstation");
    B1 = boolean("browser.server_type.server", "Server").flag("This is a Server", "This is NOT a Server");
    B2 = boolean("browser.server_type.sql", "SQL");
    B3 = boolean("browser.server_type.domain_controller", "Domain Controller");
    B4 = boolean("browser.server_type.backup_controller", "Backup Controller");
    B5 = boolean("browser.server_type.time", "Time Source");
    B6 = boolean("browser.server_type.apple", "Apple");
    B7 = boolean("browser.server_type.novell", "Novell");
    B8 = boolean("browser.server_type.member", "Member");
    B9 = boolean("browser.server_type.print", "Print");
    B10 = boolean("browser.server_type.dialin", "Dialin");
    B11 = boolean("browser.server_type.xenix", "Xenix");
    B12 = boolean("browser.server_type.ntw", "NT Workstation");
    B13 = boolean("browser.server_type.wfw", "WfW");
    B15 = boolean("browser.server_type.nts", "NT Server");
    B16 = boolean("browser.server_type.browser.potential", "Potential Browser");
    B17 = boolean("browser.server_type.browser.backup", "Backup Browser");
    B18 = boolean("browser.server_type.browser.master", "Master Browser");
    B19 = boolean("browser.server_type.browser.domain_master", "Domain Master Browser");
    B20 = boolean("browser.server_type.osf", "OSF");
    B21 = boolean("browser.server_type.vms", "VMS");
    B22 = boolean("browser.server_type.w95", "Windows 95+");
    B23 = boolean("browser.server_type.dfs", "DFS");
    B30 = boolean("browser.server_type.local", "Local");
    B31 = boolean("browser.server_type.domainenum", "Domain Enum");
    B_PMA = uint("browser.proto_major", "Browser Protocol Major Version");
    B_PMI = uint("browser.proto_minor", "Browser Protocol Minor Version");
    B_SIG = hex("browser.sig", "Signature", 4);
    B_COM = string("browser.comment", "Host Comment");
    B_EV = uint("browser.election.version", "Election Version");
    B_EC = hex("browser.election.criteria", "Election Criteria", 8);
    B_ED = hex("browser.election.desire", "Election Desire", 2);
    B_EO = hex("browser.election.os", "Election OS", 2);
    B_UP = uint("browser.uptime", "Uptime");
    B_BC = uint("browser.backup.count", "Backup List Requested Count");
    B_BT = uint("browser.backup.token", "Backup Request Token");
    B_BS = string("browser.backup.server", "Backup Server");
    B_RC = hex("browser.reset_cmd", "ResetBrowserState Command", 2);
}
static X_FID: Field = uint("smb.x.fid", "");
static X_SUB: Field = uint("smb.x.sub", "");
pub static DISPOSITION: [(u64, &str); 6] = [(0, "Supersede (supersede existing file (if it exists))"), (1, "Open (if file exists open it, else fail)"), (2, "Create (if file exists fail, else create it)"), (3, "Open If (if file exists open it, else create it)"), (4, "Overwrite (if file exists overwrite, else fail)"), (5, "Overwrite If (if file exists overwrite, else create it)")];
pub static CREATE_ACTION: [(u64, &str); 4] = [(0, "File existed and was superseded"), (1, "The file existed and was opened"), (2, "The file did not exist but was created"), (3, "The file existed and was truncated")];
static TRANS2: [(u64, &str); 15] = [(0, "OPEN2"), (1, "FIND_FIRST2"), (2, "FIND_NEXT2"), (3, "QUERY_FS_INFO"), (4, "SET_FS_INFO"), (5, "QUERY_PATH_INFO"), (6, "SET_PATH_INFO"), (7, "QUERY_FILE_INFO"), (8, "SET_FILE_INFO"), (9, "FSCTL"), (10, "IOCTL2"), (13, "CREATE_DIRECTORY"), (14, "SESSION_SETUP"), (16, "GET_DFS_REFERRAL"), (17, "REPORT_DFS_INCONSISTENCY")];
fn cmd_name(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "Create Directory", 1 => "Delete Directory", 2 => "Open", 3 => "Create", 4 => "Close", 5 => "Flush", 6 => "Delete", 7 => "Rename", 8 => "Query Information", 9 => "Set Information", 0xa => "Read", 0xb => "Write", 0xc => "Lock Byte Range", 0xd => "Unlock Byte Range",
        0xe => "Create Temp", 0xf => "Create New", 0x10 => "Check Directory", 0x11 => "Process Exit", 0x12 => "Seek", 0x13 => "Lock And Read", 0x14 => "Write And Unlock", 0x1a => "Read Raw", 0x1b => "Read MPX", 0x1c => "Read MPX Secondary", 0x1d => "Write Raw", 0x1e => "Write MPX", 0x1f => "Write MPX Secondary", 0x20 => "Write Complete",
        0x22 => "Set Information2", 0x23 => "Query Information2", 0x24 => "Locking AndX", 0x25 => "Trans", 0x26 => "Trans Secondary", 0x27 => "IOCTL", 0x28 => "IOCTL Secondary", 0x29 => "Copy", 0x2a => "Move", 0x2b => "Echo", 0x2c => "Write And Close", 0x2d => "Open AndX", 0x2e => "Read AndX", 0x2f => "Write AndX", 0x31 => "Close And Tree Disconnect",
        0x32 => "Trans2", 0x33 => "Trans2 Secondary", 0x34 => "Find Close2", 0x35 => "Find Notify Close", 0x70 => "Tree Connect", 0x71 => "Tree Disconnect", 0x72 => "Negotiate Protocol", 0x73 => "Session Setup AndX", 0x74 => "Logoff AndX", 0x75 => "Tree Connect AndX", 0x80 => "Query Information Disk", 0x81 => "Search", 0x82 => "Find", 0x83 => "Find Unique", 0x84 => "Find Close",
        0xa0 => "NT Trans", 0xa1 => "NT Trans Secondary", 0xa2 => "NT Create AndX", 0xa4 => "NT Cancel", 0xa5 => "NT Rename", 0xc0 => "Open Print File", 0xc1 => "Write Print File", 0xc2 => "Close Print File", 0xc3 => "Get Print Queue", 0xd0 => "Send Single Block Message", 0xd1 => "Send Broadcast Message", 0xd2 => "Forward User Name", 0xd3 => "Cancel Forward", 0xd4 => "Get Machine Name",
        0xd5 => "Send Start of Multi-block Message", 0xd6 => "Send End of Multi-block Message", 0xd7 => "Send Text of Multi-block Message", 0xff => "No further commands", _ => return None,
    })
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&NBSS, nbss).on(&[On(Tcp, 139), On(Tcp, 445), HeurTcp]).heur(is_nbss).decoder(|| Box::new(Nbss::default())),
    Dissector::new(&DGM, nbdgm).on(&[On(Udp, 138)]),
    Dissector::new(&SMB, smb),
    Dissector::new(&PIPE, |cx, b| { cx.data(b); Ok(()) }),
    Dissector::new(&BR, |cx, b| browser(cx, b)),
] };

fn is_magic(d: &[u8]) -> bool { d.len() >= 4 && matches!(d[0], 0xff | 0xfe | 0xfd | 0xfc) && &d[1..4] == b"SMB" }
fn is_nbss(d: &[u8]) -> bool {
    if d.len() < 4 { return false; }
    match d[0] { 0 => is_magic(&d[4..]), 0x81 => d.len() >= 72 && d[1] == 0 && d[2] == 0 && d[3] == 68 && d[4] == 32, 0x82 | 0x85 => d[1..4] == [0, 0, 0] && d.len() == 4, 0x83 => d[1..4] == [0, 0, 1] && d.len() == 5, _ => false }
}
#[derive(Default)]
struct Nbss { v2: super::smb2::State, v1: V1 }
impl Decoder for Nbss {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 4 { return Frame::Need(4); }
        if !matches!(d[0], 0 | 0x81..=0x85) { return Frame::Reject; }
        let n = 4 + (d[1] as usize) * 65536 + d[2] as usize * 256 + d[3] as usize;
        if d[0] == 0 && d.len() >= 8 && !is_magic(&d[4..]) && n > 1 << 17 { return Frame::Reject; }
        if d.len() < n { return Frame::Need(n); }
        match d.get(4) { Some(0xfe) => self.v2.track(&d[4..n], cx), Some(0xff) => { self.v1.track(&d[4..n], cx); } _ => {} }
        Frame::Pdu(n)
    }
}
/// Decodes a first-level encoded NetBIOS name and its bytes consumed.
fn nbname<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, long: bool) -> R<(String, usize)> {
    let l = b.u8(o)? as usize;
    if l != 32 { return Err(Short); }
    let raw = b.bytes(o + 1, 32)?;
    let n: Vec<u8> = raw.chunks_exact(2).map(|c| (c[0].wrapping_sub(b'A') << 4) | (c[1].wrapping_sub(b'A') & 15)).collect();
    let mut e = o + 33;
    while b.u8(e)? != 0 { if b.d[e] >= 0xc0 { e += 1; break; } e += 1 + b.d[e] as usize; }
    let name = String::from_utf8_lossy(&n[..15]);
    let s = format!("{}<{:02x}>", name.trim_end_matches([' ', '\0']), n[15]);
    let kind = match n[15] { _ if !long => "", 0 => " (Workstation/Redirector)", 3 => " (Messenger service/Main name)", 0x20 => " (Server service)", 0x1b => " (Domain Master Browser)", 0x1c => " (Domain Controllers)", 0x1d => " (Local Master Browser)", 0x1e => " (Browser Election Service)", _ => "" };
    let full = format!("{s}{kind}");
    cx.add_str(f, b, o, e + 1 - o, &full);
    Ok((s, e + 1 - o))
}
fn nbss<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&NBSS, b, if b.u8(0)? == 0 { 4 } else { b.len() });
    let t = cx.be(&NB_TYPE, b, 0, 1)?;
    cx.be(&NB_LEN, b, 1, 3)?;
    info!(cx, "{}", NB_TYPE.lookup(t).unwrap_or("Unknown"));
    match t {
        0x81 => { let (a, l) = nbname(cx, &NB_CALLED, b, 4, true)?; let (c, _) = nbname(cx, &NB_CALLING, b, 4 + l, true)?; info_add!(cx, ", to {a} from {c}"); }
        0x83 => { let e = cx.be(&NB_ERR, b, 4, 1)?; info_add!(cx, ", {}", NB_ERR.lookup(e).unwrap_or("Unknown")); }
        0 => {
            let p = b.at(4);
            if p.is_empty() { return Ok(()); }
            if !is_magic(p.d) { cx.data(p); } else if p.d[0] == 0xff { cx.call(smb, p); } else { cx.call(super::smb2::smb2, p); }
        }
        _ => {}
    }
    Ok(())
}
fn nbdgm<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&DGM, b, b.len());
    let t = cx.be(&D_TYPE, b, 0, 1)?;
    match D_TYPE.lookup(t) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown message type (0x{t:02x})") }
    cx.be(&D_FLAGS, b, 1, 1)?; cx.open(); let f = b.u8(1)?; cx.flags(b, 1, 1, &[(&D_NEXT, 1), (&D_FIRST, 2), (&D_NODE, 0xc)])?; cx.close();
    cx.be(&D_ID, b, 2, 2)?; cx.ip4(&D_SIP, b, 4)?; cx.be(&D_SPORT, b, 8, 2)?;
    match t {
        16..=18 => {
            cx.be(&D_LEN, b, 10, 2)?; cx.be(&D_OFF, b, 12, 2)?;
            let mut o = 14;
            if f & 2 != 0 { o += nbname(cx, &D_SNAME, b, o, false)?.1; o += nbname(cx, &D_DNAME, b, o, false)?.1; }
            let p = b.at(o);
            if f & 3 == 2 && is_magic(p.d) && p.d[0] == 0xff { cx.call(smb, p); } else { cx.data(p); }
        }
        19 => { cx.be(&D_ERR, b, 10, 1)?; } 20..=22 => { nbname(cx, &D_DNAME, b, 10, false)?; } _ => {}
    }
    Ok(())
}

/// SMB1 connection state, keyed by multiplex and process id.
#[derive(Default)]
struct V1 { reqs: Pending<Rq>, trees: HashMap<u16, Box<str>>, fids: HashMap<(u16, u16), (Box<str>, u32, super::dcerpc::State)> }
struct Rq { name: Option<Box<str>>, sub: u64, fid: u16 }
fn raw_str(m: &[u8], o: usize, uni: bool) -> Box<str> {
    if uni { let o = o + (o & 1); utf16s(m.get(o..).unwrap_or(&[])).into() } else { let d = m.get(o..).unwrap_or(&[]); String::from_utf8_lossy(&d[..memchr::memchr(0, d).unwrap_or(d.len())]).into() }
}
impl V1 {
    fn track(&mut self, m: &[u8], cx: &mut FrameCx) -> Option<()> {
        if m.len() < 35 { return None; }
        let (cmd, resp, uni) = (m[4], m[9] & 0x80 != 0, m[11] & 0x80 != 0);
        let (tid, mid) = (le16(m, 24)?, le16(m, 30)?);
        let id = mid as u64 | (le16(m, 26)? as u64) << 16;
        let wct = m[32] as usize;
        let w = |i: usize| if i < wct { le16(m, 33 + i * 2) } else { None };
        let bytes = 35 + wct * 2;
        cx.meta.kv.push((&S_MID, Val::U(id)));
        if !resp {
            let mut r = Rq { name: None, sub: 0xffff, fid: 0 };
            match cmd {
                0x75 => r.name = Some(raw_str(m, bytes + w(3)? as usize, uni)),
                0x70 => r.name = Some(raw_str(m, bytes + 1, uni)),
                0xa2 => r.name = Some(raw_str(m, bytes, uni)),
                0x2d => r.name = Some(raw_str(m, bytes, uni)),
                0x02 | 0x03 | 0x0f => r.name = Some(raw_str(m, bytes + 1, uni)),
                0xa0 => { r.sub = le16(m, 33 + 36)? as u64; let po = le32(m, 33 + 23)? as usize; r.fid = match r.sub { 2 | 4 => le16(m, 33 + 42), 3 | 6 => le16(m, po), _ => None }.unwrap_or(0); }
                0x32 => { r.sub = w(14)? as u64; if matches!(r.sub, 7 | 8) { r.fid = le16(m, w(10)? as usize).unwrap_or(0); } }
                0x25 => { r.sub = w(14).unwrap_or(0xffff) as u64; r.fid = w(15).unwrap_or(0); }
                0x2e | 0x2f | 0x24 => r.fid = w(2)?,
                0x04 | 0x05 | 0x0a..=0x0d | 0x12..=0x14 | 0x1a | 0x1d | 0x22 | 0x23 | 0x2c | 0x31 => r.fid = w(0)?,
                _ => {}
            }
            self.names(tid, r.fid, cx);
            match cmd { 0x2f => { let (o, l) = (w(11)? as usize, w(10)? as usize); self.pipe(tid, r.fid, m.get(o..(o + l).min(m.len()))?, cx) } 0x25 if r.sub == 0x26 => { let (o, l) = (w(12)? as usize, w(11)? as usize); self.pipe(tid, r.fid, m.get(o..(o + l).min(m.len()))?, cx) } _ => {} }
            self.reqs.put(id, cx.pkt, cx.ts, r);
        } else {
            let r = self.reqs.take(id, cx.ts, &mut cx.meta, &RESP_TO, &TIME)?;
            cx.meta.kv.push((&X_SUB, Val::U(r.sub))); if r.fid != 0 { cx.meta.kv.push((&X_FID, Val::U(r.fid as u64))); }
            let ok = le32(m, 5)? == 0;
            match cmd {
                0x75 | 0x70 if ok => { self.trees.insert(tid, r.name?); }
                0xa2 | 0x2d | 0x02 | 0x03 | 0x0f if ok => { let f = match cmd { 0xa2 => le16(m, 38)?, 0x2d => w(2)?, _ => w(0)? }; if self.fids.len() < 1 << 16 { self.fids.insert((tid, f), (r.name?, cx.pkt, Default::default())); } self.names(tid, f, cx); return Some(()); }
                _ => {}
            }
            self.names(tid, r.fid, cx);
            match cmd { 0x2e if ok => { let (o, l) = (w(6)? as usize, w(5)? as usize); self.pipe(tid, r.fid, m.get(o..(o + l).min(m.len()))?, cx) } 0x25 if r.sub == 0x26 => { let (o, l) = (w(7)? as usize, w(6)? as usize); self.pipe(tid, r.fid, m.get(o..(o + l).min(m.len()))?, cx) } _ => {} }
        }
        Some(())
    }
    fn names(&self, tid: u16, fid: u16, cx: &mut FrameCx) {
        if let Some(t) = self.trees.get(&tid) { cx.meta.kv.push((&S_PATH, Val::S(t.clone()))); }
        if let Some(f) = self.fids.get(&(tid, fid)) { cx.meta.kv.push((&FILE, Val::S(f.0.clone()))); cx.meta.kv.push((&FID_OPEN, Val::U(f.1 as u64 + 1))); }
    }
    fn pipe(&mut self, tid: u16, fid: u16, d: &[u8], cx: &mut FrameCx) {
        if self.trees.get(&tid).is_some_and(|t| !t.ends_with("IPC$")) { return; }
        if let Some(f) = self.fids.get_mut(&(tid, fid)) { f.2.track(d, cx); }
    }
}

pub fn access_mask<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.le(&ACC, b, o, 4)?; cx.open();
    cx.flags_le(b, o, 4, &[(&A_R, 1), (&A_W, 2), (&A_AP, 4), (&A_RE, 8), (&A_WE, 16), (&A_X, 32), (&A_DC, 64), (&A_RA, 128), (&A_WA, 256), (&A_D, 0x10000), (&A_RC, 0x20000), (&A_WD, 0x40000), (&A_WO, 0x80000), (&A_SY, 0x100000), (&A_SS, 0x1000000), (&A_MA, 0x2000000), (&A_GA, 1 << 28), (&A_GX, 1 << 29), (&A_GW, 1 << 30), (&A_GR, 1 << 31)])?;
    cx.close(); Ok(())
}
pub fn share_access<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { cx.le(&SHACC, b, o, 4)?; cx.open(); cx.flags_le(b, o, 4, &[(&SHACC_R, 1), (&SHACC_W, 2), (&SHACC_D, 4)])?; cx.close(); Ok(()) }
pub fn create_options<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<u64> {
    let v = cx.le(&CROPT, b, o, 4)?; cx.open();
    cx.flags_le(b, o, 4, &[(&O_DIR, 1), (&O_WT, 2), (&O_SEQ, 4), (&O_IB, 8), (&O_SA, 16), (&O_SNA, 32), (&O_ND, 64), (&O_CTC, 128), (&O_CIO, 256), (&O_NEA, 512), (&O_OFR, 0x400), (&O_RA, 0x800), (&O_DOC, 0x1000), (&O_ID, 0x2000), (&O_BI, 0x4000), (&O_NC, 0x8000), (&O_ROF, 0x100000), (&O_RP, 0x200000), (&O_NR, 0x400000), (&O_FSQ, 0x800000)])?;
    cx.close(); Ok(v)
}
fn caps<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.le(&CAP, b, o, 4)?; cx.open();
    cx.flags_le(b, o, 4, &[(&CAP_RAW, 1), (&CAP_MPX, 2), (&CAP_UNI, 4), (&CAP_LF, 8), (&CAP_NT, 16), (&CAP_RPC, 32), (&CAP_ST, 64), (&CAP_L2, 128), (&CAP_LR, 256), (&CAP_NF, 512), (&CAP_DFS, 0x1000), (&CAP_PT, 0x2000), (&CAP_LRX, 0x4000), (&CAP_LWX, 0x8000), (&CAP_LWIO, 0x10000), (&CAP_UX, 0x800000), (&CAP_CMP, 0x2000000), (&CAP_DR, 0x20000000), (&CAP_ES, 0x80000000)])?;
    cx.close(); Ok(())
}
/// String at `o` in the message's character set; returns it and the offset after its terminator.
fn sstr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, uni: bool) -> R<(&'a str, usize)> {
    if o >= b.len() { return Ok(("", o)); }
    if !uni { let e = b.find(o, 0).map_or(b.len(), |e| e + 1); return Ok((cx.str(f, b, o, e - o)?, e)); }
    let o = o + (o & 1);
    let mut e = o; while e + 1 < b.len() && (b.d[e] | b.d[e + 1]) != 0 { e += 2; }
    let e = (e + 2).min(b.len());
    if o >= e { return Ok(("", e)); }
    Ok((cx.utf16(f, b, o, e - o)?, e))
}
fn fid<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, kv: Kv<'a>) -> R<u64> {
    let v = cx.le(&FID, b, o, 2)?; cx.open(); kv.show(cx, &FID_OPEN); if let Some(s) = kv.s(&FILE) { cx.gen(&FILE, Value::S(s)); } cx.close();
    info_add!(cx, ", FID: 0x{v:04x}");
    Ok(v)
}
/// File id that only the matching request carries.
fn gfid<'a>(cx: &mut Cx<'a>, kv: Kv<'a>) { if let Some(v) = kv.u(&X_FID) { cx.gen(&FID, Value::U(v)); cx.open(); kv.show(cx, &FID_OPEN); if let Some(s) = kv.s(&FILE) { cx.gen(&FILE, Value::S(s)); } cx.close(); info_add!(cx, ", FID: 0x{v:04x}"); } }
fn smb<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&SMB, b, b.len());
    let (cmd, fl, fl2) = (b.u8(4)?, b.u8(9)?, b.le16(10)?);
    let resp = fl & 0x80 != 0;
    let dir = if resp { "Response" } else { "Request" };
    let name = match cmd_name(cmd as u64) { Some(s) => s, None => bump_fmt!(cx, "unknown-0x{cmd:02x}") };
    append!(cx, n, ", {name} {dir}");
    let id = b.le16(30)? as u64 | (b.le16(26)? as u64) << 16;
    let kv = Kv::of(cx).part(&S_MID, id);
    info!(cx, "{name} {dir}");
    text!(cx, b, 0, 32, "SMB Header"); cx.open();
    let c = cx.le(&S_COMP, b, 0, 4)?; let k = cx.nodes.len().wrapping_sub(1); if c != 0 && cx.full() { label!(cx, k, "Server Component: SMB"); }
    if resp { kv.show(cx, &RESP_TO); kv.show(cx, &TIME); } else { response_in(cx, &S_MID, id, &RESP_TO, &RESP_IN); }
    cx.be(&S_CMD, b, 4, 1)?;
    let mut st = 0;
    if fl2 & 0x4000 != 0 { st = cx.le(&S_STATUS, b, 5, 4)?; if st != 0 { match ntstatus(st) { Some(s) => info_add!(cx, ", Error: {s}"), None => info_add!(cx, ", Error: Unknown (0x{st:08x})") } } }
    else { cx.be(&S_ECLASS, b, 5, 1)?; cx.bytes(&S_RSVD, b, 6, 1)?; st |= cx.le(&S_ECODE, b, 7, 2)?; }
    cx.be(&S_FLAGS, b, 9, 1)?; cx.open(); cx.flags(b, 9, 1, &[(&F_RESP, 128), (&F_NOTIFY, 64), (&F_OPLOCK, 32), (&F_CANON, 16), (&F_CASE, 8), (&F_RECV, 2), (&F_LOCK, 1)])?; cx.close();
    cx.le(&S_FLAGS2, b, 10, 2)?; cx.open(); cx.flags_le(b, 10, 2, &[(&G_STR, 0x8000), (&G_ERR, 0x4000), (&G_ROE, 0x2000), (&G_DFS, 0x1000), (&G_ESN, 0x800), (&G_REP, 0x400), (&G_LNU, 0x40), (&G_SSR, 16), (&G_CMP, 8), (&G_SS, 4), (&G_EA, 2), (&G_LNA, 1)])?; cx.close();
    cx.le(&S_PIDH, b, 12, 2)?; cx.bytes(&S_SIG, b, 14, 8)?; cx.bytes(&S_RSVD, b, 22, 2)?;
    cx.le(&S_TID, b, 24, 2)?; cx.open(); kv.show(cx, &S_PATH); cx.close();
    cx.le(&S_PID, b, 26, 2)?; cx.le(&S_UID, b, 28, 2)?; cx.le(&S_MID, b, 30, 2)?;
    cx.close();
    let (mut cmd, mut o) = (cmd, 32);
    for i in 0..16 {
        let wct = b.u8(o)? as usize;
        let nm = cmd_name(cmd as u64).unwrap_or("unknown");
        text!(cx, b, o, b.len() - o, "{nm} {dir} (0x{cmd:02x})"); cx.open();
        if i > 0 { info_add!(cx, "; {nm}"); }
        cx.be(&S_WCT, b, o, 1)?;
        let andx = matches!(cmd, 0x24 | 0x2d | 0x2e | 0x2f | 0x73 | 0x74 | 0x75 | 0xa2) && wct >= 2;
        let mut next = (0xff, 0);
        if andx { next = (cx.be(&S_CMD, b, o + 1, 1)? as u8, b.le16(o + 3)? as usize); cx.bytes(&S_RSVD, b, o + 2, 1)?; cx.le(&ANDXOFF, b, o + 3, 2)?; }
        let bo = o + 1 + wct * 2;
        let bcc = b.le16(bo)?;
        let pipe = command(cx, b, Cmd { cmd, resp, wct, w: o + 1, bo: bo + 2, bcc: bcc as usize, uni: fl2 & 0x8000 != 0, kv, st })?;
        cx.close();
        if let Some(p) = pipe { if super::dcerpc::whole(p.d) { cx.call(super::dcerpc::dcerpc, p); return Ok(()); } }
        if next.0 == 0xff || next.1 <= o { break; }
        (cmd, o) = next;
    }
    Ok(())
}
struct Cmd<'a> { cmd: u8, resp: bool, wct: usize, /** First parameter word */ w: usize, /** First data byte */ bo: usize, bcc: usize, uni: bool, kv: Kv<'a>, st: u64 }
/// Parameters and data of one command; returns named pipe payload if there is any.
fn command<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: Cmd<'a>) -> R<Option<Buf<'a>>> {
    let (w, bo, kv, uni) = (c.w, c.bo, c.kv, c.uni);
    let word = |i: usize| w + i * 2;
    let bcc = |cx: &mut Cx<'a>| { let _ = cx.le(&S_BCC, b, bo - 2, 2); };
    match (c.cmd, c.resp, c.wct) {
        (0x72, false, _) => {
            bcc(cx); let mut o = bo;
            let e = (bo + c.bcc).min(b.len());
            while o < e && b.u8(o)? == 2 { let z = b.find(o + 1, 0).ok_or(Short)?; cx.str(&DIALECT, b, o + 1, z - o)?; cx.open(); cx.be(&BUFFMT, b, o, 1)?; cx.str(&DIALECTN, b, o + 1, z - o)?; cx.close(); o = z + 1; }
        }
        (0x72, true, 17) => {
            cx.le(&DIALECTI, b, w, 2)?; let m = cx.be(&SM, b, w + 2, 1)?; let _ = m; cx.open(); cx.flags(b, w + 2, 1, &[(&SM_MODE, 1), (&SM_PW, 2), (&SM_SIG, 4), (&SM_REQ, 8)])?; cx.close();
            cx.le(&MAXMPX, b, w + 3, 2)?; cx.le(&MAXVCS, b, w + 5, 2)?; cx.le(&MAXBUFS, b, w + 7, 4)?; cx.le(&MAXRAW, b, w + 11, 4)?; cx.le(&SESSKEY, b, w + 15, 4)?;
            let cap = b.le32(w + 19)?; caps(cx, b, w + 19)?; nttime(cx, &SYSTIME, b, w + 23)?; cx.le_i(&TZ, b, w + 31, 2)?; let cl = cx.le(&CHALLEN, b, w + 33, 1)? as usize; bcc(cx);
            if cap >> 31 == 1 { guid(cx, &SGUID, b, bo, true)?; let s = b.sub(bo + 16, c.bcc.saturating_sub(16)); cx.add(&BLOB, s, 0, s.len(), Value::Y(s.d)); let d = cx.depth; super::winauth::blob(cx, s); cx.depth = d; }
            else { if cl > 0 { cx.bytes(&CHAL, b, bo, cl)?; } let e = bo + cl; if bo + c.bcc > e { let u = uni || cap & 4 != 0; let (_, e) = nstr(cx, &PDOMAIN, b, e, u)?; if e < bo + c.bcc { nstr(cx, &SERVER, b, e, u)?; } } }
        }
        (0x72, true, _) if c.wct >= 1 => { cx.le(&DIALECTI, b, w, 2)?; bcc(cx); }
        (0x73, false, 12 | 13) => {
            cx.le(&MAXBUF, b, word(2), 2)?; cx.le(&MAXMPX, b, word(3), 2)?; cx.le(&VC, b, word(4), 2)?; cx.le(&SESSKEY, b, word(5), 4)?;
            if c.wct == 12 {
                let l = cx.le(&BLOBLEN, b, word(7), 2)? as usize; cx.bytes(&S_RSVD, b, word(8), 4)?; caps(cx, b, word(10))?; bcc(cx);
                let s = b.sub(bo, l); cx.add(&BLOB, s, 0, s.len(), Value::Y(s.d)); let d = cx.depth; super::winauth::blob(cx, s); cx.depth = d;
                let (_, e) = sstr(cx, &NOS, b, bo + l, uni)?; let (_, e) = sstr(cx, &NLM, b, e, uni)?; sstr(cx, &PDOMAIN, b, e, uni)?;
            } else {
                let (a, u) = (cx.le(&APWLEN, b, word(7), 2)? as usize, cx.le(&UPWLEN, b, word(8), 2)? as usize); cx.bytes(&S_RSVD, b, word(9), 4)?; caps(cx, b, word(11))?; bcc(cx);
                if a > 0 { cx.bytes(&APW, b, bo, a)?; } if u > 0 { cx.bytes(&UPW, b, bo + a, u)?; }
                let (n, e) = sstr(cx, &ACCOUNT, b, bo + a + u, uni)?; let (d, e) = sstr(cx, &PDOMAIN, b, e, uni)?; let (_, e) = sstr(cx, &NOS, b, e, uni)?; sstr(cx, &NLM, b, e, uni)?;
                if n.is_empty() && d.is_empty() { info_add!(cx, ", User: anonymous"); } else { info_add!(cx, ", User: {d}\\{n}"); }
            }
        }
        (0x73, true, 3 | 4) => {
            cx.le(&ACTION, b, word(2), 2)?; cx.open(); cx.bits_le(&ACTION_G, b, word(2), 2, 1)?; cx.close();
            let mut o = bo;
            if c.wct == 4 { let l = cx.le(&BLOBLEN, b, word(3), 2)? as usize; bcc(cx); let s = b.sub(bo, l); cx.add(&BLOB, s, 0, s.len(), Value::Y(s.d)); let d = cx.depth; super::winauth::blob(cx, s); cx.depth = d; o += l; } else { bcc(cx); }
            let (_, e) = sstr(cx, &NOS, b, o, uni)?; let (_, e) = sstr(cx, &NLM, b, e, uni)?; if c.wct == 3 { sstr(cx, &PDOMAIN, b, e, uni)?; }
        }
        (0x75, false, 4) => {
            cx.le(&CFLAGS, b, word(2), 2)?; cx.open(); cx.flags_le(b, word(2), 2, &[(&CF_DTID, 1), (&CF_ES, 4), (&CF_ER, 8)])?; cx.close();
            let l = cx.le(&PWLEN, b, word(3), 2)? as usize; bcc(cx); if l > 0 { cx.bytes(&PASSWORD, b, bo, l)?; }
            let (p, e) = sstr(cx, &S_PATH, b, bo + l, uni)?; info_add!(cx, ", Path: {p}"); sstr(cx, &SERVICE, b, e, false)?;
        }
        (0x75, true, 2 | 3 | 7) => {
            if c.wct >= 3 { cx.le(&SUPPORT, b, word(2), 2)?; cx.open(); cx.flags_le(b, word(2), 2, &[(&SUP_S, 1), (&SUP_D, 2), (&SUP_C, 0xc), (&SUP_U, 0x10), (&SUP_X, 0x20)])?; cx.close(); }
            if c.wct == 7 { access_mask(cx, b, word(3))?; access_mask(cx, b, word(5))?; }
            bcc(cx); let (_, e) = sstr(cx, &SERVICE, b, bo, false)?; if c.wct >= 3 { sstr(cx, &NFS, b, e, uni)?; }
        }
        (0xa2, false, 24) => {
            cx.bytes(&S_RSVD, b, word(2), 1)?; cx.le(&FNLEN, b, w + 5, 2)?; cx.le(&CRFLAGS, b, w + 7, 4)?; cx.le(&RFID, b, w + 11, 4)?; access_mask(cx, b, w + 15)?; cx.le(&ALLOC64, b, w + 19, 8)?; cx.le(&FATTR, b, w + 27, 4)?;
            share_access(cx, b, w + 31)?; cx.le(&DISP, b, w + 35, 4)?; create_options(cx, b, w + 39)?; cx.le(&IMPERS, b, w + 43, 4)?; cx.be(&SECFL, b, w + 47, 1)?; cx.open(); cx.flags(b, w + 47, 1, &[(&SECFL_C, 1), (&SECFL_E, 2)])?; cx.close();
            bcc(cx); let (p, _) = sstr(cx, &FILE, b, bo, uni)?; info_add!(cx, ", Path: {p}");
        }
        (0xa2, true, 34 | 42 | 50) => {
            cx.be(&OPLOCK, b, w + 4, 1)?; fid(cx, b, w + 5, kv)?; cx.le(&CACTION, b, w + 7, 4)?;
            for (i, f) in [&T_CR, &T_ACC, &T_WR, &T_CH].into_iter().enumerate() { nttime(cx, f, b, w + 11 + i * 8)?; }
            cx.le(&FATTR, b, w + 43, 4)?; cx.le(&ALLOC64, b, w + 47, 8)?; cx.le(&EOF, b, w + 55, 8)?; cx.le(&FTYPE, b, w + 63, 2)?; cx.be(&ISDIR, b, w + 67, 1)?; bcc(cx);
        }
        (0x2d, false, 15) => { bcc(cx); let (p, _) = sstr(cx, &FILE, b, bo, uni)?; info_add!(cx, ", Path: {p}"); }
        (0x2d, true, _) if c.wct >= 15 => { fid(cx, b, word(2), kv)?; bcc(cx); }
        (0x2e, false, 10 | 12) => {
            fid(cx, b, word(2), kv)?; let o = cx.le(&OFFSET, b, word(3), 4)?; let lo = cx.le(&MAXCLO, b, word(5), 2)?; cx.le(&MINCNT, b, word(6), 2)?; cx.le(&REMAIN, b, word(9), 2)?;
            let hi = if c.wct == 12 { cx.le(&OFFHIGH, b, word(10), 4)? } else { 0 }; bcc(cx);
            info_add!(cx, ", {lo} byte{} at offset {}", if lo == 1 { "" } else { "s" }, hi << 32 | o);
        }
        (0x2e, true, 12) => {
            cx.le(&REMAIN, b, word(2), 2)?; cx.le(&DCM, b, word(3), 2)?; cx.bytes(&S_RSVD, b, word(4), 2)?; let l = cx.le(&DLLO, b, word(5), 2)? as usize; let o = cx.le(&DOFF, b, word(6), 2)? as usize; cx.le(&DLHI, b, word(7), 2)?; bcc(cx);
            gfid(cx, kv); info_add!(cx, ", {l} byte{}", if l == 1 { "" } else { "s" });
            let d = b.sub(o, l); if !kv.s(&S_PATH).is_some_and(|p| p.ends_with("IPC$")) { if !d.is_empty() { cx.add(&FILEDATA, d, 0, d.len(), Value::Y(d.d)); } } else { return Ok(Some(d)); }
        }
        (0x2f, false, 12 | 14) => {
            fid(cx, b, word(2), kv)?; let o = cx.le(&OFFSET, b, word(3), 4)?; cx.bytes(&S_RSVD, b, word(5), 4)?; cx.le(&WMODE, b, word(7), 2)?; cx.le(&REMAIN, b, word(8), 2)?; cx.le(&DLHI, b, word(9), 2)?; let l = cx.le(&DLLO, b, word(10), 2)? as usize; let off = cx.le(&DOFF, b, word(11), 2)? as usize;
            let hi = if c.wct == 14 { cx.le(&OFFHIGH, b, word(12), 4)? } else { 0 }; bcc(cx);
            info_add!(cx, ", {l} byte{} at offset {}", if l == 1 { "" } else { "s" }, hi << 32 | o);
            let d = b.sub(off, l); if !kv.s(&S_PATH).is_some_and(|p| p.ends_with("IPC$")) { if !d.is_empty() { cx.add(&FILEDATA, d, 0, d.len(), Value::Y(d.d)); } } else { return Ok(Some(d)); }
        }
        (0x2f, true, 6) => { let l = cx.le(&CNTLO, b, word(2), 2)?; cx.le(&REMAIN, b, word(3), 2)?; cx.le(&CNTHI, b, word(4), 2)?; cx.bytes(&S_RSVD, b, word(5), 2)?; bcc(cx); gfid(cx, kv); info_add!(cx, ", {l} byte{}", if l == 1 { "" } else { "s" }); }
        (0x24, false, 8) => { fid(cx, b, word(2), kv)?; cx.be(&LKTYPE, b, word(3), 1)?; cx.be(&LKOP, b, word(3) + 1, 1)?; cx.le(&TIMEOUT, b, word(4), 4)?; cx.le(&LKNU, b, word(6), 2)?; cx.le(&LKNL, b, word(7), 2)?; bcc(cx); }
        (0x04 | 0x05 | 0x0a | 0x0b | 0x0c | 0x0d | 0x12 | 0x13 | 0x14 | 0x22 | 0x23 | 0x2c | 0x31, false, _) if c.wct >= 1 => {
            fid(cx, b, w, kv)?;
            if matches!(c.cmd, 0x0a | 0x0b | 0x13 | 0x14) && c.wct >= 5 { let n = cx.le(&COUNT, b, word(1), 2)?; let o = cx.le(&OFFSET, b, word(2), 4)?; cx.le(&REMAIN, b, word(4), 2)?; info_add!(cx, ", {n} bytes at offset {o}"); }
            bcc(cx);
        }
        (0x02 | 0x03 | 0x0f, true, _) if c.wct >= 1 => { fid(cx, b, w, kv)?; bcc(cx); }
        (0x00 | 0x01 | 0x10, false, 0) => { bcc(cx); cx.be(&BUFFMT, b, bo, 1)?; let (p, _) = sstr(cx, &DIRNAME, b, bo + 1, uni)?; info_add!(cx, ", Directory: {p}"); }
        (0x02 | 0x03 | 0x06 | 0x08 | 0x09 | 0x0e | 0x0f, false, _) => { bcc(cx); cx.be(&BUFFMT, b, bo, 1)?; let (p, _) = sstr(cx, &FILE, b, bo + 1, uni)?; info_add!(cx, ", Path: {p}"); }
        (0x07, false, 1) => { bcc(cx); cx.be(&BUFFMT, b, bo, 1)?; let (p, e) = sstr(cx, &FILE, b, bo + 1, uni)?; info_add!(cx, ", Old Name: {p}"); cx.be(&BUFFMT, b, e, 1)?; let (p, _) = sstr(cx, &FILE, b, e + 1, uni)?; info_add!(cx, ", New Name: {p}"); }
        (0x2b, r, 1) => { cx.le(if r { &ECHOS } else { &ECHOC }, b, w, 2)?; bcc(cx); let d = b.sub(bo, c.bcc); if !d.is_empty() { cx.add(&ECHOD, d, 0, d.len(), Value::Y(d.d)); } }
        (0x34, false, 1) => { let s = cx.le(&SID, b, w, 2)?; info_add!(cx, ", Search ID: {s}"); bcc(cx); }
        (0x25 | 0x32, false, _) if c.wct >= 14 => {
            for (i, f) in [&TPC, &TDC, &MPC, &MDC].into_iter().enumerate() { cx.le(f, b, word(i), 2)?; }
            cx.be(&MSC, b, word(4), 1)?; cx.bytes(&S_RSVD, b, word(4) + 1, 1)?; cx.le(&TFL, b, word(5), 2)?; cx.open(); cx.flags_le(b, word(5), 2, &[(&TFL_O, 2), (&TFL_D, 1)])?; cx.close(); cx.le(&TIMEOUT, b, word(6), 4)?; cx.bytes(&S_RSVD, b, word(8), 2)?;
            let (pc, po) = (cx.le(&PC, b, word(9), 2)? as usize, cx.le(&PO, b, word(10), 2)? as usize); let (dc, d0) = (cx.le(&DC, b, word(11), 2)? as usize, cx.le(&DOFF, b, word(12), 2)? as usize);
            cx.be(&SC, b, word(13), 1)?; cx.bytes(&S_RSVD, b, word(13) + 1, 1)?;
            let setup = b.sub(word(14), (c.wct - 14) * 2);
            let (par, dat) = (b.sub(po, pc), b.sub(d0, dc));
            if c.cmd == 0x32 {
                if setup.is_empty() { return Ok(None); }
                let s = cx.le(&T2CMD, setup, 0, 2)?; bcc(cx);
                info_add!(cx, "; {}", T2CMD.lookup(s).unwrap_or("Unknown")); if dc > 0 { info_add!(cx, ", Data: {dc} of {}", b.le16(word(1))?); }
                trans2_req(cx, b, s, par, uni)?;
            } else {
                bcc(cx);
                let (n, _) = sstr(cx, &TNAME, b, bo, uni)?;
                let up = n.to_ascii_uppercase();
                if up.starts_with("\\MAILSLOT\\") && setup.len() >= 6 { mailslot(cx, setup, n, dat, c.bcc as u64)?; }
                else if setup.len() >= 4 && up.starts_with("\\PIPE\\") && !up.contains("LANMAN") { let f = setup.le16(0)? as u64; let h = setup.le16(2)? as u64; pipe(cx, setup, f, "Request", Some(h).filter(|_| !matches!(f, 0x53 | 0x54))); if f == 0x26 { return Ok(Some(dat)); } }
            }
        }
        (0x25 | 0x32, true, _) if c.wct >= 10 => {
            cx.le(&TPC, b, w, 2)?; cx.le(&TDC, b, word(1), 2)?; cx.bytes(&S_RSVD, b, word(2), 2)?;
            let (pc, po) = (cx.le(&PC, b, word(3), 2)? as usize, cx.le(&PO, b, word(4), 2)? as usize); cx.le(&PD, b, word(5), 2)?; let (dc, d0) = (cx.le(&DC, b, word(6), 2)? as usize, cx.le(&DOFF, b, word(7), 2)? as usize); cx.le(&DD, b, word(8), 2)?; cx.be(&SC, b, word(9), 1)?; cx.bytes(&S_RSVD, b, word(9) + 1, 1)?; bcc(cx);
            let par = b.sub(po, pc);
            match kv.u(&X_SUB) {
                Some(s) if c.cmd == 0x32 => {
                    let k = cx.gen(&T2CMD, Value::U(s)); let _ = k; info_add!(cx, "; {}", T2CMD.lookup(s).unwrap_or("Unknown")); if matches!(s, 7 | 8) { gfid(cx, kv); } if dc > 0 { info_add!(cx, ", Data: {dc} of {}", b.le16(word(1))?); }
                    let o = match s { 1 if par.len() >= 2 => { let v = cx.le(&SID, par, 0, 2)?; info_add!(cx, ", Search ID: {v}"); 2 } 2 => 0, _ => 99 };
                    if s == 0 && par.len() >= 2 { fid(cx, par, 0, kv)?; }
                    if o < 99 && par.len() >= o + 4 { let v = cx.le(&SCFOUND, par, o, 2)?; info_add!(cx, ", Files found: {v}"); cx.le(&EOS, par, o + 2, 2)?; }
                }
                Some(s @ (1 | 0x11..=0x54)) => { let e = b.sub(b.len(), 0); pipe(cx, e, s, "Response", kv.u(&X_FID)); if s == 0x26 { return Ok(Some(b.sub(d0, dc))); } }
                _ => {}
            }
        }
        (0x04 | 0x05 | 0x0a | 0x0b | 0x0c | 0x0d | 0x12 | 0x13 | 0x14 | 0x1d | 0x22 | 0x23 | 0x24 | 0x2c | 0x31, true, _) => { gfid(cx, kv); bcc(cx); }
        (0x1a | 0x1d, false, _) if c.wct >= 8 => { fid(cx, b, w, kv)?; bcc(cx); }
        (0xa0, false, _) if c.wct >= 19 => {
            cx.be(&MSC, b, w, 1)?; cx.bytes(&S_RSVD, b, w + 1, 2)?;
            for (i, f) in [&TPC, &TDC, &MPC, &MDC].into_iter().enumerate() { cx.le(f, b, w + 3 + i * 4, 4)?; }
            let (pc, po, dc) = (cx.le(&PC, b, w + 19, 4)? as usize, cx.le(&PO, b, w + 23, 4)? as usize, cx.le(&DC, b, w + 27, 4)?); cx.le(&DOFF, b, w + 31, 4)?; cx.be(&SC, b, w + 35, 1)?;
            let f = cx.le(&NTFN, b, w + 36, 2)?; bcc(cx);
            info_add!(cx, "; {}", NTFN.lookup(f).unwrap_or("Unknown")); let _ = dc;
            let p = b.sub(po, pc); match f { 2 | 4 if c.wct >= 23 => { fid(cx, b, w + 42, kv)?; } 3 | 6 if p.len() >= 2 => { fid(cx, p, 0, kv)?; } _ => {} }
            if f == 1 && p.len() >= 53 {
                cx.le(&CRFLAGS, p, 0, 4)?; cx.le(&RFID, p, 4, 4)?; access_mask(cx, p, 8)?; cx.le(&ALLOC64, p, 12, 8)?; cx.le(&FATTR, p, 20, 4)?; share_access(cx, p, 24)?; cx.le(&DISP, p, 28, 4)?; create_options(cx, p, 32)?; cx.le(&FNLEN, p, 44, 4)?; cx.le(&IMPERS, p, 48, 4)?; cx.be(&SECFL, p, 52, 1)?;
                sstr(cx, &FILE, b.sub(0, po + pc), po + 53, uni)?;
            }
        }
        (0xa0, true, _) if c.wct >= 18 => {
            cx.bytes(&S_RSVD, b, w, 3)?; cx.le(&TPC, b, w + 3, 4)?; cx.le(&TDC, b, w + 7, 4)?; cx.le(&PC, b, w + 11, 4)?; cx.le(&PO, b, w + 15, 4)?; cx.le(&PD, b, w + 19, 4)?; cx.le(&DC, b, w + 23, 4)?; cx.le(&DOFF, b, w + 27, 4)?; cx.le(&DD, b, w + 31, 4)?; cx.be(&SC, b, w + 35, 1)?; bcc(cx);
            if let Some(f) = kv.u(&X_SUB).filter(|f| *f < 0xffff) { cx.gen(&NTFN, Value::U(f)); info_add!(cx, ", {}", NTFN.lookup(f).unwrap_or("Unknown")); if f != 1 { gfid(cx, kv); } }
        }
        _ => bcc(cx),
    }
    let _ = c.st;
    Ok(None)
}
/// Unaligned variant used by the negotiate response.
fn nstr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, uni: bool) -> R<(&'a str, usize)> {
    if !uni { return sstr(cx, f, b, o, false); }
    let mut e = o; while e + 1 < b.len() && (b.d[e] | b.d[e + 1]) != 0 { e += 2; }
    let e = (e + 2).min(b.len()); if o >= e { return Ok(("", e)); }
    Ok((cx.utf16(f, b, o, e - o)?, e))
}
fn find_loi(l: u64) -> &'static str { match l { 1 => "Info Standard", 2 => "Info Query EA Size", 3 => "Info Query EAs From List", 0x101 => "Find File Directory Info", 0x102 => "Find File Full Directory Info", 0x103 => "Find File Names Info", 0x104 => "Find File Both Directory Info", 0x105 => "Find File Id Full Directory Info", 0x106 => "Find File Id Both Directory Info", 0x202 => "Find File UNIX", _ => "Unknown" } }
fn trans2_req<'a>(cx: &mut Cx<'a>, m: Buf<'a>, s: u64, p: Buf<'a>, uni: bool) -> R {
    // Strings are aligned relative to the start of the SMB header.
    let base = (p.base - m.base) as usize;
    match s {
        0 => { cx.le(&FATTR, p, 6, 2)?; let (n, _) = sstr(cx, &FILE, m.sub(0, base + p.len()), base + 28, uni)?; info_add!(cx, ", Path: {n}"); }
        1 => { cx.le(&SCMAX, p, 2, 2)?; let l = cx.le(&FF2LOI, p, 6, 2)?; info_add!(cx, ", {}", find_loi(l)); let (n, _) = sstr(cx, &PATTERN, m.sub(0, base + p.len()), base + 12, uni)?; info_add!(cx, ", Pattern: {n}"); }
        2 => { let v = cx.le(&SID, p, 0, 2)?; cx.le(&SCMAX, p, 2, 2)?; let l = cx.le(&FF2LOI, p, 4, 2)?; let (n, _) = sstr(cx, &FILE, m.sub(0, base + p.len()), base + 12, uni)?; info_add!(cx, ", Search ID: {v}, {}", find_loi(l)); if !n.is_empty() { info_add!(cx, ", Continue after: {n}"); } }
        3 => { cx.le(&QFSLOI, p, 0, 2)?; }
        5 | 6 => { cx.le(if s == 5 { &QPILOI } else { &SPILOI }, p, 0, 2)?; cx.bytes(&S_RSVD, p, 2, 4)?; let (n, _) = sstr(cx, &FILE, m.sub(0, base + p.len()), base + 6, uni)?; info_add!(cx, ", Path: {n}"); }
        7 | 8 => { let f = cx.le(&FID, p, 0, 2)?; info_add!(cx, ", FID: 0x{f:04x}"); cx.le(if s == 7 { &QPILOI } else { &SPILOI }, p, 2, 2)?; }
        _ => {}
    }
    Ok(())
}
fn pipe<'a>(cx: &mut Cx<'a>, s: Buf<'a>, f: u64, dir: &str, fid: Option<u64>) {
    let dep = cx.depth;
    cx.layer(&PIPE, s, s.len());
    cx.add(&PIPE_FN, s, 0, s.len().min(2), Value::U(f));
    match PIPE_FN.lookup(f) { Some(n) => info!(cx, "{n} {dir}"), None => info!(cx, "Unknown function (0x{f:04x}) {dir}") }
    if let Some(h) = fid { cx.add(&FID, s, 2, s.len().min(2), Value::U(h)); info_add!(cx, ", FID: 0x{h:04x}"); }
    cx.depth = dep;
}
fn mailslot<'a>(cx: &mut Cx<'a>, s: Buf<'a>, name: &'a str, d: Buf<'a>, size: u64) -> R {
    let dep = cx.depth;
    cx.layer(&MS, s, s.len());
    let o = cx.le(&MS_OP, s, 0, 2)?; cx.le(&MS_PRI, s, 2, 2)?; cx.le(&MS_CLS, s, 4, 2)?;  cx.add(&MS_SZ, s, 6, 2, Value::U(size)); cx.add(&MS_NAME, s, 6, 0, Value::S(name));
    if cx.wants_info() { cx.info.clear(); info_add!(cx, "{}", MS_OP.lookup(o).unwrap_or("Unknown")); }
    let up = name.to_ascii_uppercase();
    if up == "\\MAILSLOT\\BROWSE" || up == "\\MAILSLOT\\LANMAN" { cx.call(browser, d); } else if up.starts_with("\\MAILSLOT\\NET\\") && cx.call_named("cldap", Buf { d: &[], ..d }) {} else { cx.data(d); }
    cx.depth = dep;
    Ok(())
}
static BITS: [(&Field, u64, &str); 25] = [(&B0, 1, "Workstation"), (&B1, 2, "Server"), (&B2, 4, "SQL Server"), (&B3, 8, "Domain Controller"), (&B4, 16, "Backup Controller"), (&B5, 32, "Time Source"), (&B6, 64, "Apple Server"), (&B7, 128, "Novell Server"), (&B8, 256, "Domain Member Server"), (&B9, 512, "Print Queue Server"), (&B10, 1024, "Dialin Server"), (&B11, 2048, "Xenix Server"), (&B12, 4096, "NT Workstation"), (&B13, 8192, "Windows for Workgroups"), (&B15, 0x8000, "NT Server"),
    (&B16, 0x10000, "Potential Browser"), (&B17, 0x20000, "Backup Browser"), (&B18, 0x40000, "Master Browser"), (&B19, 0x80000, "Domain Master Browser"), (&B20, 0x100000, "OSF"), (&B21, 0x200000, "VMS"), (&B22, 0x400000, "Windows 95 or above"), (&B23, 0x800000, "DFS server"), (&B30, 1 << 30, "Local List Only"), (&B31, 1 << 31, "Domain Enum")];
fn server_type<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let v = cx.le(&B_TYPE, b, o, 4)?; cx.open();
    for (f, m, n) in &BITS { cx.bits_of(f, b, o, 4, *m, v); if v & m != 0 { info_add!(cx, ", {n}"); } }
    for i in [14, 24, 25, 26, 27, 28, 29] { if v >> i & 1 == 1 { info_add!(cx, ", Unknown server type:{i}"); } }
    cx.close(); Ok(())
}
fn browser<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&BR, b, b.len());
    let c = cx.be(&B_CMD, b, 0, 1)?;
    match B_CMD.lookup(c) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown command:0x{c:02x}") }
    if B_CMD.lookup(c).is_none() { cx.data(b.at(1)); return Ok(()); }
    match c {
        1 | 12 | 15 => {
            cx.be(&B_UPD, b, 1, 1)?; cx.le(&B_PER, b, 2, 4)?; let n = cx.str(&B_SRV, b, 6, 16)?; info_add!(cx, " {n}");
            cx.be(&B_OSMA, b, 22, 1)?; cx.be(&B_OSMI, b, 23, 1)?; server_type(cx, b, 24)?;
            if c != 12 || b.le32(28)? >> 16 == 0xaa55 { cx.be(&B_PMA, b, 28, 1)?; cx.be(&B_PMI, b, 29, 1)?; cx.le(&B_SIG, b, 30, 2)?; }
            if b.len() > 32 { let e = b.find(32, 0).map_or(b.len(), |e| e + 1); cx.str(&B_COM, b, 32, e - 32)?; }
        }
        2 => { let n = cx.cstr(&B_SRV, b, 2)?.0; info_add!(cx, " {n}"); }
        8 => { cx.be(&B_EV, b, 1, 1)?; cx.le(&B_EC, b, 2, 4)?; cx.open(); cx.be(&B_ED, b, 2, 1)?; cx.be(&B_PMI, b, 3, 1)?; cx.be(&B_PMA, b, 4, 1)?; cx.be(&B_EO, b, 5, 1)?; cx.close(); cx.le(&B_UP, b, 6, 4)?; cx.cstr(&B_SRV, b, 14)?; }
        9 => { cx.be(&B_BC, b, 1, 1)?; cx.le(&B_BT, b, 2, 4)?; }
        10 => { let n = cx.be(&B_BC, b, 1, 1)?; cx.le(&B_BT, b, 2, 4)?; let mut o = 6; for _ in 0..n { o += cx.cstr(&B_BS, b, o)?.1; } }
        11 => { let n = cx.cstr(&B_SRV, b, 1)?.0; info_add!(cx, " {n}"); }
        13 => { let n = cx.cstr(&B_SRV, b, 1)?.0; info_add!(cx, " {n}"); }
        14 => { cx.be(&B_RC, b, 1, 1)?; }
        _ => {}
    }
    Ok(())
}
