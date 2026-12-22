//! ONC RPC (RFC 5531) with portmap/rpcbind, MOUNT and NFS versions 2 to 4 (RFC 1094, 1813, 7530, 5661, 7862).
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use hashbrown::HashMap;

fields! {
    RPC = proto("rpc", "Remote Procedure Call", "RPC");
    LAST = boolean("rpc.lastfrag", "Last Fragment").flag("Yes", "No");
    FRAG = uint("rpc.fraglen", "Fragment Length");
    XID = hex("rpc.xid", "XID", 8);
    MSGT = uint("rpc.msgtyp", "Message Type").vals(&[(0, "Call"), (1, "Reply")]);
    RVER = uint("rpc.version", "RPC Version");
    RVMIN = uint("rpc.version.min", "RPC Version (Minimum)");
    RVMAX = uint("rpc.version.max", "RPC Version (Maximum)");
    PROG = uint("rpc.program", "Program").vals_fn(prog_name);
    PVER = uint("rpc.programversion", "Program Version");
    PVMIN = uint("rpc.programversion.min", "Program Version (Minimum)");
    PVMAX = uint("rpc.programversion.max", "Program Version (Maximum)");
    PROC = uint("rpc.procedure", "Procedure");
    REPF = framenum("rpc.repframe", "Reply Frame");
    REQF = framenum("rpc.reqframe", "Request Frame");
    TIME = duration("rpc.time", "Time from request");
    RSTAT = uint("rpc.replystat", "Reply State").vals(&[(0, "accepted"), (1, "denied")]);
    ASTAT = uint("rpc.state_accept", "Accept State").vals(&[(0, "RPC executed successfully"), (1, "remote hasn't exported program"), (2, "remote can't support version #"), (3, "program can't support procedure"), (4, "procedure can't decode params"), (5, "system errors like memory allocation failure")]);
    JSTAT = uint("rpc.state_reject", "Reject State").vals(&[(0, "RPC_MISMATCH"), (1, "AUTH_ERROR")]);
    AUSTAT = uint("rpc.state_auth", "Auth State").vals(&[(1, "bad credential (seal broken)"), (2, "client must begin new session"), (3, "bad verifier (seal broken)"), (4, "verifier expired or replayed"), (5, "rejected for security reasons"), (6, "bogus response verifier"), (7, "reason unknown"), (13, "GSS credential problem"), (14, "GSS context problem")]);
    FLAV = uint("rpc.auth.flavor", "Flavor").vals(&FLAVORS);
    ALEN = uint("rpc.auth.length", "Length");
    STAMP = hex("rpc.auth.stamp", "Stamp", 8);
    MACH = string("rpc.auth.machinename", "Machine Name");
    AUID = uint("rpc.auth.uid", "UID");
    AGID = uint("rpc.auth.gid", "GID");
    G_VER = uint("rpc.authgss.version", "GSS Version");
    G_PROC = uint("rpc.authgss.procedure", "GSS Procedure").vals(&[(0, "RPCSEC_GSS_DATA"), (1, "RPCSEC_GSS_INIT"), (2, "RPCSEC_GSS_CONTINUE_INIT"), (3, "RPCSEC_GSS_DESTROY"), (4, "RPCSEC_GSS_BIND_CHANNEL"), (5, "RPCSEC_GSS_CREATE"), (6, "RPCSEC_GSS_LIST")]);
    G_SEQ = uint("rpc.authgss.seqnum", "GSS Sequence Number");
    G_SVC = uint("rpc.authgss.service", "GSS Service").vals(&GSSSVC);
    G_CLEN = uint("rpc.authgss.context.length", "GSS Context Length");
    G_CTX = bytes("rpc.authgss.context", "GSS Context");
    G_TLEN = uint("rpc.authgss.token_length", "GSS Token Length");
    G_TOK = bytes("rpc.authgss.token", "GSS Token");
    G_MAJ = uint("rpc.authgss.major", "GSS Major Status");
    G_MIN = uint("rpc.authgss.minor", "GSS Minor Status");
    G_WIN = uint("rpc.authgss.window", "GSS Sequence Window");
    OPQL = uint("rpc.opaque_length", "length");
    OPQ = bytes("rpc.opaque_data", "opaque data");
    FILL = bytes("rpc.fill_bytes", "fill bytes");
    VF = boolean("rpc.value_follows", "Value Follows").flag("Yes", "No");
    ARR = uint("rpc.array.len", "num");
    ARGL = uint("rpc.argument_length", "Argument length");
    UNKB = none("rpc.unknown_body", "Unknown RPC call/reply body");
    PM = proto("portmap", "Portmap", "Portmap");
    PM1 = uint("portmap.procedure_v1", "V1 Procedure").vals(&[(0, "NULL"), (3, "GETPORT")]);
    PM2 = uint("portmap.procedure_v2", "V2 Procedure").vals(&PMAP2);
    PM3 = uint("portmap.procedure_v3", "V3 Procedure").vals(&PMAP3);
    PM4 = uint("portmap.procedure_v4", "V4 Procedure").vals(&PMAP4);
    PM_PROG = uint("portmap.prog", "Program").vals_fn(prog_name);
    PM_VER = uint("portmap.version", "Version");
    PM_PROTO = uint("portmap.proto", "Protocol").vals(&[(6, "TCP"), (17, "UDP")]);
    PM_PORT = uint("portmap.port", "Port");
    PM_ANS = boolean("portmap.answer", "Answer");
    PM_PROC = uint("portmap.proc", "Procedure");
    PM_RES = bytes("portmap.result", "Result");
    PM_ARGS = bytes("portmap.args", "Arguments");
    PM_RPCB = none("portmap.rpcb", "RPCB");
    PM_RPROG = uint("portmap.rpcb.prog", "Program").vals_fn(prog_name);
    PM_RVER = uint("portmap.rpcb.version", "Version");
    PM_NETID = string("portmap.rpcb.netid", "Network Id");
    PM_ADDR = string("portmap.rpcb.addr", "Universal Address");
    PM_OWNER = string("portmap.rpcb.owner", "Owner of this Service");
    PM_UADDR = string("portmap.uaddr", "Universal Address");
    MNT = proto("mount", "Mount Service", "MOUNT");
    MN1 = uint("mount.procedure_v1", "V1 Procedure").vals(&MPROC);
    MN2 = uint("mount.procedure_v2", "V2 Procedure").vals(&MPROC);
    MN3 = uint("mount.procedure_v3", "V3 Procedure").vals(&MPROC);
    MN_PATH = string("mount.path", "Path");
    MN_STAT = uint("mount.status", "Status").vals(&[(0, "OK"), (1, "ERR_PERM"), (2, "ERR_NOENT"), (5, "ERR_IO"), (13, "ERR_ACCESS"), (20, "ERR_NOTDIR"), (22, "ERR_INVAL"), (63, "ERR_NAMETOOLONG"), (10004, "ERR_NOTSUPP"), (10006, "ERR_SERVERFAULT")]);
    MN_FLAVS = uint("mount.flavors", "Flavors");
    MN_FLAV = uint("mount.flavor", "Flavor").vals(&FLAVORS);
    MN_DE = none("mount.dump.entry", "Mount List Entry");
    MN_DH = string("mount.dump.hostname", "Hostname");
    MN_DD = string("mount.dump.directory", "Directory");
    MN_EE = none("mount.export.entry", "Export List Entry");
    MN_ED = string("mount.export.directory", "Directory");
    MN_EGS = none("mount.export.groups", "Groups");
    MN_EG = string("mount.export.group", "Group");
    MN_P1 = uint("mount.pathconf.link_max", "Maximum number of links to a file");
    MN_P2 = uint("mount.pathconf.max_canon", "Maximum terminal input line length");
    MN_P3 = uint("mount.pathconf.max_input", "Terminal input buffer size");
    MN_P4 = uint("mount.pathconf.name_max", "Maximum file name length");
    MN_P5 = uint("mount.pathconf.path_max", "Maximum path name length");
    MN_P6 = uint("mount.pathconf.pipe_buf", "Pipe buffer size");
    MN_P7 = hex("mount.pathconf.vdisable_char", "VDISABLE character", 2);
    MN_P8 = hex("mount.pathconf.mask", "Reply error/status bits", 4);
    NFS = proto("nfs", "Network File System", "NFS");
    NP2 = uint("nfs.procedure_v2", "V2 Procedure").vals(&PROC2);
    NP3 = uint("nfs.procedure_v3", "V3 Procedure").vals(&PROC3);
    NP4 = uint("nfs.procedure_v4", "V4 Procedure").vals(&[(0, "NULL"), (1, "COMPOUND")]);
    ST = uint("nfs.status", "Status").vals_fn(nfsstat);
    ST2 = uint("nfs.status2", "Status").vals_fn(|v| if v == 0 { Some("NFS_OK") } else { stat2(v) });
    ST3 = uint("nfs.status3", "Status").vals_fn(stat3);
    ST4 = uint("nfs.nfsstat4", "Status").vals_fn(stat4);
    FHL = uint("nfs.fh.length", "length");
    FHH = hex("nfs.fh.hash", "hash (CRC-32)", 8);
    FH = bytes("nfs.fhandle", "FileHandle");
    NAME = string("nfs.name", "Name");
    DATA_ = bytes("nfs.data", "Data");
    MODE2 = uint("nfs.mode", "mode").disp(Disp::Oct);
    MNAME = uint("nfs.mode.name", "Name").vals(&[(1, "Character Special Device"), (2, "Directory"), (3, "Block Special Device"), (4, "Regular File"), (5, "Symbolic Link"), (6, "Socket"), (0, "Unknown")]);
    M2_SU = boolean("nfs.mode.set_user_id", "Set user id on exec").flag("Yes", "No");
    M2_SG = boolean("nfs.mode.set_group_id", "Set group id on exec").flag("Yes", "No");
    M2_ST = boolean("nfs.mode.save_swap_text", "Save swapped text even after use").flag("Yes", "No");
    M2_RU = boolean("nfs.mode.read_owner", "Read permission for owner").flag("Yes", "No");
    M2_WU = boolean("nfs.mode.write_owner", "Write permission for owner").flag("Yes", "No");
    M2_XU = boolean("nfs.mode.exec_owner", "Execute permission for owner").flag("Yes", "No");
    M2_RG = boolean("nfs.mode.read_group", "Read permission for group").flag("Yes", "No");
    M2_WG = boolean("nfs.mode.write_group", "Write permission for group").flag("Yes", "No");
    M2_XG = boolean("nfs.mode.exec_group", "Execute permission for group").flag("Yes", "No");
    M2_RO = boolean("nfs.mode.read_other", "Read permission for others").flag("Yes", "No");
    M2_WO = boolean("nfs.mode.write_other", "Write permission for others").flag("Yes", "No");
    M2_XO = boolean("nfs.mode.exec_other", "Execute permission for others").flag("Yes", "No");
    FTYPE2 = uint("nfs.ftype", "type").vals(&[(0, "Non-File"), (1, "Regular File"), (2, "Directory"), (3, "Block Special Device"), (4, "Character Special Device"), (5, "Symbolic Link"), (6, "Socket"), (8, "Named Pipe")]);
    A2_UID = uint("nfs.fattr.uid", "uid");
    A2_GID = uint("nfs.fattr.gid", "gid");
    A2_SIZE = uint("nfs.fattr.size", "size");
    A2_NLINK = uint("nfs.fattr.nlink", "nlink");
    A2_BS = uint("nfs.fattr.blocksize", "blocksize");
    A2_RDEV = uint("nfs.fattr.rdev", "rdev");
    A2_BLK = uint("nfs.fattr.blocks", "blocks");
    A2_FSID = hex("nfs.fattr.fsid", "fsid", 8);
    A2_FID = uint("nfs.fattr.fileid", "fileid");
    ATIME = time("nfs.atime", "atime");
    ATS = uint("nfs.atime.sec", "seconds");
    ATU = uint("nfs.atime.usec", "micro seconds");
    ATN = uint("nfs.atime.nsec", "nano seconds");
    MTIME = time("nfs.mtime", "mtime");
    MTS = uint("nfs.mtime.sec", "seconds");
    MTU = uint("nfs.mtime.usec", "micro seconds");
    MTN = uint("nfs.mtime.nsec", "nano seconds");
    CTIME = time("nfs.ctime", "ctime");
    CTS = uint("nfs.ctime.sec", "seconds");
    CTU = uint("nfs.ctime.usec", "micro seconds");
    CTN = uint("nfs.ctime.nsec", "nano seconds");
    RLINK = string("nfs.readlink.data", "Data");
    R2_OFF = uint("nfs.read.offset", "Offset");
    R2_CNT = uint("nfs.read.count", "Count");
    R2_TOT = uint("nfs.read.totalcount", "Total Count");
    W2_BEG = uint("nfs.write.beginoffset", "Begin Offset");
    W2_OFF = uint("nfs.write.offset", "Offset");
    W2_TOT = uint("nfs.write.totalcount", "Total Count");
    SYMTO = string("nfs.symlink.to", "To");
    RD_CK = uint("nfs.readdir.cookie", "Cookie");
    RD_CNT = uint("nfs.readdir.count", "Count");
    RD_E = none("nfs.readdir.entry", "Entry");
    RD_EF = uint("nfs.readdir.entry.fileid", "File ID");
    RD_EN = string("nfs.readdir.entry.name", "Name");
    RD_EC = uint("nfs.readdir.entry.cookie", "Cookie");
    RD_EOF = uint("nfs.readdir.eof", "EOF");
    SF_T = uint("nfs.statfs.tsize", "Transfer Size");
    SF_B = uint("nfs.statfs.bsize", "Block Size");
    SF_BL = uint("nfs.statfs.blocks", "Total Blocks");
    SF_BF = uint("nfs.statfs.bfree", "Free Blocks");
    SF_BA = uint("nfs.statfs.bavail", "Available Blocks");
    FT3 = uint("nfs.fattr3.type", "Type").vals(&FTYPES);
    MODE3 = uint("nfs.mode3", "Mode").disp(Disp::Oct);
    M3_SU = boolean("nfs.mode3.suid", "S_ISUID").flag("Yes", "No");
    M3_SG = boolean("nfs.mode3.sgid", "S_ISGID").flag("Yes", "No");
    M3_ST = boolean("nfs.mode3.sticky", "S_ISVTX").flag("Yes", "No");
    M3_RU = boolean("nfs.mode3.rusr", "S_IRUSR").flag("Yes", "No");
    M3_WU = boolean("nfs.mode3.wusr", "S_IWUSR").flag("Yes", "No");
    M3_XU = boolean("nfs.mode3.xusr", "S_IXUSR").flag("Yes", "No");
    M3_RG = boolean("nfs.mode3.rgrp", "S_IRGRP").flag("Yes", "No");
    M3_WG = boolean("nfs.mode3.wgrp", "S_IWGRP").flag("Yes", "No");
    M3_XG = boolean("nfs.mode3.xgrp", "S_IXGRP").flag("Yes", "No");
    M3_RO = boolean("nfs.mode3.roth", "S_IROTH").flag("Yes", "No");
    M3_WO = boolean("nfs.mode3.woth", "S_IWOTH").flag("Yes", "No");
    M3_XO = boolean("nfs.mode3.xoth", "S_IXOTH").flag("Yes", "No");
    A3_NL = uint("nfs.fattr3.nlink", "nlink");
    A3_UID = uint("nfs.fattr3.uid", "uid");
    A3_GID = uint("nfs.fattr3.gid", "gid");
    A3_SIZE = uint("nfs.fattr3.size", "size");
    A3_USED = uint("nfs.fattr3.used", "used");
    SD1 = uint("nfs.specdata1", "specdata1");
    SD2 = uint("nfs.specdata2", "specdata2");
    A3_FSID = hex("nfs.fattr3.fsid", "fsid", 16);
    A3_FID = uint("nfs.fattr3.fileid", "fileid");
    SETIT = uint("nfs.set_it", "set_it").vals(&[(0, "no value"), (1, "value follows")]);
    UID3 = uint("nfs.uid3", "uid");
    GID3 = uint("nfs.gid3", "gid");
    SETSZ = uint("nfs.set_size", "size");
    GUARD = uint("nfs.sattrguard3", "check").vals(&FOLLOW);
    AFOL = uint("nfs.attributes_follow", "attributes_follow").vals(&FOLLOW);
    HFOL = uint("nfs.handle_follow", "handle_follow").vals(&FOLLOW);
    WCCSZ = uint("nfs.wcc_attr.size", "size");
    ACHK = hex("nfs.access_check", "Check access", 8);
    ARIGHT = hex("nfs.access_rights", "Access rights (of requested)", 8);
    ASUPP = hex("nfs.access_supported", "Supported types (of requested)", 8);
    AC_R = boolean("nfs.access_read", "0x001 READ").flag("allowed", "*Access Denied*");
    AC_L = boolean("nfs.access_lookup", "0x002 LOOKUP").flag("allowed", "*Access Denied*");
    AC_M = boolean("nfs.access_modify", "0x004 MODIFY").flag("allowed", "*Access Denied*");
    AC_E = boolean("nfs.access_extend", "0x008 EXTEND").flag("allowed", "*Access Denied*");
    AC_D = boolean("nfs.access_delete", "0x010 DELETE").flag("allowed", "*Access Denied*");
    AC_X = boolean("nfs.access_execute", "0x020 EXECUTE").flag("allowed", "*Access Denied*");
    AS_R = boolean("nfs.access_supp_read", "0x001 READ").flag("supported", "!NOT Supported!");
    AS_L = boolean("nfs.access_supp_lookup", "0x002 LOOKUP").flag("supported", "!NOT Supported!");
    AS_M = boolean("nfs.access_supp_modify", "0x004 MODIFY").flag("supported", "!NOT Supported!");
    AS_E = boolean("nfs.access_supp_extend", "0x008 EXTEND").flag("supported", "!NOT Supported!");
    AS_D = boolean("nfs.access_supp_delete", "0x010 DELETE").flag("supported", "!NOT Supported!");
    AS_X = boolean("nfs.access_supp_execute", "0x020 EXECUTE").flag("supported", "!NOT Supported!");
    OFF3 = uint("nfs.offset3", "offset");
    CNT3 = uint("nfs.count3", "count");
    REOF = boolean("nfs.read.eof", "EOF").flag("Yes", "No");
    STABLE = uint("nfs.write.stable", "Stable").vals(&STABLES);
    COMMITD = uint("nfs.write.committed", "Committed").vals(&STABLES);
    VERF = bytes("nfs.verifier", "Verifier");
    CMODE = uint("nfs.createmode", "Create Mode").vals(&[(0, "UNCHECKED"), (1, "GUARDED"), (2, "EXCLUSIVE")]);
    TYPE3 = uint("nfs.type", "Type").vals(&FTYPES);
    CK3 = uint("nfs.cookie3", "cookie");
    E3_F = uint("nfs.readdir.entry3.fileid", "File ID");
    E3_N = string("nfs.readdir.entry3.name", "Name");
    E3_C = uint("nfs.readdir.entry3.cookie", "Cookie");
    DCNT = uint("nfs.count3_dircount", "dircount");
    MCNT = uint("nfs.count3_maxcount", "maxcount");
    EP_F = uint("nfs.readdirplus.entry.fileid", "File ID");
    EP_N = string("nfs.readdirplus.entry.name", "Name");
    EP_C = uint("nfs.readdirplus.entry.cookie", "Cookie");
    FS1 = uint("nfs.fsstat3_resok.tbytes", "Total bytes");
    FS2 = uint("nfs.fsstat3_resok.fbytes", "Free bytes");
    FS3 = uint("nfs.fsstat3_resok.abytes", "Available free bytes");
    FS4 = uint("nfs.fsstat3_resok.tfiles", "Total file slots");
    FS5 = uint("nfs.fsstat3_resok.ffiles", "Free file slots");
    FS6 = uint("nfs.fsstat3_resok.afiles", "Available free file slots");
    FS7 = uint("nfs.fsstat.invarsec", "invarsec");
    FI1 = uint("nfs.fsinfo.rtmax", "rtmax");
    FI2 = uint("nfs.fsinfo.rtpref", "rtpref");
    FI3 = uint("nfs.fsinfo.rtmult", "rtmult");
    FI4 = uint("nfs.fsinfo.wtmax", "wtmax");
    FI5 = uint("nfs.fsinfo.wtpref", "wtpref");
    FI6 = uint("nfs.fsinfo.wtmult", "wtmult");
    FI7 = uint("nfs.fsinfo.dtpref", "dtpref");
    FI8 = uint("nfs.fsinfo.maxfilesize", "maxfilesize");
    DTIME = duration("nfs.dtime", "time delta");
    DTS = uint("nfs.dtime.sec", "seconds");
    DTN = uint("nfs.dtime.nsec", "nano seconds");
    FIP = hex("nfs.fsinfo.properties", "Properties", 8);
    FIP_S = boolean("nfs.fsinfo.properties.setattr", "SETATTR can set time on server").flag("Yes", "No");
    FIP_P = boolean("nfs.fsinfo.properties.pathconf", "PATHCONF").flag("is valid for all files", "should be get for every single file");
    FIP_Y = boolean("nfs.fsinfo.properties.symlinks", "File System supports symbolic links").flag("Yes", "No");
    FIP_H = boolean("nfs.fsinfo.properties.hardlinks", "File System supports hard links").flag("Yes", "No");
    PC1 = uint("nfs.pathconf.linkmax", "linkmax");
    PC2 = uint("nfs.pathconf.name_max", "name_max");
    PC3 = boolean("nfs.pathconf.no_trunc", "no_trunc").flag("Yes", "No");
    PC4 = boolean("nfs.pathconf.chown_restricted", "chown_restricted").flag("Yes", "No");
    PC5 = boolean("nfs.pathconf.case_insensitive", "case_insensitive").flag("Yes", "No");
    PC6 = boolean("nfs.pathconf.case_preserving", "case_preserving").flag("Yes", "No");
    TAG = string("nfs.tag", "Tag");
    MINOR = uint("nfs.minorversion", "minorversion");
    OPS = uint("nfs.ops.count", "Operations");
    OP = uint("nfs.opcode", "Opcode").vals_fn(op_name);
    MOP = uint("nfs.main_opcode", "Main Opcode").vals_fn(op_name);
    VERF4 = hex("nfs.verifier4", "verifier", 16);
    CLID = bytes("nfs.nfs_client_id4.id", "id");
    CBPROG = hex("nfs.cb_program", "cb_program", 8);
    NETID = string("nfs.r_netid", "r_netid");
    RADDR = string("nfs.r_addr", "r_addr");
    CBID = hex("nfs.callback.ident", "callback_ident", 8);
    CLIENT = hex("nfs.clientid", "clientid", 16);
    AMASK = hex("nfs.attr_mask", "Attr mask", 8);
    ACOUNT = uint("nfs.attr_count", "Attr count");
    ATTR = uint("nfs.attr", "reqd_attr").vals_fn(attr_name);
    FT4 = uint("nfs.nfs_ftype4", "ftype4").vals(&[(1, "NF4REG"), (2, "NF4DIR"), (3, "NF4BLK"), (4, "NF4CHR"), (5, "NF4LNK"), (6, "NF4SOCK"), (7, "NF4FIFO"), (8, "NF4ATTRDIR"), (9, "NF4NAMEDATTR")]);
    CHID = uint("nfs.changeid4", "changeid");
    A4_SIZE = uint("nfs.fattr4.size", "size");
    A4_MAJ = uint("nfs.fsid4.major", "fsid4.major");
    A4_MIN = uint("nfs.fsid4.minor", "fsid4.minor");
    A4_FID = uint("nfs.fattr4.fileid", "fileid");
    A4_NL = uint("nfs.fattr4.numlinks", "numlinks");
    A4_OWN = string("nfs.fattr4_owner", "fattr4_owner");
    A4_GRP = string("nfs.fattr4_owner_group", "fattr4_owner_group");
    A4_MNT = hex("nfs.fattr4.mounted_on_fileid", "fileid", 16);
    A4_LEASE = uint("nfs.fattr4.lease_time", "lease_time");
    A4_FA = uint("nfs.fattr4.files_avail", "files_avail");
    A4_FF = uint("nfs.fattr4.files_free", "files_free");
    A4_FT = uint("nfs.fattr4.files_total", "files_total");
    A4_MFS = uint("nfs.fattr4.maxfilesize", "maxfilesize");
    A4_ML = uint("nfs.fattr4.maxlink", "maxlink");
    A4_MN = uint("nfs.fattr4.maxname", "maxname");
    A4_MR = uint("nfs.fattr4.maxread", "maxread");
    A4_MW = uint("nfs.fattr4.maxwrite", "maxwrite");
    A4_SA = uint("nfs.fattr4.space_avail", "space_avail");
    A4_SF = uint("nfs.fattr4.space_free", "space_free");
    A4_ST = uint("nfs.fattr4.space_total", "space_total");
    A4_SU = uint("nfs.fattr4.space_used", "space_used");
    A4_FHX = hex("nfs.fattr4_fh_expire_type", "fattr4_fh_expire_type", 8);
    A4_LINK = boolean("nfs.fattr4_link_support", "fattr4_link_support").flag("Yes", "No");
    A4_SYM = boolean("nfs.fattr4_symlink_support", "fattr4_symlink_support").flag("Yes", "No");
    A4_NA = boolean("nfs.fattr4_named_attr", "fattr4_named_attr").flag("Yes", "No");
    A4_UH = boolean("nfs.fattr4_unique_handles", "fattr4_unique_handles").flag("Yes", "No");
    A4_ACLS = uint("nfs.fattr4.aclsupport", "aclsupport");
    A4_CST = boolean("nfs.fattr4_cansettime", "fattr4_cansettime").flag("Yes", "No");
    A4_CI = boolean("nfs.fattr4_case_insensitive", "fattr4_case_insensitive").flag("Yes", "No");
    A4_CP = boolean("nfs.fattr4_case_preserving", "fattr4_case_preserving").flag("Yes", "No");
    A4_CR = boolean("nfs.fattr4_chown_restricted", "fattr4_chown_restricted").flag("Yes", "No");
    A4_HO = boolean("nfs.fattr4_homogeneous", "fattr4_homogeneous").flag("Yes", "No");
    A4_NT = boolean("nfs.fattr4_no_trunc", "fattr4_no_trunc").flag("Yes", "No");
    A4_HI = boolean("nfs.fattr4_hidden", "fattr4_hidden").flag("Yes", "No");
    A4_AR = boolean("nfs.fattr4_archive", "fattr4_archive").flag("Yes", "No");
    A4_SY = boolean("nfs.fattr4_system", "fattr4_system").flag("Yes", "No");
    A4_XA = boolean("nfs.fattr4_xattr_support", "fattr4_xattr_support").flag("Yes", "No");
    A4_MIME = string("nfs.fattr4_mimetype", "fattr4_mimetype");
    A4_QH = uint("nfs.fattr4.quota_hard", "quota_hard");
    A4_QS = uint("nfs.fattr4.quota_soft", "quota_soft");
    A4_QU = uint("nfs.fattr4.quota_used", "quota_used");
    T4S = uint("nfs.nfstime4.seconds", "seconds");
    T4N = uint("nfs.nfstime4.nseconds", "nseconds");
    COMP = string("nfs.pathname.component", "Name");
    SIDH = hex("nfs.stateid.hash", "StateID Hash", 4);
    SID = bytes("nfs.stateid", "StateID");
    SIDS = uint("nfs.stateid.seqid", "StateID seqid");
    SIDO = bytes("nfs.stateid.other", "StateID Other");
    SIDOH = hex("nfs.stateid.other_hash", "StateID Other hash", 8);
    CIA = boolean("nfs.change_info.atomic", "Atomic").flag("Yes", "No");
    CIB = uint("nfs.changeid4.before", "changeid (before)");
    CIF = uint("nfs.changeid4.after", "changeid (after)");
    LTXT = string("nfs.symlink.linktext", "Link Contents");
    SEQID = hex("nfs.seqid", "seqid", 8);
    O_ACC = uint("nfs.open4.share_access", "share_access").vals(&[(1, "OPEN4_SHARE_ACCESS_READ"), (2, "OPEN4_SHARE_ACCESS_WRITE"), (3, "OPEN4_SHARE_ACCESS_BOTH")]);
    O_DENY = uint("nfs.open4.share_deny", "share_deny").vals(&[(0, "OPEN4_SHARE_DENY_NONE"), (1, "OPEN4_SHARE_DENY_READ"), (2, "OPEN4_SHARE_DENY_WRITE"), (3, "OPEN4_SHARE_DENY_BOTH")]);
    O_OWN = bytes("nfs.open_owner4", "owner");
    O_TYPE = uint("nfs.open.opentype", "Open Type").vals(&[(0, "OPEN4_NOCREATE"), (1, "OPEN4_CREATE")]);
    O_MODE = uint("nfs.createmode4", "Create Mode").vals(&[(0, "UNCHECKED4"), (1, "GUARDED4"), (2, "EXCLUSIVE4"), (3, "EXCLUSIVE4_1")]);
    O_CLAIM = uint("nfs.open.claim_type", "Claim Type").vals(&[(0, "CLAIM_NULL"), (1, "CLAIM_PREVIOUS"), (2, "CLAIM_DELEGATE_CUR"), (3, "CLAIM_DELEGATE_PREV"), (4, "CLAIM_FH"), (5, "CLAIM_DELEG_CUR_FH"), (6, "CLAIM_DELEG_PREV_FH")]);
    O_RF = hex("nfs.open_rflags", "result flags", 8);
    O_RF1 = boolean("nfs.open_rflags.confirm", "confirm");
    O_RF2 = boolean("nfs.open_rflags.locktype_posix", "locktype posix");
    O_RF3 = boolean("nfs.open_rflags.preserve_unlinked", "preserve unlinked");
    O_RF4 = boolean("nfs.open_rflags.may_notify_lock", "may notify lock");
    O_DEL = uint("nfs.open.delegation_type", "Delegation Type").vals(&[(0, "OPEN_DELEGATE_NONE"), (1, "OPEN_DELEGATE_READ"), (2, "OPEN_DELEGATE_WRITE"), (3, "OPEN_DELEGATE_NONE_EXT")]);
    O_WAD = boolean("nfs.openattr4.createdir", "attribute dir create").flag("Yes", "No");
    OFF4 = uint("nfs.offset4", "offset");
    CNT4 = uint("nfs.count4", "count");
    EOF4 = uint("nfs.eof", "eof");
    RLEN = uint("nfs.read.data_length", "Read length");
    WLEN = uint("nfs.write.data_length", "Write length");
    STAB4 = uint("nfs.stable_how4", "stable_how4").vals(&[(0, "UNSTABLE4"), (1, "DATA_SYNC4"), (2, "FILE_SYNC4")]);
    CK4 = uint("nfs.cookie4", "cookie");
    CKV4 = uint("nfs.cookie_verf4", "cookie_verf");
    DCNT4 = uint("nfs.dircount", "dircount");
    MCNT4 = uint("nfs.maxcount", "maxcount");
    VF4 = boolean("nfs.value_follows", "Value Follows").flag("Yes", "No");
    ENAME = string("nfs.entry_name", "Name");
    DEOF = boolean("nfs.dirlist4.eof", "EOF").flag("Yes", "No");
    LKT = uint("nfs.locktype4", "locktype").vals(&[(1, "READ_LT"), (2, "WRITE_LT"), (3, "READW_LT"), (4, "WRITEW_LT"), (5, "RELEASE_STATE")]);
    LKR = boolean("nfs.lock.reclaim", "reclaim?").flag("Yes", "No");
    LKN = boolean("nfs.lock.locker.new_lock_owner", "new lock owner?").flag("Yes", "No");
    LKS = hex("nfs.lock_seqid", "lock_seqid", 8);
    LKO = bytes("nfs.lock_owner4", "owner");
    LEN4 = uint("nfs.length4", "length");
    SF_INFO = none("nfs.flavors.info", "Flavors Info");
    SFLAV = uint("nfs.secinfo.flavor", "flavor").vals(&FLAVORS);
    SOID = bytes("nfs.secinfo.flavor_info.rpcsec_gss_info.oid", "oid");
    SQOP = uint("nfs.secinfo.flavor_info.rpcsec_gss_info.qop", "qop");
    SSVC = uint("nfs.secinfo.rpcsec_gss_info.service", "service").vals(&GSSSVC);
    X_CF = hex("nfs.exchange_id.call_flags", "flags", 8);
    X_RF = hex("nfs.exchange_id.reply_flags", "flags", 8);
    X_SP = uint("nfs.exchange_id.state_protect", "eia_state_protect").vals(&[(0, "SP4_NONE"), (1, "SP4_MACH_CRED"), (2, "SP4_SSV")]);
    X_DOM = string("nfs.nii_domain4", "Implementor DNS domain name(nii_domain)");
    X_NAM = string("nfs.nii_name4", "Implementation product name(nii_name)");
    X_MIN = uint("nfs.minorid4", "minor ID");
    X_MAJ = bytes("nfs.majorid4", "major ID");
    X_SCO = bytes("nfs.scope", "server scope");
    CS_FL = hex("nfs.create_session_flags", "csa_flags", 8);
    CS_1 = uint("nfs.padsize4", "hdr pad size");
    CS_2 = uint("nfs.maxreqsize4", "max req size");
    CS_3 = uint("nfs.maxrespsize4", "max resp size");
    CS_4 = uint("nfs.maxrespsizecached4", "max resp size cached");
    CS_5 = uint("nfs.maxops4", "max ops");
    CS_6 = uint("nfs.maxreqs4", "max reqs");
    CS_7 = uint("nfs.rdmachanattrs4", "RDMA chan attrs");
    SESS = bytes("nfs.session_id4", "sessionid");
    SLOT = uint("nfs.slotid", "slot id");
    HSLOT = uint("nfs.high_slotid", "high slot id");
    TSLOT = uint("nfs.target_high_slotid", "target high slot id");
    CACHE = boolean("nfs.cachethis4", "cache this?").flag("Yes", "No");
    SQF = hex("nfs.sequence.flags", "status flags", 8);
    RCO = boolean("nfs.reclaim_one_fs4", "reclaim one fs?").flag("Yes", "No");
    SISTY = uint("nfs.secinfo.style", "Secinfo Style").vals(&[(0, "SECINFO_STYLE4_CURRENT_FH"), (1, "SECINFO_STYLE4_PARENT")]);
    LAVAIL = boolean("nfs.layoutavail", "layout available?").flag("Yes", "No");
    RECALL = boolean("nfs.recall4", "recall").flag("Yes", "No");
    LTYPE = uint("nfs.layouttype", "layout type").vals(&[(1, "LAYOUT4_NFSV4_1_FILES"), (2, "LAYOUT4_OSD2_OBJECTS"), (3, "LAYOUT4_BLOCK_VOLUME"), (4, "LAYOUT4_FLEX_FILES"), (5, "LAYOUT4_SCSI")]);
    IOMODE = uint("nfs.iomode", "IO mode").vals(&[(1, "IOMODE_READ"), (2, "IOMODE_RW"), (3, "IOMODE_ANY")]);
    MINLEN = uint("nfs.minlength4", "min length");
    ACED = uint("nfs.acetype4", "acetype").vals(&[(0, "Access_Allowed"), (1, "access_denied"), (2, "system_audit"), (3, "system_alarm")]);
    ACEF = hex("nfs.aceflags4", "ACE flags", 8);
    ACEM = hex("nfs.acemask4", "ACE mask", 8);
    WHO = string("nfs.who", "Who");
    NACE = uint("nfs.num_aces", "ACE count");
    NLM = proto("nlm", "Network Lock Manager Protocol", "NLM");
    STATD = proto("stat", "Network Status Monitor Protocol", "STAT");
    NACL = proto("nfsacl", "NFSACL", "NFSACL");
}
static X_CHK: Field = uint("rpc.x.access", "");
static FLAVORS: [(u64, &str); 10] = [(0, "AUTH_NULL"), (1, "AUTH_UNIX"), (2, "AUTH_SHORT"), (3, "AUTH_DES"), (5, "AUTH_GSS"), (6, "RPCSEC_GSS"), (300001, "AUTH_GSSAPI"), (390003, "RPCSEC_GSS_KRB5"), (390004, "RPCSEC_GSS_KRB5I"), (390005, "RPCSEC_GSS_KRB5P")];
static GSSSVC: [(u64, &str); 4] = [(1, "rpcsec_gss_svc_none"), (2, "rpcsec_gss_svc_integrity"), (3, "rpcsec_gss_svc_privacy"), (4, "rpcsec_gss_svc_channel_prot")];
static FOLLOW: [(u64, &str); 2] = [(0, "no value"), (1, "value follows")];
static STABLES: [(u64, &str); 3] = [(0, "UNSTABLE"), (1, "DATA_SYNC"), (2, "FILE_SYNC")];
static FTYPES: [(u64, &str); 7] = [(1, "Regular File"), (2, "Directory"), (3, "Block Special Device"), (4, "Character Special Device"), (5, "Symbolic Link"), (6, "Socket"), (7, "Named Pipe")];
static PMAP2: [(u64, &str); 6] = [(0, "NULL"), (1, "SET"), (2, "UNSET"), (3, "GETPORT"), (4, "DUMP"), (5, "CALLIT")];
static PMAP3: [(u64, &str); 9] = [(0, "NULL"), (1, "SET"), (2, "UNSET"), (3, "GETADDR"), (4, "DUMP"), (5, "CALLIT"), (6, "GETTIME"), (7, "UADDR2TADDR"), (8, "TADDR2UADDR")];
static PMAP4: [(u64, &str); 13] = [(0, "NULL"), (1, "SET"), (2, "UNSET"), (3, "GETADDR"), (4, "DUMP"), (5, "BCAST"), (6, "GETTIME"), (7, "UADDR2TADDR"), (8, "TADDR2UADDR"), (9, "GETVERSADDR"), (10, "INDIRECT"), (11, "GETADDRLIST"), (12, "GETSTAT")];
static MPROC: [(u64, &str); 8] = [(0, "NULL"), (1, "MNT"), (2, "DUMP"), (3, "UMNT"), (4, "UMNTALL"), (5, "EXPORT"), (6, "EXPORTALL"), (7, "PATHCONF")];
static PROC2: [(u64, &str); 18] = [(0, "NULL"), (1, "GETATTR"), (2, "SETATTR"), (3, "ROOT"), (4, "LOOKUP"), (5, "READLINK"), (6, "READ"), (7, "WRITECACHE"), (8, "WRITE"), (9, "CREATE"), (10, "REMOVE"), (11, "RENAME"), (12, "LINK"), (13, "SYMLINK"), (14, "MKDIR"), (15, "RMDIR"), (16, "READDIR"), (17, "STATFS")];
static PROC3: [(u64, &str); 22] = [(0, "NULL"), (1, "GETATTR"), (2, "SETATTR"), (3, "LOOKUP"), (4, "ACCESS"), (5, "READLINK"), (6, "READ"), (7, "WRITE"), (8, "CREATE"), (9, "MKDIR"), (10, "SYMLINK"), (11, "MKNOD"), (12, "REMOVE"), (13, "RMDIR"), (14, "RENAME"), (15, "LINK"), (16, "READDIR"), (17, "READDIRPLUS"), (18, "FSSTAT"), (19, "FSINFO"), (20, "PATHCONF"), (21, "COMMIT")];
static NLMP: [(u64, &str); 21] = [(0, "NULL"), (1, "TEST"), (2, "LOCK"), (3, "CANCEL"), (4, "UNLOCK"), (5, "GRANTED"), (6, "TEST_MSG"), (7, "LOCK_MSG"), (8, "CANCEL_MSG"), (9, "UNLOCK_MSG"), (10, "GRANTED_MSG"), (11, "TEST_RES"), (12, "LOCK_RES"), (13, "CANCEL_RES"), (14, "UNLOCK_RES"), (15, "GRANTED_RES"), (20, "SHARE"), (21, "UNSHARE"), (22, "NM_LOCK"), (23, "FREE_ALL"), (24, "")];
static STP: [(u64, &str); 7] = [(0, "NULL"), (1, "STAT"), (2, "MON"), (3, "UNMON"), (4, "UNMON_ALL"), (5, "SIMU_CRASH"), (6, "NOTIFY")];
static ACLP: [(u64, &str); 6] = [(0, "NULL"), (1, "GETACL"), (2, "SETACL"), (3, "GETATTR"), (4, "ACCESS"), (5, "GETXATTRDIR")];

fn prog_name(v: u64) -> Option<&'static str> {
    Some(match v { 100000 => "Portmap", 100001 => "RSTAT", 100003 => "NFS", 100004 => "YPSERV", 100005 => "MOUNT", 100007 => "YPBIND", 100009 => "YPPASSWD", 100011 => "RQUOTA", 100021 => "NLM", 100024 => "STAT", 100026 => "BOOTPARAMS", 100227 => "NFSACL", 100300 => "NIS+", 100303 => "NIS+ CB", 150001 => "PCNFSD", _ => return None })
}
fn stat2(v: u64) -> Option<&'static str> {
    Some(match v { 1 => "NFS2ERR_PERM", 2 => "NFS2ERR_NOENT", 5 => "NFS2ERR_IO", 6 => "NFS2ERR_NXIO", 13 => "NFS2ERR_ACCES", 17 => "NFS2ERR_EXIST", 18 => "NFS2ERR_XDEV", 19 => "NFS2ERR_NODEV", 20 => "NFS2ERR_NOTDIR", 21 => "NFS2ERR_ISDIR", 27 => "NFS2ERR_FBIG", 28 => "NFS2ERR_NOSPC", 30 => "NFS2ERR_ROFS", 63 => "NFS2ERR_NAMETOOLONG", 66 => "NFS2ERR_NOTEMPTY", 69 => "NFS2ERR_DQUOT", 70 => "NFS2ERR_STALE", 99 => "NFS2ERR_WFLUSH", _ => return None })
}
fn stat3(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "NFS3_OK", 1 => "NFS3ERR_PERM", 2 => "NFS3ERR_NOENT", 5 => "NFS3ERR_IO", 6 => "NFS3ERR_NXIO", 13 => "NFS3ERR_ACCES", 17 => "NFS3ERR_EXIST", 18 => "NFS3ERR_XDEV", 19 => "NFS3ERR_NODEV", 20 => "NFS3ERR_NOTDIR", 21 => "NFS3ERR_ISDIR", 22 => "NFS3ERR_INVAL", 27 => "NFS3ERR_FBIG", 28 => "NFS3ERR_NOSPC", 30 => "NFS3ERR_ROFS", 31 => "NFS3ERR_MLINK", 63 => "NFS3ERR_NAMETOOLONG", 66 => "NFS3ERR_NOTEMPTY", 69 => "NFS3ERR_DQUOT", 70 => "NFS3ERR_STALE", 71 => "NFS3ERR_REMOTE",
        10001 => "NFS3ERR_BADHANDLE", 10002 => "NFS3ERR_NOT_SYNC", 10003 => "NFS3ERR_BAD_COOKIE", 10004 => "NFS3ERR_NOTSUPP", 10005 => "NFS3ERR_TOOSMALL", 10006 => "NFS3ERR_SERVERFAULT", 10007 => "NFS3ERR_BADTYPE", 10008 => "NFS3ERR_JUKEBOX", _ => return None })
}
fn nfsstat(v: u64) -> Option<&'static str> { if v == 0 { Some("OK") } else { stat4(v).map(|s| s.trim_start_matches("NFS4")).or_else(|| stat3(v).map(|s| s.trim_start_matches("NFS3"))) } }
fn stat4(v: u64) -> Option<&'static str> {
    static S: [&str; 92] = ["BADHANDLE", "", "BAD_COOKIE", "NOTSUPP", "TOOSMALL", "SERVERFAULT", "BADTYPE", "DELAY", "SAME", "DENIED", "EXPIRED", "LOCKED", "GRACE", "FHEXPIRED", "SHARE_DENIED", "WRONGSEC", "CLID_INUSE", "RESOURCE", "MOVED", "NOFILEHANDLE", "MINOR_VERS_MISMATCH", "STALE_CLIENTID", "STALE_STATEID", "OLD_STATEID", "BAD_STATEID", "BAD_SEQID", "NOT_SAME", "LOCK_RANGE", "SYMLINK", "RESTOREFH", "LEASE_MOVED", "ATTRNOTSUPP", "NO_GRACE", "RECLAIM_BAD", "RECLAIM_CONFLICT", "BADXDR", "LOCKS_HELD", "OPENMODE", "BADOWNER", "BADCHAR", "BADNAME", "BAD_RANGE", "LOCK_NOTSUPP", "OP_ILLEGAL", "DEADLOCK", "FILE_OPEN", "ADMIN_REVOKED", "CB_PATH_DOWN", "BADIOMODE", "BADLAYOUT", "BAD_SESSION_DIGEST", "BADSESSION", "BADSLOT", "COMPLETE_ALREADY", "CONN_NOT_BOUND_TO_SESSION", "DELEG_ALREADY_WANTED", "BACK_CHAN_BUSY", "LAYOUTTRYLATER", "LAYOUTUNAVAILABLE", "NOMATCHING_LAYOUT", "RECALLCONFLICT", "UNKNOWN_LAYOUTTYPE", "SEQ_MISORDERED", "SEQUENCE_POS", "REQ_TOO_BIG", "REP_TOO_BIG", "REP_TOO_BIG_TO_CACHE", "RETRY_UNCACHED_REP", "UNSAFE_COMPOUND", "TOO_MANY_OPS", "OP_NOT_IN_SESSION", "HASH_ALG_UNSUPP", "", "CLIENTID_BUSY", "PNFS_IO_HOLE", "SEQ_FALSE_RETRY", "BAD_HIGH_SLOT", "DEADSESSION", "ENCR_ALG_UNSUPP", "PNFS_NO_LAYOUT", "NOT_ONLY_OP", "WRONG_CRED", "WRONG_TYPE", "DIRDELEG_UNAVAIL", "REJECT_DELEG", "RETURNCONFLICT", "DELEG_REVOKED", "PARTNER_NOTSUPP", "PARTNER_NO_AUTH", "UNION_NOTSUPP", "OFFLOAD_DENIED", "WRONG_LFS"];
    static FULL: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| S.iter().map(|s| format!("NFS4ERR_{s}")).collect());
    static LOW: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| ["PERM", "NOENT", "", "", "IO", "NXIO", "", "", "", "", "", "", "ACCESS", "", "", "", "EXIST", "XDEV", "", "NOTDIR", "ISDIR", "INVAL", "", "", "", "", "FBIG", "NOSPC", "", "ROFS", "MLINK"].iter().map(|s| format!("NFS4ERR_{s}")).collect());
    let ok = |s: &'static String| (s.len() > 8).then_some(s.as_str());
    match v { 0 => Some("NFS4_OK"), 1..=31 => ok(&LOW[v as usize - 1]), 63 => Some("NFS4ERR_NAMETOOLONG"), 66 => Some("NFS4ERR_NOTEMPTY"), 69 => Some("NFS4ERR_DQUOT"), 70 => Some("NFS4ERR_STALE"), 10001..=10092 => ok(&FULL[v as usize - 10001]), 10093 => Some("NFS4ERR_BADLABEL"), 10094 => Some("NFS4ERR_OFFLOAD_NO_REQS"), 10095 => Some("NFS4ERR_NOXATTR"), 10096 => Some("NFS4ERR_XATTR2BIG"), _ => None }
}
fn op_name(v: u64) -> Option<&'static str> {
    static O: [&str; 74] = ["ACCESS", "CLOSE", "COMMIT", "CREATE", "DELEGPURGE", "DELEGRETURN", "GETATTR", "GETFH", "LINK", "LOCK", "LOCKT", "LOCKU", "LOOKUP", "LOOKUPP", "NVERIFY", "OPEN", "OPENATTR", "OPEN_CONFIRM", "OPEN_DOWNGRADE", "PUTFH", "PUTPUBFH", "PUTROOTFH", "READ", "READDIR", "READLINK", "REMOVE", "RENAME", "RENEW", "RESTOREFH", "SAVEFH", "SECINFO", "SETATTR", "SETCLIENTID", "SETCLIENTID_CONFIRM", "VERIFY", "WRITE", "RELEASE_LOCKOWNER", "BACKCHANNEL_CTL", "BIND_CONN_TO_SESSION", "EXCHANGE_ID", "CREATE_SESSION", "DESTROY_SESSION", "FREE_STATEID", "GET_DIR_DELEGATION", "GETDEVINFO", "GETDEVLIST", "LAYOUTCOMMIT", "LAYOUTGET", "LAYOUTRETURN", "SECINFO_NO_NAME", "SEQUENCE", "SET_SSV", "TEST_STATEID", "WANT_DELEGATION", "DESTROY_CLIENTID", "RECLAIM_COMPLETE", "ALLOCATE", "COPY", "COPY_NOTIFY", "DEALLOCATE", "IO_ADVISE", "LAYOUTERROR", "LAYOUTSTATS", "OFFLOAD_CANCEL", "OFFLOAD_STATUS", "READ_PLUS", "SEEK", "WRITE_SAME", "CLONE", "GETXATTR", "SETXATTR", "LISTXATTRS", "REMOVEXATTR", ""];
    if v == 10044 { return Some("ILLEGAL"); }
    O.get((v as usize).checked_sub(3)?).copied().filter(|s| !s.is_empty())
}
fn attr_name(v: u64) -> Option<&'static str> {
    static A: [&str; 76] = ["Supported_Attrs", "Type", "FH_Expire_Type", "Change", "Size", "Link_Support", "Symlink_Support", "Named_Attr", "FSID", "Unique_Handles", "Lease_Time", "RDAttr_Error", "ACL", "ACLSupport", "Archive", "CanSetTime", "Case_Insensitive", "Case_Preserving", "Chown_Restricted", "FileHandle", "FileId", "Files_Avail", "Files_Free", "Files_Total", "FS_Locations", "Hidden", "Homogeneous", "MaxFileSize", "MaxLink", "MaxName", "MaxRead", "MaxWrite", "MimeType", "Mode", "No_Trunc", "NumLinks", "Owner", "Owner_Group", "Quota_Avail_Hard", "Quota_Avail_Soft", "Quota_Used", "RawDev", "Space_Avail", "Space_Free", "Space_Total", "Space_Used", "System", "Time_Access", "Time_Access_Set", "Time_Backup", "Time_Create", "Time_Delta", "Time_Metadata", "Time_Modify", "Time_Modify_Set", "Mounted_on_FileId", "Dir_Notif_Delay", "Dirent_Notif_Delay", "DACL", "SACL", "Change_Policy", "FS_Status", "FS_Layout_Type", "Layout_Hint", "Layout_Type", "Layout_blksize", "Layout_Alignment", "FS_Locations_Info", "MDSThreshold", "Retention_Get", "Retention_Set", "Retentevt_Get", "Retentevt_Set", "Retention_Hold", "Mode_Set_Masked", "suppattr_exclcreat"];
    A.get(v as usize).copied()
}

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RPC, rpc).on(&[On(Tcp, 111), On(Tcp, 2049), On(Udp, 111), On(Udp, 2049), HeurTcp, HeurUdp]).heur(is_call).decoder(|| Box::new(Dec::default())),
] };

/// Strict check for a call to a program we know, with or without a TCP record mark.
fn is_call(d: &[u8]) -> bool {
    let at = |o: usize| be32(d, o).is_some_and(|v| v as u32 == 0) && be32(d, o + 4) == Some(2) && be32(d, o + 8).is_some_and(|p| prog_name(p as u64).is_some() || p as u64 == 0x40000000) && be32(d, o + 12).is_some_and(|v| (v as u32) < 32) && be32(d, o + 20).is_some_and(|f| matches!(f as u64, 0..=6 | 300001 | 390000..=390255)) && be32(d, o + 24).is_some_and(|l| l as u32 <= 400);
    at(4) || (d.len() > 32 && be32(d, 0).is_some_and(|m| (m as u32) & 0x7fff_ffff >= 40 && (m as u32) & 0x7fff_ffff < 1 << 24) && at(8))
}
#[derive(Clone)]
struct Call { prog: u32, vers: u32, proc_: u32, gss: u8, chk: u32 }
#[derive(Default)]
struct Dec { calls: HashMap<u32, (u32, i64, Call)>, any: bool }
impl Dec {
    /// Learns calls and matches replies; false when the message is neither.
    fn msg(&mut self, d: &[u8], cx: &mut FrameCx) -> bool {
        let g = |o: usize| be32(d, o).map(|v| v as u32);
        let (Some(x), Some(t)) = (g(0), g(4)) else { return false };
        match t {
            0 if g(8) == Some(2) => {
                let (Some(prog), Some(vers), Some(proc_), Some(fl), Some(cl)) = (g(12), g(16), g(20), g(24), g(28)) else { return false };
                let body = (|| { let v = 32 + (cl as usize).checked_add(3)? / 4 * 4; Some(v + 8 + (g(v + 4)? as usize + 3) / 4 * 4) })().unwrap_or(d.len());
                let chk = if prog == 100003 && vers == 3 && proc_ == 4 { g(body).and_then(|l| g(body + 4 + (l as usize).min(64).div_ceil(4) * 4)).unwrap_or(0) } else if prog == 100003 && vers == 4 { access4(d, body) } else { 0 };
                let c = Call { prog, vers, proc_, gss: if fl == 6 { if g(36) == Some(0) { g(44).unwrap_or(1) as u8 } else { 0x80 } } else { 0 }, chk };
                if self.calls.len() > 1 << 16 { self.calls.clear(); }
                cx.meta.kv.push((&XID, Val::U(x as u64)));
                self.calls.insert(x, (cx.pkt, cx.ts, c)); self.any = true;
                true
            }
            1 => {
                let Some((pkt, ts, c)) = self.calls.get(&x) else { return false };
                for (f, v) in [(&XID, x as u64), (&PROG, c.prog as u64), (&PVER, c.vers as u64), (&PROC, c.proc_ as u64), (&REQF, *pkt as u64 + 1), (&G_SVC, c.gss as u64), (&X_CHK, c.chk as u64)] { cx.meta.kv.push((f, Val::U(v))); }
                cx.meta.kv.push((&TIME, Val::D(cx.ts - ts)));
                true
            }
            _ => false,
        }
    }
}
/// Mask requested by the ACCESS operation of a v4 compound: the first one following plain filehandle operations.
fn access4(d: &[u8], mut o: usize) -> u32 {
    let g = |o: usize| be32(d, o).map(|v| v as u32);
    (|| {
        o += 4 + (g(o)? as usize).min(1024).div_ceil(4) * 4 + 8;
        for _ in 0..8 {
            match g(o)? { 3 => return g(o + 4), 22 => o += 8 + (g(o + 4)? as usize).min(128).div_ceil(4) * 4, 53 => o += 36, 10 | 16 | 23 | 24 | 31 | 32 => o += 4, _ => return None }
        }
        None
    })().unwrap_or(0)
}
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if cx.datagram { return if self.msg(d, cx) { Frame::Pdu(d.len()) } else { Frame::Reject }; }
        // A record is a run of fragments ended by one with the top bit set.
        let mut o = 0;
        loop {
            let Some(m) = be32(d, o) else { return Frame::Need(o + 4) };
            let (m, l) = (m as u32, (m as u32 & 0x7fff_ffff) as usize);
            if l > 1 << 24 || (o == 0 && l < 12) { return Frame::Reject; }
            if o == 0 && d.len() >= 12 && !matches!(be32(d, 8), Some(0 | 1)) { return Frame::Reject; }
            o += 4 + l;
            if d.len() < o { return Frame::Need(o); }
            if m >> 31 == 1 { break; }
            if o > 1 << 26 { return Frame::Reject; }
        }
        let whole; let body = if be32(d, 0).is_some_and(|m| m as u32 >> 31 == 1) { &d[4..o] } else { whole = join(&d[..o]); &whole[..] };
        if self.msg(body, cx) { Frame::Pdu(o) } else { Frame::Reject }
    }
}
fn join(d: &[u8]) -> Vec<u8> {
    let (mut v, mut o) = (Vec::with_capacity(d.len()), 0);
    while let Some(m) = be32(d, o) { let l = (m as u32 & 0x7fff_ffff) as usize; v.extend_from_slice(d.get(o + 4..o + 4 + l).unwrap_or(&[])); o += 4 + l; }
    v
}

fn pad(n: usize) -> usize { n.div_ceil(4) * 4 }
/// Counted opaque or string: a text node with its length, contents and padding; returns the contents and the next offset.
fn opq<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(Buf<'a>, usize)> {
    let l = b.be32(o)? as usize;
    let d = Buf { d: b.bytes(o + 4, l)?, ..b.sub(o + 4, l) };
    if matches!(cx.mode, Mode::Index | Mode::Columns) { return Ok((d, o + 4 + pad(l))); }
    let s = if matches!(f.ty, Ty::Str) { cx.arena.alloc_str(&String::from_utf8_lossy(d.d)) } else { "<DATA>" };
    let s: &str = if l == 0 { "<EMPTY>" } else { s };
    text!(cx, b, o, 4 + pad(l), "{}: {s}", f.label); cx.open();
    cx.be(&OPQL, b, o, 4)?;
    let n = if matches!(f.ty, Ty::Str) { cx.str(f, b, o + 4, l)?; cx.nodes.len().wrapping_sub(1) } else { cx.add(f, b, o + 4, l, Value::Y(d.d)) };
    if cx.full() && !cx.nodes.is_empty() { label!(cx, n, "contents: {s}"); }
    if l % 4 != 0 { let k = cx.add(&FILL, b, o + 4 + l, pad(l) - l, Value::Y(b.sub(o + 4 + l, pad(l) - l).d)); label!(cx, k, "fill bytes: opaque data"); }
    cx.close();
    Ok((d, o + 4 + pad(l)))
}
fn txt(b: Buf) -> String { String::from_utf8_lossy(b.d).into_owned() }

fn auth<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, name: &str, cred: bool) -> R<(u64, usize)> {
    let l = b.be32(o + 4)? as usize;
    text!(cx, b, o, 8 + l, "{name}"); cx.open();
    let f = cx.be(&FLAV, b, o, 4)?; cx.be(&ALEN, b, o + 4, 4)?;
    let mut p = o + 8; let e = p + pad(l);
    match f {
        1 if l >= 16 => {
            cx.be(&STAMP, b, p, 4)?; p = opq(cx, &MACH, b, p + 4)?.1; cx.be(&AUID, b, p, 4)?; cx.be(&AGID, b, p + 4, 4)?;
            let n = b.be32(p + 8)? as usize; p += 12;
            let k = text!(cx, b, p - 4, 4 + n.min(64) * 4, "Auxiliary GIDs ({n})"); cx.open();
            if n > 0 { append!(cx, k, " ["); }
            for i in 0..n.min(256) { if p + 4 > e { break; } let g = cx.be(&AGID, b, p, 4)?; append!(cx, k, "{}{g}", if i > 0 { ", " } else { "" }); p += 4; }
            if n > 0 { append!(cx, k, "]"); }
            cx.close();
        }
        6 if cred && l >= 20 => { cx.be(&G_VER, b, p, 4)?; cx.be(&G_PROC, b, p + 4, 4)?; cx.be(&G_SEQ, b, p + 8, 4)?; cx.be(&G_SVC, b, p + 12, 4)?; let n = b.be32(p + 16)? as usize; text!(cx, b, p + 16, 4 + n, "GSS Context"); cx.open(); cx.be(&G_CLEN, b, p + 16, 4)?; if n > 0 { cx.bytes(&G_CTX, b, p + 20, n)?; } cx.close(); }
        6 => { let t = b.sub(p, l); cx.add(&G_TOK, t, 0, t.len(), Value::Y(t.d)); cx.open(); cx.be(&G_TLEN, b, o + 4, 4)?; cx.close(); }
        _ => if l > 0 { cx.bytes(&OPQ, b, p, l)?; },
    }
    cx.close();
    b.bytes(o, e - o)?;
    Ok((f, e))
}
fn rpc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let tcp = b.be32(4)? > 1 || (b.len() >= 12 && b.be32(0)? as usize & 0x7fff_ffff == b.len() - 4 && b.be32(8)? <= 1 && !Kv::of(cx).0.is_empty() && Kv::of(cx).u(&XID) == Some(b.be32(4)? as u64));
    let n = cx.layer(&RPC, b, b.len());
    let mut m = b;
    if tcp {
        let mut o = 0; let mut k = 0;
        while o + 4 <= b.len() {
            let h = b.be32(o)?; let l = (h & 0x7fff_ffff) as usize;
            let last = h >> 31 == 1;
            text!(cx, b, o, 4, "Fragment header: {}{l} bytes", if last { "Last fragment, " } else { "" }); cx.open(); cx.bits(&LAST, b, o, 4, 0x8000_0000)?; cx.bits(&FRAG, b, o, 4, 0x7fff_ffff)?; cx.close();
            o += 4 + l; k += 1;
        }
        m = if k == 1 { b.at(4) } else { let v = cx.arena.alloc_slice_copy(&join(b.d)); cx.source_vec("Reassembled RPC", v) };
    }
    let b = m;
    let kv = Kv::of(cx);
    let x = cx.be(&XID, b, 0, 4)?;
    let t = cx.be(&MSGT, b, 4, 4)?;
    append!(cx, n, ", Type:{} XID:0x{x:08x}", MSGT.lookup(t).unwrap_or("Unknown"));
    if t == 0 {
        cx.be(&RVER, b, 8, 4)?; let p = cx.be(&PROG, b, 12, 4)?; let v = cx.be(&PVER, b, 16, 4)?; let pr = b.be32(20)? as u64;
        let c = Call { prog: p as u32, vers: v as u32, proc_: pr as u32, gss: 0, chk: 0 };
        let k = cx.be(&PROC, b, 20, 4).map(|_| cx.nodes.len().wrapping_sub(1))?; if cx.full() { label!(cx, k, "Procedure: {} ({pr})", proc_label(&c)); }
        if let Some((r, _)) = reply(cx, &XID, x, &REQF) { let k = cx.gen(&REQF, Value::U(r.pkt as u64 + 1)); label!(cx, k, "[The reply to this request is in frame {}]", r.pkt + 1); }
        let (f, o) = auth(cx, b, 24, "Credentials", true)?;
        let gss = if f == 6 { if b.be32(36)? == 0 { b.be32(44)? as u8 } else { 0x80 } } else { 0 };
        let (_, o) = auth(cx, b, o, "Verifier", false)?;
        return body(cx, b, o, &Call { gss, ..c }, None);
    }
    if t != 1 { return Err(Short); }
    let (Some(p), Some(v), Some(pr)) = (kv.u(&PROG), kv.u(&PVER), kv.u(&PROC)) else { cx.data(b.at(8)); return Ok(()) };
    let c = Call { prog: p as u32, vers: v as u32, proc_: pr as u32, gss: kv.u(&G_SVC).unwrap_or(0) as u8, chk: kv.u(&X_CHK).unwrap_or(0) as u32 };
    kv.show(cx, &PROG); kv.show(cx, &PVER); let k = cx.gen(&PROC, Value::U(pr)); label!(cx, k, "[Procedure: {} ({pr})]", proc_label(&c));
    let s = cx.be(&RSTAT, b, 8, 4)?;
    let from = kv.u(&REQF).unwrap_or(0);
    let k = cx.gen(&REPF, Value::U(from)); label!(cx, k, "[This is a reply to a request in frame {from}]");
    kv.show(cx, &TIME);
    if s == 1 {
        let r = cx.be(&JSTAT, b, 12, 4)?;
        if r == 0 { cx.be(&RVMIN, b, 16, 4)?; cx.be(&RVMAX, b, 20, 4)?; } else { cx.be(&AUSTAT, b, 16, 4)?; }
        return body(cx, b, b.len(), &c, Some((from, false)));
    }
    let (_, o) = auth(cx, b, 12, "Verifier", false)?;
    let a = cx.be(&ASTAT, b, o, 4)?;
    if a == 2 { cx.be(&PVMIN, b, o + 4, 4)?; cx.be(&PVMAX, b, o + 8, 4)?; }
    body(cx, b, if a == 0 { o + 4 } else { b.len() }, &c, Some((from, a == 0)))
}
fn procs(c: &Call) -> Option<(&'static Field, &'static [(u64, &'static str)], &'static str, Option<&'static Field>)> {
    Some(match (c.prog, c.vers) {
        (100000, 1) => (&PM, &PMAP2[..1], "Portmap", Some(&PM1)), (100000, 2) => (&PM, &PMAP2, "Portmap", Some(&PM2)), (100000, 3) => (&PM, &PMAP3, "Portmap", Some(&PM3)), (100000, _) => (&PM, &PMAP4, "Portmap", (c.vers == 4).then_some(&PM4)),
        (100005, v) => (&MNT, &MPROC, "MOUNT", match v { 1 => Some(&MN1), 2 => Some(&MN2), 3 => Some(&MN3), _ => None }),
        (100003, 2) => (&NFS, &PROC2, "NFS", Some(&NP2)), (100003, 3) => (&NFS, &PROC3, "NFS", Some(&NP3)), (100003, v) => (&NFS, &PROC2[..1], "NFS", (v == 4).then_some(&NP4)),
        (100021, _) => (&NLM, &NLMP, "NLM", None), (100024, _) => (&STATD, &STP, "STAT", None), (100227, _) => (&NACL, &ACLP, "NFSACL", None),
        _ => return None,
    })
}
fn proc_name(c: &Call) -> Option<&'static str> {
    if c.prog == 100003 && c.vers == 4 && c.proc_ == 1 { return Some("COMPOUND"); }
    if c.prog == 100000 && c.vers == 1 && c.proc_ == 3 { return Some("GETPORT"); }
    procs(c).and_then(|p| p.1.iter().find(|x| x.0 == c.proc_ as u64)).map(|x| x.1)
}
fn proc_label(c: &Call) -> String { proc_name(c).map_or_else(|| format!("proc-{}", c.proc_), str::to_string) }
fn body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, c: &Call, reply: Option<(u64, bool)>) -> R {
    let rep = reply.is_some();
    let v4 = c.prog == 100003 && c.vers == 4 && c.proc_ == 1;
    let Some((proto, _, _, pf)) = procs(c) else { cx.data(b.at(o)); info!(cx, "V{} {} {}", c.vers, proc_label(c), if rep { "Reply" } else { "Call" }); return Ok(()) };
    let r = b.at(o);
    let n = cx.layer(proto, r, r.len());
    let at = cx.info.len();
    if v4 { info!(cx, "V4 {}", if rep { "Reply" } else { "Call" }); } else { info!(cx, "V{} {} {}", c.vers, proc_label(c), if rep { "Reply" } else { "Call" }); }
    if let Some((f, _)) = reply { info_add!(cx, " (Call In {f})"); }
    let _ = at;
    cx.gen(&PVER, Value::U(c.vers as u64));
    if let Some(f) = pf { let k = cx.gen(f, Value::U(c.proc_ as u64)); if f.lookup(c.proc_ as u64).is_none() { label!(cx, k, "[{}: {} ({})]", f.label, proc_label(c), c.proc_); } }
    if proto as *const _ == &NFS as *const _ && !v4 { append!(cx, n, ", {} {}", proc_label(c), if rep { "Reply" } else { "Call" }); }
    if reply.is_some_and(|x| !x.1) || c.gss & 0x80 != 0 || c.gss >= 3 { return Ok(()); }
    // Integrity protection wraps the arguments in a length and a sequence number.
    let r = if c.gss == 2 { r.sub(8, (r.be32(0)? as usize).saturating_sub(4)) } else { r };
    if r.is_empty() { return Ok(()); }
    match (c.prog, c.vers) {
        (100000, _) => portmap(cx, r, c, rep, n), (100005, _) => mount(cx, r, c, rep),
        (100003, 2) => { let x = nfs2(cx, r, c.proc_, rep); tail(cx, n); x } (100003, 3) => { let x = nfs3(cx, r, c, rep); tail(cx, n); x } (100003, 4) => compound(cx, r, c, rep, n),
        _ => Ok(()),
    }
}
/// Copies the per-call detail of the Info column to the layer's title.
fn tail(cx: &mut Cx, n: N) {
    if !cx.full() { return; }
    let s = cx.info.clone();
    let s = s.split_once(" Call").map(|x| x.1).or_else(|| s.split_once("(Call In ").and_then(|x| x.1.split_once(')')).map(|x| x.1)).unwrap_or("");
    let s = if s.starts_with(", [") || s.contains(", [") { s } else { s.strip_prefix(',').unwrap_or(s) };
    append!(cx, n, "{s}");
}
fn portmap<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: &Call, rep: bool, n: N) -> R {
    let rpcb = |cx: &mut Cx<'a>, o: usize| -> R<usize> {
        cx.add(&PM_RPCB, b, o, 0, Value::None); cx.open(); cx.be(&PM_RPROG, b, o, 4)?; cx.be(&PM_RVER, b, o + 4, 4)?;
        let o = opq(cx, &PM_NETID, b, o + 8)?.1; let o = opq(cx, &PM_ADDR, b, o)?.1; let o = opq(cx, &PM_OWNER, b, o)?.1; cx.close(); Ok(o)
    };
    match (c.vers, c.proc_, rep) {
        (1 | 2, 3, false) | (2, 1 | 2, false) => {
            let p = cx.be(&PM_PROG, b, 0, 4)?; let v = cx.be(&PM_VER, b, 4, 4)?; let t = cx.be(&PM_PROTO, b, 8, 4)?; let k = cx.nodes.len().wrapping_sub(1);
            let ts = PM_PROTO.lookup(t).unwrap_or("Unknown"); if cx.full() { label!(cx, k, "Proto: {ts} ({t})"); }
            cx.be(&PM_PORT, b, 12, 4)?;
            if c.proc_ == 3 && c.vers == 2 { let nm = prog_name(p).unwrap_or("Unknown"); info_add!(cx, " {nm}({p}) V:{v} {ts}"); append!(cx, n, " GETPORT Call {nm}({p}) Version:{v} {ts}"); }
        }
        (1 | 2, 3, true) => { let p = cx.be(&PM_PORT, b, 0, 4)?; if c.vers == 2 { if p == 0 { info_add!(cx, " PROGRAM_NOT_AVAILABLE"); append!(cx, n, " GETPORT Reply PROGRAM_NOT_AVAILABLE"); } else { info_add!(cx, " Port:{p}"); append!(cx, n, " GETPORT Reply Port:{p}"); } } }
        (_, 1 | 2, true) => { cx.be(&PM_ANS, b, 0, 4)?; }
        (2, 4, true) => {
            let mut o = 0;
            while cx.be(&VF, b, o, 4)? == 1 {
                let (p, v) = (b.be32(o + 4)? as u64, b.be32(o + 8)?);
                text!(cx, b, o + 4, 16, "Map Entry: {} ({p}) V{v}", prog_name(p).unwrap_or("Unknown")); cx.open();
                cx.be(&PM_PROG, b, o + 4, 4)?; cx.be(&PM_VER, b, o + 8, 4)?; cx.be(&PM_PROTO, b, o + 12, 4)?; cx.be(&PM_PORT, b, o + 16, 4)?; cx.close(); o += 20;
            }
        }
        (2, 5, false) | (3 | 4, 5, false) | (4, 10, false) => { cx.be(&PM_PROG, b, 0, 4)?; cx.be(&PM_VER, b, 4, 4)?; cx.be(&PM_PROC, b, 8, 4)?; cx.be(&ARGL, b, 12, 4)?; opq(cx, &PM_ARGS, b, 12)?; }
        (2, 5, true) => { cx.be(&PM_PORT, b, 0, 4)?; opq(cx, &PM_RES, b, 4)?; }
        (3 | 4, 1..=3, false) | (4, 9 | 11, false) => { rpcb(cx, 0)?; }
        (3 | 4, 3, true) | (4, 9, true) => { opq(cx, &PM_UADDR, b, 0)?; }
        (3 | 4, 4, true) => { let mut o = 0; while cx.be(&VF, b, o, 4)? == 1 { o = rpcb(cx, o + 4)?; } }
        (3 | 4, 5, true) | (4, 10, true) => { let o = opq(cx, &PM_UADDR, b, 0)?.1; opq(cx, &PM_RES, b, o)?; }
        _ => {}
    }
    Ok(())
}
fn mount<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: &Call, rep: bool) -> R {
    match (c.proc_, rep) {
        (1 | 3 | 7, false) => { let (s, _) = opq(cx, &MN_PATH, b, 0)?; info_add!(cx, " {}", txt(s)); }
        (1, true) => {
            let s = cx.be(&MN_STAT, b, 0, 4)?;
            if s != 0 { match MN_STAT.lookup(s) { Some(x) => info_add!(cx, " Error:{x}"), None => info_add!(cx, " Error:Unknown (0x{s:08X})") } return Ok(()); }
            text!(cx, b, 4, 32, "fhandle"); cx.open(); let o = if c.vers == 3 { fh3(cx, b, 4)?.1 } else { fh2(cx, b, 4)?; 36 }; cx.close();
            if c.vers == 3 { let n = cx.be(&MN_FLAVS, b, o, 4)?; for i in 0..n as usize { cx.be(&MN_FLAV, b, o + 4 + i * 4, 4)?; } }
        }
        (2, true) => {
            let mut o = 0;
            while cx.be(&VF, b, o, 4)? == 1 { let k = cx.add(&MN_DE, b, o + 4, 0, Value::None); cx.open(); let (h, p) = opq(cx, &MN_DH, b, o + 4)?; let (d, p) = opq(cx, &MN_DD, b, p)?; cx.close(); label!(cx, k, "Mount List Entry: {}:{}", txt(h), txt(d)); cx.set_len(k, p - o - 4); o = p; }
        }
        (5 | 6, true) => {
            let mut o = 0;
            while cx.be(&VF, b, o, 4)? == 1 {
                let k = cx.add(&MN_EE, b, o + 4, 0, Value::None); cx.open();
                let (d, mut p) = opq(cx, &MN_ED, b, o + 4)?; label!(cx, k, "Export List Entry: {} -> ", txt(d));
                let g = cx.add(&MN_EGS, b, p, 0, Value::None); cx.open(); let mut first = true;
                while cx.be(&VF, b, p, 4)? == 1 { let (s, e) = opq(cx, &MN_EG, b, p + 4)?; append!(cx, k, "{}{}", if first { "" } else { " " }, txt(s)); first = false; p = e; }
                if first { label!(cx, g, "Groups: empty"); }
                cx.close(); cx.close(); cx.set_len(k, p - o); o = p + 4;
            }
        }
        (7, true) => { cx.be(&MN_P1, b, 0, 4)?; for (i, f) in [&MN_P2, &MN_P3, &MN_P4, &MN_P5, &MN_P6].into_iter().enumerate() { cx.be(f, b, 6 + i * 4, 2)?; } cx.be(&MN_P7, b, 27, 1)?; cx.be(&MN_P8, b, 34, 2)?; }
        _ => {}
    }
    Ok(())
}

fn hash(d: &[u8]) -> u32 { crc32(d) }
fn fh2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<u32> { let d = b.bytes(o, 32)?; let h = hash(d); cx.gen(&FHH, Value::U(h as u64)); cx.bytes(&FH, b, o, 32)?; Ok(h) }
fn fh3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(u32, usize)> {
    let l = cx.be(&FHL, b, o, 4)? as usize; let d = b.bytes(o + 4, l)?; let h = hash(d);
    if l > 0 { cx.gen(&FHH, Value::U(h as u64)); cx.bytes(&FH, b, o + 4, l)?; }
    Ok((h, o + 4 + pad(l)))
}
fn stamp<'a>(cx: &mut Cx<'a>, f: [&'static Field; 3], b: Buf<'a>, o: usize, mul: i64) -> R<usize> {
    let (s, n) = (b.be32(o)? as i64, b.be32(o + 4)? as i64);
    unix_time(cx, f[0], b, o, s, n * mul, 8); cx.open(); cx.be(f[1], b, o, 4)?; cx.be(f[2], b, o + 4, 4)?; cx.close();
    Ok(o + 8)
}
fn mode2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.be(&MODE2, b, o, 4)?; cx.open();
    cx.bits(&MNAME, b, o, 4, 0xe000)?;
    cx.flags(b, o, 4, &[(&M2_SU, 0x800), (&M2_SG, 0x400), (&M2_ST, 0x200), (&M2_RU, 0x100), (&M2_WU, 0x80), (&M2_XU, 0x40), (&M2_RG, 0x20), (&M2_WG, 0x10), (&M2_XG, 8), (&M2_RO, 4), (&M2_WO, 2), (&M2_XO, 1)])?;
    cx.close(); Ok(())
}
fn mode3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    cx.be(&MODE3, b, o, 4)?; cx.open();
    cx.flags(b, o, 4, &[(&M3_SU, 0x800), (&M3_SG, 0x400), (&M3_ST, 0x200), (&M3_RU, 0x100), (&M3_WU, 0x80), (&M3_XU, 0x40), (&M3_RG, 0x20), (&M3_WG, 0x10), (&M3_XG, 8), (&M3_RO, 4), (&M3_WO, 2), (&M3_XO, 1)])?;
    cx.close(); Ok(())
}
fn attr2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    text!(cx, b, o, 68, "attributes"); cx.open();
    cx.be(&FTYPE2, b, o, 4)?; mode2(cx, b, o + 4)?;
    for (i, f) in [&A2_NLINK, &A2_UID, &A2_GID, &A2_SIZE, &A2_BS, &A2_RDEV, &A2_BLK, &A2_FSID, &A2_FID].into_iter().enumerate() { cx.be(f, b, o + 8 + i * 4, 4)?; }
    stamp(cx, [&ATIME, &ATS, &ATU], b, o + 44, 1000)?; stamp(cx, [&MTIME, &MTS, &MTU], b, o + 52, 1000)?; stamp(cx, [&CTIME, &CTS, &CTU], b, o + 60, 1000)?;
    cx.close(); Ok(())
}
fn sattr2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    text!(cx, b, o, 32, "attributes"); cx.open();
    for (i, f) in [&MODE2, &A2_UID, &A2_GID, &A2_SIZE].into_iter().enumerate() {
        if b.be32(o + i * 4)? == u32::MAX { cx.be(f, b, o + i * 4, 4)?; let k = cx.nodes.len().wrapping_sub(1); if cx.full() { label!(cx, k, "{}: no value", f.label); } }
        else if i == 0 { mode2(cx, b, o)?; } else { cx.be(f, b, o + i * 4, 4)?; }
    }
    for (i, f) in [[&ATIME, &ATS, &ATU], [&MTIME, &MTS, &MTU]].into_iter().enumerate() {
        let p = o + 16 + i * 8;
        if b.be32(p)? == u32::MAX { let k = cx.add(f[0], b, p, 8, Value::T(u32::MAX as i64 * 1_000_000_000)); label!(cx, k, "{}: no value", f[0].label); } else { stamp(cx, f, b, p, 1000)?; }
    }
    cx.close(); Ok(())
}
/// Directory handle plus name.
fn dirop<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, label: &str, v2: bool) -> R<(u32, String, usize)> {
    text!(cx, b, o, 0, "{label}"); cx.open(); text!(cx, b, o, 32, "dir"); cx.open();
    let (h, o) = if v2 { (fh2(cx, b, o)?, o + 32) } else { fh3(cx, b, o)? }; cx.close();
    let (s, o) = opq(cx, &NAME, b, o)?; cx.close();
    Ok((h, txt(s), o))
}
fn hidden<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { let v = b.be32(o)? as u64; let k = cx.add(&ST, b, o, 4, Value::U(v)); cx.hide(k); Ok(()) }
fn nfs2<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: u32, rep: bool) -> R {
    let file = |cx: &mut Cx<'a>, l: &str| -> R<u32> { text!(cx, b, 0, 32, "{l}"); cx.open(); let h = fh2(cx, b, 0)?; cx.close(); Ok(h) };
    if !rep {
        match p {
            1 | 2 | 5 | 6 | 8 | 16 | 17 => {
                let h = file(cx, if p == 16 { "dir" } else { "file" })?; info_add!(cx, ", FH: 0x{h:08x}");
                match p {
                    2 => sattr2(cx, b, 32)?,
                    6 => { let (o, c, t) = (cx.be(&R2_OFF, b, 32, 4)?, cx.be(&R2_CNT, b, 36, 4)?, cx.be(&R2_TOT, b, 40, 4)?); info_add!(cx, " Offset: {o} Count: {c} TotalCount: {t}"); }
                    8 => { let (g, o, t) = (cx.be(&W2_BEG, b, 32, 4)?, cx.be(&W2_OFF, b, 36, 4)?, cx.be(&W2_TOT, b, 40, 4)?); info_add!(cx, " BeginOffset: {g} Offset: {o} TotalCount: {t}"); opq(cx, &DATA_, b, 44)?; }
                    16 => { cx.be(&RD_CK, b, 32, 4)?; cx.be(&RD_CNT, b, 36, 4)?; }
                    _ => {}
                }
            }
            4 | 9 | 10 | 14 | 15 => { let (h, s, o) = dirop(cx, b, 0, "where", true)?; info_add!(cx, ", DH: 0x{h:08x}/{s}"); if matches!(p, 9 | 14) { sattr2(cx, b, o)?; } }
            11 => { let (h, s, o) = dirop(cx, b, 0, "from", true)?; let (h2, s2, _) = dirop(cx, b, o, "to", true)?; info_add!(cx, ", From DH: 0x{h:08x}/{s} To DH: 0x{h2:08x}/{s2}"); }
            12 => { let h = file(cx, "from")?; let (h2, s2, _) = dirop(cx, b, 32, "to", true)?; info_add!(cx, ", From DH: 0x{h:08x} To DH: 0x{h2:08x}/{s2}"); }
            13 => { let (h, s, o) = dirop(cx, b, 0, "from", true)?; let (t, o) = opq(cx, &SYMTO, b, o)?; info_add!(cx, ", From DH: 0x{h:08x}/{s} To {}", txt(t)); sattr2(cx, b, o)?; }
            _ => {}
        }
        return Ok(());
    }
    if matches!(p, 0 | 3 | 7) || p > 17 { return Ok(()); }
    let s = cx.be(&ST2, b, 0, 4)?; hidden(cx, b, 0)?;
    if s != 0 { match ST2.lookup(s) { Some(x) => info_add!(cx, " Error: {x}"), None => info_add!(cx, " Error: Unknown") } return Ok(()); }
    match p {
        1 | 2 | 8 => attr2(cx, b, 4)?,
        4 | 9 | 14 => { text!(cx, b, 4, 32, "file"); cx.open(); let h = fh2(cx, b, 4)?; cx.close(); info_add!(cx, ", FH: 0x{h:08x}"); attr2(cx, b, 36)?; }
        5 => { let (s, _) = opq(cx, &RLINK, b, 4)?; info_add!(cx, " Path: {}", txt(s)); }
        6 => { attr2(cx, b, 4)?; opq(cx, &DATA_, b, 72)?; }
        16 => {
            let mut o = 4;
            while cx.be(&VF, b, o, 4)? == 1 {
                let k = cx.add(&RD_E, b, o + 4, 0, Value::None); cx.open(); let i = cx.be(&RD_EF, b, o + 4, 4)?; let (s, e) = opq(cx, &RD_EN, b, o + 8)?; cx.be(&RD_EC, b, e, 4)?; cx.close();
                label!(cx, k, "Entry: file ID {i}, name {}", txt(s)); o = e + 4;
            }
            cx.be(&RD_EOF, b, o + 4, 4)?;
        }
        17 => for (i, f) in [&SF_T, &SF_B, &SF_BL, &SF_BF, &SF_BA].into_iter().enumerate() { cx.be(f, b, 4 + i * 4, 4)?; },
        _ => {}
    }
    Ok(())
}
fn sattr3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, name: &str) -> R<usize> {
    text!(cx, b, o, 0, "{name}"); cx.open();
    for (i, n) in ["mode", "uid", "gid", "size", "atime", "mtime"].into_iter().enumerate() {
        let v = b.be32(o)?;
        let s = if i < 4 { ["no value", "value follows"].get(v as usize) } else { ["don't change", "set to server time", "set to client time"].get(v as usize) }.unwrap_or(&"Unknown");
        text!(cx, b, o, 4, "{n}: {s}"); cx.open(); cx.be(&SETIT, b, o, 4)?; let k = cx.nodes.len().wrapping_sub(1); if cx.full() && i > 3 { label!(cx, k, "set_it: {s} ({v})"); } o += 4;
        match (i, v) { (0, 1) => { mode3(cx, b, o)?; o += 4; } (1, 1) => { cx.be(&UID3, b, o, 4)?; o += 4; } (2, 1) => { cx.be(&GID3, b, o, 4)?; o += 4; } (3, 1) => { cx.be(&SETSZ, b, o, 8)?; o += 8; } (4, 2) => o = stamp(cx, [&ATIME, &ATS, &ATN], b, o, 1)?, (5, 2) => o = stamp(cx, [&MTIME, &MTS, &MTN], b, o, 1)?, _ => {} }
        cx.close();
    }
    cx.close(); Ok(o)
}
fn attr_tail(b: Buf, o: usize) -> R<String> { Ok(format!("  {} mode: {:04o} uid: {} gid: {}", FT3.lookup(b.be32(o)? as u64).unwrap_or("Unknown"), b.be32(o + 4)? & 0xfff, b.be32(o + 12)?, b.be32(o + 16)?)) }
fn attr3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, name: &str) -> R<usize> {
    text!(cx, b, o, 84, "{name}{}", attr_tail(b, o)?); cx.open();
    cx.be(&FT3, b, o, 4)?; mode3(cx, b, o + 4)?; cx.be(&A3_NL, b, o + 8, 4)?; cx.be(&A3_UID, b, o + 12, 4)?; cx.be(&A3_GID, b, o + 16, 4)?; cx.be(&A3_SIZE, b, o + 20, 8)?; cx.be(&A3_USED, b, o + 28, 8)?;
    rdev(cx, b, o + 36, "rdev")?; cx.be(&A3_FSID, b, o + 44, 8)?; cx.be(&A3_FID, b, o + 52, 8)?;
    stamp(cx, [&ATIME, &ATS, &ATN], b, o + 60, 1)?; stamp(cx, [&MTIME, &MTS, &MTN], b, o + 68, 1)?; stamp(cx, [&CTIME, &CTS, &CTN], b, o + 76, 1)?;
    cx.close(); Ok(o + 84)
}
fn rdev<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: &str) -> R { text!(cx, b, o, 8, "{n}: {},{}", b.be32(o)?, b.be32(o + 4)?); cx.open(); cx.be(&SD1, b, o, 4)?; cx.be(&SD2, b, o + 4, 4)?; cx.close(); Ok(()) }
fn post<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, name: &str) -> R<usize> {
    let v = b.be32(o)?;
    let k = text!(cx, b, o, if v == 1 { 88 } else { 4 }, "{name}"); if v == 1 { let t = attr_tail(b, o + 4)?; append!(cx, k, "{t}"); } cx.open();
    cx.be(&AFOL, b, o, 4)?; let o = if v == 1 { attr3(cx, b, o + 4, "attributes")? } else { o + 4 }; cx.close(); Ok(o)
}
fn wcc<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, name: &str) -> R<usize> {
    text!(cx, b, o, 0, "{name}"); cx.open(); text!(cx, b, o, 0, "before"); cx.open();
    let mut p = o + 4;
    if cx.be(&AFOL, b, o, 4)? == 1 { text!(cx, b, p, 24, "attributes"); cx.open(); cx.be(&WCCSZ, b, p, 8)?; p = stamp(cx, [&MTIME, &MTS, &MTN], b, p + 8, 1)?; p = stamp(cx, [&CTIME, &CTS, &CTN], b, p, 1)?; cx.close(); }
    cx.close(); let e = post(cx, b, p, "after")?; cx.close(); Ok(e)
}
static ACC: [(&Field, &Field, u64, &str); 6] = [(&AC_R, &AS_R, 1, "RD"), (&AC_L, &AS_L, 2, "LU"), (&AC_M, &AS_M, 4, "MD"), (&AC_E, &AS_E, 8, "XT"), (&AC_D, &AS_D, 16, "DL"), (&AC_X, &AS_X, 32, "XE")];
fn access_names(m: u64) -> String { ACC.iter().filter(|a| m & a.2 != 0).map(|a| a.3).collect::<Vec<_>>().join(" ") }
fn access<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, chk: Option<u64>, v4: bool) -> R<usize> {
    let bits = |cx: &mut Cx<'a>, o: usize, m: u64, sup: bool, q: bool| { cx.open(); for a in &ACC { if m & a.2 != 0 { let f = if sup { a.1 } else { a.0 }; let v = b.d[o + 3] as u64; cx.bits_of(f, b, o + 3, 1, a.2, v); let k = cx.nodes.len().wrapping_sub(1); if q && cx.full() { label!(cx, k, "{}: allowed?", f.label); } } } cx.close(); };
    let Some(m) = chk else { let v = cx.be(&ACHK, b, o, 4)?; bits(cx, o, v, false, true); info_add!(cx, ", [Check: {}]", access_names(v)); return Ok(o + 4) };
    let mut p = o; let mut sup = m;
    if v4 { sup = cx.be(&ASUPP, b, o, 4)?; bits(cx, o, m, true, false); p += 4; if m & !sup & 63 != 0 { info_add!(cx, ", [NOT Supported: {}]", access_names(m & !sup)); } }
    let v = cx.be(&ARIGHT, b, p, 4)?; let m = m & sup; bits(cx, p, m, false, false);
    if m & !v != 0 { info_add!(cx, ", [Access Denied: {}]", access_names(m & !v)); }
    if m & v != 0 { info_add!(cx, ", [Allowed: {}]", access_names(m & v)); }
    Ok(p + 4)
}
fn nfs3<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: &Call, rep: bool) -> R {
    let p = c.proc_;
    let file = |cx: &mut Cx<'a>, o: usize, l: &str| -> R<(u32, usize)> { text!(cx, b, o, 0, "{l}"); cx.open(); let r = fh3(cx, b, o)?; cx.close(); Ok(r) };
    if !rep {
        match p {
            1 | 2 | 4 | 5 | 6 | 7 | 16..=21 => {
                let (h, o) = file(cx, 0, match p { 6 | 7 | 21 => "file", 16 | 17 => "dir", _ => "object" })?; info_add!(cx, ", FH: 0x{h:08x}");
                match p {
                    2 => { let o = sattr3(cx, b, o, "new_attributes")?; let v = b.be32(o)?; text!(cx, b, o, 4, "guard: {}", GUARD.lookup(v as u64).unwrap_or("Unknown")); cx.open(); cx.be(&GUARD, b, o, 4)?; if v == 1 { stamp(cx, [&CTIME, &CTS, &CTN], b, o + 4, 1)?; } cx.close(); }
                    4 => { access(cx, b, o, None, false)?; }
                    6 | 7 | 21 => {
                        let f = cx.be(&OFF3, b, o, 8)?; let n = cx.be(&CNT3, b, o + 8, 4)?;
                        if p != 21 { info_add!(cx, " Offset: {f} Len: {n}"); }
                        if p == 7 { let s = cx.be(&STABLE, b, o + 12, 4)?; info_add!(cx, " {}", STABLE.lookup(s).unwrap_or("Unknown")); opq(cx, &DATA_, b, o + 16)?; }
                    }
                    16 | 17 => { cx.be(&CK3, b, o, 8)?; verf(cx, b, o + 8)?; if p == 16 { cx.be(&CNT3, b, o + 16, 4)?; } else { cx.be(&DCNT, b, o + 16, 4)?; cx.be(&MCNT, b, o + 20, 4)?; } }
                    _ => {}
                }
            }
            3 | 8..=13 => {
                let (h, s, o) = dirop(cx, b, 0, if p == 3 { "what" } else if p > 11 { "object" } else { "where" }, false)?;
                match p { 10 => info_add!(cx, ", From DH: 0x{h:08x}/{s} To "), 11 => info_add!(cx, ", FH: 0x{h:08x}/{s}"), _ => info_add!(cx, ", DH: 0x{h:08x}/{s}") }
                match p {
                    8 => { let m = cx.be(&CMODE, b, o, 4)?; info_add!(cx, " Mode: {}", CMODE.lookup(m).unwrap_or("Unknown")); if m < 2 { sattr3(cx, b, o + 4, "obj_attributes")?; } else if m == 2 { verf(cx, b, o + 4)?; } }
                    9 => { sattr3(cx, b, o, "attributes")?; }
                    10 => { text!(cx, b, o, 0, "symlink"); cx.open(); let o = sattr3(cx, b, o, "symlink_attributes")?; let (t, _) = opq(cx, &SYMTO, b, o)?; cx.close(); info_add!(cx, "{}", txt(t)); }
                    11 => { let t = cx.be(&TYPE3, b, o, 4)?; info_add!(cx, " {}", TYPE3.lookup(t).unwrap_or("Unknown")); if matches!(t, 3 | 4 | 6 | 7) { let o = sattr3(cx, b, o + 4, if t < 5 { "dev_attributes" } else { "pipe_attributes" })?; if t < 5 { rdev(cx, b, o, "spec")?; } } }
                    _ => {}
                }
            }
            14 => { let (h, s, o) = dirop(cx, b, 0, "from", false)?; let (h2, s2, _) = dirop(cx, b, o, "to", false)?; info_add!(cx, ", From DH: 0x{h:08x}/{s} To DH: 0x{h2:08x}/{s2}"); }
            15 => { let (h, o) = file(cx, 0, "file")?; let (h2, s2, _) = dirop(cx, b, o, "link", false)?; info_add!(cx, ", From DH: 0x{h:08x} To DH: 0x{h2:08x}/{s2}"); }
            _ => {}
        }
        return Ok(());
    }
    if p == 0 || p > 21 { return Ok(()); }
    let s = cx.be(&ST3, b, 0, 4)?; hidden(cx, b, 0)?;
    if s != 0 {
        match ST3.lookup(s) { Some(x) => info_add!(cx, " Error: {x}"), None => info_add!(cx, " Error: Unknown error: {s}") }
        if b.len() <= 4 { return Ok(()); }
        match p { 3 => { post(cx, b, 4, "dir_attributes")?; } 2 | 7..=13 | 21 => { wcc(cx, b, 4, match p { 2 => "obj_wcc", 7 | 21 => "file_wcc", _ => "dir_wcc" })?; } 14 => { let o = wcc(cx, b, 4, "fromdir_wcc")?; wcc(cx, b, o, "todir_wcc")?; } 15 => { let o = post(cx, b, 4, "file_attributes")?; wcc(cx, b, o, "linkdir_wcc")?; } 4..=6 | 16..=20 => { post(cx, b, 4, "obj_attributes")?; } _ => {} }
        return Ok(());
    }
    match p {
        1 => { let t = attr_tail(b, 4)?; info_add!(cx, "{t}"); attr3(cx, b, 4, "obj_attributes")?; }
        2 => { wcc(cx, b, 4, "obj_wcc")?; }
        3 => { let (h, o) = file(cx, 4, "object")?; info_add!(cx, ", FH: 0x{h:08x}"); let o = post(cx, b, o, "obj_attributes")?; post(cx, b, o, "dir_attributes")?; }
        4 => { let o = post(cx, b, 4, "obj_attributes")?; access(cx, b, o, Some(c.chk as u64), false)?; }
        5 => { let o = post(cx, b, 4, "symlink_attributes")?; let (s, _) = opq(cx, &RLINK, b, o)?; info_add!(cx, " Path: {}", txt(s)); }
        6 => { let o = post(cx, b, 4, "file_attributes")?; let n = cx.be(&CNT3, b, o, 4)?; info_add!(cx, " Len: {n}"); cx.be(&REOF, b, o + 4, 4)?; opq(cx, &DATA_, b, o + 8)?; }
        7 => { let o = wcc(cx, b, 4, "file_wcc")?; let n = cx.be(&CNT3, b, o, 4)?; let s = cx.be(&COMMITD, b, o + 4, 4)?; info_add!(cx, " Len: {n} {}", COMMITD.lookup(s).unwrap_or("Unknown")); verf(cx, b, o + 8)?; }
        8..=11 => { text!(cx, b, 4, 4, "obj"); cx.open(); let mut o = 8; if cx.be(&HFOL, b, 4, 4)? == 1 { o = file(cx, 8, "handle")?.1; } cx.close(); let o = post(cx, b, o, "obj_attributes")?; wcc(cx, b, o, "dir_wcc")?; }
        12 | 13 => { wcc(cx, b, 4, "dir_wcc")?; }
        14 => { let o = wcc(cx, b, 4, "fromdir_wcc")?; wcc(cx, b, o, "todir_wcc")?; }
        15 => { let o = post(cx, b, 4, "file_attributes")?; wcc(cx, b, o, "linkdir_wcc")?; }
        16 | 17 => {
            let mut o = post(cx, b, 4, "dir_attributes")?; verf(cx, b, o)?; o += 8;
            while cx.be(&VF, b, o, 4)? == 1 {
                let k = cx.add(&RD_E, b, o + 4, 0, Value::None); cx.open();
                cx.be(if p == 16 { &E3_F } else { &EP_F }, b, o + 4, 8)?; let (s, e) = opq(cx, if p == 16 { &E3_N } else { &EP_N }, b, o + 12)?; cx.be(if p == 16 { &E3_C } else { &EP_C }, b, e, 8)?; o = e + 8;
                if p == 17 { o = post(cx, b, o, "name_attributes")?; text!(cx, b, o, 4, "name_handle"); cx.open(); let v = cx.be(&HFOL, b, o, 4)?; o += 4; if v == 1 { o = file(cx, o, "handle")?.1; } cx.close(); }
                cx.close(); let s = txt(s); label!(cx, k, "Entry: name {s}"); info_add!(cx, " {s}");
            }
            cx.be(&RD_EOF, b, o + 4, 4)?;
        }
        18 => { let o = post(cx, b, 4, "obj_attributes")?; for (i, f) in [&FS1, &FS2, &FS3, &FS4, &FS5, &FS6].into_iter().enumerate() { cx.be(f, b, o + i * 8, 8)?; } cx.be(&FS7, b, o + 48, 4)?; }
        19 => {
            let o = post(cx, b, 4, "obj_attributes")?; for (i, f) in [&FI1, &FI2, &FI3, &FI4, &FI5, &FI6, &FI7].into_iter().enumerate() { cx.be(f, b, o + i * 4, 4)?; }
            cx.be(&FI8, b, o + 28, 8)?; cx.add(&DTIME, b, o + 36, 8, Value::D(b.be32(o + 36)? as i64 * 1_000_000_000 + b.be32(o + 40)? as i64)); cx.open(); cx.be(&DTS, b, o + 36, 4)?; cx.be(&DTN, b, o + 40, 4)?; cx.close();
            cx.be(&FIP, b, o + 44, 4)?; cx.open(); cx.flags(b, o + 44, 4, &[(&FIP_S, 16), (&FIP_P, 8), (&FIP_Y, 2), (&FIP_H, 1)])?; cx.close();
        }
        20 => { let o = post(cx, b, 4, "obj_attributes")?; for (i, f) in [&PC1, &PC2, &PC3, &PC4, &PC5, &PC6].into_iter().enumerate() { cx.be(f, b, o + i * 4, 4)?; } }
        21 => { let o = wcc(cx, b, 4, "file_wcc")?; verf(cx, b, o)?; }
        _ => {}
    }
    Ok(())
}
fn verf<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { cx.bytes(&VERF, b, o, 8)?; Ok(()) }

/// One XDR item of an NFSv4 operation.
enum S { U(&'static Field), H(&'static Field), O(&'static Field), Raw(&'static Field, usize), Fh, Sid, Attrs, Map, Cinfo, Owner(&'static Field), Chan, Impl }
use S::*;
fn args(op: u32) -> Option<&'static [S]> {
    Some(match op {
        9 => const { &[Map] }, 10 | 16 | 23 | 24 | 31 | 32 | 27 | 10044 => const { &[] }, 22 => const { &[Fh] }, 15 | 28 | 33 => const { &[O(&COMP)] }, 11 => const { &[O(&COMP)] }, 29 => const { &[O(&COMP), O(&COMP)] },
        4 => const { &[U(&SEQID), Sid] }, 5 => const { &[H(&OFF4), U(&CNT4)] }, 7 | 30 | 57 => const { &[H(&CLIENT)] }, 8 | 45 => const { &[Sid] }, 17 | 37 => const { &[Attrs] }, 19 => const { &[U(&O_WAD)] }, 20 => const { &[Sid, U(&SEQID)] }, 21 => const { &[Sid, U(&SEQID), U(&O_ACC), U(&O_DENY)] },
        25 => const { &[Sid, H(&OFF4), U(&CNT4)] }, 26 => const { &[H(&CK4), H(&CKV4), U(&DCNT4), U(&MCNT4), Map] }, 34 => const { &[Sid, Attrs] }, 36 => const { &[H(&CLIENT), H(&VERF4)] }, 39 => const { &[Owner(&LKO)] }, 13 => const { &[U(&LKT), H(&OFF4), H(&LEN4), Owner(&LKO)] }, 14 => const { &[U(&LKT), U(&SEQID), Sid, H(&OFF4), H(&LEN4)] },
        44 => const { &[Raw(&SESS, 16)] }, 53 => const { &[Raw(&SESS, 16), U(&SEQID), U(&SLOT), U(&HSLOT), U(&CACHE)] }, 58 => const { &[U(&RCO)] }, 52 => const { &[U(&SISTY)] }, 43 => const { &[H(&CLIENT), U(&SEQID), U(&CS_FL), Chan, Chan, U(&CBPROG)] },
        50 => const { &[U(&LAVAIL), U(&LTYPE), U(&IOMODE), H(&OFF4), H(&LEN4), H(&MINLEN), Sid, U(&MCNT4)] }, 59 | 62 => const { &[Sid, H(&OFF4), H(&LEN4)] },
        _ => return None,
    })
}
fn results(op: u32) -> Option<&'static [S]> {
    Some(match op {
        7 | 8 | 15 | 16 | 17 | 19 | 22 | 23 | 24 | 30 | 31 | 32 | 36 | 37 | 39 | 44 | 45 | 57 | 58 | 59 | 62 | 13 | 10044 => const { &[] },
        4 | 12 | 14 | 20 | 21 => const { &[Sid] }, 5 => const { &[H(&VERF4)] }, 6 => const { &[Cinfo, Map] }, 9 => const { &[Attrs] }, 10 => const { &[Fh] }, 11 | 28 => const { &[Cinfo] }, 29 => const { &[Cinfo, Cinfo] }, 25 => const { &[U(&EOF4), O(&DATA_)] }, 27 => const { &[O(&LTXT)] },
        35 => const { &[H(&CLIENT), H(&VERF4)] }, 38 => const { &[U(&CNT4), U(&STAB4), H(&VERF4)] }, 34 => const { &[Map] }, 43 => const { &[Raw(&SESS, 16), U(&SEQID), U(&CS_FL), Chan, Chan] }, 53 => const { &[Raw(&SESS, 16), U(&SEQID), U(&SLOT), U(&HSLOT), U(&TSLOT), U(&SQF)] },
        _ => return None,
    })
}
fn sidhash(d: &[u8]) -> u16 { let mut r = 0xffffu16; for b in d { r ^= *b as u16; for _ in 0..8 { r = if r & 1 == 1 { r >> 1 ^ 0x8408 } else { r >> 1 }; } } !r }
fn sid<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(u16, usize)> {
    let d = b.bytes(o, 16)?; let h = sidhash(d);
    text!(cx, b, o, 16, "StateID"); cx.open(); let k = cx.add(&SID, b, o, 16, Value::Y(d)); cx.hide(k); cx.gen(&SIDH, Value::U(h as u64)); cx.be(&SIDS, b, o, 4)?; cx.bytes(&SIDO, b, o + 4, 12)?; cx.gen(&SIDOH, Value::U(hash(&d[4..]) as u64)); cx.close();
    Ok((h, o + 16))
}
/// Attribute bitmap; with `vals`, each attribute's value follows from that offset.
fn bitmap<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, vals: Option<Buf<'a>>) -> R<usize> {
    let n = b.be32(o)? as usize;
    if n > 16 { return Err(Short); }
    let mut p = 0; let mut ok = true;
    for w in 0..n {
        let q = o + 4 + w * 4;
        if b.be32(q)? == 0 { continue; }
        let m = cx.be(&AMASK, b, q, 4)?; let k = cx.nodes.len().wrapping_sub(1);
        let bits: Vec<u64> = (0..32).filter(|i| m >> i & 1 == 1).map(|i| w as u64 * 32 + i).collect();
        if cx.full() { let s = bits.iter().map(|a| attr_name(*a).unwrap_or("Unknown")).collect::<Vec<_>>().join(", "); label!(cx, k, "Attr mask{}: 0x{m:08x}{}{s}{}", if n > 1 { format!("[{w}]") } else { String::new() }, if s.is_empty() { "" } else { " (" }, if s.is_empty() { "" } else { ")" }); }
        cx.open(); let k = cx.add(&ACOUNT, b, q, 4, Value::U(bits.len() as u64)); cx.hide(k);
        for a in bits {
            let k = cx.add(&ATTR, b, q, 4, Value::U(a)); label!(cx, k, "{}: {} ({a})", if a < 12 || a == 19 { "reqd_attr" } else { "reco_attr" }, attr_name(a).unwrap_or("Unknown"));
            if let (Some(v), true) = (vals, ok) { cx.open(); match attr4(cx, v, p, a)? { Some(e) => p = e, None => ok = false } cx.close(); }
        }
        cx.close();
    }
    Ok(o + 4 + n * 4)
}
fn attr4<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, a: u64) -> R<Option<usize>> {
    let (f, w): (&'static Field, usize) = match a {
        0 | 75 => return bitmap(cx, b, o, None).map(Some),
        1 => (&FT4, 4), 2 => (&A4_FHX, 4), 3 => (&CHID, 8), 4 => (&A4_SIZE, 8), 5 => (&A4_LINK, 4), 6 => (&A4_SYM, 4), 7 => (&A4_NA, 4), 9 => (&A4_UH, 4), 10 => (&A4_LEASE, 4), 11 => (&ST4, 4), 13 => (&A4_ACLS, 4), 14 => (&A4_AR, 4), 15 => (&A4_CST, 4), 16 => (&A4_CI, 4), 17 => (&A4_CP, 4), 18 => (&A4_CR, 4),
        20 => (&A4_FID, 8), 21 => (&A4_FA, 8), 22 => (&A4_FF, 8), 23 => (&A4_FT, 8), 25 => (&A4_HI, 4), 26 => (&A4_HO, 4), 27 => (&A4_MFS, 8), 28 => (&A4_ML, 4), 29 => (&A4_MN, 4), 30 => (&A4_MR, 8), 31 => (&A4_MW, 8), 34 => (&A4_NT, 4), 35 => (&A4_NL, 4), 38 => (&A4_QH, 8), 39 => (&A4_QS, 8), 40 => (&A4_QU, 8), 42 => (&A4_SA, 8), 43 => (&A4_SF, 8), 44 => (&A4_ST, 8), 45 => (&A4_SU, 8), 46 => (&A4_SY, 4), 55 => (&A4_MNT, 8),
        8 => { text!(cx, b, o, 16, "fattr4_fsid"); cx.open(); cx.be(&A4_MAJ, b, o, 8)?; cx.be(&A4_MIN, b, o + 8, 8)?; cx.close(); return Ok(Some(o + 16)); }
        12 => { let n = cx.be(&NACE, b, o, 4)?; let mut p = o + 4; for i in 0..n { p = ace(cx, b, p, Some(i + 1))?; } return Ok(Some(p)); }
        19 => return fh3(cx, b, o).map(|x| Some(x.1)),
        32 => return opq(cx, &A4_MIME, b, o).map(|x| Some(x.1)), 36 => return opq(cx, &A4_OWN, b, o).map(|x| Some(x.1)), 37 => return opq(cx, &A4_GRP, b, o).map(|x| Some(x.1)),
        33 => { mode2(cx, b, o)?; return Ok(Some(o + 4)); }
        41 => { cx.be(&SD1, b, o, 4)?; cx.be(&SD2, b, o + 4, 4)?; return Ok(Some(o + 8)); }
        47 | 49..=53 => { cx.be(&T4S, b, o, 8)?; cx.be(&T4N, b, o + 8, 4)?; return Ok(Some(o + 12)); }
        48 | 54 => { if cx.be(&SETIT, b, o, 4)? == 1 { cx.be(&T4S, b, o + 4, 8)?; cx.be(&T4N, b, o + 12, 4)?; return Ok(Some(o + 16)); } return Ok(Some(o + 4)); }
        _ => return Ok(None),
    };
    cx.be(f, b, o, w)?;
    Ok(Some(o + w))
}
fn ace<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, i: Option<u64>) -> R<usize> {
    let t = cx.be(&ACED, b, o, 4)?; let k = cx.nodes.len().wrapping_sub(1); if cx.full() { label!(cx, k, "{}ACE Type: {} ({t})", i.map_or(String::new(), |i| format!("{i}. ")), ACED.lookup(t).unwrap_or("Unknown")); }
    cx.open(); cx.be(&ACEF, b, o + 4, 4)?; cx.be(&ACEM, b, o + 8, 4)?; let e = opq(cx, &WHO, b, o + 12)?.1; cx.close(); Ok(e)
}
fn attrs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> {
    let v = o + 4 + b.be32(o)?.min(16) as usize * 4; let l = b.be32(v)? as usize;
    bitmap(cx, b, o, Some(b.sub(v + 4, l)))?;
    Ok(v + 4 + pad(l))
}
#[derive(Default)]
struct Cur { sid: u16, off: u64, len: u64, cnt: u64, names: [String; 2], n: usize, cid: u64 }
fn walk<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, s: &[S], c: &mut Cur) -> R<usize> {
    for x in s {
        match *x {
            U(f) => { let v = cx.be(f, b, o, 4)?; if std::ptr::eq(f, &CNT4) { c.cnt = v; } if std::ptr::eq(f, &STAB4) { let k = cx.nodes.len().wrapping_sub(1); if cx.full() { label!(cx, k, "committed: {} ({v})", STAB4.lookup(v).unwrap_or("Unknown")); } } o += 4; }
            H(f) => { let v = cx.be(f, b, o, 8)?; if std::ptr::eq(f, &OFF4) { c.off = v; } if std::ptr::eq(f, &LEN4) { c.len = v; } if std::ptr::eq(f, &CLIENT) { c.cid = v; } o += 8; }
            O(f) => { let (s, e) = opq(cx, f, b, o)?; if c.n < 2 { c.names[c.n] = txt(s); c.n += 1; } o = e; }
            Raw(f, n) => { cx.bytes(f, b, o, n)?; o += n; }
            Fh => { text!(cx, b, o, 0, "FileHandle"); cx.open(); o = fh3(cx, b, o)?.1; cx.close(); }
            Sid => { let (h, e) = sid(cx, b, o)?; c.sid = h; o = e; }
            Attrs => o = attrs(cx, b, o)?,
            Map => o = bitmap(cx, b, o, None)?,
            Cinfo => { text!(cx, b, o, 20, "change_info"); cx.open(); cx.be(&CIA, b, o, 4)?; cx.be(&CIB, b, o + 4, 8)?; cx.be(&CIF, b, o + 12, 8)?; cx.close(); o += 20; }
            Owner(f) => { text!(cx, b, o, 0, "Owner"); cx.open(); cx.be(&CLIENT, b, o, 8)?; o = opq(cx, f, b, o + 8)?.1; cx.close(); }
            Chan => { text!(cx, b, o, 24, "channel attrs"); cx.open(); for (i, f) in [&CS_1, &CS_2, &CS_3, &CS_4, &CS_5, &CS_6].into_iter().enumerate() { cx.be(f, b, o + i * 4, 4)?; } cx.close(); let n = b.be32(o + 24)? as usize; o += 28; for _ in 0..n.min(2) { cx.be(&CS_7, b, o, 4)?; o += 4; } }
            Impl => { let n = b.be32(o)?; o += 4; for _ in 0..n.min(1) { o = opq(cx, &X_DOM, b, o)?.1; o = opq(cx, &X_NAM, b, o)?.1; cx.be(&T4S, b, o, 8)?; cx.be(&T4N, b, o + 8, 4)?; o += 12; } }
        }
    }
    Ok(o)
}
/// Operations that carry less of a compound's meaning rank below the rest.
fn tier(op: u32) -> u8 { match op { 9 | 24 => 2, 10 | 22 | 31 | 32 | 53 => 3, _ => 1 } }
fn compound<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: &Call, rep: bool, n: N) -> R {
    if c.proc_ != 1 { return Ok(()); }
    let mut o = 0; let mut st = 0;
    if rep { st = cx.be(&ST4, b, 0, 4)?; hidden(cx, b, 0)?; o = 4; }
    let (t, e) = opq(cx, &TAG, b, o)?; o = e;
    if !t.is_empty() { info_add!(cx, " {}", txt(t)); }
    if !rep { cx.be(&MINOR, b, o, 4)?; o += 4; }
    let cnt = cx.be(&OPS, b, o, 4)?; let ko = cx.nodes.len().wrapping_sub(1); o += 4;
    if cx.full() { label!(cx, ko, "Operations (count: {cnt})"); }
    append!(cx, n, ", Ops({cnt}):");
    cx.open();
    let mut seen: Vec<(u32, String)> = Vec::new(); let mut fh: Option<u32> = None; let mut res = Ok(());
    for i in 0..cnt.min(1024) {
        if o >= b.len() { break; }
        let r = (|| -> R<Option<usize>> {
            let op = b.be32(o)?; let nm = op_name(op as u64).unwrap_or("Unknown");
            cx.be(&OP, b, o, 4)?; cx.open();
            append!(cx, n, "{} {nm}", if i > 0 && !rep { "," } else { "" });
            if !rep && cx.full() { append!(cx, ko, "{} {nm}", if i > 0 { "," } else { ":" }); }
            seen.push((op, String::new())); let k = seen.len() - 1;
            let mut p = o + 4;
            let mut cur = Cur::default();
            if rep {
                let s = cx.be(&ST4, b, p, 4)?; hidden(cx, b, p)?; p += 4;
                if s != 0 { if op == 12 || op == 13 { if s == 10010 { cx.be(&OFF4, b, p, 8)?; cx.be(&LEN4, b, p + 8, 8)?; cx.be(&LKT, b, p + 16, 4)?; walk(cx, b, p + 20, &[Owner(&LKO)], &mut cur)?; } } cx.close(); return Ok(None); }
            }
            let f = fh.map_or(String::new(), |h| format!(" FH: 0x{h:08x}")); let dh = fh.map_or(" DH: ".to_string(), |h| format!(" DH: 0x{h:08x}"));
            let e = match (op, rep) {
                (3, _) => { let l = cx.info.len(); let e = access(cx, b, p, rep.then_some(c.chk as u64), true)?; seen[k].1 = if cx.wants_info() { let s = cx.info.split_off(l); if rep { s } else { format!("{f}{s}") } } else { String::new() }; Some(e) }
                (22, false) => { fh = Some(hash(b.bytes(p + 4, b.be32(p)? as usize)?)); Some(walk(cx, b, p, &[Fh], &mut cur)?) }
                (6, false) => { let t = cx.be(&FT4, b, p, 4)?; p += 4; if t == 5 { p = opq(cx, &LTXT, b, p)?.1; } else if matches!(t, 3 | 4) { cx.be(&SD1, b, p, 4)?; cx.be(&SD2, b, p + 4, 4)?; p += 8; } p = opq(cx, &COMP, b, p)?.1; Some(attrs(cx, b, p)?) }
                (12, false) => {
                    cx.be(&LKT, b, p, 4)?; cx.be(&LKR, b, p + 4, 4)?; let of = cx.be(&OFF4, b, p + 8, 8)?; let l = cx.be(&LEN4, b, p + 16, 8)?; let nw = cx.be(&LKN, b, p + 24, 4)?;
                    seen[k].1 = lock_info(&f, of, l);
                    Some(if nw != 0 { walk(cx, b, p + 28, &[U(&SEQID), Sid, U(&LKS), Owner(&LKO)], &mut cur)? } else { walk(cx, b, p + 28, &[Sid, U(&LKS)], &mut cur)? })
                }
                (18, false) => {
                    p = walk(cx, b, p, &[U(&SEQID), U(&O_ACC), U(&O_DENY), H(&CLIENT), O(&O_OWN)], &mut cur)?; cur.n = 0;
                    if cx.be(&O_TYPE, b, p, 4)? == 1 { let m = cx.be(&O_MODE, b, p + 4, 4)?; p += 4; if m >= 2 { cx.be(&VERF4, b, p + 4, 8)?; p += 8; } if m != 2 { p = attrs(cx, b, p + 4)? - 4; } } p += 4;
                    let cl = cx.be(&O_CLAIM, b, p, 4)?; p += 4; cx.open();
                    let e = match cl { 0 | 3 => { let e = walk(cx, b, p, &[O(&COMP)], &mut cur)?; seen[k].1 = format!("{dh}/{}", cur.names[0]); e } 1 => { cx.be(&O_DEL, b, p, 4)?; p + 4 } 2 => walk(cx, b, p, &[Sid, O(&COMP)], &mut cur)?, 5 => walk(cx, b, p, &[Sid], &mut cur)?, _ => p };
                    cx.close(); if cl != 0 { seen[k].1 = match cl { 2 => format!("{dh}/{}", cur.names[0]), 3 => seen[k].1.clone(), _ => format!("{dh}/") }; } Some(e)
                }
                (18, true) => {
                    p = walk(cx, b, p, &[Sid, Cinfo], &mut cur)?; seen[k].1 = format!(" StateID: 0x{:04x}", cur.sid); cx.be(&O_RF, b, p, 4)?; cx.open(); cx.flags(b, p, 4, &[(&O_RF1, 2), (&O_RF2, 4), (&O_RF3, 8), (&O_RF4, 32)])?; cx.close(); p = bitmap(cx, b, p + 4, None)?;
                    let d = cx.be(&O_DEL, b, p, 4)?; p += 4; cx.open();
                    let e = match d { 0 => Some(p), 1 => { let (_, q) = sid(cx, b, p)?; cx.be(&RECALL, b, q, 4)?; Some(ace(cx, b, q + 4, None)?) } _ => None }; cx.close(); e
                }
                (35, false) => {
                    text!(cx, b, p, 0, "client"); cx.open(); cx.be(&VERF4, b, p, 8)?; p = opq(cx, &CLID, b, p + 8)?.1; cx.close();
                    text!(cx, b, p, 0, "callback"); cx.open(); cx.be(&CBPROG, b, p, 4)?; text!(cx, b, p + 4, 0, "cb_location"); cx.open(); p = opq(cx, &NETID, b, p + 4)?.1; p = opq(cx, &RADDR, b, p)?.1; cx.close(); cx.close(); cx.be(&CBID, b, p, 4)?; Some(p + 4)
                }
                (38, false) => {
                    let (h, q) = sid(cx, b, p)?; let of = cx.be(&OFF4, b, q, 8)?; let s = cx.be(&STAB4, b, q + 8, 4)?; let l = cx.nodes.len().wrapping_sub(1); if cx.full() { label!(cx, l, "stable: {} ({s})", STAB4.lookup(s).unwrap_or("Unknown")); }
                    let n = cx.be(&WLEN, b, q + 12, 4)?; seen[k].1 = format!(" StateID: 0x{h:04x} Offset: {of} Len: {n}"); Some(opq(cx, &DATA_, b, q + 12)?.1)
                }
                (25, true) => { cx.be(&EOF4, b, p, 4)?; cx.be(&RLEN, b, p + 4, 4)?; Some(opq(cx, &DATA_, b, p + 4)?.1) }
                (26, true) => {
                    cx.be(&VERF4, b, p, 8)?; p += 8; text!(cx, b, p, 0, "Directory Listing"); cx.open();
                    while b.be32(p)? == 1 { let j = text!(cx, b, p, 0, "Entry"); cx.open(); cx.be(&VF4, b, p, 4)?; cx.be(&CK4, b, p + 4, 8)?; let (s, q) = opq(cx, &ENAME, b, p + 12)?; append!(cx, j, ": {}", txt(s)); p = attrs(cx, b, q)?; cx.close(); }
                    cx.be(&VF4, b, p, 4)?; cx.be(&DEOF, b, p + 4, 4)?; cx.close(); Some(p + 8)
                }
                (33 | 52, true) => {
                    cx.add(&SF_INFO, b, p, 0, Value::None); cx.open(); let n = cx.be(&ARR, b, p, 4)?; p += 4;
                    for _ in 0..n { let f = cx.be(&SFLAV, b, p, 4)?; p += 4; if f == 6 { cx.open(); p = opq(cx, &SOID, b, p)?.1; cx.be(&SQOP, b, p, 4)?; cx.be(&SSVC, b, p + 4, 4)?; p += 8; cx.close(); } }
                    cx.close(); Some(p)
                }
                (42, false) => { cx.be(&VERF4, b, p, 8)?; p = opq(cx, &DATA_, b, p + 8)?.1; cx.be(&X_CF, b, p, 4)?; let s = cx.be(&X_SP, b, p + 4, 4)?; if s == 0 { Some(walk(cx, b, p + 8, &[Impl], &mut cur)?) } else { None } }
                (42, true) => { cx.be(&CLIENT, b, p, 8)?; cx.be(&SEQID, b, p + 8, 4)?; cx.be(&X_RF, b, p + 12, 4)?; let s = cx.be(&X_SP, b, p + 16, 4)?; if s == 0 { cx.be(&X_MIN, b, p + 20, 8)?; Some(walk(cx, b, p + 28, &[O(&X_MAJ), O(&X_SCO), Impl], &mut cur)?) } else { None } }
                _ => match if rep { results(op) } else { args(op) } {
                    Some(s) => {
                        let e = walk(cx, b, p, s, &mut cur)?;
                        if !rep { seen[k].1 = match op { 4 | 8 => format!(" StateID: 0x{:04x}", cur.sid), 9 | 17 | 26 | 34 | 37 => f, 15 | 28 => format!("{dh}/{}", cur.names[0]), 25 => format!(" StateID: 0x{:04x} Offset: {} Len: {}", cur.sid, cur.off, cur.cnt), 5 => format!("{f} Offset: {} Len: {}", cur.off, cur.cnt), 13 | 14 => lock_info(&f, cur.off, cur.len), 29 => format!(" From: {} To: {}", cur.names[0], cur.names[1]), 30 => format!(" CID: 0x{:016x}", cur.cid), _ => String::new() }; }
                        if op == 43 && !rep { None } else { Some(e) }
                    }
                    None => None,
                },
            };
            cx.close();
            Ok(e)
        })();
        match r { Ok(Some(e)) => o = e, Ok(None) => break, Err(e) => { res = Err(e); break; } }
    }
    cx.close();
    let best = seen.iter().map(|s| tier(s.0)).min().unwrap_or(1);
    let mut first = true;
    for (op, s) in seen.iter().filter(|s| tier(s.0) == best) {
        cx.gen(&MOP, Value::U(*op as u64));
        info_add!(cx, "{} {}{s}", if first { "" } else { " |" }, op_name(*op as u64).unwrap_or("Unknown")); first = false;
    }
    if st != 0 { info_add!(cx, " Status: {}", stat4(st).unwrap_or("Unknown")); }
    res
}
fn lock_info(f: &str, o: u64, l: u64) -> String { if l == u64::MAX { format!("{f} Offset: {o} Length: <End of File>") } else { format!("{f} Offset: {o} Length: {l}") } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn call_heuristic() {
        let mut d = vec![0, 0, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 2]; for v in [100003u32, 3, 0, 0, 0, 0, 0] { d.extend(v.to_be_bytes()); }
        assert!(is_call(&d)); d[11] = 3; assert!(!is_call(&d)); assert!(!is_call(&d[..9]));
    }
    #[test] fn stateid_hash() { let mut d = [0u8; 16]; d[4..8].copy_from_slice(b"SID0"); assert_eq!(sidhash(&d), 0xa78b); }
    #[test] fn joins_fragments() { assert_eq!(join(&[0, 0, 0, 2, 1, 2, 0x80, 0, 0, 1, 3]), [1, 2, 3]); }
}
