//! Remote access and file service: RDP connection setup, VNC (RFB) and AFP over DSI.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    T1_CHAN = uint("t124.channelId", "channelId");
    T1_CON = uint("t125.ConnectMCSPDU", "ConnectMCSPDU").vals(&[(101, "connect-initial"), (102, "connect-response")]);
    T1_DOM = uint("t124.DomainMCSPDU", "DomainMCSPDU").vals_fn(mcs_name);
    T1_INIT = uint("t124.initiator", "initiator");
    AF = proto("afp", "Apple Filing Protocol", "AFP");
    AF_UAM = uint("afp.UAM", "UAM");
    AF_VERSION = uint("afp.Version", "AFP Version");
    AF_ACCESS = hex("afp.access", "Access mode", 4);
    AF_COMMAND = uint("afp.command", "Command").vals_fn(afp_cmd);
    AF_COMMENT = uint("afp.comment", "Comment");
    AF_CREATE_FLAG = boolean("afp.create_flag", "Hard create");
    AF_DID = uint("afp.did", "DID");
    AF_DIR_BITMAP = hex("afp.dir_bitmap", "Directory bitmap", 4);
    AF_DIR_BITMAP_UTF8 = boolean("afp.dir_bitmap.UTF8_name", "UTF-8 name");
    AF_DIR_BITMAP_ACCESS_RIGHTS = boolean("afp.dir_bitmap.access_rights", "Access rights");
    AF_DIR_BITMAP_ATTRIBUTES = boolean("afp.dir_bitmap.attributes", "Attributes");
    AF_DIR_BITMAP_BACKUP_DATE = boolean("afp.dir_bitmap.backup_date", "Backup date");
    AF_DIR_BITMAP_CREATE_DATE = boolean("afp.dir_bitmap.create_date", "Creation date");
    AF_DIR_BITMAP_DID = boolean("afp.dir_bitmap.did", "DID");
    AF_DIR_BITMAP_FID = boolean("afp.dir_bitmap.fid", "File ID");
    AF_DIR_BITMAP_FINDER_INFO = boolean("afp.dir_bitmap.finder_info", "Finder info");
    AF_DIR_BITMAP_GROUP_ID = boolean("afp.dir_bitmap.group_id", "Group id");
    AF_DIR_BITMAP_LONG_NAME = boolean("afp.dir_bitmap.long_name", "Long name");
    AF_DIR_BITMAP_MOD_DATE = boolean("afp.dir_bitmap.mod_date", "Modification date");
    AF_DIR_BITMAP_OFFSPRING_COUNT = boolean("afp.dir_bitmap.offspring_count", "Offspring count");
    AF_DIR_BITMAP_OWNER_ID = boolean("afp.dir_bitmap.owner_id", "Owner id");
    AF_DIR_BITMAP_SHORT_NAME = boolean("afp.dir_bitmap.short_name", "Short name");
    AF_DIRECTORY_SERVICES_OFFSET = uint("afp.directory_services_offset", "Directory services offset");
    AF_DT_REF = uint("afp.dt_ref", "DT ref");
    AF_FILE_BITMAP = hex("afp.file_bitmap", "File bitmap", 4);
    AF_FILE_BITMAP_UTF8 = boolean("afp.file_bitmap.UTF8_name", "UTF-8 name");
    AF_FILE_BITMAP_ATTRIBUTES = boolean("afp.file_bitmap.attributes", "Attributes");
    AF_FILE_BITMAP_BACKUP_DATE = boolean("afp.file_bitmap.backup_date", "Backup date");
    AF_FILE_BITMAP_CREATE_DATE = boolean("afp.file_bitmap.create_date", "Creation date");
    AF_FILE_BITMAP_DATA_FORK_LEN = boolean("afp.file_bitmap.data_fork_len", "Data fork size");
    AF_FILE_BITMAP_DID = boolean("afp.file_bitmap.did", "DID");
    AF_FILE_BITMAP_EX_DATA_FORK_LEN = boolean("afp.file_bitmap.ex_data_fork_len", "Extended data fork size");
    AF_FILE_BITMAP_FID = boolean("afp.file_bitmap.fid", "File ID");
    AF_FILE_BITMAP_FINDER_INFO = boolean("afp.file_bitmap.finder_info", "Finder info");
    AF_FILE_BITMAP_LAUNCH_LIMIT = boolean("afp.file_bitmap.launch_limit", "Launch limit");
    AF_FILE_BITMAP_LONG_NAME = boolean("afp.file_bitmap.long_name", "Long name");
    AF_FILE_BITMAP_MOD_DATE = boolean("afp.file_bitmap.mod_date", "Modification date");
    AF_FILE_BITMAP_RESOURCE_FORK_LEN = boolean("afp.file_bitmap.resource_fork_len", "Resource fork size");
    AF_FILE_BITMAP_SHORT_NAME = boolean("afp.file_bitmap.short_name", "Short name");
    AF_FLAG = hex("afp.flag", "From", 2);
    AF_FORK_TYPE = boolean("afp.fork_type", "Resource fork");
    AF_ICON_OFFSET = uint("afp.icon_offset", "Icon offset");
    AF_MACHINE_OFFSET = uint("afp.machine_offset", "Machine offset");
    AF_NETWORK_ADDRESS_OFFSET = uint("afp.network_address_offset", "Network address offset");
    AF_NEWLINE_CHAR = hex("afp.newline_char", "Newline char", 2);
    AF_NEWLINE_MASK = hex("afp.newline_mask", "Newline mask", 2);
    AF_OFFSET = int("afp.offset", "Offset");
    AF_OFFSET64 = int("afp.offset64", "Offset");
    AF_OFORK = uint("afp.ofork", "Fork");
    AF_PAD = none("afp.pad", "Pad");
    AF_PATH_LEN = uint("afp.path_len", "Len");
    AF_PATH_NAME = string("afp.path_name", "Name");
    AF_PATH_TYPE = hex("afp.path_type", "Type", 2).vals(&[(1,"Short names"),(2,"Long names"),(3,"Unicode names")]);
    AF_PATH_UNICODE_HINT = hex("afp.path_unicode_hint", "Unicode hint", 8);
    AF_PATH_UNICODE_LEN = uint("afp.path_unicode_len", "Len");
    AF_REPLY_SIZE = uint("afp.reply_size", "Reply size");
    AF_REPLY_SIZE32 = uint("afp.reply_size32", "Reply size");
    AF_REQ_COUNT = uint("afp.req_count", "Req count");
    AF_RESPONSE_IN = framenum("afp.response_in", "Response in");
    AF_RESPONSE_TO = framenum("afp.response_to", "Response to");
    AF_RW_COUNT = int("afp.rw_count", "Count");
    AF_RW_COUNT64 = int("afp.rw_count64", "Count");
    AF_SERVER_ADDR_LEN = uint("afp.server_addr.len", "Length");
    AF_SERVER_ADDR_TYPE = uint("afp.server_addr.type", "Type").vals(&[(1,"IP address"),(2,"IP+port address"),(3,"DDP address"),(4,"DNS name"),(5,"IP+port ssh tunnel"),(6,"IP6 address"),(7,"IP6+port address")]);
    AF_SERVER_ADDR_VALUE = bytes("afp.server_addr.value", "Value");
    AF_SERVER_DIRECTORY = uint("afp.server_directory", "Directory service");
    AF_SERVER_FLAG = hex("afp.server_flag", "Flag", 4);
    AF_SERVER_FLAG_COPYFILE = boolean("afp.server_flag.copyfile", "Support copyfile");
    AF_SERVER_FLAG_DIRECTORY = boolean("afp.server_flag.directory", "Support directory services");
    AF_SERVER_FLAG_EXT_SLEEP = boolean("afp.server_flag.ext_sleep", "Support extended sleep");
    AF_SERVER_FLAG_FAST_COPY = boolean("afp.server_flag.fast_copy", "Support fast copy");
    AF_SERVER_FLAG_NO_SAVE_PASSWD = boolean("afp.server_flag.no_save_passwd", "Don't allow save password");
    AF_SERVER_FLAG_NOTIFY = boolean("afp.server_flag.notify", "Support server notifications");
    AF_SERVER_FLAG_PASSWD = boolean("afp.server_flag.passwd", "Support change password");
    AF_SERVER_FLAG_RECONNECT = boolean("afp.server_flag.reconnect", "Support server reconnect");
    AF_SERVER_FLAG_SRV_MSG = boolean("afp.server_flag.srv_msg", "Support server message");
    AF_SERVER_FLAG_SRV_SIG = boolean("afp.server_flag.srv_sig", "Support server signature");
    AF_SERVER_FLAG_TCPIP = boolean("afp.server_flag.tcpip", "Support TCP/IP");
    AF_SERVER_FLAG_UTF8_NAME = boolean("afp.server_flag.utf8_name", "Support UTF-8 server name");
    AF_SERVER_FLAG_UUIDS = boolean("afp.server_flag.uuids", "Support UUIDs");
    AF_SERVER_ICON = bytes("afp.server_icon", "Icon bitmap");
    AF_SERVER_NAME = uint("afp.server_name", "Server name");
    AF_SERVER_SIGNATURE = bytes("afp.server_signature", "Server signature");
    AF_SERVER_TIME = time("afp.server_time", "Server time");
    AF_SERVER_TYPE = uint("afp.server_type", "Server type");
    AF_SERVER_UAMS = uint("afp.server_uams", "UAM");
    AF_SERVER_VERS = uint("afp.server_vers", "AFP version");
    AF_SIGNATURE_OFFSET = uint("afp.signature_offset", "Signature offset");
    AF_START_INDEX = uint("afp.start_index", "Start index");
    AF_START_INDEX32 = uint("afp.start_index32", "Start index");
    AF_TIME = duration("afp.time", "Time from request");
    AF_UAMS_OFFSET = uint("afp.uams_offset", "UAMS offset");
    AF_USER = uint("afp.user", "User");
    AF_UTF8_SERVER_NAME = string("afp.utf8_server_name", "UTF-8 server name");
    AF_UTF8_SERVER_NAME_OFFSET = uint("afp.utf8_server_name_offset", "UTF-8 server name offset");
    AF_VERSION_OFFSET = uint("afp.version_offset", "Version offset");
    AF_VOL_BITMAP = hex("afp.vol_bitmap", "Bitmap", 4);
    AF_VOL_BITMAP_ATTRIBUTES = boolean("afp.vol_bitmap.attributes", "Attributes");
    AF_VOL_BITMAP_BACKUP_DATE = boolean("afp.vol_bitmap.backup_date", "Backup date");
    AF_VOL_BITMAP_BLOCK_SIZE = boolean("afp.vol_bitmap.block_size", "Block size");
    AF_VOL_BITMAP_BYTES_FREE = boolean("afp.vol_bitmap.bytes_free", "Bytes free");
    AF_VOL_BITMAP_BYTES_TOTAL = boolean("afp.vol_bitmap.bytes_total", "Bytes total");
    AF_VOL_BITMAP_CREATE_DATE = boolean("afp.vol_bitmap.create_date", "Creation date");
    AF_VOL_BITMAP_EX_BYTES_FREE = boolean("afp.vol_bitmap.ex_bytes_free", "Extended bytes free");
    AF_VOL_BITMAP_EX_BYTES_TOTAL = boolean("afp.vol_bitmap.ex_bytes_total", "Extended bytes total");
    AF_VOL_BITMAP_ID = boolean("afp.vol_bitmap.id", "ID");
    AF_VOL_BITMAP_MOD_DATE = boolean("afp.vol_bitmap.mod_date", "Modification date");
    AF_VOL_BITMAP_NAME = boolean("afp.vol_bitmap.name", "Name");
    AF_VOL_BITMAP_SIGNATURE = boolean("afp.vol_bitmap.signature", "Signature");
    AF_VOL_FLAG = hex("afp.vol_flag", "Flags", 2);
    AF_VOL_FLAG_HAS_CONFIG = boolean("afp.vol_flag_has_config", "Has config");
    AF_VOL_FLAG_PASSWD = boolean("afp.vol_flag_passwd", "Password");
    AF_VOL_ID = uint("afp.vol_id", "Volume id");
    AF_VOL_NAME = uint("afp.vol_name", "Volume");
    CO = proto("cotp", "ISO 8073/X.224 COTP Connection-Oriented Transport Protocol", "COTP");
    CO_CLASS = uint("cotp.class", "Class");
    CO_DESTREF = hex("cotp.destref", "Destination reference", 4);
    CO_EOT = boolean("cotp.eot", "Last data unit");
    CO_LI = uint("cotp.li", "Length");
    CO_OPTS_EXTENDED_FORMATS = boolean("cotp.opts.extended_formats", "Extended formats");
    CO_OPTS_NO_EXPLICIT_FLOW_CONTROL = boolean("cotp.opts.no_explicit_flow_control", "No explicit flow control");
    CO_SRCREF = hex("cotp.srcref", "Source reference", 4);
    CO_TPDU_NUMBER = hex("cotp.tpdu-number", "TPDU number", 2);
    CO_TYPE = hex("cotp.type", "PDU Type", 2).vals(&[(1,"ED Expedited Data"),(2,"EA Expedited Data Acknowledgement"),(5,"RJ Reject"),(6,"AK Data Acknowledgement"),(7,"ER TPDU Error"),(8,"DR Disconnect Request"),(0xc,"DC Disconnect Confirm"),(0xd,"CC Connect Confirm"),(0xe,"CR Connect Request"),(0xf,"DT Data")]);
    DS = proto("dsi", "Data Stream Interface", "DSI");
    DS_ATTN_FLAG = hex("dsi.attn_flag", "Flags", 4);
    DS_ATTN_FLAG_CRASH = boolean("dsi.attn_flag.crash", "Crash");
    DS_ATTN_FLAG_MSG = boolean("dsi.attn_flag.msg", "Message");
    DS_ATTN_FLAG_RECONNECT = boolean("dsi.attn_flag.reconnect", "Don't reconnect");
    DS_ATTN_FLAG_SHUTDOWN = boolean("dsi.attn_flag.shutdown", "Shutdown");
    DS_COMMAND = uint("dsi.command", "Command").vals(&[(1,"CloseSession"),(2,"Command"),(3,"GetStatus"),(4,"OpenSession"),(5,"Tickle"),(6,"Write"),(8,"Attention")]);
    DS_DATA_OFFSET = int("dsi.data_offset", "Data offset");
    DS_ERROR_CODE = int("dsi.error_code", "Error code").vals_fn(afp_err);
    DS_FLAGS = hex("dsi.flags", "Flags", 2).vals(&[(0,"Request"),(1,"Reply")]);
    DS_LENGTH = uint("dsi.length", "Length");
    DS_OPEN_LEN = uint("dsi.open_len", "Length");
    DS_OPEN_OPTION = bytes("dsi.open_option", "Option");
    DS_OPEN_QUANTUM = uint("dsi.open_quantum", "Quantum");
    DS_OPEN_TYPE = uint("dsi.open_type", "Option").vals(&[(0,"Server quantum"),(1,"Attention quantum"),(2,"Replay cache size")]);
    DS_REPLAY_CACHE = uint("dsi.replay_cache", "Replay");
    DS_REQUESTID = uint("dsi.requestid", "Request ID");
    DS_RESERVED = hex("dsi.reserved", "Reserved", 8);
    RD = proto("rdp", "Remote Desktop Protocol", "RDP");
    RD_MCSCHANNELID = uint("rdp.MCSChannelId", "MCSChannelId");
    RD_ORIGINATORID = uint("rdp.OriginatorId", "originatorId");
    RD_PAD = uint("rdp.Pad", "Pad");
    RD_SASSEQUENCE = uint("rdp.SASSequence", "SASSequence");
    RD_ACTION = hex("rdp.action", "action", 4).vals(&[(1,"Request Control"),(2,"Granted Control"),(3,"Detach"),(4,"Cooperate")]);
    RD_ALTERNATESHELL = string("rdp.alternateShell", "alternateShell");
    RD_ALTERNATESHELL_LENGTH = uint("rdp.alternateShell.length", "cbAlternateShell");
    RD_BMSGTYPE = hex("rdp.bMsgType", "bMsgType", 2).vals(&[(1,"License Request"),(2,"Platform Challenge"),(3,"New License"),(4,"Upgrade License"),(0x12,"License Info"),(0x13,"New License Request"),(0x15,"Platform Challenge Response"),(0xff,"Error Alert")]);
    RD_BVERSION = uint("rdp.bVersion", "bVersion");
    RD_BLOBDATA = bytes("rdp.blobData", "blobData");
    RD_CAPABILITYDATA = none("rdp.capabilityData", "capabilityData");
    RD_CAPABILITYSET = none("rdp.capabilitySet", "capabilitySet");
    RD_CAPABILITYSETTYPE = hex("rdp.capabilitySetType", "capabilitySetType", 4);
    RD_CHANNELCOUNT = uint("rdp.channelCount", "channelCount");
    RD_CHANNELDEFARRAY = none("rdp.channelDefArray", "channelDefArray");
    RD_CHANNELFLAG_FIRST = hex("rdp.channelFlag.first", "channelFlagFirst", 8);
    RD_CHANNELFLAG_LAST = hex("rdp.channelFlag.last", "channelFlagLast", 8);
    RD_CHANNELFLAG_RESUME = hex("rdp.channelFlag.resume", "channelFlagResume", 8);
    RD_CHANNELFLAG_SHOWPROTOCOL = hex("rdp.channelFlag.showProtocol", "channelFlagShowProtocol", 8);
    RD_CHANNELFLAG_SUSPEND = hex("rdp.channelFlag.suspend", "channelFlagSuspend", 8);
    RD_CHANNELFLAGS = hex("rdp.channelFlags", "channelFlags", 8);
    RD_CHANNELIDARRAY = none("rdp.channelIdArray", "channelIdArray");
    RD_CHANNELPDUHEADER = bytes("rdp.channelPDUHeader", "channelPDUHeader");
    RD_CHANNELPACKET_ATFRONT = hex("rdp.channelPacket.atFront", "channelPacketAtFront", 8);
    RD_CHANNELPACKET_COMPRESSED = hex("rdp.channelPacket.compressed", "channelPacketCompressed", 8);
    RD_CHANNELPACKET_COMPRESSIONTYPE = hex("rdp.channelPacket.compressionType", "channelPacketCompressionType", 8);
    RD_CHANNELPACKET_FLUSHED = hex("rdp.channelPacket.flushed", "channelPacketFlushed", 8);
    RD_CLIENT_BUILD = uint("rdp.client.build", "clientBuild");
    RD_CLIENT_CLUSTERDATA = none("rdp.client.clusterData", "clientClusterData");
    RD_CLIENT_COREDATA = none("rdp.client.coreData", "clientCoreData");
    RD_CLIENT_DIGPRODUCTID = string("rdp.client.digProductId", "clientDigProductId");
    RD_CLIENT_MONITORDATA = none("rdp.client.monitorData", "clientMonitorData");
    RD_CLIENT_MONITOREXDATA = none("rdp.client.monitorExData", "clientMonitorExData");
    RD_CLIENT_MSGCHANNELDATA = none("rdp.client.msgChannelData", "clientMsgChannelData");
    RD_CLIENT_MULTITRANSPORTDATA = none("rdp.client.multiTransportData", "clientMultiTransportData");
    RD_CLIENT_NAME = string("rdp.client.name", "clientName");
    RD_CLIENT_NETWORKDATA = none("rdp.client.networkData", "clientNetworkData");
    RD_CLIENT_PRODUCTID = uint("rdp.client.productId", "clientProductId");
    RD_CLIENT_REQUESTEDPROTOCOLS = hex("rdp.client.requestedProtocols", "clientRequestedProtocols", 8);
    RD_CLIENT_SECURITYDATA = none("rdp.client.securityData", "clientSecurityData");
    RD_CLIENTDATA = none("rdp.clientData", "ClientData");
    RD_CLIENTINFOPDU = none("rdp.clientInfoPDU", "clientInfoPDU");
    RD_CLUSTERFLAGS = hex("rdp.clusterFlags", "clusterFlags", 8);
    RD_CODEPAGE = uint("rdp.codePage", "codePage");
    RD_COLORDEPTH = hex("rdp.colorDepth", "colorDepth", 4);
    RD_COMPRESSEDLENGTH = uint("rdp.compressedLength", "compressedLength");
    RD_COMPRESSEDTYPE = hex("rdp.compressedType", "compressedType", 2);
    RD_COMPRESSEDTYPE_ATFRONT = hex("rdp.compressedType.atFront", "compressedTypeAtFront", 2);
    RD_COMPRESSEDTYPE_COMPRESSED = hex("rdp.compressedType.compressed", "compressedTypeCompressed", 2);
    RD_COMPRESSEDTYPE_FLUSHED = hex("rdp.compressedType.flushed", "compressedTypeFlushed", 2);
    RD_COMPRESSEDTYPE_TYPE = hex("rdp.compressedType.type", "compressedTypeType", 2);
    RD_CONNECTIONTYPE = uint("rdp.connectionType", "connectionType").vals(&[(1,"Modem"),(2,"Broadband Low"),(3,"Satellite"),(4,"Broadband High"),(5,"WAN"),(6,"LAN"),(7,"Auto Detect")]);
    RD_CONTROLID = uint("rdp.controlId", "controlId");
    RD_CORRELATIONINFO_CORRELATIONID = bytes("rdp.correlationInfo.correlationId", "correlationId");
    RD_CORRELATIONINFO_FLAGS = hex("rdp.correlationInfo.flags", "Flags", 2);
    RD_CORRELATIONINFO_RESERVED = bytes("rdp.correlationInfo.reserved", "Reserved");
    RD_DESKTOP_HEIGHT = uint("rdp.desktop.height", "desktopHeight");
    RD_DESKTOP_WIDTH = uint("rdp.desktop.width", "desktopWidth");
    RD_DOMAIN = string("rdp.domain", "domain");
    RD_DOMAIN_LENGTH = uint("rdp.domain.length", "cbDomain");
    RD_EARLYCAPABILITYFLAGS = hex("rdp.earlyCapabilityFlags", "earlyCapabilityFlags", 4);
    RD_ENCRYPTIONLEVEL = hex("rdp.encryptionLevel", "encryptionLevel", 8).vals(&[(0,"None"),(1,"Low"),(2,"Client Compatible"),(3,"High"),(4,"FIPS140-1")]);
    RD_ENCRYPTIONMETHOD = hex("rdp.encryptionMethod", "encryptionMethod", 8).vals(&[(0,"None"),(1,"40-bit RC4"),(2,"128-bit RC4"),(8,"56-bit RC4"),(0x10,"FIPS140-1 3DES")]);
    RD_ENCRYPTIONMETHODS = hex("rdp.encryptionMethods", "encryptionMethods", 8);
    RD_ENTRYSIZE = uint("rdp.entrySize", "entrySize");
    RD_ERRORCODE = uint("rdp.errorCode", "errorCode").vals(&[(1,"Invalid Server Certificate"),(2,"No License"),(3,"Invalid MAC"),(4,"Invalid Scope"),(6,"No License Server"),(7,"Valid Client"),(8,"Invalid Client"),(0xb,"Invalid Product Id"),(0xc,"Invalid Message Length")]);
    RD_EXTENCRYPTIONMETHODS = hex("rdp.extEncryptionMethods", "extEncryptionMethods", 8);
    RD_FLAGS = hex("rdp.flags", "flags", 4);
    RD_FLAGS_ENCRYPT = hex("rdp.flags.encrypt", "flagsEncrypt", 4);
    RD_FLAGS_FLAGSHIVALID = hex("rdp.flags.flagshivalid", "flagsHiValid", 4);
    RD_FLAGS_IGNORESEQNO = hex("rdp.flags.ignoreseqno", "flagsIgnoreSeqno", 4);
    RD_FLAGS_LICENSEENCRYPT = hex("rdp.flags.licenseencrypt", "flagsLicenseEncrypt", 4);
    RD_FLAGS_PKT = hex("rdp.flags.pkt", "flagsPkt", 4);
    RD_FLAGS_RESETSEQNO = hex("rdp.flags.resetseqno", "flagsResetSeqno", 4);
    RD_FLAGS_SECURECHECKSUM = hex("rdp.flags.securechecksum", "flagsSecureChecksum", 4);
    RD_FLAGSHI = hex("rdp.flagsHi", "flagsHi", 4);
    RD_GRANTID = uint("rdp.grantId", "grantId");
    RD_HEADER_LENGTH = uint("rdp.header.length", "headerLength");
    RD_HTYPE = hex("rdp.header.type", "headerType", 4).vals(&[(0xc001,"clientCoreData"),(0xc002,"clientSecurityData"),(0xc003,"clientNetworkData"),(0xc004,"clientClusterData"),(0xc005,"clientMonitorData"),(0xc006,"clientMsgChannelData"),(0xc008,"clientMonitorExData"),(0xc00a,"clientMultiTransportData"),(0x0c01,"serverCoreData"),(0x0c02,"serverSecurityData"),(0x0c03,"serverNetworkData"),(0x0c04,"serverMsgChannelData"),(0x0c08,"serverMultiTransportData")]);
    RD_HIGHCOLORDEPTH = hex("rdp.highColorDepth", "highColorDepth", 4);
    RD_IMEFILENAME = bytes("rdp.imeFileName", "imeFileName");
    RD_KEYBOARD_FUNCTIONKEY = uint("rdp.keyboard.functionkey", "keyboardFunctionKey");
    RD_KEYBOARD_SUBTYPE = uint("rdp.keyboard.subtype", "keyboardSubType");
    RD_KEYBOARD_TYPE = uint("rdp.keyboard.type", "keyboardType").vals(&[(1,"IBM PC/XT or compatible (83-key) keyboard"),(2,"Olivetti \"ICO\" (102-key) keyboard"),(3,"IBM PC/AT (84-key) or similar keyboard"),(4,"IBM enhanced (101-key or 102-key) keyboard"),(5,"Nokia 1050 and similar keyboards"),(6,"Nokia 9140 and similar keyboards"),(7,"Japanese keyboard")]);
    RD_KEYBOARDLAYOUT = uint("rdp.keyboardLayout", "keyboardLayout");
    RD_LENGTH = uint("rdp.length", "length");
    RD_LENGTHCAPABILITY = uint("rdp.lengthCapability", "lengthCapability");
    RD_LENGTHCOMBINEDCAPABILITIES = uint("rdp.lengthCombinedCapabilities", "lengthCombinedCapabilities");
    RD_LENGTHSOURCEDESCRIPTOR = uint("rdp.lengthSourceDescriptor", "lengthSourceDescriptor");
    RD_MAPFLAGS = hex("rdp.mapFlags", "mapFlags", 4);
    RD_MAPFLAGS_FONTMAPFIRST = hex("rdp.mapFlags.fontMapFirst", "fontMapFirst", 4);
    RD_MAPFLAGS_FONTMAPLAST = hex("rdp.mapFlags.fontMapLast", "fontMapLast", 4);
    RD_MESSAGETYPE = uint("rdp.messageType", "messageType");
    RD_MSGCHANNELID = uint("rdp.msgChannelId", "msgChannelId");
    RD_MULTITRANSPORTFLAGS = hex("rdp.multiTransportFlags", "multiTransportFlags", 8);
    RD_NAME = string("rdp.name", "name");
    RD_NEGFAILURE_FAILURECODE = hex("rdp.negFailure.failureCode", "failureCode", 8);
    RD_NEGREQ_FLAGS = hex("rdp.negReq.flags", "Flags", 2);
    RD_NEGREQ_FLAGS_CORRELATION_INFO_PRESENT = boolean("rdp.negReq.flags.correlation_info_present", "Correlation info present");
    RD_NEGREQ_FLAGS_REDIRECTED_AUTH_REQ = boolean("rdp.negReq.flags.redirected_auth_req", "Redirected Authentication required");
    RD_NEGREQ_FLAGS_RESTRICTED_ADMIN_MODE_REQ = boolean("rdp.negReq.flags.restricted_admin_mode_req", "Restricted admin mode required");
    RD_NEGREQ_REQUESTEDPROTOCOLS = hex("rdp.negReq.requestedProtocols", "requestedProtocols", 8);
    RD_NEGREQ_REQUESTEDPROTOCOLS_HYBRID = boolean("rdp.negReq.requestedProtocols.hybrid", "CredSSP supported");
    RD_NEGREQ_REQUESTEDPROTOCOLS_HYBRID_EX = boolean("rdp.negReq.requestedProtocols.hybrid_ex", "CredSSP with Early User Authorization Result PDU supported");
    RD_NEGREQ_REQUESTEDPROTOCOLS_RDSTLS = boolean("rdp.negReq.requestedProtocols.rdstls", "RDSTLS supported");
    RD_NEGREQ_REQUESTEDPROTOCOLS_SSL = boolean("rdp.negReq.requestedProtocols.ssl", "TLS security supported");
    RD_NEGREQ_SELECTEDPROTOCOL = hex("rdp.negReq.selectedProtocol", "selectedProtocol", 8).vals(&[(0,"Standard RDP Security"),(1,"TLS 1.0, 1.1 or 1.2"),(2,"CredSSP"),(4,"RDSTLS"),(8,"CredSSP with Early User Authorization Result PDU")]);
    RD_NEGRSP_FLAGS = hex("rdp.negRsp.flags", "Flags", 2);
    RD_NEGRSP_FLAGS_DYNVC_GFX_PROTOCOL_SUPPORTED = boolean("rdp.negRsp.flags.dynvc_gfx_protocol_supported", "Graphics Pipeline Extension Protocol supported");
    RD_NEGRSP_FLAGS_EXTENDED_CLIENT_DATA_SUPPORTED = boolean("rdp.negRsp.flags.extended_client_data_supported", "Extended Client Data Blocks supported");
    RD_NEGRSP_FLAGS_RESTRICTED_ADMIN_MODE_SUPPORTED = boolean("rdp.negRsp.flags.restricted_admin_mode_supported", "Restricted admin mode supported");
    RD_NEGRSP_FLAGS_RESTRICTED_AUTHENTICATION_MODE_SUPPORTED = boolean("rdp.negRsp.flags.restricted_authentication_mode_supported", "Restricted authentication mode supported");
    RD_NEG_LENGTH = uint("rdp.neg_length", "Length");
    RD_NEG_TYPE = hex("rdp.neg_type", "Type", 2).vals(&[(1,"RDP Negotiation Request"),(2,"RDP Negotiation Response"),(3,"RDP Negotiation Failure"),(6,"RDP Correlation Info")]);
    RD_NUMBERCAPABILITIES = uint("rdp.numberCapabilities", "numberCapabilities");
    RD_NUMBERENTRIES = uint("rdp.numberEntries", "numberEntries");
    RD_OPTIONFLAGS = hex("rdp.optionFlags", "optionFlags", 8);
    RD_OPTIONS = hex("rdp.options", "options", 8);
    RD_OPTIONS_COMPRESS = hex("rdp.options.compress", "compress", 8);
    RD_OPTIONS_COMPRESS_RDP = hex("rdp.options.compress.rdp", "compressRDP", 8);
    RD_OPTIONS_ENCRYPT_CS = hex("rdp.options.encrypt.cs", "encryptCS", 8);
    RD_OPTIONS_ENCRYPT_RDP = hex("rdp.options.encrypt.rdp", "encryptRDP", 8);
    RD_OPTIONS_ENCRYPT_SC = hex("rdp.options.encrypt.sc", "encryptSC", 8);
    RD_OPTIONS_INITIALIZED = hex("rdp.options.initialized", "optionsInitialized", 8);
    RD_OPTIONS_PRIORITY_HIGH = hex("rdp.options.priority.high", "priorityHigh", 8);
    RD_OPTIONS_PRIORITY_LOW = hex("rdp.options.priority.low", "priorityLow", 8);
    RD_OPTIONS_PRIORITY_MED = hex("rdp.options.priority.med", "priorityMed", 8);
    RD_OPTIONS_REMOTECONTROLPERSISTENT = hex("rdp.options.remotecontrolpersistent", "remoteControlPersistent", 8);
    RD_OPTIONS_SHOWPROTOCOL = hex("rdp.options.showprotocol", "showProtocol", 8);
    RD_PAD1 = hex("rdp.pad1", "pad1", 2);
    RD_PAD1OCTET = hex("rdp.pad1octet", "pad1octet", 2);
    RD_PAD2OCTETS = uint("rdp.pad2Octets", "pad2Octets");
    RD_PASSWORD = string("rdp.password", "password");
    RD_PASSWORD_LENGTH = uint("rdp.password.length", "cbPassword");
    RD_PDUSOURCE = uint("rdp.pduSource", "pduSource");
    RD_PDUTYPE = hex("rdp.pduType", "pduType", 4);
    RD_PDUTYPE_TYPE = hex("rdp.pduType.type", "pduTypeType", 4);
    RD_PDUTYPE_VERSIONHIGH = uint("rdp.pduType.versionHigh", "pduTypeVersionHigh");
    RD_PDUTYPE_VERSIONLOW = uint("rdp.pduType.versionLow", "pduTypeVersionLow");
    RD_PDUTYPE2 = uint("rdp.pduType2", "pduType2").vals(&[(2,"Update"),(20,"Control"),(27,"Pointer"),(28,"Input"),(31,"Synchronize"),(33,"Refresh Rect"),(34,"Play Sound"),(35,"Suppress Output"),(36,"Shutdown Request"),(37,"Shutdown Denied"),(38,"Save Session Info"),(39,"FontList"),(40,"FontMap"),(41,"Set Keyboard Indicators"),(43,"BitmapCache Persistent List"),(44,"BitmapCache Error"),(45,"Set Keyboard IME Status"),(46,"OffScrCache Error"),(47,"Set Error Info"),(48,"DrawNineGrid Error"),(49,"DrawGDIPlus Error"),(50,"Arc Status"),(54,"Status Info"),(55,"Monitor Layout")]);
    RD_POSTBETA2COLORDEPTH = hex("rdp.postBeta2ColorDepth", "postBeta2ColorDepth", 4);
    RD_REDIRECTEDSESSIONID = hex("rdp.redirectedSessionId", "redirectedSessionId", 8);
    RD_COOKIE = string("rdp.rt_cookie", "Routing Token/Cookie");
    RD_SENDDATA = none("rdp.sendData", "SendData");
    RD_SERIALNUMBER = uint("rdp.serialNumber", "serialNumber");
    RD_SERVER_COREDATA = none("rdp.server.coreData", "serverCoreData");
    RD_SERVER_MSGCHANNELDATA = none("rdp.server.msgChannelData", "serverMsgChannelData");
    RD_SERVER_MULTITRANSPORTDATA = none("rdp.server.multiTransportData", "serverMultiTransportData");
    RD_SERVER_NETWORKDATA = none("rdp.server.networkData", "serverNetworkData");
    RD_SERVER_SECURITYDATA = none("rdp.server.securityData", "serverSecurityData");
    RD_SERVERDATA = none("rdp.serverData", "ServerData");
    RD_SERVERSELECTEDPROTOCOL = uint("rdp.serverSelectedProtocol", "serverSelectedProtocol");
    RD_SHARECONTROLHEADER = bytes("rdp.shareControlHeader", "shareControlHeader");
    RD_SHAREID = hex("rdp.shareId", "shareId", 8);
    RD_SOURCEDESCRIPTOR = string("rdp.sourceDescriptor", "sourceDescriptor");
    RD_STATETRANSITION = uint("rdp.stateTransition", "stateTransition").vals(&[(1,"Total Abort"),(2,"No Transition"),(3,"Reset Phase to Start"),(4,"Resend Last Message")]);
    RD_STREAMID = uint("rdp.streamId", "streamId");
    RD_SUPPORTEDCOLORDEPTHS = hex("rdp.supportedColorDepths", "supportedColorDepths", 4);
    RD_TARGETUSER = uint("rdp.targetUser", "targetUser");
    RD_TOTALLENGTH = uint("rdp.totalLength", "totalLength");
    RD_TOTALNUMBERENTRIES = uint("rdp.totalNumberEntries", "totalNumberEntries");
    RD_UNCOMPRESSEDLENGTH = uint("rdp.uncompressedLength", "uncompressedLength");
    RD_UNKNOWNDATA_CLIENT = none("rdp.unknownData.client", "clientUnknownData");
    RD_UNKNOWNDATA_SERVER = none("rdp.unknownData.server", "serverUnknownData");
    RD_USERNAME = string("rdp.userName", "userName");
    RD_USERNAME_LENGTH = uint("rdp.userName.length", "cbUserName");
    RD_VALIDCLIENTLICENSEDATA = none("rdp.validClientLicenseData", "validClientLicenseData");
    RD_VERSION_MAJOR = uint("rdp.version.major", "versionMajor");
    RD_VERSION_MINOR = uint("rdp.version.minor", "versionMinor");
    RD_VIRTUALCHANNELDATA = bytes("rdp.virtualChannelData", "virtualChannelData");
    RD_WBLOBLEN = uint("rdp.wBlobLen", "wBlobLen");
    RD_WBLOBTYPE = uint("rdp.wBlobType", "wBlobType").vals(&[(0,"Any"),(1,"Data"),(2,"Random"),(3,"Certificate"),(4,"Error"),(9,"Encrypted Data"),(0xd,"Key Exchange Algorithm"),(0xe,"Scope"),(0xf,"Client User Name"),(0x10,"Client Machine Name")]);
    RD_WMSGSIZE = uint("rdp.wMsgSize", "wMsgSize");
    RD_WORKINGDIR = string("rdp.workingDir", "workingDir");
    RD_WORKINGDIR_LENGTH = uint("rdp.workingDir.length", "cbWorkingDir");
    T1 = proto("t125", "MULTIPOINT-COMMUNICATION-SERVICE T.125", "T.125");
    T1_CALLEDCONNECTID = uint("t125.calledConnectId", "calledConnectId");
    T1_CALLEDDOMAINSELECTOR = bytes("t125.calledDomainSelector", "calledDomainSelector");
    T1_CALLINGDOMAINSELECTOR = bytes("t125.callingDomainSelector", "callingDomainSelector");
    T1_CONNECT_INITIAL_ELEMENT = none("t125.connect_initial_element", "connect-initial");
    T1_CONNECT_RESPONSE_ELEMENT = none("t125.connect_response_element", "connect-response");
    T1_DATAPRIORITY = uint("t125.dataPriority", "dataPriority");
    T1_DOMAINPARAMETERS_ELEMENT = none("t125.domainParameters_element", "domainParameters");
    T1_MAXCHANNELIDS = uint("t125.maxChannelIds", "maxChannelIds");
    T1_MAXHEIGHT = uint("t125.maxHeight", "maxHeight");
    T1_MAXMCSPDUSIZE = uint("t125.maxMCSPDUsize", "maxMCSPDUsize");
    T1_MAXTOKENIDS = uint("t125.maxTokenIds", "maxTokenIds");
    T1_MAXUSERIDS = uint("t125.maxUserIds", "maxUserIds");
    T1_MAXIMUMPARAMETERS_ELEMENT = none("t125.maximumParameters_element", "maximumParameters");
    T1_MINTHROUGHPUT = uint("t125.minThroughput", "minThroughput");
    T1_MINIMUMPARAMETERS_ELEMENT = none("t125.minimumParameters_element", "minimumParameters");
    T1_NUMPRIORITIES = uint("t125.numPriorities", "numPriorities");
    T1_PROTOCOLVERSION = uint("t125.protocolVersion", "protocolVersion");
    T1_RESULT = uint("t125.result", "result").vals(&[(0,"rt-successful"),(1,"rt-domain-merging"),(2,"rt-domain-not-hierarchical"),(3,"rt-no-such-channel"),(14,"rt-unspecified-failure"),(15,"rt-user-rejected")]);
    T1_TARGETPARAMETERS_ELEMENT = none("t125.targetParameters_element", "targetParameters");
    T1_UPWARDFLAG = boolean("t125.upwardFlag", "upwardFlag");
    T1_USERDATA = bytes("t125.userData", "userData");
    TP = proto("tpkt", "TPKT", "TPKT");
    TP_LENGTH = uint("tpkt.length", "Length");
    TP_RESERVED = uint("tpkt.reserved", "Reserved");
    TP_VERSION = uint("tpkt.version", "Version");
    VN = proto("vnc", "Virtual Network Computing", "VNC");
    VN_AUTH_CHALLENGE = bytes("vnc.auth_challenge", "Authentication challenge");
    VN_AUTH_ERROR = string("vnc.auth_error", "Authentication error");
    VN_AUTH_ERROR_LEN = uint("vnc.auth_error_len", "Length of authentication error");
    VN_AUTH_RESPONSE = bytes("vnc.auth_response", "Authentication response");
    VN_AUTH_RESULT = boolean("vnc.auth_result", "Authentication result");
    VN_BUTTON_1_POS = boolean("vnc.button_1_pos", "Mouse button #1 position");
    VN_BUTTON_2_POS = boolean("vnc.button_2_pos", "Mouse button #2 position");
    VN_BUTTON_3_POS = boolean("vnc.button_3_pos", "Mouse button #3 position");
    VN_BUTTON_4_POS = boolean("vnc.button_4_pos", "Mouse button #4 position");
    VN_BUTTON_5_POS = boolean("vnc.button_5_pos", "Mouse button #5 position");
    VN_BUTTON_6_POS = boolean("vnc.button_6_pos", "Mouse button #6 position");
    VN_BUTTON_7_POS = boolean("vnc.button_7_pos", "Mouse button #7 position");
    VN_BUTTON_8_POS = boolean("vnc.button_8_pos", "Mouse button #8 position");
    VN_CLIENT_BIG_ENDIAN_FLAG = boolean("vnc.client_big_endian_flag", "Big endian flag");
    VN_CLIENT_BITS_PER_PIXEL = uint("vnc.client_bits_per_pixel", "Bits per pixel");
    VN_CLIENT_BLUE_MAX = uint("vnc.client_blue_max", "Blue maximum");
    VN_CLIENT_BLUE_SHIFT = uint("vnc.client_blue_shift", "Blue shift");
    VN_CLIENT_CUT_TEXT = string("vnc.client_cut_text", "Text");
    VN_CLIENT_CUT_TEXT_LEN = uint("vnc.client_cut_text_len", "Length");
    VN_CLIENT_DEPTH = uint("vnc.client_depth", "Depth");
    VN_CLIENT_GREEN_MAX = uint("vnc.client_green_max", "Green maximum");
    VN_CLIENT_GREEN_SHIFT = uint("vnc.client_green_shift", "Green shift");
    VN_CLIENT_MESSAGE_TYPE = uint("vnc.client_message_type", "Client Message Type").vals(&[(0,"Set Pixel Format"),(2,"Set Encodings"),(3,"Framebuffer Update Request"),(4,"Key Event"),(5,"Pointer Event"),(6,"Cut Text"),(128,"MirrorLink"),(150,"Enable Continuous Updates"),(248,"Fence"),(250,"XVP Client Message"),(251,"Set Desktop Size"),(255,"QEMU Client Message")]);
    VN_CLIENT_PROTO_VER = string("vnc.client_proto_ver", "Client protocol version");
    VN_CLIENT_RED_MAX = uint("vnc.client_red_max", "Red maximum");
    VN_CLIENT_RED_SHIFT = uint("vnc.client_red_shift", "Red shift");
    VN_CLIENT_SECURITY_TYPE = uint("vnc.client_security_type", "Security type selected").vals(&[(0,"Invalid"),(1,"None"),(2,"VNC"),(5,"RA2"),(6,"RA2ne"),(16,"Tight"),(17,"Ultra"),(18,"TLS"),(19,"VeNCrypt"),(20,"GTK-VNC SASL"),(21,"MD5 hash authentication"),(22,"Colin Dean xvp"),(30,"Apple Remote Desktop")]);
    VN_ENC = int("vnc.client_set_encodings_encoding_type", "Encoding type").vals_fn(vnc_enc);
    VN_CLIENT_SET_ENCODINGS_NUM = uint("vnc.client_set_encodings_num", "Number of encodings");
    VN_CLIENT_TRUE_COLOR_FLAG = boolean("vnc.client_true_color_flag", "True color flag");
    VN_COLORMAP_BLUE = uint("vnc.colormap_blue", "Blue");
    VN_COLORMAP_FIRST_COLOR = uint("vnc.colormap_first_color", "First color");
    VN_COLORMAP_GREEN = uint("vnc.colormap_green", "Green");
    VN_COLORMAP_GROUPS = uint("vnc.colormap_groups", "Number of color groups");
    VN_COLORMAP_RED = uint("vnc.colormap_red", "Red");
    VN_COPYRECT_SRC_X_POS = uint("vnc.copyrect_src_x_pos", "Source x position");
    VN_COPYRECT_SRC_Y_POS = uint("vnc.copyrect_src_y_pos", "Source y position");
    VN_DESKTOP_NAME = string("vnc.desktop_name", "Desktop name");
    VN_DESKTOP_NAME_LEN = uint("vnc.desktop_name_len", "Desktop name length");
    VN_FBENC = int("vnc.fb_update_encoding_type", "Encoding type").vals_fn(vnc_enc);
    VN_FB_UPDATE_HEIGHT = uint("vnc.fb_update_height", "Height");
    VN_FB_UPDATE_NUM_RECTS = uint("vnc.fb_update_num_rects", "Number of rectangles");
    VN_FB_UPDATE_WIDTH = uint("vnc.fb_update_width", "Width");
    VN_FB_UPDATE_X_POS = uint("vnc.fb_update_x_pos", "X position");
    VN_FB_UPDATE_Y_POS = uint("vnc.fb_update_y_pos", "Y position");
    VN_FENCE_BLOCK_AFTER = boolean("vnc.fence_block_after", "Fence_block_after");
    VN_FENCE_BLOCK_BEFORE = boolean("vnc.fence_block_before", "Fence block_before");
    VN_FENCE_FLAGS = hex("vnc.fence_flags", "Fence flags", 8);
    VN_FENCE_PAYLOAD = bytes("vnc.fence_payload", "Fence payload");
    VN_FENCE_PAYLOAD_LENGTH = uint("vnc.fence_payload_length", "Fence payload length");
    VN_FENCE_REQUEST = boolean("vnc.fence_request", "Fence_request");
    VN_FENCE_SYNC_NEXT = boolean("vnc.fence_sync_next", "Fence_sync_next");
    VN_HEIGHT = uint("vnc.height", "Framebuffer height");
    VN_KEY = hex("vnc.key", "Key", 8);
    VN_KEY_DOWN = boolean("vnc.key_down", "Key down");
    VN_MIRRORLINK_LENGTH = uint("vnc.mirrorlink_length", "Length");
    VN_MIRRORLINK_TYPE = uint("vnc.mirrorlink_type", "Type");
    VN_NUM_SECURITY_TYPES = uint("vnc.num_security_types", "Number of security types");
    VN_PADDING = none("vnc.padding", "Padding");
    VN_POINTER_X_POS = uint("vnc.pointer_x_pos", "X position");
    VN_POINTER_Y_POS = uint("vnc.pointer_y_pos", "Y position");
    VN_QEMU_KEY_EVENT_DOWN_FLAG = boolean("vnc.qemu.key_event.down_flag", "Key pressed");
    VN_QEMU_KEY_EVENT_KEYCODE = hex("vnc.qemu.key_event.keycode", "KeyCode", 8);
    VN_QEMU_KEY_EVENT_KEYSUM = hex("vnc.qemu.key_event.keysum", "KeySum", 8);
    VN_QEMU_MSG_SUBTYPE = uint("vnc.qemu.msg_subtype", "Subtype");
    VN_RAW_PIXEL_DATA = bytes("vnc.raw_pixel_data", "Pixel data");
    VN_RRE_BG_PIXEL = bytes("vnc.rre_bg_pixel", "Background pixel value");
    VN_RRE_NUM_SUBRECTS = uint("vnc.rre_num_subrects", "Number of subrectangles");
    VN_RRE_SUBRECT_HEIGHT = uint("vnc.rre_subrect_height", "Height");
    VN_RRE_SUBRECT_PIXEL = bytes("vnc.rre_subrect_pixel", "Pixel value");
    VN_RRE_SUBRECT_WIDTH = uint("vnc.rre_subrect_width", "Width");
    VN_RRE_SUBRECT_X_POS = uint("vnc.rre_subrect_x_pos", "X position");
    VN_RRE_SUBRECT_Y_POS = uint("vnc.rre_subrect_y_pos", "Y position");
    VN_SECURITY_TYPE = uint("vnc.security_type", "Security type").vals(&[(0,"Invalid"),(1,"None"),(2,"VNC"),(5,"RA2"),(6,"RA2ne"),(16,"Tight"),(17,"Ultra"),(18,"TLS"),(19,"VeNCrypt"),(20,"GTK-VNC SASL"),(21,"MD5 hash authentication"),(22,"Colin Dean xvp"),(30,"Apple Remote Desktop")]);
    VN_SERVER_BIG_ENDIAN_FLAG = boolean("vnc.server_big_endian_flag", "Big endian flag");
    VN_SERVER_BITS_PER_PIXEL = uint("vnc.server_bits_per_pixel", "Bits per pixel");
    VN_SERVER_BLUE_MAX = uint("vnc.server_blue_max", "Blue maximum");
    VN_SERVER_BLUE_SHIFT = uint("vnc.server_blue_shift", "Blue shift");
    VN_SERVER_CUT_TEXT = string("vnc.server_cut_text", "Text");
    VN_SERVER_CUT_TEXT_LEN = uint("vnc.server_cut_text_len", "Length");
    VN_SERVER_DEPTH = uint("vnc.server_depth", "Depth");
    VN_SERVER_GREEN_MAX = uint("vnc.server_green_max", "Green maximum");
    VN_SERVER_GREEN_SHIFT = uint("vnc.server_green_shift", "Green shift");
    VN_SERVER_MESSAGE_TYPE = uint("vnc.server_message_type", "Server Message Type").vals(&[(0,"Framebuffer Update"),(1,"Set Colormap Entries"),(2,"Ring Bell"),(3,"Cut Text"),(128,"MirrorLink"),(150,"End Continuous Updates"),(248,"Fence"),(250,"XVP Server Message")]);
    VN_SERVER_PROTO_VER = string("vnc.server_proto_ver", "Server protocol version");
    VN_SERVER_RED_MAX = uint("vnc.server_red_max", "Red maximum");
    VN_SERVER_RED_SHIFT = uint("vnc.server_red_shift", "Red shift");
    VN_SERVER_SECURITY_TYPE = uint("vnc.server_security_type", "Security type");
    VN_SERVER_TRUE_COLOR_FLAG = boolean("vnc.server_true_color_flag", "True color flag");
    VN_SHARE_DESKTOP_FLAG = boolean("vnc.share_desktop_flag", "Share desktop flag");
    VN_UPDATE_REQ_HEIGHT = uint("vnc.update_req_height", "Height");
    VN_UPDATE_REQ_INCREMENTAL = boolean("vnc.update_req_incremental", "Incremental update");
    VN_UPDATE_REQ_WIDTH = uint("vnc.update_req_width", "Width");
    VN_UPDATE_REQ_X_POS = uint("vnc.update_req_x_pos", "X position");
    VN_UPDATE_REQ_Y_POS = uint("vnc.update_req_y_pos", "Y position");
    VN_WIDTH = uint("vnc.width", "Framebuffer width");
}
static RD_IO: Field = uint("rdp.x.io", "");
static VN_KIND: Field = uint("vnc.x.kind", "");
static VN_BPP: Field = uint("vnc.x.bpp", "");
static DS_ID: Field = uint("dsi.x.id", "");
static DS_CMD: Field = uint("dsi.x.cmd", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RD, rdp).on(&[On(Tcp, 3389)]).heur(|d| d[0] == 3 && d.get(1).is_none_or(|b| *b == 0) || Tls::is(d) || d[0] & 3 == 0).decoder(|| Box::new(Rdp::default())),
    Dissector::new(&VN, vnc).on(&[Range(Tcp, 5900, 5901), On(Tcp, 5500), On(Tcp, 5501), HeurTcp]).heur(|d| d.len() >= 12 && d.starts_with(b"RFB ") && d[7] == b'.' && d[11] == b'\n').decoder(|| Box::new(Vnc::default())),
    Dissector::new(&DS, dsi).on(&[On(Tcp, 548)]).heur(|d| d[0] <= 1 && d.get(1).is_none_or(|c| matches!(c, 1..=6 | 8))).decoder(|| Box::new(Dsi::default())),
] };

// ---- RDP (TPKT, X.224 and T.125 kept private to port 3389) ----
#[derive(Default)]
struct Rdp { tls: Tls, io: u16 }
impl Decoder for Rdp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d[0] != 3 && Tls::is(d) { return self.tls.frame(d, cx); }
        if d[0] != 3 {
            // Fast-path PDU: one or two length bytes.
            if d[0] & 3 != 0 { return Frame::Reject; } if d.len() < 3 { return Frame::Need(3); }
            let n = if d[1] & 0x80 != 0 { (d[1] as usize & 0x7f) << 8 | d[2] as usize } else { d[1] as usize };
            return if n < 3 { Frame::Reject } else if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) };
        }
        if d.len() < 4 { return Frame::Need(4); }
        let n = be16(d, 2).unwrap_or(0) as usize; if d[1] != 0 || n < 7 { return Frame::Reject; } if d.len() < n { return Frame::Need(n); }
        let d = &d[..n];
        if d.len() > 60 && d[7] == 0x7f { if let Some(i) = d.windows(4).position(|w| w[0] == 3 && w[1] == 0x0c && w[3] == 0 && w[2] >= 8) { self.io = le16(d, i + 4).unwrap_or(0); } }
        cx.meta.kv.push((&RD_IO, Val::U(if self.io == 0 { 1003 } else { self.io } as u64)));
        Frame::Pdu(n)
    }
}
fn mcs_name(t: u64) -> Option<&'static str> {
    Some(match t { 0 => "plumbDomainIndication", 1 => "erectDomainRequest", 2 => "mergeChannelsRequest", 8 => "disconnectProviderUltimatum", 9 => "rejectMCSPDUUltimatum", 10 => "attachUserRequest", 11 => "attachUserConfirm", 12 => "detachUserRequest", 13 => "detachUserIndication", 14 => "channelJoinRequest", 15 => "channelJoinConfirm", 16 => "channelLeaveRequest",
        25 => "sendDataRequest", 26 => "sendDataIndication", 27 => "uniformSendDataRequest", 28 => "uniformSendDataIndication", _ => return None })
}
fn rdp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if Tls::show(cx, b) { return Ok(()); }
    let io = Kv::of(cx).u(&RD_IO).unwrap_or(1003) as u16;
    if b.u8(0)? != 3 { cx.layer(&RD, b, b.len()); info!(cx, "Fast-Path PDU"); cx.data(b); return Ok(()); }
    let n = cx.layer(&TP, b, b.len()); let l = b.be16(2)?;
    append!(cx, n, ", Version: 3, Length: {l}"); cx.be(&TP_VERSION, b, 0, 1)?; cx.be(&TP_RESERVED, b, 1, 1)?; cx.be(&TP_LENGTH, b, 2, 2)?;
    let c = b.at(4); let li = c.u8(0)? as usize; let t = c.u8(1)? >> 4;
    cx.layer(&CO, c, li + 1); cx.be(&CO_LI, c, 0, 1)?; cx.bits(&CO_TYPE, c, 1, 1, 0xf0)?;
    info!(cx, "{}", CO_TYPE.lookup(t as u64).unwrap_or("Unknown"));
    let d = c.at(li + 1);
    match t {
        0xe | 0xd => {
            cx.be(&CO_DESTREF, c, 2, 2)?; cx.be(&CO_SRCREF, c, 4, 2)?; cx.bits(&CO_CLASS, c, 6, 1, 0xf0)?; cx.bits(&CO_OPTS_EXTENDED_FORMATS, c, 6, 1, 2)?; cx.bits(&CO_OPTS_NO_EXPLICIT_FLOW_CONTROL, c, 6, 1, 1)?;
            let v = c.sub(7, li.saturating_sub(6)); if v.is_empty() { return Ok(()); }
            cx.layer(&RD, v, v.len()); info!(cx, "");
            let mut o = 0; let mut sep = "";
            if !matches!(v.u8(0)?, 1 | 2 | 3) { let e = v.find(0, b'\n').map_or(v.len(), |e| e + 1); let s = cx.utf8(v.bytes(0, e)?).trim_end(); cx.add_str(&RD_COOKIE, v, 0, e, s); info_add!(cx, "{s}"); sep = ", "; o = e; }
            while o + 8 <= v.len() {
                let t = cx.be(&RD_NEG_TYPE, v, o, 1)?; let fl = v.u8(o + 1)?; let n = v.le16(o + 2)? as usize;
                match t {
                    1 => {
                        cx.be(&RD_NEGREQ_FLAGS, v, o + 1, 1)?; cx.open(); cx.flags(v, o + 1, 1, &[(&RD_NEGREQ_FLAGS_RESTRICTED_ADMIN_MODE_REQ, 1), (&RD_NEGREQ_FLAGS_REDIRECTED_AUTH_REQ, 2), (&RD_NEGREQ_FLAGS_CORRELATION_INFO_PRESENT, 8)])?; cx.close(); cx.le(&RD_NEG_LENGTH, v, o + 2, 2)?;
                        cx.le(&RD_NEGREQ_REQUESTEDPROTOCOLS, v, o + 4, 4)?; cx.open(); cx.flags_le(v, o + 4, 4, &[(&RD_NEGREQ_REQUESTEDPROTOCOLS_SSL, 1), (&RD_NEGREQ_REQUESTEDPROTOCOLS_HYBRID, 2), (&RD_NEGREQ_REQUESTEDPROTOCOLS_RDSTLS, 4), (&RD_NEGREQ_REQUESTEDPROTOCOLS_HYBRID_EX, 8)])?; cx.close(); info_add!(cx, "{sep}Negotiate Request");
                    }
                    2 => {
                        cx.be(&RD_NEGRSP_FLAGS, v, o + 1, 1)?; cx.open(); cx.flags(v, o + 1, 1, &[(&RD_NEGRSP_FLAGS_EXTENDED_CLIENT_DATA_SUPPORTED, 1), (&RD_NEGRSP_FLAGS_DYNVC_GFX_PROTOCOL_SUPPORTED, 2), (&RD_NEGRSP_FLAGS_RESTRICTED_ADMIN_MODE_SUPPORTED, 8), (&RD_NEGRSP_FLAGS_RESTRICTED_AUTHENTICATION_MODE_SUPPORTED, 16)])?; cx.close(); cx.le(&RD_NEG_LENGTH, v, o + 2, 2)?;
                        cx.le(&RD_NEGREQ_SELECTEDPROTOCOL, v, o + 4, 4)?; info_add!(cx, "{sep}Negotiate Response");
                    }
                    3 => { cx.le(&RD_NEG_LENGTH, v, o + 2, 2)?; cx.le(&RD_NEGFAILURE_FAILURECODE, v, o + 4, 4)?; info_add!(cx, "{sep}Negotiate Failure"); }
                    6 => { let _ = fl; cx.be(&RD_CORRELATIONINFO_FLAGS, v, o + 1, 1)?; cx.le(&RD_NEG_LENGTH, v, o + 2, 2)?; cx.bytes(&RD_CORRELATIONINFO_CORRELATIONID, v, o + 4, 16)?; cx.bytes(&RD_CORRELATIONINFO_RESERVED, v, o + 20, 16)?; }
                    _ => break,
                }
                sep = ", "; if n < 8 { break; } o += n;
            }
        }
        0xf => { let k = cx.gen(&CO_DESTREF, Value::U(0)); cx.hide(k); cx.bits(&CO_TPDU_NUMBER, c, 2, 1, 0x7f)?; cx.bits(&CO_EOT, c, 2, 1, 0x80)?; mcs(cx, d, io)?; }
        _ => {}
    }
    Ok(())
}
fn ber_int<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let (_, h, l) = ber(b, o)?; cx.be(f, b, o + h, l.clamp(1, 8))?; Ok(o + h + l) }
/// PER length determinant.
fn per(b: Buf, o: usize) -> R<(usize, usize)> { let l = b.u8(o)?; Ok(if l & 0x80 != 0 { ((l as usize & 0x3f) << 8 | b.u8(o + 1)? as usize, o + 2) } else { (l as usize, o + 1) }) }
fn mcs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, io: u16) -> R {
    cx.layer(&T1, b, b.len());
    let t = b.u8(0)?;
    if t == 0x7f {
        let k = b.u8(1)?; cx.add(&T1_CON, b, 0, 2, Value::U(k as u64)); cx.open(); let (_, h, _) = ber(b, 1)?; let mut o = 1 + h;
        let params = |cx: &mut Cx<'a>, f: &'static Field, o: usize| -> R<usize> {
            let (_, h, l) = ber(b, o)?; cx.add(f, b, o, h + l, Value::None); cx.open(); let e = o + h + l; let mut p = o + h;
            for f in [&T1_MAXCHANNELIDS, &T1_MAXUSERIDS, &T1_MAXTOKENIDS, &T1_NUMPRIORITIES, &T1_MINTHROUGHPUT, &T1_MAXHEIGHT, &T1_MAXMCSPDUSIZE, &T1_PROTOCOLVERSION] { if p >= e { break; } p = ber_int(cx, f, b, p)?; }
            cx.close(); Ok(e)
        };
        if k == 101 {
            cx.add(&T1_CONNECT_INITIAL_ELEMENT, b, 0, b.len(), Value::None); cx.open(); info!(cx, "Connect Initial");
            for f in [&T1_CALLINGDOMAINSELECTOR, &T1_CALLEDDOMAINSELECTOR] { let (_, h, l) = ber(b, o)?; cx.bytes(f, b, o + h, l)?; o += h + l; }
            o = ber_int(cx, &T1_UPWARDFLAG, b, o)?;
            for f in [&T1_TARGETPARAMETERS_ELEMENT, &T1_MINIMUMPARAMETERS_ELEMENT, &T1_MAXIMUMPARAMETERS_ELEMENT] { o = params(cx, f, o)?; }
        } else {
            cx.add(&T1_CONNECT_RESPONSE_ELEMENT, b, 0, b.len(), Value::None); cx.open(); info!(cx, "Connect Response");
            o = ber_int(cx, &T1_RESULT, b, o)?; o = ber_int(cx, &T1_CALLEDCONNECTID, b, o)?; o = params(cx, &T1_DOMAINPARAMETERS_ELEMENT, o)?;
        }
        let (_, h, l) = ber(b, o)?; cx.bytes(&T1_USERDATA, b, o + h, l)?; cx.close(); cx.close();
        let u = b.sub(o + h, l);
        // T.124 wrapper: the H.221 key ("Duca" or "McDn") precedes the settings blocks.
        let Some(i) = u.d.windows(4).position(|w| w == b"Duca" || w == b"McDn") else { return Ok(()) };
        let (n, p) = per(u, i + 4)?; return settings(cx, u.sub(p, n), k == 101);
    }
    let op = t >> 2; cx.add(&T1_DOM, b, 0, 1, Value::U(op as u64)); cx.open(); info!(cx, "{} ", mcs_name(op as u64).unwrap_or("Unknown"));
    let user = |cx: &mut Cx<'a>, o: usize| -> R { let v = b.be16(o)? as u64 + 1001; cx.add(&T1_INIT, b, o, 2, Value::U(v)); Ok(()) };
    let mut r = Ok(());
    match op {
        11 => { cx.add(&T1_RESULT, b, 1, 1, Value::U(b.u8(1)? as u64 >> 3 & 0)); if t & 2 != 0 { user(cx, 2)?; } }
        14 => { user(cx, 1)?; let c = cx.be(&T1_CHAN, b, 3, 2)?; info_add!(cx, "{c}"); }
        15 => { cx.add(&T1_RESULT, b, 1, 1, Value::U(0)); user(cx, 2)?; if t & 2 != 0 { let c = cx.be(&T1_CHAN, b, 6, 2)?; info_add!(cx, "{c}"); } }
        25 | 26 => {
            user(cx, 1)?; let ch = cx.be(&T1_CHAN, b, 3, 2)? as u16; cx.bits(&T1_DATAPRIORITY, b, 5, 1, 0xc0)?; let (n, o) = per(b, 6)?; cx.bytes(&T1_USERDATA, b, o, n)?; cx.close();
            r = send_data(cx, b.sub(o, n), ch == io); cx.open();
        }
        _ => {}
    }
    cx.close(); r
}
fn settings<'a>(cx: &mut Cx<'a>, b: Buf<'a>, client: bool) -> R {
    cx.layer(&RD, b, b.len()); cx.add(if client { &RD_CLIENTDATA } else { &RD_SERVERDATA }, b, 0, b.len(), Value::None); cx.open();
    info!(cx, "{}", if client { "ClientData" } else { "ServerData" });
    let mut o = 0;
    while o + 4 <= b.len() {
        let t = b.le16(o)?; let n = b.le16(o + 2)? as usize; let s = b.sub(o, n);
        let f = match t { 0xc001 => &RD_CLIENT_COREDATA, 0xc002 => &RD_CLIENT_SECURITYDATA, 0xc003 => &RD_CLIENT_NETWORKDATA, 0xc004 => &RD_CLIENT_CLUSTERDATA, 0xc005 => &RD_CLIENT_MONITORDATA, 0xc006 => &RD_CLIENT_MSGCHANNELDATA, 0xc008 => &RD_CLIENT_MONITOREXDATA, 0xc00a => &RD_CLIENT_MULTITRANSPORTDATA, 0x0c01 => &RD_SERVER_COREDATA, 0x0c02 => &RD_SERVER_SECURITYDATA, 0x0c03 => &RD_SERVER_NETWORKDATA, 0x0c04 => &RD_SERVER_MSGCHANNELDATA, 0x0c08 => &RD_SERVER_MULTITRANSPORTDATA, _ if client => &RD_UNKNOWNDATA_CLIENT, _ => &RD_UNKNOWNDATA_SERVER };
        cx.add(f, s, 0, s.len(), Value::None); cx.open(); cx.le(&RD_HTYPE, s, 0, 2)?; cx.le(&RD_HEADER_LENGTH, s, 2, 2)?;
        let more = |cx: &mut Cx<'a>, l: &[(&'static Field, usize)], mut p: usize| -> R { for (f, n) in l { if p + n > s.len() { break; } if f.ty == Ty::Bytes { cx.bytes(f, s, p, *n)?; } else if f.ty == Ty::Str { cx.utf16(f, s, p, *n)?; } else { cx.le(f, s, p, *n)?; } p += n; } Ok(()) };
        match t {
            0xc001 => { cx.le(&RD_VERSION_MAJOR, s, 4, 2)?; cx.le(&RD_VERSION_MINOR, s, 6, 2)?; more(cx, &[(&RD_DESKTOP_WIDTH, 2), (&RD_DESKTOP_HEIGHT, 2), (&RD_COLORDEPTH, 2), (&RD_SASSEQUENCE, 2), (&RD_KEYBOARDLAYOUT, 4), (&RD_CLIENT_BUILD, 4), (&RD_CLIENT_NAME, 32), (&RD_KEYBOARD_TYPE, 4), (&RD_KEYBOARD_SUBTYPE, 4), (&RD_KEYBOARD_FUNCTIONKEY, 4), (&RD_IMEFILENAME, 64), (&RD_POSTBETA2COLORDEPTH, 2), (&RD_CLIENT_PRODUCTID, 2), (&RD_SERIALNUMBER, 4), (&RD_HIGHCOLORDEPTH, 2), (&RD_SUPPORTEDCOLORDEPTHS, 2), (&RD_EARLYCAPABILITYFLAGS, 2), (&RD_CLIENT_DIGPRODUCTID, 64), (&RD_CONNECTIONTYPE, 1), (&RD_PAD1OCTET, 1), (&RD_SERVERSELECTEDPROTOCOL, 4)], 8)?; }
            0x0c01 => { cx.le(&RD_VERSION_MAJOR, s, 4, 2)?; cx.le(&RD_VERSION_MINOR, s, 6, 2)?; more(cx, &[(&RD_CLIENT_REQUESTEDPROTOCOLS, 4), (&RD_EARLYCAPABILITYFLAGS, 2)], 8)?; }
            0xc002 => more(cx, &[(&RD_ENCRYPTIONMETHODS, 4), (&RD_EXTENCRYPTIONMETHODS, 4)], 4)?,
            0x0c02 => { let m = cx.le(&RD_ENCRYPTIONMETHOD, s, 4, 4)?; let l = cx.le(&RD_ENCRYPTIONLEVEL, s, 8, 4)?; info_add!(cx, " Encryption: {} ({})", RD_ENCRYPTIONMETHOD.lookup(m).unwrap_or("Unknown"), RD_ENCRYPTIONLEVEL.lookup(l).unwrap_or("Unknown")); }
            0xc003 => {
                let c = cx.le(&RD_CHANNELCOUNT, s, 4, 4)?; cx.add(&RD_CHANNELDEFARRAY, s, 8, s.len().saturating_sub(8), Value::None); cx.open();
                for i in 0..c as usize { let p = 8 + i * 12; if p + 12 > s.len() { break; } let nm = cx.utf8(s.bytes(p, 8)?.split(|c| *c == 0).next().unwrap_or(&[])); cx.add_str(&RD_NAME, s, p, 8, nm); cx.le(&RD_OPTIONS, s, p + 8, 4)?; cx.open(); cx.flags_le(s, p + 8, 4, &[(&RD_OPTIONS_INITIALIZED, 1 << 31), (&RD_OPTIONS_ENCRYPT_RDP, 1 << 30), (&RD_OPTIONS_ENCRYPT_SC, 1 << 29), (&RD_OPTIONS_ENCRYPT_CS, 1 << 28), (&RD_OPTIONS_PRIORITY_HIGH, 1 << 27), (&RD_OPTIONS_PRIORITY_MED, 1 << 26), (&RD_OPTIONS_PRIORITY_LOW, 1 << 25), (&RD_OPTIONS_COMPRESS_RDP, 1 << 23), (&RD_OPTIONS_COMPRESS, 1 << 22), (&RD_OPTIONS_SHOWPROTOCOL, 1 << 21), (&RD_OPTIONS_REMOTECONTROLPERSISTENT, 1 << 20)])?; cx.close(); }
                cx.close();
            }
            0x0c03 => { cx.le(&RD_MCSCHANNELID, s, 4, 2)?; let c = cx.le(&RD_CHANNELCOUNT, s, 6, 2)? as usize; cx.add(&RD_CHANNELIDARRAY, s, 8, s.len().saturating_sub(8), Value::None); cx.open(); for i in 0..c { cx.le(&RD_MCSCHANNELID, s, 8 + i * 2, 2)?; } if c % 2 == 1 && 8 + c * 2 + 2 <= s.len() { cx.le(&RD_PAD, s, 8 + c * 2, 2)?; } cx.close(); }
            0xc004 => more(cx, &[(&RD_CLUSTERFLAGS, 4), (&RD_REDIRECTEDSESSIONID, 4)], 4)?,
            0x0c04 => more(cx, &[(&RD_MSGCHANNELID, 2)], 4)?,
            0x0c08 | 0xc00a => more(cx, &[(&RD_MULTITRANSPORTFLAGS, 4)], 4)?,
            _ => {}
        }
        cx.close(); if n < 4 { break; } o += n;
    }
    cx.close(); Ok(())
}
fn sec<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.le(&RD_FLAGS, b, 0, 2)?; cx.open(); cx.flags_le(b, 0, 2, &[(&RD_FLAGS_PKT, 0x4c1), (&RD_FLAGS_ENCRYPT, 8), (&RD_FLAGS_RESETSEQNO, 16), (&RD_FLAGS_IGNORESEQNO, 32), (&RD_FLAGS_LICENSEENCRYPT, 0x200), (&RD_FLAGS_SECURECHECKSUM, 0x800), (&RD_FLAGS_FLAGSHIVALID, 0x8000)])?; cx.close(); cx.le(&RD_FLAGSHI, b, 2, 2)?; Ok(())
}
fn send_data<'a>(cx: &mut Cx<'a>, b: Buf<'a>, io: bool) -> R {
    cx.layer(&RD, b, b.len()); cx.add(&RD_SENDDATA, b, 0, b.len(), Value::None); cx.open();
    if !io {
        info!(cx, "Virtual Channel PDU"); cx.bytes(&RD_CHANNELPDUHEADER, b, 0, 8)?; cx.open(); cx.le(&RD_LENGTH, b, 0, 4)?; cx.le(&RD_CHANNELFLAGS, b, 4, 4)?; cx.open();
        cx.flags_le(b, 4, 4, &[(&RD_CHANNELFLAG_FIRST, 1), (&RD_CHANNELFLAG_LAST, 2), (&RD_CHANNELFLAG_SHOWPROTOCOL, 0x10), (&RD_CHANNELFLAG_SUSPEND, 0x20), (&RD_CHANNELFLAG_RESUME, 0x40), (&RD_CHANNELPACKET_COMPRESSED, 0x20_0000), (&RD_CHANNELPACKET_ATFRONT, 0x40_0000), (&RD_CHANNELPACKET_FLUSHED, 0x80_0000), (&RD_CHANNELPACKET_COMPRESSIONTYPE, 0xf_0000)])?;
        cx.close(); cx.close(); if b.len() > 8 { cx.bytes(&RD_VIRTUALCHANNELDATA, b, 8, b.len() - 8)?; } cx.close(); return Ok(());
    }
    let share = b.le16(0)? as usize == b.len() && b.le16(2)? & 0xf0 == 0x10;
    let fl = b.le16(0)?;
    if share {
        cx.bytes(&RD_SHARECONTROLHEADER, b, 0, b.len())?; cx.open(); cx.le(&RD_TOTALLENGTH, b, 0, 2)?; let t = cx.le(&RD_PDUTYPE, b, 2, 2)?; cx.open(); cx.flags_le(b, 2, 2, &[(&RD_PDUTYPE_TYPE, 0xf), (&RD_PDUTYPE_VERSIONLOW, 0xf0), (&RD_PDUTYPE_VERSIONHIGH, 0xff00)])?; cx.close(); if b.len() >= 6 { cx.le(&RD_PDUSOURCE, b, 4, 2)?; }
        match t & 0xf {
            1 | 3 => {
                info!(cx, "{} Active PDU", if t & 0xf == 1 { "Demand" } else { "Confirm" }); cx.le(&RD_SHAREID, b, 6, 4)?; let mut o = 10; if t & 0xf == 3 { cx.le(&RD_ORIGINATORID, b, o, 2)?; o += 2; }
                let l = cx.le(&RD_LENGTHSOURCEDESCRIPTOR, b, o, 2)? as usize; cx.le(&RD_LENGTHCOMBINEDCAPABILITIES, b, o + 2, 2)?; let sd = cx.utf8(b.bytes(o + 4, l)?).trim_end_matches('\0'); cx.add_str(&RD_SOURCEDESCRIPTOR, b, o + 4, l, sd); o += 4 + l;
                let c = cx.le(&RD_NUMBERCAPABILITIES, b, o, 2)?; cx.le(&RD_PAD2OCTETS, b, o + 2, 2)?; o += 4;
                for _ in 0..c { if o + 4 > b.len() { break; } let n = b.le16(o + 2)? as usize; cx.add(&RD_CAPABILITYSET, b, o, n, Value::None); cx.open(); cx.le(&RD_CAPABILITYSETTYPE, b, o, 2)?; cx.le(&RD_LENGTHCAPABILITY, b, o + 2, 2)?; if n > 4 { cx.bytes(&RD_CAPABILITYDATA, b, o + 4, n - 4)?; } cx.close(); if n < 4 { break; } o += n; }
            }
            6 => info!(cx, "Deactivate All PDU"),
            7 => {
                cx.le(&RD_SHAREID, b, 6, 4)?; cx.le(&RD_PAD1, b, 10, 1)?; cx.le(&RD_STREAMID, b, 11, 1)?; cx.le(&RD_UNCOMPRESSEDLENGTH, b, 12, 2)?; let p = cx.le(&RD_PDUTYPE2, b, 14, 1)?; cx.le(&RD_COMPRESSEDTYPE, b, 15, 1)?; cx.open(); cx.flags(b, 15, 1, &[(&RD_COMPRESSEDTYPE_TYPE, 0xf), (&RD_COMPRESSEDTYPE_COMPRESSED, 0x20), (&RD_COMPRESSEDTYPE_ATFRONT, 0x40), (&RD_COMPRESSEDTYPE_FLUSHED, 0x80)])?; cx.close(); cx.le(&RD_COMPRESSEDLENGTH, b, 16, 2)?;
                info!(cx, "RDP PDU Type: {}", RD_PDUTYPE2.lookup(p).unwrap_or("Unknown"));
                match p {
                    20 => { let a = cx.le(&RD_ACTION, b, 18, 2)?; info_add!(cx, ", Action: {}", RD_ACTION.lookup(a).unwrap_or("Unknown")); cx.le(&RD_GRANTID, b, 20, 2)?; cx.le(&RD_CONTROLID, b, 22, 4)?; }
                    31 => { cx.le(&RD_MESSAGETYPE, b, 18, 2)?; cx.le(&RD_TARGETUSER, b, 20, 2)?; }
                    39 | 40 => { cx.le(&RD_NUMBERENTRIES, b, 18, 2)?; cx.le(&RD_TOTALNUMBERENTRIES, b, 20, 2)?; cx.le(&RD_MAPFLAGS, b, 22, 2)?; cx.open(); cx.flags_le(b, 22, 2, &[(&RD_MAPFLAGS_FONTMAPFIRST, 1), (&RD_MAPFLAGS_FONTMAPLAST, 2)])?; cx.close(); cx.le(&RD_ENTRYSIZE, b, 24, 2)?; }
                    _ => {}
                }
            }
            10 => info!(cx, "Server Redirection PDU"),
            _ => info!(cx, "Unknown"),
        }
        cx.close();
    } else if fl & 0x80 != 0 {
        cx.add(&RD_VALIDCLIENTLICENSEDATA, b, 0, b.len(), Value::None); cx.open(); sec(cx, b)?; let t = cx.be(&RD_BMSGTYPE, b, 4, 1)?; info!(cx, "{}", RD_BMSGTYPE.lookup(t).unwrap_or("Unknown")); cx.be(&RD_BVERSION, b, 5, 1)?; cx.le(&RD_WMSGSIZE, b, 6, 2)?;
        if t == 0xff { cx.le(&RD_ERRORCODE, b, 8, 4)?; cx.le(&RD_STATETRANSITION, b, 12, 4)?; cx.le(&RD_WBLOBTYPE, b, 16, 2)?; let l = cx.le(&RD_WBLOBLEN, b, 18, 2)? as usize; if l > 0 { cx.bytes(&RD_BLOBDATA, b, 20, l)?; } }
        cx.close();
    } else if fl & 0x40 != 0 {
        info!(cx, "ClientInfo"); cx.add(&RD_CLIENTINFOPDU, b, 0, b.len(), Value::None); cx.open(); sec(cx, b)?;
        if fl & 8 == 0 {
            cx.le(&RD_CODEPAGE, b, 4, 4)?; cx.le(&RD_OPTIONFLAGS, b, 8, 4)?; let mut l = [0; 5]; for (i, f) in [&RD_DOMAIN_LENGTH, &RD_USERNAME_LENGTH, &RD_PASSWORD_LENGTH, &RD_ALTERNATESHELL_LENGTH, &RD_WORKINGDIR_LENGTH].into_iter().enumerate() { l[i] = cx.le(f, b, 12 + i * 2, 2)? as usize; }
            let mut o = 22; for (f, l) in [&RD_DOMAIN, &RD_USERNAME, &RD_PASSWORD, &RD_ALTERNATESHELL, &RD_WORKINGDIR].into_iter().zip(l) { cx.utf16(f, b, o, l + 2)?; o += l + 2; }
        } else { cx.data(b.at(4)); }
        cx.close();
    } else if fl & 1 != 0 { info!(cx, "SecurityExchange"); sec(cx, b)?; } else { info!(cx, "Unknown"); sec(cx, b)?; cx.data(b.at(4)); }
    cx.close(); Ok(())
}

// ---- VNC: RFB (RFC 6143) ----
fn vnc_enc(v: u64) -> Option<&'static str> {
    Some(match v as i64 as i32 { 0 => "Raw", 1 => "CopyRect", 2 => "RRE", 4 => "CoRRE", 5 => "Hextile", 6 => "Zlib", 7 => "Tight", 8 => "ZlibHex", 15 => "TRLE", 16 => "ZRLE", 21 => "JPEG", -223 => "DesktopSize (pseudo)", -224 => "LastRect (pseudo)", -232 => "Pointer pos (pseudo)", -239 => "Rich Cursor (pseudo)", -240 => "X Cursor (pseudo)", -258 => "QEMU Extended Key Event (pseudo)", -307 => "Desktop Name (pseudo)", -308 => "Extended DesktopSize (pseudo)", -312 => "Fence (pseudo)", -313 => "Continuous Updates (pseudo)", _ => return None })
}
/// `st` counts handshake steps: 0 server version, 1 client version, 2 security types, 3 selection, 4 challenge, 5 response, 6 result, 7 share flag, 8 parameters, 9 normal.
#[derive(Default)]
struct Vnc { st: u8, srv: u8, v: u8, sec: u8, bpp: u8 }
fn rects(d: &[u8], bpp: usize) -> Option<usize> {
    let n = be16(d, 2)?; let mut o = 4;
    for _ in 0..n {
        let (w, h, e) = (be16(d, o + 4)? as usize, be16(d, o + 6)? as usize, be32(d, o + 8)? as i32); o += 12;
        let q = |o: usize| Some(be32(d, o)? as usize);
        o += match e { 0 => w.checked_mul(h)?.checked_mul(bpp)?, 1 => 4, 2 => 4 + bpp + q(o)?.checked_mul(bpp + 8)?, 4 => 4 + bpp + q(o)?.checked_mul(bpp + 4)?, 6 | 8 | 16 => 4 + q(o)?, -224 => return Some(o), -223 | -232 => 0, -239 => w * h * bpp + w.div_ceil(8) * h, -240 => 6 + 2 * w.div_ceil(8) * h, -307 => 4 + q(o)?, -308 => 4 + 16 * *d.get(o)? as usize, _ => return Some(d.len()) };
        if o > 64 << 20 { return Some(d.len()); }
    }
    Some(o)
}
impl Decoder for Vnc {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let kv = &mut cx.meta.kv;
        if d.starts_with(b"RFB ") && self.st < 2 {
            if d.len() < 12 { return Frame::Need(12); }
            if self.st == 0 { self.srv = cx.dir; } else if self.srv == cx.dir { self.st = 0; }
            kv.push((&VN_KIND, Val::U(self.st as u64))); self.v = if self.st == 0 { d[10] } else { self.v.min(d[10]) }; self.st += 1; return Frame::Pdu(12);
        }
        let s = cx.dir == self.srv;
        macro_rules! need { ($n:expr) => { if d.len() < $n { return Frame::Need($n); } }; }
        let auth = |t: u8| match t { 2 => 4, _ => 6 };
        let (k, n) = match self.st {
            2 if s && self.v < b'7' => { need!(4); self.sec = d[3]; self.st = if self.sec == 2 { 4 } else { 7 }; (12, 4) }
            2 if s => { let n = 1 + d[0] as usize; need!(n); self.st = 3; (2, n) }
            3 if !s => { self.sec = d[0]; self.st = auth(self.sec); if self.sec == 1 && self.v < b'8' { self.st = 7; } (3, 1) }
            4 if s && self.sec == 2 => { need!(16); self.st = 5; (4, 16) }
            5 if !s => { need!(16); self.st = 6; (5, 16) }
            6 if s => { need!(4); let n = if d[3] != 0 && self.v >= b'8' && d.len() >= 8 { 8 + be32(d, 4).unwrap_or(0) as usize } else { 4 }; if n > 4096 { return Frame::Reject; } need!(n); self.st = 7; (6, n) }
            7 if !s => { self.st = 8; (7, 1) }
            8 if s => { need!(24); let n = 24 + be32(d, 20).unwrap_or(0) as usize; if n > 1 << 16 { return Frame::Reject; } need!(n); self.bpp = d[4]; self.st = 9; (8, n) }
            9 if !s => {
                let n = match d[0] { 0 => 20, 2 => { need!(4); 4 + 4 * be16(d, 2).unwrap_or(0) as usize } 3 => 10, 4 => 8, 5 => 6, 6 => { need!(8); 8 + (be32(d, 4).unwrap_or(0) as i32).unsigned_abs() as usize } 128 => { need!(4); 4 + be16(d, 2).unwrap_or(0) as usize } 150 => 10, 248 => { need!(9); 9 + d[8] as usize } 250 => 4, 251 => { need!(8); 8 + 16 * d[6] as usize } 255 => { need!(2); if d[1] == 0 { 12 } else { d.len() } } _ => d.len() };
                if n > 64 << 20 { return Frame::Reject; } need!(n); if d[0] == 0 { self.bpp = d[4]; } (9, n)
            }
            9 => {
                let n = match d[0] { 0 => match rects(d, self.bpp as usize / 8) { Some(n) => n, None => return Frame::Need(d.len() + 1) }, 1 => { need!(6); 6 + 6 * be16(d, 4).unwrap_or(0) as usize } 2 | 150 => 1, 3 => { need!(8); 8 + (be32(d, 4).unwrap_or(0) as i32).unsigned_abs() as usize } 128 => { need!(4); 4 + be16(d, 2).unwrap_or(0) as usize } 248 => { need!(9); 9 + d[8] as usize } 250 => 4, _ => d.len() };
                if n > 64 << 20 { return Frame::Reject; } need!(n); (10, n)
            }
            _ => (11, d.len()),
        };
        kv.push((&VN_KIND, Val::U(k))); kv.push((&VN_BPP, Val::U(self.bpp as u64))); Frame::Pdu(n)
    }
}
fn vnc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx); let k = kv.u(&VN_KIND).unwrap_or(11); let bpp = kv.u(&VN_BPP).unwrap_or(32) as usize / 8;
    cx.layer(&VN, b, b.len());
    let pixfmt = |cx: &mut Cx<'a>, o: usize, f: [&'static Field; 10]| -> R { let mut p = o; for (i, f) in f.into_iter().enumerate() { let n = if (4..7).contains(&i) { 2 } else { 1 }; cx.be(f, b, p, n)?; p += n; } cx.add(&VN_PADDING, b, p, 3, Value::None); Ok(()) };
    match k {
        0 | 1 => { let s = cx.str(if k == 0 { &VN_SERVER_PROTO_VER } else { &VN_CLIENT_PROTO_VER }, b, 4, 7)?; info!(cx, "{} protocol version: {s}", if k == 0 { "Server" } else { "Client" }); }
        2 => { info!(cx, "Security types supported"); let n = cx.be(&VN_NUM_SECURITY_TYPES, b, 0, 1)? as usize; for i in 0..n { cx.be(&VN_SECURITY_TYPE, b, 1 + i, 1)?; } }
        12 => { info!(cx, "Security types supported"); cx.be(&VN_SERVER_SECURITY_TYPE, b, 0, 4)?; }
        3 => { let t = cx.be(&VN_CLIENT_SECURITY_TYPE, b, 0, 1)?; info!(cx, "Security type {} ({t}) selected by client", VN_CLIENT_SECURITY_TYPE.lookup(t).unwrap_or("Unknown")); }
        4 => { info!(cx, "Authentication challenge from server"); cx.bytes(&VN_AUTH_CHALLENGE, b, 0, 16)?; }
        5 => { info!(cx, "Authentication response from client"); cx.bytes(&VN_AUTH_RESPONSE, b, 0, 16)?; }
        6 => { info!(cx, "Authentication result"); cx.bits(&VN_AUTH_RESULT, b, 0, 4, 1)?; if b.len() > 8 { let n = cx.be(&VN_AUTH_ERROR_LEN, b, 4, 4)? as usize; cx.str(&VN_AUTH_ERROR, b, 8, n)?; } }
        7 => { info!(cx, "Share desktop flag"); cx.be(&VN_SHARE_DESKTOP_FLAG, b, 0, 1)?; }
        8 => {
            info!(cx, "Server framebuffer parameters"); cx.be(&VN_WIDTH, b, 0, 2)?; cx.be(&VN_HEIGHT, b, 2, 2)?;
            pixfmt(cx, 4, [&VN_SERVER_BITS_PER_PIXEL, &VN_SERVER_DEPTH, &VN_SERVER_BIG_ENDIAN_FLAG, &VN_SERVER_TRUE_COLOR_FLAG, &VN_SERVER_RED_MAX, &VN_SERVER_GREEN_MAX, &VN_SERVER_BLUE_MAX, &VN_SERVER_RED_SHIFT, &VN_SERVER_GREEN_SHIFT, &VN_SERVER_BLUE_SHIFT])?;
            let n = cx.be(&VN_DESKTOP_NAME_LEN, b, 20, 4)? as usize; if n > 0 { cx.str(&VN_DESKTOP_NAME, b, 24, n)?; }
        }
        9 => {
            let t = cx.be(&VN_CLIENT_MESSAGE_TYPE, b, 0, 1)?; cx.open();
            match t {
                0 => { info!(cx, "Client set pixel format"); cx.add(&VN_PADDING, b, 1, 3, Value::None); pixfmt(cx, 4, [&VN_CLIENT_BITS_PER_PIXEL, &VN_CLIENT_DEPTH, &VN_CLIENT_BIG_ENDIAN_FLAG, &VN_CLIENT_TRUE_COLOR_FLAG, &VN_CLIENT_RED_MAX, &VN_CLIENT_GREEN_MAX, &VN_CLIENT_BLUE_MAX, &VN_CLIENT_RED_SHIFT, &VN_CLIENT_GREEN_SHIFT, &VN_CLIENT_BLUE_SHIFT])?; }
                2 => { info!(cx, "Client set encodings"); cx.add(&VN_PADDING, b, 1, 1, Value::None); let n = cx.be(&VN_CLIENT_SET_ENCODINGS_NUM, b, 2, 2)? as usize; for i in 0..n { cx.be_i(&VN_ENC, b, 4 + i * 4, 4)?; } }
                3 => { info!(cx, "Client framebuffer update request"); cx.be(&VN_UPDATE_REQ_INCREMENTAL, b, 1, 1)?; for (i, f) in [&VN_UPDATE_REQ_X_POS, &VN_UPDATE_REQ_Y_POS, &VN_UPDATE_REQ_WIDTH, &VN_UPDATE_REQ_HEIGHT].into_iter().enumerate() { cx.be(f, b, 2 + i * 2, 2)?; } }
                4 => { info!(cx, "Client key event"); cx.be(&VN_KEY_DOWN, b, 1, 1)?; cx.add(&VN_PADDING, b, 2, 2, Value::None); cx.be(&VN_KEY, b, 4, 4)?; }
                5 => { info!(cx, "Client pointer event"); for (i, f) in [&VN_BUTTON_1_POS, &VN_BUTTON_2_POS, &VN_BUTTON_3_POS, &VN_BUTTON_4_POS, &VN_BUTTON_5_POS, &VN_BUTTON_6_POS, &VN_BUTTON_7_POS, &VN_BUTTON_8_POS].into_iter().enumerate() { cx.bits(f, b, 1, 1, 1 << i)?; } cx.be(&VN_POINTER_X_POS, b, 2, 2)?; cx.be(&VN_POINTER_Y_POS, b, 4, 2)?; }
                6 => { info!(cx, "Client cut text"); cx.add(&VN_PADDING, b, 1, 3, Value::None); let n = cx.be(&VN_CLIENT_CUT_TEXT_LEN, b, 4, 4)? as usize; if (n as i32) >= 0 { cx.str(&VN_CLIENT_CUT_TEXT, b, 8, n)?; } }
                248 => fence(cx, b)?,
                150 => info!(cx, "Client Enable Continuous Updates"),
                128 => mirror(cx, b)?,
                255 => { if cx.be(&VN_QEMU_MSG_SUBTYPE, b, 1, 1)? == 0 { info!(cx, "QEMU Extended Key Event"); cx.be(&VN_QEMU_KEY_EVENT_DOWN_FLAG, b, 2, 2)?; cx.be(&VN_QEMU_KEY_EVENT_KEYSUM, b, 4, 4)?; cx.be(&VN_QEMU_KEY_EVENT_KEYCODE, b, 8, 4)?; } else { info!(cx, "Unknown QEMU message subtype"); } }
                _ => info!(cx, "Unknown client message type ({t})"),
            }
            cx.close();
        }
        10 => {
            let t = cx.be(&VN_SERVER_MESSAGE_TYPE, b, 0, 1)?; cx.open();
            match t {
                0 => {
                    info!(cx, "Server framebuffer update"); cx.add(&VN_PADDING, b, 1, 1, Value::None); let n = cx.be(&VN_FB_UPDATE_NUM_RECTS, b, 2, 2)?; let mut o = 4;
                    for _ in 0..n {
                        if o + 12 > b.len() { break; }
                        for (i, f) in [&VN_FB_UPDATE_X_POS, &VN_FB_UPDATE_Y_POS, &VN_FB_UPDATE_WIDTH, &VN_FB_UPDATE_HEIGHT].into_iter().enumerate() { cx.be(f, b, o + i * 2, 2)?; }
                        let (w, h) = (b.be16(o + 4)? as usize, b.be16(o + 6)? as usize); let e = cx.be_i(&VN_FBENC, b, o + 8, 4)?; o += 12; cx.open();
                        match e {
                            0 => { let l = w * h * bpp; cx.bytes(&VN_RAW_PIXEL_DATA, b, o, l)?; o += l; }
                            1 => { cx.be(&VN_COPYRECT_SRC_X_POS, b, o, 2)?; cx.be(&VN_COPYRECT_SRC_Y_POS, b, o + 2, 2)?; o += 4; }
                            2 | 4 => { let c = cx.be(&VN_RRE_NUM_SUBRECTS, b, o, 4)?; cx.bytes(&VN_RRE_BG_PIXEL, b, o + 4, bpp)?; o += 4 + bpp; let s = if e == 2 { 2 } else { 1 }; for _ in 0..c { cx.bytes(&VN_RRE_SUBRECT_PIXEL, b, o, bpp)?; o += bpp; for f in [&VN_RRE_SUBRECT_X_POS, &VN_RRE_SUBRECT_Y_POS, &VN_RRE_SUBRECT_WIDTH, &VN_RRE_SUBRECT_HEIGHT] { cx.be(f, b, o, s)?; o += s; } } }
                            6 | 8 | 16 => { let l = b.be32(o)? as usize; cx.data(b.sub(o + 4, l)); o += 4 + l; }
                            -223 | -232 => {}
                            _ => { cx.data(b.at(o)); cx.close(); break; }
                        }
                        cx.close();
                    }
                }
                1 => { info!(cx, "Server set colormap entries"); cx.add(&VN_PADDING, b, 1, 1, Value::None); cx.be(&VN_COLORMAP_FIRST_COLOR, b, 2, 2)?; let n = cx.be(&VN_COLORMAP_GROUPS, b, 4, 2)? as usize; for i in 0..n { for (j, f) in [&VN_COLORMAP_RED, &VN_COLORMAP_GREEN, &VN_COLORMAP_BLUE].into_iter().enumerate() { cx.be(f, b, 6 + i * 6 + j * 2, 2)?; } } }
                2 => info!(cx, "Server ring bell on client"),
                3 => { info!(cx, "Server cut text"); cx.add(&VN_PADDING, b, 1, 3, Value::None); let n = cx.be(&VN_SERVER_CUT_TEXT_LEN, b, 4, 4)? as usize; if (n as i32) >= 0 { cx.str(&VN_SERVER_CUT_TEXT, b, 8, n)?; } }
                248 => fence(cx, b)?,
                150 => info!(cx, "Server End Continuous Updates"),
                128 => mirror(cx, b)?,
                _ => info!(cx, "Unknown server message type ({t})"),
            }
            cx.close();
        }
        _ => cx.data(b),
    }
    Ok(())
}
fn fence<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { info!(cx, "Fence"); cx.add(&VN_PADDING, b, 1, 3, Value::None); cx.be(&VN_FENCE_FLAGS, b, 4, 4)?; cx.open(); cx.flags(b, 4, 4, &[(&VN_FENCE_REQUEST, 1 << 31), (&VN_FENCE_SYNC_NEXT, 4), (&VN_FENCE_BLOCK_AFTER, 2), (&VN_FENCE_BLOCK_BEFORE, 1)])?; cx.close(); let n = cx.be(&VN_FENCE_PAYLOAD_LENGTH, b, 8, 1)? as usize; if n > 0 { cx.bytes(&VN_FENCE_PAYLOAD, b, 9, n)?; } Ok(()) }
fn mirror<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = cx.be(&VN_MIRRORLINK_TYPE, b, 1, 1)?; cx.be(&VN_MIRRORLINK_LENGTH, b, 2, 2)?;
    info!(cx, "MirrorLink ({})", match t { 0 => "ByeBye", 1 => "Server Display Configuration", 2 => "Client Display Configuration", 3 => "Server Event Configuration", 4 => "Client Event Configuration", 5 => "Event Mapping", 6 => "Event Mapping Request", 7 => "Key Event Listing", 8 => "Key Event Listing Request", 9 => "Virtual Keyboard Trigger", 10 => "Virtual Keyboard Trigger Request", 11 => "Device Status", 12 => "Device Status Request", 13 => "Content Attestation", 14 => "Content Attestation Request", 16 => "Framebuffer Blocking Notification", 18 => "Audio Blocking Notification", 20 => "Touch Event", 21 => "Framebuffer Alternative Text", 22 => "Framebuffer Alternative Text Request", _ => "Unknown" });
    Ok(())
}

// ---- AFP over DSI ----
fn afp_cmd(c: u64) -> Option<&'static str> {
    Some(match c {
        1 => "FPByteRangeLock", 2 => "FPCloseVol", 3 => "FPCloseDir", 4 => "FPCloseFork", 5 => "FPCopyFile", 6 => "FPCreateDir", 7 => "FPCreateFile", 8 => "FPDelete", 9 => "FPEnumerate", 10 => "FPFlush", 11 => "FPFlushFork", 14 => "FPGetForkParms", 15 => "FPGetSrvrInfo", 16 => "FPGetSrvrParms", 17 => "FPGetVolParms", 18 => "FPLogin", 19 => "FPLoginCont", 20 => "FPLogout", 21 => "FPMapID", 22 => "FPMapName", 23 => "FPMoveAndRename",
        24 => "FPOpenVol", 25 => "FPOpenDir", 26 => "FPOpenFork", 27 => "FPRead", 28 => "FPRename", 29 => "FPSetDirParms", 30 => "FPSetFileParms", 31 => "FPSetForkParms", 32 => "FPSetVolParms", 33 => "FPWrite", 34 => "FPGetFileDirParms", 35 => "FPSetFileDirParms", 36 => "FPChangePassword", 37 => "FPGetUserInfo", 38 => "FPGetSrvrMsg", 39 => "FPCreateID", 40 => "FPDeleteID", 41 => "FPResolveID", 42 => "FPExchangeFiles", 43 => "FPCatSearch",
        48 => "FPOpenDT", 49 => "FPCloseDT", 51 => "FPGetIcon", 52 => "FPGetIconInfo", 53 => "FPAddAPPL", 54 => "FPRemoveAPPL", 55 => "FPGetAPPL", 56 => "FPAddComment", 57 => "FPRemoveComment", 58 => "FPGetComment", 59 => "FPByteRangeLockExt", 60 => "FPReadExt", 61 => "FPWriteExt", 62 => "FPGetAuthMethods", 63 => "FPLoginExt", 64 => "FPGetSessionToken", 65 => "FPDisconnectOldSession", 66 => "FPEnumerateExt", 67 => "FPCatSearchExt", 68 => "FPEnumerateExt2",
        69 => "FPGetExtAttr", 70 => "FPSetExtAttr", 71 => "FPRemoveExtAttr", 72 => "FPListExtAttrs", 73 => "FPGetACL", 74 => "FPSetACL", 75 => "FPAccess", 76 => "FPSpotlightRPC", 78 => "FPSyncDir", 79 => "FPSyncFork", 122 => "FPZzzzz", 192 => "FPAddIcon", _ => return None,
    })
}
fn afp_err(e: u64) -> Option<&'static str> {
    Some(match e as i64 as i32 {
        0 => "success", -5000 => "permission denied", -5001 => "logincont", -5002 => "bad uam", -5003 => "bad vers", -5004 => "bitmap error", -5005 => "can't move", -5006 => "deny conflict", -5007 => "dir not empty", -5008 => "disk full", -5009 => "eof error", -5010 => "file busy", -5011 => "flat volume", -5012 => "item not found", -5013 => "lock error", -5014 => "misc error", -5015 => "no more locks", -5016 => "no server", -5017 => "object exists", -5018 => "object not found", -5019 => "parameter error",
        -5020 => "range not locked", -5021 => "range overlap", -5022 => "session closed", -5023 => "user not authenticated", -5024 => "call not supported", -5025 => "object type error", -5026 => "too many files open", -5027 => "server going down", -5028 => "can't rename", -5029 => "directory not found", -5030 => "icon type error", -5031 => "volume locked", -5032 => "object locked", _ => return None,
    })
}
#[derive(Default)]
struct Dsi { reqs: Pending<u8> }
impl Decoder for Dsi {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let r = fixed(d, 16, |d| Some(16 + be32(d, 8)? as usize));
        if matches!(r, Frame::Pdu(_)) {
            let id = be16(d, 2).unwrap_or(0) as u64; let afp = matches!(d[1], 2 | 6);
            if d[0] == 0 { if afp { self.reqs.put(id, cx.pkt, cx.ts, *d.get(16).unwrap_or(&0)); } }
            else { cx.meta.kv.push((&DS_ID, Val::U(id))); if let Some(c) = self.reqs.take(id, cx.ts, &mut cx.meta, &AF_RESPONSE_TO, &AF_TIME) { cx.meta.kv.push((&DS_CMD, Val::U(c as u64))); } }
        }
        r
    }
}
fn dsi<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx);
    cx.layer(&DS, b, b.len());
    let f = cx.be(&DS_FLAGS, b, 0, 1)?; let c = cx.be(&DS_COMMAND, b, 1, 1)?; let id = cx.be(&DS_REQUESTID, b, 2, 2)?;
    if f == 1 { cx.be_i(&DS_ERROR_CODE, b, 4, 4)?; } else { cx.be_i(&DS_DATA_OFFSET, b, 4, 4)?; } cx.be(&DS_LENGTH, b, 8, 4)?; cx.be(&DS_RESERVED, b, 12, 4)?;
    let fs = DS_FLAGS.lookup(f).map_or_else(|| format!("Unknown flag (0x{f:02x})"), str::to_string); let cs = DS_COMMAND.lookup(c).map_or_else(|| if f > 1 { format!("Unknown function (0x{c:02x})") } else { format!("Unknown ({c})") }, str::to_string);
    info!(cx, "{fs} {cs} ({id})");
    let d = b.at(16);
    match (c, f) {
        (4, _) => { let mut o = 0; while o + 2 <= d.len() { let t = cx.be(&DS_OPEN_TYPE, d, o, 1)?; let l = cx.be(&DS_OPEN_LEN, d, o + 1, 1)? as usize; if t < 2 { cx.be(&DS_OPEN_QUANTUM, d, o + 2, l.min(4))?; } else if t == 2 && l == 4 { cx.be(&DS_REPLAY_CACHE, d, o + 2, 4)?; } else if l > 0 { cx.bytes(&DS_OPEN_OPTION, d, o + 2, l)?; } o += 2 + l; } }
        (8, 0) if d.len() >= 2 => { cx.bits(&DS_ATTN_FLAG, d, 0, 2, 0xf000)?; cx.open(); cx.flags(d, 0, 2, &[(&DS_ATTN_FLAG_SHUTDOWN, 0x8000), (&DS_ATTN_FLAG_CRASH, 0x4000), (&DS_ATTN_FLAG_MSG, 0x2000), (&DS_ATTN_FLAG_RECONNECT, 0x1000)])?; cx.close(); }
        (3, 1) if d.len() >= 10 => status(cx, d)?,
        (2 | 6, 0 | 1) => { let r = f == 1; let op = if r { match kv.u(&DS_CMD) { Some(c) => c, None => return Ok(()) } } else if d.is_empty() { return Ok(()) } else { d.u8(0)? as u64 }; afp(cx, d, op, r, id, &kv, b.be32(4)? as i32)?; }
        _ => {}
    }
    Ok(())
}
fn pstr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> { let n = b.u8(o)? as usize; let s = cx.utf8(b.bytes(o + 1, n)?); cx.add_str(f, b, o, n + 1, s); Ok((s, o + 1 + n)) }
fn status<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = cx.be(&AF_MACHINE_OFFSET, b, 0, 2)? as usize; let v = cx.be(&AF_VERSION_OFFSET, b, 2, 2)? as usize; let u = cx.be(&AF_UAMS_OFFSET, b, 4, 2)? as usize; let i = cx.be(&AF_ICON_OFFSET, b, 6, 2)? as usize; let fl = cx.be(&AF_SERVER_FLAG, b, 8, 2)?;
    cx.open(); cx.flags(b, 8, 2, &[(&AF_SERVER_FLAG_COPYFILE, 1), (&AF_SERVER_FLAG_PASSWD, 2), (&AF_SERVER_FLAG_NO_SAVE_PASSWD, 4), (&AF_SERVER_FLAG_SRV_MSG, 8), (&AF_SERVER_FLAG_SRV_SIG, 16), (&AF_SERVER_FLAG_TCPIP, 32), (&AF_SERVER_FLAG_NOTIFY, 64), (&AF_SERVER_FLAG_RECONNECT, 128), (&AF_SERVER_FLAG_DIRECTORY, 256), (&AF_SERVER_FLAG_UTF8_NAME, 512), (&AF_SERVER_FLAG_UUIDS, 1024), (&AF_SERVER_FLAG_EXT_SLEEP, 2048), (&AF_SERVER_FLAG_FAST_COPY, 0x8000)])?; cx.close();
    let (_, mut o) = pstr(cx, &AF_SERVER_NAME, b, 10)?; o += o & 1;
    let mut off = [0; 4]; for (k, f) in [(3, &AF_SIGNATURE_OFFSET), (5, &AF_NETWORK_ADDRESS_OFFSET), (8, &AF_DIRECTORY_SERVICES_OFFSET), (9, &AF_UTF8_SERVER_NAME_OFFSET)].into_iter().enumerate().map(|(k, x)| (k, x)) { if fl >> [4, 5, 8, 9][k] & 1 != 0 { off[k] = cx.be(f.1, b, o, 2)? as usize; o += 2; } }
    if m > 0 { pstr(cx, &AF_SERVER_TYPE, b, m)?; }
    for (p, f) in [(v, &AF_SERVER_VERS), (u, &AF_SERVER_UAMS)] { if p > 0 { let n = b.u8(p)?; let mut o = p + 1; for _ in 0..n { o = pstr(cx, f, b, o)?.1; } } }
    if i > 0 { cx.bytes(&AF_SERVER_ICON, b, i, 256)?; }
    if off[0] > 0 { cx.bytes(&AF_SERVER_SIGNATURE, b, off[0], 16)?; }
    if off[1] > 0 { let n = b.u8(off[1])?; let mut o = off[1] + 1; for _ in 0..n { let l = cx.be(&AF_SERVER_ADDR_LEN, b, o, 1)? as usize; cx.be(&AF_SERVER_ADDR_TYPE, b, o + 1, 1)?; if l < 2 { break; } cx.bytes(&AF_SERVER_ADDR_VALUE, b, o + 2, l - 2)?; o += l; } }
    if off[2] > 0 { let n = b.u8(off[2])?; let mut o = off[2] + 1; for _ in 0..n { o = pstr(cx, &AF_SERVER_DIRECTORY, b, o)?.1; } }
    if off[3] > 0 { let l = b.be16(off[3])? as usize; cx.str(&AF_UTF8_SERVER_NAME, b, off[3] + 2, l)?; }
    Ok(())
}
fn path<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<(String, usize)> {
    let k = text!(cx, b, o, 0, "Path"); cx.open(); let t = cx.be(&AF_PATH_TYPE, b, o, 1)?;
    let (n, p) = if t == 3 { cx.be(&AF_PATH_UNICODE_HINT, b, o + 1, 4)?; (cx.be(&AF_PATH_UNICODE_LEN, b, o + 5, 2)? as usize, o + 7) } else { (cx.be(&AF_PATH_LEN, b, o + 1, 1)? as usize, o + 2) };
    let s = String::from_utf8_lossy(b.bytes(p, n)?).trim_start_matches('\0').replace('\0', ":"); if n > 0 { cx.add_str(&AF_PATH_NAME, b, p, n, &s); } cx.close(); append!(cx, k, ": {s}"); Ok((s, p + n))
}
static FBITS: [&Field; 14] = [&AF_FILE_BITMAP_ATTRIBUTES, &AF_FILE_BITMAP_DID, &AF_FILE_BITMAP_CREATE_DATE, &AF_FILE_BITMAP_MOD_DATE, &AF_FILE_BITMAP_BACKUP_DATE, &AF_FILE_BITMAP_FINDER_INFO, &AF_FILE_BITMAP_LONG_NAME, &AF_FILE_BITMAP_SHORT_NAME, &AF_FILE_BITMAP_FID, &AF_FILE_BITMAP_DATA_FORK_LEN, &AF_FILE_BITMAP_RESOURCE_FORK_LEN, &AF_FILE_BITMAP_EX_DATA_FORK_LEN, &AF_FILE_BITMAP_LAUNCH_LIMIT, &AF_FILE_BITMAP_UTF8];
static DBITS: [&Field; 14] = [&AF_DIR_BITMAP_ATTRIBUTES, &AF_DIR_BITMAP_DID, &AF_DIR_BITMAP_CREATE_DATE, &AF_DIR_BITMAP_MOD_DATE, &AF_DIR_BITMAP_BACKUP_DATE, &AF_DIR_BITMAP_FINDER_INFO, &AF_DIR_BITMAP_LONG_NAME, &AF_DIR_BITMAP_SHORT_NAME, &AF_DIR_BITMAP_FID, &AF_DIR_BITMAP_OFFSPRING_COUNT, &AF_DIR_BITMAP_OWNER_ID, &AF_DIR_BITMAP_GROUP_ID, &AF_DIR_BITMAP_ACCESS_RIGHTS, &AF_DIR_BITMAP_UTF8];
fn bm<'a>(cx: &mut Cx<'a>, f: &'static Field, l: &[&'static Field], b: Buf<'a>, o: usize) -> R<u64> { let v = cx.be(f, b, o, 2)?; cx.open(); for (i, f) in l.iter().enumerate() { cx.bits(f, b, o, 2, 1 << i)?; } cx.close(); Ok(v) }
#[allow(clippy::too_many_arguments)]
fn afp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, op: u64, rep: bool, id: u64, kv: &Kv<'a>, err: i32) -> R {
    cx.layer(&AF, b, b.len()); let nm = afp_cmd(op).map_or_else(|| format!("Unknown command ({op})"), str::to_string);
    if rep { cx.gen(&AF_COMMAND, Value::U(op)); kv.show(cx, &AF_RESPONSE_TO); kv.show(cx, &AF_TIME); info!(cx, "{nm} reply"); if err != 0 { info_add!(cx, ": {} ({err})", afp_err(err as i64 as u64).unwrap_or("Unknown")); } }
    else { cx.be(&AF_COMMAND, b, 0, 1)?; response_in(cx, &DS_ID, id, &AF_RESPONSE_TO, &AF_RESPONSE_IN); info!(cx, "{nm} request"); }
    let pad = |cx: &mut Cx<'a>, o: usize| { cx.add(&AF_PAD, b, o, 1, Value::None); };
    let vd = |cx: &mut Cx<'a>, o: usize| -> R { let v = cx.be(&AF_VOL_ID, b, o, 2)?; let d = cx.be(&AF_DID, b, o + 2, 4)?; info_add!(cx, ": Vol={v} Did={d}"); Ok(()) };
    static VB: [&Field; 12] = [&AF_VOL_BITMAP_ATTRIBUTES, &AF_VOL_BITMAP_SIGNATURE, &AF_VOL_BITMAP_CREATE_DATE, &AF_VOL_BITMAP_MOD_DATE, &AF_VOL_BITMAP_BACKUP_DATE, &AF_VOL_BITMAP_ID, &AF_VOL_BITMAP_BYTES_FREE, &AF_VOL_BITMAP_BYTES_TOTAL, &AF_VOL_BITMAP_NAME, &AF_VOL_BITMAP_EX_BYTES_FREE, &AF_VOL_BITMAP_EX_BYTES_TOTAL, &AF_VOL_BITMAP_BLOCK_SIZE];
    if rep {
        if b.is_empty() { return Ok(()); }
        match op {
            16 => { let t = b.be32(0)? as i32 as i64 + 946_684_800; unix_time(cx, &AF_SERVER_TIME, b, 0, t, 0, 4); let n = b.u8(4)?; let mut o = 5; for _ in 0..n { cx.be(&AF_VOL_FLAG, b, o, 1)?; cx.open(); cx.bits(&AF_VOL_FLAG_PASSWD, b, o, 1, 0x80)?; cx.bits(&AF_VOL_FLAG_HAS_CONFIG, b, o, 1, 1)?; cx.close(); o = pstr(cx, &AF_VOL_NAME, b, o + 1)?.1; } }
            24 | 17 => { bm(cx, &AF_VOL_BITMAP, &VB, b, 0)?; cx.data(b.at(2)); }
            26 => { bm(cx, &AF_FILE_BITMAP, &FBITS, b, 0)?; let f = cx.be(&AF_OFORK, b, 2, 2)?; info_add!(cx, ": Fork={f}"); cx.data(b.at(4)); }
            48 => { cx.be(&AF_DT_REF, b, 0, 2)?; }
            _ => cx.data(b),
        }
        return Ok(());
    }
    let bmaps = |cx: &mut Cx<'a>, o: usize| -> R { bm(cx, &AF_FILE_BITMAP, &FBITS, b, o)?; bm(cx, &AF_DIR_BITMAP, &DBITS, b, o + 2)?; Ok(()) };
    let named = |cx: &mut Cx<'a>, o: usize| -> R<usize> { let (s, e) = path(cx, b, o)?; info_add!(cx, " Name={s}"); Ok(e) };
    match op {
        2 | 10 => { pad(cx, 1); cx.be(&AF_VOL_ID, b, 2, 2)?; }
        6 | 8 | 25 | 39 => { pad(cx, 1); vd(cx, 2)?; named(cx, 8)?; }
        7 => { cx.bits(&AF_CREATE_FLAG, b, 1, 1, 0x80)?; vd(cx, 2)?; named(cx, 8)?; }
        9 | 66 | 68 => {
            pad(cx, 1); vd(cx, 2)?; bmaps(cx, 8)?; cx.be(&AF_REQ_COUNT, b, 12, 2)?; let w = if op == 68 { 4 } else { 2 }; cx.be(if w == 4 { &AF_START_INDEX32 } else { &AF_START_INDEX }, b, 14, w)?; cx.be(if w == 4 { &AF_REPLY_SIZE32 } else { &AF_REPLY_SIZE }, b, 14 + w, w)?; named(cx, 14 + 2 * w)?;
        }
        14 => { pad(cx, 1); cx.be(&AF_OFORK, b, 2, 2)?; bm(cx, &AF_FILE_BITMAP, &FBITS, b, 4)?; }
        4 | 11 => { pad(cx, 1); let f = cx.be(&AF_OFORK, b, 2, 2)?; if op == 4 { info_add!(cx, ": Fork={f}"); } }
        17 | 32 => { pad(cx, 1); let v = cx.be(&AF_VOL_ID, b, 2, 2)?; info_add!(cx, ": Vol={v}"); bm(cx, &AF_VOL_BITMAP, &VB, b, 4)?; }
        18 => { let (_, o) = pstr(cx, &AF_VERSION, b, 1)?; let (u, o) = pstr(cx, &AF_UAM, b, o)?; if u.starts_with("Cleartxt") || u == "DHCAST128" || u == "2-Way Randnum" || u == "Randnum Exchange" { pstr(cx, &AF_USER, b, o)?; } }
        23 | 28 => { pad(cx, 1); vd(cx, 2)?; let mut o = 8; if op == 23 { cx.be(&AF_DID, b, 8, 4)?; o = 12; } o = path(cx, b, o)?.1; if op == 23 { o = path(cx, b, o)?.1; } path(cx, b, o)?; }
        24 => { pad(cx, 1); bm(cx, &AF_VOL_BITMAP, &VB, b, 2)?; let (s, _) = pstr(cx, &AF_VOL_NAME, b, 4)?; info_add!(cx, ": {s}"); }
        26 => { cx.bits(&AF_FORK_TYPE, b, 1, 1, 0x80)?; vd(cx, 2)?; bm(cx, &AF_FILE_BITMAP, &FBITS, b, 8)?; cx.be(&AF_ACCESS, b, 10, 2)?; named(cx, 12)?; }
        27 => { pad(cx, 1); let f = cx.be(&AF_OFORK, b, 2, 2)?; let o = cx.be_i(&AF_OFFSET, b, 4, 4)?; let n = cx.be_i(&AF_RW_COUNT, b, 8, 4)?; info_add!(cx, ": Fork={f} Offset={o} Size={n}"); cx.be(&AF_NEWLINE_MASK, b, 12, 1)?; cx.be(&AF_NEWLINE_CHAR, b, 13, 1)?; }
        33 => { cx.bits(&AF_FLAG, b, 1, 1, 0x80)?; let f = cx.be(&AF_OFORK, b, 2, 2)?; let o = cx.be_i(&AF_OFFSET, b, 4, 4)?; let n = cx.be_i(&AF_RW_COUNT, b, 8, 4)?; info_add!(cx, ": Fork={f} Offset={o} Size={n}"); if b.len() > 12 { cx.data(b.at(12)); } }
        60 | 61 => { if op == 60 { pad(cx, 1); } else { cx.bits(&AF_FLAG, b, 1, 1, 0x80)?; } let f = cx.be(&AF_OFORK, b, 2, 2)?; let o = cx.be_i(&AF_OFFSET64, b, 4, 8)?; let n = cx.be_i(&AF_RW_COUNT64, b, 12, 8)?; info_add!(cx, ": Fork={f} Offset={o} Size={n}"); if op == 61 && b.len() > 20 { cx.data(b.at(20)); } }
        34 | 35 => { pad(cx, 1); vd(cx, 2)?; if op == 34 { bmaps(cx, 8)?; named(cx, 12)?; } else { bm(cx, &AF_FILE_BITMAP, &FBITS, b, 8)?; named(cx, 10)?; } }
        48 => { pad(cx, 1); cx.be(&AF_VOL_ID, b, 2, 2)?; }
        49 => { pad(cx, 1); cx.be(&AF_DT_REF, b, 2, 2)?; }
        56..=58 => { pad(cx, 1); cx.be(&AF_DT_REF, b, 2, 2)?; let v = 0; let d = cx.be(&AF_DID, b, 4, 4)?; info_add!(cx, ": Vol={v} Did={d}"); let o = named(cx, 8)?; if op == 56 { pstr(cx, &AF_COMMENT, b, o + (o & 1))?; } }
        _ => {}
    }
    Ok(())
}
