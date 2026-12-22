//! SCADA over IP: Modbus/TCP, DNP3, TPKT / COTP / S7comm, IEC 60870-5-104, OPC UA binary.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    MODBUS_EXCEPTION = boolean("modbus.exception", "Exception").flag("Yes", "No");
    MODBUS_FUNC_CODE = uint("modbus.func_code", "Function Code").vals(&[(1, "Read Coils"), (2, "Read Discrete Inputs"), (3, "Read Holding Registers"), (4, "Read Input Registers"), (5, "Write Single Coil"), (6, "Write Single Register"), (7, "Read Exception Status"), (8, "Diagnostics"), (11, "Get Comm. Event Counters"), (12, "Get Comm. Event Log"), (15, "Write Multiple Coils"), (16, "Write Multiple Registers"), (17, "Report Slave ID"), (20, "Read File Record"), (21, "Write File Record"), (22, "Mask Write Register"), (23, "Read Write Register"), (24, "Read FIFO Queue"), (43, "Encapsulated Interface Transport")]);
    MODBUS_EV_RECV_COMM_ERR = uint("modbus.ev_recv_comm_err", "Communication Error");
    MODBUS_EV_RECV_CHAR_OVER = uint("modbus.ev_recv_char_over", "Character Overrun");
    MODBUS_EV_RECV_LO_MODE = uint("modbus.ev_recv_lo_mode", "Currently in Listen Only Mode");
    MODBUS_EV_RECV_BROADCAST = uint("modbus.ev_recv_broadcast", "Broadcast Received");
    MODBUS_EV_SEND_READ_EX = uint("modbus.ev_send_read_ex", "Read Exception Sent");
    MODBUS_EV_SEND_SLAVE_ABORT_EX = uint("modbus.ev_send_slave_abort_ex", "Slave Abort Exception Sent");
    MODBUS_EV_SEND_SLAVE_BUSY_EX = uint("modbus.ev_send_slave_busy_ex", "Slave Busy Exception Sent");
    MODBUS_EV_SEND_SLAVE_NAK_EX = uint("modbus.ev_send_slave_nak_ex", "Slave Program NAK Exception Sent");
    MODBUS_EV_SEND_WRITE_TIMEOUT = uint("modbus.ev_send_write_timeout", "Write Timeout Error Occurred");
    MODBUS_EV_SEND_LO_MODE = uint("modbus.ev_send_lo_mode", "Currently in Listen Only Mode");
    DNP3_CTL_DIR = boolean("dnp3.ctl.dir", "Direction");
    DNP3_CTL_PRM = boolean("dnp3.ctl.prm", "Primary");
    DNP3_CTL_FCB = boolean("dnp3.ctl.fcb", "Frame Count Bit");
    DNP3_CTL_FCV = boolean("dnp3.ctl.fcv", "Frame Count Valid");
    DNP3_CTL_PRIFUNC = uint("dnp3.ctl.prifunc", "Control Function Code").vals(&[(0, "Reset of Remote Link"), (1, "Reset of User Process"), (2, "Test Function For Link"), (3, "User Data"), (4, "Unconfirmed User Data"), (9, "Request Link Status")]);
    DNP3_CTL_DFC = boolean("dnp3.ctl.dfc", "Data Flow Control");
    DNP3_CTL_SECFUNC = uint("dnp3.ctl.secfunc", "Control Function Code").vals(&[(0, "ACK"), (1, "NACK"), (11, "Status of Link"), (14, "Link Service Not Functioning"), (15, "Link Service Not Used or Implemented")]);
    DNP3_TR_FIN = boolean("dnp3.tr.fin", "Final");
    DNP3_TR_FIR = boolean("dnp3.tr.fir", "First");
    DNP3_TR_SEQ = uint("dnp3.tr.seq", "Sequence");
    DNP3_AL_FIR = boolean("dnp3.al.fir", "First");
    DNP3_AL_FIN = boolean("dnp3.al.fin", "Final");
    DNP3_AL_CON = boolean("dnp3.al.con", "Confirm");
    DNP3_AL_UNS = boolean("dnp3.al.uns", "Unsolicited");
    DNP3_AL_SEQ = uint("dnp3.al.seq", "Sequence");
    DNP3_AL_IIN_RST = boolean("dnp3.al.iin.rst", "Device Restart");
    DNP3_AL_IIN_DT = boolean("dnp3.al.iin.dt", "Device Trouble");
    DNP3_AL_IIN_DOL = boolean("dnp3.al.iin.dol", "Digital Outputs in Local");
    DNP3_AL_IIN_TSR = boolean("dnp3.al.iin.tsr", "Time Sync Required");
    DNP3_AL_IIN_CLS3D = boolean("dnp3.al.iin.cls3d", "Class 3 Data Available");
    DNP3_AL_IIN_CLS2D = boolean("dnp3.al.iin.cls2d", "Class 2 Data Available");
    DNP3_AL_IIN_CLS1D = boolean("dnp3.al.iin.cls1d", "Class 1 Data Available");
    DNP3_AL_IIN_BMSG = boolean("dnp3.al.iin.bmsg", "Broadcast Msg Rx");
    DNP3_AL_IIN_CC = boolean("dnp3.al.iin.cc", "Configuration Corrupt");
    DNP3_AL_IIN_OAE = boolean("dnp3.al.iin.oae", "Operation Already Executing");
    DNP3_AL_IIN_EBO = boolean("dnp3.al.iin.ebo", "Event Buffer Overflow");
    DNP3_AL_IIN_PIOOR = boolean("dnp3.al.iin.pioor", "Parameters Invalid or Out of Range");
    DNP3_AL_IIN_OBJU = boolean("dnp3.al.iin.obju", "Requested Objects Unknown");
    DNP3_AL_IIN_FCNI = boolean("dnp3.al.iin.fcni", "Function Code not implemented");
    DNP3_AL_FILE_PERMS_READ_OWNER = boolean("dnp3.al.file.perms.read_owner", "Read permission for owner");
    DNP3_AL_FILE_PERMS_WRITE_OWNER = boolean("dnp3.al.file.perms.write_owner", "Write permission for owner");
    DNP3_AL_FILE_PERMS_EXEC_OWNER = boolean("dnp3.al.file.perms.exec_owner", "Execute permission for owner");
    DNP3_AL_FILE_PERMS_READ_GROUP = boolean("dnp3.al.file.perms.read_group", "Read permission for group");
    DNP3_AL_FILE_PERMS_WRITE_GROUP = boolean("dnp3.al.file.perms.write_group", "Write permission for group");
    DNP3_AL_FILE_PERMS_EXEC_GROUP = boolean("dnp3.al.file.perms.exec_group", "Execute permission for group");
    DNP3_AL_FILE_PERMS_READ_WORLD = boolean("dnp3.al.file.perms.read_world", "Read permission for world");
    DNP3_AL_FILE_PERMS_WRITE_WORLD = boolean("dnp3.al.file.perms.write_world", "Write permission for world");
    DNP3_AL_FILE_PERMS_EXEC_WORLD = boolean("dnp3.al.file.perms.exec_world", "Execute permission for world");
    DNP3_AL_FILE_BLOCKNUM = hex("dnp3.al.file.blocknum", "File Block Number", 8);
    DNP3_AL_FILE_LASTBLOCK = boolean("dnp3.al.file.lastblock", "File Last Block");
    DNP3_AL_OBJQ_PREFIX = uint("dnp3.al.objq.prefix", "Prefix Code").vals(&[(0, "None"), (1, "1-Octet Index Prefix"), (2, "2-Octet Index Prefix"), (3, "4-Octet Index Prefix"), (4, "1-Octet Object Size Prefix"), (5, "2-Octet Object Size Prefix"), (6, "4-Octet Object Size Prefix"), (7, "Reserved")]);
    DNP3_AL_OBJQ_RANGE = uint("dnp3.al.objq.range", "Range Code").vals(&[(0, "8-bit Start and Stop Indices"), (1, "16-bit Start and Stop Indices"), (2, "32-bit Start and Stop Indices"), (3, "8-bit Absolute Address in Range Field"), (4, "16-bit Absolute Address in Range Field"), (5, "32-bit Absolute Address in Range Field"), (6, "No Range Field"), (7, "8-bit Single Field Quantity"), (8, "16-bit Single Field Quantity"), (9, "32-bit Single Field Quantity"), (11, "Free-format Qualifier")]);
    DNP3_CTL_OP = uint("dnp3.ctl.op", "Operation Type").vals(&[(0, "NUL Operation"), (1, "Pulse On"), (2, "Pulse Off"), (3, "Latch On"), (4, "Latch Off")]);
    DNP3_CTL_CLR = uint("dnp3.ctl.clr", "Queue / Clear Field").vals(&[(0, "Not Set"), (1, "Queue"), (2, "Clear"), (3, "Queue and Clear")]);
    DNP3_CTL_TRIP = uint("dnp3.ctl.trip", "Trip Control Code").vals(&[(0, "NUL"), (1, "Close"), (2, "Trip"), (3, "Reserved")]);
    DNP3_AL_CTRLSTATUS = uint("dnp3.al.ctrlstatus", "Control Status").vals(&[(0, "Req. Accepted/Init/Queued"), (1, "Req. Not Accepted; Arm-Timer Expired"), (2, "Req. Not Accepted; No 'SELECT' Received"), (3, "Req. Not Accepted; Format Err. in Ctl Req."), (4, "Ctl Oper. Not Supported For This Point"), (5, "Req. Not Accepted; Ctrl Queue Full/Point Active"), (6, "Req. Not Accepted; Ctrl Hardware Problems")]);
    COTP_TPDU_NUMBER = hex("cotp.tpdu-number", "TPDU number", 2);
    COTP_EOT = boolean("cotp.eot", "Last data unit").flag("Yes", "No");
    COTP_CLASS = uint("cotp.class", "Class");
    COTP_OPTS_EXTENDED_FORMATS = boolean("cotp.opts.extended_formats", "Extended formats").flag("True", "False");
    COTP_OPTS_NO_EXPLICIT_FLOW_CONTROL = boolean("cotp.opts.no_explicit_flow_control", "No explicit flow control").flag("True", "False");
    COTP_NETWORK_EXPEDITED_DATA = boolean("cotp.network_expedited_data", "Use of network expedited data");
    COTP_VP_OPT_SEL_CLASS1_USE = boolean("cotp.vp_opt_sel_class1_use", "Use");
    COTP_USE_16_BIT_CHECKSUM = boolean("cotp.use_16_bit_checksum", "16 bit checksum");
    COTP_TRANSPORT_EXPEDITED_DATA_TRANSFER = boolean("cotp.transport_expedited_data_transfer", "Transport expedited data transfer");
    S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS_MORE = boolean("s7comm.param.blockcontrol.functionstatus.more", "More data following").flag("True", "False");
    S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS_ERROR = boolean("s7comm.param.blockcontrol.functionstatus.error", "Error").flag("True", "False");
    S7COMM_PARAM_ITEM_ADDRESS_NUMBER = uint("s7comm.param.item.address.number", "Number (T/C/BLOCK)");
    S7COMM_PARAM_ITEM_ADDRESS_BYTE = uint("s7comm.param.item.address.byte", "Byte Address");
    S7COMM_PARAM_ITEM_ADDRESS_BIT = uint("s7comm.param.item.address.bit", "Bit Address");
    S7COMM_PARAM_USERDATA_TYPE = uint("s7comm.param.userdata.type", "Type").vals(&[(0, "Push"), (1, "Request"), (2, "Response"), (3, "NC Push")]);
    S7COMM_PARAM_USERDATA_FUNCGROUP = uint("s7comm.param.userdata.funcgroup", "Function group").vals(&[(0, "Mode-transition"), (1, "Programmer commands"), (2, "Cyclic services"), (3, "Block functions"), (4, "CPU functions"), (5, "Security"), (6, "PBC BSEND/BRECV"), (7, "Time functions"), (0xf, "NC programming")]);
    IEC60870_104_TX = uint("iec60870_104.tx", "Tx");
    IEC60870_104_RX = uint("iec60870_104.rx", "Rx");
    IEC60870_ASDU_SQ = boolean("iec60870_asdu.sq", "SQ").flag("True", "False");
    IEC60870_ASDU_NUMIX = uint("iec60870_asdu.numix", "NumIx");
    IEC60870_ASDU_CAUSETX = uint("iec60870_asdu.causetx", "CauseTx").vals(&[(1, "Per/Cyc"), (2, "Back"), (3, "Spont"), (4, "Init"), (5, "Req"), (6, "Act"), (7, "ActCon"), (8, "Deact"), (9, "DeactCon"), (10, "ActTerm"), (11, "Retrem"), (12, "Retloc"), (13, "File"), (14, "Auth"), (15, "Seskey"), (16, "Usrkey"), (20, "Inrogen"), (21, "Inro1"), (22, "Inro2"), (23, "Inro3"), (24, "Inro4"), (25, "Inro5"), (26, "Inro6"), (27, "Inro7"), (28, "Inro8"), (29, "Inro9"), (30, "Inro10"), (31, "Inro11"), (32, "Inro12"), (33, "Inro13"), (34, "Inro14"), (35, "Inro15"), (36, "Inro16"), (37, "Reqcogen"), (38, "Reqco1"), (39, "Reqco2"), (40, "Reqco3"), (41, "Reqco4"), (44, "UkTypeId"), (45, "UkCauseTx"), (46, "UkComAdrASDU"), (47, "UkIOA")]);
    IEC60870_ASDU_NEGA = boolean("iec60870_asdu.nega", "Negative").flag("True", "False");
    IEC60870_ASDU_TEST = boolean("iec60870_asdu.test", "Test").flag("True", "False");
    IEC60870_ASDU_SIQ_SPI = boolean("iec60870_asdu.siq.spi", "SPI").flag("On", "Off");
    IEC60870_ASDU_SIQ_BL = boolean("iec60870_asdu.siq.bl", "BL").flag("Blocked", "Not blocked");
    IEC60870_ASDU_SIQ_SB = boolean("iec60870_asdu.siq.sb", "SB").flag("Substituted", "Not Substituted");
    IEC60870_ASDU_SIQ_NT = boolean("iec60870_asdu.siq.nt", "NT").flag("Not Topical", "Topical");
    IEC60870_ASDU_SIQ_IV = boolean("iec60870_asdu.siq.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_DIQ_DPI = uint("iec60870_asdu.diq.dpi", "DPI").vals(&[(0, "Indeterminate or Intermediate"), (1, "OFF"), (2, "ON"), (3, "Indeterminate")]);
    IEC60870_ASDU_DIQ_BL = boolean("iec60870_asdu.diq.bl", "BL").flag("Blocked", "Not blocked");
    IEC60870_ASDU_DIQ_SB = boolean("iec60870_asdu.diq.sb", "SB").flag("Substituted", "Not Substituted");
    IEC60870_ASDU_DIQ_NT = boolean("iec60870_asdu.diq.nt", "NT").flag("Not Topical", "Topical");
    IEC60870_ASDU_DIQ_IV = boolean("iec60870_asdu.diq.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_VTI_T = boolean("iec60870_asdu.vti.t", "T").flag("Transient", "Not Transient");
    IEC60870_ASDU_BCR_SQ = uint("iec60870_asdu.bcr.sq", "SQ");
    IEC60870_ASDU_BCR_CY = boolean("iec60870_asdu.bcr.cy", "CY").flag("Overflow", "No overflow");
    IEC60870_ASDU_BCR_CA = boolean("iec60870_asdu.bcr.ca", "CA").flag("Adjusted", "Not Adjusted");
    IEC60870_ASDU_BCR_IV = boolean("iec60870_asdu.bcr.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_QDS_OV = boolean("iec60870_asdu.qds.ov", "OV").flag("Overflow", "No overflow");
    IEC60870_ASDU_QDS_BL = boolean("iec60870_asdu.qds.bl", "BL").flag("Blocked", "Not blocked");
    IEC60870_ASDU_QDS_SB = boolean("iec60870_asdu.qds.sb", "SB").flag("Substituted", "Not Substituted");
    IEC60870_ASDU_QDS_NT = boolean("iec60870_asdu.qds.nt", "NT").flag("Not Topical", "Topical");
    IEC60870_ASDU_QDS_IV = boolean("iec60870_asdu.qds.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_CP24TIME_MIN = uint("iec60870_asdu.cp24time.min", "Min");
    IEC60870_ASDU_CP24TIME_IV = boolean("iec60870_asdu.cp24time.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_CP56TIME_MIN = uint("iec60870_asdu.cp56time.min", "Min");
    IEC60870_ASDU_CP56TIME_GEN = boolean("iec60870_asdu.cp56time.gen", "GEN").flag("Substituted", "Not Substituted");
    IEC60870_ASDU_CP56TIME_IV = boolean("iec60870_asdu.cp56time.iv", "IV").flag("Invalid", "Valid");
    IEC60870_ASDU_CP56TIME_HOUR = uint("iec60870_asdu.cp56time.hour", "Hour");
    IEC60870_ASDU_CP56TIME_SU = boolean("iec60870_asdu.cp56time.su", "SU").flag("Summer time", "Standard time");
    IEC60870_ASDU_CP56TIME_DAY = uint("iec60870_asdu.cp56time.day", "Day");
    IEC60870_ASDU_CP56TIME_DOW = uint("iec60870_asdu.cp56time.dow", "DOW");
    IEC60870_ASDU_CP56TIME_MONTH = uint("iec60870_asdu.cp56time.month", "Month");
    IEC60870_ASDU_CP56TIME_YEAR = uint("iec60870_asdu.cp56time.year", "Year");
    IEC60870_ASDU_SCO_ON = boolean("iec60870_asdu.sco.on", "ON/OFF").flag("On", "Off");
    IEC60870_ASDU_SCO_QU = uint("iec60870_asdu.sco.qu", "QU").vals(&[(0, "No pulse defined"), (1, "Short Pulse"), (2, "Long Pulse"), (3, "Persistent Output")]);
    IEC60870_ASDU_SCO_SE = boolean("iec60870_asdu.sco.se", "S/E").flag("Select", "Execute");
    IEC60870_ASDU_DCO_ON = uint("iec60870_asdu.dco.on", "ON/OFF").vals(&[(0, "(None)"), (1, "OFF"), (2, "ON"), (3, "Error: On/Off not defined")]);
    IEC60870_ASDU_DCO_QU = uint("iec60870_asdu.dco.qu", "QU").vals(&[(0, "No pulse defined"), (1, "Short Pulse"), (2, "Long Pulse"), (3, "Persistent Output")]);
    IEC60870_ASDU_DCO_SE = boolean("iec60870_asdu.dco.se", "S/E").flag("Select", "Execute");
    IEC60870_ASDU_RCO_UP = uint("iec60870_asdu.rco.up", "UP/DOWN").vals(&[(0, "(None)"), (1, "DOWN"), (2, "UP"), (3, "Error: Up/Down not defined")]);
    IEC60870_ASDU_RCO_QU = uint("iec60870_asdu.rco.qu", "QU").vals(&[(0, "No pulse defined"), (1, "Short Pulse"), (2, "Long Pulse"), (3, "Persistent Output")]);
    IEC60870_ASDU_RCO_SE = boolean("iec60870_asdu.rco.se", "S/E").flag("Select", "Execute");
    IEC60870_ASDU_QOS_QL = uint("iec60870_asdu.qos.ql", "QL");
    IEC60870_ASDU_QOS_SE = boolean("iec60870_asdu.qos.se", "S/E").flag("Select", "Execute");
    IEC60870_ASDU_COI_R = uint("iec60870_asdu.coi.r", "R");
    IEC60870_ASDU_COI_I = boolean("iec60870_asdu.coi.i", "I");
    IEC60870_ASDU_QCC_RQT = uint("iec60870_asdu.qcc.rqt", "RQT");
    IEC60870_ASDU_QCC_FRZ = uint("iec60870_asdu.qcc.frz", "FRZ");
    IEC60870_ASDU_QPM_KPA = uint("iec60870_asdu.qpm.kpa", "KPA");
    IEC60870_ASDU_QPM_LPC = uint("iec60870_asdu.qpm.lpc", "LPC");
    IEC60870_ASDU_QPM_POP = uint("iec60870_asdu.qpm.pop", "POP");
    OPCUA_RETURNDIAG_SERVICELEVEL_SYMBOLICID = boolean("opcua.returndiag.servicelevel.symbolicid", "ServiceLevel / SymbolicId");
    OPCUA_RETURNDIAG_SERVICELEVEL_LOCALIZEDTEXT = boolean("opcua.returndiag.servicelevel.localizedtext", "ServiceLevel / LocalizedText");
    OPCUA_RETURNDIAG_SERVICELEVEL_ADDITIONALINFO = boolean("opcua.returndiag.servicelevel.additionalinfo", "ServiceLevel / AdditionalInfo");
    OPCUA_RETURNDIAG_SERVICELEVEL_INNERSTATUSCODE = boolean("opcua.returndiag.servicelevel.innerstatuscode", "ServiceLevel / Inner StatusCode");
    OPCUA_RETURNDIAG_SERVICELEVEL_INNERDIAGNOSTICS = boolean("opcua.returndiag.servicelevel.innerdiagnostics", "ServiceLevel / Inner Diagnostics");
    OPCUA_RETURNDIAG_OPERATIONLEVEL_SYMBOLICID = boolean("opcua.returndiag.operationlevel.symbolicid", "OperationLevel / SymbolicId");
    OPCUA_RETURNDIAG_OPERATIONLEVEL_LOCALIZEDTEXT = boolean("opcua.returndiag.operationlevel.localizedtext", "OperationLevel / LocalizedText");
    OPCUA_RETURNDIAG_OPERATIONLEVEL_ADDITIONALINFO = boolean("opcua.returndiag.operationlevel.additionalinfo", "OperationLevel / AdditionalInfo");
    OPCUA_RETURNDIAG_OPERATIONLEVEL_INNERSTATUSCODE = boolean("opcua.returndiag.operationlevel.innerstatuscode", "OperationLevel / Inner StatusCode");
    OPCUA_RETURNDIAG_OPERATIONLEVEL_INNERDIAGNOSTICS = boolean("opcua.returndiag.operationlevel.innerdiagnostics", "OperationLevel / Inner Diagnostics");
    OPCUA_EXTOBJ_HAS_BINARY_BODY = boolean("opcua.extobj.has_binary_body", "has binary body");
    OPCUA_EXTOBJ_HAS_XML_BODY = boolean("opcua.extobj.has_xml_body", "has xml body");
    OPCUA_NODEID_ENCODINGMASK = hex("opcua.nodeid.encodingmask", "EncodingMask", 2).vals(&[(0, "Two byte encoded Numeric"), (1, "Four byte encoded Numeric"), (2, "Numeric of arbitrary length"), (3, "String"), (4, "GUID"), (5, "Opaque")]);
    OPCUA_DIAG_HAS_SYMBOLIC_ID = boolean("opcua.diag.has_symbolic_id", "has symbolic id");
    OPCUA_DIAG_HAS_NAMESPACE = boolean("opcua.diag.has_namespace", "has namespace");
    OPCUA_DIAG_HAS_LOCALIZEDTEXT = boolean("opcua.diag.has_localizedtext", "has localizedtext");
    OPCUA_DIAG_HAS_LOCALE = boolean("opcua.diag.has_locale", "has locale");
    OPCUA_DIAG_HAS_ADDITIONAL_INFO = boolean("opcua.diag.has_additional_info", "has additional info");
    OPCUA_DIAG_HAS_INNER_STATUSCODE = boolean("opcua.diag.has_inner_statuscode", "has inner statuscode");
    OPCUA_DIAG_HAS_INNER_DIAGNOSTIC_CODE = boolean("opcua.diag.has_inner_diagnostic_code", "has inner diagnostic info");
    MBTCP_TRANS_ID = uint("mbtcp.trans_id", "Transaction Identifier");
    MBTCP_PROT_ID = uint("mbtcp.prot_id", "Protocol Identifier");
    MBTCP_LEN = uint("mbtcp.len", "Length");
    MBTCP_UNIT_ID = uint("mbtcp.unit_id", "Unit Identifier");
    MODBUS_REGVAL_UINT16 = uint("modbus.regval_uint16", "Register Value (UINT16)");
    MODBUS_EXCEPTION_CODE = uint("modbus.exception_code", "Exception Code").vals(&[(1, "Illegal function"), (2, "Illegal data address"), (3, "Illegal data value"), (4, "Slave device failure"), (5, "Acknowledge"), (6, "Slave device busy"), (8, "Memory parity error"), (10, "Gateway path unavailable"), (11, "Gateway target device failed to respond")]);
    MODBUS_REFERENCE_NUM = uint("modbus.reference_num", "Reference Number");
    MODBUS_BIT_CNT = uint("modbus.bit_cnt", "Bit Count");
    MODBUS_WORD_CNT = uint("modbus.word_cnt", "Word Count");
    MODBUS_BYTE_CNT = uint("modbus.byte_cnt", "Byte Count");
    MODBUS_DATA = bytes("modbus.data", "Data");
    MODBUS_DIAGNOSTIC_CODE = uint("modbus.diagnostic_code", "Diagnostic Code").vals(&[(0, "Return Query Data"), (1, "Restart Communications Option"), (2, "Return Diagnostic Register"), (3, "Change ASCII Input Delimiter"), (4, "Force Listen Only Mode"), (10, "Clear Counters and Diagnostic Register"), (11, "Return Bus Message Count"), (12, "Return Bus Communication Error Count"), (13, "Return Bus Exception Error Count"), (14, "Return Slave Message Count"), (15, "Return Slave No Response Count"), (16, "Return Slave NAK Count"), (17, "Return Slave Busy Count"), (18, "Return Bus Character Overrun Count"), (20, "Clear Overrun Counter and Flag")]);
    MODBUS_DIAGNOSTIC_RETURN_QUERY_DATA_REQUEST = bytes("modbus.diagnostic.return_query_data.request", "Request Data");
    MODBUS_DIAGNOSTIC_RETURN_QUERY_DATA_ECHO = bytes("modbus.diagnostic.return_query_data.echo", "Echo Data");
    MODBUS_DIAGNOSTIC_ASCII_INPUT_DELIMITER = hex("modbus.diagnostic.ascii_input_delimiter", "CHAR", 2);
    MODBUS_EV_STATUS = hex("modbus.ev_status", "Status", 4);
    MODBUS_EV_COUNT = uint("modbus.ev_count", "Event Count");
    MODBUS_EV_MSG_COUNT = uint("modbus.ev_msg_count", "Message Count");
    MODBUS_EVENT = uint("modbus.event", "Event");
    MODBUS_REFERENCE_TYPE = uint("modbus.reference_type", "Reference Type");
    MODBUS_REFERENCE_NUM_32 = uint("modbus.reference_num_32", "Reference Number (32 bit)");
    MODBUS_AND_MASK = hex("modbus.and_mask", "AND mask", 4);
    MODBUS_OR_MASK = hex("modbus.or_mask", "OR mask", 4);
    MODBUS_READ_REFERENCE_NUM = uint("modbus.read_reference_num", "Read Reference Number");
    MODBUS_READ_WORD_CNT = uint("modbus.read_word_cnt", "Read Word Count");
    MODBUS_WRITE_REFERENCE_NUM = uint("modbus.write_reference_num", "Write Reference Number");
    MODBUS_WRITE_WORD_CNT = uint("modbus.write_word_cnt", "Write Word Count");
    MODBUS_BYTE_CNT_16 = uint("modbus.byte_cnt_16", "Byte Count (16-bit)");
    MODBUS_MEI = uint("modbus.mei", "MEI type").vals(&[(13, "CANopen General Reference Request and Response PDU"), (14, "Read Device Identification")]);
    MODBUS_READ_DEVICE_ID = uint("modbus.read_device_id", "Read Device ID").vals(&[(1, "Basic Device Identification"), (2, "Regular Device Identification"), (3, "Extended Device Identification"), (4, "Specific Identification Object")]);
    MODBUS_OBJECT_ID = uint("modbus.object_id", "Object ID").vals(&[(0, "VendorName"), (1, "ProductCode"), (2, "MajorMinorRevision"), (3, "VendorURL"), (4, "ProductName"), (5, "ModelName"), (6, "UserApplicationName")]);
    MODBUS_CONFORMITY_LEVEL = hex("modbus.conformity_level", "Conformity Level", 2);
    MODBUS_MORE_FOLLOWS = hex("modbus.more_follows", "More Follows", 2);
    MODBUS_NEXT_OBJECT_ID = uint("modbus.next_object_id", "Next Object ID");
    MODBUS_NUM_OBJECTS = uint("modbus.num_objects", "Number of Objects");
    MODBUS_OBJECTS_LEN = uint("modbus.objects_len", "Object length");
    MODBUS_OBJECT_VALUE = bytes("modbus.object_value", "Object Value");
    DNP3_START = hex("dnp3.start", "Start Bytes", 4);
    DNP3_LEN = uint("dnp3.len", "Length");
    DNP3_CTL = hex("dnp3.ctl", "Control", 2);
    DNP_DATA_CHUNK = bytes("dnp.data_chunk", "Data Chunk");
    DNP3_AL_FRAG_DATA = bytes("dnp3.al.frag_data", "DNP3.0 AL Fragment Data");
    DNP3_AL_CTL = hex("dnp3.al.ctl", "Application Control", 2);
    DNP3_AL_FUNC = uint("dnp3.al.func", "Application Layer Function Code").vals(&[(0, "Confirm"), (1, "Read"), (2, "Write"), (3, "Select"), (4, "Operate"), (5, "Direct Operate"), (6, "Direct Operate No Ack"), (7, "Immediate Freeze"), (8, "Immediate Freeze No Ack"), (9, "Freeze and Clear"), (10, "Freeze and Clear No ACK"), (11, "Freeze With Time"), (12, "Freeze With Time No ACK"), (13, "Cold Restart"), (14, "Warm Restart"), (15, "Initialize Data"), (16, "Initialize Application"), (17, "Start Application"), (18, "Stop Application"), (19, "Save Configuration"), (20, "Enable Spontaneous Messages"), (21, "Disable Spontaneous Messages"), (22, "Assign Classes"), (23, "Delay Measurement"), (24, "Record Current Time"), (25, "Open File"), (26, "Close File"), (27, "Delete File"), (28, "Get File Info"), (29, "Authenticate File"), (30, "Abort File"), (31, "Activate Config"), (32, "Authentication Request"), (33, "Authentication Request No Ack"), (129, "Response"), (130, "Unsolicited Response"), (131, "Authentication Response")]);
    DNP3_AL_IIN = hex("dnp3.al.iin", "Internal Indications", 4);
    DNP3_AL_FILE_STRING_OFFSET = uint("dnp3.al.file_string_offset", "File String Offset");
    DNP3_AL_FILE_STRING_LENGTH = uint("dnp3.al.file_string_length", "File String Length");
    DNP3_AL_FILE_AUTH = hex("dnp3.al.file.auth", "File Authentication Key", 8);
    DNP3_AL_FILE_SIZE = hex("dnp3.al.file.size", "File Size", 8);
    DNP3_AL_FILE_MODE = uint("dnp3.al.file.mode", "File Control Mode").vals(&[(0, "NULL"), (1, "READ"), (2, "WRITE"), (3, "APPEND")]);
    DNP3_AL_FILE_MAXBLOCK = uint("dnp3.al.file.maxblock", "File Max Block Size");
    DNP3_AL_FILE_REQID = uint("dnp3.al.file.reqID", "File Request Identifier");
    DNP3_AL_FILE_HANDLE = hex("dnp3.al.file.handle", "File Handle", 8);
    DNP3_AL_FILE_STATUS = uint("dnp3.al.file.status", "File Control Status").vals(&[(0, "SUCCESS"), (1, "PERMISSION DENIED"), (2, "INVALID MODE"), (3, "FILE NOT FOUND"), (4, "FILE LOCKED"), (5, "TOO MANY OPEN"), (6, "INVALID HANDLE"), (7, "WRITE BLOCK SIZE"), (8, "COMM LOST"), (9, "CANNOT ABORT"), (16, "NOT OPENED"), (17, "HANDLE EXPIRED"), (18, "BUFFER OVERRUN"), (19, "FATAL"), (20, "BLOCK SEQUENCE"), (255, "UNDEFINED")]);
    DNP3_AL_FILE_DATA = bytes("dnp3.al.file.data", "File Data");
    DNP3_AL_UNKNOWN_DATA_CHUNK = bytes("dnp3.al.unknown_data_chunk", "Unknown Data Chunk");
    DNP3_AL_DATATYPE = hex("dnp3.al.datatype", "Data Type", 2);
    DNP3_AL_DA_LENGTH = uint("dnp3.al.da.length", "Device Attribute Length");
    DNP3_AL_DA_UINT8 = uint("dnp3.al.da.uint8", "Device Attribute 8-Bit Unsigned Integer Value");
    DNP3_AL_DA_UINT16 = uint("dnp3.al.da.uint16", "Device Attribute 16-Bit Unsigned Integer Value");
    DNP3_AL_DA_UINT32 = uint("dnp3.al.da.uint32", "Device Attribute 32-Bit Unsigned Integer Value");
    DNP3_AL_COUNT = uint("dnp3.al.count", "Count");
    DNP3_AL_ON_TIME = uint("dnp3.al.on_time", "On Time");
    DNP3_AL_OFF_TIME = uint("dnp3.al.off_time", "Off Time");
    DNP3_AL_OCTET_STRING = bytes("dnp3.al.octet_string", "Octet String");
    TPKT_RESERVED = uint("tpkt.reserved", "Reserved");
    TPKT_LENGTH = uint("tpkt.length", "Length");
    COTP_LI = uint("cotp.li", "Length");
    COTP_DESTREF = hex("cotp.destref", "Destination reference", 4);
    COTP_SEGMENT_DATA = bytes("cotp.segment_data", "COTP segment data");
    COTP_SRCREF = hex("cotp.srcref", "Source reference", 4);
    COTP_CAUSE = uint("cotp.cause", "Cause");
    COTP_REJECT_CAUSE = uint("cotp.reject_cause", "Reject cause");
    COTP_PARAMETER_CODE = hex("cotp.parameter_code", "Parameter code", 2).vals(&[(0xc0, "tpdu-size"), (0xc1, "src-tsap"), (0xc2, "dst-tsap"), (0xc3, "checksum"), (0xc4, "version-nr"), (0xc5, "protection"), (0xc6, "additional-option"), (0xf0, "preferred-tpdu-size")]);
    COTP_PARAMETER_LENGTH = uint("cotp.parameter_length", "Parameter length");
    COTP_CHECKSUM = hex("cotp.checksum", "Checksum", 4);
    COTP_VP_VERSION_NR = uint("cotp.vp_version_nr", "Version");
    S7COMM_HEADER_PROTID = hex("s7comm.header.protid", "Protocol Id", 2);
    S7COMM_HEADER_ROSCTR = uint("s7comm.header.rosctr", "ROSCTR").vals(&[(1, "Job"), (2, "Ack"), (3, "Ack_Data"), (7, "Userdata")]);
    S7COMM_HEADER_REDID = hex("s7comm.header.redid", "Redundancy Identification (Reserved)", 4);
    S7COMM_HEADER_PDUREF = uint("s7comm.header.pduref", "Protocol Data Unit Reference");
    S7COMM_HEADER_PARLG = uint("s7comm.header.parlg", "Parameter length");
    S7COMM_HEADER_DATLG = uint("s7comm.header.datlg", "Data length");
    S7COMM_HEADER_ERRCLS = hex("s7comm.header.errcls", "Error class", 2).vals(&[(0, "No error"), (0x81, "Application relationship"), (0x82, "Object definition"), (0x83, "No resources available"), (0x84, "Error on service processing"), (0x85, "Error on supplies"), (0x87, "Access error")]);
    S7COMM_HEADER_ERRCOD = hex("s7comm.header.errcod", "Error code", 2);
    S7COMM_PARAM_FUNC = hex("s7comm.param.func", "Function", 2).vals(&[(0, "CPU services"), (4, "Read Var"), (5, "Write Var"), (0x1a, "Request download"), (0x1b, "Download block"), (0x1c, "Download ended"), (0x1d, "Start upload"), (0x1e, "Upload"), (0x1f, "End upload"), (0x28, "PI-Service"), (0x29, "PLC Stop"), (0xf0, "Setup communication")]);
    S7COMM_PARAM_SETUP_RESERVED1 = hex("s7comm.param.setup_reserved1", "Reserved", 2);
    S7COMM_PARAM_MAXAMQ_CALLING = uint("s7comm.param.maxamq_calling", "Max AmQ (parallel jobs with ack) calling");
    S7COMM_PARAM_MAXAMQ_CALLED = uint("s7comm.param.maxamq_called", "Max AmQ (parallel jobs with ack) called");
    S7COMM_PARAM_PDU_LENGTH = uint("s7comm.param.pdu_length", "PDU length");
    S7COMM_PARAM_ITEMCOUNT = uint("s7comm.param.itemcount", "Item count");
    S7COMM_DATA_RETURNCODE = hex("s7comm.data.returncode", "Return code", 2).vals(&[(0, "Reserved"), (1, "Hardware error"), (3, "Accessing the object not allowed"), (5, "Invalid address"), (6, "Data type not supported"), (7, "Data type inconsistent"), (0xa, "Object does not exist"), (0xff, "Success")]);
    S7COMM_DATA_TRANSPORTSIZE = hex("s7comm.data.transportsize", "Transport size", 2).vals(&[(0, "NULL"), (3, "BIT"), (4, "BYTE/WORD/DWORD"), (5, "INTEGER"), (6, "DINTEGER"), (7, "REAL"), (9, "OCTET STRING"), (0x11, "NCK ADDRESS1"), (0x12, "NCK ADDRESS2")]);
    S7COMM_RESP_DATA = bytes("s7comm.resp.data", "Data");
    S7COMM_DATA_FILLBYTE = hex("s7comm.data.fillbyte", "Fill byte", 2);
    S7COMM_DATA_BLOCKCONTROL_ERRORCODE = hex("s7comm.data.blockcontrol.errorcode", "Errorcode", 4);
    S7COMM_DATA_BLOCKCONTROL_UNKNOWN1 = bytes("s7comm.data.blockcontrol.unknown1", "Unknown byte(s) in blockcontrol");
    S7COMM_DATA_BLOCKCONTROL_UPLOADID = hex("s7comm.data.blockcontrol.uploadid", "UploadID", 8);
    S7COMM_PARAM_BLOCKCONTROL_FILENAME_LEN = uint("s7comm.param.blockcontrol.filename_len", "Filename Length");
    S7COMM_PARAM_PISTART_UNKNOWN1 = bytes("s7comm.param.pistart.unknown1", "Unknown bytes");
    S7COMM_PARAM_PISTART_PARAMETERBLOCK_LEN = uint("s7comm.param.pistart.parameterblock_len", "Parameter block length");
    S7COMM_PARAM_DATA = bytes("s7comm.param.data", "Parameter data");
    S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS = hex("s7comm.param.blockcontrol.functionstatus", "Function Status", 2);
    S7COMM_PARAM_ITEM_VARSPEC = hex("s7comm.param.item.varspec", "Variable specification", 2);
    S7COMM_PARAM_ITEM_VARSPEC_LENGTH = uint("s7comm.param.item.varspec_length", "Length of following address specification");
    S7COMM_PARAM_ITEM_SYNTAXID = hex("s7comm.param.item.syntaxid", "Syntax Id", 2).vals(&[(0x10, "S7ANY"), (0x13, "PBC-R_ID"), (0x15, "ALARM_LOCKFREE"), (0x16, "ALARM_IND"), (0x19, "ALARM_ACK"), (0x1a, "ALARM_QUERYREQ"), (0x1c, "NOTIFY_IND"), (0x82, "NCK"), (0x83, "NCK_M"), (0x84, "NCK_I"), (0xa2, "DRIVEESANY"), (0xb0, "DBREAD"), (0xb2, "1200SYM")]);
    S7COMM_PARAM_ITEM_TRANSP_SIZE = uint("s7comm.param.item.transp_size", "Transport size").vals(&[(1, "BIT"), (2, "BYTE"), (3, "CHAR"), (4, "WORD"), (5, "INT"), (6, "DWORD"), (7, "DINT"), (8, "REAL"), (0xa, "TOD"), (0xb, "TIME"), (0xc, "S5TIME"), (0xf, "DATE_AND_TIME"), (0x1c, "COUNTER"), (0x1d, "TIMER"), (0x1e, "IEC TIMER"), (0x1f, "IEC COUNTER"), (0x20, "HS COUNTER")]);
    S7COMM_PARAM_ITEM_LENGTH = uint("s7comm.param.item.length", "Length");
    S7COMM_PARAM_ITEM_DB = uint("s7comm.param.item.db", "DB number");
    S7COMM_PARAM_ITEM_AREA = hex("s7comm.param.item.area", "Area", 2).vals(&[(3, "System info of 200 family"), (5, "System flags of 200 family"), (6, "Analog inputs of 200 family"), (7, "Analog outputs of 200 family"), (0x1c, "S7 counters (C)"), (0x1d, "S7 timers (T)"), (0x1e, "IEC counters (200 family)"), (0x1f, "IEC timers (200 family)"), (0x80, "Direct peripheral access (P)"), (0x81, "Inputs (I)"), (0x82, "Outputs (Q)"), (0x83, "Flags (M)"), (0x84, "Data blocks (DB)"), (0x85, "Instance data blocks (DI)"), (0x86, "Local data (L)"), (0x87, "Unknown yet (V)")]);
    S7COMM_PARAM_ITEM_ADDRESS = hex("s7comm.param.item.address", "Address", 6);
    S7COMM_PARAM_ITEM_DBREAD_NUMAREAS = uint("s7comm.param.item.dbread.numareas", "Number of areas");
    S7COMM_PARAM_ITEM_DBREAD_LENGTH = uint("s7comm.param.item.dbread.length", "Bytes to read");
    S7COMM_PARAM_ITEM_DBREAD_DB = uint("s7comm.param.item.dbread.db", "DB number");
    S7COMM_PARAM_ITEM_DBREAD_STARTADDRESS = uint("s7comm.param.item.dbread.startaddress", "Start address");
    S7COMM_PARAM_USERDATA_SUBFUNC = uint("s7comm.param.userdata.subfunc", "Subfunction");
    S7COMM_PARAM_USERDATA_SEQ_NUM = uint("s7comm.param.userdata.seq_num", "Sequence number");
    S7COMM_PARAM_USERDATA_DATAUNITREF = uint("s7comm.param.userdata.dataunitref", "Data unit reference number");
    S7COMM_PARAM_USERDATA_LASTDATAUNIT = hex("s7comm.param.userdata.lastdataunit", "Last data unit", 2).vals(&[(0, "Yes"), (1, "No")]);
    S7COMM_PARAM_ERRCOD = hex("s7comm.param.errcod", "Error code", 4);
    S7COMM_DATA_LENGTH = uint("s7comm.data.length", "Length");
    S7COMM_DATA_USERDATA = bytes("s7comm.data.userdata", "Data");
    IEC60870_104_APDULEN = uint("iec60870_104.apdulen", "ApduLen");
    IEC60870_ASDU_TYPEID = uint("iec60870_asdu.typeid", "TypeId").vals_fn(ti);
    IEC60870_ASDU_OA = uint("iec60870_asdu.oa", "OA");
    IEC60870_ASDU_RAWDATA = bytes("iec60870_asdu.rawdata", "Raw Data");
    IEC60870_ASDU_SIQ = hex("iec60870_asdu.siq", "SIQ", 2);
    IEC60870_ASDU_DIQ = hex("iec60870_asdu.diq", "DIQ", 2);
    IEC60870_ASDU_VTI = hex("iec60870_asdu.vti", "VTI", 2);
    IEC60870_ASDU_BITSTRING = hex("iec60870_asdu.bitstring", "Value", 8);
    IEC60870_ASDU_QDS = hex("iec60870_asdu.qds", "QDS", 2);
    IEC60870_ASDU_SCO = hex("iec60870_asdu.sco", "SCO", 2);
    IEC60870_ASDU_DCO = hex("iec60870_asdu.dco", "DCO", 2);
    IEC60870_ASDU_RCO = hex("iec60870_asdu.rco", "RCO", 2);
    IEC60870_ASDU_QOS = hex("iec60870_asdu.qos", "QOS", 2);
    IEC60870_ASDU_COI = hex("iec60870_asdu.coi", "COI", 2);
    IEC60870_ASDU_QOI = uint("iec60870_asdu.qoi", "QOI");
    IEC60870_ASDU_QCC = hex("iec60870_asdu.qcc", "QCC", 2);
    IEC60870_ASDU_QRP = uint("iec60870_asdu.qrp", "QRP");
    IEC60870_ASDU_QPM = hex("iec60870_asdu.qpm", "QPM", 2);
    IEC60870_ASDU_TSC = uint("iec60870_asdu.tsc", "TSC");
    OPCUA_TRANSPORT_SIZE = uint("opcua.transport.size", "Message Size");
    OPCUA_TRANSPORT_VER = uint("opcua.transport.ver", "Version");
    OPCUA_TRANSPORT_RBS = uint("opcua.transport.rbs", "ReceiveBufferSize");
    OPCUA_TRANSPORT_SBS = uint("opcua.transport.sbs", "SendBufferSize");
    OPCUA_TRANSPORT_MMS = uint("opcua.transport.mms", "MaxMessageSize");
    OPCUA_TRANSPORT_MCC = uint("opcua.transport.mcc", "MaxChunkCount");
    OPCUA_TRANSPORT_ERROR = hex("opcua.transport.error", "Error", 8);
    OPCUA_TRANSPORT_SCID = uint("opcua.transport.scid", "SecureChannelId");
    OPCUA_SECURITY_TOKENID = uint("opcua.security.tokenid", "Security Token Id");
    OPCUA_SEQUENCE_SEQ = uint("opcua.sequence.seq", "Sequence Number");
    OPCUA_SEQUENCE_RQID = uint("opcua.sequence.rqid", "RequestId");
    OPCUA_SERVICENODEID_ENCODINGMASK = hex("opcua.servicenodeid.encodingmask", "NodeId EncodingMask", 2).vals(&[(0, "Two byte encoded Numeric"), (1, "Four byte encoded Numeric"), (2, "Numeric of arbitrary length"), (3, "String"), (4, "GUID"), (5, "Opaque")]);
    OPCUA_SERVICENODEID_NSID = uint("opcua.servicenodeid.nsid", "NodeId Namespace Index");
    OPCUA_REQUESTHANDLE = uint("opcua.RequestHandle", "RequestHandle");
    OPCUA_RETURNDIAG = hex("opcua.returndiag", "Return Diagnostics", 8);
    OPCUA_TIMEOUTHINT = uint("opcua.TimeoutHint", "TimeoutHint");
    OPCUA_SERVICERESULT = hex("opcua.ServiceResult", "ServiceResult", 8);
    OPCUA_EXTOBJ_MASK = hex("opcua.extobj.mask", "EncodingMask", 2);
    OPCUA_NODEID_NSINDEX = uint("opcua.nodeid.nsindex", "Namespace Index");
    OPCUA_NODEID_NUMERIC = uint("opcua.nodeid.numeric", "Identifier Numeric");
    OPCUA_DIAG_MASK = hex("opcua.diag.mask", "EncodingMask", 2);
    OPCUA_DIAG_INNERSTATUSCODE = hex("opcua.diag.InnerStatusCode", "InnerStatusCode", 8);
    MBTCP = proto("mbtcp", "Modbus/TCP", "Modbus/TCP");
    DNP3 = proto("dnp3", "Distributed Network Protocol 3.0", "DNP 3.0");
    TPKT = proto("tpkt", "TPKT Heuristic (for RDP)", "TPKT");
    COTP = proto("cotp", "ISO 8073/X.224 COTP Connection-Oriented Transport Protocol", "COTP");
    S7COMM = proto("s7comm", "S7 Communication", "S7COMM");
    IEC60870_104 = proto("iec60870_104", "IEC 60870-5-104", "IEC 60870-5-104");
    OPCUA = proto("opcua", "OpcUa Binary Protocol", "OpcUa");
    MODBUS_REGNUM16 = uint("modbus.regnum16", "Register Number");
    MODBUS_BITNUM = uint("modbus.bitnum", "Bit Number");
    MODBUS_BITVAL = boolean("modbus.bitval", "Bit Value").flag("True", "False");
    MODBUS = proto("modbus", "Modbus", "Modbus");
    MODBUS_DIAGNOSTIC_RESTART_COMMUNICATION_OPTION = hex("modbus.diagnostic.restart_communication_option", "Restart Communication Option", 4).vals(&[(0, "Leave Log"), (0xff, "Clear Log")]);
    MODBUS_DIAGNOSTIC_CLEAR_CTR_DIAG_REG = uint("modbus.diagnostic.clear_ctr_diag_reg", "Clear Counters & Diag Register Echo");
    MODBUS_DIAGNOSTIC_RETURN_DIAG_REGISTER = hex("modbus.diagnostic.return_diag_register", "Diagnostic Register Contents", 4);
    MODBUS_DIAGNOSTIC_BUS_MESSAGE_COUNT = uint("modbus.diagnostic.bus_message_count", "Total Message Count");
    MODBUS_DIAGNOSTIC_BUS_COMM_ERROR_COUNT = uint("modbus.diagnostic.bus_comm_error_count", "CRC Error Count");
    MODBUS_DIAGNOSTIC_BUS_EXCEPTION_ERROR_COUNT = uint("modbus.diagnostic.bus_exception_error_count", "Exception Error Count");
    MODBUS_DIAGNOSTIC_SLAVE_MESSAGE_COUNT = uint("modbus.diagnostic.slave_message_count", "Slave Message Count");
    MODBUS_DIAGNOSTIC_NO_SLAVE_RESPONSE_COUNT = uint("modbus.diagnostic.no_slave_response_count", "Slave No Response Count");
    MODBUS_DIAGNOSTIC_SLAVE_NAK_COUNT = uint("modbus.diagnostic.slave_nak_count", "Slave NAK Count");
    MODBUS_DIAGNOSTIC_SLAVE_BUSY_COUNT = uint("modbus.diagnostic.slave_busy_count", "Slave Device Busy Count");
    MODBUS_DIAGNOSTIC_BUS_CHAR_OVERRUN_COUNT = uint("modbus.diagnostic.bus_char_overrun_count", "Slave Character Overrun Count");
    MODBUS_OBJECT_STR_VALUE = string("modbus.object_str_value", "Object String Value");
    DNP3_DST = uint("dnp3.dst", "Destination");
    DNP3_ADDR = uint("dnp3.addr", "Address");
    DNP3_SRC = uint("dnp3.src", "Source");
    DNP3_HDR_CRC = hex("dnp3.hdr.CRC", "Data Link Header checksum", 4);
    DNP_HDR_CRC_STATUS = uint("dnp.hdr.CRC.status", "Data Link Header Checksum Status");
    DNP3_TR_CTL = hex("dnp3.tr.ctl", "Transport Control", 2);
    DNP_DATA_CHUNK_LEN = uint("dnp.data_chunk_len", "Data Chunk length");
    DNP_DATA_CHUNK_CRC = hex("dnp.data_chunk.CRC", "Data Chunk checksum", 4);
    DNP_DATA_CHUNK_CRC_STATUS = uint("dnp.data_chunk.CRC.status", "Data Chunk Checksum Status");
    DNP3_AL_BI_INDEX = uint("dnp3.al.bi.index", "Binary Input Index");
    DNP3_AL_BI_STATIC_INDEX = uint("dnp3.al.bi.static.index", "Binary Input Static Index");
    DNP3_AL_BI_EVENT_INDEX = uint("dnp3.al.bi.event.index", "Binary Input Event Index");
    DNP3_AL_DBI_INDEX = uint("dnp3.al.dbi.index", "Double-Bit Input Index");
    DNP3_AL_DBI_STATIC_INDEX = uint("dnp3.al.dbi.static.index", "Double-Bit Input Static Index");
    DNP3_AL_DBI_EVENT_INDEX = uint("dnp3.al.dbi.event.index", "Double-Bit Input Event Index");
    DNP3_AL_BO_INDEX = uint("dnp3.al.bo.index", "Binary Output Index");
    DNP3_AL_BO_STATIC_INDEX = uint("dnp3.al.bo.static.index", "Binary Output Static Index");
    DNP3_AL_BO_EVENT_INDEX = uint("dnp3.al.bo.event.index", "Binary Output Event Index");
    DNP3_AL_BO_CMND_INDEX = uint("dnp3.al.bo.cmnd.index", "Binary Output Command Index");
    DNP3_AL_COUNTER_INDEX = uint("dnp3.al.counter.index", "Counter Index");
    DNP3_AL_COUNTER_STATIC_INDEX = uint("dnp3.al.counter.static.index", "Counter Static Index");
    DNP3_AL_COUNTER_EVENT_INDEX = uint("dnp3.al.counter.event.index", "Counter Input Event Index");
    DNP3_AL_AI_INDEX = uint("dnp3.al.ai.index", "Analog Input Index");
    DNP3_AL_AI_STATIC_INDEX = uint("dnp3.al.ai.static.index", "Analog Input Static Index");
    DNP3_AL_AI_EVENT_INDEX = uint("dnp3.al.ai.event.index", "Analog Input Event Index");
    DNP3_AL_AO_INDEX = uint("dnp3.al.ao.index", "Analog Output Index");
    DNP3_AL_AO_STATIC_INDEX = uint("dnp3.al.ao.static.index", "Analog Output Static Index");
    DNP3_AL_AO_EVENT_INDEX = uint("dnp3.al.ao.event.index", "Analog Output Event Index");
    DNP3_AL_AO_CMND_INDEX = uint("dnp3.al.ao.cmnd.index", "Analog Output Command Index");
    DNP3_AL_OS_INDEX = uint("dnp3.al.os.index", "Octet String Index");
    DNP3_AL_OS_STATIC_INDEX = uint("dnp3.al.os.static.index", "Octet String Static Index");
    DNP3_AL_OS_EVENT_INDEX = uint("dnp3.al.os.event.index", "Octet String Event Index");
    DNP3_AL_BIQ_B7 = boolean("dnp3.al.biq.b7", "Point Value");
    DNP3_AL_BIQ_B6 = boolean("dnp3.al.biq.b6", "Reserved");
    DNP3_AL_BIQ_B5 = boolean("dnp3.al.biq.b5", "Chatter Filter");
    DNP3_AL_BIQ_B4 = boolean("dnp3.al.biq.b4", "Local Force");
    DNP3_AL_BIQ_B3 = boolean("dnp3.al.biq.b3", "Remote Force");
    DNP3_AL_BIQ_B2 = boolean("dnp3.al.biq.b2", "Comm Fail");
    DNP3_AL_BIQ_B1 = boolean("dnp3.al.biq.b1", "Restart");
    DNP3_AL_BIQ_B0 = boolean("dnp3.al.biq.b0", "Online");
    DNP3_AL_BOQ_B7 = boolean("dnp3.al.boq.b7", "Point Value");
    DNP3_AL_BOQ_B6 = boolean("dnp3.al.boq.b6", "Reserved");
    DNP3_AL_BOQ_B5 = boolean("dnp3.al.boq.b5", "Reserved");
    DNP3_AL_BOQ_B4 = boolean("dnp3.al.boq.b4", "Local Force");
    DNP3_AL_BOQ_B3 = boolean("dnp3.al.boq.b3", "Remote Force");
    DNP3_AL_BOQ_B2 = boolean("dnp3.al.boq.b2", "Comm Fail");
    DNP3_AL_BOQ_B1 = boolean("dnp3.al.boq.b1", "Restart");
    DNP3_AL_BOQ_B0 = boolean("dnp3.al.boq.b0", "Online");
    DNP3_AL_CTRQ_B7 = boolean("dnp3.al.ctrq.b7", "Reserved");
    DNP3_AL_CTRQ_B6 = boolean("dnp3.al.ctrq.b6", "Discontinuity");
    DNP3_AL_CTRQ_B5 = boolean("dnp3.al.ctrq.b5", "Roll-Over");
    DNP3_AL_CTRQ_B4 = boolean("dnp3.al.ctrq.b4", "Local Force");
    DNP3_AL_CTRQ_B3 = boolean("dnp3.al.ctrq.b3", "Remote Force");
    DNP3_AL_CTRQ_B2 = boolean("dnp3.al.ctrq.b2", "Comm Fail");
    DNP3_AL_CTRQ_B1 = boolean("dnp3.al.ctrq.b1", "Restart");
    DNP3_AL_CTRQ_B0 = boolean("dnp3.al.ctrq.b0", "Online");
    DNP3_AL_AIQ_B7 = boolean("dnp3.al.aiq.b7", "Reserved");
    DNP3_AL_AIQ_B6 = boolean("dnp3.al.aiq.b6", "Reference Check");
    DNP3_AL_AIQ_B5 = boolean("dnp3.al.aiq.b5", "Over-Range");
    DNP3_AL_AIQ_B4 = boolean("dnp3.al.aiq.b4", "Local Force");
    DNP3_AL_AIQ_B3 = boolean("dnp3.al.aiq.b3", "Remote Force");
    DNP3_AL_AIQ_B2 = boolean("dnp3.al.aiq.b2", "Comm Fail");
    DNP3_AL_AIQ_B1 = boolean("dnp3.al.aiq.b1", "Restart");
    DNP3_AL_AIQ_B0 = boolean("dnp3.al.aiq.b0", "Online");
    DNP3_AL_AOQ_B7 = boolean("dnp3.al.aoq.b7", "Reserved");
    DNP3_AL_AOQ_B6 = boolean("dnp3.al.aoq.b6", "Reserved");
    DNP3_AL_AOQ_B5 = boolean("dnp3.al.aoq.b5", "Reserved");
    DNP3_AL_AOQ_B4 = boolean("dnp3.al.aoq.b4", "Local Force");
    DNP3_AL_AOQ_B3 = boolean("dnp3.al.aoq.b3", "Remote Force");
    DNP3_AL_AOQ_B2 = boolean("dnp3.al.aoq.b2", "Comm Fail");
    DNP3_AL_AOQ_B1 = boolean("dnp3.al.aoq.b1", "Restart");
    DNP3_AL_AOQ_B0 = boolean("dnp3.al.aoq.b0", "Online");
    DNP3_AL_TIMESTAMP = time("dnp3.al.timestamp", "Timestamp");
    DNP3_AL_FILE_PERMS = uint("dnp3.al.file.perms", "Permissions").disp(Disp::Oct);
    DNP3_AL_FILE_NAME = string("dnp3.al.file_name", "File Name");
    DNP3_AL_OBJ = hex("dnp3.al.obj", "Object", 4);
    DNP3_AL_RANGE_START = uint("dnp3.al.range.start", "Start (8 bit)");
    DNP3_AL_RANGE_STOP = uint("dnp3.al.range.stop", "Stop (8 bit)");
    DNP3_AL_RANGE_ABS = uint("dnp3.al.range.abs", "Address (8 bit)");
    DNP3_AL_RANGE_QUANTITY = uint("dnp3.al.range.quantity", "Quantity (8 bit)");
    DNP3_AL_SIZE = uint("dnp3.al.size", "Size (8 bit)");
    DNP3_AL_INDEX = uint("dnp3.al.index", "Index (8 bit)");
    DNP3_AL_POINT_INDEX = uint("dnp3.al.point_index", "Point Index");
    DNP3_AL_DA_VALUE = string("dnp3.al.da.value", "Value");
    DNP3_AL_DA_INT8 = int("dnp3.al.da.int8", "Device Attribute 8-Bit Integer Value");
    DNP3_AL_DA_INT16 = int("dnp3.al.da.int16", "Device Attribute 16-Bit Integer Value");
    DNP3_AL_DA_INT32 = int("dnp3.al.da.int32", "Device Attribute 32-Bit Integer Value");
    DNP3_AL_DA_FLOAT = float("dnp3.al.da.float", "Device Attribute Float Value");
    DNP3_AL_2BIT = uint("dnp3.al.2bit", "Value (Double-bit)").vals(&[(0, "Intermediate"), (1, "Determined Off"), (2, "Determined On"), (3, "Indeterminate")]);
    DNP3_AL_BIT = boolean("dnp3.al.bit", "Value (bit)").flag("On", "Off");
    DNP3_AL_ANAOUT_INT = int("dnp3.al.anaout.int", "Output Value (16 bit)");
    DNP3_AL_ANA_INT = int("dnp3.al.ana.int", "Value (16 bit)");
    DNP3_AL_TIME_DELAY = uint("dnp3.al.time_delay", "Time Delay");
    DNP3_AL_CNT = uint("dnp3.al.cnt", "Counter (16 bit)");
    DNP3_AL_ANAOUT_FLOAT = float("dnp3.al.anaout.float", "Output Value (float)");
    DNP3_AL_ANA_FLOAT = float("dnp3.al.ana.float", "Value (float)");
    DNP3_AL_ANAOUT_DOUBLE = float("dnp3.al.anaout.double", "Output (double)");
    DNP3_AL_ANA_DOUBLE = float("dnp3.al.ana.double", "Value (double)");
    DNP3_AL_RELTIMESTAMP = duration("dnp3.al.reltimestamp", "Relative Timestamp");
    TPKT_VERSION = uint("tpkt.version", "Version");
    COTP_TYPE = hex("cotp.type", "PDU Type", 2).vals(&[(1, "ED Expedited Data"), (2, "EA Expedited Data Acknowledgement"), (3, "RJ Reject"), (5, "UD Unit Data"), (6, "DC Disconnect Confirm"), (7, "ER TPDU Error"), (8, "DR Disconnect Request"), (0xb, "AK Data Acknowledgement"), (0xc, "DC Disconnect Confirm"), (0xd, "CC Connect Confirm"), (0xe, "CR Connect Request"), (0xf, "DT Data")]);
    COTP_TPDU_SIZE = uint("cotp.tpdu_size", "TPDU size");
    COTP_SRC_TSAP = string("cotp.src-tsap", "Source TSAP");
    COTP_DST_TSAP = string("cotp.dst-tsap", "Destination TSAP");
    COTP_SRC_TSAP_BYTES = bytes("cotp.src-tsap-bytes", "Source TSAP");
    COTP_DST_TSAP_BYTES = bytes("cotp.dst-tsap-bytes", "Destination TSAP");
    COTP_PARAMETER_VALUE = bytes("cotp.parameter_value", "Parameter value");
    S7COMM_HEADER = none("s7comm.header", "Header");
    S7COMM_PARAM = none("s7comm.param", "Parameter");
    S7COMM_DATA = none("s7comm.data", "Data");
    S7COMM_DATA_ITEM = none("s7comm.data.item", "Item");
    S7COMM_PARAM_BLOCKCONTROL_FILENAME = string("s7comm.param.blockcontrol.filename", "Filename");
    S7COMM_PARAM_PISTART_PARAMETERBLOCK = none("s7comm.param.pistart.parameterblock", "Parameter block");
    S7COMM_PARAM_PISTART_SERVICENAME = string("s7comm.param.pistart.servicename", "PI (program invocation) Service");
    S7COMM_PARAM_ITEM = none("s7comm.param.item", "Item");
    IEC60870_104_TYPE = hex("iec60870_104.type", "Type", 8).vals(&[(0, "I"), (1, "S"), (3, "U")]);
    IEC60870_104_UTYPE = hex("iec60870_104.utype", "UType", 8).vals(&[(1, "STARTDT act"), (2, "STARTDT con"), (4, "STOPDT act"), (8, "STOPDT con"), (0x10, "TESTFR act"), (0x20, "TESTFR con")]);
    IEC60870_ASDU = proto("iec60870_asdu", "IEC 60870-5-101/104 ASDU", "IEC 60870-5 ASDU");
    IEC60870_ASDU_ADDR = uint("iec60870_asdu.addr", "Addr");
    IEC60870_ASDU_IOA = uint("iec60870_asdu.ioa", "IOA");
    IEC60870_ASDU_VTI_V = int("iec60870_asdu.vti.v", "Value");
    IEC60870_ASDU_NORMVAL = float("iec60870_asdu.normval", "Value");
    IEC60870_ASDU_SCALVAL = int("iec60870_asdu.scalval", "Value");
    IEC60870_ASDU_FLOAT = float("iec60870_asdu.float", "Value");
    IEC60870_ASDU_BCR = int("iec60870_asdu.bcr", "BCR");
    IEC60870_ASDU_BCR_COUNT = int("iec60870_asdu.bcr.count", "Value");
    IEC60870_ASDU_CP24TIME = duration("iec60870_asdu.cp24time", "CP24Time");
    IEC60870_ASDU_CP24TIME_MS = uint("iec60870_asdu.cp24time.ms", "MS");
    IEC60870_ASDU_CP56TIME = time("iec60870_asdu.cp56time", "CP56Time");
    IEC60870_ASDU_CP56TIME_MS = uint("iec60870_asdu.cp56time.ms", "MS");
    OPCUA_TRANSPORT_TYPE = string("opcua.transport.type", "Message Type");
    OPCUA_TRANSPORT_CHUNK = string("opcua.transport.chunk", "Chunk Type");
    OPCUA_TRANSPORT_ENDPOINT = string("opcua.transport.endpoint", "EndpointUrl");
    OPCUA_TRANSPORT_REASON = string("opcua.transport.reason", "Reason");
    OPCUA_TRANSPORT_SURI = string("opcua.transport.suri", "ServerUri");
    OPCUA_SECURITY_SPU = string("opcua.security.spu", "SecurityPolicyUri");
    OPCUA_SECURITY_SCERT = bytes("opcua.security.scert", "SenderCertificate");
    OPCUA_SECURITY_RCTHUMB = bytes("opcua.security.rcthumb", "ReceiverCertificateThumbprint");
    OPCUA_SERVICENODEID_NUMERIC = uint("opcua.servicenodeid.numeric", "NodeId Identifier Numeric").vals(&[(397, "ServiceFault"), (422, "FindServersRequest"), (425, "FindServersResponse"), (428, "GetEndpointsRequest"), (431, "GetEndpointsResponse"), (437, "RegisterServerRequest"), (440, "RegisterServerResponse"), (446, "OpenSecureChannelRequest"), (449, "OpenSecureChannelResponse"), (452, "CloseSecureChannelRequest"), (455, "CloseSecureChannelResponse"), (461, "CreateSessionRequest"), (464, "CreateSessionResponse"), (467, "ActivateSessionRequest"), (470, "ActivateSessionResponse"), (473, "CloseSessionRequest"), (476, "CloseSessionResponse"), (479, "CancelRequest"), (482, "CancelResponse"), (488, "AddNodesRequest"), (491, "AddNodesResponse"), (494, "AddReferencesRequest"), (497, "AddReferencesResponse"), (500, "DeleteNodesRequest"), (503, "DeleteNodesResponse"), (506, "DeleteReferencesRequest"), (509, "DeleteReferencesResponse"), (527, "BrowseRequest"), (530, "BrowseResponse"), (533, "BrowseNextRequest"), (536, "BrowseNextResponse"), (554, "TranslateBrowsePathsToNodeIdsRequest"), (557, "TranslateBrowsePathsToNodeIdsResponse"), (560, "RegisterNodesRequest"), (563, "RegisterNodesResponse"), (566, "UnregisterNodesRequest"), (569, "UnregisterNodesResponse"), (615, "QueryFirstRequest"), (618, "QueryFirstResponse"), (621, "QueryNextRequest"), (624, "QueryNextResponse"), (631, "ReadRequest"), (634, "ReadResponse"), (664, "HistoryReadRequest"), (667, "HistoryReadResponse"), (673, "WriteRequest"), (676, "WriteResponse"), (700, "HistoryUpdateRequest"), (703, "HistoryUpdateResponse"), (712, "CallRequest"), (715, "CallResponse"), (751, "CreateMonitoredItemsRequest"), (754, "CreateMonitoredItemsResponse"), (763, "ModifyMonitoredItemsRequest"), (766, "ModifyMonitoredItemsResponse"), (769, "SetMonitoringModeRequest"), (772, "SetMonitoringModeResponse"), (775, "SetTriggeringRequest"), (778, "SetTriggeringResponse"), (781, "DeleteMonitoredItemsRequest"), (784, "DeleteMonitoredItemsResponse"), (787, "CreateSubscriptionRequest"), (790, "CreateSubscriptionResponse"), (793, "ModifySubscriptionRequest"), (796, "ModifySubscriptionResponse"), (799, "SetPublishingModeRequest"), (802, "SetPublishingModeResponse"), (826, "PublishRequest"), (829, "PublishResponse"), (832, "RepublishRequest"), (835, "RepublishResponse"), (841, "TransferSubscriptionsRequest"), (844, "TransferSubscriptionsResponse"), (847, "DeleteSubscriptionsRequest"), (850, "DeleteSubscriptionsResponse"), (12208, "FindServersOnNetworkRequest"), (12209, "FindServersOnNetworkResponse"), (12211, "RegisterServer2Request"), (12212, "RegisterServer2Response")]);
    OPCUA_TIMESTAMP = time("opcua.Timestamp", "Timestamp");
    OPCUA_AUDITENTRYID = string("opcua.AuditEntryId", "AuditEntryId");
    OPCUA_VARIANT_ARRAYSIZE = int("opcua.variant.ArraySize", "ArraySize");
    OPCUA_STRINGTABLE = string("opcua.StringTable", "StringTable");
    OPCUA_NODEID_STRING = string("opcua.nodeid.string", "Identifier String");
    OPCUA_NODEID_BYTESTRING = bytes("opcua.nodeid.bytestring", "Identifier ByteString");
    OPCUA_DIAG_SYMBOLICID = int("opcua.diag.SymbolicId", "SymbolicId");
    OPCUA_DIAG_NAMESPACE = int("opcua.diag.Namespace", "Namespace");
    OPCUA_DIAG_LOCALE = int("opcua.diag.Locale", "Locale");
    OPCUA_DIAG_LOCALIZEDTEXT = int("opcua.diag.LocalizedText", "LocalizedText");
    OPCUA_DIAG_ADDITIONALINFO = string("opcua.diag.AdditionalInfo", "AdditionalInfo");
}
static TI: &[(u64, &str, &str)] = &[(41, "S_IT_TC_1", "integrated totals containing time tagged security statistics"), (81, "S_CH_NA_1", "authentication challenge"), (82, "S_RP_NA_1", "authentication reply"), (83, "S_AR_NA_1", "aggressive mode authentication request"), (84, "S_KR_NA_1", "session key status request"), (85, "S_KS_NA_1", "session key status"), (86, "S_KC_NA_1", "session key change"), (87, "S_ER_NA_1", "authentication error"), (90, "S_US_NA_1", "user status change"), (91, "S_UQ_NA_1", "update key change request"), (92, "S_UR_NA_1", "update key change reply"), (93, "S_UK_NA_1", "update key change symmetric"), (94, "S_UA_NA_1", "update key change asymmetric"), (95, "S_UC_NA_1", "update key change confirmation"), (127, "F_SC_NB_1", "query log"), (1, "M_SP_NA_1", "single-point information"), (2, "M_SP_TA_1", "single-point information with time tag"), (3, "M_DP_NA_1", "double-point information"), (4, "M_DP_TA_1", "double-point information with time tag"), (5, "M_ST_NA_1", "step position information"), (6, "M_ST_TA_1", "step position information with time tag"), (7, "M_BO_NA_1", "bitstring of 32 bits"), (8, "M_BO_TA_1", "bitstring of 32 bits with time tag"), (9, "M_ME_NA_1", "measured value, normalized value"), (10, "M_ME_TA_1", "measured value, normalized value with time tag"), (11, "M_ME_NB_1", "measured value, scaled value"), (12, "M_ME_TB_1", "measured value, scaled value with time tag"), (13, "M_ME_NC_1", "measured value, short floating point number"), (14, "M_ME_TC_1", "measured value, short floating point number with time tag"), (15, "M_IT_NA_1", "integrated totals"), (16, "M_IT_TA_1", "integrated totals with time tag"), (20, "M_PS_NA_1", "packed single-point information with status change detection"), (21, "M_ME_ND_1", "measured value, normalized value without quality descriptor"),
    (30, "M_SP_TB_1", "single-point information with time tag CP56Time2a"), (31, "M_DP_TB_1", "double-point information with time tag CP56Time2a"), (32, "M_ST_TB_1", "step position information with time tag CP56Time2a"), (33, "M_BO_TB_1", "bitstring of 32 bit with time tag CP56Time2a"), (34, "M_ME_TD_1", "measured value, normalized value with time tag CP56Time2a"), (35, "M_ME_TE_1", "measured value, scaled value with time tag CP56Time2a"), (36, "M_ME_TF_1", "measured value, short floating point number with time tag CP56Time2a"), (37, "M_IT_TB_1", "integrated totals with time tag CP56Time2a"), (38, "M_EP_TD_1", "event of protection equipment with time tag CP56Time2a"), (39, "M_EP_TE_1", "packed start events of protection equipment with time tag CP56Time2a"), (40, "M_EP_TF_1", "packed output circuit information of protection equipment with time tag CP56Time2a"), (41, "S_IT_TC_1", "integrated totals containing time tagged security statistics"), (45, "C_SC_NA_1", "single command"), (46, "C_DC_NA_1", "double command"), (47, "C_RC_NA_1", "regulating step command"), (48, "C_SE_NA_1", "set point command, normalized value"), (49, "C_SE_NB_1", "set point command, scaled value"), (50, "C_SE_NC_1", "set point command, short floating point number"), (51, "C_BO_NA_1", "bitstring of 32 bits"), (58, "C_SC_TA_1", "single command with time tag CP56Time2a"), (59, "C_DC_TA_1", "double command with time tag CP56Time2a"), (60, "C_RC_TA_1", "regulating step command with time tag CP56Time2a"), (61, "C_SE_TA_1", "set point command, normalized value with time tag CP56Time2a"), (62, "C_SE_TB_1", "set point command, scaled value with time tag CP56Time2a"), (63, "C_SE_TC_1", "set point command, short floating-point number with time tag CP56Time2a"), (64, "C_BO_TA_1", "bitstring of 32 bits with time tag CP56Time2a"),
    (70, "M_EI_NA_1", "end of initialization"), (100, "C_IC_NA_1", "interrogation command"), (101, "C_CI_NA_1", "counter interrogation command"), (102, "C_RD_NA_1", "read command"), (103, "C_CS_NA_1", "clock synchronization command"), (105, "C_RP_NA_1", "reset process command"), (107, "C_TS_TA_1", "test command with time tag CP56Time2a"), (110, "P_ME_NA_1", "parameter of measured value, normalized value"), (111, "P_ME_NB_1", "parameter of measured value, scaled value"), (112, "P_ME_NC_1", "parameter of measured value, short floating-point number"), (113, "P_AC_NA_1", "parameter activation"), (120, "F_FR_NA_1", "file ready"), (121, "F_SR_NA_1", "section ready"), (122, "F_SC_NA_1", "call directory, select file, call file, call section"), (123, "F_LS_NA_1", "last section, last segment"), (124, "F_AF_NA_1", "ack file, ack section"), (125, "F_SG_NA_1", "segment"), (126, "F_DR_TA_1", "directory")];
fn ti(v: u64) -> Option<&'static str> { TI.iter().find(|t| t.0 == v).map(|t| t.1) }

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&MBTCP, mbtcp).on(&[On(Tcp, 502), On(Udp, 502)]).frame(|d| if d.len() < 6 { Frame::Need(6) } else if d[2] != 0 || d[3] != 0 { Frame::Reject } else { let n = u16::from_be_bytes([d[4], d[5]]) as usize; if !(2..=254).contains(&n) { Frame::Reject } else { Frame::Pdu(n + 6) } }),
    Dissector::new(&DNP3, dnp3).on(&[On(Tcp, 20000), On(Udp, 20000)]).frame(|d| if d.len() < 3 { if d[..] == [5, 0x64][..d.len()] { Frame::Need(3) } else { Frame::Reject } } else if d[0] != 5 || d[1] != 0x64 || d[2] < 5 { Frame::Reject } else { Frame::Pdu(dnp_len(d[2])) }),
    Dissector::new(&TPKT, tpkt).on(&[On(Tcp, 102)]).frame(|d| if d.len() < 4 { Frame::Need(4) } else { let n = u16::from_be_bytes([d[2], d[3]]) as usize; if d[0] != 3 || d[1] != 0 || n < 7 { Frame::Reject } else { Frame::Pdu(n) } }),
    Dissector::new(&COTP, cotp), Dissector::new(&S7COMM, s7),
    Dissector::new(&IEC60870_104, iec104).on(&[On(Tcp, 2404)]).frame(|d| if d.first() != Some(&0x68) { Frame::Reject } else if d.len() < 2 { Frame::Need(2) } else if !(4..=253).contains(&d[1]) { Frame::Reject } else { Frame::Pdu(d[1] as usize + 2) }),
    Dissector::new(&OPCUA, opcua).on(&[On(Tcp, 4840)]).heur(ua_ok).frame(|d| if d.len() < 8 { if b"HEL ACK RHE OPN MSG CLO ERR".windows(3).step_by(4).any(|w| w.starts_with(&d[..d.len().min(3)])) { Frame::Need(8) } else { Frame::Reject } } else if !ua_ok(d) { Frame::Reject } else { Frame::Pdu(u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize) }),
] };

fn mbtcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (id, l, u, f) = (b.be16(0)?, b.be16(4)? as usize, b.u8(6)?, b.u8(7)?); cx.layer(&MBTCP, b, 7); seq(cx, b, 0, &[(&MBTCP_TRANS_ID, 2), (&MBTCP_PROT_ID, 2), (&MBTCP_LEN, 2), (&MBTCP_UNIT_ID, 1)])?; let q = cx.dport == Some(502); let fc = f & 127;
    let nm = if fc == 8 && f < 128 { let c = b.be16(8).unwrap_or(0xffff); let s = MODBUS_DIAGNOSTIC_CODE.lookup(c as u64).unwrap_or("Diagnostics"); info!(cx, "{}: Trans: {id:5}; Unit: {u:3}, Func: {fc:3}/{c:3}: {s}", if q { "   Query" } else { "Response" }); return modbus(cx, b.sub(7, l.saturating_sub(1)), q); } else { MODBUS_FUNC_CODE.lookup(fc as u64).unwrap_or("Unknown function") };
    if fc == 43 && f < 128 { info!(cx, "{}: Trans: {id:5}; Unit: {u:3}, Func: {fc:3}/{:3}: {}", if q { "   Query" } else { "Response" }, b.u8(8).unwrap_or(0), MODBUS_MEI.lookup(b.u8(8).unwrap_or(0) as u64).unwrap_or(nm)); } else { info!(cx, "{}: Trans: {id:5}; Unit: {u:3}, Func: {fc:3}: {nm}", if q { "   Query" } else { "Response" }); }
    if f & 128 != 0 { let c = b.u8(8)?; match MODBUS_EXCEPTION_CODE.lookup(c as u64) { Some(s) => info_add!(cx, ". Exception returned: {s}"), None => info_add!(cx, ". Exception returned ") } }
    modbus(cx, b.sub(7, l.saturating_sub(1)), q)
}
fn regs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize, base: Option<usize>) -> R { b.bytes(o, n)?; for i in 0..n / 2 { let v = b.be16(o + 2 * i)?; if let Some(r) = base { text!(cx, b, o + 2 * i, 2, "Register {} (UINT16): {v}", r + i); cx.open(); let x = cx.gen(&MODBUS_REGNUM16, Value::U((r + i) as u64 & 0xffff)); let _ = x; seq(cx, b, o + 2 * i, &[(&MODBUS_REGVAL_UINT16, 2)])?; cx.close(); } else { seq(cx, b, o + 2 * i, &[(&MODBUS_REGVAL_UINT16, 2)])?; } } Ok(()) }
fn bits<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize, base: Option<(usize, usize)>) -> R { b.bytes(o, n)?; let cnt = base.map_or(n * 8, |x| x.1.min(n * 8)); for i in 0..cnt { let v = b.u8(o + i / 8)? >> (i % 8) & 1; if let Some((r, _)) = base { text!(cx, b, o + i / 8, 1, "Bit {} : {v}", r + i); cx.open(); cx.gen(&MODBUS_BITNUM, Value::U((r + i) as u64 & 0xffff)); cx.bits(&MODBUS_BITVAL, b, o + i / 8, 1, 1 << (i % 8))?; cx.close(); } else { cx.bits(&MODBUS_BITVAL, b, o + i / 8, 1, 1 << (i % 8))?; } } Ok(()) }
fn modbus<'a>(cx: &mut Cx<'a>, b: Buf<'a>, q: bool) -> R {
    let p = cx.protocol; cx.layer(&MODBUS, b, b.len()); cx.protocol = p; let f = b.u8(0)?; cx.flags(b, 0, 1, &[(&MODBUS_EXCEPTION, 0x80), (&MODBUS_FUNC_CODE, 0x7f)])?; if f & 128 != 0 { seq(cx, b, 1, &[(&MODBUS_EXCEPTION_CODE, 1)])?; return Ok(()); } let e = b.len();
    match f {
        1..=4 => if q { seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2)])?; if f < 3 { seq(cx, b, 3, &[(&MODBUS_BIT_CNT, 2)])?; } else { seq(cx, b, 3, &[(&MODBUS_WORD_CNT, 2)])?; } } else { let n = b.u8(1)? as usize; seq(cx, b, 1, &[(&MODBUS_BYTE_CNT, 1)])?; if f < 3 { bits(cx, b, 2, n, None)?; } else { regs(cx, b, 2, n, None)?; } },
        5 => { seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2), (&MODBUS_DATA, 2)])?; }
        6 => { let r = b.be16(1)? as usize; seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2)])?; regs(cx, b, 3, 2, Some(r))?; }
        7 => if !q { seq(cx, b, 1, &[(&MODBUS_DATA, 1)])?; },
        8 => { let c = b.be16(1)?; seq(cx, b, 1, &[(&MODBUS_DIAGNOSTIC_CODE, 2)])?; if e > 3 { let k: &'static Field = match c { 0 => { if q { seq(cx, b, 3, &[(&MODBUS_DIAGNOSTIC_RETURN_QUERY_DATA_REQUEST, e-3)])?; } else { seq(cx, b, 3, &[(&MODBUS_DIAGNOSTIC_RETURN_QUERY_DATA_ECHO, e-3)])?; } return Ok(()); } 1 => &MODBUS_DIAGNOSTIC_RESTART_COMMUNICATION_OPTION, 3 => { seq(cx, b, 3, &[(&MODBUS_DIAGNOSTIC_ASCII_INPUT_DELIMITER, 1)])?; return Ok(()); } 10 => &MODBUS_DIAGNOSTIC_CLEAR_CTR_DIAG_REG, _ if q => { seq(cx, b, 3, &[(&MODBUS_DATA, e-3)])?; return Ok(()); } 2 => &MODBUS_DIAGNOSTIC_RETURN_DIAG_REGISTER, 11 => &MODBUS_DIAGNOSTIC_BUS_MESSAGE_COUNT, 12 => &MODBUS_DIAGNOSTIC_BUS_COMM_ERROR_COUNT, 13 => &MODBUS_DIAGNOSTIC_BUS_EXCEPTION_ERROR_COUNT, 14 => &MODBUS_DIAGNOSTIC_SLAVE_MESSAGE_COUNT, 15 => &MODBUS_DIAGNOSTIC_NO_SLAVE_RESPONSE_COUNT, 16 => &MODBUS_DIAGNOSTIC_SLAVE_NAK_COUNT, 17 => &MODBUS_DIAGNOSTIC_SLAVE_BUSY_COUNT, 18 => &MODBUS_DIAGNOSTIC_BUS_CHAR_OVERRUN_COUNT, _ => { seq(cx, b, 3, &[(&MODBUS_DATA, e-3)])?; return Ok(()); } }; cx.be(k, b, 3, 2)?; } }
        11 => if !q { seq(cx, b, 1, &[(&MODBUS_EV_STATUS, 2), (&MODBUS_EV_COUNT, 2)])?; },
        12 => if !q { seq(cx, b, 1, &[(&MODBUS_BYTE_CNT, 1), (&MODBUS_EV_STATUS, 2), (&MODBUS_EV_COUNT, 2), (&MODBUS_EV_MSG_COUNT, 2)])?; for i in 8..e { let v = b.u8(i)?; let s = match v { 0 => "Initiated Communication Restart", 4 => "Entered Listen Only Mode", _ if v & 128 != 0 => "Receive Event", _ if v & 64 != 0 => "Send Event", _ => "Unknown Event" }; seq(cx, b, i, &[(&MODBUS_EVENT, 1)])?; let n = last(cx); if v & 0xc0 != 0 { label!(cx, n, "{s}: 0x{v:02x}"); } else { label!(cx, n, "{s}"); } cx.open(); if v & 128 != 0 { cx.flags(b, i, 1, &[(&MODBUS_EV_RECV_COMM_ERR, 0x2), (&MODBUS_EV_RECV_CHAR_OVER, 0x10), (&MODBUS_EV_RECV_LO_MODE, 0x20), (&MODBUS_EV_RECV_BROADCAST, 0x40)])?; } else if v & 64 != 0 { cx.flags(b, i, 1, &[(&MODBUS_EV_SEND_READ_EX, 0x1), (&MODBUS_EV_SEND_SLAVE_ABORT_EX, 0x2), (&MODBUS_EV_SEND_SLAVE_BUSY_EX, 0x4), (&MODBUS_EV_SEND_SLAVE_NAK_EX, 0x8), (&MODBUS_EV_SEND_WRITE_TIMEOUT, 0x10), (&MODBUS_EV_SEND_LO_MODE, 0x20)])?; } cx.close(); } },
        15 => { let (r, c) = (b.be16(1)? as usize, b.be16(3)? as usize); seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2), (&MODBUS_BIT_CNT, 2)])?; if q { let n = b.u8(5)? as usize; seq(cx, b, 5, &[(&MODBUS_BYTE_CNT, 1)])?; bits(cx, b, 6, n, Some((r, c)))?; } }
        16 => { let r = b.be16(1)? as usize; seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2), (&MODBUS_WORD_CNT, 2)])?; if q { let n = b.u8(5)? as usize; seq(cx, b, 5, &[(&MODBUS_BYTE_CNT, 1)])?; regs(cx, b, 6, n, Some(r))?; } }
        17 => if !q { let n = b.u8(1)? as usize; seq(cx, b, 1, &[(&MODBUS_BYTE_CNT, 1), (&MODBUS_DATA, n)])?; },
        20 | 21 => {
            let n = b.u8(1)? as usize; seq(cx, b, 1, &[(&MODBUS_BYTE_CNT, 1)])?; let w = b.sub(0, 2 + n); let (mut o, mut i) = (2, 0);
            while o < 2 + n { text!(cx, b, o, 7, "Group {i}"); cx.open(); if f == 20 && !q { let k = w.u8(o)? as usize; if k == 0 { cx.close(); break; } seq(cx, w, o, &[(&MODBUS_BYTE_CNT, 1), (&MODBUS_REFERENCE_TYPE, 1), (&MODBUS_DATA, k-1)])?; o += 1 + k; } else { seq(cx, w, o, &[(&MODBUS_REFERENCE_TYPE, 1), (&MODBUS_REFERENCE_NUM_32, 4), (&MODBUS_WORD_CNT, 2)])?; let k = if f == 21 { w.be16(o + 5)? as usize * 2 } else { 0 }; if k > 0 { seq(cx, w, o + 7, &[(&MODBUS_DATA, k)])?; } o += 7 + k; } cx.close(); i += 1; }
        }
        22 => { seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2), (&MODBUS_AND_MASK, 2), (&MODBUS_OR_MASK, 2)])?; }
        23 => if q { let r = b.be16(5)? as usize; let n = b.u8(9)? as usize; seq(cx, b, 1, &[(&MODBUS_READ_REFERENCE_NUM, 2), (&MODBUS_READ_WORD_CNT, 2), (&MODBUS_WRITE_REFERENCE_NUM, 2), (&MODBUS_WRITE_WORD_CNT, 2), (&MODBUS_BYTE_CNT, 1)])?; regs(cx, b, 10, n, Some(r))?; } else { let n = b.u8(1)? as usize; seq(cx, b, 1, &[(&MODBUS_BYTE_CNT, 1)])?; regs(cx, b, 2, n, None)?; },
        24 => if q { seq(cx, b, 1, &[(&MODBUS_REFERENCE_NUM, 2)])?; } else { let n = (b.be16(1)? as usize).saturating_sub(2); seq(cx, b, 1, &[(&MODBUS_BYTE_CNT_16, 2), (&MODBUS_WORD_CNT, 2)])?; regs(cx, b, 5, n, None)?; },
        43 => { let m = b.u8(1)?; seq(cx, b, 1, &[(&MODBUS_MEI, 1)])?; if m != 14 { if e > 2 { seq(cx, b, 2, &[(&MODBUS_DATA, e-2)])?; } return Ok(()); } if q { seq(cx, b, 2, &[(&MODBUS_READ_DEVICE_ID, 1), (&MODBUS_OBJECT_ID, 1)])?; } else { let n = b.u8(6)?; seq(cx, b, 2, &[(&MODBUS_READ_DEVICE_ID, 1), (&MODBUS_CONFORMITY_LEVEL, 1), (&MODBUS_MORE_FOLLOWS, 1), (&MODBUS_NEXT_OBJECT_ID, 1), (&MODBUS_NUM_OBJECTS, 1)])?; text!(cx, b, 7, e - 7, "Objects"); cx.open(); let mut o = 7; for i in 0..n { let l = b.u8(o + 1)? as usize; text!(cx, b, o, l + 2, "Object #{}", i + 1); cx.open(); seq(cx, b, o, &[(&MODBUS_OBJECT_ID, 1), (&MODBUS_OBJECTS_LEN, 1)])?; let v = b.bytes(o + 2, l)?; if v.iter().all(|c| (32..127).contains(c)) { cx.str(&MODBUS_OBJECT_STR_VALUE, b, o + 2, l)?; } else { seq(cx, b, o + 2, &[(&MODBUS_OBJECT_VALUE, l)])?; } cx.close(); o += 2 + l; } cx.close(); } }
        _ => if e > 1 { seq(cx, b, 1, &[(&MODBUS_DATA, e-1)])?; },
    }
    Ok(())
}

fn dnp_len(l: u8) -> usize { let n = l as usize - 5; 10 + n + n.div_ceil(16) * 2 }
/// CRC-16/DNP.
fn dnp_crc(d: &[u8]) -> u16 { let mut c = 0u16; for &x in d { c ^= x as u16; for _ in 0..8 { c = if c & 1 != 0 { c >> 1 ^ 0xa6bc } else { c >> 1 }; } } !c }
fn dnp3<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (l, c, dst, src) = (b.u8(2)?, b.u8(3)?, b.le16(4)?, b.le16(6)?); if b.be16(0)? != 0x0564 || l < 5 { return Err(Short); } let ly = cx.layer(&DNP3, b, dnp_len(l)); let _ = ly; let prm = c & 64 != 0;
    let f: &'static Field = if prm { &DNP3_CTL_PRIFUNC } else { &DNP3_CTL_SECFUNC }; let fs = match f.lookup((c & 15) as u64) { Some(s) => s.to_string(), None => format!("Unknown function (0x{:02x})", c & 15) }; info!(cx, "{src} → {dst}, len={l}, {fs}");
    let mut fl = String::new(); for (m, s, w) in [(128, "DIR, ", true), (64, "PRM, ", true), (32, if prm { "FCB, " } else { "RES, " }, true), (16, if prm { "FCV, " } else { "DFC, " }, true)] { if w && c & m != 0 { fl += s; } }
    text!(cx, b, 0, 10, "Data Link Layer, Len: {l}, From: {src}, To: {dst}, {fl}{fs}"); cx.open(); seq(cx, b, 0, &[(&DNP3_START, 2), (&DNP3_LEN, 1), (&DNP3_CTL, 1)])?; let n = last(cx); append!(cx, n, " ({fl}{fs})"); cx.open(); cx.flags(b, 3, 1, &[(&DNP3_CTL_DIR, 0x80), (&DNP3_CTL_PRM, 0x40)])?; if prm { cx.flags(b, 3, 1, &[(&DNP3_CTL_FCB, 0x20), (&DNP3_CTL_FCV, 0x10), (&DNP3_CTL_PRIFUNC, 0xf)])?; } else { cx.flags(b, 3, 1, &[(&DNP3_CTL_DFC, 0x10), (&DNP3_CTL_SECFUNC, 0xf)])?; } cx.close();
    cx.le(&DNP3_DST, b, 4, 2)?; let h = cx.gen(&DNP3_ADDR, Value::U(dst as u64)); cx.hide(h); cx.le(&DNP3_SRC, b, 6, 2)?; let h = cx.gen(&DNP3_ADDR, Value::U(src as u64)); cx.hide(h);
    cx.le(&DNP3_HDR_CRC, b, 8, 2)?; let ok = dnp_crc(b.bytes(0, 8)?) == b.le16(8)?; let n = last(cx); append!(cx, n, " [{}]", if ok { "correct" } else { "incorrect" }); cx.gen(&DNP_HDR_CRC_STATUS, Value::U(ok as u64)); cx.close(); if l == 5 { return Ok(()); }
    let t = b.u8(10)?; cx.be(&DNP3_TR_CTL, b, 10, 1)?; let n = last(cx); append!(cx, n, ", {}{}(Sequence {})", if t & 128 != 0 { "Final, " } else { "" }, if t & 64 != 0 { "First " } else { "" }, t & 63); cx.open(); cx.flags(b, 10, 1, &[(&DNP3_TR_FIN, 0x80), (&DNP3_TR_FIR, 0x40), (&DNP3_TR_SEQ, 0x3f)])?; cx.close();
    let mut v = Vec::with_capacity(l as usize); let (mut o, mut left, mut good) = (10, l as usize - 5, true); text!(cx, b, 10, dnp_len(l) - 10, "Data Chunks"); cx.open(); let mut i = 0;
    while left > 0 { let n = left.min(16); let d = b.bytes(o, n)?; let ok = dnp_crc(d) == b.le16(o + n)?; good &= ok; text!(cx, b, o, n + 2, "Data Chunk: {i}"); cx.open(); seq(cx, b, o, &[(&DNP_DATA_CHUNK, n)])?; cx.gen(&DNP_DATA_CHUNK_LEN, Value::U(n as u64)); cx.le(&DNP_DATA_CHUNK_CRC, b, o + n, 2)?; cx.gen(&DNP_DATA_CHUNK_CRC_STATUS, Value::U(ok as u64)); cx.close(); v.extend_from_slice(d); o += n + 2; left -= n; i += 1; } cx.close();
    if !good { return Ok(()); } let d = cx.source_vec("DNP 3.0 Application Layer message", &v[1..]); if t & 0xc0 != 0xc0 { info!(cx, "{src} → {dst}, len={l}, {fs}"); if d.len() > 0 { seq(cx, d, 0, &[(&DNP3_AL_FRAG_DATA, d.len())])?; } return Ok(()); } if d.len() < 2 { return Ok(()); } dnp_al(cx, d)
}
fn gname(g: u8) -> &'static str { match g { 0 => "Device Attribute", 1 => "Binary Input", 2 => "Binary Input Change", 3 => "Double-bit Input", 4 => "Double-bit Input Change", 10 => "Binary Output", 11 => "Binary Output Change", 12 => "Control Relay Output Block", 13 => "Binary Output Command Event", 20 => "Counter", 21 => "Frozen Counter", 22 => "Counter Change", 23 => "Frozen Counter Change", 30 => "Analog Input", 31 => "Frozen Analog Input", 32 => "Analog Input Change", 33 => "Frozen Analog Input Change", 34 => "Analog Input Deadband", 40 => "Analog Output", 41 => "Analog Output Block", 42 => "Analog Output Change", 43 => "Analog Output Command Event", 50 | 51 => "Time and Date", 52 => "Time Delay", 70 => "File Control", 80 => "Internal Indications", 110 => "Octet String", 111 => "Octet String Event", 112 => "Virtual Terminal Output Block", 113 => "Virtual Terminal Event Data", 120 => "Secure Authentication", _ => "Unknown Object Type" } }
/// Layout of one point: flags byte, value kind, time stamp kind.
#[derive(Clone, Copy, PartialEq)]
enum V { None, Bit, Two, I16, I32, U16, U32, F, D, Crob, Str }
#[derive(Clone, Copy, PartialEq)]
enum T { N, Abs, Rel }
fn layout(g: u8, v: u8) -> Option<(bool, V, T)> {
    use {T::*, V::{Bit, Crob, Str, Two, D, F, I16, I32, U16, U32}}; let n = V::None;
    Some(match (g, v) {
        (1 | 10, 1) | (12, 3) | (80, 1) => (false, Bit, N), (3, 1) => (false, Two, N), (1 | 3 | 10, 2) | (2 | 4 | 11 | 13, 1) => (true, n, N), (2 | 4 | 11 | 13, 2) => (true, n, Abs), (2 | 4, 3) => (true, n, Rel), (12, 1 | 2) => (false, Crob, N),
        (20, 1 | 3) | (21, 1 | 3) | (22 | 23, 1 | 3) => (true, U32, N), (20..=23, 2 | 4) => (true, U16, N), (20, 5 | 7) | (21, 9 | 11) => (false, U32, N), (20, 6 | 8) | (21, 10 | 12) => (false, U16, N), (21..=23, 5 | 7) => (true, U32, Abs), (21..=23, 6 | 8) => (true, U16, Abs),
        (30, 1) | (31 | 32 | 33, 1) | (40, 1) | (42 | 43, 1) => (true, I32, N), (30..=33 | 40 | 42 | 43, 2) => (true, I16, N), (30, 3) | (31, 5) => (false, I32, N), (30, 4) | (31, 6) => (false, I16, N), (30, 5) | (31, 7) | (32 | 33 | 42 | 43, 5) | (40, 3) => (true, F, N), (30, 6) | (31, 8) | (32 | 33 | 42 | 43, 6) | (40, 4) => (true, D, N),
        (31..=33 | 42 | 43, 3) => (true, I32, Abs), (31..=33 | 42 | 43, 4) => (true, I16, Abs), (32 | 33 | 42 | 43, 7) => (true, F, Abs), (32 | 33 | 42 | 43, 8) => (true, D, Abs), (34, 1) => (false, U16, N), (34, 2) => (false, U32, N), (34, 3) => (false, F, N),
        (41, 1) => (false, I32, N), (41, 2) => (false, I16, N), (41, 3) => (false, F, N), (41, 4) => (false, D, N), (50, 1 | 3) | (51, 1 | 2) => (false, n, Abs), (52, 1 | 2) => (false, U16, N), (110..=113, _) => (false, Str, N), _ => return Option::None,
    })
}
/// Point-number fields: general and static / event / command variants.
fn pidx(g: u8) -> [Option<&'static Field>; 2] {
    match g { 1 => [Some(&DNP3_AL_BI_INDEX), Some(&DNP3_AL_BI_STATIC_INDEX)], 2 => [Some(&DNP3_AL_BI_INDEX), Some(&DNP3_AL_BI_EVENT_INDEX)], 3 => [Some(&DNP3_AL_DBI_INDEX), Some(&DNP3_AL_DBI_STATIC_INDEX)], 4 => [Some(&DNP3_AL_DBI_INDEX), Some(&DNP3_AL_DBI_EVENT_INDEX)], 10 => [Some(&DNP3_AL_BO_INDEX), Some(&DNP3_AL_BO_STATIC_INDEX)], 11 => [Some(&DNP3_AL_BO_INDEX), Some(&DNP3_AL_BO_EVENT_INDEX)], 12 => [Some(&DNP3_AL_BO_INDEX), Some(&DNP3_AL_BO_CMND_INDEX)], 20 | 21 => [Some(&DNP3_AL_COUNTER_INDEX), Some(&DNP3_AL_COUNTER_STATIC_INDEX)], 22 | 23 => [Some(&DNP3_AL_COUNTER_INDEX), Some(&DNP3_AL_COUNTER_EVENT_INDEX)], 30 | 31 => [Some(&DNP3_AL_AI_INDEX), Some(&DNP3_AL_AI_STATIC_INDEX)], 32 | 33 => [Some(&DNP3_AL_AI_INDEX), Some(&DNP3_AL_AI_EVENT_INDEX)], 40 => [Some(&DNP3_AL_AO_INDEX), Some(&DNP3_AL_AO_STATIC_INDEX)], 42 => [Some(&DNP3_AL_AO_INDEX), Some(&DNP3_AL_AO_EVENT_INDEX)], 41 => [Some(&DNP3_AL_AO_INDEX), Some(&DNP3_AL_AO_CMND_INDEX)], 110 => [Some(&DNP3_AL_OS_INDEX), Some(&DNP3_AL_OS_STATIC_INDEX)], 111 => [Some(&DNP3_AL_OS_INDEX), Some(&DNP3_AL_OS_EVENT_INDEX)], _ => [Option::None, Option::None] }
}
static QBI: [&Field; 8] = [&DNP3_AL_BIQ_B7, &DNP3_AL_BIQ_B6, &DNP3_AL_BIQ_B5, &DNP3_AL_BIQ_B4, &DNP3_AL_BIQ_B3, &DNP3_AL_BIQ_B2, &DNP3_AL_BIQ_B1, &DNP3_AL_BIQ_B0];
static QBO: [&Field; 8] = [&DNP3_AL_BOQ_B7, &DNP3_AL_BOQ_B6, &DNP3_AL_BOQ_B5, &DNP3_AL_BOQ_B4, &DNP3_AL_BOQ_B3, &DNP3_AL_BOQ_B2, &DNP3_AL_BOQ_B1, &DNP3_AL_BOQ_B0];
static QCT: [&Field; 8] = [&DNP3_AL_CTRQ_B7, &DNP3_AL_CTRQ_B6, &DNP3_AL_CTRQ_B5, &DNP3_AL_CTRQ_B4, &DNP3_AL_CTRQ_B3, &DNP3_AL_CTRQ_B2, &DNP3_AL_CTRQ_B1, &DNP3_AL_CTRQ_B0];
static QAI: [&Field; 8] = [&DNP3_AL_AIQ_B7, &DNP3_AL_AIQ_B6, &DNP3_AL_AIQ_B5, &DNP3_AL_AIQ_B4, &DNP3_AL_AIQ_B3, &DNP3_AL_AIQ_B2, &DNP3_AL_AIQ_B1, &DNP3_AL_AIQ_B0];
static QAO: [&Field; 8] = [&DNP3_AL_AOQ_B7, &DNP3_AL_AOQ_B6, &DNP3_AL_AOQ_B5, &DNP3_AL_AOQ_B4, &DNP3_AL_AOQ_B3, &DNP3_AL_AOQ_B2, &DNP3_AL_AOQ_B1, &DNP3_AL_AOQ_B0];
fn dnp_al<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (c, f) = (b.u8(0)?, b.u8(1)?); let fs = match DNP3_AL_FUNC.lookup(f as u64) { Some(s) => s.to_string(), None => format!("Unknown function (0x{f:02x})") }; let fc = format!("{}{}{}{}Sequence {}", if c & 128 != 0 { "FIR, " } else { "" }, if c & 64 != 0 { "FIN, " } else { "" }, if c & 32 != 0 { "CON, " } else { "" }, if c & 16 != 0 { "UNS, " } else { "" }, c & 15);
    info!(cx, "{fs}"); text!(cx, b, 0, b.len(), "Application Layer: ({fc}, {fs})"); cx.open(); seq(cx, b, 0, &[(&DNP3_AL_CTL, 1)])?; let n = last(cx); append!(cx, n, " ({fc})"); cx.open(); cx.flags(b, 0, 1, &[(&DNP3_AL_FIR, 0x80), (&DNP3_AL_FIN, 0x40), (&DNP3_AL_CON, 0x20), (&DNP3_AL_UNS, 0x10), (&DNP3_AL_SEQ, 0xf)])?; cx.close(); seq(cx, b, 1, &[(&DNP3_AL_FUNC, 1)])?; let mut o = 2;
    if (129..=131).contains(&f) { let v = b.be16(2)?; seq(cx, b, 2, &[(&DNP3_AL_IIN, 2)])?; let n = last(cx); for (m, s) in [(0x8000u16, "Device Restart"), (0x4000, "Device Trouble"), (0x2000, "Digital Outputs in Local"), (0x1000, "Time Sync Required"), (0x800, "Class 3 Data Available"), (0x400, "Class 2 Data Available"), (0x200, "Class 1 Data Available"), (0x100, "Broadcast Msg Rx"), (0x20, "Configuration Corrupt"), (0x10, "Operation Already Executing"), (8, "Event Buffer Overflow"), (4, "Parameters Invalid or Out of Range"), (2, "Requested Objects Unknown"), (1, "Function Code not implemented")] { if v & m != 0 { append!(cx, n, ", {s}"); } } cx.open(); cx.flags(b, 2, 2, &[(&DNP3_AL_IIN_RST, 0x8000), (&DNP3_AL_IIN_DT, 0x4000), (&DNP3_AL_IIN_DOL, 0x2000), (&DNP3_AL_IIN_TSR, 0x1000), (&DNP3_AL_IIN_CLS3D, 0x800), (&DNP3_AL_IIN_CLS2D, 0x400), (&DNP3_AL_IIN_CLS1D, 0x200), (&DNP3_AL_IIN_BMSG, 0x100), (&DNP3_AL_IIN_CC, 0x20), (&DNP3_AL_IIN_OAE, 0x10), (&DNP3_AL_IIN_EBO, 0x8), (&DNP3_AL_IIN_PIOOR, 0x4), (&DNP3_AL_IIN_OBJU, 0x2), (&DNP3_AL_IIN_FCNI, 0x1)])?; cx.close(); o = 4; }
    let f0 = f; let data = matches!(f, 2..=6 | 11 | 12 | 25..=30 | 32 | 33 | 129..=131); let (mut names, mut cls): (Vec<&str>, String) = (vec![], String::new());
    if matches!(f, 0 | 11 | 0x83) { o = b.len(); } if o < b.len() { text!(cx, b, o, b.len() - o, "{} Data Objects", match f { 1 => "READ Request".to_string(), 129 | 130 => "RESPONSE".into(), _ => format!("{} Request", fs.to_uppercase()) }); cx.open(); while o < b.len() { let g = b.u8(o)?; if g == 60 { cls.push((b'0' + b.u8(o + 1)?.saturating_sub(1).min(9)) as char); } else if !names.contains(&gname(g)) { names.push(gname(g)); } o = match dnp_obj(cx, b, o, data) { Ok(o) => o, Err(e) => { names.clear(); cls.clear(); return Err(e); } }; } cx.close(); }
    if matches!(f0, 1 | 2 | 129 | 130) { for n in names { info_add!(cx, ", {n}"); } if !cls.is_empty() { info_add!(cx, ", Class {cls}"); } } Ok(())
}
fn dnp_file<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v: u8) -> R {
    let l = b.len();
    match v {
        3 => {
            let (n, t) = (b.le16(2)? as usize, b.le(4, 6)?); seq_le(cx, b, 0, &[(&DNP3_AL_FILE_STRING_OFFSET, 2), (&DNP3_AL_FILE_STRING_LENGTH, 2)])?; cx.add(&DNP3_AL_TIMESTAMP, b, 4, 6, Value::T(t as i64 * 1_000_000)); cx.le(&DNP3_AL_FILE_PERMS, b, 10, 2)?; cx.open();
            cx.flags_le(b, 10, 2, &[(&DNP3_AL_FILE_PERMS_READ_OWNER, 0x100), (&DNP3_AL_FILE_PERMS_WRITE_OWNER, 0x80), (&DNP3_AL_FILE_PERMS_EXEC_OWNER, 0x40), (&DNP3_AL_FILE_PERMS_READ_GROUP, 0x20), (&DNP3_AL_FILE_PERMS_WRITE_GROUP, 0x10), (&DNP3_AL_FILE_PERMS_EXEC_GROUP, 0x8), (&DNP3_AL_FILE_PERMS_READ_WORLD, 0x4), (&DNP3_AL_FILE_PERMS_WRITE_WORLD, 0x2), (&DNP3_AL_FILE_PERMS_EXEC_WORLD, 0x1)])?; cx.close();
            seq_le(cx, b, 12, &[(&DNP3_AL_FILE_AUTH, 4), (&DNP3_AL_FILE_SIZE, 4), (&DNP3_AL_FILE_MODE, 2), (&DNP3_AL_FILE_MAXBLOCK, 2), (&DNP3_AL_FILE_REQID, 2)])?; if n > 0 { cx.str(&DNP3_AL_FILE_NAME, b, 26, n)?; }
        }
        4 => { seq_le(cx, b, 0, &[(&DNP3_AL_FILE_HANDLE, 4), (&DNP3_AL_FILE_SIZE, 4), (&DNP3_AL_FILE_MAXBLOCK, 2), (&DNP3_AL_FILE_REQID, 2), (&DNP3_AL_FILE_STATUS, 1)])?; if l > 13 { seq(cx, b, 13, &[(&DNP3_AL_FILE_DATA, l-13)])?; } }
        5 | 6 => { seq_le(cx, b, 0, &[(&DNP3_AL_FILE_HANDLE, 4)])?; cx.flags_le(b, 4, 4, &[(&DNP3_AL_FILE_BLOCKNUM, 0x7fffffff), (&DNP3_AL_FILE_LASTBLOCK, 0x80000000)])?; if v == 6 { seq(cx, b, 8, &[(&DNP3_AL_FILE_STATUS, 1)])?; } else if l > 8 { seq(cx, b, 8, &[(&DNP3_AL_FILE_DATA, l-8)])?; } }
        _ => if l > 0 { seq(cx, b, 0, &[(&DNP3_AL_UNKNOWN_DATA_CHUNK, l)])?; },
    }
    Ok(())
}
fn dnp_obj<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, data: bool) -> R<usize> {
    let (g, v, q) = (b.u8(o)?, b.u8(o + 1)?, b.u8(o + 2)?); let (pc, rc) = (q >> 4 & 7, q & 15); cx.add(&DNP3_AL_OBJ, b, o, 2, Value::U(if (110..=113).contains(&g) { (g as u64) << 8 } else { (g as u64) << 8 | v as u64 })); let top = last(cx); label!(cx, top, "Object(s): {} (Obj:{g:02}, Var:{}) (0x{g:02x}{v:02x})", if g == 60 { format!("Class {} Data", v.saturating_sub(1)) } else { gname(g).to_string() }, if v == 0 { "Default".to_string() } else { format!("{v:02}") }); cx.open();
    text!(cx, b, o + 2, 1, "Qualifier Field, Prefix: {}, Range: {}", name(&DNP3_AL_OBJQ_PREFIX, pc as u64), DNP3_AL_OBJQ_RANGE.lookup(rc as u64).unwrap_or("Reserved")); cx.open(); cx.flags(b, o + 2, 1, &[(&DNP3_AL_OBJQ_PREFIX, 0x70), (&DNP3_AL_OBJQ_RANGE, 0xf)])?; cx.close(); let mut p = o + 3; let w = |r: u8| 1usize << r;
    let (start, cnt) = match rc { 0..=2 => { let k = w(rc); let (s, e) = (b.le(p, k)?, b.le(p + k, k)?); let n = e.wrapping_sub(s).wrapping_add(1); text!(cx, b, p, 2 * k, "Number of Items: {n}"); cx.open(); any(cx, &DNP3_AL_RANGE_START, b, p, k, true)?; any(cx, &DNP3_AL_RANGE_STOP, b, p + k, k, true)?; cx.close(); p += 2 * k; (s, if e < s { 0 } else { n }) } 3..=5 => { let k = w(rc - 3); let s = b.le(p, k)?; any(cx, &DNP3_AL_RANGE_ABS, b, p, k, true)?; p += k; (s, 1) } 7..=9 => { let k = w(rc - 7); let n = b.le(p, k)?; text!(cx, b, p, k, "Number of Items: {n}"); cx.open(); any(cx, &DNP3_AL_RANGE_QUANTITY, b, p, k, true)?; cx.close(); p += k; (0, n) } 11 => { let n = b.u8(p)? as u64; cx.le(&DNP3_AL_RANGE_QUANTITY, b, p, 1)?; p += 1; (0, n) } _ => (0, 0) };
    if cnt > 0 { append!(cx, top, ", {cnt} point{}", if cnt == 1 { "" } else { "s" }); } let ps = match pc { 1 | 4 => 1, 2 | 5 => 2, 3 | 6 => 4, _ => 0 }; if !data && ps == 0 { cx.close(); return Ok(p); } if g == 70 && pc == 5 { for _ in 0..cnt { let n = b.le16(p)? as usize; text!(cx, b, p, n + 2, "Object: Size {n}"); cx.open(); cx.le(&DNP3_AL_SIZE, b, p, 2)?; dnp_file(cx, b.sub(p + 2, n), v)?; cx.close(); p += 2 + n; } cx.close(); return Ok(p); }
    let lay = layout(g, v); let mut bitpos = 0usize;
    for i in 0..cnt {
        if p >= b.len() && bitpos == 0 { return Err(Short); } let s = p; text!(cx, b, p, 1, "Point Number"); let pt = last(cx); cx.open(); let mut idx = start + i; let mut size = None;
        if ps > 0 { let x = b.le(p, ps)?; if pc < 4 { any(cx, &DNP3_AL_INDEX, b, p, ps, true)?; idx = x; } else { any(cx, &DNP3_AL_SIZE, b, p, ps, true)?; size = Some(x as usize); } p += ps; } else { cx.gen(&DNP3_AL_POINT_INDEX, Value::U(idx)); } for f in pidx(g).into_iter().flatten() { cx.gen(f, Value::U(idx)); }
        label!(cx, pt, "Point Number {idx}"); if !data { cx.close(); continue; }
        if let Some(n) = size.filter(|_| g != 0) { if n > 0 { seq(cx, b, p, &[(&DNP3_AL_UNKNOWN_DATA_CHUNK, n)])?; } p += n; cx.close(); continue; }
        if g == 0 { let (t, n) = (b.u8(p)?, b.u8(p + 1)? as usize); seq(cx, b, p, &[(&DNP3_AL_DATATYPE, 1), (&DNP3_AL_DA_LENGTH, 1)])?; match (t, n) { (1, _) => { cx.str(&DNP3_AL_DA_VALUE, b, p + 2, n)?; } (2, 1) => { seq(cx, b, p + 2, &[(&DNP3_AL_DA_UINT8, 1)])?; } (2, 2) => { seq_le(cx, b, p + 2, &[(&DNP3_AL_DA_UINT16, 2)])?; } (2, 4) => { seq_le(cx, b, p + 2, &[(&DNP3_AL_DA_UINT32, 4)])?; } (3, 1) => { cx.le_i(&DNP3_AL_DA_INT8, b, p + 2, 1)?; } (3, 2) => { cx.le_i(&DNP3_AL_DA_INT16, b, p + 2, 2)?; } (3, 4) => { cx.le_i(&DNP3_AL_DA_INT32, b, p + 2, 4)?; } (4, 4) => { let x = f32::from_le_bytes(b.arr(p + 2)?); cx.add(&DNP3_AL_DA_FLOAT, b, p + 2, 4, Value::F(x as f64)); } _ => { seq(cx, b, p + 2, &[(&DNP3_AL_UNKNOWN_DATA_CHUNK, n)])?; } } p += 2 + n; cx.close(); continue; }
        let Some((flags, val, time)) = lay else { let n = b.len() - p; if n > 0 { seq(cx, b, p, &[(&DNP3_AL_UNKNOWN_DATA_CHUNK, n)])?; } cx.close(); cx.close(); return Ok(b.len()); };
        if flags { let x = b.u8(p)?; let set = match g { 1..=4 => &QBI, 10 | 11 | 13 => &QBO, 20..=23 => &QCT, 30..=33 => &QAI, _ => &QAO }; let an = matches!(g, 20..=43); let mut s = String::from(if x & 1 != 0 { "Online" } else { "Offline" }); for (m, t) in [(2, "Restart"), (4, "Comm Fail"), (8, "Remote Force"), (16, "Local Force"), (32, match g { 1..=4 => "Chatter Filter", 20..=23 => "Roll-over", 30..=43 => "Over-Range", _ => "" }), (64, match g { 20..=23 => "Discontinuity", 30..=43 => "Reference Error", _ => "" })] { if x & m != 0 && !t.is_empty() { s = s + ", " + t; } }
            append!(cx, pt, " (Quality: {s})"); text!(cx, b, p, 1, "Quality: {s}"); cx.open(); for (k, f) in set.iter().enumerate() { cx.bits(f, b, p, 1, 0x80 >> k)?; } cx.close(); if !an { if g == 3 || g == 4 { cx.bits(&DNP3_AL_2BIT, b, p, 1, 0xc0)?; append!(cx, pt, ", State: {}", name(&DNP3_AL_2BIT, (x >> 6) as u64)); } else { append!(cx, pt, ", Value: {}", x >> 7); } } p += 1; }
        let ao = g == 41;
        match val {
            V::None => {} V::Bit => { let x = b.u8(p)?; cx.bits(&DNP3_AL_BIT, b, p, 1, 1 << bitpos)?; append!(cx, pt, ", Value: {}", x >> bitpos & 1); bitpos += 1; if bitpos == 8 || i + 1 == cnt { bitpos = 0; p += 1; } }
            V::Two => { let x = b.u8(p)?; let y = x >> bitpos & 3; cx.add(&DNP3_AL_2BIT, b, p, 1, Value::U(y as u64)); append!(cx, pt, ", State: {}", name(&DNP3_AL_2BIT, y as u64)); bitpos += 2; if bitpos == 8 || i + 1 == cnt { bitpos = 0; p += 1; } }
            V::I16 | V::I32 => { let n = if val == V::I16 { 2 } else { 4 }; let x = cx.le_i(if ao { &DNP3_AL_ANAOUT_INT } else { &DNP3_AL_ANA_INT }, b, p, n)?; append!(cx, pt, ", Value: {x}"); p += n; }
            V::U16 | V::U32 => { let n = if val == V::U16 { 2 } else { 4 }; let x = cx.le(if g == 52 { &DNP3_AL_TIME_DELAY } else if g == 34 { &DNP3_AL_ANA_INT } else { &DNP3_AL_CNT }, b, p, n)?; append!(cx, pt, ", {}: {x}", if g < 30 { "Count" } else { "Value" }); p += n; }
            V::F => { let x = f32::from_le_bytes(b.arr(p)?); cx.add(if ao { &DNP3_AL_ANAOUT_FLOAT } else { &DNP3_AL_ANA_FLOAT }, b, p, 4, Value::F(f32v(x))); append!(cx, pt, ", Value: {x}"); p += 4; } V::D => { let x = f64::from_le_bytes(b.arr(p)?); cx.add(if ao { &DNP3_AL_ANAOUT_DOUBLE } else { &DNP3_AL_ANA_DOUBLE }, b, p, 8, Value::F(x)); append!(cx, pt, ", Value: {x}"); p += 8; }
            V::Crob => { let c = b.u8(p)?; append!(cx, pt, " [{}] [{}]", DNP3_CTL_OP.lookup((c & 15) as u64).unwrap_or("Invalid Operation"), name(&DNP3_CTL_TRIP, (c >> 6) as u64)); text!(cx, b, p, 1, "Control Code [0x{c:02x}]"); cx.open(); cx.flags(b, p, 1, &[(&DNP3_CTL_OP, 0xf), (&DNP3_CTL_CLR, 0x30), (&DNP3_CTL_TRIP, 0xc0)])?; cx.close(); seq_le(cx, b, p + 1, &[(&DNP3_AL_COUNT, 1), (&DNP3_AL_ON_TIME, 4), (&DNP3_AL_OFF_TIME, 4)])?; cx.flags(b, p + 10, 1, &[(&DNP3_AL_CTRLSTATUS, 0x7f)])?; p += 11; }
            V::Str => { let n = v as usize; if n > 0 { seq(cx, b, p, &[(&DNP3_AL_OCTET_STRING, n)])?; } p += n; }
        }
        if ao { let x = b.u8(p)?; append!(cx, pt, " [Status: {} (0x{x:02x})]", name(&DNP3_AL_CTRLSTATUS, (x & 127) as u64)); cx.flags(b, p, 1, &[(&DNP3_AL_CTRLSTATUS, 0x7f)])?; p += 1; }
        match time { T::N => {} T::Abs => { let x = b.le(p, 6)? as i64 * 1_000_000; cx.add(&DNP3_AL_TIMESTAMP, b, p, 6, Value::T(x)); append!(cx, pt, ", Timestamp: {}", fmt_time_utc(x)); p += 6; } T::Rel => { let x = b.le16(p)? as i64 * 1_000_000; cx.add(&DNP3_AL_RELTIMESTAMP, b, p, 2, Value::D(x)); p += 2; } } if g == 50 && v == 4 { p += 5; }
        cx.close(); let e = p; let n = e.saturating_sub(s); cx.set_len(pt, n.max(1)); if p == s && bitpos == 0 { break; }
    }
    cx.close(); Ok(p)
}
/// Shortest decimal of a single-precision value, as its own type prints it.
fn f32v(x: f32) -> f64 { format!("{x:.8e}").parse().unwrap_or(x as f64) }

fn tpkt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let l = b.be16(2)? as usize; if b.u8(0)? != 3 || l < 4 { return Err(Short); } let ly = cx.layer(&TPKT, b, 4); append!(cx, ly, ", Version: 3, Length: {l}"); cx.be(&TPKT_VERSION, b, 0, 1)?; seq(cx, b, 1, &[(&TPKT_RESERVED, 1), (&TPKT_LENGTH, 2)])?; cx.call(cotp, b.sub(4, l - 4)); Ok(()) }
fn cotp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (li, t) = (b.u8(0)? as usize, b.u8(1)?); let ty = t >> 4; let cl0 = li == 2; cx.layer(&COTP, b, li + 1); seq(cx, b, 0, &[(&COTP_LI, 1)])?; cx.add(&COTP_TYPE, b, 1, 1, Value::U(ty as u64)); let h = b.sub(0, li + 1);
    match ty {
        0xf => { let o = if cl0 { 2 } else { seq(cx, h, 2, &[(&COTP_DESTREF, 2)])?; 4 }; let n = h.u8(o)?; info!(cx, "DT TPDU ({}) {}{}", n & 127, if cl0 { String::new() } else { format!("dst-ref: 0x{:04x} ", h.be16(2)?) }, if n & 128 != 0 { "EOT" } else { "" }); cx.flags(h, o, 1, &[(&COTP_TPDU_NUMBER, 0x7f), (&COTP_EOT, 0x80)])?; params(cx, h, o + 1)?; let p = b.at(li + 1); if p.is_empty() { return Ok(()); }
            if p.d[0] == 0x32 && n & 128 != 0 && p.len() >= 10 { cx.call(s7, p); return Ok(()); } if n & 128 == 0 { seq(cx, p, 0, &[(&COTP_SEGMENT_DATA, p.len())])?; return Ok(()); }
            let (pr, inf) = (cx.protocol, cx.info.clone()); if !["mms", "ses", "t125", "h245"].iter().any(|n| cx.call_named(n, p)) { cx.data(p); cx.protocol = pr; cx.info = inf; } }
        0xe | 0xd => { let (d, s) = (h.be16(2)?, h.be16(4)?); info!(cx, "{} TPDU src-ref: 0x{s:04x} dst-ref: 0x{d:04x}", if ty == 0xe { "CR" } else { "CC" }); seq(cx, h, 2, &[(&COTP_DESTREF, 2), (&COTP_SRCREF, 2)])?; cx.flags(h, 6, 1, &[(&COTP_CLASS, 0xf0), (&COTP_OPTS_EXTENDED_FORMATS, 0x2), (&COTP_OPTS_NO_EXPLICIT_FLOW_CONTROL, 0x1)])?; params(cx, h, 7)?; }
        8 => { let (d, s) = (h.be16(2)?, h.be16(4)?); info!(cx, "DR TPDU src-ref: 0x{s:04x} dst-ref: 0x{d:04x}"); seq(cx, h, 2, &[(&COTP_DESTREF, 2), (&COTP_SRCREF, 2), (&COTP_CAUSE, 1)])?; params(cx, h, 7)?; }
        0xc => { let (d, s) = (h.be16(2)?, h.be16(4)?); info!(cx, "DC TPDU src-ref: 0x{s:04x} dst-ref: 0x{d:04x}"); seq(cx, h, 2, &[(&COTP_DESTREF, 2), (&COTP_SRCREF, 2)])?; params(cx, h, 6)?; }
        7 => { info!(cx, "ER TPDU dst-ref: 0x{:04x}", h.be16(2)?); seq(cx, h, 2, &[(&COTP_DESTREF, 2), (&COTP_REJECT_CAUSE, 1)])?; params(cx, h, 5)?; }
        _ => { info!(cx, "{}", COTP_TYPE.lookup(ty as u64).unwrap_or("Unknown TPDU")); }
    }
    Ok(())
}
fn params<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o + 2 <= b.len() { let (c, l) = (b.u8(o)?, b.u8(o + 1)? as usize); let v = b.bytes(o + 2, l)?; seq(cx, b, o, &[(&COTP_PARAMETER_CODE, 1), (&COTP_PARAMETER_LENGTH, 1)])?; let p = o + 2;
        match c { 0xc0 if l == 1 => { let n = cx.be(&COTP_TPDU_SIZE, b, p, 1)?; let x = last(cx); label!(cx, x, "TPDU size: {}", 1u64 << n.min(31)); } 0xc1 | 0xc2 => { let s = c == 0xc1; if v.iter().all(|c| (32..127).contains(c)) && l > 0 { cx.str(if s { &COTP_SRC_TSAP } else { &COTP_DST_TSAP }, b, p, l)?; } else { cx.bytes(if s { &COTP_SRC_TSAP_BYTES } else { &COTP_DST_TSAP_BYTES }, b, p, l)?; } } 0xc3 if l == 2 => { seq(cx, b, p, &[(&COTP_CHECKSUM, 2)])?; } 0xc4 if l == 1 => { seq(cx, b, p, &[(&COTP_VP_VERSION_NR, 1)])?; } 0xc6 if l == 1 => { cx.flags(b, p, 1, &[(&COTP_NETWORK_EXPEDITED_DATA, 0x8), (&COTP_VP_OPT_SEL_CLASS1_USE, 0x4), (&COTP_USE_16_BIT_CHECKSUM, 0x2), (&COTP_TRANSPORT_EXPEDITED_DATA_TRANSFER, 0x1)])?; } _ => { cx.bytes(&COTP_PARAMETER_VALUE, b, p, l)?; } } o = p + l; } Ok(())
}

fn s7<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, pl, dl) = (b.u8(1)?, b.be16(6)? as usize, b.be16(8)? as usize); let ack = t == 2 || t == 3; let hl = if ack { 12 } else { 10 }; if b.u8(0)? != 0x32 { return Err(Short); } cx.layer(&S7COMM, b, hl + pl + dl);
    let ts = match S7COMM_HEADER_ROSCTR.lookup(t as u64) { Some(s) => s.to_string(), None => format!("Unknown: 0x{t:02x}") }; info!(cx, "ROSCTR:[{ts:<8}]"); cx.add(&S7COMM_HEADER, b, 0, hl, Value::None); let n = last(cx); append!(cx, n, ": ({})", if ts.starts_with("Unk") { format!("Unknown ROSCTR: 0x{t:02x}") } else { ts }); cx.open(); seq(cx, b, 0, &[(&S7COMM_HEADER_PROTID, 1), (&S7COMM_HEADER_ROSCTR, 1)])?; seq_le(cx, b, 2, &[(&S7COMM_HEADER_REDID, 2)])?; seq(cx, b, 4, &[(&S7COMM_HEADER_PDUREF, 2), (&S7COMM_HEADER_PARLG, 2), (&S7COMM_HEADER_DATLG, 2)])?;
    let mut err = 0; if ack { seq(cx, b, 10, &[(&S7COMM_HEADER_ERRCLS, 1), (&S7COMM_HEADER_ERRCOD, 1)])?; err = b.be16(10)?; if err != 0 { cx.gen(&S7COMM_PARAM_ERRCOD, Value::U(err as u64)); } } cx.close(); let (p, d) = (b.sub(hl, pl), b.at(hl + pl).sub(0, dl));
    if pl > 0 { match t { 7 => userdata(cx, p, d)?, 1 | 3 => s7param(cx, p, d, t == 1)?, _ => {} } } if err != 0 { info_add!(cx, " -> Errorcode:[0x{err:04x}]"); } Ok(())
}
fn s7param<'a>(cx: &mut Cx<'a>, p: Buf<'a>, d: Buf<'a>, job: bool) -> R {
    let f = p.u8(0)?; let fs = match S7COMM_PARAM_FUNC.lookup(f as u64) { Some(s) => s.to_string(), None => format!("Unknown function: 0x{f:02x}") }; info_add!(cx, " Function:[{fs}]"); let pn = cx.add(&S7COMM_PARAM, p, 0, p.len(), Value::None); append!(cx, pn, ": ({fs})"); cx.open(); seq(cx, p, 0, &[(&S7COMM_PARAM_FUNC, 1)])?;
    let mut file = None;
    match f {
        0xf0 => { seq(cx, p, 1, &[(&S7COMM_PARAM_SETUP_RESERVED1, 1), (&S7COMM_PARAM_MAXAMQ_CALLING, 2), (&S7COMM_PARAM_MAXAMQ_CALLED, 2), (&S7COMM_PARAM_PDU_LENGTH, 2)])?; cx.close(); return Ok(()); }
        4 | 5 => {
            let n = p.u8(1)? as usize; seq(cx, p, 1, &[(&S7COMM_PARAM_ITEMCOUNT, 1)])?; if job { let mut o = 2; for i in 0..n { let l = p.u8(o + 1)? as usize + 2; s7item(cx, p.sub(o, l), i + 1)?; o += l; if l % 2 == 1 && i + 1 < n { o += 1; } } } cx.close();
            if d.len() > 0 { cx.add(&S7COMM_DATA, d, 0, d.len(), Value::None); cx.open(); let mut o = 0; if !job && f == 4 && d.u8(1)? == 0x11 { seq(cx, d, 0, &[(&S7COMM_DATA_RETURNCODE, 1), (&S7COMM_DATA_TRANSPORTSIZE, 1)])?; let mut o = 2; for i in 0..n { let l = d.u8(o + 1)? as usize + 2; s7item(cx, d.sub(o, l), i + 1)?; o += l; } cx.close(); return Ok(()); } for i in 0..n { let rc = d.u8(o)?; if f == 5 && !job { cx.add(&S7COMM_DATA_ITEM, d, o, 1, Value::None); let x = last(cx); label!(cx, x, "Item [{}]: ({})", i + 1, name(&S7COMM_DATA_RETURNCODE, rc as u64)); cx.open(); seq(cx, d, o, &[(&S7COMM_DATA_RETURNCODE, 1)])?; cx.close(); o += 1; continue; }
                let (ts, len) = (d.u8(o + 1)?, d.be16(o + 2)? as usize); let bytes = if matches!(ts, 3..=5) { len.div_ceil(8) } else { len }; cx.add(&S7COMM_DATA_ITEM, d, o, 4 + bytes, Value::None); let x = last(cx); label!(cx, x, "Item [{}]: ({})", i + 1, name(&S7COMM_DATA_RETURNCODE, rc as u64)); cx.open(); seq(cx, d, o, &[(&S7COMM_DATA_RETURNCODE, 1), (&S7COMM_DATA_TRANSPORTSIZE, 1)])?; cx.add(&S7COMM_DATA_LENGTH, d, o + 2, 2, Value::U(if matches!(ts, 3..=5) && ts != 3 { len / 8 } else { len } as u64)); if bytes > 0 { seq(cx, d, o + 4, &[(&S7COMM_RESP_DATA, bytes)])?; } o += 4 + bytes; if bytes % 2 == 1 && i + 1 < n { seq(cx, d, o, &[(&S7COMM_DATA_FILLBYTE, 1)])?; o += 1; } cx.close(); } cx.close(); }
            return Ok(());
        }
        0x1a..=0x1f => { if p.len() > 1 { status(cx, p)?; if job && p.len() >= 8 { if f == 0x1c { seq(cx, p, 2, &[(&S7COMM_DATA_BLOCKCONTROL_ERRORCODE, 2)])?; } else { seq(cx, p, 2, &[(&S7COMM_DATA_BLOCKCONTROL_UNKNOWN1, 2)])?; } seq(cx, p, 4, &[(&S7COMM_DATA_BLOCKCONTROL_UPLOADID, 4)])?; if p.len() > 9 { let l = p.u8(8)? as usize; seq(cx, p, 8, &[(&S7COMM_PARAM_BLOCKCONTROL_FILENAME_LEN, 1)])?; let s = cx.str(&S7COMM_PARAM_BLOCKCONTROL_FILENAME, p, 9, l)?; file = Some(s); if let Some(n) = block(s.get(1..).unwrap_or("")) { let x = last(cx); append!(cx, x, " [{n}]"); } } } } }
        0x28 if job && p.len() < 10 => { if p.len() > 1 { seq(cx, p, 1, &[(&S7COMM_PARAM_PISTART_UNKNOWN1, p.len()-1)])?; } } 0x28 if job => { seq(cx, p, 1, &[(&S7COMM_PARAM_PISTART_UNKNOWN1, 7)])?; let l = p.be16(8)? as usize; let a = p.bytes(10, l)?; seq(cx, p, 8, &[(&S7COMM_PARAM_PISTART_PARAMETERBLOCK_LEN, 2)])?; cx.add(&S7COMM_PARAM_PISTART_PARAMETERBLOCK, p, 10, l, Value::None); let sl = p.u8(10 + l)? as usize; let s = cx.str(&S7COMM_PARAM_PISTART_SERVICENAME, p, 11 + l, sl)?;
            let arg = if matches!(s, "_INSE" | "_INS2" | "_DELE") { a.get(2..).unwrap_or(&[]).chunks_exact(8).filter_map(|c| block(std::str::from_utf8(c).ok()?)).collect::<Vec<_>>().join(", ") } else if s.starts_with("_N_") { let mut v = vec![]; let mut r = a; while let Some((&n, t)) = r.split_first() { let n = n as usize; if n > t.len() { break; } v.push(format!("\"{}\"", String::from_utf8_lossy(&t[..n]))); r = &t[(n + (n + 1) % 2).min(t.len())..]; } v.join(", ") } else if a.is_empty() { String::new() } else { format!("\"{}\"", String::from_utf8_lossy(a)) };
            if s.starts_with("_N_") || matches!(s, "_INSE" | "_INS2" | "_DELE" | "P_PROGRAM" | "_MODU" | "_GARB") { info_add!(cx, " -> {s}({arg})"); append!(cx, pn, " -> {s}({arg})"); } else { info_add!(cx, " -> [{s}]"); } }
        0x28 => if p.len() > 1 { status(cx, p)?; }, 0x29 if job => { seq(cx, p, 1, &[(&S7COMM_PARAM_PISTART_UNKNOWN1, 5)])?; let l = p.u8(6)? as usize; cx.str(&S7COMM_PARAM_PISTART_SERVICENAME, p, 7, l)?; }
        _ => if p.len() > 1 { seq(cx, p, 1, &[(&S7COMM_PARAM_DATA, p.len()-1)])?; },
    }
    cx.close(); if let Some(s) = file { match block(s.get(1..).unwrap_or("")) { Some(n) => info_add!(cx, " -> Block:[{n}]"), None => info_add!(cx, " File:[{s}]") } } if f == 0x1c && job { let e = p.be16(2)?; if e != 0 { info_add!(cx, " -> Errorcode:[0x{e:04x}]"); } }
    if d.len() > 0 { cx.add(&S7COMM_DATA, d, 0, d.len(), Value::None); cx.open(); seq(cx, d, 0, &[(&S7COMM_RESP_DATA, d.len())])?; cx.close(); } Ok(())
}
fn status<'a>(cx: &mut Cx<'a>, p: Buf<'a>) -> R { let v = p.u8(1)?; seq(cx, p, 1, &[(&S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS, 1)])?; let n = last(cx); if v & 1 != 0 { append!(cx, n, ", More data following"); } if v & 2 != 0 { append!(cx, n, ", Error"); } cx.open(); cx.flags(p, 1, 1, &[(&S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS_MORE, 0x1), (&S7COMM_PARAM_BLOCKCONTROL_FUNCTIONSTATUS_ERROR, 0x2)])?; cx.close(); Ok(()) }
/// "0A00001P" → "DB1".
fn block(s: &str) -> Option<String> { let t = match s.get(..2)? { "08" => "OB", "09" => "CMod", "0A" => "DB", "0B" => "SDB", "0C" => "FC", "0D" => "SFC", "0E" => "FB", "0F" => "SFB", _ => return None }; Some(format!("{t}{}", s.get(2..7)?.parse::<u32>().ok()?)) }
fn s7item<'a>(cx: &mut Cx<'a>, b: Buf<'a>, i: usize) -> R {
    let x = cx.add(&S7COMM_PARAM_ITEM, b, 0, b.len(), Value::None); label!(cx, x, "Item [{i}]"); cx.open(); seq(cx, b, 0, &[(&S7COMM_PARAM_ITEM_VARSPEC, 1), (&S7COMM_PARAM_ITEM_VARSPEC_LENGTH, 1), (&S7COMM_PARAM_ITEM_SYNTAXID, 1)])?;
    match b.u8(2)? {
        0x10 => { let (t, l, db, ar, a) = (b.u8(3)?, b.be16(4)?, b.be16(6)?, b.u8(8)?, b.be24(9)?); seq(cx, b, 3, &[(&S7COMM_PARAM_ITEM_TRANSP_SIZE, 1), (&S7COMM_PARAM_ITEM_LENGTH, 2), (&S7COMM_PARAM_ITEM_DB, 2), (&S7COMM_PARAM_ITEM_AREA, 1), (&S7COMM_PARAM_ITEM_ADDRESS, 3)])?; cx.open(); let (by, bi) = (a >> 3 & 0xffff, a & 7); if ar == 0x1c || ar == 0x1d { cx.flags(b, 9, 3, &[(&S7COMM_PARAM_ITEM_ADDRESS_NUMBER, 0xffff)])?; } else { cx.flags(b, 9, 3, &[(&S7COMM_PARAM_ITEM_ADDRESS_BYTE, 0x7fff8), (&S7COMM_PARAM_ITEM_ADDRESS_BIT, 0x7)])?; } cx.close();
            let ar = match ar { 3 => "SI200".into(), 5 => "SF200".into(), 6 => "AI200".into(), 7 => "AO".into(), 0x1c => { append!(cx, x, ": (C {})", a & 0xffff); cx.close(); return Ok(()); } 0x1d => { append!(cx, x, ": (T {})", a & 0xffff); cx.close(); return Ok(()); } 0x1e => "C200".into(), 0x1f => "T200".into(), 0x80 => "P".into(), 0x81 => "I".into(), 0x82 => "Q".into(), 0x83 => "M".into(), 0x84 => format!("DB {db}.DBX"), 0x85 => format!("DI {db}.DIX"), 0x86 => "L".into(), 0x87 => "V".into(), _ => format!("unknown area 0x{ar:02x}") }; append!(cx, x, ": ({ar} {by}.{bi} {} {l})", match S7COMM_PARAM_ITEM_TRANSP_SIZE.lookup(t as u64) { Some(s) => s.to_string(), None => format!("Unknown transport size: 0x{t:02x}") }); }
        0xb0 => { let n = b.u8(3)?; seq(cx, b, 3, &[(&S7COMM_PARAM_ITEM_DBREAD_NUMAREAS, 1)])?; append!(cx, x, ": ({n} Data-Areas of Syntax-Id DBREAD)"); for k in 0..n as usize { let o = 4 + 5 * k; let (l, db, a) = (b.u8(o)?, b.be16(o + 1)?, b.be16(o + 3)?); text!(cx, b, o, 5, "Subitem [{}]: (DB{db}.DBB {a} BYTE {l})", k + 1); cx.open(); seq(cx, b, o, &[(&S7COMM_PARAM_ITEM_DBREAD_LENGTH, 1), (&S7COMM_PARAM_ITEM_DBREAD_DB, 2), (&S7COMM_PARAM_ITEM_DBREAD_STARTADDRESS, 2)])?; cx.close(); } }
        s => match S7COMM_PARAM_ITEM_SYNTAXID.lookup(s as u64) { Some(s) => append!(cx, x, ": {s} address"), None => append!(cx, x, ": Unknown variable specification") },
    }
    cx.close(); Ok(())
}
fn userdata<'a>(cx: &mut Cx<'a>, p: Buf<'a>, d: Buf<'a>) -> R {
    if p.u8(0)? == 1 { let m = p.u8(6)?; let ms = match m { 0 => "STOP".to_string(), 1 => "Warm Restart".into(), 2 => "RUN".into(), 3 => "Hot Restart".into(), 4 => "HOLD".into(), 6 => "Cold Restart".into(), _ => format!("Unknown mode: 0x{m:02x}") }; info_add!(cx, " Function:[Mode transition indication] -> [{ms}]"); let x = cx.add(&S7COMM_PARAM, p, 0, p.len(), Value::None); append!(cx, x, ": ->(Mode transition indication) ->({ms})"); cx.open(); seq(cx, p, 0, &[(&S7COMM_PARAM_FUNC, 1), (&S7COMM_PARAM_ITEMCOUNT, 1)])?; text!(cx, p, 6, 1, "Current mode: {ms}"); cx.close(); return Ok(()); }
    let (tf, sf) = (p.u8(5)?, p.u8(6)?); let (t, g) = (name(&S7COMM_PARAM_USERDATA_TYPE, (tf >> 6 & 3) as u64), S7COMM_PARAM_USERDATA_FUNCGROUP.lookup((tf & 63) as u64)); let g2 = match g { Some(s) => s.to_string(), None => format!("Unknown function group: 0x{:02x}", tf & 63) };
    let s = subfn(tf & 63, sf); info_add!(cx, " Function:[{t}] -> [{g2}]"); match s { Some(s) => info_add!(cx, " -> [{s}]"), None => if g.is_some() { info_add!(cx, " -> [Unknown subfunc: 0x{sf:02x}]") } } let x = cx.add(&S7COMM_PARAM, p, 0, p.len(), Value::None); append!(cx, x, ": ({t}) ->({g2})"); cx.open(); seq(cx, p, 0, &[(&S7COMM_PARAM_FUNC, 1), (&S7COMM_PARAM_ITEMCOUNT, 1), (&S7COMM_PARAM_ITEM_VARSPEC, 1), (&S7COMM_PARAM_ITEM_VARSPEC_LENGTH, 1), (&S7COMM_PARAM_ITEM_SYNTAXID, 1)])?; cx.flags(p, 5, 1, &[(&S7COMM_PARAM_USERDATA_TYPE, 0xc0), (&S7COMM_PARAM_USERDATA_FUNCGROUP, 0x3f)])?; seq(cx, p, 6, &[(&S7COMM_PARAM_USERDATA_SUBFUNC, 1), (&S7COMM_PARAM_USERDATA_SEQ_NUM, 1)])?; let n = last(cx); let _ = n; if p.len() >= 12 { seq(cx, p, 8, &[(&S7COMM_PARAM_USERDATA_DATAUNITREF, 1), (&S7COMM_PARAM_USERDATA_LASTDATAUNIT, 1), (&S7COMM_PARAM_ERRCOD, 2)])?; } cx.close();
    if d.len() >= 4 { cx.add(&S7COMM_DATA, d, 0, d.len(), Value::None); cx.open(); seq(cx, d, 0, &[(&S7COMM_DATA_RETURNCODE, 1), (&S7COMM_DATA_TRANSPORTSIZE, 1), (&S7COMM_DATA_LENGTH, 2)])?; if d.len() > 4 { seq(cx, d, 4, &[(&S7COMM_DATA_USERDATA, d.len()-4)])?; } cx.close(); } Ok(())
}
fn subfn(g: u8, s: u8) -> Option<&'static str> { Some(match (g, s) { (1, 1) => "Block status", (1, 2) => "Variable status", (1, 0x13) => "Block status v2", (3, 1) => "List blocks", (3, 2) => "List blocks of type", (3, 3) => "Get block info", (4, 1) => "Read SZL", (4, 2) => "Message service", (4, 3) => "Transition to STOP", (4, 0x0b) => "Alarm was acknowledged by HMI/SCADA 1", (4, 0x0c) => "Alarm was acknowledged by HMI/SCADA 2", (4, 0x13) => "ALARM query", (5, 1) => "PLC password", (5, 2) => "Clear PLC password", (7, 1) => "Read clock", (7, 2 | 4) => "Set clock", (7, 3) => "Read clock (following)", (2, 1) => "Cyclic transfer", (2, 4) => "Unsubscribe", _ => return None }) }

fn iec104<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (l, c) = (b.u8(1)? as usize, b.le32(2)?); let ly = cx.layer(&IEC60870_104, b, 6.min(l + 2)); let dir = if cx.dport == Some(2404) { "<-" } else { "->" }; let (tx, rx) = (c >> 1 & 0x7fff, c >> 17);
    text!(cx, b, 0, 1, "START"); seq(cx, b, 1, &[(&IEC60870_104_APDULEN, 1)])?; let t = if c & 1 == 0 { 0 } else { c & 3 }; cx.add(&IEC60870_104_TYPE, b, 2, if t == 0 { 1 } else { 1 }, Value::U(t as u64));
    match t { 0 => { info!(cx, "{dir} I ({tx},{rx}) "); append!(cx, ly, ": {dir} I ({tx},{rx}) "); cx.flags_le(b, 2, 4, &[(&IEC60870_104_TX, 0xfffe), (&IEC60870_104_RX, 0xfffe0000)])?; if l > 4 { cx.call(asdu, b.sub(6, l - 4)); } } 1 => { info!(cx, "{dir} S ({rx}) "); append!(cx, ly, ": {dir} S ({rx}) "); cx.flags_le(b, 2, 4, &[(&IEC60870_104_RX, 0xfffe0000)])?; }
        _ => { let u = (c >> 2 & 63) as u64; let s = IEC60870_104_UTYPE.lookup(u).unwrap_or("<ERR>"); info!(cx, "{dir} U ({s}) "); append!(cx, ly, ": {dir} U ({s}) "); cx.add(&IEC60870_104_UTYPE, b, 2, 1, Value::U(u)); } }
    Ok(())
}
/// Information elements after the object address, by type identification.
enum E { Siq, Diq, Vti, Bsi, Nva, Sva, Flt, Bcr, Qds, T24, T56, Sco, Dco, Rco, Qos, Coi, Qoi, Qcc, Qrp, Qpm, T16, Tsc }
fn elems(t: u8) -> Option<(&'static [E], usize)> { use E::*; Some(match t { 1 => (&[Siq], 1), 2 => (&[Siq, T24], 4), 3 => (&[Diq], 1), 4 => (&[Diq, T24], 4), 5 => (&[Vti, Qds], 2), 6 => (&[Vti, Qds, T24], 5), 7 => (&[Bsi, Qds], 5), 8 => (&[Bsi, Qds, T24], 8), 9 => (&[Nva, Qds], 3), 10 => (&[Nva, Qds, T24], 6), 11 => (&[Sva, Qds], 3), 12 => (&[Sva, Qds, T24], 6), 13 => (&[Flt, Qds], 5), 14 => (&[Flt, Qds, T24], 8), 15 => (&[Bcr], 5), 16 => (&[Bcr, T24], 8), 21 => (&[Nva], 2), 30 => (&[Siq, T56], 8), 31 => (&[Diq, T56], 8), 32 => (&[Vti, Qds, T56], 9), 33 => (&[Bsi, Qds, T56], 12), 34 => (&[Nva, Qds, T56], 10), 35 => (&[Sva, Qds, T56], 10), 36 => (&[Flt, Qds, T56], 12), 37 => (&[Bcr, T56], 12), 45 => (&[Sco], 1), 46 => (&[Dco], 1), 47 => (&[Rco], 1), 48 => (&[Nva, Qos], 3), 49 => (&[Sva, Qos], 3), 50 => (&[Flt, Qos], 5), 51 => (&[Bsi], 4), 58 => (&[Sco, T56], 8), 59 => (&[Dco, T56], 8), 60 => (&[Rco, T56], 8), 61 => (&[Nva, Qos, T56], 10), 62 => (&[Sva, Qos, T56], 10), 63 => (&[Flt, Qos, T56], 12), 64 => (&[Bsi, T56], 11), 70 => (&[Coi], 1), 100 => (&[Qoi], 1), 101 => (&[Qcc], 1), 102 => (&[], 0), 103 => (&[T56], 7), 105 => (&[Qrp], 1), 106 => (&[T16], 2), 107 => (&[Tsc, T56], 9), 110 => (&[Nva, Qpm], 3), 111 => (&[Sva, Qpm], 3), 112 => (&[Flt, Qpm], 5), _ => return None }) }
fn asdu<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, n, c, ca) = (b.u8(0)?, b.u8(1)?, b.u8(2)?, b.le16(4)?); let ly = cx.layer(&IEC60870_ASDU, b, b.len()); let (sq, cnt) = (n & 128 != 0, (n & 127) as usize); let cs = match IEC60870_ASDU_CAUSETX.lookup((c & 63) as u64) { Some(s) => s.to_string(), None => format!(" <CauseTx={}>", c & 63) }; let cs = cs + if c & 64 != 0 { "_NEGA" } else { "" } + if c & 128 != 0 { "_TEST" } else { "" };
    let tn = match ti(t as u64) { Some(s) => s.to_string(), None => format!("<TypeId={t}>") }; let sec = (81..=95).contains(&t); let base = if sec { 0 } else { b.le(6, 3)? }; let ios = match (cnt, sq) { (1, _) if sec && t != 84 && b.u8(6)? & 128 != 0 => "IOA=0 EOA".into(), (1, _) => format!("IOA={base}"), (_, true) => format!("IOA[{cnt}]={base}-{}", base + cnt as u64 - (cnt > 0) as u64), _ => format!("IOA[{cnt}]={base},...") };
    let s = format!("ASDU={ca} {tn} {cs:<7} {ios}"); info_add!(cx, "{s}"); append!(cx, ly, ": {s} '{}'", TI.iter().find(|x| x.0 == t as u64).map_or("Unknown", |x| x.2)); seq(cx, b, 0, &[(&IEC60870_ASDU_TYPEID, 1)])?; cx.flags(b, 1, 1, &[(&IEC60870_ASDU_SQ, 0x80), (&IEC60870_ASDU_NUMIX, 0x7f)])?; cx.flags(b, 2, 1, &[(&IEC60870_ASDU_CAUSETX, 0x3f), (&IEC60870_ASDU_NEGA, 0x40), (&IEC60870_ASDU_TEST, 0x80)])?; seq(cx, b, 3, &[(&IEC60870_ASDU_OA, 1)])?; cx.le(&IEC60870_ASDU_ADDR, b, 4, 2)?;
    if sec { return Ok(()); } let el = elems(t).filter(|e| b.len() >= 6 + if sq { 3 + e.1 * cnt } else { (3 + e.1) * cnt }); let Some((el, sz)) = el else { cx.le(&IEC60870_ASDU_IOA, b, 6, 3)?; if b.len() > 9 { seq(cx, b, 9, &[(&IEC60870_ASDU_RAWDATA, b.len()-9)])?; } return Ok(()); };
    let mut o = 6; for i in 0..cnt { let ioa = if sq { base + i as u64 } else { b.le(o, 3)? }; if i == 0 || !sq { text!(cx, b, o, 3 + sz, "IOA: {ioa}"); cx.open(); cx.le(&IEC60870_ASDU_IOA, b, o, 3)?; o += 3; } else { text!(cx, b, o, sz, "IOA: {ioa}"); cx.open(); cx.gen(&IEC60870_ASDU_IOA, Value::U(ioa)); } for e in el { o = elem(cx, b, o, e)?; } cx.close(); } Ok(())
}
fn elem<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, e: &E) -> R<usize> {
    Ok(match e {
        E::Siq => { seq(cx, b, o, &[(&IEC60870_ASDU_SIQ, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_SIQ_SPI, 0x1), (&IEC60870_ASDU_SIQ_BL, 0x10), (&IEC60870_ASDU_SIQ_SB, 0x20), (&IEC60870_ASDU_SIQ_NT, 0x40), (&IEC60870_ASDU_SIQ_IV, 0x80)])?; cx.close(); o + 1 } E::Diq => { seq(cx, b, o, &[(&IEC60870_ASDU_DIQ, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_DIQ_DPI, 0x3), (&IEC60870_ASDU_DIQ_BL, 0x10), (&IEC60870_ASDU_DIQ_SB, 0x20), (&IEC60870_ASDU_DIQ_NT, 0x40), (&IEC60870_ASDU_DIQ_IV, 0x80)])?; cx.close(); o + 1 }
        E::Vti => { let v = ((b.u8(o)? << 1) as i8 >> 1) as i64; seq(cx, b, o, &[(&IEC60870_ASDU_VTI, 1)])?; cx.open(); cx.add(&IEC60870_ASDU_VTI_V, b, o, 1, Value::I(v)); cx.flags(b, o, 1, &[(&IEC60870_ASDU_VTI_T, 0x80)])?; cx.close(); o + 1 } E::Bsi => { seq(cx, b, o, &[(&IEC60870_ASDU_BITSTRING, 4)])?; o + 4 }
        E::Nva => { let v = b.le16(o)? as i16; cx.add(&IEC60870_ASDU_NORMVAL, b, o, 2, Value::F(f32v(v as f32 / 32768.0))); let n = last(cx); append!(cx, n, " ({v})"); o + 2 } E::Sva => { cx.le_i(&IEC60870_ASDU_SCALVAL, b, o, 2)?; o + 2 } E::Flt => { let v = f32::from_le_bytes(b.arr(o)?); cx.add(&IEC60870_ASDU_FLOAT, b, o, 4, Value::F(f32v(v))); o + 4 }
        E::Bcr => { cx.le_i(&IEC60870_ASDU_BCR, b, o, 4)?; cx.open(); cx.le_i(&IEC60870_ASDU_BCR_COUNT, b, o, 4)?; cx.flags(b, o + 4, 1, &[(&IEC60870_ASDU_BCR_SQ, 0x1f), (&IEC60870_ASDU_BCR_CY, 0x20), (&IEC60870_ASDU_BCR_CA, 0x40), (&IEC60870_ASDU_BCR_IV, 0x80)])?; cx.close(); o + 5 } E::Qds => { seq(cx, b, o, &[(&IEC60870_ASDU_QDS, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_QDS_OV, 0x1), (&IEC60870_ASDU_QDS_BL, 0x10), (&IEC60870_ASDU_QDS_SB, 0x20), (&IEC60870_ASDU_QDS_NT, 0x40), (&IEC60870_ASDU_QDS_IV, 0x80)])?; cx.close(); o + 1 }
        E::T24 => { let (ms, m) = (b.le16(o)? as i64, (b.u8(o + 2)? & 63) as i64); cx.add(&IEC60870_ASDU_CP24TIME, b, o, 3, Value::D((ms + m * 60_000) * 1_000_000)); cx.open(); cx.le(&IEC60870_ASDU_CP24TIME_MS, b, o, 2)?; cx.flags(b, o + 2, 1, &[(&IEC60870_ASDU_CP24TIME_MIN, 0x3f), (&IEC60870_ASDU_CP24TIME_IV, 0x80)])?; cx.close(); o + 3 }
        E::T56 => { let (ms, mi, h, d, mo, y) = (b.le16(o)? as i64, b.u8(o + 2)? & 63, b.u8(o + 3)? & 31, b.u8(o + 4)? & 31, b.u8(o + 5)? & 15, b.u8(o + 6)? & 127); let t = from_civil(if y >= 70 { 1900 } else { 2000 } + y as i64, (mo as u32).clamp(1, 12), (d as u32).max(1), h as u32, mi as u32, 0) + ms * 1_000_000; cx.add(&IEC60870_ASDU_CP56TIME, b, o, 7, Value::T(t)); cx.open(); cx.le(&IEC60870_ASDU_CP56TIME_MS, b, o, 2)?; cx.flags(b, o + 2, 1, &[(&IEC60870_ASDU_CP56TIME_MIN, 0x3f), (&IEC60870_ASDU_CP56TIME_GEN, 0x40), (&IEC60870_ASDU_CP56TIME_IV, 0x80)])?; cx.flags(b, o + 3, 1, &[(&IEC60870_ASDU_CP56TIME_HOUR, 0x1f), (&IEC60870_ASDU_CP56TIME_SU, 0x80)])?; cx.flags(b, o + 4, 1, &[(&IEC60870_ASDU_CP56TIME_DAY, 0x1f), (&IEC60870_ASDU_CP56TIME_DOW, 0xe0)])?; cx.flags(b, o + 5, 1, &[(&IEC60870_ASDU_CP56TIME_MONTH, 0xf)])?; cx.flags(b, o + 6, 1, &[(&IEC60870_ASDU_CP56TIME_YEAR, 0x7f)])?; cx.close(); o + 7 }
        E::Sco => { seq(cx, b, o, &[(&IEC60870_ASDU_SCO, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_SCO_ON, 0x1), (&IEC60870_ASDU_SCO_QU, 0x7c), (&IEC60870_ASDU_SCO_SE, 0x80)])?; cx.close(); o + 1 } E::Dco => { seq(cx, b, o, &[(&IEC60870_ASDU_DCO, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_DCO_ON, 0x3), (&IEC60870_ASDU_DCO_QU, 0x7c), (&IEC60870_ASDU_DCO_SE, 0x80)])?; cx.close(); o + 1 } E::Rco => { seq(cx, b, o, &[(&IEC60870_ASDU_RCO, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_RCO_UP, 0x3), (&IEC60870_ASDU_RCO_QU, 0x7c), (&IEC60870_ASDU_RCO_SE, 0x80)])?; cx.close(); o + 1 }
        E::Qos => { seq(cx, b, o, &[(&IEC60870_ASDU_QOS, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_QOS_QL, 0x7f), (&IEC60870_ASDU_QOS_SE, 0x80)])?; cx.close(); o + 1 } E::Coi => { seq(cx, b, o, &[(&IEC60870_ASDU_COI, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_COI_R, 0x7f), (&IEC60870_ASDU_COI_I, 0x80)])?; cx.close(); o + 1 } E::Qoi => { seq(cx, b, o, &[(&IEC60870_ASDU_QOI, 1)])?; o + 1 } E::Qcc => { seq(cx, b, o, &[(&IEC60870_ASDU_QCC, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_QCC_RQT, 0x3f), (&IEC60870_ASDU_QCC_FRZ, 0xc0)])?; cx.close(); o + 1 } E::Qrp => { seq(cx, b, o, &[(&IEC60870_ASDU_QRP, 1)])?; o + 1 }
        E::Qpm => { seq(cx, b, o, &[(&IEC60870_ASDU_QPM, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&IEC60870_ASDU_QPM_KPA, 0x3f), (&IEC60870_ASDU_QPM_LPC, 0x40), (&IEC60870_ASDU_QPM_POP, 0x80)])?; cx.close(); o + 1 } E::T16 => { seq(cx, b, o, &[(&IEC60870_ASDU_RAWDATA, 2)])?; o + 2 } E::Tsc => { seq_le(cx, b, o, &[(&IEC60870_ASDU_TSC, 2)])?; o + 2 }
    })
}

fn ua_ok(d: &[u8]) -> bool { d.len() >= 8 && matches!(&d[..3], b"HEL" | b"ACK" | b"RHE" | b"OPN" | b"MSG" | b"CLO" | b"ERR") && matches!(d[3], b'F' | b'C' | b'A') && (8..1 << 24).contains(&u32::from_le_bytes([d[4], d[5], d[6], d[7]])) }
/// OPC UA string or byte string; returns the offset after it.
fn ustr<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let n = b.le32(o)? as i32; if n <= 0 { if f.ty == Ty::Bytes { cx.add(f, b, o, 4, Value::Y(&[])); } else { cx.add(f, b, o, 4, Value::S(if n < 0 { "[OpcUa Null String]" } else { "[OpcUa Empty String]" })); } return Ok(o + 4); } let n = n as usize; if f.ty == Ty::Bytes { cx.bytes(f, b, o + 4, n)?; } else { cx.str(f, b, o + 4, n)?; } Ok(o + 4 + n) }
fn opcua<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t: [u8; 3] = b.arr(0)?; let l = b.le32(4)? as usize; cx.layer(&OPCUA, b, l); let s = match &t { b"HEL" => "Hello message", b"ACK" => "Acknowledge message", b"RHE" => "Reverse Hello message", b"ERR" => "Error message", b"OPN" => "OpenSecureChannel message", b"CLO" => "CloseSecureChannel message", _ => "UA Secure Conversation Message" }; info!(cx, "{s}"); cx.str(&OPCUA_TRANSPORT_TYPE, b, 0, 3)?; cx.str(&OPCUA_TRANSPORT_CHUNK, b, 3, 1)?; seq_le(cx, b, 4, &[(&OPCUA_TRANSPORT_SIZE, 4)])?; let b = b.sub(0, l);
    match &t {
        b"HEL" => { seq_le(cx, b, 8, &[(&OPCUA_TRANSPORT_VER, 4), (&OPCUA_TRANSPORT_RBS, 4), (&OPCUA_TRANSPORT_SBS, 4), (&OPCUA_TRANSPORT_MMS, 4), (&OPCUA_TRANSPORT_MCC, 4)])?; ustr(cx, &OPCUA_TRANSPORT_ENDPOINT, b, 28)?; return Ok(()); } b"ACK" => { seq_le(cx, b, 8, &[(&OPCUA_TRANSPORT_VER, 4), (&OPCUA_TRANSPORT_RBS, 4), (&OPCUA_TRANSPORT_SBS, 4), (&OPCUA_TRANSPORT_MMS, 4), (&OPCUA_TRANSPORT_MCC, 4)])?; return Ok(()); }
        b"ERR" => { seq_le(cx, b, 8, &[(&OPCUA_TRANSPORT_ERROR, 4)])?; ustr(cx, &OPCUA_TRANSPORT_REASON, b, 12)?; return Ok(()); } b"RHE" => { let o = ustr(cx, &OPCUA_TRANSPORT_SURI, b, 8)?; ustr(cx, &OPCUA_TRANSPORT_ENDPOINT, b, o)?; return Ok(()); } _ => {}
    }
    seq_le(cx, b, 8, &[(&OPCUA_TRANSPORT_SCID, 4)])?; let mut o = 12; if &t == b"OPN" { let n = b.le32(12)? as i32; let none = n <= 0 || b.bytes(16, n as usize)?.ends_with(b"#None"); o = ustr(cx, &OPCUA_SECURITY_SPU, b, o)?; o = ustr(cx, &OPCUA_SECURITY_SCERT, b, o)?; o = ustr(cx, &OPCUA_SECURITY_RCTHUMB, b, o)?; if !none { return Ok(()); } } else { o = seq_le(cx, b, o, &[(&OPCUA_SECURITY_TOKENID, 4)])?; }
    if b.u8(3)? == b'A' { seq_le(cx, b, o, &[(&OPCUA_SEQUENCE_SEQ, 4), (&OPCUA_SEQUENCE_RQID, 4)])?; return Ok(()); }
    // The security mode is agreed in the OPN exchange; without it, only a known service id marks plain text.
    let (m, id) = (b.u8(o + 8)?, b.le16(o + 10)? as u64); if m != 1 || b.u8(o + 9)? != 0 || OPCUA_SERVICENODEID_NUMERIC.lookup(id).is_none() { return Ok(()); }
    seq_le(cx, b, o, &[(&OPCUA_SEQUENCE_SEQ, 4), (&OPCUA_SEQUENCE_RQID, 4)])?; o += 8; let sn = name(&OPCUA_SERVICENODEID_NUMERIC, id); if &t == b"MSG" { info!(cx, "{s}: {sn}"); } text!(cx, b, o, b.len() - o, "Message: Encodeable Object"); cx.open(); text!(cx, b, o, 4, "TypeId: ExpandedNodeId"); cx.open(); seq(cx, b, o, &[(&OPCUA_SERVICENODEID_ENCODINGMASK, 1), (&OPCUA_SERVICENODEID_NSID, 1)])?; cx.le(&OPCUA_SERVICENODEID_NUMERIC, b, o + 2, 2)?; cx.close(); o += 4; if b.u8(3)? != b'F' { cx.close(); return Ok(()); }
    text!(cx, b, o, b.len() - o, "{sn}"); cx.open(); let rq = sn.ends_with("Request"); text!(cx, b, o, 1, "{0}: {0}", if rq { "RequestHeader" } else { "ResponseHeader" }); cx.open(); if rq { text!(cx, b, o, 1, "AuthenticationToken: NodeId"); cx.open(); o = nodeid(cx, b, o)?; cx.close(); }
    let ft = b.le64(o)? as i64; let v = if ft <= 0 { Value::T(0) } else { Value::T(ft.saturating_sub(116_444_736_000_000_000).saturating_mul(100)) }; cx.add(&OPCUA_TIMESTAMP, b, o, 8, v); seq_le(cx, b, o + 8, &[(&OPCUA_REQUESTHANDLE, 4)])?; o += 12;
    if rq { seq_le(cx, b, o, &[(&OPCUA_RETURNDIAG, 4)])?; cx.open(); cx.flags_le(b, o, 4, &[(&OPCUA_RETURNDIAG_SERVICELEVEL_SYMBOLICID, 0x1), (&OPCUA_RETURNDIAG_SERVICELEVEL_LOCALIZEDTEXT, 0x2), (&OPCUA_RETURNDIAG_SERVICELEVEL_ADDITIONALINFO, 0x4), (&OPCUA_RETURNDIAG_SERVICELEVEL_INNERSTATUSCODE, 0x8), (&OPCUA_RETURNDIAG_SERVICELEVEL_INNERDIAGNOSTICS, 0x10), (&OPCUA_RETURNDIAG_OPERATIONLEVEL_SYMBOLICID, 0x20), (&OPCUA_RETURNDIAG_OPERATIONLEVEL_LOCALIZEDTEXT, 0x40), (&OPCUA_RETURNDIAG_OPERATIONLEVEL_ADDITIONALINFO, 0x80), (&OPCUA_RETURNDIAG_OPERATIONLEVEL_INNERSTATUSCODE, 0x100), (&OPCUA_RETURNDIAG_OPERATIONLEVEL_INNERDIAGNOSTICS, 0x200)])?; cx.close(); o = ustr(cx, &OPCUA_AUDITENTRYID, b, o + 4)?; seq_le(cx, b, o, &[(&OPCUA_TIMEOUTHINT, 4)])?; o += 4; }
    else { seq_le(cx, b, o, &[(&OPCUA_SERVICERESULT, 4)])?; o = diag(cx, b, o + 4, 0)?; let n = b.le32(o)? as i32; cx.add(&OPCUA_VARIANT_ARRAYSIZE, b, o, 4, Value::I(n as i64)); o += 4; for _ in 0..n.max(0) { o = ustr(cx, &OPCUA_STRINGTABLE, b, o)?; } }
    text!(cx, b, o, 1, "AdditionalHeader: ExtensionObject"); cx.open(); o = nodeid(cx, b, o)?; seq(cx, b, o, &[(&OPCUA_EXTOBJ_MASK, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&OPCUA_EXTOBJ_HAS_BINARY_BODY, 0x1), (&OPCUA_EXTOBJ_HAS_XML_BODY, 0x2)])?; cx.close(); cx.close(); cx.close(); cx.close(); cx.close(); Ok(())
}
fn nodeid<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<usize> { let m = b.u8(o)?; cx.flags(b, o, 1, &[(&OPCUA_NODEID_ENCODINGMASK, 0xf)])?; let p = o + 1; Ok(match m & 15 { 0 => { cx.le(&OPCUA_NODEID_NUMERIC, b, p, 1)?; p + 1 } 1 => { cx.le(&OPCUA_NODEID_NSINDEX, b, p, 1)?; cx.le(&OPCUA_NODEID_NUMERIC, b, p + 1, 2)?; p + 3 } 2 => { seq_le(cx, b, p, &[(&OPCUA_NODEID_NSINDEX, 2), (&OPCUA_NODEID_NUMERIC, 4)])?; p + 6 } 3 => { seq_le(cx, b, p, &[(&OPCUA_NODEID_NSINDEX, 2)])?; ustr(cx, &OPCUA_NODEID_STRING, b, p + 2)? } 4 => { seq_le(cx, b, p, &[(&OPCUA_NODEID_NSINDEX, 2)])?; b.bytes(p + 2, 16)?; p + 18 } 5 => { seq_le(cx, b, p, &[(&OPCUA_NODEID_NSINDEX, 2)])?; ustr(cx, &OPCUA_NODEID_BYTESTRING, b, p + 2)? } _ => return Err(Short) }) }
fn diag<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize) -> R<usize> {
    if d > 20 { return Err(Short); } let m = b.u8(o)?; text!(cx, b, o, 1, "{}: DiagnosticInfo", if d == 0 { "ServiceDiagnostics" } else { "Inner DiagnosticInfo" }); cx.open(); seq(cx, b, o, &[(&OPCUA_DIAG_MASK, 1)])?; cx.open(); cx.flags(b, o, 1, &[(&OPCUA_DIAG_HAS_SYMBOLIC_ID, 0x1), (&OPCUA_DIAG_HAS_NAMESPACE, 0x2), (&OPCUA_DIAG_HAS_LOCALIZEDTEXT, 0x4), (&OPCUA_DIAG_HAS_LOCALE, 0x8), (&OPCUA_DIAG_HAS_ADDITIONAL_INFO, 0x10), (&OPCUA_DIAG_HAS_INNER_STATUSCODE, 0x20), (&OPCUA_DIAG_HAS_INNER_DIAGNOSTIC_CODE, 0x40)])?; cx.close(); let mut o = o + 1;
    for (k, f) in [(1u8, &OPCUA_DIAG_SYMBOLICID), (2, &OPCUA_DIAG_NAMESPACE), (8, &OPCUA_DIAG_LOCALE), (4, &OPCUA_DIAG_LOCALIZEDTEXT)] { if m & k != 0 { cx.le_i(f, b, o, 4)?; o += 4; } } if m & 16 != 0 { o = ustr(cx, &OPCUA_DIAG_ADDITIONALINFO, b, o)?; } if m & 32 != 0 { seq_le(cx, b, o, &[(&OPCUA_DIAG_INNERSTATUSCODE, 4)])?; o += 4; } if m & 64 != 0 { o = diag(cx, b, o, d + 1)?; } cx.close(); Ok(o)
}
