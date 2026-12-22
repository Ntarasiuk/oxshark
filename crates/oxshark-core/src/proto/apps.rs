//! Assorted application protocols: printing (LPD, IPP), BSD r-commands, Gearman, HL7, FIX, DICOM, ADB, RTMP and X11.
use super::common::*;
use super::msg::many;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    X_SEQ = uint("x11.reply-sequencenumber", "reply-sequencenumber");
    AD = proto("adb", "Android Debug Bridge", "ADB");
    AD_ARGUMENT_0 = hex("adb.argument.0", "Argument 0", 8);
    AD_ARGUMENT_1 = hex("adb.argument.1", "Argument 1", 8);
    AD_AUTH_TYPE = hex("adb.auth_type", "Type", 8);
    AD_COMMAND = hex("adb.command", "Command", 8).vals(&[(0x434e5953,"Synchronize"),(0x4e584e43,"Connect"),(0x48545541,"Authenticate"),(0x4e45504f,"Open"),(0x59414b4f,"Okay"),(0x45534c43,"Close"),(0x45545257,"Write"),(0x534c5453,"StartTLS")]);
    AD_CONNECTION_INFO = string("adb.connection_info", "Info");
    AD_DATA = none("adb.data", "Data");
    AD_DATA_CRC32 = hex("adb.data_crc32", "Data CRC32", 8);
    AD_DATA_LENGTH = uint("adb.data_length", "Data Length");
    AD_EXPERT_CRC_ERROR = none("adb.expert.crc_error", "CRC32 Error");
    AD_LOCAL_ID = uint("adb.local_id", "Local ID");
    AD_MAGIC = hex("adb.magic", "Magic", 8);
    AD_MAX_DATA = uint("adb.max_data", "Max Data");
    AD_ONLINE = boolean("adb.online", "Online");
    AD_REMOTE_ID = uint("adb.remote_id", "Remote ID");
    AD_SEQUENCE = uint("adb.sequence", "Sequence");
    AD_SERVICE = string("adb.service", "Service");
    AD_VERSION = hex("adb.version", "Version", 8);
    AD_ZERO = hex("adb.zero", "Zero", 8);
    AM_AMF0_TYPE = hex("amf.amf0_type", "AMF0 type", 2).vals(&[(0,"Number"),(1,"Boolean"),(2,"String"),(3,"Object"),(4,"Movie clip"),(5,"Null"),(6,"Undefined"),(7,"Reference"),(8,"ECMA array"),(9,"End of object"),(10,"Strict array"),(11,"Date"),(12,"Long string"),(13,"Unsupported"),(14,"Record set"),(15,"XML document"),(16,"Typed object"),(17,"Switch to AMF3")]);
    AM_ARRAYLENGTH = uint("amf.arraylength", "Array length");
    AM_BOOLEAN = boolean("amf.boolean", "Boolean");
    AM_CLASSNAME = string("amf.classname", "Class name");
    AM_CLASSNAMELENGTH = uint("amf.classnamelength", "Class name length");
    AM_DATE = time("amf.date", "Date");
    AM_ECMAARRAY = none("amf.ecmaarray", "ECMA array");
    AM_END_OF_OBJECT_MARKER = none("amf.end_of_object_marker", "End Of Object Marker");
    AM_LONGSTRING = string("amf.longstring", "Long string");
    AM_NUMBER = float("amf.number", "Number");
    AM_OBJECT = none("amf.object", "Object");
    AM_OBJECT_REFERENCE = uint("amf.object_reference", "Object reference");
    AM_STRICTARRAY = none("amf.strictarray", "Strict array");
    AM_STRING = string("amf.string", "String");
    AM_STRINGLENGTH = uint("amf.stringlength", "String length");
    AM_XML_DOC = string("amf.xml_doc", "XML document");
    DC = proto("dicom", "DICOM", "DICOM");
    DC_ACTX = string("dicom.actx", "Application Context");
    DC_ASSOC_ABORT_REASON = uint("dicom.assoc.abort.reason", "Reason");
    DC_ASSOC_ABORT_SOURCE = uint("dicom.assoc.abort.source", "Source").vals(&[(0,"User"),(2,"Provider")]);
    DC_ASSOC_AE_CALLED = string("dicom.assoc.ae.called", "Called  AE Title");
    DC_ASSOC_AE_CALLING = string("dicom.assoc.ae.calling", "Calling AE Title");
    DC_ASSOC_ITEM_LEN = uint("dicom.assoc.item.len", "Item Length");
    DC_ASSOC_ITEM_TYPE = hex("dicom.assoc.item.type", "Item Type", 2).vals(&[(0x10,"Application Context"),(0x20,"Presentation Context"),(0x21,"Presentation Context Reply"),(0x30,"Abstract Syntax"),(0x40,"Transfer Syntax"),(0x50,"User Info"),(0x51,"Max Length"),(0x52,"Implementation Class UID"),(0x53,"Asynchronous Operations Window Negotiation"),(0x54,"SCP/SCU Role Selection"),(0x55,"Implementation Version"),(0x56,"SOP Class Extended Negotiation"),(0x58,"User Identity")]);
    DC_ASSOC_REJECT_REASON = uint("dicom.assoc.reject.reason", "Reason");
    DC_ASSOC_REJECT_RESULT = uint("dicom.assoc.reject.result", "Result").vals(&[(1,"Reject Permanent"),(2,"Reject Transient")]);
    DC_ASSOC_REJECT_SOURCE = uint("dicom.assoc.reject.source", "Source").vals(&[(1,"User"),(2,"Provider (ACSE)"),(3,"Provider (Presentation)")]);
    DC_ASSOC_VERSION = uint("dicom.assoc.version", "Protocol Version");
    DC_DATA_TAG = bytes("dicom.data.tag", "Tag");
    DC_MAX_PDU_LEN = uint("dicom.max_pdu_len", "Max PDU Length");
    DC_PCTX_ABSS_SYNTAX = string("dicom.pctx.abss.syntax", "Abstract Syntax");
    DC_PCTX_ID = hex("dicom.pctx.id", "Presentation Context ID", 2);
    DC_PCTX_RESULT = hex("dicom.pctx.result", "Presentation Context Result", 2).vals(&[(0,"Accept"),(1,"User Reject"),(2,"No Reason"),(3,"Abstract Syntax Unsupported"),(4,"Transfer Syntax Unsupported")]);
    DC_PCTX_XFER_SYNTAX = string("dicom.pctx.xfer.syntax", "Transfer Syntax");
    DC_PDU_LEN = uint("dicom.pdu.len", "PDU Length");
    DC_PDU_TYPE = hex("dicom.pdu.type", "PDU Type", 2).vals(&[(1,"ASSOC Request"),(2,"ASSOC Accept"),(3,"ASSOC Reject"),(4,"Data"),(5,"RELEASE Request"),(6,"RELEASE Response"),(7,"ABORT")]);
    DC_PDV_CTX = uint("dicom.pdv.ctx", "PDV Context");
    DC_PDV_FLAGS = hex("dicom.pdv.flags", "PDV Flags", 2);
    DC_PDV_LEN = uint("dicom.pdv.len", "PDV Length");
    DC_USERINFO_ASYNCNEG_MAXNUMOPSINV = uint("dicom.userinfo.asyncneg.maxnumopsinv", "Maximum-number-operations-invoked");
    DC_USERINFO_ASYNCNEG_MAXNUMOPSPER = uint("dicom.userinfo.asyncneg.maxnumopsper", "Maximum-number-operations-performed");
    DC_USERINFO_ROLESEL_SCPROLE = hex("dicom.userinfo.rolesel.scprole", "SCP-role", 2);
    DC_USERINFO_ROLESEL_SCUROLE = hex("dicom.userinfo.rolesel.scurole", "SCU-role", 2);
    DC_USERINFO_ROLESEL_SOPCLASSUID = string("dicom.userinfo.rolesel.sopclassuid", "SOP Class UID");
    DC_USERINFO_ROLESEL_SOPCLASSUID_LEN = uint("dicom.userinfo.rolesel.sopclassuid.len", "SOP Class UID Length");
    DC_USERINFO_UID = string("dicom.userinfo.uid", "Implementation Class UID");
    DC_USERINFO_VERSION = string("dicom.userinfo.version", "Implementation Version");
    FX = proto("fix", "Financial Information eXchange Protocol", "FIX");
    FX_ACCOUNT = string("fix.Account", "Account (1)");
    FX_ACCOUNTTYPE = string("fix.AccountType", "AccountType (581)");
    FX_ACCTIDSOURCE = string("fix.AcctIDSource", "AcctIDSource (660)");
    FX_ADVID = string("fix.AdvId", "AdvId (2)");
    FX_ALLOCACCOUNT = string("fix.AllocAccount", "AllocAccount (79)");
    FX_ALLOCID = string("fix.AllocID", "AllocID (70)");
    FX_ALLOCQTY = string("fix.AllocQty", "AllocQty (80)");
    FX_ALLOCTRANSTYPE = string("fix.AllocTransType", "AllocTransType (71)");
    FX_APPLVERID = string("fix.ApplVerID", "ApplVerID (1128)");
    FX_AVGPX = string("fix.AvgPx", "AvgPx (6)");
    FX_BEGINSEQNO = string("fix.BeginSeqNo", "BeginSeqNo (7)");
    FX_BEGINSTRING = string("fix.BeginString", "BeginString (8)");
    FX_BIDPX = string("fix.BidPx", "BidPx (132)");
    FX_BIDSIZE = string("fix.BidSize", "BidSize (134)");
    FX_BODYLENGTH = string("fix.BodyLength", "BodyLength (9)");
    FX_BUSINESSREJECTREASON = string("fix.BusinessRejectReason", "BusinessRejectReason (380)");
    FX_BUSINESSREJECTREFID = string("fix.BusinessRejectRefID", "BusinessRejectRefID (379)");
    FX_CFICODE = string("fix.CFICode", "CFICode (461)");
    FX_CHECKSUM = string("fix.CheckSum", "CheckSum (10)");
    FX_CLORDID = string("fix.ClOrdID", "ClOrdID (11)");
    FX_COMMTYPE = string("fix.CommType", "CommType (13)");
    FX_COMMISSION = string("fix.Commission", "Commission (12)");
    FX_CONTRABROKER = string("fix.ContraBroker", "ContraBroker (375)");
    FX_CONTRACTMULTIPLIER = string("fix.ContractMultiplier", "ContractMultiplier (231)");
    FX_COUNTRY = string("fix.Country", "Country (421)");
    FX_CUMQTY = string("fix.CumQty", "CumQty (14)");
    FX_CURRENCY = string("fix.Currency", "Currency (15)");
    FX_CXLREJREASON = string("fix.CxlRejReason", "CxlRejReason (102)");
    FX_CXLREJRESPONSETO = string("fix.CxlRejResponseTo", "CxlRejResponseTo (434)");
    FX_DEFAULTAPPLVERID = string("fix.DefaultApplVerID", "DefaultApplVerID (1137)");
    FX_DELIVERTOCOMPID = string("fix.DeliverToCompID", "DeliverToCompID (128)");
    FX_DELIVERTOSUBID = string("fix.DeliverToSubID", "DeliverToSubID (129)");
    FX_ENCODEDTEXT = string("fix.EncodedText", "EncodedText (355)");
    FX_ENCODEDTEXTLEN = string("fix.EncodedTextLen", "EncodedTextLen (354)");
    FX_ENCRYPTMETHOD = string("fix.EncryptMethod", "EncryptMethod (98)");
    FX_ENDSEQNO = string("fix.EndSeqNo", "EndSeqNo (16)");
    FX_EXDESTINATION = string("fix.ExDestination", "ExDestination (100)");
    FX_EXECBROKER = string("fix.ExecBroker", "ExecBroker (76)");
    FX_EXECID = string("fix.ExecID", "ExecID (17)");
    FX_EXECINST = string("fix.ExecInst", "ExecInst (18)");
    FX_EXECREFID = string("fix.ExecRefID", "ExecRefID (19)");
    FX_EXECRESTATEMENTREASON = string("fix.ExecRestatementReason", "ExecRestatementReason (378)");
    FX_EXECTRANSTYPE = string("fix.ExecTransType", "ExecTransType (20)");
    FX_EXECTYPE = string("fix.ExecType", "ExecType (150)");
    FX_EXPIRETIME = string("fix.ExpireTime", "ExpireTime (126)");
    FX_GAPFILLFLAG = string("fix.GapFillFlag", "GapFillFlag (123)");
    FX_HANDLINST = string("fix.HandlInst", "HandlInst (21)");
    FX_HEADLINE = string("fix.Headline", "Headline (148)");
    FX_HEARTBTINT = string("fix.HeartBtInt", "HeartBtInt (108)");
    FX_ISSUER = string("fix.Issuer", "Issuer (106)");
    FX_LASTMKT = string("fix.LastMkt", "LastMkt (30)");
    FX_LASTMSGSEQNUMPROCESSED = string("fix.LastMsgSeqNumProcessed", "LastMsgSeqNumProcessed (369)");
    FX_LASTPX = string("fix.LastPx", "LastPx (31)");
    FX_LASTQTY = string("fix.LastQty", "LastQty (32)");
    FX_LEAVESQTY = string("fix.LeavesQty", "LeavesQty (151)");
    FX_LISTID = string("fix.ListID", "ListID (66)");
    FX_MDENTRYDATE = string("fix.MDEntryDate", "MDEntryDate (272)");
    FX_MDENTRYID = string("fix.MDEntryID", "MDEntryID (278)");
    FX_MDENTRYPOSITIONNO = string("fix.MDEntryPositionNo", "MDEntryPositionNo (290)");
    FX_MDENTRYPX = string("fix.MDEntryPx", "MDEntryPx (270)");
    FX_MDENTRYREFID = string("fix.MDEntryRefID", "MDEntryRefID (280)");
    FX_MDENTRYSIZE = string("fix.MDEntrySize", "MDEntrySize (271)");
    FX_MDENTRYTIME = string("fix.MDEntryTime", "MDEntryTime (273)");
    FX_MDENTRYTYPE = string("fix.MDEntryType", "MDEntryType (269)");
    FX_MDREQID = string("fix.MDReqID", "MDReqID (262)");
    FX_MDUPDATEACTION = string("fix.MDUpdateAction", "MDUpdateAction (279)");
    FX_MDUPDATETYPE = string("fix.MDUpdateType", "MDUpdateType (265)");
    FX_MARKETDEPTH = string("fix.MarketDepth", "MarketDepth (264)");
    FX_MATURITYMONTHYEAR = string("fix.MaturityMonthYear", "MaturityMonthYear (200)");
    FX_MAXFLOOR = string("fix.MaxFloor", "MaxFloor (111)");
    FX_MAXMESSAGESIZE = string("fix.MaxMessageSize", "MaxMessageSize (383)");
    FX_MINQTY = string("fix.MinQty", "MinQty (110)");
    FX_MSGDIRECTION = string("fix.MsgDirection", "MsgDirection (385)");
    FX_MSGSEQNUM = string("fix.MsgSeqNum", "MsgSeqNum (34)");
    FX_MSGTYPE = string("fix.MsgType", "MsgType (35)");
    FX_NETMONEY = string("fix.NetMoney", "NetMoney (118)");
    FX_NEWSEQNO = string("fix.NewSeqNo", "NewSeqNo (36)");
    FX_NEXTEXPECTEDMSGSEQNUM = string("fix.NextExpectedMsgSeqNum", "NextExpectedMsgSeqNum (789)");
    FX_NOALLOCS = string("fix.NoAllocs", "NoAllocs (78)");
    FX_NOCONTRABROKERS = string("fix.NoContraBrokers", "NoContraBrokers (382)");
    FX_NOLEGS = string("fix.NoLegs", "NoLegs (555)");
    FX_NOLINESOFTEXT = string("fix.NoLinesOfText", "NoLinesOfText (33)");
    FX_NOMDENTRIES = string("fix.NoMDEntries", "NoMDEntries (268)");
    FX_NOMDENTRYTYPES = string("fix.NoMDEntryTypes", "NoMDEntryTypes (267)");
    FX_NOMISCFEES = string("fix.NoMiscFees", "NoMiscFees (136)");
    FX_NOMSGTYPES = string("fix.NoMsgTypes", "NoMsgTypes (384)");
    FX_NOORDERS = string("fix.NoOrders", "NoOrders (73)");
    FX_NOPARTYIDS = string("fix.NoPartyIDs", "NoPartyIDs (453)");
    FX_NORELATEDSYM = string("fix.NoRelatedSym", "NoRelatedSym (146)");
    FX_NOSECURITYALTID = string("fix.NoSecurityAltID", "NoSecurityAltID (454)");
    FX_NOSIDES = string("fix.NoSides", "NoSides (552)");
    FX_OFFERPX = string("fix.OfferPx", "OfferPx (133)");
    FX_OFFERSIZE = string("fix.OfferSize", "OfferSize (135)");
    FX_ONBEHALFOFCOMPID = string("fix.OnBehalfOfCompID", "OnBehalfOfCompID (115)");
    FX_ONBEHALFOFSUBID = string("fix.OnBehalfOfSubID", "OnBehalfOfSubID (116)");
    FX_ORDREJREASON = string("fix.OrdRejReason", "OrdRejReason (103)");
    FX_ORDSTATUS = string("fix.OrdStatus", "OrdStatus (39)");
    FX_ORDTYPE = string("fix.OrdType", "OrdType (40)");
    FX_ORDERCAPACITY = string("fix.OrderCapacity", "OrderCapacity (528)");
    FX_ORDERID = string("fix.OrderID", "OrderID (37)");
    FX_ORDERQTY = string("fix.OrderQty", "OrderQty (38)");
    FX_ORIGCLORDID = string("fix.OrigClOrdID", "OrigClOrdID (41)");
    FX_ORIGSENDINGTIME = string("fix.OrigSendingTime", "OrigSendingTime (122)");
    FX_ORIGTIME = string("fix.OrigTime", "OrigTime (42)");
    FX_PARTYID = string("fix.PartyID", "PartyID (448)");
    FX_PARTYIDSOURCE = string("fix.PartyIDSource", "PartyIDSource (447)");
    FX_PARTYROLE = string("fix.PartyRole", "PartyRole (452)");
    FX_PASSWORD = string("fix.Password", "Password (554)");
    FX_POSITIONEFFECT = string("fix.PositionEffect", "PositionEffect (77)");
    FX_POSSDUPFLAG = string("fix.PossDupFlag", "PossDupFlag (43)");
    FX_POSSRESEND = string("fix.PossResend", "PossResend (97)");
    FX_PREVCLOSEPX = string("fix.PrevClosePx", "PrevClosePx (140)");
    FX_PRICE = string("fix.Price", "Price (44)");
    FX_PRICETYPE = string("fix.PriceType", "PriceType (423)");
    FX_PUTORCALL = string("fix.PutOrCall", "PutOrCall (201)");
    FX_QUANTITY = string("fix.Quantity", "Quantity (53)");
    FX_QUOTEID = string("fix.QuoteID", "QuoteID (117)");
    FX_QUOTEREQID = string("fix.QuoteReqID", "QuoteReqID (131)");
    FX_RAWDATA = string("fix.RawData", "RawData (96)");
    FX_RAWDATALENGTH = string("fix.RawDataLength", "RawDataLength (95)");
    FX_REFMSGTYPE = string("fix.RefMsgType", "RefMsgType (372)");
    FX_REFSEQNUM = string("fix.RefSeqNum", "RefSeqNum (45)");
    FX_REFTAGID = string("fix.RefTagID", "RefTagID (371)");
    FX_RESETSEQNUMFLAG = string("fix.ResetSeqNumFlag", "ResetSeqNumFlag (141)");
    FX_RULE80A = string("fix.Rule80A", "Rule80A (47)");
    FX_SECONDARYCLORDID = string("fix.SecondaryClOrdID", "SecondaryClOrdID (526)");
    FX_SECONDARYORDERID = string("fix.SecondaryOrderID", "SecondaryOrderID (198)");
    FX_SECUREDATA = string("fix.SecureData", "SecureData (91)");
    FX_SECUREDATALEN = string("fix.SecureDataLen", "SecureDataLen (90)");
    FX_SECURITYDESC = string("fix.SecurityDesc", "SecurityDesc (107)");
    FX_SECURITYEXCHANGE = string("fix.SecurityExchange", "SecurityExchange (207)");
    FX_SECURITYID = string("fix.SecurityID", "SecurityID (48)");
    FX_SECURITYIDSOURCE = string("fix.SecurityIDSource", "SecurityIDSource (22)");
    FX_SECURITYREQID = string("fix.SecurityReqID", "SecurityReqID (320)");
    FX_SECURITYTYPE = string("fix.SecurityType", "SecurityType (167)");
    FX_SENDERCOMPID = string("fix.SenderCompID", "SenderCompID (49)");
    FX_SENDERLOCATIONID = string("fix.SenderLocationID", "SenderLocationID (142)");
    FX_SENDERSUBID = string("fix.SenderSubID", "SenderSubID (50)");
    FX_SENDINGTIME = string("fix.SendingTime", "SendingTime (52)");
    FX_SESSIONREJECTREASON = string("fix.SessionRejectReason", "SessionRejectReason (373)");
    FX_SETTLCURRAMT = string("fix.SettlCurrAmt", "SettlCurrAmt (119)");
    FX_SETTLCURRENCY = string("fix.SettlCurrency", "SettlCurrency (120)");
    FX_SETTLDATE = string("fix.SettlDate", "SettlDate (64)");
    FX_SETTLTYPE = string("fix.SettlType", "SettlType (63)");
    FX_SIDE = string("fix.Side", "Side (54)");
    FX_SIGNATURE = string("fix.Signature", "Signature (89)");
    FX_SIGNATURELENGTH = string("fix.SignatureLength", "SignatureLength (93)");
    FX_STOPPX = string("fix.StopPx", "StopPx (99)");
    FX_STRIKEPRICE = string("fix.StrikePrice", "StrikePrice (202)");
    FX_SUBSCRIPTIONREQUESTTYPE = string("fix.SubscriptionRequestType", "SubscriptionRequestType (263)");
    FX_SYMBOL = string("fix.Symbol", "Symbol (55)");
    FX_SYMBOLSFX = string("fix.SymbolSfx", "SymbolSfx (65)");
    FX_TARGETCOMPID = string("fix.TargetCompID", "TargetCompID (56)");
    FX_TARGETLOCATIONID = string("fix.TargetLocationID", "TargetLocationID (143)");
    FX_TARGETSUBID = string("fix.TargetSubID", "TargetSubID (57)");
    FX_TESTREQID = string("fix.TestReqID", "TestReqID (112)");
    FX_TEXT = string("fix.Text", "Text (58)");
    FX_TIMEINFORCE = string("fix.TimeInForce", "TimeInForce (59)");
    FX_TRADSESSTATUS = string("fix.TradSesStatus", "TradSesStatus (340)");
    FX_TRADEDATE = string("fix.TradeDate", "TradeDate (75)");
    FX_TRADEREPORTID = string("fix.TradeReportID", "TradeReportID (571)");
    FX_TRADINGSESSIONID = string("fix.TradingSessionID", "TradingSessionID (336)");
    FX_TRADINGSESSIONSUBID = string("fix.TradingSessionSubID", "TradingSessionSubID (625)");
    FX_TRANSACTTIME = string("fix.TransactTime", "TransactTime (60)");
    FX_TRDMATCHID = string("fix.TrdMatchID", "TrdMatchID (880)");
    FX_URGENCY = string("fix.Urgency", "Urgency (61)");
    FX_USERNAME = string("fix.Username", "Username (553)");
    FX_VALIDUNTILTIME = string("fix.ValidUntilTime", "ValidUntilTime (62)");
    FX_CHECKSUM_BAD = boolean("fix.checksum_bad", "Bad Checksum");
    FX_CHECKSUM_GOOD = boolean("fix.checksum_good", "Good Checksum");
    GM = proto("gearman", "Gearman Protocol", "Gearman");
    GM_CLIENT_COUNT = string("gearman.client_count", "Client Count");
    GM_CLIENT_ID = string("gearman.client_id", "Client ID");
    GM_DATA_CONTENT = string("gearman.data_content", "Data Content");
    GM_DATA_SIZE = uint("gearman.data_size", "Data Length");
    GM_DENOMINATOR = string("gearman.denominator", "Complete Denominator");
    GM_ECHO_TEXT = string("gearman.echo_text", "Echo Text");
    GM_ERR_CODE = string("gearman.err.code", "Error Code");
    GM_ERR_TEXT = string("gearman.err.text", "Error Text");
    GM_FUNC_ARG = string("gearman.func.arg", "Function Argument");
    GM_FUNC_NAME = string("gearman.func.name", "Function Name");
    GM_FUNC_RESULT = string("gearman.func.result", "Function Result");
    GM_JOB_HANDLE = string("gearman.job.handle", "Job Handle");
    GM_JOB_KNOWN = string("gearman.job.known", "Known job");
    GM_JOB_RUNNING = string("gearman.job.running", "Running Job");
    GM_MAGIC_CODE = string("gearman.magic_code", "Magic Code");
    GM_MGR_CMD = string("gearman.mgr_cmd", "Management Command");
    GM_NUMERATOR = string("gearman.numerator", "Complete Numerator");
    GM_OPT_NAME = string("gearman.opt.name", "Option Name");
    GM_PKT_TYPE = uint("gearman.pkt_type", "Packet Type").disp(Disp::DecHex(8)).vals(&[(1,"CAN_DO"),(2,"CANT_DO"),(3,"RESET_ABILITIES"),(4,"PRE_SLEEP"),(5,"UNUSED"),(6,"NOOP"),(7,"SUBMIT_JOB"),(8,"JOB_CREATED"),(9,"GRAB_JOB"),(10,"NO_JOB"),(11,"JOB_ASSIGN"),(12,"WORK_STATUS"),(13,"WORK_COMPLETE"),(14,"WORK_FAIL"),(15,"GET_STATUS"),(16,"ECHO_REQ"),(17,"ECHO_RES"),(18,"SUBMIT_JOB_BG"),(19,"ERROR"),(20,"STATUS_RES"),(21,"SUBMIT_JOB_HIGH"),(22,"SET_CLIENT_ID"),(23,"CAN_DO_TIMEOUT"),(24,"ALL_YOURS"),(25,"WORK_EXCEPTION"),(26,"OPTION_REQ"),(27,"OPTION_RES"),(28,"WORK_DATA"),(29,"WORK_WARNING"),(30,"GRAB_JOB_UNIQ"),(31,"JOB_ASSIGN_UNIQ"),(32,"SUBMIT_JOB_HIGH_BG"),(33,"SUBMIT_JOB_LOW"),(34,"SUBMIT_JOB_LOW_BG"),(35,"SUBMIT_JOB_SCHED"),(36,"SUBMIT_JOB_EPOCH"),(37,"SUBMIT_REDUCE_JOB"),(38,"SUBMIT_REDUCE_JOB_BG"),(39,"GRAB_JOB_ALL"),(40,"JOB_ASSIGN_ALL"),(41,"GET_STATUS_UNIQUE"),(42,"STATUS_RES_UNIQUE")]);
    GM_PKT_TYPE_UNKNOWN = none("gearman.pkt_type.unknown", "Unknown command");
    GM_REDUCER = string("gearman.reducer", "Reducer");
    GM_SUBMIT_JOB_EPOCH_TIME = string("gearman.submit_job.epoch_time", "Epoch Time");
    GM_SUBMIT_JOB_SCHED_DAY_OF_MONTH = string("gearman.submit_job_sched.day_of_month", "Day of Month");
    GM_SUBMIT_JOB_SCHED_DAY_OF_WEEK = string("gearman.submit_job_sched.day_of_week", "Day of Week");
    GM_SUBMIT_JOB_SCHED_HOUR = string("gearman.submit_job_sched.hour", "Hour");
    GM_SUBMIT_JOB_SCHED_MINUTE = string("gearman.submit_job_sched.minute", "Minute");
    GM_SUBMIT_JOB_SCHED_MONTH = string("gearman.submit_job_sched.month", "Month");
    GM_TIMEOUT_VALUE = string("gearman.timeout.value", "Timeout Value");
    GM_UNIQ_ID = string("gearman.uniq_id", "Unique ID");
    H7 = proto("hl7", "Health Level Seven", "HL7");
    H7_EVENT_TYPE = string("hl7.event.type", "xyz");
    H7_FIELD = string("hl7.field", "xyz");
    H7_MESSAGE_TYPE = string("hl7.message.type", "xyz");
    H7_SEGMENT = string("hl7.segment", "xyz");
    IP = proto("ipp", "Internet Printing Protocol", "IPP");
    IP_BOOLEAN_VALUE = boolean("ipp.boolean_value", "boolean value");
    IP_CHARSTRING_VALUE = string("ipp.charstring_value", "value");
    IP_DATETIME_VALUE = bytes("ipp.datetime_value", "dateTime value");
    IP_ENUM_VALUE = int("ipp.enum_value", "enum value");
    IP_INTEGER_VALUE = int("ipp.integer_value", "integer value");
    IP_MEMBERATTRNAME = string("ipp.memberattrname", "memberAttrName");
    IP_NAME = string("ipp.name", "name");
    IP_OCTETSTRING_VALUE = string("ipp.octetstring_value", "octetString value");
    IP_OPERATION_ID = hex("ipp.operation_id", "operation-id", 4).vals(&[(2,"Print-Job"),(3,"Print-URI"),(4,"Validate-Job"),(5,"Create-Job"),(6,"Send-Document"),(7,"Send-URI"),(8,"Cancel-Job"),(9,"Get-Job-Attributes"),(10,"Get-Jobs"),(11,"Get-Printer-Attributes"),(12,"Hold-Job"),(13,"Release-Job"),(14,"Restart-Job"),(16,"Pause-Printer"),(17,"Resume-Printer"),(18,"Purge-Jobs"),(0x13,"Set-Printer-Attributes"),(0x14,"Set-Job-Attributes"),(0x15,"Get-Printer-Supported-Values"),(0x16,"Create-Printer-Subscriptions"),(0x17,"Create-Job-Subscriptions"),(0x18,"Get-Subscription-Attributes"),(0x19,"Get-Subscriptions"),(0x1a,"Renew-Subscription"),(0x1b,"Cancel-Subscription"),(0x1c,"Get-Notifications"),(0x22,"Enable-Printer"),(0x23,"Disable-Printer"),(0x38,"Cancel-Jobs"),(0x39,"Cancel-My-Jobs"),(0x3b,"Close-Job"),(0x3c,"Identify-Printer"),(0x3d,"Validate-Document"),(0x4001,"CUPS-Get-Default"),(0x4002,"CUPS-Get-Printers"),(0x4003,"CUPS-Add-Modify-Printer"),(0x4004,"CUPS-Delete-Printer"),(0x4005,"CUPS-Get-Classes"),(0x4008,"CUPS-Accept-Jobs"),(0x4009,"CUPS-Reject-Jobs"),(0x400a,"CUPS-Set-Default"),(0x400b,"CUPS-Get-Devices"),(0x400c,"CUPS-Get-PPDs"),(0x400d,"CUPS-Move-Job"),(0x400e,"CUPS-Authenticate-Job"),(0x400f,"CUPS-Get-PPD"),(0x4027,"CUPS-Get-Document"),(0x4028,"CUPS-Create-Local-Printer")]);
    IP_OUTOFBAND_VALUE = hex("ipp.outofband_value", "out-of-band value", 2).vals(&[(0x10,"unsupported"),(0x12,"unknown"),(0x13,"no-value"),(0x15,"not-settable"),(0x16,"delete-attribute"),(0x17,"admin-define")]);
    IP_RANGEOFINTEGER_VALUE = bytes("ipp.rangeofinteger_value", "rangeOfInteger value");
    IP_REQUEST_ID = uint("ipp.request_id", "request-id");
    IP_RESOLUTION_VALUE = bytes("ipp.resolution_value", "resolution value");
    IP_STATUS_CODE = hex("ipp.status_code", "status-code", 4).vals(&[(0,"successful-ok"),(1,"successful-ok-ignored-or-substituted-attributes"),(2,"successful-ok-conflicting-attributes"),(0x400,"client-error-bad-request"),(0x401,"client-error-forbidden"),(0x402,"client-error-not-authenticated"),(0x403,"client-error-not-authorized"),(0x404,"client-error-not-possible"),(0x405,"client-error-timeout"),(0x406,"client-error-not-found"),(0x407,"client-error-gone"),(0x408,"client-error-request-entity-too-large"),(0x409,"client-error-request-value-too-long"),(0x40a,"client-error-document-format-not-supported"),(0x40b,"client-error-attributes-or-values-not-supported"),(0x40c,"client-error-uri-scheme-not-supported"),(0x40d,"client-error-charset-not-supported"),(0x40e,"client-error-conflicting-attributes"),(0x500,"server-error-internal-error"),(0x501,"server-error-operation-not-supported"),(0x502,"server-error-service-unavailable"),(0x503,"server-error-version-not-supported"),(0x504,"server-error-device-error"),(0x505,"server-error-temporary-error"),(0x506,"server-error-not-accepting-jobs"),(0x507,"server-error-busy"),(0x508,"server-error-job-canceled")]);
    IP_UNKNOWN_VALUE = bytes("ipp.unknown_value", "unknown value");
    IP_VERSION = uint("ipp.version", "version");
    LP = proto("lpd", "Line Printer Daemon Protocol", "LPD");
    LP_CLIENT_CODE = uint("lpd.client_code", "Client code").vals(&[(1,"LPC: start print / jobcmd: abort"),(2,"LPR: transfer a printer job / jobcmd: receive control file"),(3,"LPQ: print short form of queue status / jobcmd: receive data file"),(4,"LPQ: print long form of queue status"),(5,"LPRM: remove jobs"),(6,"LPRng lpc: do control operation"),(7,"LPRng lpr: transfer a block format print job"),(8,"LPRng lpc: secure command transfer"),(9,"LPRng lpq: verbose status information")]);
    LP_PRINTER_OPTION = string("lpd.printer_option", "Printer/options");
    LP_REQUEST = boolean("lpd.request", "Request");
    LP_RESPONSE = boolean("lpd.response", "Response");
    LP_RESPONSE_CODE = uint("lpd.response_code", "Response").vals(&[(0,"Success: accepted, proceed"),(1,"Queue not accepting jobs"),(2,"Queue temporarily full, retry later"),(3,"Bad job format, do not retry")]);
    RL = proto("rlogin", "Rlogin Protocol", "Rlogin");
    RL_CLIENT_STARTUP_FLAG = hex("rlogin.client_startup_flag", "Client startup flag", 2);
    RL_CLIENT_USER_NAME = string("rlogin.client_user_name", "Client-user-name");
    RL_CONTROL_MESSAGE = hex("rlogin.control_message", "Control message", 2).vals(&[(2,"Clear buffer"),(0x10,"Raw mode"),(0x20,"Cooked mode"),(0x80,"Window size request")]);
    RL_DATA = string("rlogin.data", "Data");
    RL_MAGIC_COOKIE = hex("rlogin.magic_cookie", "Magic Cookie", 4);
    RL_SERVER_USER_NAME = string("rlogin.server_user_name", "Server-user-name");
    RL_STARTUP_INFO_RECEIVED_FLAG = hex("rlogin.startup_info_received_flag", "Startup info received flag", 2);
    RL_TERMINAL_SPEED = uint("rlogin.terminal_speed", "Terminal-speed");
    RL_TERMINAL_TYPE = string("rlogin.terminal_type", "Terminal-type");
    RL_USER_INFO = string("rlogin.user_info", "User Info");
    RL_WINDOW_SIZE = none("rlogin.window_size", "Window Info");
    RL_WINDOW_SIZE_COLS = uint("rlogin.window_size.cols", "Columns");
    RL_WINDOW_SIZE_ROWS = uint("rlogin.window_size.rows", "Rows");
    RL_WINDOW_SIZE_SS = string("rlogin.window_size.ss", "Window size marker");
    RL_WINDOW_SIZE_X_PIXELS = uint("rlogin.window_size.x_pixels", "X Pixels");
    RL_WINDOW_SIZE_Y_PIXELS = uint("rlogin.window_size.y_pixels", "Y Pixels");
    RS = proto("rsh", "Remote Shell", "RSH");
    RS_CLIENT_SERVER_DATA = bytes("rsh.client_server_data", "Client -> Server Data");
    RS_CLIENT_USERNAME = string("rsh.client_username", "Client username");
    RS_COMMAND = string("rsh.command", "Command to execute");
    RS_SERVER_CLIENT_DATA = bytes("rsh.server_client_data", "Server -> Client Data");
    RS_SERVER_USERNAME = string("rsh.server_username", "Server username");
    RS_STDERR_PORT = string("rsh.stderr_port", "Stderr port (optional)");
    RT = proto("rtmpt", "Real Time Messaging Protocol", "RTMP");
    RT_AUDIO_CONTROL = hex("rtmpt.audio.control", "Control", 2);
    RT_AUDIO_DATA = bytes("rtmpt.audio.data", "Audio data");
    RT_AUDIO_FORMAT = uint("rtmpt.audio.format", "Format").vals(&[(0,"Uncompressed"),(1,"ADPCM"),(2,"MP3"),(3,"Uncompressed, little-endian"),(4,"Nellymoser 16 kHz"),(5,"Nellymoser 8 kHz"),(6,"Nellymoser"),(7,"G711A"),(8,"G711U"),(10,"HE-AAC"),(11,"SPEEX")]);
    RT_AUDIO_RATE = uint("rtmpt.audio.rate", "Sample rate").vals(&[(0,"5.5 kHz"),(1,"11 kHz"),(2,"22 kHz"),(3,"44 kHz")]);
    RT_AUDIO_SIZE = uint("rtmpt.audio.size", "Sample size").vals(&[(0,"8 bit"),(1,"16 bit")]);
    RT_AUDIO_TYPE = uint("rtmpt.audio.type", "Channels").vals(&[(0,"mono"),(1,"stereo")]);
    RT_HANDSHAKE_C0 = bytes("rtmpt.handshake.c0", "Protocol version");
    RT_HANDSHAKE_C1 = bytes("rtmpt.handshake.c1", "Handshake data");
    RT_HANDSHAKE_C2 = bytes("rtmpt.handshake.c2", "Handshake data");
    RT_HANDSHAKE_S0 = bytes("rtmpt.handshake.s0", "Protocol version");
    RT_HANDSHAKE_S1 = bytes("rtmpt.handshake.s1", "Handshake data");
    RT_HANDSHAKE_S2 = bytes("rtmpt.handshake.s2", "Handshake data");
    RT_HEADER_BODYSIZE = uint("rtmpt.header.bodysize", "Body size");
    RT_HEADER_CSID = uint("rtmpt.header.csid", "Chunk Stream ID");
    RT_HEADER_ETS = uint("rtmpt.header.ets", "Extended timestamp");
    RT_HEADER_FORMAT = uint("rtmpt.header.format", "Format");
    RT_HEADER_STREAMID = uint("rtmpt.header.streamid", "Stream ID");
    RT_HEADER_TIMESTAMP = uint("rtmpt.header.timestamp", "Timestamp");
    RT_HEADER_TIMESTAMPDELTA = uint("rtmpt.header.timestampdelta", "Timestamp delta");
    RT_HEADER_TYPEID = hex("rtmpt.header.typeid", "Type ID", 2).vals(&[(1,"Set Chunk Size"),(2,"Abort Message"),(3,"Acknowledgement"),(4,"User Control Message"),(5,"Window Acknowledgement Size"),(6,"Set Peer Bandwidth"),(8,"Audio Data"),(9,"Video Data"),(15,"AMF3 Data"),(16,"AMF3 Shared Object"),(17,"AMF3 Command"),(18,"AMF0 Data"),(19,"AMF0 Shared Object"),(20,"AMF0 Command"),(22,"Aggregate")]);
    RT_SCM_CHUNKSIZE = uint("rtmpt.scm.chunksize", "Chunk size");
    RT_SCM_CSID = uint("rtmpt.scm.csid", "Chunk stream ID");
    RT_SCM_LIMITTYPE = uint("rtmpt.scm.limittype", "Limit type").vals(&[(0,"Hard"),(1,"Soft"),(2,"Dynamic")]);
    RT_SCM_SEQ = uint("rtmpt.scm.seq", "Sequence number");
    RT_SCM_WAS = uint("rtmpt.scm.was", "Window acknowledgement size");
    RT_TAG_DATASIZE = uint("rtmpt.tag.datasize", "Data size");
    RT_TAG_ETS = uint("rtmpt.tag.ets", "Timestamp Extended");
    RT_TAG_STREAMID = uint("rtmpt.tag.streamid", "Stream ID");
    RT_TAG_TAGSIZE = uint("rtmpt.tag.tagsize", "Previous tag size");
    RT_TAG_TIMESTAMP = uint("rtmpt.tag.timestamp", "Timestamp");
    RT_TAG_TYPE = uint("rtmpt.tag.type", "Type");
    RT_UCM_EVENTTYPE = uint("rtmpt.ucm.eventtype", "Event type").vals(&[(0,"Stream Begin"),(1,"Stream EOF"),(2,"Stream Dry"),(3,"Set Buffer Length"),(4,"Stream Is Recorded"),(6,"Ping Request"),(7,"Ping Response")]);
    RT_VIDEO_CONTROL = hex("rtmpt.video.control", "Control", 2);
    RT_VIDEO_DATA = bytes("rtmpt.video.data", "Video data");
    RT_VIDEO_FORMAT = uint("rtmpt.video.format", "Format").vals(&[(2,"Sorensen H.263"),(3,"Screen video"),(4,"On2 VP6"),(5,"On2 VP6+alpha"),(6,"Screen video version 2"),(7,"H.264")]);
    RT_VIDEO_FOURCC = string("rtmpt.video.fourcc", "FourCC");
    RT_VIDEO_IS_EX_HEADER = uint("rtmpt.video.is_ex_header", "IsExVideoHeader");
    RT_VIDEO_PACKET_TYPE = uint("rtmpt.video.packet_type", "Video packet type");
    RT_VIDEO_TYPE = uint("rtmpt.video.type", "Video type").vals(&[(1,"keyframe"),(2,"inter-frame"),(3,"disposable inter-frame"),(4,"generated key frame"),(5,"video info/command frame")]);
    X = proto("x11", "X11", "X11");
    X_ATOM = hex("x11.atom", "atom", 8);
    X_AUTHORIZATION_PROTOCOL_DATA = string("x11.authorization-protocol-data", "authorization-protocol-data");
    X_AUTHORIZATION_PROTOCOL_DATA_LENGTH = uint("x11.authorization-protocol-data-length", "authorization-protocol-data-length");
    X_AUTHORIZATION_PROTOCOL_NAME = string("x11.authorization-protocol-name", "authorization-protocol-name");
    X_AUTHORIZATION_PROTOCOL_NAME_LENGTH = uint("x11.authorization-protocol-name-length", "authorization-protocol-name-length");
    X_BITMAP_FORMAT_BIT_ORDER = hex("x11.bitmap-format-bit-order", "bitmap-format-bit-order", 2);
    X_BITMAP_FORMAT_SCANLINE_PAD = uint("x11.bitmap-format-scanline-pad", "bitmap-format-scanline-pad");
    X_BITMAP_FORMAT_SCANLINE_UNIT = uint("x11.bitmap-format-scanline-unit", "bitmap-format-scanline-unit");
    X_BORDER_WIDTH = uint("x11.border-width", "border-width");
    X_BYTE_ORDER = hex("x11.byte-order", "byte-order", 2);
    X_CHILDWINDOW = hex("x11.childwindow", "childwindow", 8);
    X_CID = hex("x11.cid", "cid", 8);
    X_CONFIGURE_WINDOW_MASK = hex("x11.configure-window-mask", "configure-window-mask", 4);
    X_DEPTH = uint("x11.depth", "depth");
    X_DRAWABLE = hex("x11.drawable", "drawable", 8);
    X_ERROR = uint("x11.error", "error");
    X_ERROR_BADRESOURCEID = hex("x11.error-badresourceid", "error-badresourceid", 8);
    X_ERROR_BADVALUE = uint("x11.error-badvalue", "error-badvalue");
    X_ERROR_SEQUENCENUMBER = uint("x11.error_sequencenumber", "error_sequencenumber");
    X_ERRORCODE = uint("x11.errorcode", "errorcode").vals(&[(1,"BadRequest"),(2,"BadValue"),(3,"BadWindow"),(4,"BadPixmap"),(5,"BadAtom"),(6,"BadCursor"),(7,"BadFont"),(8,"BadMatch"),(9,"BadDrawable"),(10,"BadAccess"),(11,"BadAlloc"),(12,"BadColormap"),(13,"BadGC"),(14,"BadIDChoice"),(15,"BadName"),(16,"BadLength"),(17,"BadImplementation")]);
    X_EVENT_SEQUENCENUMBER = uint("x11.event-sequencenumber", "event-sequencenumber");
    X_EVENT_X = uint("x11.event-x", "event-x");
    X_EVENT_Y = uint("x11.event-y", "event-y");
    X_EVENTCODE = uint("x11.eventcode", "eventcode").vals(&[(2,"KeyPress"),(3,"KeyRelease"),(4,"ButtonPress"),(5,"ButtonRelease"),(6,"MotionNotify"),(7,"EnterNotify"),(8,"LeaveNotify"),(9,"FocusIn"),(10,"FocusOut"),(11,"KeymapNotify"),(12,"Expose"),(13,"GraphicsExpose"),(14,"NoExpose"),(15,"VisibilityNotify"),(16,"CreateNotify"),(17,"DestroyNotify"),(18,"UnmapNotify"),(19,"MapNotify"),(20,"MapRequest"),(21,"ReparentNotify"),(22,"ConfigureNotify"),(23,"ConfigureRequest"),(24,"GravityNotify"),(25,"ResizeRequest"),(26,"CirculateNotify"),(27,"CirculateRequest"),(28,"PropertyNotify"),(29,"SelectionClear"),(30,"SelectionRequest"),(31,"SelectionNotify"),(32,"ColormapNotify"),(33,"ClientMessage"),(34,"MappingNotify"),(35,"GenericEvent")]);
    X_EVENTLENGTH = uint("x11.eventlength", "eventlength");
    X_EVENTWINDOW = hex("x11.eventwindow", "eventwindow", 8);
    X_FID = hex("x11.fid", "fid", 8);
    X_GC = hex("x11.gc", "gc", 8);
    X_HEIGHT = uint("x11.height", "height");
    X_IMAGE_BYTE_ORDER = hex("x11.image-byte-order", "image-byte-order", 2);
    X_LENGTH_OF_REASON = uint("x11.length-of-reason", "length-of-reason");
    X_LENGTH_OF_VENDOR = uint("x11.length-of-vendor", "length-of-vendor");
    X_MAJOR_OPCODE = uint("x11.major-opcode", "major-opcode");
    X_MAX_KEYCODE = uint("x11.max-keycode", "max-keycode");
    X_MAXIMUM_REQUEST_LENGTH = uint("x11.maximum-request-length", "maximum-request-length");
    X_MIN_KEYCODE = uint("x11.min-keycode", "min-keycode");
    X_MINOR_OPCODE = uint("x11.minor-opcode", "minor-opcode");
    X_MOTION_BUFFER_SIZE = uint("x11.motion-buffer-size", "motion-buffer-size");
    X_NAME = string("x11.name", "name");
    X_NAME_LENGTH = uint("x11.name-length", "name-length");
    X_NUMBER_OF_FORMATS_IN_PIXMAP_FORMATS = uint("x11.number-of-formats-in-pixmap-formats", "number-of-formats-in-pixmap-formats");
    X_NUMBER_OF_SCREENS_IN_ROOTS = uint("x11.number-of-screens-in-roots", "number-of-screens-in-roots");
    X_OPCODE = uint("x11.opcode", "opcode").vals(&[(1,"CreateWindow"),(2,"ChangeWindowAttributes"),(3,"GetWindowAttributes"),(4,"DestroyWindow"),(5,"DestroySubwindows"),(6,"ChangeSaveSet"),(7,"ReparentWindow"),(8,"MapWindow"),(9,"MapSubwindows"),(10,"UnmapWindow"),(11,"UnmapSubwindows"),(12,"ConfigureWindow"),(13,"CirculateWindow"),(14,"GetGeometry"),(15,"QueryTree"),(16,"InternAtom"),(17,"GetAtomName"),(18,"ChangeProperty"),(19,"DeleteProperty"),(20,"GetProperty"),(21,"ListProperties"),(22,"SetSelectionOwner"),(23,"GetSelectionOwner"),(24,"ConvertSelection"),(25,"SendEvent"),(26,"GrabPointer"),(27,"UngrabPointer"),(28,"GrabButton"),(29,"UngrabButton"),(30,"ChangeActivePointerGrab"),(31,"GrabKeyboard"),(32,"UngrabKeyboard"),(33,"GrabKey"),(34,"UngrabKey"),(35,"AllowEvents"),(36,"GrabServer"),(37,"UngrabServer"),(38,"QueryPointer"),(39,"GetMotionEvents"),(40,"TranslateCoordinates"),(41,"WarpPointer"),(42,"SetInputFocus"),(43,"GetInputFocus"),(44,"QueryKeymap"),(45,"OpenFont"),(46,"CloseFont"),(47,"QueryFont"),(48,"QueryTextExtents"),(49,"ListFonts"),(50,"ListFontsWithInfo"),(51,"SetFontPath"),(52,"GetFontPath"),(53,"CreatePixmap"),(54,"FreePixmap"),(55,"CreateGC"),(56,"ChangeGC"),(57,"CopyGC"),(58,"SetDashes"),(59,"SetClipRectangles"),(60,"FreeGC"),(61,"ClearArea"),(62,"CopyArea"),(63,"CopyPlane"),(64,"PolyPoint"),(65,"PolyLine"),(66,"PolySegment"),(67,"PolyRectangle"),(68,"PolyArc"),(69,"FillPoly"),(70,"PolyFillRectangle"),(71,"PolyFillArc"),(72,"PutImage"),(73,"GetImage"),(74,"PolyText8"),(75,"PolyText16"),(76,"ImageText8"),(77,"ImageText16"),(78,"CreateColormap"),(79,"FreeColormap"),(80,"CopyColormapAndFree"),(81,"InstallColormap"),(82,"UninstallColormap"),(83,"ListInstalledColormaps"),(84,"AllocColor"),(85,"AllocNamedColor"),(86,"AllocColorCells"),(87,"AllocColorPlanes"),(88,"FreeColors"),(89,"StoreColors"),(90,"StoreNamedColor"),(91,"QueryColors"),(92,"LookupColor"),(93,"CreateCursor"),(94,"CreateGlyphCursor"),(95,"FreeCursor"),(96,"RecolorCursor"),(97,"QueryBestSize"),(98,"QueryExtension"),(99,"ListExtensions"),(100,"ChangeKeyboardMapping"),(101,"GetKeyboardMapping"),(102,"ChangeKeyboardControl"),(103,"GetKeyboardControl"),(104,"Bell"),(105,"ChangePointerControl"),(106,"GetPointerControl"),(107,"SetScreenSaver"),(108,"GetScreenSaver"),(109,"ChangeHosts"),(110,"ListHosts"),(111,"SetAccessControl"),(112,"SetCloseDownMode"),(113,"KillClient"),(114,"RotateProperties"),(115,"ForceScreenSaver"),(116,"SetPointerMapping"),(117,"GetPointerMapping"),(118,"SetModifierMapping"),(119,"GetModifierMapping"),(127,"NoOperation")]);
    X_PARENT = hex("x11.parent", "parent", 8);
    X_PID = hex("x11.pid", "pid", 8);
    X_PROTOCOL_MAJOR_VERSION = uint("x11.protocol-major-version", "protocol-major-version");
    X_PROTOCOL_MINOR_VERSION = uint("x11.protocol-minor-version", "protocol-minor-version");
    X_REASON = string("x11.reason", "reason");
    X_RELEASE_NUMBER = uint("x11.release-number", "release-number");
    X_REPLY = uint("x11.reply", "reply");
    X_REPLYLENGTH = uint("x11.replylength", "replylength");
    X_REQUEST_LENGTH = uint("x11.request-length", "request-length");
    X_RESOURCE_ID_BASE = hex("x11.resource-id-base", "resource-id-base", 8);
    X_RESOURCE_ID_MASK = hex("x11.resource-id-mask", "resource-id-mask", 8);
    X_ROOT_X = uint("x11.root-x", "root-x");
    X_ROOT_Y = uint("x11.root-y", "root-y");
    X_ROOTWINDOW = hex("x11.rootwindow", "rootwindow", 8);
    X_SIBLING = hex("x11.sibling", "sibling", 8);
    X_STACK_MODE = uint("x11.stack-mode", "stack-mode");
    X_SUCCESS = uint("x11.success", "success");
    X_TIME = uint("x11.time", "time");
    X_VENDOR = string("x11.vendor", "vendor");
    X_WID = hex("x11.wid", "wid", 8);
    X_WIDTH = uint("x11.width", "width");
    X_WINDOW = hex("x11.window", "window", 8);
    X_X = int("x11.x", "x");
    X_Y = int("x11.y", "y");
}
static RL_K: Field = uint("rlogin.x.kind", "");
static RL_U: Field = string("rlogin.x.user", "");
static RT_K: Field = uint("rtmpt.x.kind", "");
static RT_TY: Field = uint("rtmpt.x.type", "");
static RT_HL: Field = uint("rtmpt.x.header", "");
static RT_CS: Field = uint("rtmpt.x.chunk", "");
static RT_SZ: Field = uint("rtmpt.x.size", "");
static RT_TS: Field = uint("rtmpt.x.time", "");
static RT_SI: Field = uint("rtmpt.x.stream", "");
static RT_BODY: Field = bytes("rtmpt.x.body", "");
static X_K: Field = uint("x11.x.kind", "");
static X_LE: Field = uint("x11.x.le", "");
static X_OP: Field = uint("x11.x.op", "");
static X_EXT: Field = string("x11.x.ext", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&LP, lpd).on(&[On(Tcp, 515)]),
    Dissector::new(&RL, rlogin).on(&[On(Tcp, 513)]).decoder(|| Box::new(Rlogin::default())),
    Dissector::new(&RS, rsh).on(&[On(Tcp, 514)]).decoder(|| Box::new(Rsh::default())),
    Dissector::new(&GM, gearman).on(&[On(Tcp, 4730)]).frame(|d| many(d, gm_one)),
    Dissector::new(&GM, gearman).on(&[HeurTcp]).heur(|d| (d.starts_with(b"\0REQ") || d.starts_with(b"\0RES")) && be32(d, 4).is_some_and(|t| GM_PKT_TYPE.lookup(t as u64).is_some())).frame(|d| many(d, gm_one)),
    Dissector::new(&H7, hl7).on(&[On(Tcp, 2575), HeurTcp]).heur(|d| d.len() > 9 && d[0] == 0x0b && &d[1..4] == b"MSH").frame(|d| many(d, |d| memchr::memmem::find(d, b"\x1c\r").map(|i| i + 2))),
    Dissector::new(&FX, fix).on(&[HeurTcp]).heur(|d| d.starts_with(b"8=FIX") && d.iter().take(12).any(|c| *c == 1)).frame(|d| many(d, fix_one)),
    Dissector::new(&IP, ipp),
    Dissector::new(&AD, adb).on(&[On(Tcp, 5555), HeurTcp]).heur(is_adb).frame(|d| fixed(d, 24, |d| le32(d, 12).filter(|n| *n < 1 << 24 && is_adb(d)).map(|n| n as usize + 24))),
    Dissector::new(&RT, rtmp).on(&[On(Tcp, 1935)]).heur(|d| d[0] == 3).decoder(|| Box::new(Rtmp::default())),
    Dissector::new(&RT, rtmp).on(&[HeurTcp]).heur(|d| d.len() > 600 && d[0] == 3 && d.len() <= 1537 && d[5..9] == [0; 4] && d[1] < 0x80).decoder(|| Box::new(Rtmp::default())),
    Dissector::new(&X, x11).on(&[Range(Tcp, 6000, 6063)]).heur(|d| x_setup(d) || x_mid(d).is_some() || d.len() % 32 == 0 && d[0] & 0x7f < 36).decoder(|| Box::new(X11::default())),
    Dissector::new(&DC, dicom).on(&[On(Tcp, 104), On(Tcp, 11112), HeurTcp]).heur(|d| d.len() >= 74 && d[0] == 1 && d[1] == 0 && be32(d, 2).is_some_and(|n| (68..1 << 20).contains(&n)) && d[6..8] == [0, 1] && d[8..10] == [0, 0] && d[10..42].iter().all(|c| matches!(c, 0x20..=0x7e))).frame(|d| fixed(d, 6, |d| be32(d, 2).filter(|n| matches!(d[0], 1..=7) && *n < 64 << 20).map(|n| n as usize + 6))),
] };

fn esc(d: &[u8]) -> String { let mut s = String::new(); for c in d.iter().take(400) { match c { b'\n' => s += "\\n", b'\r' => s += "\\r", b'\t' => s += "\\t", 0x20..=0x7e => s.push(*c as char), c => s += &format!("\\{c:03o}") } } s }

// ---- LPD ----
fn lpd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&LP, b, b.len()); let c = b.u8(0)?; let to = cx.stream.is_none_or(|s| (if cx.dir == 0 { s.b.1 } else { s.a.1 }) == 515); let n = b.len();
    if to && n > 1 && (1..=9).contains(&c) { cx.gen(&LP_REQUEST, Value::B(true)); info!(cx, "{}", LP_CLIENT_CODE.lookup(c as u64).unwrap_or("")); cx.be(&LP_CLIENT_CODE, b, 0, 1)?; let e = b.d.iter().position(|c| matches!(c, 0 | b'\n')).filter(|e| *e > 0).unwrap_or(n); cx.str(&LP_PRINTER_OPTION, b, 1, e - 1)?; }
    else if n == 1 { cx.gen(&LP_RESPONSE, Value::B(true)); info!(cx, "LPD response"); cx.be(&LP_RESPONSE_CODE, b, 0, 1)?; } else { info!(cx, "LPD continuation"); cx.data(b); }
    Ok(())
}

// ---- rlogin, rsh ----
#[derive(Default)]
struct Rlogin { client: Option<u8>, st: u8, user: String }
impl Decoder for Rlogin {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let c = *self.client.get_or_insert(cx.dir) == cx.dir; let n;
        let k = match (self.st, c) {
            (0, true) => { if d[0] != 0 { return Frame::Reject; } self.st = 1; n = 1; 1 }
            (1, true) => { let mut p = 0; for _ in 0..3 { match memchr::memchr(0, &d[p..]) { Some(i) => p += i + 1, None => return if d.len() > 512 { Frame::Reject } else { Frame::Need(d.len() + 1) } } } self.st = 2; let u = d.split(|c| *c == 0).next().unwrap_or(b""); let u = String::from_utf8_lossy(u).into_owned(); n = p; cx.meta.kv.push((&RL_K, Val::U(3))); self.user = u; return Frame::Pdu(n); }
            (_, false) if d == [0] => { n = 1; 2 }
            _ => { n = d.len(); if c { 4 } else { 5 } }
        };
        cx.meta.kv.push((&RL_K, Val::U(k))); if !self.user.is_empty() { cx.meta.kv.push((&RL_U, Val::S(self.user.as_str().into()))); } Frame::Pdu(n)
    }
}
fn rlogin<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RL, b, b.len()); let kv = Kv::of(cx); let k = kv.u(&RL_K).unwrap_or(4); info!(cx, ""); if let Some(u) = kv.s(&RL_U) { info_add!(cx, "User name: {u}, "); } let n = b.len();
    match k {
        1 => { info_add!(cx, "Start Handshake"); cx.be(&RL_CLIENT_STARTUP_FLAG, b, 0, 1)?; } 2 => { info_add!(cx, "Startup info received"); cx.be(&RL_STARTUP_INFO_RECEIVED_FLAG, b, 0, 1)?; }
        3 => {
            info_add!(cx, "Data: {}, (User information)", esc(b.d)); let t = esc(b.d); let k = cx.add_str(&RL_USER_INFO, b, 0, n, &t); label!(cx, k, "User info ({t})"); cx.open(); let (_, o) = cx.cstr(&RL_CLIENT_USER_NAME, b, 0)?; let o = o + cx.cstr(&RL_SERVER_USER_NAME, b, o)?.1; let e = b.find(o, 0).unwrap_or(n); let s = b.find(o, b'/').filter(|s| *s < e).unwrap_or(e);
            cx.str(&RL_TERMINAL_TYPE, b, o, s - o)?; if s < e { if let Some(v) = std::str::from_utf8(&b.d[s + 1..e]).ok().and_then(|v| v.parse::<u32>().ok()) { cx.add(&RL_TERMINAL_SPEED, b, s + 1, e - s - 1, Value::U(v as u64)); } } cx.close();
        }
        4 if n >= 12 && b.d[..2] == [0xff; 2] && &b.d[2..4] == b"ss" => { let (r, c) = (b.be16(4)?, b.be16(6)?); info_add!(cx, "Terminal Info (rows={r}, cols={c})"); cx.add(&RL_WINDOW_SIZE, b, 0, 12, Value::None); cx.open(); cx.be(&RL_MAGIC_COOKIE, b, 0, 2)?; cx.str(&RL_WINDOW_SIZE_SS, b, 2, 2)?; cx.be(&RL_WINDOW_SIZE_ROWS, b, 4, 2)?; cx.be(&RL_WINDOW_SIZE_COLS, b, 6, 2)?; cx.be(&RL_WINDOW_SIZE_X_PIXELS, b, 8, 2)?; cx.be(&RL_WINDOW_SIZE_Y_PIXELS, b, 10, 2)?; cx.close(); if n > 12 { let t = esc(&b.d[12..]); cx.add_str(&RL_DATA, b, 12, n - 12, &t); } }
        // Control bytes travel as TCP urgent data, usually alone.
        5 if n == 1 && matches!(b.u8(0)?, 2 | 0x10 | 0x20 | 0x80) => { let c = b.u8(n - 1)?; info_add!(cx, "Control Message ({})", RL_CONTROL_MESSAGE.lookup(c as u64).unwrap_or("Unknown")); cx.be(&RL_CONTROL_MESSAGE, b, 0, 1)?; }
        _ => { let t = esc(b.d); info_add!(cx, "Data: {}", &t[..t.len().min(160)]); cx.add_str(&RL_DATA, b, 0, n, &t); }
    }
    Ok(())
}
#[derive(Default)]
struct Rsh { client: Option<u8>, done: bool, user: String }
impl Decoder for Rsh {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let c = *self.client.get_or_insert(cx.dir) == cx.dir; if !c || self.done { cx.meta.kv.push((&RL_K, Val::U(if c { 2 } else { 3 }))); if !self.user.is_empty() { cx.meta.kv.push((&RL_U, Val::S(self.user.as_str().into()))); } return Frame::Pdu(d.len()); }
        let mut p = 0; for i in 0..4 { match memchr::memchr(0, &d[p..]) { Some(e) => { if i == 0 && !d[..e].iter().all(u8::is_ascii_digit) { return Frame::Reject; } if i == 2 { self.user = String::from_utf8_lossy(&d[p..p + e]).into_owned(); } p += e + 1; } None => return if d.len() > 4096 { Frame::Reject } else { Frame::Need(d.len() + 1) } } } self.done = true; cx.meta.kv.push((&RL_K, Val::U(1))); Frame::Pdu(p)
    }
}
fn rsh<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RS, b, b.len()); let kv = Kv::of(cx); info!(cx, ""); if let Some(u) = kv.s(&RL_U) { info_add!(cx, "Server username:{u} "); }
    match kv.u(&RL_K) { Some(1) => { info!(cx, "Session Establishment"); let (_, o) = cx.cstr(&RS_STDERR_PORT, b, 0)?; let o = o + cx.cstr(&RS_CLIENT_USERNAME, b, o)?.1; let o = o + cx.cstr(&RS_SERVER_USERNAME, b, o)?.1; cx.cstr(&RS_COMMAND, b, o)?; } Some(2) => { info_add!(cx, "Client -> Server data"); cx.bytes(&RS_CLIENT_SERVER_DATA, b, 0, b.len())?; } _ => { info_add!(cx, "Server -> Client Data"); cx.bytes(&RS_SERVER_CLIENT_DATA, b, 0, b.len())?; } } Ok(())
}

// ---- Gearman ----
fn gm_one(d: &[u8]) -> Option<usize> { if d[0] != 0 { return match line(d) { Some((_, n)) => Some(n), None if d.len() > 4096 => Some(0), None => None }; } if d.len() < 12 { return None; } if &d[1..4] != b"REQ" && &d[1..4] != b"RES" { return Some(0); } be32(d, 8).map(|n| if n < 64 << 20 { n as usize + 12 } else { 0 }) }
fn gearman<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() {
        let n = gm_one(&b.d[o..]).filter(|n| *n > 0).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, n); cx.layer(&GM, p, n); if o > 0 { info_add!(cx, ", "); } o += n;
        if p.u8(0)? != 0 {
            let (l, _) = line(p.d).unwrap_or((p.d, n)); let s = String::from_utf8_lossy(l); info_add!(cx, "[MGR] {}", esc(l)); let w = s.split([' ', '\t']).next().unwrap_or(""); if matches!(w, "workers" | "status" | "maxqueue" | "shutdown" | "version") { cx.str(&GM_MGR_CMD, p, 0, w.len())?; } else { text!(cx, p, 0, n, "{}", esc(p.d)); } continue;
        }
        let m = if p.d[3] == b'Q' { "REQ" } else { "RES" }; let t = p.be32(4)?; let z = p.be32(8)? as usize; let nm = GM_PKT_TYPE.lookup(t as u64); let w = nm.map_or_else(|| format!("Unknown (0x{t:08x})"), str::to_string); info_add!(cx, "[{m}] {w}({t}) LEN={z}"); text!(cx, p, 0, n, "[{m}] {w}({t}) LEN={z}"); cx.open(); cx.str(&GM_MAGIC_CODE, p, 1, 3)?; cx.be(&GM_PKT_TYPE, p, 4, 4)?; cx.be(&GM_DATA_SIZE, p, 8, 4)?;
        if z > 0 {
            let e = p.find(12, 0).unwrap_or(n).min(n); cx.str(&GM_DATA_CONTENT, p, 12, e - 12)?; cx.open();
            const SUBMIT: &[&Field] = &[&GM_FUNC_NAME, &GM_UNIQ_ID, &GM_FUNC_ARG];
            let fs: &[&'static Field] = match t { 1 | 2 => &[&GM_FUNC_NAME], 23 => &[&GM_FUNC_NAME, &GM_TIMEOUT_VALUE], 7 | 18 | 21 | 32..=34 => SUBMIT, 8 | 14 | 15 => &[&GM_JOB_HANDLE], 11 => &[&GM_JOB_HANDLE, &GM_FUNC_NAME, &GM_FUNC_ARG], 12 => &[&GM_JOB_HANDLE, &GM_NUMERATOR, &GM_DENOMINATOR], 13 | 25 | 28 | 29 => &[&GM_JOB_HANDLE, &GM_FUNC_RESULT], 16 | 17 => &[&GM_ECHO_TEXT], 26 | 27 => &[&GM_OPT_NAME], 19 => &[&GM_ERR_CODE, &GM_ERR_TEXT], 20 => &[&GM_JOB_HANDLE, &GM_JOB_KNOWN, &GM_JOB_RUNNING, &GM_NUMERATOR, &GM_DENOMINATOR], 22 => &[&GM_CLIENT_ID], 31 => &[&GM_JOB_HANDLE, &GM_FUNC_NAME, &GM_UNIQ_ID, &GM_FUNC_ARG], 40 => &[&GM_JOB_HANDLE, &GM_FUNC_NAME, &GM_UNIQ_ID, &GM_REDUCER, &GM_FUNC_ARG], 41 => &[&GM_UNIQ_ID], 42 => &[&GM_UNIQ_ID, &GM_JOB_KNOWN, &GM_JOB_RUNNING, &GM_NUMERATOR, &GM_DENOMINATOR, &GM_CLIENT_COUNT],
                35 => &[&GM_FUNC_NAME, &GM_UNIQ_ID, &GM_SUBMIT_JOB_SCHED_MINUTE, &GM_SUBMIT_JOB_SCHED_HOUR, &GM_SUBMIT_JOB_SCHED_DAY_OF_MONTH, &GM_SUBMIT_JOB_SCHED_MONTH, &GM_SUBMIT_JOB_SCHED_DAY_OF_WEEK, &GM_FUNC_ARG], 36 => &[&GM_FUNC_NAME, &GM_UNIQ_ID, &GM_SUBMIT_JOB_EPOCH_TIME, &GM_FUNC_ARG], 37 | 38 => &[&GM_FUNC_NAME, &GM_UNIQ_ID, &GM_REDUCER, &GM_FUNC_ARG], _ => &[] };
            let mut q = 12; for (i, f) in fs.iter().enumerate() { if q > n { break; } let e = if i + 1 == fs.len() { n } else { p.find(q, 0).unwrap_or(n) }; cx.str(f, p, q, e - q)?; q = e + 1; } cx.close();
        }
        if nm.is_none() { cx.add(&GM_PKT_TYPE_UNKNOWN, p, 4, 4, Value::None); } cx.close();
    }
    Ok(())
}

// ---- HL7 ----
fn h7seg(s: &str) -> &'static str { match s { "MSH" => "Message Header", "EVN" => "Event Type", "PID" => "Patient Identification", "PD1" => "Patient Additional Demographic", "PV1" => "Patient Visit", "PV2" => "Patient Visit - Additional Information", "NK1" => "Next of Kin - Associated Parties", "AL1" => "Patient Allergy Information", "DG1" => "Diagnosis", "GT1" => "Guarantor", "IN1" => "Insurance", "IN2" => "Insurance Additional Information", "OBX" => "Observation/Result", "OBR" => "Observation Request", "ORC" => "Common Order", "NTE" => "Notes and Comments", "MSA" => "Message Acknowledgment", "ERR" => "Error", "TXA" => "Transcription Document Header", "SPM" => "Specimen", "SCH" => "Scheduling Activity Information", "RXE" => "Pharmacy/Treatment Encoded Order", "RXA" => "Pharmacy/Treatment Administration", "RXO" => "Pharmacy/Treatment Order", "RXR" => "Pharmacy/Treatment Route", "QRF" => "Original style query filter", "QRD" => "Original-Style Query Definition", "FT1" => "Financial Transaction", "DB1" => "Disability", "ARQ" => "Appointment Request", "PR1" => "Procedures", "ROL" => "Role", "MRG" => "Merge Patient Information", "AIS" => "Appointment Information", "AIP" => "Appointment Information - Personnel Resource", "AIL" => "Appointment Information - Location Resource", "RGS" => "Resource Group", "DSC" => "Continuation Pointer", "FHS" => "File Header", "BHS" => "Batch Header", "QPD" => "Query Parameter Definition", "RCP" => "Response Control Parameter", _ => "Unknown Segment" } }
fn h7type(s: &str) -> &'static str { match s { "ACK" => "General acknowledgment", "ADT" => "Admit Discharge Transfer", "ORM" => "Order", "ORU" => "Unsolicited transmission of an observation", "VXU" => "Unsolicited vaccination record update", "SIU" => "Schedule information unsolicited", "QRY" => "Query, original mode", "RDE" => "Pharmacy/treatment encoded order", "MDM" => "Medical document management", "DFT" => "Detail financial transactions", "BAR" => "Add/change billing account", "ORR" => "General order response message response to any ORM", "MFN" => "Master files notification", "RAS" => "Pharmacy/treatment administration", "OMP" => "Pharmacy/treatment order", _ => "Unknown" } }
fn h7event(s: &str) -> &'static str { match s { "A01" => "Admit/visit notification", "A02" => "Transfer a patient", "A03" => "Discharge/end visit", "A04" => "Register a patient", "A05" => "Pre-admit a patient", "A06" => "Change an outpatient to an inpatient", "A07" => "Change an inpatient to an outpatient", "A08" => "Update patient information", "A09" => "Patient departing - tracking", "A10" => "Patient arriving - tracking", "A11" => "Cancel admit/visit notification", "A12" => "Cancel transfer", "A13" => "Cancel discharge/end visit", "A18" => "Merge patient information", "A19" => "Patient query", "A28" => "Add person information", "A31" => "Update person information", "A34" => "Merge patient information - patient ID only", "A40" => "Merge patient - patient identifier list", "O01" => "Order message", "R01" => "Unsolicited transmission of an observation message", "S12" => "Notification of new appointment booking", "S13" => "Notification of appointment rescheduling", "S14" => "Notification of appointment modification", "S15" => "Notification of appointment cancellation", "T01" => "Original document notification", "T02" => "Original document notification and content", "V04" => "Unsolicited vaccination record update", "P03" => "Post detail financial transaction", _ => "Unknown" } }
fn hl7<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() {
        let n = memchr::memmem::find(&b.d[o..], b"\x1c\r").map_or(b.len() - o, |i| i + 2); let p = b.sub(o, n); let l = cx.layer(&H7, p, n); if o > 0 { info_add!(cx, ", "); } o += n;
        let sep = p.u8(4)?; let e = p.d.strip_suffix(b"\x1c\r").map_or(n, <[u8]>::len); let hd = p.d[1..e].split(|c| *c == b'\r').next().unwrap_or(b""); let cs = hd.get(4).copied().unwrap_or(b'^');
        // MSH-9 holds type^event; its separators are fields 1 and 2.
        let mut at = 1; let mut f9 = (0, 0); for (i, w) in hd.split(|c| *c == sep).enumerate() { if i == 8 { f9 = (at, w.len()); } at += w.len() + 1; } let t = p.bytes(f9.0, f9.1)?; let tl = t.iter().position(|c| *c == cs).unwrap_or(t.len()); let ev = t.get(tl + 1..).map(|r| r.split(|c| *c == cs).next().unwrap_or(b"")).unwrap_or(b"");
        let (ts, es) = (String::from_utf8_lossy(&t[..tl]).into_owned(), String::from_utf8_lossy(ev).into_owned()); info_add!(cx, "{ts}"); label!(cx, l, "Health Level Seven, Type: {}", h7type(&ts)); if !es.is_empty() { info_add!(cx, " ({es})"); append!(cx, l, ", Event: {}", h7event(&es)); }
        cx.str(&H7_MESSAGE_TYPE, p, f9.0, tl)?; if !es.is_empty() { cx.str(&H7_EVENT_TYPE, p, f9.0 + tl + 1, ev.len())?; }
        let mut q = 1;
        while q < e {
            let z = p.d[q..e].iter().position(|c| *c == b'\r').unwrap_or(e - q); if z == 0 { q += 1; continue; } let s = &p.d[q..q + z]; let id = String::from_utf8_lossy(&s[..z.min(3)]).into_owned(); let k = cx.str(&H7_SEGMENT, p, q, z).map(|_| cx.nodes.len().wrapping_sub(1))?; if cx.full() { label!(cx, k, "{id} ({})", h7seg(&id)); }
            cx.open(); let mut w = q; for (i, f) in s.split(|c| *c == sep).enumerate() { if !f.is_empty() { cx.str(&H7_FIELD, p, w, f.len())?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "field {}: {}", i + 1, String::from_utf8_lossy(f)); } } w += f.len() + 1; } cx.close(); q += z + 1;
        }
    }
    Ok(())
}

// ---- FIX ----
fn fix_one(d: &[u8]) -> Option<usize> {
    if d.len() < 2 { return None; } if !d.starts_with(b"8=") { return Some(d.len()); } let e = memchr::memchr(1, d)?; let r = &d[e + 1..]; if r.len() < 2 { return None; } if !r.starts_with(b"9=") { return Some(d.len()); }
    let f = memchr::memchr(1, r)?; let n: usize = std::str::from_utf8(&r[2..f]).ok().and_then(|s| s.parse().ok()).filter(|n| *n < 16 << 20).unwrap_or(usize::MAX); if n == usize::MAX { return Some(d.len()); } Some(e + 1 + f + 1 + n + 7)
}
const TAGS: &[(u16, &Field)] = &[(1, &FX_ACCOUNT), (2, &FX_ADVID), (6, &FX_AVGPX), (7, &FX_BEGINSEQNO), (8, &FX_BEGINSTRING), (9, &FX_BODYLENGTH), (10, &FX_CHECKSUM), (11, &FX_CLORDID), (12, &FX_COMMISSION), (13, &FX_COMMTYPE), (14, &FX_CUMQTY), (15, &FX_CURRENCY), (16, &FX_ENDSEQNO), (17, &FX_EXECID), (18, &FX_EXECINST), (19, &FX_EXECREFID), (20, &FX_EXECTRANSTYPE), (21, &FX_HANDLINST), (22, &FX_SECURITYIDSOURCE), (30, &FX_LASTMKT), (31, &FX_LASTPX), (32, &FX_LASTQTY), (33, &FX_NOLINESOFTEXT), (34, &FX_MSGSEQNUM), (35, &FX_MSGTYPE), (36, &FX_NEWSEQNO), (37, &FX_ORDERID), (38, &FX_ORDERQTY), (39, &FX_ORDSTATUS), (40, &FX_ORDTYPE), (41, &FX_ORIGCLORDID), (42, &FX_ORIGTIME), (43, &FX_POSSDUPFLAG), (44, &FX_PRICE), (45, &FX_REFSEQNUM), (47, &FX_RULE80A), (48, &FX_SECURITYID), (49, &FX_SENDERCOMPID), (50, &FX_SENDERSUBID), (52, &FX_SENDINGTIME), (53, &FX_QUANTITY), (54, &FX_SIDE), (55, &FX_SYMBOL), (56, &FX_TARGETCOMPID), (57, &FX_TARGETSUBID), (58, &FX_TEXT), (59, &FX_TIMEINFORCE), (60, &FX_TRANSACTTIME), (61, &FX_URGENCY), (62, &FX_VALIDUNTILTIME), (63, &FX_SETTLTYPE), (64, &FX_SETTLDATE), (65, &FX_SYMBOLSFX), (66, &FX_LISTID), (70, &FX_ALLOCID), (71, &FX_ALLOCTRANSTYPE), (73, &FX_NOORDERS), (75, &FX_TRADEDATE), (76, &FX_EXECBROKER), (77, &FX_POSITIONEFFECT), (78, &FX_NOALLOCS), (79, &FX_ALLOCACCOUNT), (80, &FX_ALLOCQTY), (89, &FX_SIGNATURE), (90, &FX_SECUREDATALEN), (91, &FX_SECUREDATA), (93, &FX_SIGNATURELENGTH), (95, &FX_RAWDATALENGTH), (96, &FX_RAWDATA), (97, &FX_POSSRESEND), (98, &FX_ENCRYPTMETHOD), (99, &FX_STOPPX), (100, &FX_EXDESTINATION), (102, &FX_CXLREJREASON), (103, &FX_ORDREJREASON), (106, &FX_ISSUER), (107, &FX_SECURITYDESC), (108, &FX_HEARTBTINT), (110, &FX_MINQTY), (111, &FX_MAXFLOOR), (112, &FX_TESTREQID), (115, &FX_ONBEHALFOFCOMPID), (116, &FX_ONBEHALFOFSUBID), (117, &FX_QUOTEID), (118, &FX_NETMONEY), (119, &FX_SETTLCURRAMT), (120, &FX_SETTLCURRENCY), (122, &FX_ORIGSENDINGTIME), (123, &FX_GAPFILLFLAG), (126, &FX_EXPIRETIME), (128, &FX_DELIVERTOCOMPID), (129, &FX_DELIVERTOSUBID), (131, &FX_QUOTEREQID), (132, &FX_BIDPX), (133, &FX_OFFERPX), (134, &FX_BIDSIZE), (135, &FX_OFFERSIZE), (136, &FX_NOMISCFEES), (140, &FX_PREVCLOSEPX), (141, &FX_RESETSEQNUMFLAG), (142, &FX_SENDERLOCATIONID), (143, &FX_TARGETLOCATIONID), (146, &FX_NORELATEDSYM), (148, &FX_HEADLINE), (150, &FX_EXECTYPE), (151, &FX_LEAVESQTY), (167, &FX_SECURITYTYPE), (198, &FX_SECONDARYORDERID), (200, &FX_MATURITYMONTHYEAR), (201, &FX_PUTORCALL), (202, &FX_STRIKEPRICE), (207, &FX_SECURITYEXCHANGE), (231, &FX_CONTRACTMULTIPLIER), (262, &FX_MDREQID), (263, &FX_SUBSCRIPTIONREQUESTTYPE), (264, &FX_MARKETDEPTH), (265, &FX_MDUPDATETYPE), (267, &FX_NOMDENTRYTYPES), (268, &FX_NOMDENTRIES), (269, &FX_MDENTRYTYPE), (270, &FX_MDENTRYPX), (271, &FX_MDENTRYSIZE), (272, &FX_MDENTRYDATE), (273, &FX_MDENTRYTIME), (278, &FX_MDENTRYID), (279, &FX_MDUPDATEACTION), (280, &FX_MDENTRYREFID), (290, &FX_MDENTRYPOSITIONNO), (320, &FX_SECURITYREQID), (336, &FX_TRADINGSESSIONID), (340, &FX_TRADSESSTATUS), (354, &FX_ENCODEDTEXTLEN), (355, &FX_ENCODEDTEXT), (369, &FX_LASTMSGSEQNUMPROCESSED), (371, &FX_REFTAGID), (372, &FX_REFMSGTYPE), (373, &FX_SESSIONREJECTREASON), (375, &FX_CONTRABROKER), (378, &FX_EXECRESTATEMENTREASON), (379, &FX_BUSINESSREJECTREFID), (380, &FX_BUSINESSREJECTREASON), (382, &FX_NOCONTRABROKERS), (383, &FX_MAXMESSAGESIZE), (384, &FX_NOMSGTYPES), (385, &FX_MSGDIRECTION), (421, &FX_COUNTRY), (423, &FX_PRICETYPE), (434, &FX_CXLREJRESPONSETO), (447, &FX_PARTYIDSOURCE), (448, &FX_PARTYID), (452, &FX_PARTYROLE), (453, &FX_NOPARTYIDS), (454, &FX_NOSECURITYALTID), (461, &FX_CFICODE), (526, &FX_SECONDARYCLORDID), (528, &FX_ORDERCAPACITY), (552, &FX_NOSIDES), (553, &FX_USERNAME), (554, &FX_PASSWORD), (555, &FX_NOLEGS), (571, &FX_TRADEREPORTID), (581, &FX_ACCOUNTTYPE), (625, &FX_TRADINGSESSIONSUBID), (660, &FX_ACCTIDSOURCE), (789, &FX_NEXTEXPECTEDMSGSEQNUM), (880, &FX_TRDMATCHID), (1128, &FX_APPLVERID), (1137, &FX_DEFAULTAPPLVERID)];
fn mtype(s: &str) -> &'static str { match s { "0" => "Heartbeat", "1" => "TestRequest", "2" => "ResendRequest", "3" => "Reject", "4" => "SequenceReset", "5" => "Logout", "6" => "IOI", "7" => "Advertisement", "8" => "ExecutionReport", "9" => "OrderCancelReject", "A" => "Logon", "B" => "News", "C" => "Email", "D" => "NewOrderSingle", "E" => "NewOrderList", "F" => "OrderCancelRequest", "G" => "OrderCancelReplaceRequest", "H" => "OrderStatusRequest", "J" => "AllocationInstruction", "K" => "ListCancelRequest", "L" => "ListExecute", "M" => "ListStatusRequest", "N" => "ListStatus", "P" => "AllocationInstructionAck", "Q" => "DontKnowTrade", "R" => "QuoteRequest", "S" => "Quote", "T" => "SettlementInstructions", "V" => "MarketDataRequest", "W" => "MarketDataSnapshotFullRefresh", "X" => "MarketDataIncrementalRefresh", "Y" => "MarketDataRequestReject", "Z" => "QuoteCancel", "a" => "QuoteStatusRequest", "b" => "MassQuoteAcknowledgement", "c" => "SecurityDefinitionRequest", "d" => "SecurityDefinition", "e" => "SecurityStatusRequest", "f" => "SecurityStatus", "g" => "TradingSessionStatusRequest", "h" => "TradingSessionStatus", "i" => "MassQuote", "j" => "BusinessMessageReject", "k" => "BidRequest", "l" => "BidResponse", "m" => "ListStrikePrice", "q" => "OrderMassCancelRequest", "r" => "OrderMassCancelReport", "s" => "NewOrderCross", "x" => "SecurityListRequest", "y" => "SecurityList", "AB" => "NewOrderMultileg", "AD" => "TradeCaptureReportRequest", "AE" => "TradeCaptureReport", "AF" => "OrderMassStatusRequest", "AN" => "RequestForPositions", "AP" => "PositionReport", "BE" => "UserRequest", "BF" => "UserResponse", _ => "Unknown" } }
fn fix<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() {
        let n = fix_one(&b.d[o..]).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, n); cx.layer(&FX, p, n); if o > 0 { info_add!(cx, ", "); } o += n; if !p.d.starts_with(b"8=") { info_add!(cx, "[FIX continuation]"); cx.data(p); continue; }
        let mut q = 0; let mut named = false;
        while q < n {
            let e = p.find(q, 1).unwrap_or(n); let Some(i) = p.find(q, b'=').filter(|i| *i < e) else { text!(cx, p, q, e - q, "{}", esc(&p.d[q..e])); q = e + 1; continue }; let tag = std::str::from_utf8(&p.d[q..i]).ok().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0); let v = String::from_utf8_lossy(&p.d[i + 1..e]).into_owned();
            let Ok(k) = TAGS.binary_search_by_key(&tag, |t| t.0) else { text!(cx, p, q, e - q, "{tag}: {v} (unknown field)"); q = e + 1; continue }; let f = TAGS[k].1; let l = cx.add_str(f, p, q, e - q, &v); label!(cx, l, "{} ({tag}): {v}", f.label);
            if tag == 35 && !named { named = true; info_add!(cx, "{}", mtype(&v)); append!(cx, l, " ({})", mtype(&v)); }
            if tag == 10 { let s = p.d[..q].iter().fold(0u8, |a, c| a.wrapping_add(*c)); let ok = v.parse::<u16>() == Ok(s as u16); if ok { append!(cx, l, " [correct]"); } else { append!(cx, l, " [incorrect should be {s:03}]"); } cx.open(); cx.gen(&FX_CHECKSUM_GOOD, Value::B(ok)); cx.gen(&FX_CHECKSUM_BAD, Value::B(!ok)); cx.close(); }
            q = e + 1;
        }
    }
    Ok(())
}

// ---- IPP (the body of an HTTP message of type application/ipp) ----
fn ipp_type(t: u8) -> &'static str { match t { 0x21 => "integer", 0x22 => "boolean", 0x23 => "enum", 0x30 => "octetString", 0x31 => "dateTime", 0x32 => "resolution", 0x33 => "rangeOfInteger", 0x34 => "begCollection", 0x35 => "textWithLanguage", 0x36 => "nameWithLanguage", 0x37 => "endCollection", 0x41 => "textWithoutLanguage", 0x42 => "nameWithoutLanguage", 0x44 => "keyword", 0x45 => "uri", 0x46 => "uriScheme", 0x47 => "charset", 0x48 => "naturalLanguage", 0x49 => "mimeMediaType", 0x4a => "memberAttrName", 0x10..=0x1f => "out-of-band", _ => "unknown" } }
fn ipp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&IP, b, b.len()); let code = b.be16(2)?; let server = cx.stream.map(|s| if cx.dir == 0 { (s.a.1, s.b.1) } else { (s.b.1, s.a.1) }); let rq = server.map_or(IP_OPERATION_ID.lookup(code as u64).is_some(), |(s, d)| d < s);
    let k = cx.be(&IP_VERSION, b, 0, 2)?; if cx.full() { let n = cx.nodes.len() - 1; label!(cx, n, "version: {}.{}", k >> 8, k & 255); }
    if rq { cx.be(&IP_OPERATION_ID, b, 2, 2)?; match IP_OPERATION_ID.lookup(code as u64) { Some(s) => info!(cx, "IPP Request ({s})"), None => info!(cx, "IPP Request (0x{code:04x})") } } else { cx.be(&IP_STATUS_CODE, b, 2, 2)?; match IP_STATUS_CODE.lookup(code as u64) { Some(s) => info!(cx, "IPP Response ({s})"), None => info!(cx, "IPP Response (0x{code:04x})") } }
    cx.be(&IP_REQUEST_ID, b, 4, 4)?; let mut o = 8; let (mut grp, mut attr) = (false, false); let mut name = String::new(); let mut coll = 0;
    while o < b.len() {
        let t = b.u8(o)?;
        if t < 0x10 {
            if attr { cx.close(); attr = false; } if grp { cx.close(); } text!(cx, b, o, 1, "{}", match t { 1 => "operation-attributes-tag", 2 => "job-attributes-tag", 3 => "end-of-attributes-tag", 4 => "printer-attributes-tag", 5 => "unsupported-attributes-tag", 6 => "subscription-attributes-tag", 7 => "event-notification-attributes-tag", 8 => "resource-attributes-tag", 9 => "document-attributes-tag", 10 => "system-attributes-tag", _ => "reserved-tag" });
            o += 1; if t == 3 { if o < b.len() { cx.data(b.at(o)); } break; } cx.open(); grp = true; continue;
        }
        let nl = b.be16(o + 1)? as usize; let vl = b.be16(o + 3 + nl)? as usize; let v = o + 5 + nl; let val = b.bytes(v, vl)?;
        if nl > 0 && coll == 0 { if attr { cx.close(); } name = String::from_utf8_lossy(b.bytes(o + 3, nl)?).into_owned(); text!(cx, b, o, v + vl - o, "{name} ({})", ipp_type(t)); cx.open(); attr = true; cx.str(&IP_NAME, b, o + 3, nl)?; }
        let tn = ipp_type(t);
        match t {
            0x21 if vl == 4 => { cx.be_i(&IP_INTEGER_VALUE, b, v, 4)?; } 0x23 if vl == 4 => { let e = cx.be_i(&IP_ENUM_VALUE, b, v, 4)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{name}: {e}"); } } 0x22 if vl == 1 => { cx.add(&IP_BOOLEAN_VALUE, b, v, 1, Value::B(val[0] != 0)); }
            0x33 if vl == 8 => { cx.bytes(&IP_RANGEOFINTEGER_VALUE, b, v, 8)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "rangeOfInteger value: {}-{}", b.be32(v)? as i32, b.be32(v + 4)? as i32); } }
            0x32 if vl == 9 => { cx.bytes(&IP_RESOLUTION_VALUE, b, v, 9)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "resolution value: {}x{}{}", b.be32(v)?, b.be32(v + 4)?, match val[8] { 3 => "dpi", 4 => "dpcm", _ => "unknown" }); } }
            0x31 if vl == 11 => { cx.bytes(&IP_DATETIME_VALUE, b, v, 11)?; if cx.full() { let k = cx.nodes.len() - 1; let d = val; label!(cx, k, "dateTime value: {:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{}{}{:02}{:02}", b.be16(v)?, d[2], d[3], d[4], d[5], d[6], d[7], d[8] as char, d[9], d[10]); } }
            0x30 => { cx.str(&IP_OCTETSTRING_VALUE, b, v, vl)?; } 0x10..=0x1f => { cx.add(&IP_OUTOFBAND_VALUE, b, o, 1, Value::U(t as u64)); }
            0x34 => { text!(cx, b, o, v + vl - o, "collection"); cx.open(); coll += 1; } 0x37 => { if coll > 0 { coll -= 1; cx.close(); } } 0x4a => { name = String::from_utf8_lossy(val).into_owned(); cx.str(&IP_MEMBERATTRNAME, b, v, vl)?; }
            0x35 | 0x36 if vl >= 4 => { let l = b.be16(v)? as usize; let n = b.be16(v + 2 + l)? as usize; cx.str(&IP_CHARSTRING_VALUE, b, v + 4 + l, n)?; if cx.full() { let k = cx.nodes.len() - 1; let lang = String::from_utf8_lossy(b.bytes(v + 2, l)?).into_owned(); let s = String::from_utf8_lossy(b.bytes(v + 4 + l, n)?).into_owned(); label!(cx, k, "{tn} value: {s} ({lang})"); } }
            0x40..=0x5f => { let s = cx.str(&IP_CHARSTRING_VALUE, b, v, vl)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{tn} value: {s}"); } } _ => { cx.bytes(&IP_UNKNOWN_VALUE, b, v, vl)?; }
        }
        if coll > 24 { return Err(Short); } o = v + vl;
    }
    Ok(())
}

// ---- ADB ----
fn is_adb(d: &[u8]) -> bool { d.len() >= 24 && le32(d, 0).zip(le32(d, 20)).is_some_and(|(c, m)| c ^ m == u32::MAX && AD_COMMAND.lookup(c as u64).is_some()) }
fn adb<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&AD, b, b.len()); let c = cx.le(&AD_COMMAND, b, 0, 4)? as u32; let (a0, a1, n) = (b.le32(4)?, b.le32(8)?, b.le32(12)? as usize); let nm = AD_COMMAND.lookup(c as u64).unwrap_or("Unknown"); info!(cx, "{nm}");
    let (f0, f1): (&'static Field, &'static Field) = match c { 0x4e584e43 => (&AD_VERSION, &AD_MAX_DATA), 0x48545541 => (&AD_AUTH_TYPE, &AD_ZERO), 0x434e5953 => (&AD_ONLINE, &AD_SEQUENCE), 0x4e45504f => (&AD_LOCAL_ID, &AD_ZERO), 0x59414b4f | 0x45545257 | 0x45534c43 => (&AD_LOCAL_ID, &AD_REMOTE_ID), _ => (&AD_ARGUMENT_0, &AD_ARGUMENT_1) };
    for (f, o) in [(f0, 4), (f1, 8)] { if f.ty == Ty::Bool { let v = b.le32(o)?; cx.add(f, b, o, 4, Value::B(v != 0)); } else { cx.le(f, b, o, 4)?; } } if matches!(c, 0x59414b4f | 0x45545257 | 0x45534c43 | 0x4e45504f) { info_add!(cx, "(local={a0}, remote={a1})"); } cx.le(&AD_DATA_LENGTH, b, 12, 4)?; let ck = cx.le(&AD_DATA_CRC32, b, 16, 4)?; cx.le(&AD_MAGIC, b, 20, 4)?;
    if n > 0 { let p = b.sub(24, n); let s = p.d.iter().fold(0u32, |a, c| a.wrapping_add(*c as u32)); if ck != 0 && ck as u32 != s { cx.add(&AD_EXPERT_CRC_ERROR, b, 16, 4, Value::None); } match c { 0x4e45504f => { let (s, _) = cx.cstr(&AD_SERVICE, p, 0)?; info_add!(cx, " {s}"); } 0x4e584e43 => { let z = p.d.iter().position(|c| *c == 0).unwrap_or(n); let s = cx.str(&AD_CONNECTION_INFO, p, 0, z)?; info_add!(cx, " {s}"); } _ => { cx.add(&AD_DATA, p, 0, n, Value::None); cx.open(); cx.data(p); cx.close(); } } } Ok(())
}

// ---- RTMP ----
#[derive(Default, Clone)]
struct Chunk { ts: u32, delta: u32, len: usize, ty: u8, sid: u32, ext: bool, got: Vec<u8> }
struct Rdir { st: u8, size: usize, ch: hashbrown::HashMap<u32, Chunk> }
impl Default for Rdir { fn default() -> Self { Rdir { st: 0, size: 128, ch: Default::default() } } }
#[derive(Default)]
struct Rtmp { client: Option<u8>, d: [Rdir; 2] }
/// Chunk header at the start of `d`: format, chunk stream, its size, whether it has an extended timestamp.
fn rt_head(d: &[u8], ch: &hashbrown::HashMap<u32, Chunk>) -> Option<(u8, u32, usize, bool)> {
    let f = d.first()? >> 6; let (cs, b) = match d[0] & 63 { 0 => (*d.get(1)? as u32 + 64, 2), 1 => (*d.get(1)? as u32 + *d.get(2)? as u32 * 256 + 64, 3), c => (c as u32, 1) }; let h = b + [11, 7, 3, 0][f as usize];
    let ext = if f == 3 { ch.get(&cs).is_some_and(|c| c.ext) } else { d.get(b..b + 3)? == [0xff; 3] }; let h = h + 4 * ext as usize; if d.len() < h { return None; } Some((f, cs, h, ext))
}
impl Decoder for Rtmp {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let c = *self.client.get_or_insert(cx.dir) == cx.dir; let me = &mut self.d[cx.dir as usize & 1];
        if me.st < 2 { let n = match (me.st, c) { (0, true) => { if d[0] != 3 { return Frame::Reject; } 1537 } (0, false) => { if d[0] != 3 { return Frame::Reject; } 3073 } (_, true) => 1536, _ => 0 }; if d.len() < n { return Frame::Need(n); } let k = match (me.st, c) { (0, true) => 1, (0, false) => 2, _ => 3 }; me.st = if k == 1 { 1 } else { 2 }; cx.meta.kv.push((&RT_K, Val::U(k))); return Frame::Pdu(n); }
        let Some((f, cs, h, ext)) = rt_head(d, &me.ch) else { return Frame::Need(d.len() + 1) }; let b24 = |o: usize| (d[o] as u32) << 16 | (d[o + 1] as u32) << 8 | d[o + 2] as u32; let b = match d[0] & 63 { 0 => 2, 1 => 3, _ => 1 };
        if me.ch.len() > 256 { return Frame::Reject; } let e = me.ch.entry(cs).or_default(); let fresh = e.got.is_empty(); let mut nw = Chunk { got: vec![], ..e.clone() };
        if f < 3 { let t = if ext { be32(d, h - 4).unwrap_or(0) } else { b24(b) }; nw.ext = ext; if f == 0 { nw.ts = t; nw.delta = 0; } else { nw.delta = t; nw.ts = nw.ts.wrapping_add(t); } if f < 2 { nw.len = b24(b + 3) as usize; nw.ty = d[b + 6]; } if f == 0 { nw.sid = le32(d, b + 7).unwrap_or(0); } } else if fresh { nw.ts = nw.ts.wrapping_add(nw.delta); }
        if nw.ty == 0 || nw.ty > 22 { return Frame::Reject; }
        let kv = &mut cx.meta.kv; for (f, v) in [(&RT_K, 10), (&RT_TY, nw.ty as u64), (&RT_HL, h as u64), (&RT_CS, me.size as u64), (&RT_SZ, nw.len as u64), (&RT_TS, nw.ts as u64), (&RT_SI, nw.sid as u64)] { kv.push((f, Val::U(v))); }
        if fresh || f < 3 { // whole message in one go, if no other chunk stream cuts in
            let (mut o, mut left) = (h, nw.len);
            loop {
                let n = left.min(me.size); if d.len() < o + n { let more = nw.len.saturating_sub(1) / me.size; return if nw.len > 16 << 20 { Frame::Reject } else { Frame::Need((h + nw.len + more).max(d.len() + 1).min(o + n + if left > n { 1 } else { 0 })) }; } o += n; left -= n;
                if left == 0 { if let (1, 4.., Some(v @ 1..)) = (nw.ty, nw.len, be32(d, h)) { me.size = (v as usize).min(16 << 20); } e.clone_from(&nw); return Frame::Pdu(o); }
                let Some(x) = d.get(o) else { return Frame::Need(o + 1) }; let xc = match x & 63 { 0 | 1 => u32::MAX, c => c as u32 }; if x >> 6 != 3 || xc != cs { break; } o += 1 + 4 * nw.ext as usize;
            }
        }
        // Interleaved: collect this chunk; the last one carries the whole message.
        let n = (nw.len - e.got.len().min(nw.len)).min(me.size); if d.len() < h + n { return Frame::Need(h + n); } let mut got = if f < 3 { vec![] } else { std::mem::take(&mut e.got) }; got.extend_from_slice(&d[h..h + n]);
        if got.len() >= nw.len { cx.meta.kv.push((&RT_BODY, Val::Y(got.into()))); } else { cx.meta.kv[0].1 = Val::U(11); nw.got = got; } *e = nw; Frame::Pdu(h + n)
    }
}
fn rtmp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = cx.layer(&RT, b, b.len()); let kv = Kv::of(cx); let g = |f| kv.u(f).unwrap_or(0) as usize;
    match g(&RT_K) {
        1 => { info!(cx, "Handshake C0+C1"); label!(cx, l, "Real Time Messaging Protocol (Handshake C0+C1)"); cx.bytes(&RT_HANDSHAKE_C0, b, 0, 1)?; cx.bytes(&RT_HANDSHAKE_C1, b, 1, 1536)?; return Ok(()); }
        2 => { info!(cx, "Handshake S0+S1+S2"); label!(cx, l, "Real Time Messaging Protocol (Handshake S0+S1+S2)"); cx.bytes(&RT_HANDSHAKE_S0, b, 0, 1)?; cx.bytes(&RT_HANDSHAKE_S1, b, 1, 1536)?; cx.bytes(&RT_HANDSHAKE_S2, b, 1537, 1536)?; return Ok(()); }
        3 => { info!(cx, "Handshake C2"); label!(cx, l, "Real Time Messaging Protocol (Handshake C2)"); cx.bytes(&RT_HANDSHAKE_C2, b, 0, 1536)?; return Ok(()); }
        0 => { info!(cx, "RTMP data"); cx.data(b); return Ok(()); } _ => {}
    }
    let (h, ty, size, sz) = (g(&RT_HL), g(&RT_TY) as u8, g(&RT_CS), g(&RT_SZ)); let nm = RT_HEADER_TYPEID.lookup(ty as u64).unwrap_or("Unknown"); info!(cx, "{nm}"); label!(cx, l, "Real Time Messaging Protocol ({nm})");
    text!(cx, b, 0, h, "RTMP Header"); cx.open(); let f = cx.bits(&RT_HEADER_FORMAT, b, 0, 1, 0xc0)?; let c = b.u8(0)? & 63; let bl = match c { 0 => 2, 1 => 3, _ => 1 }; if bl == 1 { cx.bits(&RT_HEADER_CSID, b, 0, 1, 0x3f)?; } else { let v = if bl == 2 { b.u8(1)? as u64 + 64 } else { b.le16(1)? as u64 + 64 }; cx.add(&RT_HEADER_CSID, b, 0, bl, Value::U(v)); }
    if f == 0 { cx.be(&RT_HEADER_TIMESTAMP, b, bl, 3)?; } else if f < 3 { cx.be(&RT_HEADER_TIMESTAMPDELTA, b, bl, 3)?; } if f < 3 && b.be24(bl)? == 0xffffff { cx.be(&RT_HEADER_ETS, b, h - 4, 4)?; } if f != 0 { cx.gen(&RT_HEADER_TIMESTAMP, Value::U(kv.u(&RT_TS).unwrap_or(0))); }
    if f < 2 { cx.be(&RT_HEADER_BODYSIZE, b, bl + 3, 3)?; cx.be(&RT_HEADER_TYPEID, b, bl + 6, 1)?; } else { cx.gen(&RT_HEADER_BODYSIZE, Value::U(sz as u64)); cx.gen(&RT_HEADER_TYPEID, Value::U(ty as u64)); } if f == 0 { cx.le(&RT_HEADER_STREAMID, b, bl + 7, 4)?; } else { cx.gen(&RT_HEADER_STREAMID, Value::U(kv.u(&RT_SI).unwrap_or(0))); } cx.close();
    if g(&RT_K) == 11 { info!(cx, "{nm} fragment"); cx.data(b.at(h)); return Ok(()); }
    let p = if let Some(Val::Y(v)) = kv.get(&RT_BODY) { cx.source_vec("Reassembled RTMP message", v) } else if sz > size { let ex = if f < 3 && b.be24(bl)? == 0xffffff { 4 } else { 0 }; let mut v = Vec::with_capacity(sz); let mut o = h; while v.len() < sz { let n = (sz - v.len()).min(size.max(1)); v.extend_from_slice(b.bytes(o, n)?); o += n + 1 + ex; } cx.source_vec("Unchunked RTMP message", &v) } else { b.sub(h, sz) };
    let n = p.len(); if n == 0 { return Ok(()); } text!(cx, p, 0, n, "RTMP Body"); cx.open();
    match ty {
        1 => { let v = cx.be(&RT_SCM_CHUNKSIZE, p, 0, 4)?; info_add!(cx, " {v}"); } 2 => { let v = cx.be(&RT_SCM_CSID, p, 0, 4)?; info_add!(cx, " {v}"); } 3 => { let v = cx.be(&RT_SCM_SEQ, p, 0, 4)?; info_add!(cx, " {v}"); } 5 => { let v = cx.be(&RT_SCM_WAS, p, 0, 4)?; info_add!(cx, " {v}"); }
        6 => { let v = cx.be(&RT_SCM_WAS, p, 0, 4)?; let t = cx.be(&RT_SCM_LIMITTYPE, p, 4, 1)?; match RT_SCM_LIMITTYPE.lookup(t) { Some(s) => info_add!(cx, " {v},{s}"), None => info_add!(cx, " {v},Unknown ({t})") } }
        4 => { let t = cx.be(&RT_UCM_EVENTTYPE, p, 0, 2)?; match RT_UCM_EVENTTYPE.lookup(t) { Some(s) => info!(cx, "{s}"), None => info!(cx, "User Control Message 0x{t:02x}") } if n >= 6 { let v = p.be32(2)?; if t == 3 && n >= 10 { info_add!(cx, " {v},{}ms", p.be32(6)?); } else if t < 5 && t != 3 { info_add!(cx, " {v}"); } text!(cx, p, 2, n - 2, "Event data: {v}"); } }
        8 => { let c = cx.be(&RT_AUDIO_CONTROL, p, 0, 1)?; let k = if c >> 4 == 9 { 5 } else { 1 }; if k == 1 { cx.open(); cx.bits(&RT_AUDIO_FORMAT, p, 0, 1, 0xf0)?; cx.bits(&RT_AUDIO_RATE, p, 0, 1, 0xc)?; cx.bits(&RT_AUDIO_SIZE, p, 0, 1, 2)?; cx.bits(&RT_AUDIO_TYPE, p, 0, 1, 1)?; cx.close(); } if n > k { cx.bytes(&RT_AUDIO_DATA, p, k, n - k)?; } }
        9 => { let c = cx.be(&RT_VIDEO_CONTROL, p, 0, 1)?; cx.open(); if c & 0x80 != 0 { cx.bits(&RT_VIDEO_IS_EX_HEADER, p, 0, 1, 0x80)?; cx.bits(&RT_VIDEO_TYPE, p, 0, 1, 0x70)?; cx.bits(&RT_VIDEO_PACKET_TYPE, p, 0, 1, 0xf)?; cx.close(); if n >= 5 && c & 15 != 6 { cx.str(&RT_VIDEO_FOURCC, p, 1, 4)?; if n > 5 { cx.bytes(&RT_VIDEO_DATA, p, 5, n - 5)?; } } } else { cx.bits(&RT_VIDEO_TYPE, p, 0, 1, 0x70)?; cx.bits(&RT_VIDEO_FORMAT, p, 0, 1, 0xf)?; cx.close(); if n > 1 { cx.bytes(&RT_VIDEO_DATA, p, 1, n - 1)?; } } }
        17 | 18 | 20 | 15 => {
            let mut o = if matches!(ty, 15 | 17) { 1 } else { 0 }; let cmd = p.u8(o)? == 2; let mut arg_at = usize::MAX; let mut name = String::new(); let mut i = 0; let mut arg = None;
            while o < n { let s = amf0_text(p, o); if i == 0 { name = s.unwrap_or_default(); arg_at = match name.as_str() { "connect" => 2, "_result" | "_error" | "releaseStream" | "FCPublish" | "FCUnpublish" | "publish" | "play" | "play2" => 3, "onStatus" | "onPlayStatus" if matches!(ty, 15 | 18) => 1, "onStatus" | "onPlayStatus" => 3, _ => usize::MAX }; } else if i == arg_at { arg = s; } o = amf0(cx, p, o, 0)?; i += 1; }
            if cmd && !name.is_empty() { let a = arg.filter(|a| !a.is_empty()).map(|a| format!("'{a}'")).unwrap_or_default(); info!(cx, "{name}({a})"); label!(cx, l, "Real Time Messaging Protocol ({nm} {name}({a}))"); }
        }
        22 => { let mut o = 0; while o + 11 <= n { let z = p.be24(o + 1)? as usize; text!(cx, p, o, 11 + z, "{}", RT_HEADER_TYPEID.lookup(p.u8(o)? as u64).unwrap_or("Tag")); cx.open(); cx.be(&RT_TAG_TYPE, p, o, 1)?; cx.be(&RT_TAG_DATASIZE, p, o + 1, 3)?; cx.be(&RT_TAG_TIMESTAMP, p, o + 4, 3)?; cx.be(&RT_TAG_ETS, p, o + 7, 1)?; cx.be(&RT_TAG_STREAMID, p, o + 8, 3)?; o += 11 + z; if o + 4 <= n { cx.be(&RT_TAG_TAGSIZE, p, o, 4)?; } o += 4; cx.close(); } }
        _ => cx.data(p),
    }
    cx.close(); Ok(())
}
/// What a command shows of an argument: a string, or an object's `code`/`app` member.
fn amf0_text(b: Buf, o: usize) -> Option<String> {
    let s = |o: usize| -> Option<(String, usize)> { let n = b.be16(o).ok()? as usize; Some((String::from_utf8_lossy(b.bytes(o + 2, n).ok()?).into_owned(), o + 2 + n)) };
    match b.u8(o).ok()? { 2 => s(o + 1).map(|x| x.0), 3 | 8 => { let mut p = o + if b.d[o] == 3 { 1 } else { 5 }; for _ in 0..64 { let (k, q) = s(p)?; if matches!(k.as_str(), "code" | "app") && b.u8(q).ok()? == 2 { return s(q + 1).map(|x| x.0); } if k.is_empty() { return None; } p = amf_end(b, q, 0).ok()?; } None } _ => None }
}
fn amf_end(b: Buf, o: usize, d: usize) -> R<usize> {
    if d > 16 { return Err(Short); } let t = b.u8(o)?; let o = o + 1;
    Ok(match t { 0 => o + 8, 1 => o + 1, 2 => o + 2 + b.be16(o)? as usize, 5 | 6 | 13 | 9 => o, 7 => o + 2, 11 => o + 10, 12 | 15 => o + 4 + b.be32(o)? as usize, 3 | 8 | 16 => { let mut p = match t { 8 => o + 4, 16 => o + 2 + b.be16(o)? as usize, _ => o }; loop { let n = b.be16(p)? as usize; p += 2 + n; if n == 0 && b.u8(p)? == 9 { break p + 1; } p = amf_end(b, p, d + 1)?; } } 10 => { let n = b.be32(o)?; let mut p = o + 4; for _ in 0..n { p = amf_end(b, p, d + 1)?; } p } _ => return Err(Short) })
}
fn amf0<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize) -> R<usize> {
    let e = amf_end(b, o, d)?; let t = b.u8(o)?; if e > b.len() { return Err(Short); } let p = o + 1;
    if matches!(t, 3 | 8 | 10 | 16) {
        let (f, mut q): (&'static Field, usize) = match t { 3 => (&AM_OBJECT, p), 8 => (&AM_ECMAARRAY, p + 4), 10 => (&AM_STRICTARRAY, p + 4), _ => (&AM_OBJECT, p + 2 + b.be16(p)? as usize) }; cx.add(f, b, o, e - o, Value::None); cx.open(); cx.be(&AM_AMF0_TYPE, b, o, 1)?; if matches!(t, 8 | 10) { cx.be(&AM_ARRAYLENGTH, b, p, 4)?; } if t == 16 { cx.be(&AM_CLASSNAMELENGTH, b, p, 2)?; cx.str(&AM_CLASSNAME, b, p + 2, q - p - 2)?; }
        if t == 10 { for _ in 0..b.be32(p)? { q = amf0(cx, b, q, d + 1)?; } } else { loop { let n = b.be16(q)? as usize; if n == 0 && b.u8(q + 2)? == 9 { cx.add(&AM_END_OF_OBJECT_MARKER, b, q, 3, Value::None); break; } let k = String::from_utf8_lossy(b.bytes(q + 2, n)?).into_owned(); let z = amf_end(b, q + 2 + n, d + 1)?; text!(cx, b, q, z - q, "Property '{k}'"); cx.open(); text!(cx, b, q, n + 2, "Name: {k}"); cx.open(); cx.be(&AM_STRINGLENGTH, b, q, 2)?; cx.str(&AM_STRING, b, q + 2, n)?; cx.close(); q = amf0(cx, b, q + 2 + n, d + 1)?; cx.close(); } } cx.close(); return Ok(e);
    }
    let head = match t { 0 => format!("Number {}", f64::from_be_bytes(b.arr(p)?)), 1 => format!("Boolean {}", b.u8(p)? != 0), 2 => format!("String '{}'", String::from_utf8_lossy(&b.d[p + 2..e])), 5 => "Null".into(), 6 => "Undefined".into(), 11 => "Date".into(), 12 => "Long string".into(), 15 => "XML document".into(), 9 => "Object end".into(), _ => "Reference".into() }; text!(cx, b, o, e - o, "{head}"); cx.open(); cx.be(&AM_AMF0_TYPE, b, o, 1)?;
    match t { 0 => { cx.add(&AM_NUMBER, b, p, 8, Value::F(f64::from_be_bytes(b.arr(p)?))); } 1 => { let v = b.u8(p)?; cx.add(&AM_BOOLEAN, b, p, 1, Value::B(v != 0)); } 2 => { cx.be(&AM_STRINGLENGTH, b, p, 2)?; cx.str(&AM_STRING, b, p + 2, e - p - 2)?; } 12 | 15 => { cx.be(&AM_STRINGLENGTH, b, p, 4)?; cx.str(if t == 12 { &AM_LONGSTRING } else { &AM_XML_DOC }, b, p + 4, e - p - 4)?; } 11 => { let v = f64::from_be_bytes(b.arr(p)?); cx.add(&AM_DATE, b, p, 8, Value::T((v * 1e6) as i64)); } 7 => { cx.be(&AM_OBJECT_REFERENCE, b, p, 2)?; } _ => {} }
    cx.close(); Ok(e)
}

// ---- X11 ----
#[derive(Default)]
struct X11 { client: Option<u8>, up: [bool; 2], le: bool, seq: u16, ops: hashbrown::HashMap<u16, u8>, asked: hashbrown::HashMap<u16, String>, ext: std::collections::BTreeMap<u8, String> }
fn x_setup(d: &[u8]) -> bool { matches!(d.get(..4), Some([b'l', _, 11, 0] | [b'B', _, 0, 11])) }
/// Byte order under which `d` is a run of whole requests: how a connection joined midway is recognised.
fn x_mid(d: &[u8]) -> Option<bool> { [true, false].into_iter().find(|le| { let mut o = 0; while o < d.len() { match x_req(&d[o..], *le) { Some(n) if n > 0 && n <= d.len() - o && matches!(d[o], 1..=119 | 127..) => o += n, _ => return false } } o > 0 }) }
fn xn(d: &[u8], o: usize, n: usize, le: bool) -> Option<usize> { let s = d.get(o..o + n)?; Some(if le { s.iter().rev().fold(0, |a, c| a << 8 | *c as usize) } else { s.iter().fold(0, |a, c| a << 8 | *c as usize) }) }
fn x_req(d: &[u8], le: bool) -> Option<usize> { let n = xn(d, 2, 2, le)?; let n = if n == 0 { xn(d, 4, 4, le)? } else { n }; Some(if n == 0 || n > 4 << 20 { 0 } else { n * 4 }) }
fn x_rsp(d: &[u8], le: bool) -> Option<usize> { if d.len() < 32 { return None; } Some(if d[0] == 1 || d[0] & 0x7f == 35 { let n = xn(d, 4, 4, le)?; if n > 16 << 20 { 0 } else { 32 + n * 4 } } else { 32 }) }
impl Decoder for X11 {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if self.client.is_none() { if d.len() < 4 { return Frame::Need(4); } if x_setup(d) { self.client = Some(cx.dir); } else { self.up = [true; 2]; match x_mid(d) { Some(le) => { self.client = Some(cx.dir); self.le = le; } None => { self.client = Some(cx.dir ^ 1); self.le = d[2] >= d[3]; } } } }
        let c = self.client == Some(cx.dir); let i = cx.dir as usize & 1; let kv = &mut cx.meta.kv;
        if !self.up[i] { if c { self.le = d[0] == b'l'; } let le = self.le; let n = if c { if d.len() < 12 { return Frame::Need(12); } 12 + xn(d, 6, 2, le).unwrap_or(0).next_multiple_of(4) + xn(d, 8, 2, le).unwrap_or(0).next_multiple_of(4) } else { if d.len() < 8 { return Frame::Need(8); } 8 + 4 * xn(d, 6, 2, le).unwrap_or(0) }; if d.len() < n { return Frame::Need(n); } self.up[i] = true; kv.push((&X_K, Val::U(if c { 1 } else { 2 }))); kv.push((&X_LE, Val::U(le as u64))); return Frame::Pdu(n); }
        let le = self.le; if c { let r = many(d, |d| x_req(d, le)); if let Frame::Pdu(n) = r { let mut o = 0; while o < n { self.seq = self.seq.wrapping_add(1); self.ops.insert(self.seq, d[o]); if d[o] == 98 { if let Some(t) = xn(d, o + 4, 2, le).and_then(|k| d.get(o + 8..o + 8 + k)) { self.asked.insert(self.seq, String::from_utf8_lossy(t).into_owned()); } } o += x_req(&d[o..], le).unwrap_or(n).max(4); } } kv.push((&X_K, Val::U(3))); kv.push((&X_LE, Val::U(le as u64))); self.names(kv); return r; }
        // Replies go one at a time so that each can name its request; events and errors in runs.
        let cls = |t: u8| t.min(2); let k = cls(d[0]); let r = if k == 1 { match x_rsp(d, le) { Some(0) => Frame::Reject, Some(n) if n <= d.len() => Frame::Pdu(n), Some(n) => Frame::Need(n), None => Frame::Need(32) } } else { many(d, |d| if cls(d[0]) != k { Some(0) } else { x_rsp(d, le) }) };
        kv.push((&X_K, Val::U(4 + k as u64))); kv.push((&X_LE, Val::U(le as u64))); if k == 1 { let s = xn(d, 2, 2, le).unwrap_or(0) as u16; if let Some(op) = self.ops.get(&s) { kv.push((&X_OP, Val::U(*op as u64))); } if let (Some(n), Some([1, op @ 128..=255])) = (self.asked.remove(&s), d.get(8..10)) { self.ext.insert(*op, n); } } self.names(kv); r
    }
}
impl X11 { fn names(&self, kv: &mut Vec<(&'static Field, Val)>) { if !self.ext.is_empty() { kv.push((&X_EXT, Val::S(self.ext.iter().map(|(k, v)| format!("{k}={v}\n")).collect::<String>().into()))); } } }
fn x11<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let kv = Kv::of(cx); let le = kv.u(&X_LE) == Some(1); info!(cx, ""); let mut o = 0; let ext = kv.s(&X_EXT).unwrap_or("").to_string();
    let opname = |op: u8| match X_OPCODE.lookup(op as u64) { Some(s) => s.to_string(), None => ext.lines().find_map(|l| l.strip_prefix(&format!("{op}="))).map_or_else(|| format!("<Unknown opcode {op}>"), str::to_string) };
    macro_rules! n { ($f:expr, $b:expr, $o:expr, $n:expr) => { if le { cx.le($f, $b, $o, $n)? } else { cx.be($f, $b, $o, $n)? } } }
    match kv.u(&X_K).unwrap_or(0) {
        1 => { let l = cx.layer(&X, b, b.len()); label!(cx, l, "X11, Request, Initial connection request"); info!(cx, "Initial connection request"); cx.be(&X_BYTE_ORDER, b, 0, 1)?; n!(&X_PROTOCOL_MAJOR_VERSION, b, 2, 2); n!(&X_PROTOCOL_MINOR_VERSION, b, 4, 2); let a = n!(&X_AUTHORIZATION_PROTOCOL_NAME_LENGTH, b, 6, 2) as usize; let d = n!(&X_AUTHORIZATION_PROTOCOL_DATA_LENGTH, b, 8, 2) as usize; if a > 0 { cx.str(&X_AUTHORIZATION_PROTOCOL_NAME, b, 12, a)?; } if d > 0 { cx.str(&X_AUTHORIZATION_PROTOCOL_DATA, b, 12 + a.next_multiple_of(4), d)?; } }
        2 => {
            let l = cx.layer(&X, b, b.len()); label!(cx, l, "X11, Reply, Initial connection reply"); info!(cx, "Initial connection reply"); let s = cx.be(&X_SUCCESS, b, 0, 1)?; if s == 0 { cx.be(&X_LENGTH_OF_REASON, b, 1, 1)?; } n!(&X_PROTOCOL_MAJOR_VERSION, b, 2, 2); n!(&X_PROTOCOL_MINOR_VERSION, b, 4, 2); n!(&X_REPLYLENGTH, b, 6, 2);
            if s != 1 { let z = if s == 0 { b.u8(1)? as usize } else { b.len() - 8 }; cx.str(&X_REASON, b, 8, z)?; return Ok(()); }
            n!(&X_RELEASE_NUMBER, b, 8, 4); n!(&X_RESOURCE_ID_BASE, b, 12, 4); n!(&X_RESOURCE_ID_MASK, b, 16, 4); n!(&X_MOTION_BUFFER_SIZE, b, 20, 4); let v = n!(&X_LENGTH_OF_VENDOR, b, 24, 2) as usize; n!(&X_MAXIMUM_REQUEST_LENGTH, b, 26, 2);
            for (f, o) in [(&X_NUMBER_OF_SCREENS_IN_ROOTS, 28), (&X_NUMBER_OF_FORMATS_IN_PIXMAP_FORMATS, 29), (&X_IMAGE_BYTE_ORDER, 30), (&X_BITMAP_FORMAT_BIT_ORDER, 31), (&X_BITMAP_FORMAT_SCANLINE_UNIT, 32), (&X_BITMAP_FORMAT_SCANLINE_PAD, 33), (&X_MIN_KEYCODE, 34), (&X_MAX_KEYCODE, 35)] { cx.be(f, b, o, 1)?; } cx.str(&X_VENDOR, b, 40, v)?;
        }
        3 => while o < b.len() {
            let z = x_req(&b.d[o..], le).filter(|n| *n > 0).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, z); let op = p.u8(0)?; let l = cx.layer(&X, p, z); let nm = opname(op); label!(cx, l, "X11, Request, opcode: {op} ({nm})"); if o == 0 { info_add!(cx, "Requests: {nm}"); } else { info_add!(cx, ", {nm}"); } o += z; cx.be(&X_OPCODE, p, 0, 1)?; n!(&X_REQUEST_LENGTH, p, 2, 2);
            match op {
                1 => { cx.be(&X_DEPTH, p, 1, 1)?; n!(&X_WID, p, 4, 4); n!(&X_PARENT, p, 8, 4); geo(cx, p, 12, le)?; n!(&X_BORDER_WIDTH, p, 20, 2); }
                12 => { n!(&X_WINDOW, p, 4, 4); let m = n!(&X_CONFIGURE_WINDOW_MASK, p, 8, 2); let mut q = 12; for (i, f) in [&X_X, &X_Y, &X_WIDTH, &X_HEIGHT, &X_BORDER_WIDTH, &X_SIBLING, &X_STACK_MODE].into_iter().enumerate() { if m >> i & 1 != 0 { let w = match i { 0..=4 => 2, 5 => 4, _ => 1 }; let at = if le || w == 4 { q } else { q + 4 - w }; if i < 2 { if le { cx.le_i(f, p, at, 2)?; } else { cx.be_i(f, p, at, 2)?; } } else { n!(f, p, at, w); } q += 4; } } }
                14 => { n!(&X_DRAWABLE, p, 4, 4); } 7 => { n!(&X_WINDOW, p, 4, 4); n!(&X_PARENT, p, 8, 4); } 45 => { n!(&X_FID, p, 4, 4); let k = n!(&X_NAME_LENGTH, p, 8, 2) as usize; cx.str(&X_NAME, p, 12, k)?; } 53 => { cx.be(&X_DEPTH, p, 1, 1)?; n!(&X_PID, p, 4, 4); n!(&X_DRAWABLE, p, 8, 4); n!(&X_WIDTH, p, 12, 2); n!(&X_HEIGHT, p, 14, 2); }
                55 => { n!(&X_CID, p, 4, 4); n!(&X_DRAWABLE, p, 8, 4); } 61 => { n!(&X_WINDOW, p, 4, 4); geo(cx, p, 8, le)?; } 64..=71 => { n!(&X_DRAWABLE, p, 4, 4); n!(&X_GC, p, 8, 4); } 72 => { n!(&X_DRAWABLE, p, 4, 4); n!(&X_GC, p, 8, 4); n!(&X_WIDTH, p, 12, 2); n!(&X_HEIGHT, p, 14, 2); } 73 => { n!(&X_DRAWABLE, p, 4, 4); geo(cx, p, 8, le)?; } 74..=77 => { n!(&X_DRAWABLE, p, 4, 4); n!(&X_GC, p, 8, 4); if le { cx.le_i(&X_X, p, 12, 2)?; cx.le_i(&X_Y, p, 14, 2)?; } else { cx.be_i(&X_X, p, 12, 2)?; cx.be_i(&X_Y, p, 14, 2)?; } }
                2..=6 | 8..=11 | 15 | 21 | 114 => { n!(&X_WINDOW, p, 4, 4); } 16 | 98 => { let k = n!(&X_NAME_LENGTH, p, 4, 2) as usize; cx.str(&X_NAME, p, 8, k)?; } 17 => { n!(&X_ATOM, p, 4, 4); } 18 | 19 | 20 => { n!(&X_WINDOW, p, 4, 4); } _ => {}
            }
        },
        5 => { let l = cx.layer(&X, b, b.len()); let op = kv.u(&X_OP); let nm = op.map_or("Unknown".to_string(), |o| opname(o as u8)); info!(cx, "Reply: {nm}"); label!(cx, l, "X11, Reply, opcode: {} ({nm})", op.unwrap_or(0)); cx.be(&X_REPLY, b, 0, 1)?; n!(&X_SEQ, b, 2, 2); n!(&X_REPLYLENGTH, b, 4, 4); if op == Some(16) { n!(&X_ATOM, b, 8, 4); } }
        k @ (4 | 6) => while o < b.len() {
            let z = x_rsp(&b.d[o..], le).filter(|n| *n > 0).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, z); let l = cx.layer(&X, p, z);
            if k == 4 { let c = p.u8(1)?; let nm = X_ERRORCODE.lookup(c as u64).unwrap_or("Unknown"); info_add!(cx, "{}{nm}", if o == 0 { "Error: " } else { ", " }); label!(cx, l, "X11, Error, errorcode: {c} ({nm})"); cx.be(&X_ERROR, p, 0, 1)?; cx.be(&X_ERRORCODE, p, 1, 1)?; n!(&X_ERROR_SEQUENCENUMBER, p, 2, 2); if c == 2 { n!(&X_ERROR_BADVALUE, p, 4, 4); } else if matches!(c, 3..=7 | 9 | 12..=14) { n!(&X_ERROR_BADRESOURCEID, p, 4, 4); } n!(&X_MINOR_OPCODE, p, 8, 2); cx.be(&X_MAJOR_OPCODE, p, 10, 1)?; }
            else { let c = p.u8(0)?; let nm = X_EVENTCODE.lookup(c as u64 & 0x7f).unwrap_or("Unknown"); info_add!(cx, "{}{nm}", if o == 0 { "Event: " } else { ", " }); label!(cx, l, "X11, Event, eventcode: {c} ({nm})"); cx.be(&X_EVENTCODE, p, 0, 1)?; if c & 0x7f != 11 { n!(&X_EVENT_SEQUENCENUMBER, p, 2, 2); } match c & 0x7f { 2..=8 => { n!(&X_TIME, p, 4, 4); n!(&X_ROOTWINDOW, p, 8, 4); n!(&X_EVENTWINDOW, p, 12, 4); n!(&X_CHILDWINDOW, p, 16, 4); n!(&X_ROOT_X, p, 20, 2); n!(&X_ROOT_Y, p, 22, 2); n!(&X_EVENT_X, p, 24, 2); n!(&X_EVENT_Y, p, 26, 2); } 35 => { n!(&X_EVENTLENGTH, p, 4, 4); } _ => {} } }
            o += z;
        },
        _ => { cx.layer(&X, b, b.len()); info!(cx, "X11 data"); cx.data(b); }
    }
    Ok(())
}

fn geo<'a>(cx: &mut Cx<'a>, p: Buf<'a>, o: usize, le: bool) -> R { for (f, i) in [(&X_X, 0), (&X_Y, 2)] { if le { cx.le_i(f, p, o + i, 2)?; } else { cx.be_i(f, p, o + i, 2)?; } } for (f, i) in [(&X_WIDTH, 4), (&X_HEIGHT, 6)] { if le { cx.le(f, p, o + i, 2)?; } else { cx.be(f, p, o + i, 2)?; } } Ok(()) }

// ---- DICOM ----
fn dicom<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let l = cx.layer(&DC, b, b.len()); let t = b.u8(0)?; let nm = match t { 1 => "A-ASSOCIATE request", 2 => "A-ASSOCIATE accept", 3 => "A-ASSOCIATE reject", 4 => "P-DATA", 5 => "A-RELEASE request", 6 => "A-RELEASE response", 7 => "ABORT", _ => "Unknown" }; info!(cx, "{nm}"); label!(cx, l, "DICOM, {nm}"); cx.be(&DC_PDU_TYPE, b, 0, 1)?; cx.be(&DC_PDU_LEN, b, 2, 4)?;
    match t {
        1 | 2 => { cx.be(&DC_ASSOC_VERSION, b, 6, 2)?; let c = cx.str(&DC_ASSOC_AE_CALLED, b, 10, 16)?.trim(); let g = cx.str(&DC_ASSOC_AE_CALLING, b, 26, 16)?.trim(); info_add!(cx, " {g} --> {c}"); dc_items(cx, b.at(74), 0)?; }
        3 => { cx.be(&DC_ASSOC_REJECT_RESULT, b, 7, 1)?; cx.be(&DC_ASSOC_REJECT_SOURCE, b, 8, 1)?; cx.be(&DC_ASSOC_REJECT_REASON, b, 9, 1)?; } 7 => { cx.be(&DC_ASSOC_ABORT_SOURCE, b, 8, 1)?; cx.be(&DC_ASSOC_ABORT_REASON, b, 9, 1)?; }
        4 => { let mut o = 6; while o < b.len() { let n = b.be32(o)? as usize; let c = b.u8(o + 4)?; let f = b.u8(o + 5)?; text!(cx, b, o, n + 4, "PDV, ID={c}, {}{}", if f & 1 != 0 { "Command" } else { "Data" }, if f & 2 != 0 { ", last fragment" } else { ", more fragments" }); cx.open(); cx.be(&DC_PDV_LEN, b, o, 4)?; cx.be(&DC_PDV_CTX, b, o + 4, 1)?; cx.be(&DC_PDV_FLAGS, b, o + 5, 1)?; if n > 2 { let d = b.sub(o + 6, n - 2); if f & 1 != 0 { dc_cmd(cx, d)?; } else { cx.data(d); } } cx.close(); o = o.checked_add(n + 4).filter(|_| n >= 2).ok_or(Short)?; } }
        _ => {}
    }
    Ok(())
}
fn dc_items<'a>(cx: &mut Cx<'a>, b: Buf<'a>, d: usize) -> R {
    if d > 4 { return Err(Short); } let mut o = 0;
    while o < b.len() {
        let t = b.u8(o)?; let n = b.be16(o + 2)? as usize; text!(cx, b, o, n + 4, "{}", DC_ASSOC_ITEM_TYPE.lookup(t as u64).unwrap_or("Unknown item")); cx.open(); cx.be(&DC_ASSOC_ITEM_TYPE, b, o, 1)?; cx.be(&DC_ASSOC_ITEM_LEN, b, o + 2, 2)?; let p = b.sub(o + 4, n); b.bytes(o + 4, n)?;
        match t { 0x10 => { cx.str(&DC_ACTX, p, 0, n)?; } 0x20 | 0x21 => { cx.be(&DC_PCTX_ID, p, 0, 1)?; if t == 0x21 { cx.be(&DC_PCTX_RESULT, p, 2, 1)?; } dc_items(cx, p.at(4), d + 1)?; } 0x30 => { cx.str(&DC_PCTX_ABSS_SYNTAX, p, 0, n)?; } 0x40 => { cx.str(&DC_PCTX_XFER_SYNTAX, p, 0, n)?; } 0x50 => dc_items(cx, p, d + 1)?, 0x51 => { cx.be(&DC_MAX_PDU_LEN, p, 0, 4)?; } 0x52 => { cx.str(&DC_USERINFO_UID, p, 0, n)?; } 0x55 => { cx.str(&DC_USERINFO_VERSION, p, 0, n)?; } 0x53 => { cx.be(&DC_USERINFO_ASYNCNEG_MAXNUMOPSINV, p, 0, 2)?; cx.be(&DC_USERINFO_ASYNCNEG_MAXNUMOPSPER, p, 2, 2)?; } 0x54 => { let k = cx.be(&DC_USERINFO_ROLESEL_SOPCLASSUID_LEN, p, 0, 2)? as usize; cx.str(&DC_USERINFO_ROLESEL_SOPCLASSUID, p, 2, k)?; cx.be(&DC_USERINFO_ROLESEL_SCUROLE, p, 2 + k, 1)?; cx.be(&DC_USERINFO_ROLESEL_SCPROLE, p, 3 + k, 1)?; } _ => cx.data(p) }
        cx.close(); o += n + 4;
    }
    Ok(())
}
/// Command set: implicit little-endian elements of group 0000.
fn dc_cmd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o + 8 <= b.len() {
        let (g, e, n) = (b.le16(o)?, b.le16(o + 2)?, b.le32(o + 4)? as usize); let v = b.bytes(o + 8, n)?; let nm = match e { 0 => "Command Group Length", 2 => "Affected SOP Class UID", 3 => "Requested SOP Class UID", 0x100 => "Command Field", 0x110 => "Message ID", 0x120 => "Message ID Being Responded To", 0x600 => "Move Destination", 0x700 => "Priority", 0x800 => "Command Data Set Type", 0x900 => "Status", 0x902 => "Error Comment", 0x1000 => "Affected SOP Instance UID", 0x1001 => "Requested SOP Instance UID", 0x1020 => "Remaining Suboperations", 0x1021 => "Completed Suboperations", 0x1022 => "Failed Suboperations", 0x1023 => "Warning Suboperations", _ => "Unknown" };
        let s = match n { 2 => format!("0x{:04x}", b.le16(o + 8)?), 4 if e == 0 => b.le32(o + 8)?.to_string(), _ => String::from_utf8_lossy(v).trim_end_matches(['\0', ' ']).to_string() }; let k = text!(cx, b, o, n + 8, "({g:04x},{e:04x}) {nm}: {s}");
        if e == 0x100 && n == 2 { let c = b.le16(o + 8)?; let w = match c & 0x7fff { 1 => "C-STORE", 0x10 => "C-GET", 0x20 => "C-FIND", 0x21 => "C-MOVE", 0x30 => "C-ECHO", 0x100 => "N-EVENT-REPORT", 0x110 => "N-GET", 0x120 => "N-SET", 0x130 => "N-ACTION", 0x140 => "N-CREATE", 0x150 => "N-DELETE", 0xfff => "C-CANCEL", _ => "Unknown" }; let r = if c & 0x8000 != 0 { "RSP" } else { "RQ" }; append!(cx, k, " ({w}-{r})"); info_add!(cx, ", {w}-{r}"); }
        cx.open(); cx.bytes(&DC_DATA_TAG, b, o, 4)?; cx.close(); o += 8 + n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn fix_size() { let m = b"8=FIX.4.2\x019=5\x0135=0\x0110=161\x01"; assert_eq!(fix_one(m), Some(m.len())); assert_eq!(fix_one(b"8=FIX.4.2\x019="), None); assert!(TAGS.windows(2).all(|w| w[0].0 < w[1].0)); }
    #[test] fn amf_size() { let b = Buf::new(&[3, 0, 1, b'a', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]); assert_eq!(amf_end(b, 0, 0), Ok(16)); assert!(amf_end(Buf::new(&[3, 0]), 0, 0).is_err()); }
    #[test] fn x11_sizes() { assert_eq!(x_req(&[1, 0, 2, 0], true), Some(8)); assert_eq!(x_req(&[1, 0, 0, 2], false), Some(8)); assert_eq!(x_req(&[1, 0, 0, 0], true), None); }
}
