//! DCE/RPC (C706, MS-RPCE), connection-oriented and datagram, over TCP, UDP and SMB named pipes.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use hashbrown::HashMap;

fields! {
    DCE = proto("dcerpc", "Distributed Computing Environment / Remote Procedure Call (DCE/RPC)", "DCERPC");
    VER = uint("dcerpc.ver", "Version");
    VERM = uint("dcerpc.ver_minor", "Version (minor)");
    PTYPE = uint("dcerpc.pkt_type", "Packet type").vals_fn(ptype);
    FL = hex("dcerpc.cn_flags", "Packet Flags", 2);
    FL_OBJ = boolean("dcerpc.cn_flags.object", "Object");
    FL_MAYBE = boolean("dcerpc.cn_flags.maybe", "Maybe");
    FL_DNE = boolean("dcerpc.cn_flags.dne", "Did Not Execute");
    FL_MPX = boolean("dcerpc.cn_flags.mpx", "Multiplex");
    FL_RES = boolean("dcerpc.cn_flags.reserved", "Reserved");
    FL_CAN = boolean("dcerpc.cn_flags.cancel_pending", "Cancel Pending");
    FL_LAST = boolean("dcerpc.cn_flags.last_frag", "Last Frag");
    FL_FIRST = boolean("dcerpc.cn_flags.first_frag", "First Frag");
    DREP = bytes("dcerpc.drep", "Data Representation");
    DREP_B = uint("dcerpc.drep.byteorder", "Byte order").vals(&[(0, "Big-endian"), (1, "Little-endian")]);
    DREP_C = uint("dcerpc.drep.character", "Character").vals(&[(0, "ASCII"), (1, "EBCDIC")]);
    DREP_F = uint("dcerpc.drep.fp", "Floating-point").vals(&[(0, "IEEE"), (1, "VAX"), (2, "Cray"), (3, "IBM")]);
    FRAGLEN = uint("dcerpc.cn_frag_len", "Frag Length");
    AUTHLEN = uint("dcerpc.cn_auth_len", "Auth Length");
    CALL = uint("dcerpc.cn_call_id", "Call ID");
    MAXX = uint("dcerpc.cn_max_xmit", "Max Xmit Frag");
    MAXR = uint("dcerpc.cn_max_recv", "Max Recv Frag");
    ASSOC = hex("dcerpc.cn_assoc_group", "Assoc Group", 8);
    NCTX = uint("dcerpc.cn_num_ctx_items", "Num Ctx Items");
    CTXITEM = none("dcerpc.cn_ctx_item", "Ctx Item");
    CTXID = uint("dcerpc.cn_ctx_id", "Context ID");
    NTRANS = uint("dcerpc.cn_num_trans_items", "Num Trans Items");
    ABS = none("dcerpc.cn_bind_abstract_syntax", "Abstract Syntax");
    ABS_ID = string("dcerpc.cn_bind_to_uuid", "Interface UUID");
    ABS_V = uint("dcerpc.cn_bind_if_ver", "Interface Ver");
    ABS_VM = uint("dcerpc.cn_bind_if_ver_minor", "Interface Ver Minor");
    TR = none("dcerpc.cn_bind_trans", "Transfer Syntax");
    TR_ID = string("dcerpc.cn_bind_trans_id", "ID");
    TR_V = uint("dcerpc.cn_bind_trans_ver", "ver");
    SECLEN = uint("dcerpc.cn_sec_addr_len", "Scndry Addr len");
    SECADDR = string("dcerpc.cn_sec_addr", "Scndry Addr");
    NRES = uint("dcerpc.cn_num_results", "Num results");
    RES = uint("dcerpc.cn_ack_result", "Ack result").vals(&[(0, "Acceptance"), (1, "User rejection"), (2, "Provider rejection"), (3, "Negotiate ACK")]);
    REASON = uint("dcerpc.cn_ack_reason", "Ack reason").vals(&[(0, "Reason not specified"), (1, "Abstract syntax not supported"), (2, "Proposed transfer syntaxes not supported"), (3, "Local limit exceeded")]);
    RES_ID = string("dcerpc.cn_ack_trans_id", "Transfer Syntax");
    RES_V = uint("dcerpc.cn_ack_trans_ver", "Syntax ver");
    HINT = uint("dcerpc.cn_alloc_hint", "Alloc hint");
    CANCEL = uint("dcerpc.cn_cancel_count", "Cancel count");
    OPNUM = uint("dcerpc.opnum", "Opnum");
    OBJ = string("dcerpc.obj_id", "Object");
    STATUS = hex("dcerpc.cn_status", "Status", 8).vals_fn(fault);
    FFLAGS = hex("dcerpc.cn_fault_flags", "Fault flags", 2);
    FEXT = boolean("dcerpc.cn_fault_flags.extended_error", "Extended error information present").flag("True", "False");
    REJECT = uint("dcerpc.cn_reject_reason", "Reject reason").vals(&[(0, "Reason not specified"), (1, "Temporary congestion"), (2, "Local limit exceeded"), (3, "Called PADDR unknown"), (4, "Protocol version not supported"), (5, "Default context not supported"), (6, "User data not readable"), (7, "No PSAP available"), (8, "Authentication type not recognized"), (9, "Invalid checksum")]);
    RESV = bytes("dcerpc.reserved", "Reserved");
    RESP_IN = framenum("dcerpc.response_in", "Response in frame");
    REQ_IN = framenum("dcerpc.request_in", "Request in frame");
    TIME = duration("dcerpc.time", "Time from request");
    STUB = bytes("dcerpc.stub_data", "Stub data");
    PAYSTUB = none("dcerpc.payload_stub_data", "Payload stub data");
    FRAGDATA = bytes("dcerpc.fragment_data", "Fragment data");
    ENCSTUB = bytes("dcerpc.encrypted_stub_data", "Encrypted stub data");
    AUTH = none("dcerpc.auth_info", "Auth Info");
    AU_TYPE = uint("dcerpc.auth_type", "Auth type").vals(&AUTHT);
    AU_LVL = uint("dcerpc.auth_level", "Auth level").vals(&[(1, "None"), (2, "Connect"), (3, "Call"), (4, "Packet"), (5, "Packet integrity"), (6, "Packet privacy")]);
    AU_PAD = uint("dcerpc.auth_pad_len", "Auth pad len");
    AU_RSV = uint("dcerpc.auth_rsrvd", "Auth Rsrvd");
    AU_CTX = uint("dcerpc.auth_ctx_id", "Auth Context ID");
    AU_PADB = bytes("dcerpc.auth_padding", "Auth Padding");
    AU_CRED = bytes("dcerpc.auth_credentials", "Auth Credentials");
    UNKIF = boolean("dcerpc.unknown_if_id", "Unknown DCERPC interface id").flag("True", "False");
    D_F1 = hex("dcerpc.dg_flags1", "Flags1", 2);
    D1_80 = boolean("dcerpc.dg_flags1_rsrvd_80", "Reserved for implementation");
    D1_BC = boolean("dcerpc.dg_flags1_broadcast", "Broadcast");
    D1_ID = boolean("dcerpc.dg_flags1_idempotent", "Idempotent");
    D1_MB = boolean("dcerpc.dg_flags1_maybe", "Maybe");
    D1_NF = boolean("dcerpc.dg_flags1_nofack", "No Fack");
    D1_FR = boolean("dcerpc.dg_flags1_frag", "Fragment");
    D1_LF = boolean("dcerpc.dg_flags1_last_frag", "Last Fragment");
    D1_01 = boolean("dcerpc.dg_flags1_rsrvd_01", "Reserved for implementation");
    D_F2 = hex("dcerpc.dg_flags2", "Flags2", 2);
    D2_CP = boolean("dcerpc.dg_flags2_cancel_pending", "Cancel Pending");
    D_SHI = hex("dcerpc.dg_serial_hi", "Serial High", 2);
    D_SLO = hex("dcerpc.dg_serial_lo", "Serial Low", 2);
    D_IF = string("dcerpc.dg_if_id", "Interface");
    D_ACT = string("dcerpc.dg_act_id", "Activity");
    D_BOOT = time("dcerpc.dg_server_boot", "Server boot time");
    D_IFV = uint("dcerpc.dg_if_ver", "Interface Ver");
    D_SEQ = uint("dcerpc.dg_seqnum", "Sequence num");
    D_IH = hex("dcerpc.dg_ihint", "Interface Hint", 4);
    D_AH = hex("dcerpc.dg_ahint", "Activity Hint", 4);
    D_FLEN = uint("dcerpc.dg_frag_len", "Fragment len");
    D_FNUM = uint("dcerpc.dg_frag_num", "Fragment num");
    D_AP = uint("dcerpc.dg_auth_proto", "Auth proto").vals(&AUTHT);
    SRVSVC = proto("srvsvc", "Server Service", "SRVSVC");
    SRVSVC_OP = uint("srvsvc.opnum", "Operation");
    WKSSVC = proto("wkssvc", "Workstation Service", "WKSSVC");
    WKSSVC_OP = uint("wkssvc.opnum", "Operation");
    SAMR = proto("samr", "SAMR (pidl)", "SAMR");
    SAMR_OP = uint("samr.opnum", "Operation");
    LSA = proto("lsarpc", "Local Security Authority", "LSARPC");
    LSA_OP = uint("lsarpc.opnum", "Operation");
    NETLOGON = proto("rpc_netlogon", "Microsoft Network Logon", "RPC_NETLOGON");
    NETLOGON_OP = uint("netlogon.opnum", "Operation");
    WINREG = proto("winreg", "Remote Registry Service", "WINREG");
    WINREG_OP = uint("winreg.opnum", "Operation");
    SVCCTL = proto("svcctl", "Service Control", "SVCCTL");
    SVCCTL_OP = uint("svcctl.opnum", "Operation");
    EPM = proto("epm", "DCE/RPC Endpoint Mapper", "EPM");
    EPM_OP = uint("epm.opnum", "Operation");
    SPOOLSS = proto("spoolss", "Microsoft Spool Subsystem", "SPOOLSS");
    SPOOLSS_OP = uint("spoolss.opnum", "Operation");
    DRS = proto("drsuapi", "Active Directory Replication", "DRSUAPI");
    DRS_OP = uint("drsuapi.opnum", "Operation");
    ATSVC = proto("atsvc", "Microsoft AT-Scheduler Service", "ATSVC");
    ATSVC_OP = uint("atsvc.opnum", "Operation");
    MGMT = proto("mgmt", "DCE/RPC Remote Management", "MGMT");
    MGMT_OP = uint("mgmt.opnum", "Operation");
    EVENTLOG = proto("eventlog", "Event Logger", "EVENTLOG");
    EVENTLOG_OP = uint("eventlog.opnum", "Operation");
    DSSETUP = proto("dssetup", "Active Directory Setup", "DSSETUP");
    DSSETUP_OP = uint("dssetup.opnum", "Operation");
    INITSHUT = proto("initshutdown", "Init shutdown service", "INITSHUTDOWN");
    INITSHUT_OP = uint("initshutdown.opnum", "Operation");
    OXID = proto("oxid", "DCOM OXID Resolver", "IOXIDResolver");
    OXID_OP = uint("oxid.opnum", "Operation");
    ISYS = proto("isystemactivator", "ISystemActivator ISystemActivator Resolver", "ISystemActivator");
    ISYS_OP = uint("isystemactivator.opnum", "Operation");
    REMUNK = proto("remunk", "IRemUnknown", "IRemUnknown2");
    REMUNK_OP = uint("remunk.opnum", "Operation");
    WITNESS = proto("witness", "SMB Witness Service", "WITNESS");
    WITNESS_OP = uint("witness.opnum", "Operation");
}
// Interface and opnum learned by the decoder.
static X_IF: Field = string("dcerpc.x.if", "");
static X_OP: Field = uint("dcerpc.x.op", "");
static AUTHT: [(u64, &str); 8] = [(0, "None"), (1, "Kerberos 5"), (9, "SPNEGO"), (10, "NTLMSSP"), (14, "SCHANNEL SSP"), (16, "Kerberos SSP"), (68, "NETLOGON Secure Channel"), (100, "MSMQ")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&DCE, dcerpc).on(&[On(Tcp, 135), HeurTcp]).heur(is_dcerpc).decoder(|| Box::new(Tcpd::default())),
    Dissector::new(&DCE, dg).on(&[On(Udp, 135), HeurUdp]).heur(is_dg).decoder(|| Box::new(Dg::default())),
] };

struct Iface { id: &'static str, proto: &'static Field, op: &'static Field, prefix: &'static str, ops: &'static str }
/// Interfaces with a protocol of their own; operations are listed in opnum order ("-" where unnamed).
static IFACES: [Iface; 18] = [
    Iface { id: "4b324fc8-1670-01d3-1278-5a47bf6ee188", proto: &SRVSVC, op: &SRVSVC_OP, prefix: "", ops: "NetCharDevEnum NetCharDevGetInfo NetCharDevControl NetCharDevQEnum NetCharDevQGetInfo NetCharDevQSetInfo NetCharDevQPurge NetCharDevQPurgeSelf NetConnEnum NetFileEnum NetFileGetInfo NetFileClose NetSessEnum NetSessDel NetShareAdd NetShareEnumAll NetShareGetInfo NetShareSetInfo NetShareDel NetShareDelSticky NetShareCheck NetSrvGetInfo NetSrvSetInfo NetDiskEnum NetServerStatisticsGet NetTransportAdd NetTransportEnum NetTransportDel NetRemoteTOD NetSetServiceBits NetPathType NetPathCanonicalize NetPathCompare NetNameValidate NETRPRNAMECANONICALIZE NetPRNameCompare NetShareEnum NetShareDelStart NetShareDelCommit NetGetFileSecurity NetSetFileSecurity NetServerTransportAddEx NetServerSetServiceBitsEx" },
    Iface { id: "6bffd098-a112-3610-9833-46c3f87e345a", proto: &WKSSVC, op: &WKSSVC_OP, prefix: "", ops: "NetWkstaGetInfo NetWkstaSetInfo NetWkstaEnumUsers NetrWkstaUserGetInfo NetrWkstaUserSetInfo NetWkstaTransportEnum NetrWkstaTransportAdd NetrWkstaTransportDel NetrUseAdd NetrUseGetInfo NetrUseDel NetrUseEnum NetrMessageBufferSend NetrWorkstationStatisticsGet NetrLogonDomainNameAdd NetrLogonDomainNameDel NetrJoinDomain NetrUnjoinDomain NetrRenameMachineInDomain NetrValidateName NetrGetJoinInformation NetrGetJoinableOus NetrJoinDomain2 NetrUnjoinDomain2 NetrRenameMachineInDomain2 NetrValidateName2 NetrGetJoinableOus2 NetrAddAlternateComputerName NetrRemoveAlternateComputerName NetrSetPrimaryComputername NetrEnumerateComputerNames" },
    Iface { id: "12345778-1234-abcd-ef00-0123456789ac", proto: &SAMR, op: &SAMR_OP, prefix: "", ops: "Connect Close SetSecurity QuerySecurity Shutdown LookupDomain EnumDomains OpenDomain QueryDomainInfo SetDomainInfo CreateDomainGroup EnumDomainGroups CreateUser EnumDomainUsers CreateDomAlias EnumDomainAliases GetAliasMembership LookupNames LookupRids OpenGroup QueryGroupInfo SetGroupInfo AddGroupMember DeleteDomainGroup DeleteGroupMember QueryGroupMember SetMemberAttributesOfGroup OpenAlias QueryAliasInfo SetAliasInfo DeleteDomAlias AddAliasMember DeleteAliasMember GetMembersInAlias OpenUser DeleteUser QueryUserInfo SetUserInfo ChangePasswordUser GetGroupsForUser QueryDisplayInfo GetDisplayEnumerationIndex TestPrivateFunctionsDomain TestPrivateFunctionsUser GetUserPwInfo RemoveMemberFromForeignDomain QueryDomainInfo2 QueryUserInfo2 QueryDisplayInfo2 GetDisplayEnumerationIndex2 CreateUser2 QueryDisplayInfo3 AddMultipleMembersToAlias RemoveMultipleMembersFromAlias OemChangePasswordUser2 ChangePasswordUser2 GetDomPwInfo Connect2 SetUserInfo2 SetBootKeyInformation GetBootKeyInformation Connect3 Connect4 ChangePasswordUser3 Connect5 RidToSid SetDsrmPassword ValidatePassword" },
    Iface { id: "12345778-1234-abcd-ef00-0123456789ab", proto: &LSA, op: &LSA_OP, prefix: "lsa_", ops: "Close Delete EnumPrivs QuerySecurity SetSecObj ChangePassword OpenPolicy QueryInfoPolicy SetInfoPolicy ClearAuditLog CreateAccount EnumAccounts CreateTrustedDomain EnumTrustDom LookupNames LookupSids CreateSecret OpenAccount EnumPrivsAccount AddPrivilegesToAccount RemovePrivilegesFromAccount GetQuotasForAccount SetQuotasForAccount GetSystemAccessAccount SetSystemAccessAccount OpenTrustedDomain QueryTrustedDomainInfo SetInformationTrustedDomain OpenSecret SetSecret QuerySecret LookupPrivValue LookupPrivName LookupPrivDisplayName DeleteObject EnumAccountsWithUserRight EnumAccountRights AddAccountRights RemoveAccountRights QueryTrustedDomainInfoBySid SetTrustedDomainInfo DeleteTrustedDomain StorePrivateData RetrievePrivateData OpenPolicy2 GetUserName QueryInfoPolicy2 SetInfoPolicy2 QueryTrustedDomainInfoByName SetTrustedDomainInfoByName EnumTrustedDomainsEx CreateTrustedDomainEx CloseTrustedDomainEx QueryDomainInformationPolicy SetDomainInformationPolicy OpenTrustedDomainByName TestCall LookupSids2 LookupNames2 CreateTrustedDomainEx2 CREDRWRITE CREDRREAD CREDRENUMERATE CREDRWRITEDOMAINCREDENTIALS CREDRREADDOMAINCREDENTIALS CREDRDELETE CREDRGETTARGETINFO CREDRPROFILELOADED LookupNames3 CREDRGETSESSIONTYPES LSARREGISTERAUDITEVENT LSARGENAUDITEVENT LSARUNREGISTERAUDITEVENT lsaRQueryForestTrustInformation lsaRSetForestTrustInformation CREDRRENAME LookupSids3 LookupNames4 LSAROPENPOLICYSCE" },
    Iface { id: "12345678-1234-abcd-ef00-01234567cffb", proto: &NETLOGON, op: &NETLOGON_OP, prefix: "", ops: "NetrLogonUasLogon NetrLogonUasLogoff NetrLogonSamLogon NetrLogonSamLogoff NetrServerReqChallenge NetrServerAuthenticate NetrServerPasswordSet NetrDatabaseDeltas NetrDatabaseSync NetrAccountDeltas NetrAccountSync NetrGetDCName NetrLogonControl NetrGetAnyDCName NetrLogonControl2 NetrServerAuthenticate2 NetrDatabaseSync2 NetrDatabaseRedo NetrLogonControl2Ex NetrEnumerateTrustedDomains DsrGetDcName NetrLogonGetCapabilities NetrLogonSetServiceBits NetrLogonGetTrustRid NetrLogonComputeServerDigest NetrLogonComputeClientDigest NetrServerAuthenticate3 DsrGetDcNameEx DsrGetSiteName NetrLogonGetDomainInfo NetrServerPasswordSet2 NetrServerPasswordGet NetrLogonSendToSam DsrAddressToSiteNamesW DsrGetDcNameEx2 NetrLogonGetTimeServiceParentDomain NetrEnumerateTrustedDomainsEx DsrAddressToSiteNamesExW DsrGetDcSiteCoverageW NetrLogonSamLogonEx DsrEnumerateDomainTrusts DsrDeregisterDnsHostRecords NetrServerTrustPasswordsGet DsrGetForestTrustInformation NetrGetForestTrustInformation NetrLogonSamLogonWithFlags NetrServerGetTrustInfo - DsrUpdateReadOnlyServerDnsRecords NetrChainSetClientAttributes" },
    Iface { id: "338cd001-2244-31f1-aaaa-900038001003", proto: &WINREG, op: &WINREG_OP, prefix: "", ops: "OpenHKCR OpenHKCU OpenHKLM OpenHKPD OpenHKU CloseKey CreateKey DeleteKey DeleteValue EnumKey EnumValue FlushKey GetKeySecurity LoadKey NotifyChangeKeyValue OpenKey QueryInfoKey QueryValue ReplaceKey RestoreKey SaveKey SetKeySecurity SetValue UnLoadKey InitiateSystemShutdown AbortSystemShutdown GetVersion OpenHKCC OpenHKDD QueryMultipleValues InitiateSystemShutdownEx SaveKeyEx OpenHKPT OpenHKPN QueryMultipleValues2 DeleteKeyEx" },
    Iface { id: "367abb81-9844-35f1-ad32-98f038001003", proto: &SVCCTL, op: &SVCCTL_OP, prefix: "", ops: "CloseServiceHandle ControlService DeleteService LockServiceDatabase QueryServiceObjectSecurity SetServiceObjectSecurity QueryServiceStatus SetServiceStatus UnlockServiceDatabase NotifyBootConfigStatus SCSetServiceBitsW ChangeServiceConfigW CreateServiceW EnumDependentServicesW EnumServicesStatusW OpenSCManagerW OpenServiceW QueryServiceConfigW QueryServiceLockStatusW StartServiceW GetServiceDisplayNameW GetServiceKeyNameW SCSetServiceBitsA ChangeServiceConfigA CreateServiceA EnumDependentServicesA EnumServicesStatusA OpenSCManagerA OpenServiceA QueryServiceConfigA QueryServiceLockStatusA StartServiceA GetServiceDisplayNameA GetServiceKeyNameA GetCurrentGroupeStateW EnumServiceGroupW ChangeServiceConfig2A ChangeServiceConfig2W QueryServiceConfig2A QueryServiceConfig2W QueryServiceStatusEx EnumServicesStatusExA EnumServicesStatusExW" },
    Iface { id: "e1af8308-5d1f-11c9-91a4-08002b14a0fa", proto: &EPM, op: &EPM_OP, prefix: "", ops: "Insert Delete Lookup Map LookupHandleFree InqObject MgmtDelete" },
    Iface { id: "12345678-1234-abcd-ef00-0123456789ab", proto: &SPOOLSS, op: &SPOOLSS_OP, prefix: "", ops: "EnumPrinters OpenPrinter SetJob GetJob EnumJobs AddPrinter DeletePrinter SetPrinter GetPrinter AddPrinterDriver EnumPrinterDrivers GetPrinterDriver GetPrinterDriverDirectory DeletePrinterDriver AddPrintProcessor EnumPrintProcessors GetPrintProcessorDirectory StartDocPrinter StartPagePrinter WritePrinter EndPagePrinter AbortPrinter ReadPrinter EndDocPrinter AddJob ScheduleJob GetPrinterData SetPrinterData WaitForPrinterChange ClosePrinter AddForm DeleteForm GetForm SetForm EnumForms EnumPorts EnumMonitors" },
    Iface { id: "e3514235-4b06-11d1-ab04-00c04fc2dcd2", proto: &DRS, op: &DRS_OP, prefix: "", ops: "DsBind DsUnbind DsReplicaSync DsGetNCChanges DsReplicaUpdateRefs DsReplicaAdd DsReplicaDel DsReplicaMod DsVerifyNames DsGetMembership DsInterDomainMove DsGetNT4Changelog DsCrackNames DsWriteAccountSpn DsRemoveDSServer DsRemoveDSDomain DsGetDomainControllerInfo DsAddEntry DsExecuteKCC DsReplicaGetInfo DsAddSidHistory DsGetMemberships2 DsReplicaVerifyObjects DsGetObjectExistence QuerySitesByCost" },
    Iface { id: "1ff70682-0a51-30e8-076d-740be8cee98b", proto: &ATSVC, op: &ATSVC_OP, prefix: "", ops: "JobAdd JobDel JobEnum JobGetInfo" },
    Iface { id: "afa8bd80-7d8a-11c9-bef4-08002b102989", proto: &MGMT, op: &MGMT_OP, prefix: "", ops: "rpc__mgmt_inq_if_ids rpc__mgmt_inq_stats rpc__mgmt_is_server_listening rpc__mgmt_stop_server_listening rpc__mgmt_inq_princ_name" },
    Iface { id: "82273fdc-e32a-18c3-3f78-827929dc23ea", proto: &EVENTLOG, op: &EVENTLOG_OP, prefix: "", ops: "ClearEventLogW BackupEventLogW CloseEventLog DeregisterEventSource GetNumRecords GetOldestRecord ChangeNotify OpenEventLogW RegisterEventSourceW OpenBackupEventLogW ReadEventLogW ReportEventW ClearEventLogA BackupEventLogA OpenEventLogA RegisterEventSourceA OpenBackupEventLogA ReadEventLogA ReportEventA RegisterClusterSvc DeregisterClusterSvc WriteClusterEvents GetLogInformation FlushEventLog" },
    Iface { id: "3919286a-b10c-11d0-9ba8-00c04fd92ef5", proto: &DSSETUP, op: &DSSETUP_OP, prefix: "", ops: "DsRoleGetPrimaryDomainInformation" },
    Iface { id: "894de0c0-0d55-11d3-a322-00c04fa321a1", proto: &INITSHUT, op: &INITSHUT_OP, prefix: "", ops: "Init Abort InitEx" },
    Iface { id: "99fcfec4-5260-101b-bbcb-00aa0021347a", proto: &OXID, op: &OXID_OP, prefix: "", ops: "ResolveOxid SimplePing ComplexPing ServerAlive ResolveOxid2 ServerAlive2" },
    Iface { id: "000001a0-0000-0000-c000-000000000046", proto: &ISYS, op: &ISYS_OP, prefix: "", ops: "QueryInterfaceIActivation AddRefIActivation ReleaseIActivation RemoteGetClassObject RemoteCreateInstance" },
    Iface { id: "00000143-0000-0000-c000-000000000046", proto: &REMUNK, op: &REMUNK_OP, prefix: "", ops: "QueryInterface AddRef Release RemQueryInterface RemAddRef RemRelease RemQueryInterface2" },
];
/// Short name of an interface, transfer syntax or feature UUID.
fn uuid_name(u: &str) -> Option<&'static str> {
    match u { "8a885d04-1ceb-11c9-9fe8-08002b104860" => return Some("32bit NDR"), "71710533-beba-4937-8319-b5dbef9ccc36" => return Some("64bit NDR"), "00000000-0000-0000-0000-000000000000" => return None,
        "ccd8c074-d0e5-4a40-92b4-d074faa6ba28" => return Some("WITNESS"), "e1af8308-5d1f-11c9-91a4-08002b14a0fa" => return Some("EPMv4"), "4fc742e0-4a10-11cf-8273-00aa004ae673" => return Some("NETDFS"), "a8e0653c-2744-4389-a61d-7373df8b2292" => return Some("FSRVP"), "50abc2a4-574d-40b3-9d66-ee4fd5fba076" => return Some("DNSSERVER"), "c681d488-d850-11d0-8c52-00c04fd90f7e" | "df1941c5-fe89-4e79-bf10-463657acf44d" => return Some("EFS"), "6bffd098-a112-3610-9833-012892020162" => return Some("RPC_BROWSER"), _ => {} }
    if u.starts_with("6cb71c2c-9812-4540") { return Some("Bind Time Feature Negotiation"); }
    IFACES.iter().find(|i| i.id == u).map(|i| i.proto.short)
}
fn ptype(v: u64) -> Option<&'static str> { ["Request", "Ping", "Response", "Fault", "Working", "Nocall", "Reject", "Ack", "Cl_cancel", "Fack", "Cancel_ack", "Bind", "Bind_ack", "Bind_nak", "Alter_context", "Alter_context_resp", "AUTH3", "Shutdown", "Co_cancel", "Orphaned", "RTS"].get(v as usize).copied() }
fn fault(v: u64) -> Option<&'static str> { Some(match v { 5 => "nca_s_fault_access_denied", 0x6f7 => "nca_s_fault_ndr", 0x1c00001d => "nca_s_fault_context_mismatch", 0x1c010002 => "nca_op_rng_error", 0x1c010003 => "nca_unk_if", 0x1c010006 => "nca_wrong_boot_time", 0x1c010009 => "nca_you_crashed", 0x1c01000b => "nca_proto_error", 0x1c010013 => "nca_out_args_too_big", 0x1c010014 => "nca_server_too_busy", 0x1c010017 => "nca_unsupported_type", 0x1c00001c => "nca_invalid_pres_context_id", 0x1c010001 => "nca_comm_failure", 0x1c000001 => "nca_s_fault_int_div_by_zero", 0x1c000002 => "nca_s_fault_addr_error", 0x1c00000d => "nca_s_fault_cancel", 0x1c000012 => "nca_s_fault_unspec", _ => return None }) }

/// Common header of the connection-oriented protocol, checked strictly.
pub fn is_dcerpc(d: &[u8]) -> bool { d.len() >= 16 && d[0] == 5 && d[1] <= 1 && d[2] <= 20 && (d[4] & 0xee) == 0 && d[5] <= 3 && d[6] == 0 && d[7] == 0 && frag_len(d) >= 16 && frag_len(d) >= u16at(d, 10) as usize + 16 }
/// A complete PDU, the only kind worth showing for pipe reads and writes.
pub fn whole(d: &[u8]) -> bool { is_dcerpc(d) && d.len() >= frag_len(d) }
fn u16at(d: &[u8], o: usize) -> u16 { (if d.get(4).is_some_and(|x| x & 0x10 == 0) { be16(d, o) } else { le16(d, o) }).unwrap_or(0) }
fn u32at(d: &[u8], o: usize) -> u32 { (if d.get(4).is_some_and(|x| x & 0x10 == 0) { be32(d, o) } else { le32(d, o) }).unwrap_or(0) }
fn frag_len(d: &[u8]) -> usize { u16at(d, 8) as usize }

/// Presentation contexts and outstanding calls of one association.
#[derive(Default)]
pub struct State { ctx: HashMap<u16, Box<str>>, calls: Pending<(Box<str>, u16)> }
impl State {
    /// Follows every PDU in `d`, attaching interface, opnum and timing.
    pub fn track(&mut self, mut d: &[u8], cx: &mut FrameCx) {
        while is_dcerpc(d) {
            let n = frag_len(d).min(d.len());
            self.one(&d[..n], cx);
            d = &d[n..];
        }
    }
    fn one(&mut self, d: &[u8], cx: &mut FrameCx) {
        let id = u32at(d, 12) as u64;
        cx.meta.kv.push((&CALL, Val::U(id)));
        match d[2] {
            11 | 14 => {
                let le = d[4] & 0x10 != 0;
                let mut o = 28;
                for _ in 0..d.get(24).copied().unwrap_or(0) {
                    let (Some(u), Some(nt)) = (d.get(o + 4..o + 20), d.get(o + 2)) else { break };
                    if self.ctx.len() < 1 << 12 { self.ctx.insert(u16at(d, o), format!("{} V{}", guid_str(u, le), u16at(d, o + 20)).into()); }
                    o += 24 + *nt as usize * 20;
                }
            }
            0 => {
                let (op, i) = (u16at(d, 22), self.ctx.get(&u16at(d, 20)).cloned().unwrap_or_default());
                cx.meta.kv.push((&X_IF, Val::S(i.clone()))); cx.meta.kv.push((&X_OP, Val::U(op as u64)));
                if d[3] & 1 != 0 { self.calls.put(id, cx.pkt, cx.ts, (i, op)); }
            }
            2 | 3 => {
                let done = d[3] & 2 != 0;
                let r = if done { self.calls.take(id, cx.ts, &mut cx.meta, &REQ_IN, &TIME) } else { self.calls.0.get(&id).map(|c| { cx.meta.kv.push((&REQ_IN, Val::U(c.0 as u64 + 1))); cx.meta.kv.push((&TIME, Val::D(cx.ts - c.1))); c.2.clone() }) };
                if let Some((i, op)) = r { cx.meta.kv.push((&X_IF, Val::S(i))); cx.meta.kv.push((&X_OP, Val::U(op as u64))); }
            }
            _ => {}
        }
    }
}
#[derive(Default)]
struct Tcpd(State);
impl Decoder for Tcpd {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if cx.datagram { return Frame::Reject; }
        if d.len() < 16 { return if d[0] == 5 { Frame::Need(16) } else { Frame::Reject }; }
        if !is_dcerpc(d) { return Frame::Reject; }
        let n = frag_len(d);
        if d.len() < n { return Frame::Need(n); }
        self.0.track(&d[..n], cx);
        Frame::Pdu(n)
    }
}
fn syntax<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, le: bool) -> R<String> { let u = guid_str(b.bytes(o, 16)?, le); cx.add_str(f, b, o, 16, &u); Ok(u) }
fn shown(u: &str) -> &str { uuid_name(u).unwrap_or(u) }

pub fn dcerpc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    // Pipes can carry several PDUs back to back.
    while is_dcerpc(&b.d[o..]) {
        let n = frag_len(&b.d[o..]);
        if o > 0 { info_add!(cx, " # "); } else { cx.info.clear(); }
        cn(cx, b.sub(o, n))?;
        o += n;
        if o >= b.len() { return Ok(()); }
    }
    if o == 0 { return Err(Short); }
    Ok(())
}
fn drep<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize) -> R {
    cx.bytes(&DREP, b, o, n)?; cx.open(); cx.add(&DREP_B, b, o, 1, Value::U(b.u8(o)? as u64 >> 4)); cx.add(&DREP_C, b, o, 1, Value::U(b.u8(o)? as u64 & 15)); cx.be(&DREP_F, b, o + 1, 1)?; cx.close(); Ok(())
}
fn cn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&DCE, b, b.len());
    let le = b.u8(4)? & 0x10 != 0;
    let g = |o: usize, n: usize| if le { b.le(o, n) } else { b.be(o, n) };
    cx.be(&VER, b, 0, 1)?; cx.be(&VERM, b, 1, 1)?; let t = cx.be(&PTYPE, b, 2, 1)?;
    let f = cx.be(&FL, b, 3, 1)?; cx.open(); cx.flags(b, 3, 1, &[(&FL_OBJ, 128), (&FL_MAYBE, 64), (&FL_DNE, 32), (&FL_MPX, 16), (&FL_RES, 8), (&FL_CAN, 4), (&FL_LAST, 2), (&FL_FIRST, 1)])?; cx.close();
    drep(cx, b, 4, 4)?;
    let fl = cx.num(&FRAGLEN, b, 8, 2, le)?; let al = cx.num(&AUTHLEN, b, 10, 2, le)? as usize; let id = cx.num(&CALL, b, 12, 4, le)?;
    let frag = match f & 3 { 3 => "Single", 1 => "1st", 2 => "Last", _ => "Mid" };
    let ty = ptype(t).unwrap_or("Unknown");
    append!(cx, n, " {ty}, Fragment: {frag}, FragLen: {fl}, Call: {id}");
    let kv = Kv::of(cx).part(&CALL, id);
    info_add!(cx, "{ty}: call_id: {id}, Fragment: {frag}");
    // Security trailer: 8 bytes ahead of the credentials.
    let auth = if al > 0 && b.len() >= al + 8 + 16 { b.len() - al - 8 } else { b.len() };
    let mut call = None;
    match t {
        11 | 14 => {
            cx.num(&MAXX, b, 16, 2, le)?; cx.num(&MAXR, b, 18, 2, le)?; cx.num(&ASSOC, b, 20, 4, le)?; let k = cx.be(&NCTX, b, 24, 1)?;
            info_add!(cx, ", {k} context items:");
            let mut o = 28;
            for i in 0..k {
                let (nt, cid) = (b.u8(o + 2)? as usize, g(o, 2)?);
                let it = cx.add(&CTXITEM, b, o, 24 + nt * 20, Value::None); cx.open();
                cx.num(&CTXID, b, o, 2, le)?; cx.be(&NTRANS, b, o + 2, 1)?;
                let (v, vm) = (g(o + 20, 2)?, g(o + 22, 2)?);
                let a = cx.add(&ABS, b, o + 4, 20, Value::None); cx.open(); let u = syntax(cx, &ABS_ID, b, o + 4, le)?; cx.num(&ABS_V, b, o + 20, 2, le)?; cx.num(&ABS_VM, b, o + 22, 2, le)?; cx.close();
                append!(cx, a, ": {} V{v}.{vm}", shown(&u));
                info_add!(cx, "{}{} V{v}.{vm} (", if i > 0 { ", " } else { " " }, shown(&u));
                o += 24;
                for j in 0..nt {
                    let tv = g(o + 16, 4)?;
                    let a = cx.add(&TR, b, o, 20, Value::None); cx.open(); let u = syntax(cx, &TR_ID, b, o, le)?; cx.num(&TR_V, b, o + 16, 4, le)?; cx.close();
                    label!(cx, a, "Transfer Syntax[{}]: {} V{tv}", j + 1, shown(&u));
                    if j == 0 { append!(cx, it, "[{}]: Context ID:{cid}, {}", i + 1, shown(&u)); }
                    info_add!(cx, "{}{}", if j > 0 { ", " } else { "" }, if u.starts_with("6cb71c2c") { &u } else { shown(&u) });
                    o += 20;
                }
                info_add!(cx, ")");
                cx.close();
            }
        }
        12 | 15 => {
            let (x, r) = (cx.num(&MAXX, b, 16, 2, le)?, cx.num(&MAXR, b, 18, 2, le)?); cx.num(&ASSOC, b, 20, 4, le)?;
            let l = cx.num(&SECLEN, b, 24, 2, le)? as usize; if l > 0 { cx.str(&SECADDR, b, 26, l)?; }
            let mut o = (26 + l).next_multiple_of(4);
            let k = cx.be(&NRES, b, o, 1)?; o += 4;
            info_add!(cx, ", max_xmit: {x} max_recv: {r}, {k} results:");
            for i in 0..k {
                let r = g(o, 2)?;
                text!(cx, b, o, 24, "Ctx Item[{}]: {}", i + 1, RES.lookup(r).unwrap_or("Unknown")); cx.open();
                cx.num(&RES, b, o, 2, le)?; if r == 1 || r == 2 { cx.num(&REASON, b, o + 2, 2, le)?; }
                syntax(cx, &RES_ID, b, o + 4, le)?; cx.num(&RES_V, b, o + 20, 4, le)?; cx.close();
                info_add!(cx, "{}{}", if i > 0 { ", " } else { " " }, RES.lookup(r).unwrap_or("Unknown"));
                o += 24;
            }
        }
        13 => { let r = cx.num(&REJECT, b, 16, 2, le)?; info_add!(cx, " reason: {}", REJECT.lookup(r).unwrap_or("Unknown")); }
        0 => {
            cx.num(&HINT, b, 16, 4, le)?; let c = cx.num(&CTXID, b, 20, 2, le)?; let op = cx.num(&OPNUM, b, 22, 2, le)?;
            info_add!(cx, ", opnum: {op}, Ctx: {c}");
            let mut o = 24;
            if f & 0x80 != 0 { guid(cx, &OBJ, b, 24, le)?; o = 40; }
            if f & 1 != 0 { response_in(cx, &CALL, id, &REQ_IN, &RESP_IN); }
            call = Some((o, true));
        }
        2 => { cx.num(&HINT, b, 16, 4, le)?; let c = cx.num(&CTXID, b, 20, 2, le)?; cx.be(&CANCEL, b, 22, 1)?; cx.bytes(&RESV, b, 23, 1)?; info_add!(cx, ", Ctx: {c}"); call = Some((24, false)); }
        3 => {
            cx.num(&HINT, b, 16, 4, le)?; let c = cx.num(&CTXID, b, 20, 2, le)?; cx.be(&CANCEL, b, 22, 1)?; cx.be(&FFLAGS, b, 23, 1)?; cx.open(); cx.bits(&FEXT, b, 23, 1, 1)?; cx.close();
            let s = cx.num(&STATUS, b, 24, 4, le)?; cx.bytes(&RESV, b, 28, 4)?;
            info_add!(cx, ", Ctx: {c}, status: "); match fault(s) { Some(x) => info_add!(cx, "{x}"), None => info_add!(cx, "Unknown (0x{s:08x})") }
            call = Some((32, false));
        }
        _ => {}
    }
    if !matches!(t, 0) { if let Some(op) = kv.u(&X_OP) { cx.gen(&OPNUM, Value::U(op)); } kv.show(cx, &REQ_IN); kv.show(cx, &TIME); }
    let mut privacy = false; let mut stub_end = auth;
    if auth < b.len() {
        let (ty, lv, pad) = (b.u8(auth)?, b.u8(auth + 1)?, b.u8(auth + 2)? as usize);
        privacy = lv == 6;
        stub_end = auth.saturating_sub(pad);
        if matches!(t, 0 | 2 | 3) && pad > 0 && !privacy { cx.bytes(&AU_PADB, b, stub_end, pad.min(auth))?; }
        let a = cx.add(&AUTH, b, auth, b.len() - auth, Value::None); append!(cx, a, ": {}, {}, AuthContextId({})", AU_TYPE.lookup(ty as u64).unwrap_or("Unknown"), AU_LVL.lookup(lv as u64).unwrap_or("Unknown"), g(auth + 4, 4)?);
        cx.open(); cx.be(&AU_TYPE, b, auth, 1)?; cx.be(&AU_LVL, b, auth + 1, 1)?; cx.be(&AU_PAD, b, auth + 2, 1)?; cx.be(&AU_RSV, b, auth + 3, 1)?; cx.num(&AU_CTX, b, auth + 4, 4, le)?;
        if !matches!(ty, 9 | 10 | 16) { cx.bytes(&AU_CRED, b, auth + 8, al)?; }
        cx.close();
        if matches!(ty, 9 | 10) { let (d, l) = (cx.depth, cx.info.clone()); let _ = l; super::winauth::blob(cx, b.at(auth + 8)); cx.depth = d; }
    }
    if let Some((o, req)) = call { if t != 3 { payload(cx, b.sub(o, stub_end.saturating_sub(o)), kv, req, f & 3 == 3, privacy)?; } }
    Ok(())
}
/// Hands a complete stub to its interface, naming the operation in the Info column.
fn payload<'a>(cx: &mut Cx<'a>, s: Buf<'a>, kv: Kv<'a>, req: bool, whole: bool, enc: bool) -> R {
    if !whole { if !s.is_empty() { cx.add(&FRAGDATA, s, 0, s.len(), Value::Y(s.d)); } return Ok(()); }
    let (Some(i), Some(op)) = (kv.s(&X_IF), kv.u(&X_OP)) else { if !s.is_empty() { cx.add(&STUB, s, 0, s.len(), Value::Y(s.d)); } return Ok(()) };
    if enc { if !s.is_empty() { cx.add(&ENCSTUB, s, 0, s.len(), Value::Y(s.d)); } }
    let (i, v) = i.split_once(' ').unwrap_or((i, ""));
    iface(cx, s, i, v, op, req, enc)
}
fn iface<'a>(cx: &mut Cx<'a>, s: Buf<'a>, i: &'a str, v: &str, op: u64, req: bool, enc: bool) -> R {
    let Some(f) = IFACES.iter().find(|f| f.id == i) else {
        if !enc && !s.is_empty() { cx.add(&STUB, s, 0, s.len(), Value::Y(s.d)); }
        if uuid_name(i).is_none() && !i.is_empty() { cx.gen(&UNKIF, Value::B(true)); info_add!(cx, " {i} {v}"); }
        return Ok(());
    };
    let k = if enc { NOP } else { let k = cx.add(&PAYSTUB, s, 0, s.len(), Value::None); append!(cx, k, " ({} bytes)", s.len()); k }; let _ = k;
    let name = f.ops.split(' ').nth(op as usize).filter(|n| *n != "-");
    let n = cx.layer(f.proto, s, s.len());
    let dir = if req { "request" } else { "response" };
    if cx.wants_info() { let l = cx.info.rfind(" # ").map_or(0, |x| x + 3); cx.info.truncate(l); }
    match name { Some(x) => { append!(cx, n, ", {x}"); info_add!(cx, "{}{x} {dir}", f.prefix); } None => { append!(cx, n, ", unknown operation {op}"); info_add!(cx, "Unknown operation {op} {dir}"); } }
    let k = cx.add(f.op, s, 0, 0, Value::U(op)); if let Some(x) = name { label!(cx, k, "Operation: {x} ({op})"); } cx.flag(k, GENERATED);
    if !enc && !s.is_empty() { text!(cx, s, 0, s.len(), "Stub data ({} bytes)", s.len()); }
    Ok(())
}

fn is_dg(d: &[u8]) -> bool { d.len() >= 80 && d[0] == 4 && d[1] <= 19 && (d[2] & 0x81) == 0 && d[3] & 0xfd == 0 && d[4] & 0xee == 0 && d[5] <= 3 }
/// Datagram calls, keyed by activity and sequence number.
#[derive(Default)]
struct Dg(HashMap<([u8; 16], u32), (u32, i64)>);
impl Decoder for Dg {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if !is_dg(d) { return Frame::Reject; }
        let seq = u32at(d, 64);
        let k = (d[40..56].try_into().unwrap(), seq);
        cx.meta.kv.push((&D_SEQ, Val::U(seq as u64)));
        if d[1] == 0 { if self.0.len() < 1 << 16 { self.0.entry(k).or_insert((cx.pkt, cx.ts)); } }
        else if d[1] == 2 || d[1] == 3 { if let Some((p, t)) = self.0.get(&k) { cx.meta.kv.push((&REQ_IN, Val::U(*p as u64 + 1))); cx.meta.kv.push((&TIME, Val::D(cx.ts - t))); } }
        Frame::Pdu(d.len())
    }
}
fn dg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if !is_dg(b.d) { return Err(Short); }
    let n = cx.layer(&DCE, b, b.len());
    let le = b.u8(4)? & 0x10 != 0;
    cx.be(&VER, b, 0, 1)?; let t = cx.be(&PTYPE, b, 1, 1)?;
    let f = cx.be(&D_F1, b, 2, 1)?; cx.open(); cx.flags(b, 2, 1, &[(&D1_80, 128), (&D1_BC, 64), (&D1_ID, 32), (&D1_MB, 16), (&D1_NF, 8), (&D1_FR, 4), (&D1_LF, 2), (&D1_01, 1)])?; cx.close();
    cx.be(&D_F2, b, 3, 1)?; cx.open(); cx.bits(&D2_CP, b, 3, 1, 2)?; cx.close();
    drep(cx, b, 4, 3)?; cx.be(&D_SHI, b, 7, 1)?;
    guid(cx, &OBJ, b, 8, le)?; let i = guid_str(b.bytes(24, 16)?, le); cx.add_str(&D_IF, b, 24, 16, &i); guid(cx, &D_ACT, b, 40, le)?;
    let bt = if le { b.le32(56)? } else { b.be32(56)? }; unix_time(cx, &D_BOOT, b, 56, bt as i64, 0, 4);
    cx.num(&D_IFV, b, 60, 4, le)?; let seq = cx.num(&D_SEQ, b, 64, 4, le)?; let op = cx.num(&OPNUM, b, 68, 2, le)?; cx.num(&D_IH, b, 70, 2, le)?; cx.num(&D_AH, b, 72, 2, le)?;
    let l = cx.num(&D_FLEN, b, 74, 2, le)? as usize; let fnum = cx.num(&D_FNUM, b, 76, 2, le)?; cx.be(&D_AP, b, 78, 1)?; cx.be(&D_SLO, b, 79, 1)?;
    let ty = ptype(t).unwrap_or("Unknown");
    append!(cx, n, " {ty}, Seq: {seq}, Serial: {}, Frag: {fnum}, FragLen: {l}", (b.u8(7)? as u32) << 8 | b.u8(79)? as u32);
    info!(cx, "{ty}: seq: {seq}, opnum: {op}, len: {l}");
    if t == 0 { response_in(cx, &D_SEQ, seq, &REQ_IN, &RESP_IN); }
    let kv = Kv::of(cx); kv.show(cx, &REQ_IN); kv.show(cx, &TIME);
    let s = b.sub(80, l);
    if matches!(t, 0 | 2) { if f & 4 != 0 { if !s.is_empty() { cx.add(&FRAGDATA, s, 0, s.len(), Value::Y(s.d)); } } else { let i = cx.arena.alloc_str(&i); iface(cx, s, i, "V0", op, t == 0, false)?; } }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_check() {
        let mut h = vec![5, 0, 0, 3, 0x10, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0];
        assert!(is_dcerpc(&h));
        h[8] = 8; assert!(!is_dcerpc(&h)); // shorter than its own header
        h[8] = 24; h[2] = 99; assert!(!is_dcerpc(&h));
    }
}
