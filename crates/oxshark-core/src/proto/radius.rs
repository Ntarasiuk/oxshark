//! RADIUS (RFC 2865, 2866, 2868, 2869, 3162, 5176 and vendor attributes).
use super::{appkit::*, attrs::{self, K}, dhcp::enterprise};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const CODES: &[(u64, &str)] = &[(1, "Access-Request"), (2, "Access-Accept"), (3, "Access-Reject"), (4, "Accounting-Request"), (5, "Accounting-Response"), (6, "Accounting-Status"), (7, "Password-Request"), (8, "Password-Ack"), (9, "Password-Reject"), (10, "Accounting-Message"), (11, "Access-Challenge"), (12, "Status-Server"), (13, "Status-Client"), (21, "Resource-Free-Request"), (22, "Resource-Free-Response"), (23, "Resource-Query-Request"), (24, "Query_Response"), (25, "Alternate-Resource-Reclaim-Request"), (26, "NAS-Reboot-Request"), (27, "NAS-Reboot-Response"), (29, "Next-Passcode"), (30, "New-Pin"), (31, "Terminate-Session"), (32, "Password-Expired"), (33, "Event-Request"), (34, "Event-Response"), (40, "Disconnect-Request"), (41, "Disconnect-ACK"), (42, "Disconnect-NAK"), (43, "CoA-Request"), (44, "CoA-ACK"), (45, "CoA-NAK"), (50, "IP-Address-Allocate"), (51, "IP-Address-Release"), (129, "ALU-State-Request"), (130, "ALU-State-Accept"), (131, "ALU-State-Reject"), (132, "ALU-State-Error")];
fields! {
    RADIUS = proto("radius", "RADIUS Protocol", "RADIUS");
    REQ = boolean("radius.req", "Request").flag("True", "False");
    RSP = boolean("radius.rsp", "Response").flag("True", "False");
    CODE = uint("radius.code", "Code").vals(CODES);
    ID = uint("radius.id", "Identifier");
    LEN = uint("radius.length", "Length");
    AUTH = bytes("radius.authenticator", "Authenticator");
    REQF = framenum("radius.reqframe", "Request Frame");
    RSPF = framenum("radius.rspframe", "Response Frame");
    TIME = duration("radius.time", "Time from request");
    DUP = uint("radius.dup", "Duplicate Message ID");
    RQDUP = framenum("radius.req.dup", "Duplicate Request Frame Number");
    RSDUP = framenum("radius.rsp.dup", "Duplicate Response Frame Number");
    AVP = bytes("radius.avp", "AVP");
    AT = uint("radius.avp.type", "Type");
    AL = uint("radius.avp.length", "Length");
    VID = uint("radius.avp.vendor_id", "Vendor ID").vals_fn(vendor);
    VT = uint("radius.avp.vendor_type", "Type");
    VL = uint("radius.avp.vendor_len", "Length");
    UNK = bytes("radius.Unknown_Attribute", "Unknown-Attribute");
    CHAPP = bytes("radius.CHAP_Password", "CHAP-Password");
    CHAPI = hex("radius.CHAP_Ident", "CHAP Ident", 2);
    CHAPS = bytes("radius.CHAP_String", "CHAP String");
    IPX = string("radius.Framed-IPX-Network", "Framed-IPX-Network");
    FIP = ipv4("radius.Framed-IP-Address", "Framed-IP-Address");
    LIP = ipv4("radius.Login-IP-Host", "Login-IP-Host");
    EVT = hex("radius.egress_vlanid_tag", "Tag", 8).vals(TAGGED);
    EVP = hex("radius.egress_vlanid_pad", "Pad", 8);
    EVI = uint("radius.egress_vlanid", "Vlan ID");
    ENT = hex("radius.egress_vlan_name_tag", "Tag", 2).vals(TAGGED);
    ENN = string("radius.egress_vlan_name", "Vlan Name");
    UPW = bytes("radius.User_Password_encrypted", "User-Password (encrypted)");
    TPW = bytes("radius.Tunnel_Password_encrypted", "Tunnel-Password (encrypted)");
    MSK = bytes("radius.MS_MPPE_Send_Key_encrypted", "MS-MPPE-Send-Key (encrypted)");
    MRK = bytes("radius.MS_MPPE_Recv_Key_encrypted", "MS-MPPE-Recv-Key (encrypted)");
    MCK = bytes("radius.MS_CHAP_MPPE_Keys_encrypted", "MS-CHAP-MPPE-Keys (encrypted)");
    T64 = hex("radius.Tunnel_Type.tag", "Tag", 2);
    T65 = hex("radius.Tunnel_Medium_Type.tag", "Tag", 2);
    T66 = hex("radius.Tunnel_Client_Endpoint.tag", "Tag", 2);
    T67 = hex("radius.Tunnel_Server_Endpoint.tag", "Tag", 2);
    T69 = hex("radius.Tunnel_Password.tag", "Tag", 2);
    T81 = hex("radius.Tunnel_Private_Group_Id.tag", "Tag", 2);
    T82 = hex("radius.Tunnel_Assignment_Id.tag", "Tag", 2);
    T83 = hex("radius.Tunnel_Preference.tag", "Tag", 2);
    T90 = hex("radius.Tunnel_Client_Auth_Id.tag", "Tag", 2);
    T91 = hex("radius.Tunnel_Server_Auth_Id.tag", "Tag", 2);
}
const TAGGED: &[(u64, &str)] = &[(0x31, "Tagged"), (0x32, "Untagged")];
const ERR: &[(u64, &str)] = &[(201, "Residual-Context-Removed"), (202, "Invalid-EAP-Packet"), (401, "Unsupported-Attribute"), (402, "Missing-Attribute"), (403, "NAS-Identification-Mismatch"), (404, "Invalid-Request"), (405, "Unsupported-Service"), (406, "Unsupported-Extension"), (407, "Invalid-Attribute-Value"), (501, "Administratively-Prohibited"), (502, "Proxy-Request-Not-Routable"), (503, "Session-Context-Not-Found"), (504, "Session-Context-Not-Removable"), (505, "Proxy-Processing-Error"), (506, "Resources-Unavailable"), (507, "Request-Initiated"), (508, "Multiple-Session-Selection-Unsupported")];
const TERM: &[(u64, &str)] = &[(1, "User-Request"), (2, "Lost-Carrier"), (3, "Lost-Service"), (4, "Idle-Timeout"), (5, "Session-Timeout"), (6, "Admin-Reset"), (7, "Admin-Reboot"), (8, "Port-Error"), (9, "NAS-Error"), (10, "NAS-Request"), (11, "NAS-Reboot"), (12, "Port-Unneeded"), (13, "Port-Preempted"), (14, "Port-Suspended"), (15, "Service-Unavailable"), (16, "Callback"), (17, "User-Error"), (18, "Host-Request"), (19, "Supplicant-Restart"), (20, "Reauthentication-Failure"), (21, "Port-Reinit"), (22, "Port-Disabled")];
const PORTS: &[(u64, &str)] = &[(0, "Async"), (1, "Sync"), (2, "ISDN"), (3, "ISDN-V120"), (4, "ISDN-V110"), (5, "Virtual"), (6, "PIAFS"), (7, "HDLC-Clear-Channel"), (8, "X.25"), (9, "X.75"), (10, "G.3-Fax"), (11, "SDSL"), (12, "ADSL-CAP"), (13, "ADSL-DMT"), (14, "IDSL"), (15, "Ethernet"), (16, "xDSL"), (17, "Cable"), (18, "Wireless-Other"), (19, "Wireless-802.11"), (20, "Token-Ring"), (21, "FDDI"), (30, "PPPoA"), (31, "PPPoEoA"), (32, "PPPoEoE"), (33, "PPPoEoVLAN"), (34, "PPPoEoQinQ"), (35, "xPON")];
const TUN: &[(u64, &str)] = &[(1, "PPTP"), (2, "L2F"), (3, "L2TP"), (4, "ATMP"), (5, "VTP"), (6, "AH"), (7, "IP"), (8, "MIN-IP"), (9, "ESP"), (10, "GRE"), (11, "DVS"), (12, "IP-in-IP"), (13, "VLAN")];
crate::attrs! { "radius.";
    0 1 Str "User_Name"; 0 2 Enc "User_Password"; 0 4 Ip4 "NAS_IP_Address"; 0 5 U32 "NAS_Port";
    0 6 U32 "Service_Type" = &[(1, "Login-User"), (2, "Framed-User"), (3, "Callback-Login-User"), (4, "Callback-Framed-User"), (5, "Outbound-User"), (6, "Administrative-User"), (7, "NAS-Prompt-User"), (8, "Authenticate-Only"), (9, "Callback-NAS-Prompt"), (10, "Call-Check"), (11, "Callback-Administrative"), (12, "Voice"), (13, "Fax"), (14, "Modem-Relay"), (15, "IAPP-Register"), (16, "IAPP-AP-Check"), (17, "Authorize-Only")];
    0 7 U32 "Framed_Protocol" = &[(1, "PPP"), (2, "SLIP"), (3, "ARAP"), (4, "Gandalf-SLML"), (5, "Xylogics-IPX-SLIP"), (6, "X.75-Synchronous"), (7, "GPRS-PDP-Context")];
    0 8 Ip4 "Framed_IP_Address"; 0 9 Ip4 "Framed_IP_Netmask"; 0 10 U32 "Framed_Routing" = &[(0, "None"), (1, "Broadcast"), (2, "Listen"), (3, "Broadcast-Listen")]; 0 11 Str "Filter_Id"; 0 12 U32 "Framed_MTU";
    0 13 U32 "Framed_Compression" = &[(0, "None"), (1, "Van-Jacobson-TCP-IP"), (2, "IPX-Header-Compression"), (3, "Stac-LZS")]; 0 14 Ip4 "Login_IP_Host";
    0 15 U32 "Login_Service" = &[(0, "Telnet"), (1, "Rlogin"), (2, "TCP-Clear"), (3, "PortMaster"), (4, "LAT"), (5, "X25-PAD"), (6, "X25-T3POS"), (8, "TCP-Clear-Quiet")];
    0 16 U32 "Login_TCP_Port"; 0 18 Str "Reply_Message"; 0 19 Str "Callback_Number"; 0 20 Str "Callback_Id"; 0 22 Str "Framed_Route"; 0 24 Oct "State"; 0 25 Oct "Class"; 0 26 Oct "Vendor_Specific"; 0 27 U32 "Session_Timeout"; 0 28 U32 "Idle_Timeout";
    0 29 U32 "Termination_Action" = &[(0, "Default"), (1, "RADIUS-Request")]; 0 30 Str "Called_Station_Id"; 0 31 Str "Calling_Station_Id"; 0 32 Str "NAS_Identifier"; 0 33 Oct "Proxy_State"; 0 34 Str "Login_LAT_Service"; 0 35 Str "Login_LAT_Node"; 0 36 Oct "Login_LAT_Group";
    0 37 U32 "Framed_AppleTalk_Link"; 0 38 U32 "Framed_AppleTalk_Network"; 0 39 Str "Framed_AppleTalk_Zone";
    0 40 U32 "Acct_Status_Type" = &[(1, "Start"), (2, "Stop"), (3, "Interim-Update"), (7, "Accounting-On"), (8, "Accounting-Off"), (9, "Tunnel-Start"), (10, "Tunnel-Stop"), (11, "Tunnel-Reject"), (12, "Tunnel-Link-Start"), (13, "Tunnel-Link-Stop"), (14, "Tunnel-Link-Reject"), (15, "Failed")];
    0 41 U32 "Acct_Delay_Time"; 0 42 U32 "Acct_Input_Octets"; 0 43 U32 "Acct_Output_Octets"; 0 44 Str "Acct_Session_Id"; 0 45 U32 "Acct_Authentic" = &[(1, "RADIUS"), (2, "Local"), (3, "Remote"), (4, "Diameter")]; 0 46 U32 "Acct_Session_Time"; 0 47 U32 "Acct_Input_Packets"; 0 48 U32 "Acct_Output_Packets"; 0 49 U32 "Acct_Terminate_Cause" = TERM;
    0 50 Str "Acct_Multi_Session_Id"; 0 51 U32 "Acct_Link_Count"; 0 52 U32 "Acct_Input_Gigawords"; 0 53 U32 "Acct_Output_Gigawords"; 0 55 Time "Event_Timestamp"; 0 56 Oct "Egress_VLANID"; 0 57 U32 "Ingress_Filters"; 0 58 Oct "Egress_VLAN_Name"; 0 59 Oct "User_Priority_Table"; 0 60 Oct "CHAP_Challenge"; 0 61 U32 "NAS_Port_Type" = PORTS; 0 62 U32 "Port_Limit"; 0 63 Str "Login_LAT_Port";
    0 64 TagInt "Tunnel_Type" = TUN; 0 65 TagInt "Tunnel_Medium_Type" = &[(1, "IPv4"), (2, "IPv6"), (3, "NSAP"), (4, "HDLC"), (5, "BBN-1822"), (6, "IEEE-802"), (7, "E.163"), (8, "E.164"), (9, "F.69"), (10, "X.121"), (11, "IPX"), (12, "Appletalk"), (13, "DecNet-IV"), (14, "Banyan-Vines"), (15, "E.164-NSAP")];
    0 66 TagStr "Tunnel_Client_Endpoint"; 0 67 TagStr "Tunnel_Server_Endpoint"; 0 68 Str "Acct_Tunnel_Connection"; 0 69 Enc "Tunnel_Password"; 0 70 Oct "ARAP_Password"; 0 71 Oct "ARAP_Features"; 0 72 U32 "ARAP_Zone_Access" = &[(1, "Default-Zone"), (2, "Zone-Filter-Inclusive"), (4, "Zone-Filter-Exclusive")]; 0 73 U32 "ARAP_Security"; 0 74 Str "ARAP_Security_Data"; 0 75 U32 "Password_Retry"; 0 76 U32 "Prompt" = &[(0, "No-Echo"), (1, "Echo")]; 0 77 Str "Connect_Info"; 0 78 Str "Configuration_Token"; 0 79 Oct "EAP_Message"; 0 80 Oct "Message_Authenticator";
    0 81 TagStr "Tunnel_Private_Group_Id"; 0 82 TagStr "Tunnel_Assignment_Id"; 0 83 TagInt "Tunnel_Preference"; 0 84 Oct "ARAP_Challenge_Response"; 0 85 U32 "Acct_Interim_Interval"; 0 86 U32 "Acct_Tunnel_Packets_Lost"; 0 87 Str "NAS_Port_Id"; 0 88 Str "Framed_Pool"; 0 89 Oct "Chargeable_User_Identity"; 0 90 TagStr "Tunnel_Client_Auth_Id"; 0 91 TagStr "Tunnel_Server_Auth_Id"; 0 92 Str "NAS_Filter_Rule"; 0 94 Oct "Originating_Line_Info";
    0 95 Ip6 "NAS_IPv6_Address"; 0 96 Oct "Framed_Interface_Id"; 0 97 Prefix6 "Framed_IPv6_Prefix"; 0 98 Ip6 "Login_IPv6_Host"; 0 99 Str "Framed_IPv6_Route"; 0 100 Str "Framed_IPv6_Pool"; 0 101 U32 "Error_Cause" = ERR; 0 102 Oct "EAP_Key_Name"; 0 123 Prefix6 "Delegated_IPv6_Prefix"; 0 124 Oct "MIP6_Feature_Vector"; 0 126 Str "Operator_Name"; 0 127 Oct "Location_Information"; 0 128 Oct "Location_Data"; 0 129 Oct "Basic_Location_Policy_Rules"; 0 130 Oct "Extended_Location_Policy_Rules"; 0 131 U32 "Location_Capable"; 0 132 U32 "Requested_Location_Info";
    0 133 U32 "Framed_Management" = &[(1, "SNMP"), (2, "Web-Based"), (3, "Netconf"), (4, "FTP"), (5, "TFTP"), (6, "SFTP"), (7, "RCP"), (8, "SCP")]; 0 134 U32 "Management_Transport_Protection" = &[(1, "No-Protection"), (2, "Integrity-Protection"), (3, "Integrity-Confidentiality-Protection")]; 0 135 Str "Management_Policy_Id"; 0 136 U32 "Management_Privilege_Level"; 0 137 Oct "PKM_SS_Cert"; 0 138 Oct "PKM_CA_Cert"; 0 139 Oct "PKM_Config_Settings"; 0 140 Oct "PKM_Cryptosuite_List"; 0 141 U32 "PKM_SAID"; 0 142 Oct "PKM_SA_Descriptor"; 0 143 Oct "PKM_Auth_Key"; 0 144 Str "DS_Lite_Tunnel_Name"; 0 168 Ip6 "Framed_IPv6_Address"; 0 169 Ip6 "DNS_Server_IPv6_Address"; 0 171 Str "Delegated_IPv6_Prefix_Pool"; 0 172 Str "Stateful_IPv6_Address_Pool";
    9 1 Str "Cisco_AVPair"; 9 2 Str "Cisco_NAS_Port";
    311 1 Oct "MS_CHAP_Response"; 311 2 Str "MS_CHAP_Error"; 311 3 Oct "MS_CHAP_CPW_1"; 311 4 Oct "MS_CHAP_CPW_2"; 311 5 Oct "MS_CHAP_LM_Enc_PW"; 311 6 Oct "MS_CHAP_NT_Enc_PW"; 311 7 U32 "MS_MPPE_Encryption_Policy" = &[(1, "Encryption-Allowed"), (2, "Encryption-Required")]; 311 8 U32 "MS_MPPE_Encryption_Types"; 311 9 U32 "MS_RAS_Vendor"; 311 10 Str "MS_CHAP_Domain"; 311 11 Oct "MS_CHAP_Challenge"; 311 12 Enc "MS_CHAP_MPPE_Keys"; 311 13 U32 "MS_BAP_Usage"; 311 14 U32 "MS_Link_Utilization_Threshold"; 311 15 U32 "MS_Link_Drop_Time_Limit"; 311 16 Enc "MS_MPPE_Send_Key"; 311 17 Enc "MS_MPPE_Recv_Key"; 311 18 Str "MS_RAS_Version"; 311 19 Oct "MS_Old_ARAP_Password"; 311 20 Oct "MS_New_ARAP_Password"; 311 21 U32 "MS_ARAP_PW_Change_Reason"; 311 22 Oct "MS_Filter"; 311 23 U32 "MS_Acct_Auth_Type"; 311 24 U32 "MS_Acct_EAP_Type"; 311 25 Oct "MS_CHAP2_Response"; 311 26 Oct "MS_CHAP2_Success"; 311 27 Oct "MS_CHAP2_CPW"; 311 28 Ip4 "MS_Primary_DNS_Server"; 311 29 Ip4 "MS_Secondary_DNS_Server"; 311 30 Ip4 "MS_Primary_NBNS_Server"; 311 31 Ip4 "MS_Secondary_NBNS_Server";
    10415 1 Str "3GPP_IMSI"; 10415 2 U32 "3GPP_Charging_ID"; 10415 3 U32 "3GPP_PDP_Type"; 10415 4 Ip4 "3GPP_Charging_Gateway_Address"; 10415 5 Str "3GPP_GPRS_Negotiated_QoS_profile"; 10415 6 Ip4 "3GPP_SGSN_Address"; 10415 7 Ip4 "3GPP_GGSN_Address"; 10415 8 Str "3GPP_IMSI_MCC_MNC"; 10415 9 Str "3GPP_GGSN_MCC_MNC"; 10415 10 Str "3GPP_NSAPI"; 10415 11 U32 "3GPP_Session_Stop_Indicator"; 10415 12 Str "3GPP_Selection_Mode"; 10415 13 Str "3GPP_Charging_Characteristics"; 10415 14 Ip6 "3GPP_Charging_Gateway_IPv6_Address"; 10415 15 Ip6 "3GPP_SGSN_IPv6_Address"; 10415 16 Ip6 "3GPP_GGSN_IPv6_Address"; 10415 18 Str "3GPP_SGSN_MCC_MNC"; 10415 19 U32 "3GPP_Teardown_Indicator"; 10415 20 Str "3GPP_IMEISV"; 10415 21 U32 "3GPP_RAT_Type" = &[(1, "UTRAN"), (2, "GERAN"), (3, "WLAN"), (4, "GAN"), (5, "HSPA_Evolution"), (6, "EUTRAN"), (7, "Virtual"), (8, "EUTRAN-NB-IoT"), (51, "NG-RAN")]; 10415 22 Oct "3GPP_User_Location_Info"; 10415 23 Oct "3GPP_MS_TimeZone"; 10415 25 Oct "3GPP_Packet_Filter"; 10415 26 Str "3GPP_Negotiated_DSCP"; 10415 27 U32 "3GPP_Allocate_IP_Type";
}
pub static ATTR_MODULE: Module = Module { fields: &ATTR_FIELDS, dissectors: &[] };
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&RADIUS, radius).on(&[On(Udp, 1812), On(Udp, 1813), On(Udp, 1645), On(Udp, 1646), On(Udp, 1700), On(Udp, 3799)]).heur(ok).decoder(|| Box::new(Dec::default()))] };

fn vendor(v: u64) -> Option<&'static str> { enterprise(v).or(match v { 9048 => Some("Alcatel"), 24757 => Some("WiMAX Forum"), 5535 => Some("3GPP2"), 12356 => Some("Fortinet, Inc."), 429 => Some("U.S. Robotics, Inc."), _ => None }) }
fn ok(d: &[u8]) -> bool { d.len() >= 20 && CODE.lookup(d[0] as u64).is_some() && { let l = u16::from_be_bytes([d[2], d[3]]) as usize; (20..=4096).contains(&l) } }
fn is_req(c: u8) -> bool { matches!(c, 1 | 4 | 7 | 12 | 13 | 21 | 23 | 25 | 26 | 33 | 40 | 43 | 50 | 51 | 129) }
fn is_rsp(c: u8) -> bool { matches!(c, 2 | 3 | 5 | 8 | 9 | 11 | 22 | 24 | 27 | 34 | 41 | 42 | 44 | 45 | 130..=132) }
/// Requests are keyed by identifier; a reused identifier is a retransmission only when the authenticator is the same.
#[derive(Default)]
struct Dec { m: Matcher, seen: hashbrown::HashMap<u64, ([u8; 16], u32)> }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if !ok(d) { return Frame::Reject; }
        let key = d[1] as u64 | (if d[0] == 4 || d[0] == 5 { 1 } else if d[0] >= 40 { 2 } else { 0 }) << 8;
        if is_req(d[0]) {
            let mut a = [0; 16]; a.copy_from_slice(&d[4..20]);
            match self.seen.get(&key) {
                Some((x, p)) if *x == a => { cx.meta.kv.push((&RQDUP, crate::stream::Val::U(*p as u64 + 1))); cx.meta.kv.push((&DUP, crate::stream::Val::U(d[1] as u64))); }
                _ => { self.seen.insert(key, (a, cx.pkt)); self.m.map.remove(&key); self.m.request(key, cx); }
            }
        } else if is_rsp(d[0]) {
            if let Some(Req { resp: Some(p), .. }) = self.m.response(key, cx, &REQF, Some(&TIME)) { cx.meta.kv.push((&RSDUP, crate::stream::Val::U(p as u64 + 1))); cx.meta.kv.push((&DUP, crate::stream::Val::U(d[1] as u64))); }
        }
        Frame::Pdu(d.len())
    }
}
fn radius<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let want = b.be16(2)? as usize; let len = want.min(b.len());
    cx.layer(&RADIUS, b, len);
    let c = b.u8(0)?;
    info!(cx, "{} id={}", CODE.lookup(c as u64).unwrap_or("Unknown Packet"), b.u8(1)?);
    cx.be(&CODE, b, 0, 1)?;
    let i = cx.be(&ID, b, 1, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Packet identifier: 0x{i:x} ({i})"); }
    cx.be(&LEN, b, 2, 2)?; cx.bytes(&AUTH, b, 4, 16)?;
    if is_req(c) { cx.gen(&REQ, Value::B(true)); let key = i | (if c == 4 { 1 } else if c >= 40 { 2 } else { 0 }) << 8; cx.link_response(key, &REQF, &RSPF); }
    if is_rsp(c) { cx.gen(&RSP, Value::B(true)); }
    cx.add_meta();
    if len > 20 { text!(cx, b, 20, len - 20, "Attribute Value Pairs"); cx.open(); let r = avps(cx, b.sub(20, len - 20)); cx.close(); r?; }
    if want > len { return Err(Short); }
    Ok(())
}
fn avps<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0; let mut eap: Vec<u8> = vec![]; let mut parts = 0;
    while o < b.len() {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize);
        if l < 2 || o + l > b.len() { cx.expert(Sev::Error, "Malformed", "Not enough room in packet for AVP"); return Err(Short); }
        let v = b.sub(o + 2, l - 2);
        let k = cx.add(&AVP, b, o, l, Value::Y(b.bytes(o, l)?));
        cx.open();
        cx.be(&AT, b, o, 1)?; cx.be(&AL, b, o + 1, 1)?;
        let a = attrs::find(&ATTRS, 0, t as u32);
        let name = match t { 3 => "CHAP-Password", 23 => "Framed-IPX-Network", _ => a.map_or("Unknown-Attribute", |a| a.f.label) };
        label!(cx, k, "AVP: t={name}({t}) l={l}");
        if t == 79 {
            eap.extend_from_slice(v.d); parts += 1;
            let last = b.d.get(o + l) != Some(&79);
            if !last || !REG.by_name.contains_key("eap") { cx.bytes(&a.unwrap().f, v, 0, v.len())?; }
            if last {
                append!(cx, k, " Last Segment[{parts}]");
                let whole = if parts == 1 { v } else { cx.source_vec("Reassembled EAP", &eap) };
                if REG.by_name.contains_key("eap") { let keep = std::mem::take(&mut cx.info); cx.call_named("eap", whole); if cx.info.is_empty() { cx.info = keep; } cx.protocol = "RADIUS"; }
                eap.clear(); parts = 0;
            } else { append!(cx, k, " Segment[{parts}]"); }
        } else if t == 26 && v.len() >= 4 {
            let id = v.be32(0)?;
            append!(cx, k, " vnd={}({id})", vendor(id as u64).unwrap_or("Unknown"));
            cx.be(&VID, v, 0, 4)?;
            // USR and Lucent style vendors use wider type fields; those are left as raw data.
            let mut p = 4;
            while !matches!(id, 429 | 4846) && p + 2 <= v.len() {
                let (vt, vl) = (v.u8(p)?, v.u8(p + 1)? as usize);
                if vl < 2 || p + vl > v.len() { cx.expert(Sev::Error, "Malformed", "Not enough room in packet for VSA"); break; }
                let a = attrs::find(&ATTRS, id, vt as u32);
                text!(cx, v, p, vl, "VSA: t={}({vt}) l={vl}", a.map_or("Unknown-Attribute", |a| a.f.label));
                let n = if cx.full() { cx.nodes.len() as N - 1 } else { NOP };
                cx.open(); cx.be(&VT, v, p, 1)?; cx.be(&VL, v, p + 1, 1)?; value(cx, id, vt, a, v.sub(p + 2, vl - 2), n)?; cx.close();
                p += vl;
            }
        } else { value(cx, 0, t, a, v, k)?; }
        cx.close(); o += l;
    }
    Ok(())
}
fn shown(cx: &mut Cx, n: N, f: &Field, v: Value) {
    if cx.full() { let s = match v { Value::U(x) => match f.lookup(x) { Some(s) => format!("{s}({x})"), None if !matches!(f.vals, Vals::None) => format!("Unknown({x})"), None => x.to_string() }, _ => v.pretty(f) }; append!(cx, n, " val={s}"); }
}
fn value<'a>(cx: &mut Cx<'a>, ven: u32, t: u8, a: Option<&'static attrs::Attr>, v: Buf<'a>, n: N) -> R {
    let l = v.len();
    match (ven, t) {
        (0, 3) => {
            if l != 17 { append!(cx, n, " val=[wrong length for CHAP-Password]"); return Ok(()); }
            cx.bytes(&CHAPP, v, 0, l)?; shown(cx, n, &CHAPP, Value::Y(v.d)); cx.open(); cx.be(&CHAPI, v, 0, 1)?; cx.bytes(&CHAPS, v, 1, 16)?; cx.close();
        }
        (0, 23) => {
            if l != 4 { append!(cx, n, " val=[wrong length for IPX network]"); return Ok(()); }
            let x = v.be32(0)?; let s = if x == 0xffff_fffe { "NAS-selected".to_string() } else { format!("0x{x:08x}") };
            append!(cx, n, " val={s}"); cx.add_str(&IPX, v, 0, 4, &format!("0x{x:016x}"));
        }
        (0, 8 | 14) => {
            if l != 4 { append!(cx, n, " val=[wrong length for IP address]"); return Ok(()); }
            let f = if t == 8 { &FIP } else { &LIP };
            let x = cx.ip4(f, v, 0)?;
            let s = match (t, u32::from_be_bytes(x)) { (8, u32::MAX) => "Negotiated".into(), (8, 0xffff_fffe) => "Assigned".into(), (14, u32::MAX) => "User-selected".into(), (14, 0) => "NAS-selected".into(), _ => std::net::Ipv4Addr::from(x).to_string() };
            append!(cx, n, " val={s}"); if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "{}: {s}", f.label); }
        }
        (0, 56) => {
            if l != 4 { append!(cx, n, " val=[wrong length for Egress-VLANID ]"); return Ok(()); }
            cx.bits(&EVT, v, 0, 4, 0xff00_0000)?; cx.bits(&EVP, v, 0, 4, 0xff_f000)?; let id = cx.bits(&EVI, v, 0, 4, 0xfff)?;
            append!(cx, n, " val={}, Vlan ID: {id}", EVT.lookup(v.u8(0)? as u64).unwrap_or("Unknown"));
        }
        (0, 58) => {
            if l < 2 { append!(cx, n, " val=[wrong length for Egress-VLAN-Name ]"); return Ok(()); }
            let g = cx.be(&ENT, v, 0, 1)?; let s = cx.str(&ENN, v, 1, l - 1)?;
            append!(cx, n, " val={}, Vlan Name: {s}", ENT.lookup(g).unwrap_or("Unknown"));
        }
        _ => {
            let Some(a) = a else { if l == 0 { append!(cx, n, " val=[wrong length]"); } else { append!(cx, n, " val={}", hexstr(v.d)); cx.bytes(&UNK, v, 0, l)?; } return Ok(()) };
            if a.kind == K::Enc {
                let mut v = v;
                if t == 69 && l > 0 && v.d[0] <= 0x1f { let g = cx.be(&T69, v, 0, 1)?; append!(cx, n, " Tag=0x{g:02x}"); v = v.at(1); }
                let f = match (ven, t) { (0, 2) => &UPW, (0, _) => &TPW, (_, 12) => &MCK, (_, 16) => &MSK, _ => &MRK };
                append!(cx, n, " val=Encrypted"); cx.bytes(f, v, 0, v.len())?; return Ok(());
            }
            if l == 0 { append!(cx, n, " val=[wrong length]"); return Ok(()); }
            let mut v = v;
            let tag = match t { 64 => &T64, 65 => &T65, 66 => &T66, 67 => &T67, 81 => &T81, 82 => &T82, 83 => &T83, 90 => &T90, _ => &T91 };
            if a.kind == K::TagInt && v.d[0] <= 0x1f || a.kind == K::TagStr && v.d[0] <= 0x1f { let g = cx.be(tag, v, 0, 1)?; append!(cx, n, " Tag=0x{g:02x}"); v = v.at(1); }
            if a.kind == K::Prefix6 {
                cx.bytes(&a.f, v, 0, l)?;
                if let (2..=18, Ok(p)) = (l, v.u8(1)) { let mut x = [0; 16]; x[..l - 2].copy_from_slice(&v.d[2..]); append!(cx, n, " val={}/{p}", std::net::Ipv6Addr::from(x)); }
                return Ok(());
            }
            match cx.attr_value(a.kind, v) {
                Some(x) => { cx.add(&a.f, v, 0, v.len(), x); shown(cx, n, &a.f, x); }
                None => match a.kind { K::Ip4 => append!(cx, n, " val=[wrong length for IP address]"), K::Ip6 => append!(cx, n, " val=[wrong length for IPv6 address]"), K::Time => append!(cx, n, " val=[wrong length for timestamp]"), _ => append!(cx, n, " val=[unhandled integer length({})]", v.len()) },
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests { use super::*; #[test] fn sorted() { assert!(ATTRS.windows(2).all(|w| (w[0].vendor, w[0].code) < (w[1].vendor, w[1].code))); assert_eq!(attrs::find(&ATTRS, 311, 25).unwrap().f.label, "MS-CHAP2-Response"); } }
