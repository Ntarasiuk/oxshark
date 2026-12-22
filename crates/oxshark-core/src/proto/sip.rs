//! SIP (RFC 3261 and extensions) and SDP (RFC 8866).
use super::appkit::*;
use super::rtp::PT;
use super::text::word;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};
use hashbrown::HashMap;

fields! {
    SIP = proto("sip", "Session Initiation Protocol", "SIP");
    S_REQ = string("sip.Request-Line", "Request-Line");
    S_STA = string("sip.Status-Line", "Status-Line");
    S_METH = string("sip.Method", "Method");
    S_CODE = uint("sip.Status-Code", "Status-Code");
    S_HDR = string("sip.msg_hdr", "Message Header");
    S_BODY = bytes("sip.msg_body", "Message Body");
    S_DISP = string("sip.display.info", "SIP Display info");
    S_TAG = string("sip.tag", "SIP tag");
    S_CPAR = string("sip.contact.parameter", "Contact parameter");
    S_TGT = string("sip.tc.target-uri", "SIP TC Target URI");
    S_RESEND = boolean("sip.resend", "Resent Packet").flag("True", "False");
    S_ORIG = framenum("sip.resend-original", "Suspected resend of frame");
    S_RR = framenum("sip.response-request", "Request Frame");
    S_RT = uint("sip.response-time", "Response Time (ms)");
    S_REL = uint("sip.release-time", "Release Time (ms)");
    S_GEN = string("sip.call_id_generated", "Generated Call-ID");
    S_SEQ = uint("sip.CSeq.seq", "Sequence Number");
    S_SEQM = string("sip.CSeq.method", "Method");
    V_TR = string("sip.Via.transport", "Transport");
    V_AD = string("sip.Via.sent-by.address", "Sent-by Address");
    V_PO = uint("sip.Via.sent-by.port", "Sent-by port");
    V_BR = string("sip.Via.branch", "Branch"); V_MA = string("sip.Via.maddr", "Maddr"); V_RP = string("sip.Via.rport", "RPort"); V_RC = string("sip.Via.received", "Received"); V_TT = string("sip.Via.ttl", "TTL");
    V_CO = string("sip.Via.comp", "Comp"); V_SC = string("sip.Via.sigcomp-id", "Sigcomp identifier"); V_OC = string("sip.Via.oc", "Overload Control"); V_OCV = uint("sip.Via.oc_val", "Overload Control Value"); V_OVL = string("sip.Via.oc_validity", "Overload Control Validity");
    V_OSQ = string("sip.Via.oc_seq", "Overload Control Sequence"); V_OTS = time("sip.Via.oc_seq.ts", "Overload Control Sequence Time Stamp"); V_OAL = string("sip.Via.oc_algo", "Overload Control Algorithm"); V_BE = string("sip.Via.be_route", "be-route");
    A_ALL = string("sip.auth", "Authentication"); A_SCH = string("sip.auth.scheme", "Authentication Scheme");
    A_RSP = string("sip.auth.digest.response", "Digest Authentication Response"); A_NC = string("sip.auth.nc", "Nonce Count"); A_USER = string("sip.auth.username", "Username"); A_REALM = string("sip.auth.realm", "Realm"); A_NONCE = string("sip.auth.nonce", "Nonce Value");
    A_ALG = string("sip.auth.algorithm", "Algorithm"); A_OPQ = string("sip.auth.opaque", "Opaque Value"); A_QOP = string("sip.auth.qop", "QOP"); A_CN = string("sip.auth.cnonce", "CNonce Value"); A_URI = string("sip.auth.uri", "Authentication URI"); A_DOM = string("sip.auth.domain", "Authentication Domain");
    A_STALE = string("sip.auth.stale", "Stale Flag"); A_AUTS = string("sip.auth.auts", "Authentication Token"); A_RA = string("sip.auth.rspauth", "Response auth"); A_NN = string("sip.auth.nextnonce", "Next Nonce"); A_IK = string("sip.auth.ik", "Integrity Key"); A_CK = string("sip.auth.ck", "Cyphering Key");
    R_RS = uint("sip.RAck.RSeq.seq", "RSeq Sequence Number"); R_CS = uint("sip.RAck.CSeq.seq", "CSeq Sequence Number"); R_CM = string("sip.RAck.CSeq.method", "CSeq Method");
    R_PR = string("sip.reason_protocols", "Reason protocols"); R_Q = uint("sip.reason_cause_q850", "Cause").vals(Q850); R_S = uint("sip.reason_cause_sip", "Cause").vals_fn(status); R_O = string("sip.reason_cause_other", "Cause"); R_T = string("sip.reason_text", "Text");
    M_MECH = string("sip.sec_mechanism", "[Security-mechanism]"); M_ALG = string("sip.sec_mechanism.alg", "alg"); M_EALG = string("sip.sec_mechanism.ealg", "ealg"); M_PROT = string("sip.sec_mechanism.prot", "prot"); M_SPC = uint("sip.sec_mechanism.spi_c", "spi-c"); M_SPS = uint("sip.sec_mechanism.spi_s", "spi-s");
    M_P1 = uint("sip.sec_mechanism.port1", "port1"); M_PC = uint("sip.sec_mechanism.port_c", "port-c"); M_P2 = uint("sip.sec_mechanism.port2", "port2"); M_PS = uint("sip.sec_mechanism.port_s", "port-s");
    I_SID = bytes("sip.Session-ID.sess_id", "sess-id"); I_PAR = string("sip.Session-ID.param", "param"); I_LOC = string("sip.Session-ID.local_uuid", "local-uuid"); I_REM = string("sip.Session-ID.remote_uuid", "remote-uuid"); I_LOG = boolean("sip.Session-ID.logme", "logme");
    N_AT = string("sip.P-Access-Network-Info.access-type", "access-type"); N_CELL = string("sip.P-Access-Network-Info.utran-cell-id-3gpp", "utran-cell-id-3gpp");
    C_FEAT = string("sip.feature_cap", "Feature Cap"); C_ICID = string("sip.icid_value", "icid-value"); C_ICG = string("sip.icid_gen_addr", "icid-gen-addr"); C_PRI = uint("sip.service_priority", "Service Priority"); C_CONT = bytes("sip.continuation", "Continuation data");
    FRAG = proto("sipfrag", "Sipfrag", "SIPFRAG"); G_LINE = string("sipfrag.line", "Line");
    SDP = proto("sdp", "Session Description Protocol", "SDP");
    D_V = string("sdp.version", "Session Description Protocol Version (v)"); D_O = string("sdp.owner", "Owner/Creator, Session Id (o)"); D_S = string("sdp.session_name", "Session Name (s)"); D_I = string("sdp.session_info", "Session Information (i)"); D_U = string("sdp.uri", "URI of Description (u)");
    D_E = string("sdp.email", "E-mail Address (e)"); D_P = string("sdp.phone", "Phone Number (p)"); D_C = string("sdp.connection_info", "Connection Information (c)"); D_B = string("sdp.bandwidth", "Bandwidth Information (b)"); D_Z = string("sdp.timezone", "Time Zone Adjustments (z)");
    D_K = string("sdp.encryption_key", "Encryption Key (k)"); D_A = string("sdp.session_attr", "Session Attribute (a)"); D_MA = string("sdp.media_attr", "Media Attribute (a)"); D_T = string("sdp.time", "Time Description, active time (t)"); D_R = string("sdp.repeat_time", "Repeat Time (r)");
    D_M = string("sdp.media", "Media Description, name and address (m)"); D_MI = string("sdp.media_title", "Media Title (i)"); D_X = string("sdp.unknown", "Unknown"); D_INV = string("sdp.invalid", "Invalid line");
    O_U = string("sdp.owner.username", "Owner Username"); O_S = string("sdp.owner.sessionid", "Session ID"); O_V = string("sdp.owner.version", "Session Version"); O_N = string("sdp.owner.network_type", "Owner Network Type"); O_T = string("sdp.owner.address_type", "Owner Address Type"); O_A = string("sdp.owner.address", "Owner Address");
    C_N = string("sdp.connection_info.network_type", "Connection Network Type"); C_T = string("sdp.connection_info.address_type", "Connection Address Type"); C_A = string("sdp.connection_info.address", "Connection Address"); C_L = string("sdp.connection_info.ttl", "Connection TTL"); C_M = string("sdp.connection_info.num_addr", "Connection Number of Addresses");
    B_M = string("sdp.bandwidth.modifier", "Bandwidth Modifier"); B_V = string("sdp.bandwidth.value", "Bandwidth Value"); T_S = string("sdp.time.start", "Session Start Time"); T_E = string("sdp.time.stop", "Session Stop Time");
    R_I = string("sdp.repeat_time.interval", "Repeat Interval"); R_D = string("sdp.repeat_time.duration", "Repeat Duration"); R_OF = string("sdp.repeat_time.offset", "Repeat Offset"); Z_T = string("sdp.timezone.time", "Timezone Time"); Z_O = string("sdp.timezone.offset", "Timezone Offset");
    K_T = string("sdp.encryption_key.type", "Key Type"); K_D = string("sdp.encryption_key.data", "Key Data"); X_F = string("sdp.session_attr.field", "Session Attribute Fieldname"); X_V = string("sdp.session_attr.value", "Session Attribute Value");
    P_M = string("sdp.media.media", "Media Type"); P_PS = string("sdp.media.port_string", "Media Port"); P_P = uint("sdp.media.port", "Media Port"); P_C = string("sdp.media.portcount", "Media Port Count"); P_PR = string("sdp.media.proto", "Media Protocol"); P_F = string("sdp.media.format", "Media Format");
    Y_F = string("sdp.media_attribute.field", "Media Attribute Fieldname"); Y_V = string("sdp.media_attribute.value", "Media Attribute Value"); Y_MT = string("sdp.mime.type", "MIME Type"); Y_SR = string("sdp.sample_rate", "Sample Rate"); Y_CH = string("sdp.channels", "Audio Channels"); Y_FP = string("sdp.fmtp.parameter", "Media format specific parameters");
    G_T = uint("sdp.crypto.tag", "tag"); G_S = string("sdp.crypto.crypto_suite", "Crypto suite"); G_KS = bytes("sdp.key_and_salt", "Key and Salt"); G_K = bytes("sdp.crypto.master_key", "Master Key"); G_SA = bytes("sdp.crypto.master_salt", "Master salt"); G_L = string("sdp.crypto.lifetime", "Lifetime"); G_MV = string("sdp.crypto.mki-valu", "mki-value"); G_ML = string("sdp.crypto.mki_length", "mki_length");
    J_F = string("sdp.ice_candidate.foundation", "Foundation"); J_C = string("sdp.ice_candidate.componentid", "Component ID"); J_T = string("sdp.ice_candidate.transport", "Transport"); J_PR = string("sdp.ice_candidate.priority", "Priority"); J_A = string("sdp.ice_candidate.address", "Connection Address"); J_P = string("sdp.ice_candidate.port", "Candidate Port"); J_TY = string("sdp.ice_candidate.type", "Candidate Type");
    Q_K = string("sdp.key_mgmt", "Key Management"); Q_P = string("sdp.key_mgmt.kmpid", "Key Management Protocol (kmpid)"); Q_D = bytes("sdp.key_mgmt.data", "Key Management Data"); D_DATA = bytes("sdp.data", "Data");
}
/// Fields for the parts of an address.
struct Adr { uri: Field, disp: Field, user: Field, host: Field, port: Field, param: Field }
macro_rules! adrs { ($($id:ident $n:literal $u:literal $l:literal $lu:literal $lh:literal $lp:literal $lq:literal $ld:literal;)*) => {
    $(static $id: Adr = Adr { uri: string(concat!("sip.", $n, $u), $l), disp: string(concat!("sip.", $n, ".display.info"), $ld), user: string(concat!("sip.", $n, ".user"), $lu), host: string(concat!("sip.", $n, ".host"), $lh), port: string(concat!("sip.", $n, ".port"), $lp), param: string(concat!("sip.", $n, ".param"), $lq) };)*
    static ADR_FIELDS: &[&Field] = &[$(&$id.uri, &$id.disp, &$id.user, &$id.host, &$id.port, &$id.param),*];
}; }
adrs! {
    RURI "r-uri" "" "Request-URI" "Request-URI User Part" "Request-URI Host Part" "Request-URI Host Port" "Request URI parameter" "Request-URI display info";
    TO "to" ".addr" "SIP to address" "SIP to address User Part" "SIP to address Host Part" "SIP to address Host Port" "SIP To URI parameter" "SIP to display info";
    FROM "from" ".addr" "SIP from address" "SIP from address User Part" "SIP from address Host Part" "SIP from address Host Port" "SIP From URI parameter" "SIP from display info";
    CONTACT "contact" ".uri" "Contact URI" "Contact URI User Part" "Contact URI Host Part" "Contact URI Host Port" "Contact URI parameter" "SIP C-URI display info";
    ROUTE "Route" ".uri" "Route URI" "Route Userinfo" "Route Host Part" "Route Host Port" "Route URI parameter" "Route display info";
    RROUTE "Record-Route" ".uri" "Record-Route URI" "Record-Route Userinfo" "Record-Route Host Part" "Record-Route Host Port" "Record-Route URI parameter" "Record-Route display info";
    SROUTE "Service-Route" ".uri" "Service-Route URI" "Service-Route Userinfo" "Service-Route Host Part" "Service-Route Host Port" "Service-Route URI parameter" "Service-Route display info";
    PATH "Path" ".uri" "Path URI" "Path Userinfo" "Path Host Part" "Path Host Port" "Path URI parameter" "Path URI";
    PAI "pai" ".addr" "SIP PAI Address" "SIP PAI User Part" "SIP PAI Host Part" "SIP PAI Host Port" "SIP PAI URI parameter" "SIP PAI display info";
    PPI "ppi" ".addr" "SIP PPI Address" "SIP PPI User Part" "SIP PPI Host Part" "SIP PPI Host Port" "SIP PPI URI parameter" "SIP PPI display info";
    PMISS "pmiss" ".addr" "SIP PMISS Address" "SIP PMISS User Part" "SIP PMISS Host Part" "SIP PMISS Host Port" "SIP PMISS URI parameter" "SIP PMISS display info";
    TC "tc" ".addr" "SIP TC Address" "SIP TC User Part" "SIP TC Host Part" "SIP TC Host Port" "SIP TC URI parameter" "SIP TC display info";
}
static TAGS: [Field; 2] = [string("sip.from.tag", "SIP from tag"), string("sip.to.tag", "SIP to tag")];
/// A header: its field and its one-letter form.
struct Hdr { f: Field, short: &'static str }
macro_rules! hdrs { ($($n:literal $w:literal $s:literal $k:ident;)*) => {
    static HDRS: &[Hdr] = &[$(Hdr { f: $k(concat!("sip.", $n), $w), short: $s }),*];
    const NH: usize = [$($s),*].len();
}; }
hdrs! {
    "Accept" "Accept" "" string; "Accept-Contact" "Accept-Contact" "a" string; "Accept-Encoding" "Accept-Encoding" "" string; "Accept-Language" "Accept-Language" "" string;
    "Accept-Resource-Priority" "Accept-Resource-Priority" "" string; "Additional-Identity" "Additional-Identity" "" string; "Alert-Info" "Alert-Info" "" string; "Allow" "Allow" "" string; "Allow-Events" "Allow-Events" "u" string;
    "Answer-Mode" "Answer-Mode" "" string; "Attestation-Info" "Attestation-Info" "" string; "Authentication-Info" "Authentication-Info" "" string; "Authorization" "Authorization" "" string; "Call-ID" "Call-ID" "i" string;
    "Call-Info" "Call-Info" "" string; "Cellular-Network-Info" "Cellular-Network-Info" "" string; "Contact" "Contact" "m" string; "Content-Disposition" "Content-Disposition" "" string;
    "Content-Encoding" "Content-Encoding" "e" string; "Content-Language" "Content-Language" "" string; "Content-Length" "Content-Length" "l" uint; "Content-Type" "Content-Type" "c" string; "CSeq" "CSeq" "" string;
    "Date" "Date" "" string; "Error-Info" "Error-Info" "" string; "Event" "Event" "o" string; "Expires" "Expires" "" uint; "Feature-Caps" "Feature-Caps" "" string; "Flow-Timer" "Flow-Timer" "" string; "From" "From" "f" string;
    "Geolocation" "Geolocation" "" string; "Geolocation-Error" "Geolocation-Error" "" string; "Geolocation-Routing" "Geolocation-Routing" "" string; "History-Info" "History-Info" "" string; "Identity" "Identity" "y" string;
    "Identity-info" "Identity-info" "n" string; "Info-Package" "Info-Package" "" string; "In-Reply-To" "In-Reply-To" "" string; "Join" "Join" "" string; "Max-Breadth" "Max-Breadth" "" uint; "Max-Forwards" "Max-Forwards" "" uint;
    "MIME-Version" "MIME-Version" "" string; "Min-Expires" "Min-Expires" "" string; "Min-SE" "Min-SE" "" string; "Organization" "Organization" "" string; "Origination-Id" "Origination-Id" "" string;
    "P-Access-Network-Info" "P-Access-Network-Info" "" string; "P-Answer-State" "P-Answer-State" "" string; "P-Asserted-Identity" "P-Asserted-Identity" "" string; "P-Asserted-Service" "P-Asserted-Service" "" string;
    "P-Charge-Info" "P-Charge-Info" "" string; "P-Associated-URI" "P-Associated-URI" "" string; "P-Called-Party-ID" "P-Called-Party-ID" "" string; "P-Charging-Function-Addresses" "P-Charging-Function-Addresses" "" string;
    "P-Charging-Vector" "P-Charging-Vector" "" string; "P-DCS-Trace-Party-ID" "P-DCS-Trace-Party-ID" "" string; "P-DCS-OSPS" "P-DCS-OSPS" "" string; "P-DCS-Billing-Info" "P-DCS-Billing-Info" "" string;
    "P-DCS-LAES" "P-DCS-LAES" "" string; "P-DCS-Redirect" "P-DCS-Redirect" "" string; "P-Early-Media" "P-Early-Media" "" string; "P-Media-Authorization" "P-Media-Authorization" "" string;
    "P-Preferred-Identity" "P-Preferred-Identity" "" string; "P-Preferred-Service" "P-Preferred-Service" "" string; "P-Profile-Key" "P-Profile-Key" "" string; "P-Refused-URI-List" "P-Refused-URI-List" "" string;
    "P-Served-User" "P-Served-User" "" string; "P-User-Database" "P-User-Database" "" string; "P-Visited-Network-ID" "P-Visited-Network-ID" "" string; "Path" "Path" "" string; "Permission-Missing" "Permission-Missing" "" string;
    "Policy_Contact" "Policy-Contact" "" string; "Policy_ID" "Policy-ID" "" string; "Priority" "Priority" "" string; "Priority-Share" "Priority-Share" "" string; "Priv-Answer-mode" "Priv-Answer-mode" "" string;
    "Privacy" "Privacy" "" string; "Proxy-Authenticate" "Proxy-Authenticate" "" string; "Proxy-Authorization" "Proxy-Authorization" "" string; "Proxy-Require" "Proxy-Require" "" string; "RAck" "RAck" "" string;
    "Reason" "Reason" "" string; "Reason-Phrase" "Reason-Phrase" "" string; "Record-Route" "Record-Route" "" string; "Recv-Info" "Recv-Info" "" string; "Refer-Sub" "Refer-Sub" "" string; "Refer-To" "Refer-To" "r" string;
    "Referred-by" "Referred-By" "b" string; "Reject-Contact" "Reject-Contact" "j" string; "Relayed-Charge" "Relayed-Charge" "" string; "Replaces" "Replaces" "" string; "Reply-To" "Reply-To" "" string;
    "Request-Disposition" "Request-Disposition" "d" string; "Require" "Require" "" string; "Resource-Priority" "Resource-Priority" "" string; "Resource-Share" "Resource-Share" "" string;
    "Response-Source" "Response-Source" "" string; "Restoration-Info" "Restoration-Info" "" string; "Retry-After" "Retry-After" "" uint; "Route" "Route" "" string; "RSeq" "RSeq" "" uint;
    "Security-Client" "Security-Client" "" string; "Security-Server" "Security-Server" "" string; "Security-Verify" "Security-Verify" "" string; "Server" "Server" "" string;
    "Service-Interact-Info" "Service-Interact-Info" "" string; "Service-Route" "Service-Route" "" string; "Session-Expires" "Session-Expires" "x" string; "Session-ID" "Session-ID" "" string; "ETag" "SIP-ETag" "" string;
    "If_Match" "SIP-If-Match" "" string; "Subject" "Subject" "s" string; "Subscription-State" "Subscription-State" "" string; "Supported" "Supported" "k" string; "Suppress_If_Match" "Suppress-If-Match" "" string;
    "Target-Dialog" "Target-Dialog" "" string; "Timestamp" "Timestamp" "" string; "To" "To" "t" string; "Trigger-Consent" "Trigger-Consent" "" string; "Unsupported" "Unsupported" "" string; "User-Agent" "User-Agent" "" string;
    "Via" "Via" "v" string; "Warning" "Warning" "" string; "WWW-Authenticate" "WWW-Authenticate" "" string; "Diversion" "Diversion" "" string; "uui" "User-to-User" "" string;
}
pub static HDR_FIELDS: [&Field; NH + ADR_N + 2] = {
    let mut a = [&TAGS[0]; NH + ADR_N + 2]; let mut i = 0;
    while i < NH { a[i] = &HDRS[i].f; i += 1; }
    while i < NH + ADR_N { a[i] = ADR_FIELDS[i - NH]; i += 1; }
    a[i + 1] = &TAGS[1]; a
};
const ADR_N: usize = 12 * 6;
pub static HDR_MODULE: Module = Module { fields: &HDR_FIELDS, dissectors: &[] };
/// ITU-T Q.850 cause values.
const Q850: &[(u64, &str)] = &[(1, "Unallocated (unassigned) number"), (2, "No route to specified transit network"), (3, "No route to destination"), (4, "Send special information tone"), (5, "Misdialled trunk prefix"), (6, "Channel unacceptable"), (7, "Call awarded and being delivered in an established channel"), (8, "Preemption"), (9, "Preemption - circuit reserved for reuse"), (16, "Normal call clearing"), (17, "User busy"), (18, "No user responding"), (19, "No answer from user (user alerted)"), (20, "Subscriber absent"), (21, "Call rejected"), (22, "Number changed"), (23, "Redirection to new destination"), (25, "Exchange routing error"), (26, "Non-selected user clearing"), (27, "Destination out of order"), (28, "Invalid number format (address incomplete)"), (29, "Facility rejected"), (30, "Response to STATUS ENQUIRY"), (31, "Normal, unspecified"), (34, "No circuit/channel available"), (38, "Network out of order"), (41, "Temporary failure"), (42, "Switching equipment congestion"), (43, "Access information discarded"), (44, "Requested circuit/channel not available"), (47, "Resource unavailable, unspecified"), (50, "Requested facility not subscribed"), (55, "Incoming calls barred within CUG"), (57, "Bearer capability not authorized"), (58, "Bearer capability not presently available"), (63, "Service or option not available, unspecified"), (65, "Bearer capability not implemented"), (69, "Requested facility not implemented"), (79, "Service or option not implemented, unspecified"), (81, "Invalid call reference value"), (88, "Incompatible destination"), (95, "Invalid message, unspecified"), (96, "Mandatory information element is missing"), (97, "Message type non-existent or not implemented"), (102, "Recovery on timer expiry"), (111, "Protocol error, unspecified"), (127, "Interworking, unspecified")];
fn status(c: u64) -> Option<&'static str> {
    Some(match c { 100 => "Trying", 180 => "Ringing", 181 => "Call Is Being Forwarded", 182 => "Queued", 183 => "Session Progress", 199 => "Early Dialog Terminated", 200 => "OK", 202 => "Accepted", 204 => "No Notification", 300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Moved Temporarily", 305 => "Use Proxy", 380 => "Alternative Service", 400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 406 => "Not Acceptable", 407 => "Proxy Authentication Required", 408 => "Request Timeout", 410 => "Gone", 413 => "Request Entity Too Large", 415 => "Unsupported Media Type", 416 => "Unsupported URI Scheme", 420 => "Bad Extension", 421 => "Extension Required", 422 => "Session Interval Too Small", 423 => "Interval Too Brief", 480 => "Temporarily Unavailable", 481 => "Call/Transaction Does Not Exist", 482 => "Loop Detected", 483 => "Too Many Hops", 484 => "Address Incomplete", 485 => "Ambiguous", 486 => "Busy Here", 487 => "Request Terminated", 488 => "Not Acceptable Here", 489 => "Bad Event", 491 => "Request Pending", 493 => "Undecipherable", 500 => "Server Internal Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Server Time-out", 505 => "Version Not Supported", 513 => "Message Too Large", 600 => "Busy Everywhere", 603 => "Decline", 604 => "Does Not Exist Anywhere", 606 => "Not Acceptable", _ => return None })
}
const METHODS: &[&str] = &["ACK", "BYE", "CANCEL", "DO", "INFO", "INVITE", "MESSAGE", "NOTIFY", "OPTIONS", "PRACK", "PUBLISH", "QAUTH", "REFER", "REGISTER", "SPRACK", "SUBSCRIBE", "UPDATE"];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&SIP, sip).on(&[On(Udp, 5060), On(Tcp, 5060), On(Sctp, 5060), HeurUdp, HeurTcp]).heur(is_sip).decoder(|| Box::new(Sip::default())),
    Dissector::new(&SDP, sdp), Dissector::new(&FRAG, sipfrag),
] };

/// Does the first line look like a request or status line?
fn is_sip(d: &[u8]) -> bool {
    let d = &d[d.iter().take(8).take_while(|c| matches!(c, b'\r' | b'\n')).count()..];
    if d.starts_with(b"SIP/2.0 ") { return d.len() > 11 && d[8..11].iter().all(u8::is_ascii_digit); }
    let l = &d[..line(d, 0).0.min(4096)];
    if l.len() == d.len() { let m = word(l); return METHODS.iter().any(|x| x.as_bytes() == &l[..m.0]) && [&b"sip:"[..], b"sips:", b"tel:", b"urn:"].iter().any(|u| l[m.1..].len() > 4 && starts_ci(&l[m.1..], std::str::from_utf8(u).unwrap_or(""))); }
    let m = l.iter().take(32).take_while(|c| c.is_ascii_uppercase()).count();
    m > 1 && l.get(m) == Some(&b' ') && l.ends_with(b" SIP/2.0")
}
/// Value of a header, by its long name or one-letter form.
fn header<'a>(h: &'a [u8], long: &str, short: u8) -> Option<&'a [u8]> {
    let mut o = 0;
    while o < h.len() {
        let (n, f) = line(h, o); let l = &h[o..o + n]; o += f;
        let c = l.iter().position(|c| *c == b':')?; let k = l[..c].trim_ascii();
        if k.eq_ignore_ascii_case(long.as_bytes()) || k.len() == 1 && k[0].to_ascii_lowercase() == short { return Some(l[c + 1..].trim_ascii()); }
    }
    None
}
fn text_num(d: &[u8]) -> Option<u64> { std::str::from_utf8(d).ok()?.trim().parse().ok() }
/// Length of the message at the start of `d`: headers, blank line and body.
fn message_len(d: &[u8]) -> Option<(usize, usize)> {
    let h = memchr::memmem::find(d, b"\r\n\r\n").map(|i| i + 4).or_else(|| memchr::memmem::find(d, b"\n\n").map(|i| i + 2))?;
    Some((h, header(&d[line(d, 0).1..h], "Content-Length", b'l').and_then(text_num).map_or(0, |n| n.min(1 << 28) as usize)))
}
fn hash(parts: &[&[u8]]) -> u64 { parts.iter().fold(0xcbf2_9ce4_8422_2325, |h, p| p.iter().fold(h ^ 0xff, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3))) }
struct Txn { pkt: u32, ts: i64, replies: Vec<(u64, u32)> }
#[derive(Default)]
struct Sip { m: HashMap<u64, Txn> }
impl Sip {
    fn track(&mut self, d: &[u8], cx: &mut FrameCx) {
        let (n, f) = line(d, 0); let end = memchr::memmem::find(d, b"\r\n\r\n").unwrap_or(d.len()).max(f); let h = &d[f..end];
        let (Some(id), Some(seq)) = (header(h, "Call-ID", b'i'), header(h, "CSeq", 0)) else { return };
        let (e, p) = word(seq); let method = &seq[p..]; let key = hash(&[id, &seq[..e], method]);
        if self.m.len() > 1 << 16 { self.m.clear(); }
        if d.starts_with(b"SIP/2.0 ") {
            let code = text_num(&d[8..n.clamp(8, 11)]).unwrap_or(0);
            let Some(t) = self.m.get_mut(&key) else { return };
            match t.replies.iter().find(|r| r.0 == code) { Some(r) if cx.datagram => cx.meta.kv.push((&S_ORIG, Val::U(r.1 as u64 + 1))), None if t.replies.len() < 64 => t.replies.push((code, cx.pkt)), _ => {} }
            if t.pkt == u32::MAX { return; }
            let ms = ((cx.ts - t.ts) / 1_000_000).max(0) as u64;
            cx.meta.kv.push((&S_RR, Val::U(t.pkt as u64 + 1))); cx.meta.kv.push((&S_RT, Val::U(ms)));
            if method == b"BYE" && code >= 200 { cx.meta.kv.push((&S_REL, Val::U(ms))); }
        } else {
            match self.m.get(&key) { Some(t) if cx.datagram => cx.meta.kv.push((&S_ORIG, Val::U(t.pkt as u64 + 1))), Some(_) => {} None => { self.m.insert(key, Txn { pkt: cx.pkt, ts: cx.ts, replies: vec![] }); } }
        }
    }
}
impl Decoder for Sip {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if cx.datagram { self.track(d, cx); return Frame::Pdu(d.len()); }
        let nl = d.iter().take_while(|c| matches!(c, b'\r' | b'\n')).count(); if nl > 0 { return Frame::Pdu(nl); }
        if d.len() >= 16 && !is_sip(d) { return Frame::Reject; }
        match message_len(d) { Some((h, b)) if d.len() >= h + b => { self.track(d, cx); Frame::Pdu(h + b) } Some((h, b)) => Frame::Need(h + b), None if d.len() > 1 << 20 => Frame::Reject, None => Frame::Need(0) }
    }
}

/// Position of `c` in `b` from `o`, outside quotes and angle brackets.
fn outside(b: &[u8], o: usize, c: u8) -> usize {
    let (mut q, mut a) = (false, false);
    for (i, x) in b.iter().enumerate().skip(o) { match x { b'"' => q = !q, b'<' if !q => a = true, b'>' if !q => a = false, x if *x == c && !q && !a => return i, _ => {} } }
    b.len()
}
fn trim(b: &[u8], mut s: usize, mut e: usize) -> (usize, usize) { while s < e && b[s].is_ascii_whitespace() { s += 1; } while e > s && b[e - 1].is_ascii_whitespace() { e -= 1; } (s, e) }
fn uri<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: usize, e: usize, f: &'static Adr) -> R {
    cx.str(&f.uri, b, s, e - s)?; let d = &b.d[..e];
    if !(starts_ci(&d[s..], "sip:") || starts_ci(&d[s..], "sips:")) { return Ok(()); }
    cx.open();
    let mut p = s + if d[s + 3] == b':' { 4 } else { 5 };
    if let Some(i) = d[p..].iter().position(|c| *c == b'@') { cx.str(&f.user, b, p, i)?; p += i + 1; }
    let he = if d.get(p) == Some(&b'[') { d[p..].iter().position(|c| *c == b']').map_or(e, |i| p + i + 1) } else { d[p..].iter().position(|c| matches!(c, b':' | b';' | b'?')).map_or(e, |i| p + i) };
    if he > p { cx.str(&f.host, b, p, he - p)?; } p = he;
    if d.get(p) == Some(&b':') { let q = d[p..].iter().position(|c| matches!(c, b';' | b'?')).map_or(e, |i| p + i); if q > p + 1 { cx.str(&f.port, b, p + 1, q - p - 1)?; } p = q; }
    if !std::ptr::eq(f, &RURI) { while d.get(p) == Some(&b';') { let q = d[p + 1..].iter().position(|c| *c == b';').map_or(e, |i| p + 1 + i); if q > p + 1 { cx.str(&f.param, b, p + 1, q - p - 1)?; } p = q; } }
    cx.close(); Ok(())
}
/// One `"name" <uri>` or bare URI in `s..e`. Returns where its parameters start.
fn address<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: usize, e: usize, f: &'static Adr) -> R<usize> {
    let (s, e) = trim(b.d, s, e); let mut q = false;
    let lt = (s..e).find(|i| { if b.d[*i] == b'"' { q = !q; } b.d[*i] == b'<' && !q });
    match lt {
        Some(l) => {
            let (ds, de) = trim(b.d, s, l); if de > ds { cx.str(&f.disp, b, ds, de - ds)?; cx.str(&S_DISP, b, ds, de - ds)?; }
            let g = b.d[l..e].iter().position(|c| *c == b'>').map_or(e, |i| l + i); if g > l + 1 { uri(cx, b, l + 1, g, f)?; } Ok((g + 1).min(e))
        }
        None => { let g = b.d[s..e].iter().position(|c| *c == b';').map_or(e, |i| s + i); if g > s { uri(cx, b, s, g, f)?; } Ok(g) }
    }
}
/// Calls `f` with the bounds of each `sep`-separated, trimmed item from `o` to `e`.
fn items<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, e: usize, sep: u8, mut f: impl FnMut(&mut Cx<'a>, usize, usize) -> R) -> R {
    let mut p = o; while p < e { let q = outside(&b.d[..e], p, sep); let (s, t) = trim(b.d, p, q); if t > s { f(cx, s, t)?; } p = q + 1; } Ok(())
}
/// Splits `name=value`; the value is `None` for a bare name.
fn pair(b: &[u8], s: usize, e: usize) -> (&[u8], Option<(usize, usize)>) { match b[s..e].iter().position(|c| *c == b'=') { Some(i) => { let k = b[s..s + i].trim_ascii(); (k, Some(trim(b, s + i + 1, e))) } None => (b[s..e].trim_ascii(), None) } }
fn uuid(s: &str) -> String { if s.len() == 32 && s.is_ascii() { format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..]) } else { s.into() } }

/// What the info column needs from the headers.
#[derive(Default)]
struct Sum<'a> { call: &'a str, method: &'a str, ctype: &'a str, len: Option<usize>, enc: &'a str, to_tag: bool, contacts: u32, plain: u32, gone: u32, star: bool }
fn sip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.d.iter().all(|c| matches!(c, b'\r' | b'\n' | 0 | b' ')) || !is_sip(b.d) { cx.data(b); return Ok(()); }
    cx.info.clear(); let mut o = b.d.iter().take_while(|c| matches!(c, b'\r' | b'\n')).count(); let base = cx.depth; let mut first = true;
    // Several messages may share a datagram.
    while o < b.len() && is_sip(&b.d[o..]) {
        cx.depth = base; let m = b.sub(o, b.len() - o);
        o += one(cx, m, first)?.max(1); first = false; o += b.d[o.min(b.len())..].iter().take_while(|c| matches!(c, b'\r' | b'\n')).count();
    }
    Ok(())
}
fn one<'a>(cx: &mut Cx<'a>, b: Buf<'a>, first: bool) -> R<usize> {
    let (hlen, blen) = message_len(b.d).unwrap_or((b.len(), 0));
    let total = if header(&b.d[line(b.d, 0).1.min(hlen)..hlen], "Content-Length", b'l').is_some() { (hlen + blen).min(b.len()) } else { b.len() };
    let top = cx.layer(&SIP, b, total);
    let (n, full) = line(b.d, 0); let l = &b.d[..n]; let reply = l.starts_with(b"SIP/2.0 ");
    let start = cx.utf8(l); let mut method = "";
    if reply {
        cx.str(&S_STA, b, 0, n)?; cx.open(); let c = text_num(&l[8..n.min(11)]).unwrap_or(0); cx.add(&S_CODE, b, 8, 3, Value::U(c)); append!(cx, top, " ({c})");
        info_add!(cx, "Status: {}", start.get(8..).unwrap_or(""));
    } else {
        cx.str(&S_REQ, b, 0, n)?; cx.open(); let (e, p) = word(l); method = cx.str(&S_METH, b, 0, e)?; append!(cx, top, " ({method})");
        let ue = l.iter().rposition(|c| *c == b' ').unwrap_or(n); if ue > p { uri(cx, b, p, ue, &RURI)?; }
        info_add!(cx, "{}: {}", if METHODS.contains(&method) { "Request" } else { "Unknown request" }, start.strip_suffix(" SIP/2.0").unwrap_or(start));
    }
    if first {
        let again = cx.pdu.and_then(|p| p.meta.as_ref()).is_some_and(|m| m.kv.iter().any(|k| std::ptr::eq(k.0, &S_ORIG)));
        cx.gen(&S_RESEND, Value::B(again)); cx.add_meta();
    }
    cx.close();
    let mut s = Sum::default();
    if hlen > full {
        let h = b.sub(full, hlen - full); let x = cx.utf8(h.d); let k = cx.add(&S_HDR, h, 0, h.len(), Value::S(x)); label!(cx, k, "Message Header"); cx.open(); headers(cx, h, &mut s)?; cx.close();
    }
    if reply { if s.method != "" && start.as_bytes().get(8..11) == Some(b"200") { info_add!(cx, " ({})", s.method); } } else if s.to_tag && matches!(method, "INVITE" | "REFER") { info_add!(cx, ", in-dialog"); }
    let plural = |n: u32| if n == 1 { "" } else { "s" };
    if s.method == "REGISTER" && (!reply || start.starts_with("SIP/2.0 200")) {
        let live = s.contacts - s.gone;
        info_add!(cx, " ");
        if s.star { info_add!(cx, " (remove all bindings)"); }
        else if s.contacts == 0 { info_add!(cx, "{}", if reply { " (0 bindings)" } else { " (fetch bindings)" }); }
        else if s.gone == 0 { info_add!(cx, " ({live} binding{})", plural(live)); }
        else {
            info_add!(cx, " ({} {} binding{})", if reply { "removed" } else { "remove" }, s.gone, plural(s.gone));
            if live > 0 { if reply { info_add!(cx, " ({live} binding{} kept)", plural(live)); } else { info_add!(cx, " (add {live} binding{})", plural(live)); } }
        }
    }
    info_add!(cx, " | ");
    if total > hlen {
        let v = b.sub(hlen, total - hlen); let v = inflate(cx, v, s.enc); cx.add(&S_BODY, v, 0, v.len(), Value::Y(v.d)); { let k = cx.last(); label!(cx, k, "Message Body"); }; cx.open();
        body(cx, v, s.ctype); cx.close();
        if cx.protocol == "SIP/SDP" && s.call != "" { cx.gen(&S_GEN, Value::S(s.call)); }
    }
    Ok(total)
}
/// Undoes a deflate or gzip content encoding.
fn inflate<'a>(cx: &mut Cx<'a>, v: Buf<'a>, enc: &str) -> Buf<'a> {
    use std::io::Read; let mut o = vec![];
    let _ = match &enc.to_ascii_lowercase()[..] { "gzip" | "x-gzip" => flate2::read::GzDecoder::new(v.d).take(1 << 20).read_to_end(&mut o), "deflate" if v.d.first() == Some(&0x78) => flate2::read::ZlibDecoder::new(v.d).take(1 << 20).read_to_end(&mut o), "deflate" => flate2::read::DeflateDecoder::new(v.d).take(1 << 20).read_to_end(&mut o), _ => return v };
    if o.is_empty() { v } else { cx.source_vec("Decompressed SIP body", &o) }
}
fn sipfrag<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&FRAG, b, b.len()); let mut o = 0; let first = line(b.d, 0);
    info_add!(cx, ", with Sipfrag({}{})", cx.utf8(&b.d[..first.0]), if b.d[first.1..].is_empty() { "" } else { "..." });
    while o < b.len() { let (n, f) = line(b.d, o); if n > 0 { let s = cx.str(&G_LINE, b, o, n)?; let k = cx.last(); label!(cx, k, "{s}"); } o += f; }
    Ok(())
}
/// Hands a message body to the dissector for its media type.
pub fn body<'a>(cx: &mut Cx<'a>, v: Buf<'a>, ctype: &str) {
    let t = ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase(); let keep = cx.protocol;
    let name = match &t[..] { "application/sdp" => "sdp", "application/isup" => "isup", "message/sipfrag" => "sipfrag", "message/sip" => "sip", _ if t.ends_with("/xml") || t.ends_with("+xml") => "xml", _ => "" };
    if t.starts_with("text/") {
        let lines = v.d.iter().filter(|c| **c == b'\n').count() + !v.d.ends_with(b"\n") as usize;
        text!(cx, v, 0, v.len(), "Line-based text data: {t} ({lines} lines)"); cx.open();
        let mut o = 0; while o < v.len() { let n = line(v.d, o).1; let s = cx.utf8(&v.d[o..o + n]); text!(cx, v, o, n, "{}", s.escape_debug()); o += n; }
        cx.close(); info_add!(cx, " ({t})");
    } else if name == "" || REG.by_name.get(name).is_none() { cx.data(v); cx.protocol = keep; }
    else {
        let i = cx.info.clone(); if name == "sipfrag" { cx.call_named(name, v); } else { cx.call_named(name, v); let t = std::mem::replace(&mut cx.info, i); if name == "sip" { info_add!(cx, "{t}"); } }
        cx.protocol = match (keep, name) { ("SIP", "sdp") => "SIP/SDP", ("RTSP", "sdp") => "RTSP/SDP", ("SIP", "xml") => "SIP/XML", ("SIP", "sipfrag") => "SIP/sipfrag", ("SIP", "isup") => "SIP/ISUP(ITU)", (k, _) => k };
    }
}
fn headers<'a>(cx: &mut Cx<'a>, h: Buf<'a>, s: &mut Sum<'a>) -> R {
    let mut o = 0; let mut expires0 = false;
    while o < h.len() {
        let (n, mut full) = line(h.d, o); if n == 0 { break; }
        while matches!(h.d.get(o + full), Some(b' ' | b'\t')) { full += line(h.d, o + full).1; }
        let b = h.sub(o, full); o += full;
        let Some(c) = b.d.iter().position(|c| *c == b':') else { let t = cx.utf8(b.d.trim_ascii_end()); text!(cx, b, 0, full, "{t}"); cx.expert(Sev::Warn, "Malformed", "Header has no colon delimiter"); continue };
        let name = &b.d[..c]; let (v, e) = trim(b.d, c + 1, full);
        let Some(i) = HDRS.iter().position(|x| x.f.label.as_bytes().eq_ignore_ascii_case(name) || !x.short.is_empty() && x.short.as_bytes().eq_ignore_ascii_case(name)) else {
            let t = cx.utf8(b.d.trim_ascii_end()); let l = cx.utf8(name).to_ascii_lowercase(); text!(cx, b, 0, full, "{t}"); cx.open(); cx.expert(Sev::Note, "Undecoded", &format!("Unrecognised SIP header ({l})")); cx.close(); continue
        };
        let f = &HDRS[i].f; let t = cx.utf8(&b.d[v..e]);
        if f.ty == Ty::Uint { let x = text_num(&b.d[v..e]); if let Some(x) = x { cx.add(f, b, 0, full, Value::U(x)); } else { text!(cx, b, 0, full, "{}: {t}", f.label); cx.expert(Sev::Warn, "Malformed", &format!("Invalid {}", f.label)); } }
        else { let k = cx.add(f, b, 0, full, Value::S(t)); if name.len() == 1 { label!(cx, k, "{}: {t}", name[0] as char); } }
        cx.open(); let d = cx.depth;
        if value(cx, b, v, e, f.label, s).is_err() { cx.expert(Sev::Warn, "Malformed", "Header value is cut short"); }
        cx.depth = d; cx.close();
        match f.label {
            "Authorization" | "Authentication-Info" | "Proxy-Authenticate" | "Proxy-Authorization" | "WWW-Authenticate" => { let w = cx.utf8(b.d.trim_ascii_end()); cx.gen(&A_ALL, Value::S(w)); }
            "Call-ID" => { s.call = t; cx.gen(&S_GEN, Value::S(t)); } "Content-Type" => s.ctype = t, "Content-Encoding" => s.enc = t, "Content-Length" => s.len = t.parse().ok(), "Expires" => expires0 = t == "0", _ => {}
        }
    }
    if expires0 { s.gone += s.plain; }
    Ok(())
}
fn value<'a>(cx: &mut Cx<'a>, b: Buf<'a>, v: usize, e: usize, name: &str, s: &mut Sum<'a>) -> R {
    let d = b.d;
    match name {
        "From" | "To" => {
            let to = name == "To"; let p = address(cx, b, v, e, if to { &TO } else { &FROM })?;
            items(cx, b, p, e, b';', |cx, x, y| { if let (k, Some((q, r))) = pair(d, x, y) { if k.eq_ignore_ascii_case(b"tag") { cx.str(&TAGS[to as usize], b, q, r - q)?; cx.str(&S_TAG, b, q, r - q)?; if to { s.to_tag = true; } } } Ok(()) })?;
        }
        "Contact" => {
            if d[v..e] == *b"*" { s.star = true; return Ok(()); }
            items(cx, b, v, e, b',', |cx, x, y| {
                let p = address(cx, b, x, y, &CONTACT)?; s.contacts += 1; let was = s.gone; let mut has = false;
                items(cx, b, p, y, b';', |cx, x, y| { cx.str(&S_CPAR, b, x, y - x)?; if let (k, Some((q, r))) = pair(d, x, y) { if k.eq_ignore_ascii_case(b"expires") { has = true; s.gone = was + (d[q..r] == *b"0") as u32; } } Ok(()) })?;
                s.plain += !has as u32; Ok(())
            })?;
        }
        "Route" | "Record-Route" | "Service-Route" | "Path" => { let f = match name { "Route" => &ROUTE, "Record-Route" => &RROUTE, "Path" => &PATH, _ => &SROUTE }; items(cx, b, v, e, b',', |cx, x, y| address(cx, b, x, y, f).map(|_| ()))?; }
        "P-Asserted-Identity" => { address(cx, b, v, outside(&d[..e], v, b','), &PAI)?; }
        "P-Preferred-Identity" => { address(cx, b, v, outside(&d[..e], v, b','), &PPI)?; }
        "Permission-Missing" => { address(cx, b, v, e, &PMISS)?; }
        "Trigger-Consent" => { let p = address(cx, b, v, e, &TC)?; items(cx, b, p, e, b';', |cx, x, y| { if let (b"target-uri", Some((q, r))) = pair(d, x, y) { let k = (d[q] == b'"') as usize; if r > q + 2 * k { cx.str(&S_TGT, b, q + k, r - q - 2 * k)?; } } Ok(()) })?; }
        "CSeq" => { let (n, p) = word(&d[v..e]); if let Some(x) = text_num(&d[v..v + n]) { cx.add(&S_SEQ, b, v, n, Value::U(x)); } if v + p < e { s.method = cx.str(&S_SEQM, b, v + p, e - v - p)?; } }
        "RAck" => { let w: Vec<(usize, usize)> = words(d, v, e); for (i, (q, l)) in w.into_iter().enumerate() { match i { 0 | 1 => if let Some(x) = text_num(&d[q..q + l]) { cx.add(if i == 0 { &R_RS } else { &R_CS }, b, q, l, Value::U(x)); }, 2 => { cx.str(&R_CM, b, q, l)?; } _ => {} } } }
        "Via" => items(cx, b, v, e, b',', |cx, x, y| via(cx, b, x, y))?,
        "Authorization" | "Proxy-Authenticate" | "Proxy-Authorization" | "WWW-Authenticate" => { let (n, p) = word(&d[v..e]); cx.str(&A_SCH, b, v, n)?; auth(cx, b, v + p, e)?; }
        "Authentication-Info" => auth(cx, b, v, e)?,
        "Reason" => items(cx, b, v, e, b',', |cx, x, y| {
            let q = outside(&d[..y], x, b';'); cx.str(&R_PR, b, x, q - x)?; let pr = d[x..q].trim_ascii();
            items(cx, b, q + 1, y, b';', |cx, x, y| {
                match pair(d, x, y) {
                    (k, Some((q, r))) if k.eq_ignore_ascii_case(b"cause") => match text_num(&d[q..r]) { Some(c) if pr.eq_ignore_ascii_case(b"Q.850") => { cx.add(&R_Q, b, q, r - q, Value::U(c)); } Some(c) if pr == b"SIP" && d[x..].len() > y - x && pr.len() == 3 => { cx.add(&R_S, b, q, r - q, Value::U(c)); } _ => { cx.str(&R_O, b, q, r - q)?; } },
                    (k, Some((q, r))) if k.eq_ignore_ascii_case(b"text") => { let z = (d[q] == b'"') as usize; if r >= q + 2 * z { cx.str(&R_T, b, q + z, r - q - 2 * z)?; } }
                    _ => {}
                } Ok(())
            })
        })?,
        "Security-Client" | "Security-Server" | "Security-Verify" => items(cx, b, v, e, b',', |cx, x, y| { let mut first = true; items(cx, b, x, y, b';', |cx, x, y| {
            if std::mem::take(&mut first) { cx.str(&M_MECH, b, x, y - x)?; return Ok(()); }
            let (k, val) = pair(d, x, y); let f = match k { b"alg" => &M_ALG, b"ealg" => &M_EALG, b"prot" => &M_PROT, b"spi-c" => &M_SPC, b"spi-s" => &M_SPS, b"port1" => &M_P1, b"port-c" => &M_PC, b"port2" => &M_P2, b"port-s" => &M_PS, _ => &TEXT };
            match val {
                Some((q, r)) if f.ty == Ty::Str => { cx.str(f, b, q, r - q)?; }
                Some((q, r)) if f.ty == Ty::Uint => if let Some(n) = text_num(&d[q..r]) { let i = cx.add(f, b, q, r - q, Value::U(n)); if k.starts_with(b"spi") { append!(cx, i, " (0x{n:08x})"); } },
                _ => { let t = cx.utf8(&d[x..y]); text!(cx, b, x, y - x, "{t}"); }
            }
            Ok(())
        }) })?,
        "Session-ID" => {
            let q = outside(&d[..e], v, b';'); let (x, y) = trim(d, v, q); let t = cx.utf8(&d[x..y]);
            if let Some(h) = unhex(&d[x..y]) { let h = cx.arena.alloc_slice_copy(&h); cx.add(&I_SID, b, x, y - x, Value::Y(h)); }
            let mut rem = false; let mut logme = false; let mut other = vec![];
            items(cx, b, q + 1, e, b';', |_, x, y| { match pair(d, x, y) { (b"remote", Some((q, r))) if r - q == 32 => { rem = true; other.push((q, r, true)); } (b"logme", None) => { logme = true; if !other.is_empty() && !other[other.len() - 1].2 { let k = other.len() - 1; other[k].1 = y; } } _ => other.push((x, y, false)) } Ok(()) })?;
            if rem { cx.add_str(&I_LOC, b, x, y - x, &uuid(t)); }
            for (q, r, is) in other { let t = cx.utf8(&d[q..r]); if is { cx.add_str(&I_REM, b, q, r - q, &uuid(t)); } else { cx.str(&I_PAR, b, q, r - q)?; } }
            if logme { cx.gen(&I_LOG, Value::B(true)); }
        }
        "Feature-Caps" => items(cx, b, v, e, b';', |cx, x, y| { let k = (d[x] == b'+') as usize; cx.str(&C_FEAT, b, x + k, y - x - k).map(|_| ()) })?,
        "P-Access-Network-Info" => { let mut first = true; items(cx, b, v, e, b';', |cx, x, y| { if std::mem::take(&mut first) { cx.str(&N_AT, b, x, y - x)?; } else if let (b"utran-cell-id-3gpp", Some((q, r))) = pair(d, x, y) { cx.str(&N_CELL, b, q, r - q)?; } else { let t = cx.utf8(&d[x..y]); text!(cx, b, x, y - x, "{t}"); } Ok(()) })?; }
        "P-Charging-Vector" => items(cx, b, v, e, b';', |cx, x, y| { match pair(d, x, y) { (b"icid-value", Some((q, r))) => { cx.str(&C_ICID, b, q, r - q)?; } (b"icid-gen-addr", Some((q, r))) => { cx.str(&C_ICG, b, q, r - q)?; } _ => { let t = cx.utf8(&d[x..y]); text!(cx, b, x, y - x, "{t}"); } } Ok(()) })?,
        "History-Info" => items(cx, b, v, e, b',', |cx, x, y| { let t = cx.utf8(&d[x..y]); text!(cx, b, x, y - x, "{t}"); Ok(()) })?,
        _ => {}
    }
    Ok(())
}
fn unhex(d: &[u8]) -> Option<Vec<u8>> { if d.is_empty() || d.len() % 2 == 1 { return None; } d.chunks(2).map(|c| Some(((c[0] as char).to_digit(16)? * 16 + (c[1] as char).to_digit(16)?) as u8)).collect() }
/// Offsets and lengths of the space-separated words in `s..e`.
pub fn words(d: &[u8], s: usize, e: usize) -> Vec<(usize, usize)> {
    let mut v = vec![]; let mut p = s;
    while p < e { while p < e && d[p] == b' ' { p += 1; } let q = d[p..e].iter().position(|c| *c == b' ').map_or(e, |i| p + i); if q > p { v.push((p, q - p)); } p = q; } v
}
fn via<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: usize, e: usize) -> R {
    let d = b.d; let q = outside(&d[..e], s, b';'); let w = words(d, s, q);
    if let Some((p, l)) = w.first() { if let Some(i) = d[*p..p + l].iter().rposition(|c| *c == b'/') { cx.str(&V_TR, b, p + i + 1, l - i - 1)?; } }
    if let Some((p, _)) = w.get(1) {
        let p = *p; let h = &d[p..q]; let he = if h[0] == b'[' { h.iter().position(|c| *c == b']').map_or(h.len(), |i| i + 1) } else { h.iter().position(|c| *c == b':' || *c == b' ').unwrap_or(h.len()) };
        let k = (h[0] == b'[' && he > 2) as usize; cx.str(&V_AD, b, p + k, he - 2 * k)?;
        if let Some(i) = h[he..].iter().position(|c| *c == b':') { let (x, y) = trim(d, p + he + i + 1, q); match text_num(&d[x..y]) { Some(n) if n < 65536 => { cx.add(&V_PO, b, x, y - x, Value::U(n)); } _ => cx.expert(Sev::Warn, "Malformed", "Invalid SIP Via sent-by-port") } }
    }
    items(cx, b, q + 1, e, b';', |cx, x, y| {
        let (k, val) = pair(d, x, y); let k = k.to_ascii_lowercase();
        let f = match &k[..] { b"branch" => &V_BR, b"maddr" => &V_MA, b"rport" => &V_RP, b"received" => &V_RC, b"ttl" => &V_TT, b"comp" => &V_CO, b"sigcomp-id" => &V_SC, b"oc" => &V_OC, b"oc-validity" => &V_OVL, b"oc-seq" => &V_OSQ, b"oc-algo" => &V_OAL, b"be-route" => &V_BE, _ => return Ok(()) };
        let (p, r) = val.unwrap_or((x, y)); let z = (!std::ptr::eq(f, &V_OAL) && r > p + 1 && d[p] == b'"' && d[r - 1] == b'"') as usize; let t = cx.str(f, b, p + z, r - p - 2 * z)?;
        if std::ptr::eq(f, &V_OC) { if let Ok(n) = t.parse() { if val.is_some() { cx.add(&V_OCV, b, p, r - p, Value::U(n)); } } }
        if std::ptr::eq(f, &V_OSQ) { let (a, c) = t.split_once('.').unwrap_or((t, "0")); if let (Ok(a), Ok(c)) = (a.parse::<u32>(), c.parse::<u32>()) { cx.add(&V_OTS, b, p, r - p, Value::T(a as i64 * 1_000_000_000 + c as i64 * 1000)); } }
        Ok(())
    })
}
fn auth<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: usize, e: usize) -> R {
    items(cx, b, s, e, b',', |cx, x, y| {
        let (k, Some((q, r))) = pair(b.d, x, y) else { return Ok(()) };
        let f = match &k.to_ascii_lowercase()[..] { b"response" => &A_RSP, b"nc" => &A_NC, b"username" => &A_USER, b"realm" => &A_REALM, b"nonce" => &A_NONCE, b"algorithm" => &A_ALG, b"opaque" => &A_OPQ, b"qop" => &A_QOP, b"cnonce" => &A_CN, b"uri" => &A_URI, b"domain" => &A_DOM, b"stale" => &A_STALE, b"auts" => &A_AUTS, b"rspauth" => &A_RA, b"nextnonce" => &A_NN, b"ik" => &A_IK, b"ck" => &A_CK, _ => { let t = cx.utf8(&b.d[x..y]); text!(cx, b, x, y - x, "{t}"); return Ok(()) } };
        cx.str(f, b, q, r - q).map(|_| ())
    })
}

fn b64(d: &[u8]) -> Vec<u8> {
    let mut o = vec![]; let (mut a, mut n) = (0u32, 0);
    for c in d { let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' => 62, b'/' => 63, _ => break }; a = a << 6 | v as u32; n += 6; if n >= 8 { n -= 8; o.push((a >> n) as u8); } }
    o
}
fn sdp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SDP, b, b.len());
    let mut o = 0; let mut media = false; let mut maps: Vec<(&'a str, &'a str)> = vec![];
    while o < b.len() {
        let (n, full) = line(b.d, o); if n == 0 { if b.d[o..].iter().all(|c| matches!(c, b'\r' | b'\n')) { cx.bytes(&D_DATA, b, o, b.len() - o)?; break; } o += full; continue; }
        let l = b.sub(o, n); let whole = b.sub(o, full); o += full;
        let Some(eq) = l.d.iter().position(|c| *c == b'=') else { cx.str(&D_INV, whole, 0, n)?; cx.expert(Sev::Note, "Protocol", "Invalid SDP line (no '=' delimiter)"); continue };
        let v = eq + 1; let t = cx.utf8(&l.d[v..]); let c = if eq == 1 { l.d[0] } else { 0 };
        let f = match c { b'v' => &D_V, b'o' => &D_O, b's' => &D_S, b'i' => if media { &D_MI } else { &D_I }, b'u' => &D_U, b'e' => &D_E, b'p' => &D_P, b'c' => &D_C, b'b' => &D_B, b'z' => &D_Z, b'k' => &D_K, b'a' => if media { &D_MA } else { &D_A }, b't' => &D_T, b'r' => &D_R, b'm' => &D_M, _ => &D_X };
        cx.add(f, whole, 0, full, Value::S(t)); cx.open(); let w = words(l.d, v, n); let d = cx.depth;
        let all = |cx: &mut Cx<'a>, fs: &[&'static Field]| -> R { for (i, (p, q)) in w.iter().enumerate() { cx.str(fs[i.min(fs.len() - 1)], l, *p, *q)?; } Ok(()) };
        match c {
            b'o' => all(cx, &[&O_U, &O_S, &O_V, &O_N, &O_T, &O_A])?,
            b'c' => for (i, (p, q)) in w.iter().enumerate() {
                match i { 0 => { cx.str(&C_N, l, *p, *q)?; } 1 => { cx.str(&C_T, l, *p, *q)?; } 2 => { let v4 = t.contains("IP4"); let mut x = *p; for (j, s) in l.d[*p..p + q].split(|c| *c == b'/').enumerate() { cx.str(match (j, v4) { (0, _) => &C_A, (1, true) => &C_L, _ => &C_M }, l, x, s.len())?; x += s.len() + 1; } } _ => {} }
            },
            b'b' => if let Some(i) = t.find(':') { cx.str(&B_M, l, v, i)?; cx.str(&B_V, l, v + i + 1, n - v - i - 1)?; },
            b't' => all(cx, &[&T_S, &T_E])?, b'r' => all(cx, &[&R_I, &R_D, &R_OF])?,
            b'z' => for (i, (p, q)) in w.iter().enumerate() { cx.str(if i % 2 == 0 { &Z_T } else { &Z_O }, l, *p, *q)?; },
            b'k' => { let i = t.find(':').unwrap_or(t.len()); cx.str(&K_T, l, v, i)?; if i < t.len() { cx.str(&K_D, l, v + i + 1, n - v - i - 1)?; } }
            b'm' => {
                media = true; maps.clear(); let rtp = w.get(2).is_some_and(|(p, q)| l.d[*p..p + q].starts_with(b"RTP/") || l.d[*p..p + q].starts_with(b"UDP/TLS/RTP/"));
                for (i, (p, q)) in w.iter().enumerate() {
                    let s = cx.utf8(&l.d[*p..p + q]);
                    match i {
                        0 => { cx.str(&P_M, l, *p, *q)?; }
                        1 => { let k = s.find('/').unwrap_or(s.len()); let ps = cx.str(&P_PS, l, *p, k)?; match ps.parse::<u16>() { Ok(x) => { cx.add(&P_P, l, *p, k, Value::U(x as u64)); } Err(_) => cx.expert(Sev::Warn, "Protocol", "Invalid media port") } if k < s.len() { cx.str(&P_C, l, p + k + 1, q - k - 1)?; } }
                        2 => { cx.str(&P_PR, l, *p, *q)?; }
                        _ => { let x = if rtp { s.parse::<u64>().ok().map(|x| PT.lookup(x).map_or_else(|| "Unknown".into(), String::from)) } else { None }; cx.add_str(&P_F, l, *p, *q, x.as_deref().unwrap_or(s)); }
                    }
                }
            }
            b'a' => {
                let (nf, vf) = if media { (&Y_F, &Y_V) } else { (&X_F, &X_V) }; let i = t.find(':').unwrap_or(t.len()); let name = cx.str(nf, l, v, i)?;
                if i < t.len() { let p = v + i + 1; attribute(cx, l, p, n, name, vf, &mut maps)?; }
            }
            _ => {}
        }
        cx.depth = d; cx.close();
    }
    Ok(())
}
fn attribute<'a>(cx: &mut Cx<'a>, l: Buf<'a>, p: usize, n: usize, name: &str, vf: &'static Field, maps: &mut Vec<(&'a str, &'a str)>) -> R {
    let d = l.d; let w = words(d, p, n);
    match name {
        "rtpmap" if w.len() > 1 => {
            let id = cx.str(&P_F, l, w[0].0, w[0].1)?; let mut x = w[1].0;
            for (j, s) in d[x..x + w[1].1].split(|c| *c == b'/').enumerate() { let t = cx.str(match j { 0 => &Y_MT, 1 => &Y_SR, _ => &Y_CH }, l, x, s.len())?; if j == 0 { maps.push((id, t)); } x += s.len() + 1; }
        }
        "fmtp" if w.len() > 1 => {
            let id = cx.str(&P_F, l, w[0].0, w[0].1)?; let m = maps.iter().find(|m| m.0 == id).map_or("Unknown", |m| m.1); let k = cx.last(); append!(cx, k, " [{m}]");
            items(cx, l, w[1].0, n, b';', |cx, x, y| cx.str(&Y_FP, l, x, y - x).map(|_| ()))?;
        }
        "crypto" if w.len() > 2 => {
            if let Some(t) = text_num(&d[w[0].0..w[0].0 + w[0].1]) { cx.add(&G_T, l, w[0].0, w[0].1, Value::U(t)); }
            cx.str(&G_S, l, w[1].0, w[1].1)?; let (x, q) = w[2];
            if let Some(i) = d[x..x + q].iter().position(|c| *c == b':') {
                let mut s = x + i + 1;
                for (j, part) in d[s..x + q].split(|c| *c == b'|').enumerate() {
                    if j == 0 {
                        cx.bytes(&G_KS, l, s, part.len())?; let k = b64(part); let kl = if d[w[1].0..].starts_with(b"AES_256") || d[w[1].0..].starts_with(b"AEAD_AES_256") { 32 } else { 16 };
                        if k.len() >= kl { let k = &*cx.arena.alloc_slice_copy(&k); cx.add(&G_K, l, s, part.len(), Value::Y(&k[..kl])); if k.len() > kl { cx.add(&G_SA, l, s, part.len(), Value::Y(&k[kl..])); } }
                    } else if let Some(c) = part.iter().position(|c| *c == b':') { cx.str(&G_MV, l, s, c)?; cx.str(&G_ML, l, s + c + 1, part.len() - c - 1)?; } else { cx.str(&G_L, l, s, part.len())?; }
                    s += part.len() + 1;
                }
            }
        }
        "candidate" => for (i, (x, q)) in w.iter().enumerate() { match i { 0..=5 => { cx.str([&J_F, &J_C, &J_T, &J_PR, &J_A, &J_P][i], l, *x, *q)?; } 7 => { cx.str(&J_TY, l, *x, *q)?; } _ => {} } },
        "key-mgmt" => { cx.str(&Q_K, l, p, n - p)?; cx.open(); if w.len() > 1 { let id = cx.str(&Q_P, l, w[0].0, w[0].1)?; let k = b64(&d[w[1].0..w[1].0 + w[1].1]); let k = cx.source_vec("Key management data", &k); cx.bytes(&Q_D, k, 0, k.len())?; if id == "mikey" { cx.call_named("mikey", k); } } cx.close(); }
        _ => { cx.str(vf, l, p, n - p)?; }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn start_lines() { assert!(is_sip(b"INVITE sip:a@b SIP/2.0\r\n") && is_sip(b"\r\nSIP/2.0 200 OK\r\n")); assert!(!is_sip(b"GET / HTTP/1.1\r\n") && !is_sip(b"SIP/2.0 x") && !is_sip(b"")); }
    #[test] fn framing() { let m = b"BYE sip:a SIP/2.0\r\nl: 3\r\n\r\nabcX"; assert_eq!(message_len(m), Some((27, 3))); assert_eq!(header(&m[19..], "Content-Length", b'l'), Some(&b"3"[..])); }
    #[test] fn quoting() { assert_eq!(outside(b"\"a,b\" <x,y>, c", 0, b','), 11); assert_eq!(b64(b"QUJD"), b"ABC"); }
}
