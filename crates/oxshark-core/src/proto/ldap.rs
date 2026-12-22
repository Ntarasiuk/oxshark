//! LDAP v3 (RFC 4511) and connectionless LDAP.
use super::{appkit::*, ber::*};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

const OPS: &[(u64, &str)] = &[(0, "bindRequest"), (1, "bindResponse"), (2, "unbindRequest"), (3, "searchRequest"), (4, "searchResEntry"), (5, "searchResDone"), (19, "searchResRef"), (6, "modifyRequest"), (7, "modifyResponse"), (8, "addRequest"), (9, "addResponse"), (10, "delRequest"), (11, "delResponse"), (12, "modDNRequest"), (13, "modDNResponse"), (14, "compareRequest"), (15, "compareResponse"), (16, "abandonRequest"), (23, "extendedReq"), (24, "extendedResp"), (25, "intermediateResponse")];
const RC: &[(u64, &str)] = &[(0, "success"), (1, "operationsError"), (2, "protocolError"), (3, "timeLimitExceeded"), (4, "sizeLimitExceeded"), (5, "compareFalse"), (6, "compareTrue"), (7, "authMethodNotSupported"), (8, "strongerAuthRequired"), (10, "referral"), (11, "adminLimitExceeded"), (12, "unavailableCriticalExtension"), (13, "confidentialityRequired"), (14, "saslBindInProgress"),
    (16, "noSuchAttribute"), (17, "undefinedAttributeType"), (18, "inappropriateMatching"), (19, "constraintViolation"), (20, "attributeOrValueExists"), (21, "invalidAttributeSyntax"), (32, "noSuchObject"), (33, "aliasProblem"), (34, "invalidDNSyntax"), (36, "aliasDereferencingProblem"), (48, "inappropriateAuthentication"), (49, "invalidCredentials"), (50, "insufficientAccessRights"),
    (51, "busy"), (52, "unavailable"), (53, "unwillingToPerform"), (54, "loopDetect"), (64, "namingViolation"), (65, "objectClassViolation"), (66, "notAllowedOnNonLeaf"), (67, "notAllowedOnRDN"), (68, "entryAlreadyExists"), (69, "objectClassModsProhibited"), (71, "affectsMultipleDSAs"), (80, "other"), (118, "canceled"), (119, "noSuchOperation"), (120, "tooLate"), (121, "cannotCancel")];
const FILT: &[(u64, &str)] = &[(0, "and"), (1, "or"), (2, "not"), (3, "equalityMatch"), (4, "substrings"), (5, "greaterOrEqual"), (6, "lessOrEqual"), (7, "present"), (8, "approxMatch"), (9, "extensibleMatch")];
const SCOPE: &[(u64, &str)] = &[(0, "baseObject"), (1, "singleLevel"), (2, "wholeSubtree")];
/// Controls and extended operations, by their usual symbolic names.
fn oid_name(o: &str) -> Option<&'static str> {
    Some(match o {
        "1.3.6.1.4.1.1466.20036" => "LDAP_NOTICE_OF_DISCONNECTION_OID", "1.3.6.1.4.1.1466.20037" => "LDAP_START_TLS_OID", "1.3.6.1.4.1.4203.1.11.1" => "passwdModifyOID", "1.3.6.1.4.1.4203.1.11.3" => "LDAP_SERVER_WHO_AM_I_OID", "1.3.6.1.1.8" => "cancelRequestOID",
        "1.3.6.1.4.1.4203.1.9.1.1" => "syncRequestOID", "1.3.6.1.4.1.4203.1.9.1.2" => "syncStateOID", "1.3.6.1.4.1.4203.1.9.1.3" => "syncDoneOID", "1.3.6.1.4.1.4203.1.9.1.4" => "syncInfoOID", "1.2.840.113556.1.4.319" => "LDAP_PAGED_RESULT_OID_STRING", "1.2.840.113556.1.4.417" => "LDAP_SERVER_SHOW_DELETED_OID",
        "1.2.840.113556.1.4.473" => "LDAP_SERVER_SORT_OID", "1.2.840.113556.1.4.474" => "LDAP_SERVER_RESP_SORT_OID", "1.2.840.113556.1.4.528" => "LDAP_SERVER_NOTIFICATION_OID", "1.2.840.113556.1.4.529" => "LDAP_SERVER_EXTENDED_DN_OID", "1.2.840.113556.1.4.619" => "LDAP_SERVER_LAZY_COMMIT_OID", "1.2.840.113556.1.4.801" => "LDAP_SERVER_SD_FLAGS_OID",
        "1.2.840.113556.1.4.805" => "LDAP_SERVER_TREE_DELETE_OID", "1.2.840.113556.1.4.841" => "LDAP_SERVER_DIRSYNC_OID", "1.2.840.113556.1.4.1338" => "LDAP_SERVER_VERIFY_NAME_OID", "1.2.840.113556.1.4.1339" => "LDAP_SERVER_DOMAIN_SCOPE_OID", "1.2.840.113556.1.4.1340" => "LDAP_SERVER_SEARCH_OPTIONS_OID", "1.2.840.113556.1.4.1413" => "LDAP_SERVER_PERMISSIVE_MODIFY_OID", "1.2.840.113556.1.4.1504" => "LDAP_SERVER_ASQ_OID",
        "1.2.840.113556.1.4.1781" => "LDAP_SERVER_FAST_BIND_OID", "1.2.840.113556.1.4.1948" => "LDAP_SERVER_RANGE_OPTION_OID", "1.2.840.113556.1.4.2064" => "LDAP_SERVER_SHOW_RECYCLED_OID", "2.16.840.1.113730.3.4.2" => "LDAP_CONTROL_MANAGEDSAIT", "2.16.840.1.113730.3.4.9" => "LDAP_CONTROL_VLVREQUEST VLV", "2.16.840.1.113730.3.4.10" => "LDAP_CONTROL_VLVRESPONSE VLV", "1.3.6.1.4.1.42.2.27.8.5.1" => "passwordPolicy", _ => return None,
    })
}
fields! {
    LDAP = proto("ldap", "Lightweight Directory Access Protocol", "LDAP");
    CLDAP = proto("cldap", "Connectionless Lightweight Directory Access Protocol", "CLDAP");
    MSG = none("ldap.LDAPMessage_element", "LDAPMessage");
    MID = uint("ldap.messageID", "messageID");
    OP = uint("ldap.protocolOp", "protocolOp").vals(OPS);
    E0 = none("ldap.bindRequest_element", "bindRequest");
    E1 = none("ldap.bindResponse_element", "bindResponse");
    E2 = none("ldap.unbindRequest_element", "unbindRequest");
    E3 = none("ldap.searchRequest_element", "searchRequest");
    E4 = none("ldap.searchResEntry_element", "searchResEntry");
    E5 = none("ldap.searchResDone_element", "searchResDone");
    E6 = uint("ldap.searchResRef", "searchResRef");
    E7 = none("ldap.modifyRequest_element", "modifyRequest");
    E8 = none("ldap.modifyResponse_element", "modifyResponse");
    E9 = none("ldap.addRequest_element", "addRequest");
    E10 = none("ldap.addResponse_element", "addResponse");
    E11 = string("ldap.delRequest", "delRequest");
    E12 = none("ldap.delResponse_element", "delResponse");
    E13 = none("ldap.modDNRequest_element", "modDNRequest");
    E14 = none("ldap.modDNResponse_element", "modDNResponse");
    E15 = none("ldap.compareRequest_element", "compareRequest");
    E16 = none("ldap.compareResponse_element", "compareResponse");
    E17 = uint("ldap.abandonRequest", "abandonRequest");
    E18 = none("ldap.extendedReq_element", "extendedReq");
    E19 = none("ldap.extendedResp_element", "extendedResp");
    E20 = none("ldap.intermediateResponse_element", "intermediateResponse");
    VERSION = uint("ldap.version", "version");
    NAME = string("ldap.name", "name");
    AUTH = uint("ldap.authentication", "authentication").vals(&[(0, "simple"), (3, "sasl"), (10, "ntlmsspNegotiate"), (11, "ntlmsspAuth")]);
    SIMPLE = string("ldap.simple", "simple");
    SASL = none("ldap.sasl_element", "sasl");
    MECH = string("ldap.mechanism", "mechanism");
    CRED = bytes("ldap.credentials", "credentials");
    SCRED = bytes("ldap.serverSaslCreds", "serverSaslCreds");
    BASE = string("ldap.baseObject", "baseObject");
    SCOPE_F = uint("ldap.scope", "scope").vals(SCOPE);
    DEREF = uint("ldap.derefAliases", "derefAliases").vals(&[(0, "neverDerefAliases"), (1, "derefInSearching"), (2, "derefFindingBaseObj"), (3, "derefAlways")]);
    SIZEL = uint("ldap.sizeLimit", "sizeLimit");
    TIMEL = uint("ldap.timeLimit", "timeLimit");
    TYPES = boolean("ldap.typesOnly", "typesOnly").flag("True", "False");
    FILTER = uint("ldap.filter", "filter").vals(FILT);
    F_AND = uint("ldap.and", "and");
    F_ANDI = uint("ldap.and_item", "and item").vals(FILT);
    F_OR = uint("ldap.or", "or");
    F_ORI = uint("ldap.or_item", "or item").vals(FILT);
    F_NOT = uint("ldap.not", "not").vals(FILT);
    F_EQ = none("ldap.equalityMatch_element", "equalityMatch");
    F_SUB = none("ldap.substrings_element", "substrings");
    F_SUBS = uint("ldap.substringFilter_substrings", "substrings");
    F_SUBI = uint("ldap.substringFilter_substrings_item", "substrings item").vals(&[(0, "initial"), (1, "any"), (2, "final")]);
    F_INI = string("ldap.initial", "initial");
    F_ANY = string("ldap.any", "any");
    F_FIN = string("ldap.final", "final");
    F_GE = none("ldap.greaterOrEqual_element", "greaterOrEqual");
    F_LE = none("ldap.lessOrEqual_element", "lessOrEqual");
    F_PRES = string("ldap.present", "present");
    F_APX = none("ldap.approxMatch_element", "approxMatch");
    F_EXT = none("ldap.extensibleMatch_element", "extensibleMatch");
    F_RULE = string("ldap.matchingRule", "matchingRule");
    F_VAL = string("ldap.matchValue", "matchValue");
    F_DNA = boolean("ldap.dnAttributes", "dnAttributes").flag("True", "False");
    ADESC = string("ldap.attributeDesc", "attributeDesc");
    AVAL = string("ldap.assertionValue", "assertionValue");
    SATTR = uint("ldap.searchRequest_attributes", "attributes");
    ATTR = string("ldap.AttributeDescription", "AttributeDescription");
    OBJ = string("ldap.objectName", "objectName");
    RATTR = uint("ldap.searchResultEntry_attributes", "attributes");
    PAI = none("ldap.PartialAttributeList_item_element", "PartialAttributeList item");
    TYPE = string("ldap.type", "type");
    VALS = uint("ldap.vals", "vals");
    VAL = bytes("ldap.AttributeValue", "AttributeValue");
    GUID = string("ldap.guid", "GUID");
    SID = string("ldap.sid", "SID");
    OID = string("ldap.oid", "OID");
    RES = uint("ldap.resultCode", "resultCode").vals(RC);
    BRES = uint("ldap.bindResponse_resultCode", "resultCode").vals(RC);
    XRES = uint("ldap.extendedResponse_resultCode", "resultCode").vals(RC);
    MDN = string("ldap.matchedDN", "matchedDN");
    EMSG = string("ldap.errorMessage", "errorMessage");
    REFL = uint("ldap.referral", "referral");
    URL = string("ldap.LDAPURL", "LDAPURL");
    MOBJ = string("ldap.object", "object");
    MODS = uint("ldap.modifyRequest_modification", "modification");
    MODI = none("ldap.modifyRequest_modification_item_element", "modification item");
    MODOP = uint("ldap.operation", "operation").vals(&[(0, "add"), (1, "delete"), (2, "replace"), (3, "increment")]);
    MOD = none("ldap.modification_element", "modification");
    ENTRY = string("ldap.entry", "entry");
    AATTR = uint("ldap.attributes", "attributes");
    ALI = none("ldap.AttributeList_item_element", "AttributeList item");
    NEWRDN = string("ldap.newrdn", "newrdn");
    DELOLD = boolean("ldap.deleteoldrdn", "deleteoldrdn").flag("True", "False");
    NEWSUP = string("ldap.newSuperior", "newSuperior");
    AVA = none("ldap.ava_element", "ava");
    XNAME = string("ldap.requestName", "requestName");
    XVAL = bytes("ldap.requestValue", "requestValue");
    XRN = string("ldap.responseName", "responseName");
    XRV = bytes("ldap.response", "response");
    IRV = bytes("ldap.intermediateResponse_responseValue", "responseValue");
    CTRLS = uint("ldap.controls", "controls");
    CTRL = none("ldap.Control_element", "Control");
    CTYPE = string("ldap.controlType", "controlType");
    CRIT = boolean("ldap.criticality", "criticality").flag("True", "False");
    CVAL = bytes("ldap.controlValue", "controlValue");
    PAGED = none("ldap.SearchControlValue_element", "SearchControlValue");
    PSIZE = int("ldap.size", "size");
    COOKIE = bytes("ldap.cookie", "cookie");
    SKL = uint("ldap.SortKeyList", "SortKeyList");
    SKI = none("ldap.SortKeyList_item_element", "SortKeyList item");
    SKA = string("ldap.attributeType", "attributeType");
    SKO = string("ldap.orderingRule", "orderingRule");
    SKR = boolean("ldap.reverseOrder", "reverseOrder").flag("True", "False");
    SRES = none("ldap.SortResult_element", "SortResult");
    SRC = uint("ldap.sortResult", "sortResult").vals(RC);
    DIRS = none("ldap.DirSyncControlValue_element", "DirSyncControlValue");
    DFL = hex("ldap.flags", "flags", 8);
    DMAX = int("ldap.maxBytes", "maxBytes");
    PWM = none("ldap.PasswdModifyRequestValue_element", "PasswdModifyRequestValue");
    PWU = bytes("ldap.userIdentity", "userIdentity");
    PWO = bytes("ldap.oldPasswd", "oldPasswd");
    PWN = bytes("ldap.newPasswd", "newPasswd");
    CAN = none("ldap.CancelRequestValue_element", "CancelRequestValue");
    CANID = uint("ldap.cancelID", "cancelID");
    SYRQ = none("ldap.SyncRequestValue_element", "SyncRequestValue");
    SYMODE = uint("ldap.mode", "mode").vals(&[(1, "refreshOnly"), (3, "refreshAndPersist")]);
    SYREL = boolean("ldap.reloadHint", "reloadHint").flag("True", "False");
    SYST = none("ldap.SyncStateValue_element", "SyncStateValue");
    SYSTS = uint("ldap.state", "state").vals(&[(0, "present"), (1, "add"), (2, "modify"), (3, "delete")]);
    SYUUID = bytes("ldap.entryUUID", "entryUUID");
    SYDN = none("ldap.SyncDoneValue_element", "SyncDoneValue");
    SYDEL = boolean("ldap.refreshDeletes", "refreshDeletes").flag("True", "False");
    SBUF = uint("ldap.sasl_buffer_length", "SASL Buffer Length");
    SENC = bytes("ldap.gssapi_encrypted_payload", "GSS-API Encrypted payload");
    RESP_IN = framenum("ldap.response_in", "Response In");
    RESP_TO = framenum("ldap.response_to", "Response To");
    TIME = duration("ldap.time", "Time");
}
static EL: [&Field; 21] = [&E0, &E1, &E2, &E3, &E4, &E5, &E6, &E7, &E8, &E9, &E10, &E11, &E12, &E13, &E14, &E15, &E16, &E17, &E18, &E19, &E20];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&LDAP, ldap).on(&[On(Tcp, 389), On(Tcp, 3268)]).decoder(|| Box::new(Dec::default())),
    Dissector::new(&CLDAP, cldap).on(&[On(Udp, 389)]).decoder(|| Box::new(Dec::default())),
] };

/// Position in [`EL`] of an operation's application tag.
fn op_of(tag: u8) -> Option<u64> { Some(match tag & 31 { t @ 0..=5 => t as u64, 19 => 6, t @ 6..=16 => t as u64 + 1, 23 => 18, 24 => 19, 25 => 20, _ => return None }) }
/// Operation tag and message ID.
fn peek(d: &[u8]) -> Option<(u64, u64, Tlv)> {
    let m = want(d, 0, 0x30).ok()?; let i = want(d, m.body, 2).ok()?; let p = tlv(&d[..m.stop], i.end).ok()?;
    if p.id >> 6 != 1 { return None; }
    Some((op_of(p.id)?, ival(d, i) as u32 as u64, p))
}
#[derive(Default)]
struct Dec { m: Matcher, entries: hashbrown::HashMap<u64, u32>, wrapped: bool, sasl: bool, tls: Option<u64> }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if self.sasl && d[0] == 0 { self.wrapped = true; }
        if self.wrapped && d[0] != 0x30 {
            if d.len() < 4 { return Frame::Need(4); }
            let n = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize + 4;
            if n > 1 << 24 { return Frame::Reject; }
            return if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) };
        }
        let n = if cx.datagram { d.len() } else { match frame(d) { Frame::Pdu(n) => n, f => return f } };
        let d = &d[..n];
        if let Some((op, id, p)) = peek(d) {
            match op {
                0 | 3 | 7 | 9 | 11 | 13 | 15 | 18 => {
                    self.m.request(id, cx);
                    if op == 0 && d[p.body..p.stop].contains(&0xa3) { self.sasl = true; }
                    if op == 18 && tlv(d, p.body).is_ok_and(|t| oid_name(std::str::from_utf8(&d[t.body..t.stop]).unwrap_or("")) == Some("LDAP_START_TLS_OID")) { self.tls = Some(id); }
                }
                4 | 6 | 1 | 5 | 8 | 10 | 12 | 14 | 16 | 19 => {
                    self.m.response(id, cx, &RESP_TO, Some(&TIME));
                    if op == 4 { *self.entries.entry(id).or_default() += 1; }
                    if op == 5 { cx.meta.headers.push(("entries".into(), self.entries.remove(&id).unwrap_or(0).to_string().into())); }
                    if op == 19 && self.tls == Some(id) && tlv(d, p.body).is_ok_and(|t| ival(d, t) == 0) { cx.switch = REG.by_name.get("tls").copied(); }
                }
                _ => {}
            }
        }
        Frame::Pdu(n)
    }
}

fn ldap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&LDAP, b, b.len());
    if b.u8(0)? == 0 {
        append!(cx, n, " (SASL wrapped)");
        cx.be(&SBUF, b, 0, 4)?;
        // An integrity-only token leaves the message readable; its position depends on the mechanism.
        let n = b.len() - 4;
        let Some(o) = (4..b.len().min(80)).find(|o| peek(&b.d[*o..]).is_some_and(|_| tlv(b.d, *o).is_ok_and(|t| b.len() - t.end <= 32 || peek(&b.d[t.end..]).is_some()))) else {
            info!(cx, "SASL GSS-API Privacy: payload ({n} bytes)");
            cx.bytes(&SENC, b, 4, n)?;
            return Ok(());
        };
        text!(cx, b, 4, o - 4, "SASL security token ({} bytes)", o - 4);
        text!(cx, b, o, b.len() - o, "GSS-API payload"); cx.open();
        messages(cx, b, o)?;
        cx.close();
        if cx.wants_info() { cx.info.insert_str(0, "SASL GSS-API Integrity: "); }
        return Ok(());
    }
    message(cx, b, true, None)
}
fn cldap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&CLDAP, b, b.len()); messages(cx, b, 0) }
/// Consecutive messages, counting result entries.
fn messages<'a>(cx: &mut Cx<'a>, b: Buf<'a>, at: usize) -> R {
    let (mut o, mut n) = (at, 0);
    while let Some((op, ..)) = peek(&b.d[o..]) { let t = want(b.d, o, 0x30)?; n += (op == 4) as u32; message(cx, b.sub(o, t.full()), o == at, Some(n))?; o = t.end; }
    if o == at { Err(Short) } else { Ok(()) }
}

fn dn(s: &str) -> &str { if s.is_empty() { "<ROOT>" } else { s } }
/// Next element of a SEQUENCE, if any are left.
fn next(b: Buf, o: &mut usize, end: usize) -> R<Option<Tlv>> { if *o >= end { return Ok(None); } let t = tlv(&b.d[..end], *o)?; *o = t.end; Ok(Some(t)) }
fn need(b: Buf, o: &mut usize, end: usize) -> R<Tlv> { next(b, o, end)?.ok_or(Short) }

fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, first: bool, entries: Option<u32>) -> R {
    let m = want(b.d, 0, 0x30)?;
    let top = cx.add(&MSG, b, 0, m.end, Value::None);
    cx.open();
    let t = want(b.d, m.body, 2)?; let id = cx.asn_uint(&MID, b, t);
    let p = tlv(&b.d[..m.stop], t.end)?;
    let Some(op) = op_of(p.id).filter(|_| p.id >> 6 == 1) else { return Err(Short) };
    cx.add(&OP, b, p.off, p.full(), Value::U((p.id & 31) as u64));
    let w = |cx: &mut Cx<'a>, s: String| { if cx.wants_info() { cx.info.push_str(&s); } append!(cx, top, "{}", s); };
    if first { cx.info.clear(); } else { cx.info.push(' '); }
    append!(cx, top, " ");
    w(cx, format!("{}({id})", OP.lookup((p.id & 31) as u64).unwrap_or("Unknown")));
    cx.open();
    let el = EL[op as usize];
    let (mut o, end) = (p.body, p.stop);
    if !matches!(op, 6 | 11 | 17) { cx.add(el, b, p.off, p.full(), Value::None); }
    cx.open();
    match op {
        0 => {
            let t = need(b, &mut o, end)?; cx.asn_uint(&VERSION, b, t);
            let t = need(b, &mut o, end)?; let s = cx.asn_str(&NAME, b, t);
            let t = need(b, &mut o, end)?; let a = (t.id & 31) as u64; cx.add(&AUTH, b, t.off, t.full(), Value::U(a));
            w(cx, format!(" \"{}\" {}", dn(s), AUTH.lookup(a).unwrap_or("Unknown")));
            cx.open();
            match t.id {
                0x80 => { cx.asn_str(&SIMPLE, b, t); }
                0xa3 => {
                    cx.add(&SASL, b, t.off, t.full(), Value::None); cx.open();
                    let x = tlv(&b.d[..t.stop], t.body)?; cx.asn_str(&MECH, b, x);
                    if x.end < t.stop { let c = tlv(&b.d[..t.stop], x.end)?; cx.asn_bytes(&CRED, b, c); token(cx, b, c); }
                    cx.close();
                }
                _ => {}
            }
            cx.close();
        }
        3 => {
            let t = need(b, &mut o, end)?; let s = cx.asn_str(&BASE, b, t);
            let t = need(b, &mut o, end)?; let c = cx.asn_uint(&SCOPE_F, b, t);
            w(cx, format!(" \"{}\" {}", dn(s), SCOPE_F.lookup(c).unwrap_or("Unknown")));
            let t = need(b, &mut o, end)?; cx.asn_uint(&DEREF, b, t);
            let t = need(b, &mut o, end)?; cx.asn_uint(&SIZEL, b, t);
            let t = need(b, &mut o, end)?; cx.asn_uint(&TIMEL, b, t);
            let t = need(b, &mut o, end)?; cx.asn_bool(&TYPES, b, t);
            let t = need(b, &mut o, end)?; filter(cx, b, t, &FILTER, 0)?;
            let t = need(b, &mut o, end)?; cx.asn_count(&SATTR, b, t);
            cx.open(); for x in items(b.d, t) { cx.asn_str(&ATTR, b, x); } cx.close();
        }
        4 => { let t = need(b, &mut o, end)?; let s = cx.asn_str(&OBJ, b, t); w(cx, format!(" \"{}\"", dn(s))); let t = need(b, &mut o, end)?; attr_list(cx, b, t, &RATTR, &PAI)?; }
        6 => { cx.close(); cx.asn_count(&E6, b, p); cx.open(); for x in items(b.d, p) { cx.asn_str(&URL, b, x); } }
        7 => {
            let t = need(b, &mut o, end)?; let s = cx.asn_str(&MOBJ, b, t); w(cx, format!(" \"{}\"", dn(s)));
            let t = need(b, &mut o, end)?; cx.asn_count(&MODS, b, t); cx.open();
            for x in items(b.d, t) {
                cx.add(&MODI, b, x.off, x.full(), Value::None); cx.open();
                let y = tlv(&b.d[..x.stop], x.body)?; cx.asn_uint(&MODOP, b, y);
                let y = tlv(&b.d[..x.stop], y.end)?; attr(cx, b, y, &MOD)?;
                cx.close();
            }
            cx.close();
        }
        9 => { let t = need(b, &mut o, end)?; let s = cx.asn_str(&ENTRY, b, t); w(cx, format!(" \"{}\"", dn(s))); let t = need(b, &mut o, end)?; attr_list(cx, b, t, &AATTR, &ALI)?; }
        11 => { cx.close(); let s = cx.asn_str(&E11, b, p); w(cx, format!(" \"{}\"", dn(s))); cx.open(); }
        13 => {
            let t = need(b, &mut o, end)?; let s = cx.asn_str(&ENTRY, b, t); w(cx, format!(" \"{}\"", dn(s)));
            let t = need(b, &mut o, end)?; cx.asn_str(&NEWRDN, b, t); let t = need(b, &mut o, end)?; cx.asn_bool(&DELOLD, b, t);
            if let Some(t) = next(b, &mut o, end)? { cx.asn_str(&NEWSUP, b, t); }
        }
        15 => { let t = need(b, &mut o, end)?; let s = cx.asn_str(&ENTRY, b, t); w(cx, format!(" \"{}\"", dn(s))); let t = need(b, &mut o, end)?; cx.add(&AVA, b, t.off, t.full(), Value::None); cx.open(); ava(cx, b, t)?; cx.close(); }
        17 => { cx.close(); cx.asn_uint(&E17, b, p); cx.open(); }
        18 => {
            let mut name = String::new();
            while let Some(t) = next(b, &mut o, end)? {
                if t.id == 0x80 { name = cx.asn_str(&XNAME, b, t).into(); label_oid(cx, &XNAME, &name); let n = oid_name(&name).map_or_else(|| super::snmp::iso(&name), String::from); w(cx, format!(" {n}")); }
                else if t.id == 0x81 { match oid_name(&name) {
                    Some("passwdModifyOID") => { let s = want(b.d, t.body, 0x30)?; cx.add(&PWM, b, s.off, s.full(), Value::None); cx.open(); for x in items(b.d, s) { if let 0x80..=0x82 = x.id { cx.asn_bytes([&PWU, &PWO, &PWN][(x.id & 3) as usize], b, x); } } cx.close(); }
                    Some("cancelRequestOID") => { let s = want(b.d, t.body, 0x30)?; cx.add(&CAN, b, s.off, s.full(), Value::None); cx.open(); let x = tlv(b.d, s.body)?; cx.asn_uint(&CANID, b, x); cx.close(); }
                    _ => { cx.asn_bytes(&XVAL, b, t); }
                } }
            }
        }
        20 => while let Some(t) = next(b, &mut o, end)? {
            if t.id == 0x80 { let s: String = cx.asn_str(&XRN, b, t).into(); label_oid(cx, &XRN, &s); let n = oid_name(&s).map_or_else(|| super::snmp::iso(&s), String::from); w(cx, format!(" {n}")); } else if t.id == 0x81 { cx.asn_bytes(&IRV, b, t); }
        },
        1 | 5 | 8 | 10 | 12 | 14 | 16 | 19 => {
            let t = need(b, &mut o, end)?; let rc = cx.asn_uint(match op { 1 => &BRES, 19 => &XRES, _ => &RES }, b, t);
            let t = need(b, &mut o, end)?; cx.asn_str(&MDN, b, t);
            let t = need(b, &mut o, end)?; let e = cx.asn_str(&EMSG, b, t);
            if op != 19 { w(cx, format!(" {}", RES.lookup(rc).unwrap_or("Unknown"))); }
            if !e.is_empty() { w(cx, format!(" ({})", escape(e))); }
            if rc != 0 && !matches!(rc, 5 | 6 | 14) { cx.expert(Sev::Note, "Response", RES.lookup(rc).unwrap_or("Unknown result")); }
            if op == 5 { let n = entries.map(|n| n.to_string()).or_else(|| Some(cx.pdu?.meta.as_ref()?.headers.iter().find(|h| &*h.0 == "entries")?.1.to_string())); if let Some(n) = n { w(cx, format!(" [{n} result{}]", if n == "1" { "" } else { "s" })); } }
            while let Some(t) = next(b, &mut o, end)? {
                match (t.id, op) {
                    (0xa3, _) => { cx.asn_count(&REFL, b, t); cx.open(); for x in items(b.d, t) { cx.asn_str(&URL, b, x); } cx.close(); }
                    (0x87, 1) => { cx.asn_bytes(&SCRED, b, t); token(cx, b, t); }
                    (0x8a, _) => { let s: String = cx.asn_str(&XRN, b, t).into(); label_oid(cx, &XRN, &s); let n = oid_name(&s).map_or_else(|| super::snmp::iso(&s), String::from); w(cx, format!(" {n}")); }
                    (0x8b, _) => { cx.asn_bytes(&XRV, b, t); }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    cx.close(); cx.close();
    if p.end < m.stop { let c = tlv(&b.d[..m.stop], p.end)?; if c.id == 0xa0 { controls(cx, b, c)?; } }
    if matches!(op, 0 | 3 | 7 | 9 | 11 | 13 | 15 | 18) { cx.link_response(id, &RESP_TO, &RESP_IN); }
    cx.add_meta();
    cx.close();
    Ok(())
}
/// GSS-API, SPNEGO or NTLM credentials, for whichever dissector is available.
fn token<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) {
    let s = b.sub(t.body, t.len());
    if s.len() < 8 { return; }
    cx.open();
    if s.d.starts_with(b"NTLMSSP\0") { cx.call_named("ntlmssp", s); } else if s.d[0] == 0x60 { cx.call_named("gss-api", s); } else if matches!(s.d[0], 0xa0 | 0xa1) { cx.call_named("spnego", s); }
    cx.close();
}
fn label_oid(cx: &mut Cx, f: &'static Field, s: &str) { if cx.full() { if let Some(n) = oid_name(s) { let k = cx.nodes.len() - 1; label!(cx, k, "{}: {s} ({n})", f.label); } } }
fn ava<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { let x = tlv(&b.d[..t.stop], t.body)?; cx.asn_str(&ADESC, b, x); let y = tlv(&b.d[..t.stop], x.end)?; let v = &b.d[y.body..y.stop]; let ty = &b.d[x.body..x.stop];
    let s = if ty.eq_ignore_ascii_case(b"objectSid") { sid(v) } else if ty.eq_ignore_ascii_case(b"objectGUID") && v.len() == 16 { Some(guid(v)) } else { None }.unwrap_or_else(|| value(v)); cx.add_str(&AVAL, b, y.body, y.len(), &s); Ok(()) }
/// Text if printable, otherwise colon-separated hex.
fn value(v: &[u8]) -> String { match std::str::from_utf8(v) { Ok(s) if !s.chars().any(|c| c.is_control()) => s.into(), _ => v.iter().map(|c| format!("{c:02x}")).collect::<Vec<_>>().join(":") } }

/// The filter as RFC 4515 text.
fn render(d: &[u8], t: Tlv, depth: u8, out: &mut String) {
    if depth > 40 { out.push_str("(...)"); return; }
    let s = |t: Tlv| value(&d[t.body..t.stop]);
    let v: Vec<Tlv> = if t.id & 32 != 0 { items(d, t).collect() } else { vec![] };
    out.push('(');
    match t.id & 31 {
        k @ (0 | 1) => { out.push(if k == 0 { '&' } else { '|' }); for x in v { render(d, x, depth + 1, out); } }
        2 => { out.push('!'); if let Some(x) = v.first() { render(d, *x, depth + 1, out); } }
        k @ (3 | 5 | 6 | 8) => if let [a, x, ..] = v[..] { *out += &s(a); *out += match k { 3 => "=", 5 => ">=", 6 => "<=", _ => "~=" }; *out += &s(x); },
        4 => if let [a, x, ..] = v[..] { *out += &s(a); out.push('='); let mut star = false; for p in items(d, x) { if p.id != 0x80 && !star { out.push('*'); } *out += &s(p); star = p.id != 0x82; if star { out.push('*'); } } },
        7 => { *out += &s(t); *out += "=*"; }
        9 => { let g = |id| v.iter().find(|x| x.id == id).copied(); if let Some(a) = g(0x82) { *out += &s(a); } if g(0x84).is_some_and(|x| ival(d, x) != 0) { *out += ":dn"; } if let Some(r) = g(0x81) { out.push(':'); *out += &s(r); } *out += ":="; if let Some(x) = g(0x83) { *out += &s(x); } }
        _ => out.push('?'),
    }
    out.push(')');
}
fn filter<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv, f: &'static Field, depth: u8) -> R {
    if depth > 24 { cx.expert(Sev::Warn, "Undecoded", "Filter nested too deeply"); return Ok(()); }
    if t.id >> 6 != 2 { return Err(Short); }
    if cx.full() && depth == 0 { let mut s = String::new(); render(b.d, t, 0, &mut s); text!(cx, b, t.off, t.full(), "Filter: {}", escape(&s)); }
    let k = (t.id & 31) as u64;
    cx.open();
    cx.add(f, b, t.off, t.full(), Value::U(k));
    cx.open();
    match k {
        0 | 1 => { let (c, i) = if k == 0 { (&F_AND, &F_ANDI) } else { (&F_OR, &F_ORI) }; cx.asn_count(c, b, t); cx.open(); for x in items(b.d, t) { filter(cx, b, x, i, depth + 1)?; } cx.close(); }
        2 => { let x = tlv(&b.d[..t.stop], t.body)?; filter(cx, b, x, &F_NOT, depth + 1)?; }
        3 | 5 | 6 | 8 => { cx.add(match k { 3 => &F_EQ, 5 => &F_GE, 6 => &F_LE, _ => &F_APX }, b, t.off, t.full(), Value::None); cx.open(); ava(cx, b, t)?; cx.close(); }
        4 => {
            let n = cx.add(&F_SUB, b, t.off, t.full(), Value::None); cx.open();
            let x = tlv(&b.d[..t.stop], t.body)?; let s = cx.asn_str(&TYPE, b, x); append!(cx, n, " {s}");
            let y = tlv(&b.d[..t.stop], x.end)?; cx.asn_count(&F_SUBS, b, y); cx.open();
            for z in items(b.d, y) { let j = (z.id & 3) as usize; if j > 2 { continue; } cx.add(&F_SUBI, b, z.off, z.full(), Value::U(j as u64)); cx.open(); let s = value(&b.d[z.body..z.stop]); cx.add_str([&F_INI, &F_ANY, &F_FIN][j], b, z.body, z.len(), &s); cx.close(); }
            cx.close(); cx.close();
        }
        7 => { cx.asn_str(&F_PRES, b, t); }
        9 => { cx.add(&F_EXT, b, t.off, t.full(), Value::None); cx.open(); for x in items(b.d, t) { match x.id { 0x81 => { cx.asn_str(&F_RULE, b, x); } 0x82 => { cx.asn_str(&TYPE, b, x); } 0x83 => { let s = value(&b.d[x.body..x.stop]); cx.add_str(&F_VAL, b, x.body, x.len(), &s); } 0x84 => { cx.asn_bool(&F_DNA, b, x); } _ => {} } } cx.close(); }
        _ => return Err(Short),
    }
    cx.close(); cx.close();
    Ok(())
}
fn attr_list<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv, f: &'static Field, item: &'static Field) -> R { cx.asn_count(f, b, t); cx.open(); for x in items(b.d, t) { attr(cx, b, x, item)?; } cx.close(); Ok(()) }
fn attr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv, item: &'static Field) -> R {
    let n = cx.add(item, b, t.off, t.full(), Value::None);
    cx.open();
    let x = tlv(&b.d[..t.stop], t.body)?; let ty = cx.asn_str(&TYPE, b, x); append!(cx, n, " {ty}");
    let y = tlv(&b.d[..t.stop], x.end)?; cx.asn_count(&VALS, b, y);
    cx.open();
    let is = |l: &[&str]| l.iter().any(|x| ty.eq_ignore_ascii_case(x));
    for v in items(b.d, y) {
        let raw = &b.d[v.body..v.stop];
        if raw.len() == 16 && is(&["objectGUID"]) { cx.add_str(&GUID, b, v.body, 16, &guid(raw)); }
        else if is(&["objectSid"]) && sid(raw).is_some() { cx.add_str(&SID, b, v.body, v.len(), &sid(raw).unwrap()); }
        else if is(&["supportedControl", "supportedCapabilities", "supportedExtension"]) { let s: String = cx.asn_str(&OID, b, v).into(); label_oid(cx, &OID, &s); }
        else { let k = cx.asn_bytes(&VAL, b, v); if is_text(raw) || std::str::from_utf8(raw).is_ok_and(|s| !s.chars().any(|c| c.is_control())) { label!(cx, k, "AttributeValue: {}", escape(&String::from_utf8_lossy(raw))); } }
    }
    cx.close(); cx.close();
    Ok(())
}
/// Microsoft mixed-endian GUID text.
pub fn guid(b: &[u8]) -> String {
    format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}", u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]), b[8], b[9], hexstr(&b[10..16]))
}
/// Binary security identifier as "S-1-5-...".
pub fn sid(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 || b.len() != 8 + 4 * b[1] as usize { return None; }
    let mut s = format!("S-1-{}", b[2..8].iter().fold(0u64, |v, c| v << 8 | *c as u64));
    for c in b[8..].chunks(4) { s += &format!("-{}", u32::from_le_bytes(c.try_into().unwrap())); }
    Some(s)
}
fn controls<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R {
    cx.asn_count(&CTRLS, b, t);
    cx.open();
    for c in items(b.d, t) {
        cx.add(&CTRL, b, c.off, c.full(), Value::None);
        cx.open();
        let mut name = String::new();
        for x in items(b.d, c) {
            match x.id {
                4 if name.is_empty() => { name = cx.asn_str(&CTYPE, b, x).into(); label_oid(cx, &CTYPE, &name); }
                1 => { cx.asn_bool(&CRIT, b, x); }
                4 => {
                    let inner = tlv(&b.d[..x.stop], x.body).ok().filter(|t| t.id == 0x30);
                    let (Some(s), Some(k)) = (inner, oid_name(&name)) else { cx.asn_bytes(&CVAL, b, x); continue };
                    let v: Vec<Tlv> = items(b.d, s).collect();
                    let el = match k { "LDAP_PAGED_RESULT_OID_STRING" => &PAGED, "LDAP_SERVER_DIRSYNC_OID" => &DIRS, "LDAP_SERVER_RESP_SORT_OID" => &SRES, "syncRequestOID" => &SYRQ, "syncStateOID" => &SYST, "syncDoneOID" => &SYDN, "LDAP_SERVER_SORT_OID" => &SKL, _ => { cx.asn_bytes(&CVAL, b, x); continue } };
                    if k == "LDAP_SERVER_SORT_OID" { cx.asn_count(&SKL, b, s); } else { cx.add(el, b, s.off, s.full(), Value::None); }
                    cx.open();
                    for (i, y) in v.into_iter().enumerate() {
                        match (k, i, y.id) {
                            ("LDAP_PAGED_RESULT_OID_STRING", 0, _) => { cx.asn_int(&PSIZE, b, y); }
                            ("LDAP_SERVER_DIRSYNC_OID", 0, _) => { cx.asn_uint(&DFL, b, y); }
                            ("LDAP_SERVER_DIRSYNC_OID", 1, _) => { cx.asn_int(&DMAX, b, y); }
                            ("LDAP_SERVER_RESP_SORT_OID", 0, _) => { cx.asn_uint(&SRC, b, y); }
                            ("LDAP_SERVER_RESP_SORT_OID", 1, _) => { cx.asn_str(&SKA, b, y); }
                            ("syncRequestOID", _, 10) => { cx.asn_uint(&SYMODE, b, y); }
                            ("syncRequestOID", _, 1) => { cx.asn_bool(&SYREL, b, y); }
                            ("syncStateOID", _, 10) => { cx.asn_uint(&SYSTS, b, y); }
                            ("syncStateOID", 1, 4) => { cx.asn_bytes(&SYUUID, b, y); }
                            ("syncDoneOID", _, 1) => { cx.asn_bool(&SYDEL, b, y); }
                            ("LDAP_SERVER_SORT_OID", ..) => { cx.add(&SKI, b, y.off, y.full(), Value::None); cx.open(); for z in items(b.d, y) { match z.id { 4 => { cx.asn_str(&SKA, b, z); } 0x80 => { cx.asn_str(&SKO, b, z); } 0x81 => { cx.asn_bool(&SKR, b, z); } _ => {} } } cx.close(); }
                            (_, _, 4) => { cx.asn_bytes(&COOKIE, b, y); }
                            _ => {}
                        }
                    }
                    cx.close();
                }
                _ => {}
            }
        }
        cx.close();
    }
    cx.close();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn f(d: &[u8]) -> String { let mut s = String::new(); render(d, tlv(d, 0).unwrap(), 0, &mut s); s }
    #[test] fn filters() {
        assert_eq!(f(b"\x87\x02cn"), "(cn=*)");
        assert_eq!(f(b"\xa0\x0d\x87\x01a\xa2\x08\xa3\x06\x04\x01b\x04\x01c"), "(&(a=*)(!(b=c)))");
        assert_eq!(f(b"\xa4\x0f\x04\x02cn\x30\x09\x80\x01x\x81\x01y\x82\x01z"), "(cn=x*y*z)");
        assert_eq!(f(b"\xa4\x09\x04\x02cn\x30\x03\x81\x01y"), "(cn=*y*)");
    }
    #[test] fn sids() { assert_eq!(sid(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).unwrap(), "S-1-5-18"); assert!(sid(&[1, 9, 0, 0, 0, 0, 0, 5]).is_none()); }
}
