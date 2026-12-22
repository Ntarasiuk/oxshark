//! Kerberos 5 (RFC 4120, 6113, MS-KILE). Encrypted parts are shown as ciphertext.
use super::{appkit::*, ber::*, netbios};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};
use Asn::{Bits, Bool, Bytes, Int as AInt, Seq, SeqOf, Str, Time as ATime, Uint as AUint, Via};

const MSG: &[(u64, &str)] = &[(10, "krb-as-req"), (11, "krb-as-rep"), (12, "krb-tgs-req"), (13, "krb-tgs-rep"), (14, "krb-ap-req"), (15, "krb-ap-rep"), (16, "krb-tgt-req"), (17, "krb-tgt-rep"), (20, "krb-safe"), (21, "krb-priv"), (22, "krb-cred"), (30, "krb-error")];
const NT: &[(u64, &str)] = &[(0, "kRB5-NT-UNKNOWN"), (1, "kRB5-NT-PRINCIPAL"), (2, "kRB5-NT-SRV-INST"), (3, "kRB5-NT-SRV-HST"), (4, "kRB5-NT-SRV-XHST"), (5, "kRB5-NT-UID"), (6, "kRB5-NT-X500-PRINCIPAL"), (7, "kRB5-NT-SMTP-NAME"), (10, "kRB5-NT-ENTERPRISE-PRINCIPAL"), (11, "kRB5-NT-WELLKNOWN")];
const ETYPE_V: &[(u64, &str)] = &[(0, "eTYPE-NULL"), (1, "eTYPE-DES-CBC-CRC"), (2, "eTYPE-DES-CBC-MD4"), (3, "eTYPE-DES-CBC-MD5"), (5, "eTYPE-DES3-CBC-MD5"), (7, "eTYPE-OLD-DES3-CBC-SHA1"), (16, "eTYPE-DES3-CBC-SHA1"), (17, "eTYPE-AES128-CTS-HMAC-SHA1-96"), (18, "eTYPE-AES256-CTS-HMAC-SHA1-96"), (19, "eTYPE-AES128-CTS-HMAC-SHA256-128"), (20, "eTYPE-AES256-CTS-HMAC-SHA384-192"),
    (23, "eTYPE-ARCFOUR-HMAC-MD5"), (24, "eTYPE-ARCFOUR-HMAC-MD5-56"), (25, "eTYPE-CAMELLIA128-CTS-CMAC"), (26, "eTYPE-CAMELLIA256-CTS-CMAC")];
const CK: &[(u64, &str)] = &[(0, "cKSUMTYPE-NONE"), (1, "cKSUMTYPE-CRC32"), (2, "cKSUMTYPE-RSA-MD4"), (3, "cKSUMTYPE-RSA-MD4-DES"), (7, "cKSUMTYPE-RSA-MD5"), (8, "cKSUMTYPE-RSA-MD5-DES"), (12, "cKSUMTYPE-HMAC-SHA1-DES3-KD"), (15, "cKSUMTYPE-HMAC-SHA1-96-AES-128"), (16, "cKSUMTYPE-HMAC-SHA1-96-AES-256"), (19, "cKSUMTYPE-HMAC-SHA256-128-AES128"), (20, "cKSUMTYPE-HMAC-SHA384-192-AES256")];
const PA: &[(u64, &str)] = &[(1, "pA-TGS-REQ"), (2, "pA-ENC-TIMESTAMP"), (3, "pA-PW-SALT"), (11, "pA-ETYPE-INFO"), (14, "pA-PK-AS-REQ-19"), (15, "pA-PK-AS-REP-19"), (16, "pA-PK-AS-REQ"), (17, "pA-PK-AS-REP"), (19, "pA-ETYPE-INFO2"), (20, "pA-SVR-REFERRAL-INFO"), (128, "pA-PAC-REQUEST"), (129, "pA-FOR-USER"), (130, "pA-S4U-X509-USER"), (132, "pA-AS-CHECKSUM"), (133, "pA-FX-COOKIE"), (136, "pA-FX-FAST"), (137, "pA-FX-ERROR"),
    (138, "pA-ENCRYPTED-CHALLENGE"), (147, "pA-PKINIT-KX"), (149, "pA-REQ-ENC-PA-REP"), (150, "pA-AS-FRESHNESS"), (151, "pA-SPAKE"), (161, "pA-KERB-KEY-LIST-REQ"), (162, "pA-KERB-KEY-LIST-REP"), (165, "pA-SUPPORTED-ETYPES"), (166, "pA-EXTENDED-ERROR"), (167, "pA-PAC-OPTIONS")];
const ATY: &[(u64, &str)] = &[(2, "iPv4"), (5, "cHAOS"), (6, "xEROX"), (7, "iSO"), (12, "dECNET"), (16, "aPPLETALK"), (20, "nETBIOS"), (24, "iPv6")];
/// RFC 4120 section 7.5.9, spelled as the values and as MIT's constants (without the KRB5 prefix).
const ERR: &[(u64, &str)] = &[(0, "eRR-NONE"), (1, "eRR-NAME-EXP"), (2, "eRR-SERVICE-EXP"), (3, "eRR-BAD-PVNO"), (4, "eRR-C-OLD-MAST-KVNO"), (5, "eRR-S-OLD-MAST-KVNO"), (6, "eRR-C-PRINCIPAL-UNKNOWN"), (7, "eRR-S-PRINCIPAL-UNKNOWN"), (8, "eRR-PRINCIPAL-NOT-UNIQUE"), (9, "eRR-NULL-KEY"), (10, "eRR-CANNOT-POSTDATE"), (11, "eRR-NEVER-VALID"), (12, "eRR-POLICY"), (13, "eRR-BADOPTION"), (14, "eRR-ETYPE-NOSUPP"),
    (15, "eRR-SUMTYPE-NOSUPP"), (16, "eRR-PADATA-TYPE-NOSUPP"), (17, "eRR-TRTYPE-NOSUPP"), (18, "eRR-CLIENT-REVOKED"), (19, "eRR-SERVICE-REVOKED"), (20, "eRR-TGT-REVOKED"), (21, "eRR-CLIENT-NOTYET"), (22, "eRR-SERVICE-NOTYET"), (23, "eRR-KEY-EXP"), (24, "eRR-PREAUTH-FAILED"), (25, "eRR-PREAUTH-REQUIRED"), (26, "eRR-SERVER-NOMATCH"), (27, "eRR-MUST-USE-USER2USER"), (28, "eRR-PATH-NOT-ACCEPTED"), (29, "eRR-SVC-UNAVAILABLE"),
    (31, "eRR-BAD-INTEGRITY"), (32, "eRR-TKT-EXPIRED"), (33, "eRR-TKT-NYV"), (34, "eRR-REPEAT"), (35, "eRR-NOT-US"), (36, "eRR-BADMATCH"), (37, "eRR-SKEW"), (38, "eRR-BADADDR"), (39, "eRR-BADVERSION"), (40, "eRR-MSG-TYPE"), (41, "eRR-MODIFIED"), (42, "eRR-BADORDER"), (43, "eRR-ILL-CR-TKT"), (44, "eRR-BADKEYVER"), (45, "eRR-NOKEY"), (46, "eRR-MUT-FAIL"), (47, "eRR-BADDIRECTION"), (48, "eRR-METHOD"), (49, "eRR-BADSEQ"), (50, "eRR-INAPP-CKSUM"),
    (52, "eRR-RESPONSE-TOO-BIG"), (60, "eRR-GENERIC"), (61, "eRR-FIELD-TOOLONG"), (62, "eRR-CLIENT-NOT-TRUSTED"), (63, "eRR-KDC-NOT-TRUSTED"), (64, "eRR-INVALID-SIG"), (65, "eRR-KEY-TOO-WEAK"), (66, "eRR-CERTIFICATE-MISMATCH"), (67, "eRR-NO-TGT"), (68, "eRR-WRONG-REALM"), (69, "eRR-USER-TO-USER-REQUIRED"), (70, "eRR-CANT-VERIFY-CERTIFICATE"), (71, "eRR-INVALID-CERTIFICATE"), (72, "eRR-REVOKED-CERTIFICATE"), (73, "eRR-REVOCATION-STATUS-UNKNOWN"), (75, "eRR-CLIENT-NAME-MISMATCH"), (76, "eRR-KDC-NAME-MISMATCH")];
fn err_name(v: u64) -> String {
    let Some(s) = E_CODE.lookup(v) else { return format!("Unknown error code {v}") };
    format!("KRB5{}_ERR_{}", match v { 0..=29 | 62..=76 => "KDC", 31..=50 => "KRB_AP", _ => "KRB" }, s.trim_start_matches("eRR-").replace('-', "_"))
}
macro_rules! bitf { ($($n:ident = $p:literal $s:literal;)*) => { $(static $n: Field = boolean($p, $s).flag("True", "False");)* }; }
bitf! {
    K0 = "kerberos.KDCOptions.reserved" "reserved"; K1 = "kerberos.KDCOptions.forwardable" "forwardable"; K2 = "kerberos.KDCOptions.forwarded" "forwarded"; K3 = "kerberos.KDCOptions.proxiable" "proxiable"; K4 = "kerberos.KDCOptions.proxy" "proxy"; K5 = "kerberos.KDCOptions.allow.postdate" "allow-postdate"; K6 = "kerberos.KDCOptions.postdated" "postdated"; K7 = "kerberos.KDCOptions.unused7" "unused7";
    K8 = "kerberos.KDCOptions.renewable" "renewable"; K9 = "kerberos.KDCOptions.unused9" "unused9"; K10 = "kerberos.KDCOptions.unused10" "unused10"; K11 = "kerberos.KDCOptions.opt.hardware.auth" "opt-hardware-auth"; K12 = "kerberos.KDCOptions.unused12" "unused12"; K13 = "kerberos.KDCOptions.unused13" "unused13"; K14 = "kerberos.KDCOptions.constrained.delegation" "constrained-delegation"; K15 = "kerberos.KDCOptions.canonicalize" "canonicalize";
    K16 = "kerberos.KDCOptions.request.anonymous" "request-anonymous"; K17 = "kerberos.KDCOptions.unused17" "unused17"; K18 = "kerberos.KDCOptions.unused18" "unused18"; K19 = "kerberos.KDCOptions.unused19" "unused19"; K20 = "kerberos.KDCOptions.unused20" "unused20"; K21 = "kerberos.KDCOptions.unused21" "unused21"; K22 = "kerberos.KDCOptions.unused22" "unused22"; K23 = "kerberos.KDCOptions.unused23" "unused23";
    K24 = "kerberos.KDCOptions.unused24" "unused24"; K25 = "kerberos.KDCOptions.unused25" "unused25"; K26 = "kerberos.KDCOptions.disable.transited.check" "disable-transited-check"; K27 = "kerberos.KDCOptions.renewable.ok" "renewable-ok"; K28 = "kerberos.KDCOptions.enc.tkt.in.skey" "enc-tkt-in-skey"; K29 = "kerberos.KDCOptions.unused29" "unused29"; K30 = "kerberos.KDCOptions.renew" "renew"; K31 = "kerberos.KDCOptions.validate" "validate";
    A0 = "kerberos.APOptions.reserved" "reserved"; A1 = "kerberos.APOptions.use.session.key" "use-session-key"; A2 = "kerberos.APOptions.mutual.required" "mutual-required";
    O0 = "kerberos.PAC.OPTIONS.FLAGS.claims" "claims"; O1 = "kerberos.PAC.OPTIONS.FLAGS.branch.aware" "branch-aware"; O2 = "kerberos.PAC.OPTIONS.FLAGS.forward.to.full.dc" "forward-to-full-dc"; O3 = "kerberos.PAC.OPTIONS.FLAGS.resource.based.constrained.delegation" "resource-based-constrained-delegation";
    S0 = "kerberos.supported_entypes.des-cbc-crc" "des-cbc-crc"; S1 = "kerberos.supported_entypes.des-cbc-md5" "des-cbc-md5"; S2 = "kerberos.supported_entypes.rc4-hmac" "rc4-hmac"; S3 = "kerberos.supported_entypes.aes128-cts-hmac-sha1-96" "aes128-cts-hmac-sha1-96"; S4 = "kerberos.supported_entypes.aes256-cts-hmac-sha1-96" "aes256-cts-hmac-sha1-96"; S5 = "kerberos.supported_entypes.aes256-cts-hmac-sha1-96-sk" "aes256-cts-hmac-sha1-96-sk";
    S16 = "kerberos.supported_entypes.fast-supported" "fast-supported"; S17 = "kerberos.supported_entypes.compound-identity-supported" "compound-identity-supported"; S18 = "kerberos.supported_entypes.claims-supported" "claims-supported"; S19 = "kerberos.supported_entypes.resource-sid-compression-disabled" "resource-sid-compression-disabled";
}
static BITF: &[&Field] = &[&K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31, &A0, &A1, &A2, &O0, &O1, &O2, &O3, &S0, &S1, &S2, &S3, &S4, &S5, &S16, &S17, &S18, &S19];
fields! {
    KRB = proto("kerberos", "Kerberos", "KRB5");
    RM_R = boolean("kerberos.rm.reserved", "Reserved");
    RM_L = uint("kerberos.rm.length", "Record Length").units("bytes");
    RESP_IN = framenum("kerberos.response_in", "Response in");
    RESP_TO = framenum("kerberos.response_to", "Response to");
    TIME = duration("kerberos.time", "Time from request");
    AS_REQ = none("kerberos.as_req_element", "as-req");
    AS_REP = none("kerberos.as_rep_element", "as-rep");
    TGS_REQ = none("kerberos.tgs_req_element", "tgs-req");
    TGS_REP = none("kerberos.tgs_rep_element", "tgs-rep");
    AP_REQ = none("kerberos.ap_req_element", "ap-req");
    AP_REP = none("kerberos.ap_rep_element", "ap-rep");
    SAFE = none("kerberos.krb_safe_element", "krb-safe");
    PRIV = none("kerberos.krb_priv_element", "krb-priv");
    CRED = none("kerberos.krb_cred_element", "krb-cred");
    ERROR = none("kerberos.krb_error_element", "krb-error");
    PVNO = int("kerberos.pvno", "pvno");
    MTYPE = int("kerberos.msg_type", "msg-type").vals(MSG);
    PAQ = uint("kerberos.rEQ_SEQUENCE_OF_PA_DATA", "padata");
    PAP = uint("kerberos.rEP_SEQUENCE_OF_PA_DATA", "padata");
    PADATA = none("kerberos.PA_DATA_element", "PA-DATA");
    PATYPE = int("kerberos.padata_type", "padata-type").vals(PA);
    PAVAL = bytes("kerberos.padata_value", "padata-value");
    PACREQ = boolean("kerberos.include_pac", "include-pac").flag("True", "False");
    PWSALT = bytes("kerberos.pw_salt", "pw-salt");
    BODY = none("kerberos.req_body_element", "req-body");
    KOPT = bytes("kerberos.kdc_options", "kdc-options");
    CNAME = none("kerberos.cname_element", "cname");
    CNS = uint("kerberos.cname_string", "cname-string");
    CNI = string("kerberos.CNameString", "CNameString");
    SNAME = none("kerberos.sname_element", "sname");
    SNS = uint("kerberos.sname_string", "sname-string");
    SNI = string("kerberos.SNameString", "SNameString");
    PNAME = none("kerberos.name_element", "name");
    PNS = uint("kerberos.name_string", "name-string");
    PNI = string("kerberos.KerberosString", "KerberosString");
    NTYPE = int("kerberos.name_type", "name-type").vals(NT);
    REALM = string("kerberos.realm", "realm");
    CREALM = string("kerberos.crealm", "crealm");
    FROM = time("kerberos.from", "from");
    TILL = time("kerberos.till", "till");
    RTIME = time("kerberos.rtime", "rtime");
    NONCE = uint("kerberos.nonce", "nonce");
    ETS = uint("kerberos.kdc-req-body.etype", "etype");
    ET = int("kerberos.ENCTYPE", "ENCTYPE").vals(ETYPE_V);
    ADDRS = uint("kerberos.addresses", "addresses");
    HADDR = none("kerberos.HostAddress_element", "HostAddress");
    SADDR = none("kerberos.s_address_element", "s-address");
    RADDR = none("kerberos.r_address_element", "r-address");
    ATYPE = int("kerberos.addr_type", "addr-type").vals(ATY);
    AIP = ipv4("kerberos.addr_ip", "IP Address");
    AIP6 = ipv6("kerberos.addr_ipv6", "IPv6 Address");
    ANB = string("kerberos.addr_nb", "NetBIOS Address");
    ADATA = bytes("kerberos.address", "address");
    AUTHZ = none("kerberos.enc_authorization_data_element", "enc-authorization-data");
    C_AUTHZ = bytes("kerberos.encryptedAuthorizationData_cipher", "cipher");
    ADDT = uint("kerberos.additional_tickets", "additional-tickets");
    TICKS = uint("kerberos.tickets", "tickets");
    TICKE = none("kerberos.Ticket_element", "Ticket");
    TICKET = none("kerberos.ticket_element", "ticket");
    TVNO = int("kerberos.tkt_vno", "tkt-vno");
    TENC = none("kerberos.ticket_enc_part_element", "enc-part");
    C_TKT = bytes("kerberos.encryptedTicketData_cipher", "cipher");
    KDCE = none("kerberos.kDC_REP_enc_part_element", "enc-part");
    C_KDC = bytes("kerberos.encryptedKDCREPData_cipher", "cipher");
    ETYPE = int("kerberos.etype", "etype").vals(ETYPE_V);
    KVNO = uint("kerberos.kvno", "kvno");
    APO = bytes("kerberos.ap_options", "ap-options");
    AUTHE = none("kerberos.authenticator_enc_part_element", "authenticator");
    C_AUTH = bytes("kerberos.encryptedAuthenticator_cipher", "cipher");
    APRE = none("kerberos.aP_REP_enc_part_element", "enc-part");
    C_APR = bytes("kerberos.encryptedAPREPData_cipher", "cipher");
    PRVE = none("kerberos.kRB_PRIV_enc_part_element", "enc-part");
    C_PRV = bytes("kerberos.encryptedKrbPrivData_cipher", "cipher");
    CRDE = none("kerberos.kRB_CRED_enc_part_element", "enc-part");
    C_CRD = bytes("kerberos.encryptedKrbCredData_cipher", "cipher");
    C_TS = bytes("kerberos.pA_ENC_TIMESTAMP_cipher", "cipher");
    C_CH = bytes("kerberos.encryptedChallenge_cipher", "cipher");
    SBODY = none("kerberos.safe_body_element", "safe-body");
    UDATA = bytes("kerberos.kRB_SAFE_BODY_user_data", "user-data");
    STAMP = time("kerberos.timestamp", "timestamp");
    USEC = uint("kerberos.usec", "usec");
    SEQN = uint("kerberos.seq_number", "seq-number");
    CKS = none("kerberos.cksum_element", "cksum");
    CKT = int("kerberos.cksumtype", "cksumtype").vals(CK);
    CKV = bytes("kerberos.checksum", "checksum");
    CTIME = time("kerberos.ctime", "ctime");
    CUSEC = uint("kerberos.cusec", "cusec");
    STIME = time("kerberos.stime", "stime");
    SUSEC = uint("kerberos.susec", "susec");
    E_CODE = int("kerberos.error_code", "error-code").vals(ERR);
    E_TEXT = string("kerberos.e_text", "e-text");
    E_DATA = bytes("kerberos.e_data", "e-data");
    EI1 = none("kerberos.ETYPE_INFO_ENTRY_element", "ETYPE-INFO-ENTRY");
    EI1S = bytes("kerberos.info_salt", "salt");
    EI2 = none("kerberos.ETYPE_INFO2_ENTRY_element", "ETYPE-INFO2-ENTRY");
    EI2S = string("kerberos.info2_salt", "salt");
    S2K = bytes("kerberos.s2kparams", "s2kparams");
    FQ = none("kerberos.armored_data_request_element", "armored-data");
    FP = none("kerberos.armored_data_reply_element", "armored-data");
    ARM = none("kerberos.armor_element", "armor");
    ARMT = int("kerberos.armor_type", "armor-type").vals(&[(0, "fX-FAST-reserved"), (1, "fX-FAST-ARMOR-AP-REQUEST")]);
    ARMV = bytes("kerberos.armor_value", "armor-value");
    RCK = none("kerberos.req_checksum_element", "req-checksum");
    FRQ = none("kerberos.enc_fast_req_element", "enc-fast-req");
    C_FRQ = bytes("kerberos.encryptedKrbFastReq_cipher", "cipher");
    FRP = none("kerberos.enc_fast_rep_element", "enc-fast-rep");
    C_FRP = bytes("kerberos.encryptedKrbFastResponse_cipher", "cipher");
    PACO = bytes("kerberos.flags", "flags");
    SUPE = hex("kerberos.supported_entypes", "SupportedEnctypes", 8);
    FUCK = none("kerberos.checksum_element", "checksum");
    FUA = string("kerberos.auth", "auth");
    NTST = hex("kerberos.smb.nt_status", "NT Status", 8);
    NTR = hex("kerberos.ext_error.reserved", "Reserved", 8);
    NTF = hex("kerberos.ext_error.flags", "Flags", 8);
}
/// The flag fields, registered separately to keep both lists readable.
pub static FLAG_MODULE: Module = Module { fields: BITF, dissectors: &[] };
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&KRB, kerberos).on(&[On(Udp, 88), On(Tcp, 88)]).decoder(|| Box::new(Dec::default())),
] };

/// Explicit context tag `[n]`.
macro_rules! x { ($n:literal, $a:expr) => { M(0xa0 | $n, true, $a) }; }
macro_rules! enc { ($el:ident, $c:ident) => { Seq(&$el, &[x!(0, AInt(&ETYPE)), x!(1, AUint(&KVNO)), x!(2, Bytes(&$c))]) }; }
macro_rules! names { ($el:ident, $s:ident, $i:ident) => { Seq(&$el, &[x!(0, AInt(&NTYPE)), x!(1, SeqOf(&$s, &Str(&$i)))]) }; }
macro_rules! cksum { ($el:ident) => { Seq(&$el, &[x!(0, AInt(&CKT)), x!(1, Bytes(&CKV))]) }; }
const TKT_M: &[M] = &[x!(0, AInt(&TVNO)), x!(1, Str(&REALM)), x!(2, names!(SNAME, SNS, SNI)), x!(3, enc!(TENC, C_TKT))];
const BODY_A: Asn = Seq(&BODY, &[x!(0, Bits(&KOPT, &[&K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31])),
    x!(1, names!(CNAME, CNS, CNI)), x!(2, Str(&REALM)), x!(3, names!(SNAME, SNS, SNI)), x!(4, ATime(&FROM)), x!(5, ATime(&TILL)), x!(6, ATime(&RTIME)), x!(7, AUint(&NONCE)), x!(8, SeqOf(&ETS, &AInt(&ET))), x!(9, SeqOf(&ADDRS, &Via(host))), x!(10, enc!(AUTHZ, C_AUTHZ)), x!(11, SeqOf(&ADDT, &Via(add_ticket)))]);
const REQ: &[M] = &[x!(1, AInt(&PVNO)), x!(2, AInt(&MTYPE)), x!(3, SeqOf(&PAQ, &Via(padata))), x!(4, BODY_A)];
const REP: &[M] = &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, SeqOf(&PAP, &Via(padata))), x!(3, Str(&CREALM)), x!(4, names!(CNAME, CNS, CNI)), x!(5, Via(ticket)), x!(6, enc!(KDCE, C_KDC))];
static T_AS_REQ: Asn = Seq(&AS_REQ, REQ);
static T_AS_REP: Asn = Seq(&AS_REP, REP);
static T_TGS_REQ: Asn = Seq(&TGS_REQ, REQ);
static T_TGS_REP: Asn = Seq(&TGS_REP, REP);
static T_AP_REQ: Asn = Seq(&AP_REQ, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, Bits(&APO, &[&A0, &A1, &A2])), x!(3, Via(ticket)), x!(4, enc!(AUTHE, C_AUTH))]);
static T_AP_REP: Asn = Seq(&AP_REP, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, enc!(APRE, C_APR))]);
static T_SAFE: Asn = Seq(&SAFE, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, Seq(&SBODY, &[x!(0, Bytes(&UDATA)), x!(1, ATime(&STAMP)), x!(2, AUint(&USEC)), x!(3, AUint(&SEQN)), x!(4, Via(s_addr)), x!(5, Via(r_addr))])), x!(3, cksum!(CKS))]);
static T_PRIV: Asn = Seq(&PRIV, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(3, enc!(PRVE, C_PRV))]);
static T_CRED: Asn = Seq(&CRED, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, SeqOf(&TICKS, &Via(add_ticket))), x!(3, enc!(CRDE, C_CRD))]);
static T_ERR: Asn = Seq(&ERROR, &[x!(0, AInt(&PVNO)), x!(1, AInt(&MTYPE)), x!(2, ATime(&CTIME)), x!(3, AUint(&CUSEC)), x!(4, ATime(&STIME)), x!(5, AUint(&SUSEC)), x!(6, AInt(&E_CODE)), x!(7, Str(&CREALM)), x!(8, names!(CNAME, CNS, CNI)), x!(9, Str(&REALM)), x!(10, names!(SNAME, SNS, SNI)), x!(11, Str(&E_TEXT)), x!(12, Via(edata))]);
static T_TKT: Asn = Seq(&TICKET, TKT_M);
static T_TKT_E: Asn = Seq(&TICKE, TKT_M);
static T_TS: Asn = Via(|cx, b, t| members(cx, b, t, ENC_TS));
const ENC_TS: &[M] = &[x!(0, AInt(&ETYPE)), x!(1, AUint(&KVNO)), x!(2, Bytes(&C_TS))];
const ENC_CH: &[M] = &[x!(0, AInt(&ETYPE)), x!(1, AUint(&KVNO)), x!(2, Bytes(&C_CH))];
static T_EI1: Asn = Seq(&EI1, &[x!(0, AInt(&ETYPE)), x!(1, Bytes(&EI1S))]);
static T_EI2: Asn = Seq(&EI2, &[x!(0, AInt(&ETYPE)), x!(1, Str(&EI2S)), x!(2, Bytes(&S2K))]);
static T_FQ: Asn = Seq(&FQ, &[x!(0, Seq(&ARM, &[x!(0, AInt(&ARMT)), x!(1, Via(armor))])), x!(1, cksum!(RCK)), x!(2, enc!(FRQ, C_FRQ))]);
static T_FP: Asn = Seq(&FP, &[x!(0, enc!(FRP, C_FRP))]);
const FOR_USER: &[M] = &[x!(0, names!(PNAME, PNS, PNI)), x!(1, Str(&REALM)), x!(2, cksum!(FUCK)), x!(3, Str(&FUA))];

/// SEQUENCE members without a node for the sequence itself.
fn members<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv, ms: &'static [M]) -> R {
    for y in items(b.d, t) { if let Some(m) = ms.iter().find(|m| m.0 == y.id) { let z = tlv(&b.d[..y.stop], y.body)?; cx.asn(&m.2, b, z)?; } }
    Ok(())
}
/// Skips an APPLICATION wrapper.
fn unwrap(b: Buf, t: Tlv) -> R<Tlv> { if t.id >> 6 == 1 { tlv(&b.d[..t.stop], t.body) } else { Ok(t) } }
fn ticket<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { let t = unwrap(b, t)?; cx.asn(&T_TKT, b, t) }
fn add_ticket<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { let t = unwrap(b, t)?; cx.asn(&T_TKT_E, b, t) }
fn armor<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { cx.asn_bytes(&ARMV, b, t); if b.d.get(t.body) == Some(&0x6e) { cx.open(); let a = tlv(&b.d[..t.stop], t.body)?; let a = unwrap(b, a)?; cx.asn(&T_AP_REQ, b, a)?; cx.close(); } Ok(()) }
fn host<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { address(cx, b, t, &HADDR) }
fn s_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { address(cx, b, t, &SADDR) }
fn r_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R { address(cx, b, t, &RADDR) }
fn address<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv, f: &'static Field) -> R {
    let n = cx.add(f, b, t.off, t.full(), Value::None);
    cx.open();
    let a = tlv(&b.d[..t.stop], t.body)?; let ai = tlv(&b.d[..a.stop], a.body)?; let ty = cx.asn_int(&ATYPE, b, ai);
    let d = tlv(&b.d[..t.stop], a.end)?; let d = tlv(&b.d[..d.stop], d.body)?;
    match (ty, d.len()) {
        (2, 4) => { let v = cx.ip4(&AIP, b, d.body)?; append!(cx, n, " {}", std::net::Ipv4Addr::from(v)); }
        (24, 16) => { let v = cx.ip6(&AIP6, b, d.body)?; append!(cx, n, " {}", std::net::Ipv6Addr::from(v)); }
        (20, 16) => {
            let raw = &b.d[d.body..d.stop]; let sfx = raw[15];
            let s = cx.utf8(&raw[..15]).trim_end_matches([' ', '\0']);
            let k = cx.add(&ANB, b, d.body, 16, Value::S(s)); label!(cx, k, "NetBIOS Name: {s}<{sfx:02x}> ({})", netbios::suffix(sfx));
            append!(cx, n, " {s}<{sfx:02x}>");
        }
        _ => { cx.asn_bytes(&ADATA, b, d); }
    }
    cx.close();
    Ok(())
}
fn edata<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R {
    cx.asn_bytes(&E_DATA, b, t);
    // METHOD-DATA: a sequence of PA-DATA.
    let Ok(s) = want(&b.d[..t.stop], t.body, 0x30) else { return Ok(()) };
    cx.open();
    if items(b.d, s).next().is_some_and(|x| x.id == 0x30) { for x in items(b.d, s) { padata(cx, b, x)?; } } else if items(b.d, s).next().is_some_and(|x| x.id == 0xa1) { padata(cx, b, s)?; }
    cx.close();
    Ok(())
}
fn padata<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: Tlv) -> R {
    let n = cx.add(&PADATA, b, t.off, t.full(), Value::None);
    cx.open();
    let a = tlv(&b.d[..t.stop], t.body)?; let ai = tlv(&b.d[..a.stop], a.body)?; let ty = cx.asn_int(&PATYPE, b, ai);
    append!(cx, n, " {}", PATYPE.lookup(ty as u64).unwrap_or("Unknown"));
    cx.open();
    let v = tlv(&b.d[..t.stop], a.end)?; let v = tlv(&b.d[..v.stop], v.body)?;
    cx.asn_bytes(&PAVAL, b, v);
    cx.open();
    let b = b.sub(0, v.stop);
    if v.len() > 0 {
        let inner = tlv(b.d, v.body);
        match ty {
            1 => { let i = unwrap(b, inner?)?; cx.asn(&T_AP_REQ, b, i)?; }
            2 => cx.asn(&T_TS, b, inner?)?,
            138 => members(cx, b, inner?, ENC_CH)?,
            3 => if v.len() == 12 && ival(b.d, Tlv { stop: v.body + 4, ..v }) as u32 != 0 && b.u8(v.body + 3)? == 0xc0 { cx.le(&NTST, b, v.body, 4)?; cx.le(&NTR, b, v.body + 4, 4)?; cx.le(&NTF, b, v.body + 8, 4)?; } else { cx.asn_bytes(&PWSALT, b, v); },
            11 => for e in items(b.d, inner?) { cx.asn(&T_EI1, b, e)?; },
            19 => for e in items(b.d, inner?) { cx.asn(&T_EI2, b, e)?; },
            128 => { const P: &[M] = &[x!(0, Bool(&PACREQ))]; members(cx, b, inner?, P)?; }
            129 => members(cx, b, inner?, FOR_USER)?,
            136 => { let i = inner?; if i.id == 0xa0 { let s = tlv(b.d, i.body)?; let k = tlv(b.d, s.body)?; let reply = tlv(b.d, k.body).is_ok_and(|e| tlv(b.d, e.body).is_ok_and(|e| tlv(b.d, e.body).is_ok_and(|z| z.id == 2 && ival(b.d, z) > 3))) && k.end == s.stop; cx.asn(if reply { &T_FP } else { &T_FQ }, b, s)?; } }
            149 => { let i = inner?; members(cx, b, i, &[])?; const C: Asn = Seq(&FUCK, &[x!(0, AInt(&CKT)), x!(1, Bytes(&CKV))]); static CC: Asn = C; if i.id == 0x30 { cx.asn(&CC, b, i)?; } }
            165 => if v.len() == 4 {
                cx.le(&SUPE, b, v.body, 4)?; cx.open();
                cx.flags_le(b, v.body, 4, &[(&S0, 1), (&S1, 2), (&S2, 4), (&S3, 8), (&S4, 16), (&S5, 32), (&S16, 1 << 16), (&S17, 1 << 17), (&S18, 1 << 18), (&S19, 1 << 19)])?;
                cx.close();
            },
            167 => { const P: &[M] = &[x!(0, Bits(&PACO, &[&O0, &O1, &O2, &O3]))]; members(cx, b, inner?, P)?; }
            _ => {}
        }
    }
    cx.close(); cx.close(); cx.close();
    Ok(())
}

#[derive(Default)]
struct Dec { m: Matcher }
fn msg(d: &[u8]) -> Option<(u8, Tlv)> { let t = tlv(d, 0).ok()?; (t.id & 0xe0 == 0x60).then_some((t.id & 31, t)) }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let (n, o) = if cx.datagram { (d.len(), 0) } else {
            if d.len() < 4 { return Frame::Need(4); }
            let n = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize & 0x7fff_ffff;
            if n > 1 << 24 { return Frame::Reject; }
            if d.len() < n + 4 { return Frame::Need(n + 4); }
            (n + 4, 4)
        };
        match msg(&d[o..n]) {
            Some((10 | 12, _)) => { if self.m.request(0, cx).is_some() { self.m.map.insert(0, Req { pkt: cx.pkt, ts: cx.ts, resp: None }); } }
            Some((11 | 13 | 30, _)) => { self.m.response(0, cx, &RESP_TO, Some(&TIME)); }
            _ => {}
        }
        Frame::Pdu(n)
    }
}
fn kerberos<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&KRB, b, b.len());
    let mut o = 0;
    if cx.pdu.is_some() && cx.stream.is_some_and(|s| s.kind == Kind::Tcp) {
        text!(cx, b, 0, 4, "Record Mark: {} bytes", b.be32(0)? & 0x7fff_ffff);
        cx.open(); cx.bits(&RM_R, b, 0, 4, 0x8000_0000)?; cx.bits(&RM_L, b, 0, 4, 0x7fff_ffff)?; cx.close();
        o = 4;
    }
    cx.info.clear();
    let b = b.at(o);
    let t = tlv(b.d, 0)?;
    if t.id & 0xe0 != 0x60 { return Err(Short); }
    let k = t.id & 31;
    let (ty, name) = match k {
        10 => (&T_AS_REQ, "AS-REQ"), 11 => (&T_AS_REP, "AS-REP"), 12 => (&T_TGS_REQ, "TGS-REQ"), 13 => (&T_TGS_REP, "TGS-REP"), 14 => (&T_AP_REQ, "AP-REQ"), 15 => (&T_AP_REP, "AP-REP"),
        20 => (&T_SAFE, "KRB-SAFE"), 21 => (&T_PRIV, "KRB-PRIV"), 22 => (&T_CRED, "KRB-CRED"), 30 => (&T_ERR, "KRB Error"), _ => return Err(Short),
    };
    info!(cx, "{name}");
    let s = unwrap(b, t)?;
    if k == 30 { if let Some(c) = items(b.d, s).find(|x| x.id == 0xa6) { let c = tlv(b.d, c.body)?; let c = ival(b.d, c) as u64; info_add!(cx, ": {}", err_name(c)); if c != 0 { cx.expert(Sev::Chat, "Response", &err_name(c)); } } }
    cx.asn(ty, b, s)?;
    if matches!(k, 10 | 12) { cx.link_response(0, &RESP_TO, &RESP_IN); }
    cx.add_meta();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn errors() { assert_eq!(err_name(14), "KRB5KDC_ERR_ETYPE_NOSUPP"); assert_eq!(err_name(41), "KRB5KRB_AP_ERR_MODIFIED"); assert_eq!(err_name(52), "KRB5KRB_ERR_RESPONSE_TOO_BIG"); }
}
