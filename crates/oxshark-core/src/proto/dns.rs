//! DNS (RFC 1035 and friends) over UDP/TCP, plus mDNS and LLMNR which share the message format.
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

const ALGS: &[(u64, &str)] = &[(0, "Delete DS"), (1, "RSA/MD5"), (2, "Diffie-Hellman"), (3, "DSA/SHA1"), (5, "RSA/SHA1"), (6, "DSA-NSEC3-SHA1"), (7, "RSASHA1-NSEC3-SHA1"), (8, "RSA/SHA-256"),
    (10, "RSA/SHA-512"), (12, "GOST R 34.10-2001"), (13, "ECDSA Curve P-256 with SHA-256"), (14, "ECDSA Curve P-384 with SHA-384"), (15, "Ed25519"), (16, "Ed448"), (252, "Reserved for Indirect Keys"), (253, "Private algorithm, domain name"), (254, "Private algorithm, OID")];
const DIGESTS: &[(u64, &str)] = &[(0, "Reserved"), (1, "SHA-1"), (2, "SHA-256"), (3, "GOST R 34.11-94"), (4, "SHA-384")];
const RCODES: &[(u64, &str)] = &[(0, "No error"), (1, "Format error"), (2, "Server failure"), (3, "No such name"), (4, "Not implemented"), (5, "Refused"), (6, "Name exists"), (7, "RRset exists"),
    (8, "RRset does not exist"), (9, "Not authoritative"), (10, "Name out of zone"), (11, "DSO-Type not implemented")];
const TSIG_ERR: &[(u64, &str)] = &[(0, "No error"), (1, "Format error"), (2, "Server failure"), (3, "No such name"), (4, "Not implemented"), (5, "Refused"), (16, "Bad signature"), (17, "Bad key"), (18, "Bad time"), (19, "Bad mode"), (20, "Bad name"), (21, "Bad algorithm"), (22, "Bad truncation")];
const OPCODES: &[(u64, &str)] = &[(0, "Standard query"), (1, "Inverse query"), (2, "Server status request"), (4, "Zone change notification"), (5, "Dynamic update"), (6, "DNS Stateful operations (DSO)")];
const AF: &[(u64, &str)] = &[(1, "IPv4"), (2, "IPv6")];
const SVC_KEYS: &[(u64, &str)] = &[(0, "mandatory"), (1, "alpn"), (2, "no-default-alpn"), (3, "port"), (4, "ipv4hint"), (5, "ech"), (6, "ipv6hint"), (7, "dohpath"), (8, "ohttp"), (9, "tls-supported-groups"), (10, "docpath"), (32769, "odohconfig")];
const DSO_TYPES: &[(u64, &str)] = &[(1, "Keep Alive"), (2, "Retry Delay"), (3, "Encryption Padding"), (0x40, "Subscribe"), (0x41, "Push"), (0x42, "Unsubscribe"), (0x43, "Reconfirm")];
const EDE: &[(u64, &str)] = &[(0, "Other Error"), (1, "Unsupported DNSKEY Algorithm"), (2, "Unsupported DS Digest Type"), (3, "Stale Answer"), (4, "Forged Answer"), (5, "DNSSEC Indeterminate"), (6, "DNSSEC Bogus"), (7, "Signature Expired"), (8, "Signature Not Yet Valid"),
    (9, "DNSKEY Missing"), (10, "RRSIGs Missing"), (11, "No Zone Key Bit Set"), (12, "NSEC Missing"), (13, "Cached Error"), (14, "Not Ready"), (15, "Blocked"), (16, "Censored"), (17, "Filtered"), (18, "Prohibited"), (19, "Stale NXDomain Answer"), (20, "Not Authoritative"),
    (21, "Not Supported"), (22, "No Reachable Authority"), (23, "Network Error"), (24, "Invalid Data"), (25, "Signature Expired before Valid"), (26, "Too Early"), (27, "Unsupported NSEC3 Iterations Value"), (28, "Unable to conform to policy"), (29, "Synthesized")];

pub fn rr_type(v: u64) -> Option<&'static str> {
    Some(match v {
        1 => "A", 2 => "NS", 3 => "MD", 4 => "MF", 5 => "CNAME", 6 => "SOA", 7 => "MB", 8 => "MG", 9 => "MR", 10 => "NULL", 11 => "WKS", 12 => "PTR", 13 => "HINFO", 14 => "MINFO", 15 => "MX", 16 => "TXT", 17 => "RP", 18 => "AFSDB", 19 => "X25", 20 => "ISDN",
        21 => "RT", 22 => "NSAP", 23 => "NSAP-PTR", 24 => "SIG", 25 => "KEY", 26 => "PX", 27 => "GPOS", 28 => "AAAA", 29 => "LOC", 30 => "NXT", 31 => "EID", 32 => "NIMLOC", 33 => "SRV", 34 => "ATMA", 35 => "NAPTR", 36 => "KX", 37 => "CERT", 38 => "A6", 39 => "DNAME", 40 => "SINK",
        41 => "OPT", 42 => "APL", 43 => "DS", 44 => "SSHFP", 45 => "IPSECKEY", 46 => "RRSIG", 47 => "NSEC", 48 => "DNSKEY", 49 => "DHCID", 50 => "NSEC3", 51 => "NSEC3PARAM", 52 => "TLSA", 53 => "SMIMEA", 55 => "HIP", 56 => "NINFO", 57 => "RKEY", 58 => "TALINK", 59 => "CDS", 60 => "CDNSKEY",
        61 => "OPENPGPKEY", 62 => "CSYNC", 63 => "ZONEMD", 64 => "SVCB", 65 => "HTTPS", 66 => "DSYNC", 67 => "HHIT", 68 => "BRID", 99 => "SPF", 100 => "UINFO", 101 => "UID", 102 => "GID", 103 => "UNSPEC", 104 => "NID", 105 => "L32", 106 => "L64", 107 => "LP", 108 => "EUI48", 109 => "EUI64",
        128 => "NXNAME", 249 => "TKEY", 250 => "TSIG", 251 => "IXFR", 252 => "AXFR", 253 => "MAILB", 254 => "MAILA", 255 => "ANY", 256 => "URI", 257 => "CAA", 258 => "AVC", 259 => "DOA", 260 => "AMTRELAY", 261 => "RESINFO", 262 => "WALLET", 32768 => "TA", 32769 => "DLV", 65281 => "WINS", 65282 => "WINS-R", 65422 => "XPF", _ => return None,
    })
}
fn class(v: u64) -> Option<&'static str> { Some(match v & 0x7fff { 1 => "IN", 2 => "CS", 3 => "CH", 4 => "HS", 254 => "NONE", 255 => "ANY", _ => return None }) }
fn class_q(v: u64) -> Option<&'static str> { if v > 0x7fff { None } else { class(v) } }
fn opt_name(v: u64) -> Option<&'static str> {
    Some(match v { 1 => "LLQ - Long-lived query", 2 => "UL - Update lease", 3 => "NSID - Name Server Identifier", 4 => "Owner (reserved)", 5 => "DAU - DNSSEC Algorithm Understood (RFC6975)", 6 => "DHU - DS Hash Understood (RFC6975)", 7 => "N3U - NSEC3 Hash Understood (RFC6975)", 8 => "CSUBNET - Client subnet", 9 => "EDNS EXPIRE (RFC7314)",
        10 => "COOKIE", 11 => "EDNS TCP Keepalive", 12 => "PADDING", 13 => "CHAIN", 15 => "Extended DNS Error", 16 => "EDNS Client Tag", 17 => "EDNS Server Tag", 18 => "Report-Channel", 19 => "ZONEVERSION", _ => return None })
}

fields! {
    DNS = proto("dns", "Domain Name System", "DNS");
    MDNS = proto("mdns", "Multicast Domain Name System", "MDNS");
    LLMNR = proto("llmnr", "Link-local Multicast Name Resolution", "LLMNR");
    LENGTH = uint("dns.length", "Length");
    ID = hex("dns.id", "Transaction ID", 4);
    FLAGS = hex("dns.flags", "Flags", 4);
    F_RESP = boolean("dns.flags.response", "Response").flag("Message is a response", "Message is a query");
    F_OP = uint("dns.flags.opcode", "Opcode").vals(OPCODES);
    F_AA = boolean("dns.flags.authoritative", "Authoritative").flag("Server is an authority for domain", "Server is not an authority for domain");
    F_CONF = boolean("dns.flags.conflict", "Conflict").flag("The name is not considered unique", "The name is considered unique");
    F_TC = boolean("dns.flags.truncated", "Truncated").flag("Message is truncated", "Message is not truncated");
    F_RD = boolean("dns.flags.recdesired", "Recursion desired").flag("Do query recursively", "Don't do query recursively");
    F_T = boolean("dns.flags.tentative", "Tentative").flag("Tentative", "Not tentative");
    F_RA = boolean("dns.flags.recavail", "Recursion available").flag("Server can do recursive queries", "Server can't do recursive queries");
    F_Z = boolean("dns.flags.z", "Z").flag("reserved - incorrect!", "reserved (0)");
    F_AUTH = boolean("dns.flags.authenticated", "Answer authenticated").flag("Answer/authority portion was authenticated by the server", "Answer/authority portion was not authenticated by the server");
    F_AD = boolean("dns.flags.ad", "AD bit");
    F_CD = boolean("dns.flags.checkdisable", "Non-authenticated data").flag("Acceptable", "Unacceptable");
    F_RC = uint("dns.flags.rcode", "Reply code").vals(RCODES);
    C_Q = uint("dns.count.queries", "Questions");
    C_ZN = uint("dns.count.zones", "Zones");
    C_AN = uint("dns.count.answers", "Answer RRs");
    C_PR = uint("dns.count.prerequisites", "Prerequisites");
    C_NS = uint("dns.count.auth_rr", "Authority RRs");
    C_UP = uint("dns.count.updates", "Updates");
    C_AR = uint("dns.count.add_rr", "Additional RRs");
    Q_NAME = string("dns.qry.name", "Name");
    Q_NLEN = uint("dns.qry.name.len", "Name Length");
    Q_LBL = uint("dns.count.labels", "Label Count");
    Q_TYPE = uint("dns.qry.type", "Type").vals_fn(rr_type);
    Q_CLASS = hex("dns.qry.class", "Class", 4).vals_fn(class_q);
    Q_QU = boolean("dns.qry.qu", "\"QU\" question").flag("True", "False");
    R_NAME = string("dns.resp.name", "Name");
    R_TYPE = uint("dns.resp.type", "Type").vals_fn(rr_type);
    R_CLASS = hex("dns.resp.class", "Class", 4).vals_fn(class_q);
    R_CF = boolean("dns.resp.cache_flush", "Cache flush").flag("True", "False");
    R_TTL = uint("dns.resp.ttl", "Time to live");
    R_LEN = uint("dns.resp.len", "Data length");
    R_PAY = uint("dns.rr.udp_payload_size", "UDP payload size");
    R_PAYM = hex("dns.rr.udp_payload_size", "UDP payload size", 4);
    R_XRC = hex("dns.resp.ext_rcode", "Higher bits in extended RCODE", 2);
    R_EVER = uint("dns.resp.edns0_version", "EDNS0 version");
    R_Z = hex("dns.resp.z", "Z", 4);
    R_DO = boolean("dns.resp.z.do", "DO bit").flag("Accepts DNSSEC security RRs", "Cannot handle DNSSEC security RRs");
    R_ZRES = hex("dns.resp.z.reserved", "Reserved", 4);
    RESP_IN = framenum("dns.response_in", "Response In");
    RESP_TO = framenum("dns.response_to", "Request In");
    TIME = duration("dns.time", "Time");
    RETR = boolean("dns.retransmission", "Retransmission").flag("True", "False");
    RETR_Q = framenum("dns.retransmit_request_in", "Retransmitted request. Original request in");
    RETR_R = framenum("dns.retransmit_response_in", "Retransmitted response. Original response in");
    UNSOL = boolean("dns.unsolicited", "Unsolicited").flag("True", "False");
    A = ipv4("dns.a", "Address");
    A_CHD = string("dns.a.ch.domain", "Chaos Domain");
    A_CHA = uint("dns.a.ch.addr", "Chaos Address");
    AAAA = ipv6("dns.aaaa", "AAAA Address");
    NS = string("dns.ns", "Name Server");
    MD = string("dns.md", "Mail Destination");
    MF = string("dns.mf", "Mail Forwarder");
    CNAME = string("dns.cname", "CNAME");
    MB = string("dns.mb", "MailBox Domain");
    MG = string("dns.mg", "Mail Group member");
    MR = string("dns.mr", "Mail Rename domain");
    DNAME = string("dns.dname", "Dname");
    PTR = string("dns.ptr.domain_name", "Domain Name");
    NSAPPTR = string("dns.nsap_ptr.owner", "Owner");
    NXT = string("dns.nxt.next_domain_name", "Next Domain Name");
    SOA_M = string("dns.soa.mname", "Primary name server");
    SOA_R = string("dns.soa.rname", "Responsible authority's mailbox");
    SOA_RN = string("dns.soa.rname.name", "Responsible authority's mailbox name");
    SOA_SER = uint("dns.soa.serial_number", "Serial Number");
    SOA_REF = uint("dns.soa.refresh_interval", "Refresh Interval");
    SOA_RET = uint("dns.soa.retry_interval", "Retry Interval");
    SOA_EXP = uint("dns.soa.expire_limit", "Expire limit");
    SOA_MIN = uint("dns.soa.minimum_ttl", "Minimum TTL");
    NULL = bytes("dns.null", "Null (data)");
    WKS_A = ipv4("dns.wks.address", "Address");
    WKS_P = uint("dns.wks.protocol", "Protocol").vals_fn(ip_proto);
    WKS_B = hex("dns.wks.bits", "Bits", 2);
    HI_CL = uint("dns.hinfo.cpu_length", "CPU Length");
    HI_C = string("dns.hinfo.cpu", "CPU");
    HI_OL = uint("dns.hinfo.os_length", "OS Length");
    HI_O = string("dns.hinfo.os", "OS");
    MI_R = string("dns.minfo.r", "Responsible Mailbox");
    MI_E = string("dns.minfo.e", "Error Mailbox");
    MX_P = uint("dns.mx.preference", "Preference");
    MX_N = string("dns.mx.mail_exchange", "Mail Exchange");
    TXT_L = uint("dns.txt.length", "TXT Length");
    TXT = string("dns.txt", "TXT");
    SPF_L = uint("dns.spf.length", "SPF Length");
    SPF = string("dns.spf", "SPF");
    RP_M = string("dns.rp.mailbox", "Mailbox");
    RP_T = string("dns.rp.txt_rr", "TXT RR");
    AFS_S = uint("dns.afsdb.subtype", "Subtype");
    AFS_H = string("dns.afsdb.hostname", "Hostname");
    X25_L = uint("dns.x25.length", "Length");
    X25_A = string("dns.x25.psdn_address", "PSDN-Address");
    ISDN_L = uint("dns.idsn.length", "Length");
    ISDN_A = string("dns.idsn.address", "ISDN Address");
    ISDN_SL = uint("dns.idsn.sa.length", "Length");
    ISDN_SA = string("dns.idsn.sa.address", "Sub Address");
    RT_P = uint("dns.rt.subtype", "Preference");
    RT_H = string("dns.rt.intermediate_host", "Intermediate Hostname");
    NSAP = bytes("dns.nsap.rdata", "NSAP Data");
    SIG_T = uint("dns.rrsig.type_covered", "Type Covered").vals_fn(rr_type);
    SIG_A = uint("dns.rrsig.algorithm", "Algorithm").vals(ALGS);
    SIG_L = uint("dns.rrsig.labels", "Labels");
    SIG_TTL = uint("dns.rrsig.original_ttl", "Original TTL");
    SIG_E = time("dns.rrsig.signature_expiration", "Signature Expiration");
    SIG_I = time("dns.rrsig.signature_inception", "Signature Inception");
    SIG_K = uint("dns.rrsig.key_tag", "Key Tag");
    SIG_N = string("dns.rrsig.signers_name", "Signer's name");
    SIG_S = bytes("dns.rrsig.signature", "Signature");
    KEY_F = hex("dns.key.flags", "Flags", 4);
    KEY_F1 = boolean("dns.key.flags.authentication", "Key allowed for authentication").flag("Not allowed", "Allowed");
    KEY_F2 = boolean("dns.key.flags.confidentiality", "Key allowed for confidentiality").flag("Not allowed", "Allowed");
    KEY_F3 = boolean("dns.key.flags.required", "Key required").flag("Optional", "Required");
    KEY_F4 = boolean("dns.key.flags.associated_user", "Key is associated with a user").flag("Yes", "No");
    KEY_F5 = boolean("dns.key.flags.associated_named_entity", "Key is associated with the named entity").flag("Yes", "No");
    KEY_F6 = boolean("dns.key.flags.ipsec", "Key use with IPSEC").flag("Valid", "Invalid");
    KEY_F7 = boolean("dns.key.flags.mime", "Key use with MIME security multiparts").flag("Valid", "Invalid");
    KEY_F8 = uint("dns.key.flags.signatory", "Signatory");
    KEY_P = uint("dns.key.protocol", "Protocol");
    KEY_A = uint("dns.key.algorithm", "Algorithm").vals(ALGS);
    KEY_I = uint("dns.key.key_id", "Key ID");
    KEY_K = bytes("dns.key.public_key", "Public Key");
    PX_P = uint("dns.px.preference", "Preference");
    PX_8 = string("dns.px.map822", "MAP822");
    PX_4 = string("dns.px.map400", "MAPX400");
    GP_LOL = uint("dns.gpos.longitude_length", "Longitude length");
    GP_LO = string("dns.gpos.longitude", "Longitude");
    GP_LAL = uint("dns.gpos.latitude_length", "Latitude length");
    GP_LA = string("dns.gpos.latitude", "Latitude");
    GP_ALL = uint("dns.gpos.altitude_length", "Altitude length");
    GP_AL = string("dns.gpos.altitude", "Altitude");
    LOC_V = uint("dns.loc.version", "Version");
    LOC_S = uint("dns.loc.size", "Size");
    LOC_H = uint("dns.loc.horizontal_precision", "Horizontal Precision");
    LOC_VP = uint("dns.loc.vertical_precision", "Vertical Precision");
    LOC_LA = uint("dns.loc.latitude", "Latitude");
    LOC_LO = uint("dns.loc.longitude", "Longitude");
    LOC_AL = uint("dns.loc.altitude", "Altitude");
    LOC_U = bytes("dns.loc.unknown_data", "Unknown data");
    SRV_I = string("dns.srv.instance", "Instance");
    SRV_S = string("dns.srv.service", "Service");
    SRV_PR = string("dns.srv.proto", "Protocol");
    SRV_N = string("dns.srv.name", "Name");
    SRV_P = uint("dns.srv.priority", "Priority");
    SRV_W = uint("dns.srv.weight", "Weight");
    SRV_O = uint("dns.srv.port", "Port");
    SRV_T = string("dns.srv.target", "Target");
    NA_O = uint("dns.naptr.order", "Order");
    NA_P = uint("dns.naptr.preference", "Preference");
    NA_FL = uint("dns.naptr.flags_length", "Flags Length");
    NA_F = string("dns.naptr.flags", "Flags");
    NA_SL = uint("dns.naptr.service_length", "Service Length");
    NA_S = string("dns.naptr.service", "Service");
    NA_RL = uint("dns.naptr.regex_length", "Regex Length");
    NA_R = string("dns.naptr.regex", "Regex");
    NA_PL = uint("dns.naptr.replacement_length", "Replacement Length");
    NA_PN = string("dns.naptr.replacement", "Replacement");
    KX_P = uint("dns.kx.preference", "Preference");
    KX_N = string("dns.kx.key_exchange", "Key Exchange");
    CERT_T = uint("dns.cert.type", "Type").vals(&[(1, "PKIX"), (2, "SPKI"), (3, "PGP"), (4, "IPKIX"), (5, "ISPKI"), (6, "IPGP"), (7, "ACPKIX"), (8, "IACPKIX"), (253, "Private, distinguished by URI"), (254, "Private, distinguished by OID")]);
    CERT_K = hex("dns.cert.key_tag", "Key Tag", 4);
    CERT_A = uint("dns.cert.algorithm", "Algorithm").vals(ALGS);
    CERT_C = bytes("dns.cert.certificate", "Certificate (or CRL)");
    A6_L = uint("dns.a6.prefix_len", "Prefix len");
    A6_S = ipv6("dns.a6.address_suffix", "Address Suffix");
    A6_N = string("dns.a6.prefix_name", "Prefix name");
    APL_F = uint("dns.apl.address_family", "Address Family").vals(AF);
    APL_P = uint("dns.apl.coded_prefix", "Prefix Length");
    APL_N = boolean("dns.apl.negation", "Negation Flag").flag("Yes (!)", "No (0)");
    APL_L = uint("dns.apl.afdlength", "Address Length");
    APL_4 = ipv4("dns.apl.afdpart.ipv4", "Address");
    APL_6 = ipv6("dns.apl.afdpart.ipv6", "Address");
    APL_D = bytes("dns.apl.afdpart.data", "Address");
    DS_K = hex("dns.ds.key_id", "Key id", 4);
    DS_A = uint("dns.ds.algorithm", "Algorithm").vals(ALGS);
    DS_T = uint("dns.ds.digest_type", "Digest Type").vals(DIGESTS);
    DS_D = bytes("dns.ds.digest", "Digest");
    SSH_A = uint("dns.sshfp.algorithm", "Algorithm").vals(&[(0, "Reserved"), (1, "RSA"), (2, "DSA"), (3, "ECDSA"), (4, "Ed25519"), (6, "Ed448")]);
    SSH_T = uint("dns.sshfp.fingerprint.type", "Fingerprint type").vals(&[(0, "Reserved"), (1, "SHA1"), (2, "SHA256")]);
    SSH_F = bytes("dns.sshfp.fingerprint", "Fingerprint");
    IPS_P = uint("dns.ipseckey.gateway_precedence", "Gateway Precedence");
    IPS_T = uint("dns.ipseckey.gateway_type", "Gateway Type").vals(&[(0, "No Gateway"), (1, "IPv4 Gateway"), (2, "IPv6 Gateway"), (3, "DNS Gateway")]);
    IPS_A = uint("dns.ipseckey.gateway_algorithm", "Gateway Algorithm").vals(&[(1, "DSA"), (2, "RSA"), (3, "ECDSA")]);
    IPS_4 = ipv4("dns.ipseckey.gateway_ipv4", "IPv4 Gateway");
    IPS_6 = ipv6("dns.ipseckey.gateway_ipv6", "IPv6 Gateway");
    IPS_N = string("dns.ipseckey.gateway_dns", "DNS Gateway");
    IPS_K = bytes("dns.ipseckey.public_key", "Public Key");
    NSEC_N = string("dns.nsec.next_domain_name", "Next Domain Name");
    DK_F = hex("dns.dnskey.flags", "Flags", 4);
    DK_Z = boolean("dns.dnskey.flags.zone_key", "Zone Key").flag("This is the zone key for specified zone", "This is not a zone key");
    DK_R = boolean("dns.dnskey.flags.key_revoked", "Key Revoked").flag("Yes", "No");
    DK_S = boolean("dns.dnskey.flags.secure_entry_point", "Secure Entry Point").flag("Yes", "No");
    DK_RS = hex("dns.dnskey.flags.reserved", "Reserved", 4);
    DK_P = uint("dns.dnskey.protocol", "Protocol");
    DK_A = uint("dns.dnskey.algorithm", "Algorithm").vals(ALGS);
    DK_I = uint("dns.dnskey.key_id", "Key id");
    DK_K = bytes("dns.dnskey.public_key", "Public Key");
    DHCID = bytes("dns.dhcid.rdata", "DHCID Data");
    N3_A = uint("dns.nsec3.algo", "Hash algorithm").vals(DIGESTS);
    N3_F = uint("dns.nsec3.flags", "NSEC3 flags");
    N3_O = boolean("dns.nsec3.flags.opt_out", "NSEC3 Opt-out flag").flag("Additional insecure delegations allowed", "Additional insecure delegations forbidden");
    N3_I = uint("dns.nsec3.iterations", "NSEC3 iterations");
    N3_SL = uint("dns.nsec3.salt_length", "Salt length");
    N3_S = bytes("dns.nsec3.salt_value", "Salt value");
    N3_HL = uint("dns.nsec3.hash_length", "Hash length");
    N3_H = string("dns.nsec3.hash_value", "Next hashed owner");
    TL_U = uint("dns.tlsa.certificate_usage", "Certificate Usage").vals(&[(0, "CA constraint (PKIX-TA)"), (1, "Service certificate constraint (PKIX-EE)"), (2, "Trust anchor assertion (DANE-TA)"), (3, "Domain-issued certificate (DANE-EE)")]);
    TL_S = uint("dns.tlsa.selector", "Selector").vals(&[(0, "Full certificate (Cert)"), (1, "SubjectPublicKeyInfo (SPKI)")]);
    TL_M = uint("dns.tlsa.matching_type", "Matching Type").vals(&[(0, "No Hash Used (Full)"), (1, "256 bit hash by SHA2 (SHA2-256)"), (2, "512 bit hash by SHA2 (SHA2-512)")]);
    TL_D = bytes("dns.tlsa.certificate_association_data", "Certificate Association Data");
    HIP_L = uint("dns.hip.hit.length", "HIT length");
    HIP_A = uint("dns.hip.hit.pk.algo", "PK algorithm").vals(&[(1, "DSA"), (2, "RSA"), (3, "ECDSA")]);
    HIP_PL = uint("dns.hip.pk.length", "PK length");
    HIP_H = bytes("dns.hip.hit", "Host Identity Tag");
    HIP_K = bytes("dns.hip.pk", "HIP Public Key");
    HIP_R = string("dns.hip.rendezvous_server", "Rendezvous Server");
    PGP = string("dns.openpgpkey", "OpenPGP Key");
    CS_S = uint("dns.csync.soa", "SOA");
    CS_F = hex("dns.csync.flags", "Flags", 4);
    CS_I = boolean("dns.csync.flags.immediate", "immediate").flag("True", "False");
    CS_M = boolean("dns.csync.flags.soaminimum", "soaminimum").flag("True", "False");
    CS_B = bytes("dns.csync.type_bitmap", "Type Bitmap");
    ZM_S = uint("dns.zonemd.serial", "Serial");
    ZM_C = uint("dns.zonemd.scheme", "Scheme").vals(&[(1, "SIMPLE")]);
    ZM_H = uint("dns.zonemd.hash_algo", "Hash Algorithm").vals(&[(1, "SHA-384"), (2, "SHA-512")]);
    ZM_D = bytes("dns.zonemd.digest", "Digest");
    SV_P = uint("dns.svcb.svcpriority", "SvcPriority");
    SV_T = string("dns.svcb.targetname", "TargetName");
    SV = none("dns.svcb.svcparam", "SvcParam");
    SV_K = uint("dns.svcb.svcparam.key", "SvcParamKey").vals(SVC_KEYS);
    SV_L = uint("dns.svcb.svcparam.value.length", "SvcParamValue length");
    SV_V = bytes("dns.svcb.svcparam.value", "SvcParamValue");
    SV_M = uint("dns.svcb.svcparam.mandatory.key", "Mandatory key").vals(SVC_KEYS);
    SV_AL = uint("dns.svcb.svcparam.alpn.length", "ALPN length");
    SV_A = string("dns.svcb.svcparam.alpn", "ALPN");
    SV_PO = uint("dns.svcb.svcparam.port", "Port");
    SV_4 = ipv4("dns.svcb.svcparam.ipv4hint.ip", "IP");
    SV_6 = ipv6("dns.svcb.svcparam.ipv6hint.ip", "IP");
    SV_D = string("dns.svcb.svcparam.dohpath", "DoH path");
    SV_O = bytes("dns.svcb.svcparam.odohconfig", "ODoHConfig");
    DY_T = uint("dns.dsync.type", "RR Type").vals_fn(rr_type);
    DY_S = uint("dns.dsync.scheme", "Scheme").vals(&[(1, "NOTIFY")]);
    DY_P = uint("dns.dsync.target.port", "Target Port");
    DY_N = string("dns.dsync.target.name", "Target Domain Name");
    NID_P = uint("dns.ilnp.nid.preference", "Preference");
    NID = bytes("dns.ilnp.nid", "NodeID");
    L32_P = uint("dns.ilnp.l32.preference", "Preference");
    L32 = ipv4("dns.ilnp.l32", "Locator32");
    L64_P = uint("dns.ilnp.l64.preference", "Preference");
    L64 = bytes("dns.ilnp.l64", "Locator64");
    LP_P = uint("dns.ilnp.lp.preference", "Preference");
    LP = string("dns.ilnp.lp", "Locator FQDN");
    EUI48 = mac("dns.eui48", "EUI48 Address");
    EUI64 = string("dns.eui64", "EUI64 Address");
    CAA_F = hex("dns.caa.flags", "CAA Flags", 2);
    CAA_C = boolean("dns.caa.flags.issuer_critical", "Issuer Critical").flag("Critical", "Not critical");
    CAA_I = string("dns.caa.issue", "Issue");
    CAA_W = string("dns.caa.issuewild", "Issue Wildcard");
    CAA_O = string("dns.caa.iodef", "Report URL");
    CAA_U = string("dns.caa.unknown", "Unknown tag");
    CAA_TL = uint("dns.caa.tag_length", "Tag length");
    CAA_T = string("dns.caa.tag", "Tag");
    CAA_V = string("dns.caa.value", "Value");
    WI_F = boolean("dns.wins.local_flag", "Local Flag").flag("True", "False");
    WI_L = uint("dns.wins.lookup_timeout", "Lookup timeout");
    WI_C = uint("dns.wins.cache_timeout", "Cache timeout");
    WI_N = uint("dns.wins.nb_wins_servers", "Number of WINS servers");
    WI_S = ipv4("dns.wins.wins_server", "WINS Server Address");
    WR_F = boolean("dns.winsr.local_flag", "Local Flag").flag("True", "False");
    WR_L = uint("dns.winsr.lookup_timeout", "Lookup timeout");
    WR_C = uint("dns.winsr.cache_timeout", "Cache timeout");
    WR_D = string("dns.winsr.name_result_domain", "Name Result Domain");
    XPF_V = uint("dns.xpf.ip_version", "IP Version").vals(&[(4, "IPv4"), (6, "IPv6")]);
    XPF_P = uint("dns.xpf.protocol", "Protocol").vals_fn(ip_proto);
    XPF_S4 = ipv4("dns.xpf.source_ipv4", "IPv4 Source");
    XPF_D4 = ipv4("dns.xpf.destination_ipv4", "IPv4 Destination");
    XPF_S6 = ipv6("dns.xpf.source_ipv6", "IPv6 Source");
    XPF_D6 = ipv6("dns.xpf.destination_ipv6", "IPv6 Destination");
    XPF_SP = uint("dns.xpf.sport", "Source port");
    XPF_DP = uint("dns.xpf.dport", "Destination port");
    TS_N = string("dns.tsig.algorithm_name", "Algorithm Name");
    TS_T = time("dns.tsig.time_signed", "Time Signed");
    TS_F = uint("dns.tsig.fudge", "Fudge");
    TS_ML = uint("dns.tsig.mac_size", "MAC Size");
    TS_M = none("dns.tsig.mac", "MAC");
    TS_I = uint("dns.tsig.original_id", "Original Id");
    TS_E = uint("dns.tsig.error", "Error").vals(TSIG_ERR);
    TS_OL = uint("dns.tsig.other_len", "Other Len");
    TS_O = bytes("dns.tsig.other_data", "Other Data");
    TK_N = string("dns.tkey.algo_name", "Algorithm name");
    TK_I = time("dns.tkey.signature_inception", "Signature Inception");
    TK_X = time("dns.tkey.signature_expiration", "Signature Expiration");
    TK_M = uint("dns.tkey.mode", "Mode").vals(&[(1, "Server assigned"), (2, "Diffie-Hellman"), (3, "GSSAPI"), (4, "Resolver assigned"), (5, "Delete")]);
    TK_E = uint("dns.tkey.error", "Error").vals(TSIG_ERR);
    TK_KL = uint("dns.tkey.key_size", "Key Size");
    TK_K = bytes("dns.tkey.key_data", "Key Data");
    TK_OL = uint("dns.tkey.other_size", "Other Size");
    TK_O = bytes("dns.tkey.other_data", "Other Data");
    OPT = none("dns.opt", "Option");
    O_CODE = uint("dns.opt.code", "Option Code").vals_fn(opt_name);
    O_LEN = uint("dns.opt.len", "Option Length");
    O_DATA = bytes("dns.opt.data", "Option Data");
    O_DAU = uint("dns.opt.dau", "DAU").vals(ALGS);
    O_DHU = uint("dns.opt.dhu", "DHU").vals(DIGESTS);
    O_N3U = uint("dns.opt.n3u", "N3U").vals(DIGESTS);
    O_CF = uint("dns.opt.client.family", "Family").vals(AF);
    O_CN = uint("dns.opt.client.netmask", "Source Netmask");
    O_CS = uint("dns.opt.client.scope", "Scope Netmask");
    O_CA = bytes("dns.opt.client.addr", "Client Subnet");
    O_CA4 = ipv4("dns.opt.client.addr4", "Client Subnet");
    O_CA6 = ipv6("dns.opt.client.addr6", "Client Subnet");
    O_CKC = bytes("dns.opt.cookie.client", "Client Cookie");
    O_CKS = bytes("dns.opt.cookie.server", "Server Cookie");
    O_KA = uint("dns.opt.edns_tcp_keepalive.timeout", "Timeout");
    O_PAD = bytes("dns.opt.padding", "Padding");
    O_CHN = string("dns.opt.chain.fqdn", "Closest Trust Point");
    O_EC = uint("dns.opt.ext_error.info_code", "Info Code").vals(EDE);
    O_ET = string("dns.opt.ext_error.extra_text", "Extra Text");
    O_AD = string("dns.opt.agent_domain", "Agent Domain");
    O_ZL = uint("dns.opt.zoneversion.labelcount", "Labelcount");
    O_ZT = uint("dns.opt.zoneversion.type", "Type").vals(&[(0, "SOA-SERIAL")]);
    O_ZS = uint("dns.opt.zoneversion.soa", "SOA-SERIAL");
    O_ZV = bytes("dns.opt.zoneversion.version", "Version");
    DSO = none("dns.dso", "DNS Stateful Operation");
    DSO_TLV = none("dns.dso.tlv", "DSO TLV");
    DSO_T = uint("dns.dso.tlv.type", "Type").vals(DSO_TYPES);
    DSO_L = uint("dns.dso.tlv.length", "Length");
    DSO_D = bytes("dns.dso.tlv.data", "Data");
    DSO_KI = uint("dns.dso.tlv.keepalive.inactivity", "Inactivity Timeout");
    DSO_KV = uint("dns.dso.tlv.keepalive.interval", "Keepalive Interval");
    DSO_RD = uint("dns.dso.tlv.retrydelay.retrydelay", "Retry Delay");
    DSO_P = bytes("dns.dso.tlv.encpad.padding", "Padding");
    RDATA = bytes("dns.data", "Data");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&DNS, dns).on(&[On(Udp, 53), On(Tcp, 53), On(Sctp, 53)]).frame(frame).decoder(|| Box::new(DnsDec::default())),
    Dissector::new(&DNS, dns).on(&[HeurUdp]).heur(is_dns).decoder(|| Box::new(DnsDec::default())),
    Dissector::new(&MDNS, mdns).on(&[On(Udp, 5353)]).decoder(|| Box::new(DnsDec::default())),
    Dissector::new(&LLMNR, llmnr).on(&[On(Udp, 5355), On(Tcp, 5355)]).frame(frame).decoder(|| Box::new(DnsDec { multicast: true, ..Default::default() })),
] };

/// Two-byte length prefix used over TCP and TLS.
fn frame(d: &[u8]) -> Frame {
    if d.len() < 2 { return Frame::Need(2); }
    let n = u16::from_be_bytes([d[0], d[1]]) as usize;
    if n < 12 { return Frame::Reject; }
    if d.len() < n + 2 { Frame::Need(n + 2) } else { Frame::Pdu(n + 2) }
}

/// Strict check for DNS on unusual ports: one well-formed question of a known type.
fn is_dns(d: &[u8]) -> bool {
    if d.len() < 17 || d[2] & 0x78 != 0 || d[3] & 0x40 != 0 || d[4..6] != [0, 1] { return false; }
    let cnt = |o: usize| u16::from_be_bytes([d[o], d[o + 1]]) as usize;
    let rest = cnt(6) + cnt(8) + cnt(10);
    if rest > 200 || d[2] & 0x80 == 0 && (d[3] & 15 != 0 || cnt(6) != 0) { return false; }
    let mut s = String::new();
    let Ok((l, n)) = read_name(d, 12, &mut s) else { return false };
    let o = 12 + l;
    n > 0 && n < 128 && !s.contains(['<', '\\']) && d.len() >= o + 4 && (cnt(o) as u64 != 0 && rr_type(cnt(o) as u64).is_some()) && matches!(cnt(o + 2), 1 | 3 | 255) && if rest == 0 { d.len() == o + 4 } else { d.len() >= o + 4 + rest * 11 }
}

/// Matches responses to queries by transaction ID and first question.
#[derive(Default)]
struct DnsDec { m: Matcher, /** Answers come from another address than the query went to. */ multicast: bool }
/// A query repeated this soon after its answer is a retransmission, not a new transaction.
const RETRANS_WINDOW: i64 = 5_000_000_000;
impl Decoder for DnsDec {
    fn frame(&mut self, data: &[u8], cx: &mut FrameCx) -> Frame {
        let f = if cx.datagram { Frame::Pdu(data.len()) } else { frame(data) };
        let Frame::Pdu(n) = f else { return f };
        let m = &data[if cx.datagram { 0 } else { 2 }..n];
        if m.len() < 12 { return f; }
        let (id, resp) = (u16::from_be_bytes([m[0], m[1]]) as u64, m[2] & 0x80 != 0);
        if !resp {
            match self.m.map.get(&id).copied() {
                Some(r) if cx.ts - r.ts < RETRANS_WINDOW => { cx.meta.kv.push((&RETR_Q, Val::U(r.pkt as u64 + 1))); cx.meta.kv.push((&RETR, Val::B(true))); }
                _ => { self.m.map.insert(id, Req { pkt: cx.pkt, ts: cx.ts, resp: None }); }
            }
        } else {
            match self.m.map.get(&id).copied() {
                Some(Req { resp: Some(r), .. }) if cx.datagram => { cx.meta.kv.push((&RETR_R, Val::U(r as u64 + 1))); cx.meta.kv.push((&RETR, Val::B(true))); }
                Some(_) => { self.m.response(id, cx, &RESP_TO, Some(&TIME)); }
                None if self.multicast => {}
                None => cx.meta.kv.push((&UNSOL, Val::B(true))),
            }
        }
        f
    }
}

/// Reads a possibly compressed name at `o`: (text, bytes consumed at `o`, label count).
pub fn name<'a>(cx: &Cx<'a>, b: Buf, o: usize) -> R<(&'a str, usize, usize)> {
    let mut s = bumpalo::collections::String::new_in(cx.arena);
    let (l, n) = read_name(b.d, o, &mut s)?;
    if n == usize::MAX { return Ok((LOOP, l, 1)); }
    Ok((s.into_bump_str(), l, n))
}
const LOOP: &str = "<Name contains a pointer that loops>";
/// Label count is `usize::MAX` when compression pointers never end.
fn read_name(d: &[u8], start: usize, s: &mut impl std::fmt::Write) -> R<(usize, usize)> {
    let (mut o, mut used, mut labels, mut hops, mut total) = (start, 0, 0, 0, 0usize);
    let at = |o: usize| d.get(o).copied().ok_or(Short);
    loop {
        let c = at(o)? as usize;
        match c >> 6 {
            0 if c == 0 => { if hops == 0 { used = o + 1 - start; } break; }
            0 => {
                let l = d.get(o + 1..o + 1 + c).ok_or(Short)?;
                total += c + 1;
                if total > 1024 { let _ = s.write_str("<Name too long>"); if hops == 0 { used = o + 1 + c - start; } break; }
                if labels > 0 { let _ = s.write_char('.'); }
                for &x in l {
                    let _ = match x { 0x20..=0x7e => s.write_char(x as char), _ => write!(s, "\\{x:03}") };
                }
                labels += 1;
                o += 1 + c;
            }
            3 => {
                let p = (c & 0x3f) << 8 | at(o + 1)? as usize;
                if hops == 0 { used = o + 2 - start; }
                hops += 1;
                // More hops than bytes could hold means the pointers form a loop.
                if hops > 64 || p == o { return Ok((used, usize::MAX)); }
                o = p;
            }
            1 if c & 0x3f == 1 => { // Bit-string label (RFC 2673, obsolete).
                let bits = match at(o + 1)? { 0 => 256, n => n as usize };
                let n = bits.div_ceil(8);
                let l = d.get(o + 2..o + 2 + n).ok_or(Short)?;
                if labels > 0 { let _ = s.write_char('.'); }
                let _ = s.write_str("\\[x");
                for x in l { let _ = write!(s, "{x:02x}"); }
                let _ = if bits % 8 != 0 { write!(s, "/{bits}]") } else { s.write_char(']') };
                labels += 1; total += n + 2;
                if total > 1024 { break; }
                o += 2 + n;
            }
            _ => { let _ = s.write_str("<Unknown extended label>"); if hops == 0 { used = o + 1 - start; } break; }
        }
    }
    if labels == 0 && total == 0 { let _ = s.write_str("<Root>"); }
    Ok((used, labels))
}
fn add_name<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> {
    let (s, l, _) = name(cx, b, o)?;
    cx.add(f, b, o, l, Value::S(s));
    Ok((s, l))
}

fn dns<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { message(cx, b, &DNS) }
fn mdns<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { message(cx, b, &MDNS) }
fn llmnr<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { message(cx, b, &LLMNR) }

fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: &'static Field) -> R {
    let framed = (cx.over(&["tls", "quic"]) || cx.pdu.is_some() && cx.stream.is_some_and(|s| s.kind == Kind::Tcp)) && b.len() >= 14 && b.be16(0)? as usize == b.len() - 2;
    let n = cx.layer(p, b, b.len());
    let b = if framed { cx.be(&LENGTH, b, 0, 2)?; b.at(2) } else { b };
    cx.info.clear();
    let (id, fl) = (cx.be(&ID, b, 0, 2)?, b.be16(2)? as u64);
    let (resp, op, rc) = (fl & 0x8000 != 0, fl >> 11 & 15, fl & 15);
    append!(cx, n, " ({})", if resp { "response" } else { "query" });
    let opn = F_OP.lookup(op).map(String::from).unwrap_or_else(|| format!("Unknown operation ({op})"));
    info!(cx, "{opn}{} 0x{id:04x}", if resp { " response" } else { "" });
    let ll = std::ptr::eq(p, &LLMNR);
    let k = cx.be(&FLAGS, b, 2, 2).map(|_| cx.nodes.len().wrapping_sub(1))?;
    if cx.full() {
        label!(cx, k, "Flags: 0x{fl:04x} {opn}{}", if !resp { String::new() } else { format!(" response, {}", F_RC.lookup(rc).unwrap_or("Unknown error")) });
    }
    cx.open();
    cx.flags(b, 2, 2, &[(&F_RESP, 0x8000), (&F_OP, 0x7800)])?;
    if ll { cx.flags(b, 2, 2, &[(&F_CONF, 0x400), (&F_TC, 0x200), (&F_T, 0x100)])?; }
    else {
        if resp { cx.bits(&F_AA, b, 2, 2, 0x400)?; }
        cx.flags(b, 2, 2, &[(&F_TC, 0x200), (&F_RD, 0x100)])?;
        if resp { cx.bits(&F_RA, b, 2, 2, 0x80)?; }
        cx.bits(&F_Z, b, 2, 2, 0x40)?;
        if resp { cx.bits(&F_AUTH, b, 2, 2, 0x20)?; } else if fl & 0x20 != 0 { cx.bits(&F_AD, b, 2, 2, 0x20)?; }
        cx.bits(&F_CD, b, 2, 2, 0x10)?;
    }
    if resp { cx.bits(&F_RC, b, 2, 2, 15)?; if rc != 0 { info_add!(cx, " {}", F_RC.lookup(rc).map(String::from).unwrap_or_else(|| format!("Unknown error ({rc})"))); } }
    cx.close();
    let up = op == 5;
    let q = cx.be(if up { &C_ZN } else { &C_Q }, b, 4, 2)?;
    let an = cx.be(if up { &C_PR } else { &C_AN }, b, 6, 2)?;
    let ns = cx.be(if up { &C_UP } else { &C_NS }, b, 8, 2)?;
    let ar = cx.be(&C_AR, b, 10, 2)?;
    let mut o = 12;
    if op == 6 { return dso(cx, b, id, resp); }
    let md = std::ptr::eq(p, &MDNS);
    if q > 0 {
        let sec = text!(cx, b, o, 0, "{}", if up { "Zone" } else { "Queries" });
        let s0 = o;
        cx.open();
        for _ in 0..q { o += question(cx, b, o, md)?; }
        cx.close();
        cx.set_len(sec, o - s0);
    }
    for (cnt, nm) in [(an, if up { "Prerequisites" } else { "Answers" }), (ns, if up { "Updates" } else { "Authoritative nameservers" }), (ar, "Additional records")] {
        if cnt == 0 { continue; }
        let sec = text!(cx, b, o, 0, "{nm}");
        let s0 = o;
        cx.open();
        for _ in 0..cnt { o += record(cx, b, o, md)?; }
        cx.close();
        cx.set_len(sec, o - s0);
    }
    link(cx, id, resp);
    Ok(())
}
fn link(cx: &mut Cx, id: u64, resp: bool) {
    if cx.pdu.is_some() { cx.add_meta(); }
    if !resp { cx.link_response(id, &RESP_TO, &RESP_IN); }
}
fn tname(t: u64) -> std::borrow::Cow<'static, str> { match rr_type(t) { Some(s) => s.into(), None => format!("Unknown ({t})").into() } }

fn question<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, md: bool) -> R<usize> {
    let (s, l, labels) = name(cx, b, o)?;
    let (t, c) = (b.be16(o + l)? as u64, b.be16(o + l + 2)? as u64);
    let cl = if md { c & 0x7fff } else { c };
    text!(cx, b, o, l + 4, "{s}: type {}, class {}{}", tname(t), class(cl).unwrap_or("Unknown"), if !md { "" } else if c & 0x8000 != 0 { ", \"QU\" question" } else { ", \"QM\" question" });
    info_add!(cx, " {} {s}{}", tname(t), if !md { "" } else if c & 0x8000 != 0 { ", \"QU\" question" } else { ", \"QM\" question" });
    cx.open();
    cx.add(&Q_NAME, b, o, l, Value::S(s));
    let g = cx.add(&Q_NLEN, b, o, l, Value::U(s.len() as u64)); cx.flag(g, GENERATED);
    let g = cx.add(&Q_LBL, b, o, l, Value::U(labels.max(1) as u64)); cx.flag(g, GENERATED);
    cx.be(&Q_TYPE, b, o + l, 2)?;
    if md { cx.bits(&Q_CLASS, b, o + l + 2, 2, 0x7fff)?; cx.bits(&Q_QU, b, o + l + 2, 2, 0x8000)?; } else { cx.be(&Q_CLASS, b, o + l + 2, 2)?; }
    cx.close();
    Ok(l + 4)
}

fn record<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, md: bool) -> R<usize> {
    let (s, l, _) = name(cx, b, o)?;
    let h = o + l;
    let (t, c, ttl, n) = (b.be16(h)? as u64, b.be16(h + 2)? as u64, b.be32(h + 4)? as u64, b.be16(h + 8)? as usize);
    let opt = t == 41;
    let node = if opt { text!(cx, b, o, l + 10 + n, "{s}: type OPT") }
        else { text!(cx, b, o, l + 10 + n, "{s}: type {}, class {}{}", tname(t), class(if md { c & 0x7fff } else { c }).unwrap_or("Unknown"), if md && c & 0x8000 != 0 { ", cache flush" } else { "" }) };
    info_add!(cx, " {}{}", tname(t), if md && !opt && c & 0x8000 != 0 { ", cache flush" } else { "" });
    cx.open();
    if t == 33 { srv_name(cx, b, o, l, s); } else { cx.add(&R_NAME, b, o, l, Value::S(s)); }
    cx.be(&R_TYPE, b, h, 2)?;
    if opt {
        if md { cx.bits(&R_PAYM, b, h + 2, 2, 0x7fff)?; cx.bits(&R_CF, b, h + 2, 2, 0x8000)?; } else { cx.be(&R_PAY, b, h + 2, 2)?; } cx.be(&R_XRC, b, h + 4, 1)?; cx.be(&R_EVER, b, h + 5, 1)?; cx.be(&R_Z, b, h + 6, 2)?;
        cx.open(); cx.bits(&R_DO, b, h + 6, 2, 0x8000)?; cx.bits(&R_ZRES, b, h + 6, 2, 0x7fff)?; cx.close();
    } else {
        if md { cx.bits(&R_CLASS, b, h + 2, 2, 0x7fff)?; cx.bits(&R_CF, b, h + 2, 2, 0x8000)?; } else { cx.be(&R_CLASS, b, h + 2, 2)?; }
        secs(cx, &R_TTL, b, h + 4)?;
    }
    let _ = ttl;
    cx.be(&R_LEN, b, h + 8, 2)?;
    let d = h + 10;
    // Names inside RDATA may point anywhere in the message, but nothing may run past the record.
    let m = b.sub(0, d + n);
    if n > 0 || opt { rdata(cx, m, d, t, c, s, node)?; }
    if b.len() < d + n { return Err(Short); }
    cx.close();
    Ok(l + 10 + n)
}
fn secs<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R {
    let v = cx.be(f, b, o, 4)?;
    if cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " ({})", span(v)); }
    Ok(())
}
/// `_service._proto.name`, optionally preceded by an instance name.
fn srv_name<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: usize, s: &'a str) {
    let (inst, rest) = if s.starts_with('_') { (None, s) } else { match s.find("._") { Some(i) => (Some(&s[..i]), &s[i + 1..]), None => (Some(s), "") } };
    let mut it = rest.splitn(3, '.');
    for (f, v) in [(&SRV_I, inst), (&SRV_S, it.next()), (&SRV_PR, it.next()), (&SRV_N, it.next())] { if let Some(v) = v.filter(|v| !v.is_empty()) { cx.add(f, b, o, l, Value::S(v)); } }
}
/// <character-string> preceded by its length field.
fn cstring<'a>(cx: &mut Cx<'a>, fl: &'static Field, f: &'static Field, b: Buf<'a>, o: usize) -> R<(&'a str, usize)> {
    let n = cx.be(fl, b, o, 1)? as usize;
    Ok((cx.str(f, b, o + 1, n)?, n + 1))
}
fn abs<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R { let v = b.be32(o)?; cx.add(f, b, o, 4, Value::T(v as i64 * 1_000_000_000)); Ok(()) }
/// Address family prefix bytes padded out to a full address.
fn pad<const N: usize>(d: &[u8]) -> [u8; N] { let mut a = [0; N]; let n = d.len().min(N); a[..n].copy_from_slice(&d[..n]); a }
/// NSEC-style type bitmap windows.
fn bitmap<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o < b.len() {
        let (w, n) = (b.u8(o)? as u64, b.u8(o + 1)? as usize);
        for (i, x) in b.bytes(o + 2, n)?.iter().enumerate() { for bit in 0..8 { if x & 0x80 >> bit != 0 {
            let v = w << 8 | (i * 8 + bit) as u64;
            let k = cx.add(&R_TYPE, b, o + 2 + i, 1, Value::U(v));
            label!(cx, k, "RR type in bit map: {}", tname(v));
        } } }
        o += 2 + n;
    }
    Ok(())
}
/// Key tag, RFC 4034 appendix B.
fn key_tag(d: &[u8], alg: u64) -> u64 {
    if alg == 1 { return if d.len() < 3 { 0 } else { (d[d.len() - 3] as u64) << 8 | d[d.len() - 2] as u64 }; }
    let s: u64 = d.iter().enumerate().map(|(i, b)| if i & 1 == 0 { (*b as u64) << 8 } else { *b as u64 }).sum();
    (s + (s >> 16 & 0xffff)) & 0xffff
}
fn base32hex(d: &[u8]) -> String {
    const T: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let (mut acc, mut bits, mut s) = (0u32, 0, String::new());
    for x in d { acc = acc << 8 | *x as u32; bits += 8; while bits >= 5 { bits -= 5; s.push(T[(acc >> bits & 31) as usize] as char); } acc &= 0xff; }
    if bits > 0 { s.push(T[(acc << (5 - bits) & 31) as usize] as char); }
    s
}

/// Record data at `o..b.len()`; `b` is the message cut off at the end of this record.
fn rdata<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, t: u64, cl: u64, owner: &'a str, node: N) -> R {
    let end = b.len();
    let left = |o: usize| end.saturating_sub(o);
    macro_rules! single { ($f:expr, $tag:expr, $owner:expr) => {{ let (s, _) = add_name(cx, $f, b, o)?; append!(cx, node, "{}{s}", $tag); info_add!(cx, " {}", if $owner { owner } else { s }); }}; }
    // `m`-prefixed arms print the owner name in the info column, as the originals carry no useful summary.
    match t {
        1 => match cl & 0x7fff {
            3 => { let (s, l) = add_name(cx, &A_CHD, b, o)?; let v = cx.be(&A_CHA, b, o + l, 2)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Chaos Address: 0{v:o}"); } append!(cx, node, ", domain/addr {s}/0{v:o}"); info_add!(cx, " {s}/0{v:o}"); }
            c if c != 1 && c != 255 => { cx.expert(Sev::Note, "Undecoded", "A record of this class is not decoded"); cx.bytes(&RDATA, b, o, left(o))?; }
            _ => { let a = std::net::Ipv4Addr::from(cx.ip4(&A, b, o)?); append!(cx, node, ", addr {a}"); info_add!(cx, " {a}"); }
        },
        28 => { let a = std::net::Ipv6Addr::from(cx.ip6(&AAAA, b, o)?); append!(cx, node, ", addr {a}"); info_add!(cx, " {a}"); }
        2 => single!(&NS, ", ns ", false),
        5 => single!(&CNAME, ", cname ", false),
        12 => single!(&PTR, ", ", false),
        39 => single!(&DNAME, ", dname ", false),
        3 => single!(&MD, ", md ", true), 4 => single!(&MF, ", mf ", true), 7 => single!(&MB, ", mb ", true), 8 => single!(&MG, ", mg ", true), 9 => single!(&MR, ", mr ", true),
        23 => single!(&NSAPPTR, ", owner ", true),
        6 => {
            let (m, l) = add_name(cx, &SOA_M, b, o)?; o += l;
            append!(cx, node, ", mname {m}"); info_add!(cx, " {m}");
            let (r, l) = add_name(cx, &SOA_R, b, o)?;
            // The first unescaped dot separates the mailbox from its domain.
            if cx.mode != Mode::Columns {
                let mut esc = false;
                if let Some(i) = r.bytes().position(|c| { let hit = c == b'.' && !esc; esc = c == b'\\' && !esc; hit }) { cx.open(); let n = cx.add_str(&SOA_RN, b, o, l, &format!("{}@{}", &r[..i], &r[i + 1..])); cx.flag(n, GENERATED); cx.close(); }
            }
            o += l;
            cx.be(&SOA_SER, b, o, 4)?;
            for (i, f) in [&SOA_REF, &SOA_RET, &SOA_EXP, &SOA_MIN].into_iter().enumerate() { secs(cx, f, b, o + 4 + i * 4)?; }
        }
        10 => { cx.bytes(&NULL, b, o, left(o))?; info_add!(cx, " {owner}"); }
        11 => {
            let a = std::net::Ipv4Addr::from(cx.ip4(&WKS_A, b, o)?); cx.be(&WKS_P, b, o + 4, 1)?;
            append!(cx, node, ", addr {a}"); info_add!(cx, " {a}");
            for i in o + 5..end { if b.u8(i)? != 0 { cx.be(&WKS_B, b, i, 1)?; } }
        }
        13 => { let (c, l) = cstring(cx, &HI_CL, &HI_C, b, o)?; let (s, _) = cstring(cx, &HI_OL, &HI_O, b, o + l)?; append!(cx, node, ", CPU {c}, OS {s}"); info_add!(cx, " {c} {s}"); }
        14 => { let (r, l) = add_name(cx, &MI_R, b, o)?; let (e, _) = add_name(cx, &MI_E, b, o + l)?; append!(cx, node, ", responsible mailbox {r}, error mailbox {e}"); info_add!(cx, " {owner}"); }
        15 => { let p = cx.be(&MX_P, b, o, 2)?; let (s, _) = add_name(cx, &MX_N, b, o + 2)?; append!(cx, node, ", preference {p}, mx {s}"); info_add!(cx, " {p} {s}"); }
        36 => { let p = cx.be(&KX_P, b, o, 2)?; let (s, _) = add_name(cx, &KX_N, b, o + 2)?; append!(cx, node, ", preference {p}, kx {s}"); info_add!(cx, " {p} {s}"); }
        16 | 99 => { let (l, f) = if t == 16 { (&TXT_L, &TXT) } else { (&SPF_L, &SPF) }; while o < end { o += cstring(cx, l, f, b, o)?.1; } }
        17 => { let (_, l) = add_name(cx, &RP_M, b, o)?; add_name(cx, &RP_T, b, o + l)?; info_add!(cx, " {owner}"); }
        18 => { cx.be(&AFS_S, b, o, 2)?; add_name(cx, &AFS_H, b, o + 2)?; info_add!(cx, " {owner}"); }
        19 => { cstring(cx, &X25_L, &X25_A, b, o)?; info_add!(cx, " {owner}"); }
        20 => { o += cstring(cx, &ISDN_L, &ISDN_A, b, o)?.1; if o < end { cstring(cx, &ISDN_SL, &ISDN_SA, b, o)?; } info_add!(cx, " {owner}"); }
        21 => { cx.be(&RT_P, b, o, 2)?; add_name(cx, &RT_H, b, o + 2)?; info_add!(cx, " {owner}"); }
        22 => { cx.bytes(&NSAP, b, o, left(o))?; info_add!(cx, " {owner}"); }
        24 | 46 => {
            cx.be(&SIG_T, b, o, 2)?; cx.be(&SIG_A, b, o + 2, 1)?; cx.be(&SIG_L, b, o + 3, 1)?; secs(cx, &SIG_TTL, b, o + 4)?;
            abs(cx, &SIG_E, b, o + 8)?; abs(cx, &SIG_I, b, o + 12)?; cx.be(&SIG_K, b, o + 16, 2)?;
            let (_, l) = add_name(cx, &SIG_N, b, o + 18)?; o += 18 + l;
            if left(o) > 0 { cx.bytes(&SIG_S, b, o, left(o))?; }
        }
        25 => {
            cx.be(&KEY_F, b, o, 2)?; cx.open();
            cx.flags(b, o, 2, &[(&KEY_F1, 0x8000), (&KEY_F2, 0x4000)])?;
            if b.be16(o)? & 0xc000 != 0xc000 { cx.flags(b, o, 2, &[(&KEY_F3, 0x2000), (&KEY_F4, 0x400), (&KEY_F5, 0x200), (&KEY_F6, 0x80), (&KEY_F7, 0x40), (&KEY_F8, 0xf)])?; }
            cx.close();
            cx.be(&KEY_P, b, o + 2, 1)?; let a = cx.be(&KEY_A, b, o + 3, 1)?;
            cx.gen(&KEY_I, Value::U(key_tag(&b.d[o..], a)));
            if left(o + 4) > 0 { cx.bytes(&KEY_K, b, o + 4, left(o + 4))?; }
        }
        48 | 60 => {
            cx.be(&DK_F, b, o, 2)?; cx.open(); cx.flags(b, o, 2, &[(&DK_Z, 0x100), (&DK_R, 0x80), (&DK_S, 1)])?;
            let v = b.be16(o)? as u64 & 0xfe7e; cx.add(&DK_RS, b, o, 2, Value::U(v)); cx.close();
            cx.be(&DK_P, b, o + 2, 1)?; let a = cx.be(&DK_A, b, o + 3, 1)?;
            cx.gen(&DK_I, Value::U(key_tag(&b.d[o..], a)));
            if left(o + 4) > 0 { cx.bytes(&DK_K, b, o + 4, left(o + 4))?; }
        }
        26 => { cx.be(&PX_P, b, o, 2)?; let (_, l) = add_name(cx, &PX_8, b, o + 2)?; add_name(cx, &PX_4, b, o + 2 + l)?; info_add!(cx, " {owner}"); }
        27 => { for (l, f) in [(&GP_LOL, &GP_LO), (&GP_LAL, &GP_LA), (&GP_ALL, &GP_AL)] { o += cstring(cx, l, f, b, o)?.1; } info_add!(cx, " {owner}"); }
        29 => {
            let v = cx.be(&LOC_V, b, o, 1)?;
            if v == 0 {
                for (i, f) in [&LOC_S, &LOC_H, &LOC_VP].into_iter().enumerate() { let x = cx.be(f, b, o + 1 + i, 1)?; if cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " ({} m)", (x >> 4) as f64 * 10f64.powi((x & 15) as i32) / 100.0); } }
                for (i, f, h) in [(4, &LOC_LA, "NS"), (8, &LOC_LO, "EW")] {
                    let x = cx.be(f, b, o + i, 4)?;
                    if cx.full() { let k = cx.nodes.len() - 1; let a = x as i64 - (1 << 31); let m = a.unsigned_abs(); append!(cx, k, " ({} deg {} min {:.3} sec {})", m / 3_600_000, m / 60_000 % 60, (m % 60_000) as f64 / 1000.0, &h[(a < 0) as usize..][..1]); }
                }
                let x = cx.be(&LOC_AL, b, o + 12, 4)?;
                if cx.full() { let k = cx.nodes.len() - 1; append!(cx, k, " ({} m)", (x as i64 - 10_000_000) as f64 / 100.0); }
            } else { cx.bytes(&LOC_U, b, o, left(o))?; }
        }
        30 => { let (s, l) = add_name(cx, &NXT, b, o)?; append!(cx, node, ", next domain name {s}"); info_add!(cx, " {s}"); o += l;
            for (i, x) in b.bytes(o, left(o))?.iter().enumerate() { for bit in 0..8 { if x & 0x80 >> bit != 0 { let v = (i * 8 + bit) as u64; let k = cx.add(&R_TYPE, b, o + i, 1, Value::U(v)); label!(cx, k, "RR type in bit map: {}", tname(v)); } } } }
        33 => {
            let (p, w, q) = (cx.be(&SRV_P, b, o, 2)?, cx.be(&SRV_W, b, o + 2, 2)?, cx.be(&SRV_O, b, o + 4, 2)?);
            let (s, _) = add_name(cx, &SRV_T, b, o + 6)?;
            append!(cx, node, ", priority {p}, weight {w}, port {q}, target {s}"); info_add!(cx, " {p} {w} {q} {s}");
        }
        35 => {
            let (x, p) = (cx.be(&NA_O, b, o, 2)?, cx.be(&NA_P, b, o + 2, 2)?); o += 4;
            let (f, l) = cstring(cx, &NA_FL, &NA_F, b, o)?; o += l;
            append!(cx, node, ", order {x}, preference {p}, flags {f}"); info_add!(cx, " {x} {p} {f}");
            o += cstring(cx, &NA_SL, &NA_S, b, o)?.1; o += cstring(cx, &NA_RL, &NA_R, b, o)?.1;
            let (s, l, _) = name(cx, b, o)?;
            let g = cx.add(&NA_PL, b, o, l, Value::U(s.len() as u64)); cx.flag(g, GENERATED);
            cx.add(&NA_PN, b, o, l, Value::S(s));
        }
        37 => { cx.be(&CERT_T, b, o, 2)?; cx.be(&CERT_K, b, o + 2, 2)?; cx.be(&CERT_A, b, o + 4, 1)?; if left(o + 5) > 0 { cx.bytes(&CERT_C, b, o + 5, left(o + 5))?; } }
        38 => {
            let p = cx.be(&A6_L, b, o, 1)? as usize; o += 1;
            if p > 128 { return Err(Short); }
            let n = (128 - p).div_ceil(8);
            let mut a = [0u8; 16]; a[16 - n..].copy_from_slice(b.bytes(o, n)?);
            if n > 0 { cx.add(&A6_S, b, o, n, Value::Ip6(a)); } o += n;
            let nm = if p > 0 { add_name(cx, &A6_N, b, o)?.0 } else { "" };
            let a = std::net::Ipv6Addr::from(a);
            append!(cx, node, ", addr {p} {a} {nm}"); info_add!(cx, " {p} {a} {nm}");
        }
        41 => while o < end {
            let (c, n) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
            let k = cx.add(&OPT, b, o, 4 + n, Value::None);
            label!(cx, k, "Option: {}", opt_name(c).map(String::from).unwrap_or_else(|| format!("Unknown ({c})")));
            cx.open(); option(cx, b.sub(0, o + 4 + n), o, c, n)?; cx.close();
            o += 4 + n;
        },
        42 => { while o < end {
            let f = cx.be(&APL_F, b, o, 2)?; cx.be(&APL_P, b, o + 2, 1)?; cx.bits(&APL_N, b, o + 3, 1, 0x80)?; let n = cx.bits(&APL_L, b, o + 3, 1, 0x7f)? as usize;
            let d = b.bytes(o + 4, n)?;
            match f { 1 if n <= 4 => { cx.add(&APL_4, b, o + 4, n, Value::Ip4(pad(d))); } 2 if n <= 16 => { cx.add(&APL_6, b, o + 4, n, Value::Ip6(pad(d))); } _ => { cx.bytes(&APL_D, b, o + 4, n)?; } }
            o += 4 + n;
        } info_add!(cx, " {owner}"); }
        43 | 59 | 32769 => { cx.be(&DS_K, b, o, 2)?; cx.be(&DS_A, b, o + 2, 1)?; cx.be(&DS_T, b, o + 3, 1)?; cx.bytes(&DS_D, b, o + 4, left(o + 4))?; }
        44 => { cx.be(&SSH_A, b, o, 1)?; cx.be(&SSH_T, b, o + 1, 1)?; if end > o + 2 { cx.bytes(&SSH_F, b, o + 2, left(o + 2))?; } }
        45 => {
            cx.be(&IPS_P, b, o, 1)?; let g = cx.be(&IPS_T, b, o + 1, 1)?; cx.be(&IPS_A, b, o + 2, 1)?; o += 3;
            match g { 1 => { cx.ip4(&IPS_4, b, o)?; o += 4; } 2 => { cx.ip6(&IPS_6, b, o)?; o += 16; } 3 => o += add_name(cx, &IPS_N, b, o)?.1, _ => {} }
            if o < end { cx.bytes(&IPS_K, b, o, left(o))?; }
        }
        47 => { let (s, l) = add_name(cx, &NSEC_N, b, o)?; append!(cx, node, ", next domain name {s}"); info_add!(cx, " {s}"); bitmap(cx, b, o + l)?; }
        49 => { cx.bytes(&DHCID, b, o, left(o))?; info_add!(cx, " {owner}"); }
        50 | 51 => {
            cx.be(&N3_A, b, o, 1)?; cx.be(&N3_F, b, o + 1, 1)?;
            if t == 50 { cx.open(); cx.bits(&N3_O, b, o + 1, 1, 1)?; cx.close(); }
            cx.be(&N3_I, b, o + 2, 2)?; let n = cx.be(&N3_SL, b, o + 4, 1)? as usize; cx.bytes(&N3_S, b, o + 5, n)?; o += 5 + n;
            if t == 50 { let n = cx.be(&N3_HL, b, o, 1)? as usize; if n > 0 { let h = base32hex(b.bytes(o + 1, n)?); cx.add_str(&N3_H, b, o + 1, n, &h); } bitmap(cx, b, o + 1 + n)?; } else { info_add!(cx, " {owner}"); }
        }
        52 | 53 => { cx.be(&TL_U, b, o, 1)?; cx.be(&TL_S, b, o + 1, 1)?; cx.be(&TL_M, b, o + 2, 1)?; cx.bytes(&TL_D, b, o + 3, left(o + 3))?; info_add!(cx, " {owner}"); }
        55 => {
            let h = cx.be(&HIP_L, b, o, 1)? as usize; cx.be(&HIP_A, b, o + 1, 1)?; let k = cx.be(&HIP_PL, b, o + 2, 2)? as usize;
            cx.bytes(&HIP_H, b, o + 4, h)?; cx.bytes(&HIP_K, b, o + 4 + h, k)?; o += 4 + h + k;
            while o < end { o += add_name(cx, &HIP_R, b, o)?.1.max(1); }
            info_add!(cx, " {owner}");
        }
        61 => { cx.str(&PGP, b, o, left(o))?; }
        62 => { cx.be(&CS_S, b, o, 4)?; cx.be(&CS_F, b, o + 4, 2)?; cx.open(); cx.flags(b, o + 4, 2, &[(&CS_I, 1), (&CS_M, 2)])?; cx.close(); if end > o + 6 { cx.bytes(&CS_B, b, o + 6, left(o + 6))?; bitmap(cx, b, o + 6)?; } }
        63 => { cx.be(&ZM_S, b, o, 4)?; cx.be(&ZM_C, b, o + 4, 1)?; cx.be(&ZM_H, b, o + 5, 1)?; cx.bytes(&ZM_D, b, o + 6, left(o + 6))?; }
        64 | 65 => {
            cx.be(&SV_P, b, o, 2)?; let (s, l) = add_name(cx, &SV_T, b, o + 2)?; o += 2 + l;
            let _ = s;
            while o < end {
                let (k, n) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
                let nd = cx.add(&SV, b, o, 4 + n, Value::None);
                cx.open(); svc_param(cx, b.sub(0, o + 4 + n), o, k, n, nd)?; cx.close();
                o += 4 + n;
            }
        }
        66 => { cx.be(&DY_T, b, o, 2)?; cx.be(&DY_S, b, o + 2, 1)?; cx.be(&DY_P, b, o + 3, 2)?; add_name(cx, &DY_N, b, o + 5)?; }
        104 => { cx.be(&NID_P, b, o, 2)?; cx.bytes(&NID, b, o + 2, 8)?; }
        105 => { cx.be(&L32_P, b, o, 2)?; cx.ip4(&L32, b, o + 2)?; }
        106 => { cx.be(&L64_P, b, o, 2)?; cx.bytes(&L64, b, o + 2, 8)?; }
        107 => { cx.be(&LP_P, b, o, 2)?; add_name(cx, &LP, b, o + 2)?; }
        108 => { cx.mac(&EUI48, b, o)?; }
        109 => { let s = mac_str(b.bytes(o, 8)?); cx.add_str(&EUI64, b, o, 8, &s); }
        249 => {
            o += add_name(cx, &TK_N, b, o)?.1; abs(cx, &TK_I, b, o)?; abs(cx, &TK_X, b, o + 4)?; cx.be(&TK_M, b, o + 8, 2)?; cx.be(&TK_E, b, o + 10, 2)?;
            let n = cx.be(&TK_KL, b, o + 12, 2)? as usize; o += 14;
            if n > 0 { cx.bytes(&TK_K, b, o, n)?; o += n; }
            let n = cx.be(&TK_OL, b, o, 2)? as usize; if n > 0 { cx.bytes(&TK_O, b, o + 2, n)?; }
        }
        250 => {
            o += add_name(cx, &TS_N, b, o)?.1;
            let v = b.be(o, 6)?; cx.add(&TS_T, b, o, 6, Value::T((v as i64).saturating_mul(1_000_000_000))); cx.be(&TS_F, b, o + 6, 2)?;
            let n = cx.be(&TS_ML, b, o + 8, 2)? as usize; o += 10;
            if n > 0 { b.bytes(o, n)?; cx.add(&TS_M, b, o, n, Value::None); o += n; }
            cx.be(&TS_I, b, o, 2)?; cx.be(&TS_E, b, o + 2, 2)?;
            let n = cx.be(&TS_OL, b, o + 4, 2)? as usize; if n > 0 { cx.bytes(&TS_O, b, o + 6, n)?; }
        }
        256 => {
            let (p, w) = (cx.be(&SRV_P, b, o, 2)?, cx.be(&SRV_W, b, o + 2, 2)?);
            let s = cx.str(&SRV_T, b, o + 4, left(o + 4).max(1))?;
            append!(cx, node, ", priority {p}, weight {w}, target {s}"); info_add!(cx, " {p} {w} {s}");
        }
        257 => {
            cx.be(&CAA_F, b, o, 1)?; cx.open(); cx.bits(&CAA_C, b, o, 1, 0x80)?; cx.close();
            let n = b.u8(o + 1)? as usize;
            let tag = b.bytes(o + 2, n)?; let v0 = o + 2 + n;
            let f = [("issue", &CAA_I), ("issuewild", &CAA_W), ("iodef", &CAA_O)].iter().find(|x| tag.eq_ignore_ascii_case(x.0.as_bytes())).map_or(&CAA_U, |x| x.1);
            let v = cx.utf8(b.bytes(v0, left(v0))?);
            cx.add(f, b, o + 1, end - o - 1, Value::S(v));
            cx.open(); cx.be(&CAA_TL, b, o + 1, 1)?; cx.str(&CAA_T, b, o + 2, n)?; cx.add(&CAA_V, b, v0, left(v0), Value::S(v)); cx.close();
        }
        65281 => {
            cx.bits(&WI_F, b, o, 4, 1)?; cx.be(&WI_L, b, o + 4, 4)?; cx.be(&WI_C, b, o + 8, 4)?; let n = cx.be(&WI_N, b, o + 12, 4)?; o += 16;
            for _ in 0..n { if o >= end { break; } cx.ip4(&WI_S, b, o)?; o += 4; }
        }
        65282 => { cx.bits(&WR_F, b, o, 4, 1)?; cx.be(&WR_L, b, o + 4, 4)?; cx.be(&WR_C, b, o + 8, 4)?; let (s, _) = add_name(cx, &WR_D, b, o + 12)?; append!(cx, node, ", name result domain {s}"); info_add!(cx, " {s}"); }
        65422 => {
            let v = cx.bits(&XPF_V, b, o, 1, 15)?; 
            if v == 4 { cx.be(&XPF_P, b, o + 1, 1)?; cx.ip4(&XPF_S4, b, o + 2)?; cx.ip4(&XPF_D4, b, o + 6)?; cx.be(&XPF_SP, b, o + 10, 2)?; cx.be(&XPF_DP, b, o + 12, 2)?; }
            else if v == 6 { cx.be(&XPF_P, b, o + 1, 1)?; cx.ip6(&XPF_S6, b, o + 2)?; cx.ip6(&XPF_D6, b, o + 18)?; cx.be(&XPF_SP, b, o + 34, 2)?; cx.be(&XPF_DP, b, o + 36, 2)?; }
        }
        _ => { cx.bytes(&RDATA, b, o, left(o))?; }
    }
    Ok(())
}

fn option<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, c: u64, n: usize) -> R {
    cx.be(&O_CODE, b, o, 2)?; cx.be(&O_LEN, b, o + 2, 2)?;
    let d = o + 4;
    let v = cx.bytes(&O_DATA, b, d, n)?;
    match c {
        5..=7 => { let f = match c { 5 => &O_DAU, 6 => &O_DHU, _ => &O_N3U }; for i in 0..n { cx.be(f, b, d + i, 1)?; } }
        8 => {
            let f = cx.be(&O_CF, b, d, 2)?; cx.be(&O_CN, b, d + 2, 1)?; cx.be(&O_CS, b, d + 3, 1)?;
            let a = v.get(4..).ok_or(Short)?;
            match f { 1 if a.len() <= 4 => { cx.add(&O_CA4, b, d + 4, a.len(), Value::Ip4(pad(a))); } 2 if a.len() <= 16 => { cx.add(&O_CA6, b, d + 4, a.len(), Value::Ip6(pad(a))); } _ => { cx.add(&O_CA, b, d + 4, a.len(), Value::Y(a)); } }
        }
        10 => { cx.bytes(&O_CKC, b, d, 8)?; cx.bytes(&O_CKS, b, d + 8, n.saturating_sub(8))?; }
        11 if n == 2 => { cx.be(&O_KA, b, d, 2)?; }
        12 => { cx.bytes(&O_PAD, b, d, n)?; }
        13 | 18 => match name(cx, b, d) { // Some senders put plain text here.
            Ok((s, l, _)) if l == n => { cx.add(if c == 13 { &O_CHN } else { &O_AD }, b, d, l, Value::S(s)); }
            _ => { cx.str(if c == 13 { &O_CHN } else { &O_AD }, b, d, n)?; }
        }
        15 => { cx.be(&O_EC, b, d, 2)?; if n > 2 { cx.str(&O_ET, b, d + 2, n - 2)?; } }
        19 if n > 0 => { cx.be(&O_ZL, b, d, 1)?; let t = cx.be(&O_ZT, b, d + 1, 1)?; if t == 0 && n == 6 { cx.be(&O_ZS, b, d + 2, 4)?; } else { cx.bytes(&O_ZV, b, d + 2, n.saturating_sub(2))?; } }
        _ => {}
    }
    Ok(())
}

fn svc_param<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, k: u64, n: usize, nd: N) -> R {
    use std::fmt::Write;
    cx.be(&SV_K, b, o, 2)?; cx.be(&SV_L, b, o + 2, 2)?;
    b.bytes(o + 4, n)?;
    let (mut d, end) = (o + 4, o + 4 + n);
    let mut s = SV_K.lookup(k).map(String::from).unwrap_or_else(|| format!("key{k}"));
    macro_rules! val { ($($a:tt)*) => { if cx.full() { s.push(if s.contains('=') { ',' } else { '=' }); let _ = write!(s, $($a)*); } }; }
    match k {
        0 => while d < end { let v = cx.be(&SV_M, b, d, 2)?; val!("{}", SV_K.lookup(v).map(String::from).unwrap_or_else(|| format!("key{v}"))); d += 2; },
        1 => while d < end { let (v, l) = cstring(cx, &SV_AL, &SV_A, b, d)?; val!("{v}"); d += l; },
        3 => { let v = cx.be(&SV_PO, b, d, 2)?; val!("{v}"); }
        4 => while d < end { let v = std::net::Ipv4Addr::from(cx.ip4(&SV_4, b, d)?); val!("{v}"); d += 4; },
        6 => while d < end { let v = std::net::Ipv6Addr::from(cx.ip6(&SV_6, b, d)?); val!("{v}"); d += 16; },
        7 => { let v = cx.str(&SV_D, b, d, n)?; val!("{v}"); }
        32769 => { cx.bytes(&SV_O, b, d, n)?; }
        5 => {} // The ECH configuration list belongs to TLS.
        _ => { if n > 0 { let v = cx.bytes(&SV_V, b, d, n)?; val!("{}", hexstr(v)); } }
    }
    label!(cx, nd, "SvcParam: {s}");
    Ok(())
}

/// DNS Stateful Operations, RFC 8490.
fn dso<'a>(cx: &mut Cx<'a>, b: Buf<'a>, id: u64, resp: bool) -> R {
    let mut o = 12;
    if o < b.len() { cx.add(&DSO, b, o, b.len() - o, Value::None); }
    cx.open();
    while o < b.len() {
        let (t, n) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
        let k = cx.add(&DSO_TLV, b, o, 4 + n, Value::None);
        label!(cx, k, "DSO TLV: {}", DSO_T.lookup(t).unwrap_or("Unknown"));
        cx.open();
        cx.be(&DSO_T, b, o, 2)?; cx.be(&DSO_L, b, o + 2, 2)?;
        b.bytes(o + 4, n)?;
        match (t, n) {
            (1, _) => { cx.be(&DSO_KI, b, o + 4, 4)?; cx.be(&DSO_KV, b, o + 8, 4)?; }
            (2, _) => { cx.be(&DSO_RD, b, o + 4, 4)?; }
            (3, _) => { cx.bytes(&DSO_P, b, o + 4, n)?; }
            _ => { if n > 0 { cx.bytes(&DSO_D, b, o + 4, n)?; } }
        }
        cx.close();
        o += 4 + n;
    }
    cx.close();
    link(cx, id, resp);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nm(d: &[u8], o: usize) -> R<(String, usize, usize)> { let mut s = String::new(); let (l, n) = read_name(d, o, &mut s)?; Ok((if n == usize::MAX { LOOP.into() } else { s }, l, n)) }
    #[test] fn compression() {
        let d = b"\x03www\x07example\x00\x01a\xc0\x04";
        assert_eq!(nm(d, 0).unwrap(), ("www.example".into(), 13, 2));
        assert_eq!(nm(d, 13).unwrap(), ("a.example".into(), 4, 2));
        assert_eq!(nm(b"\0", 0).unwrap().0, "<Root>");
    }
    #[test] fn loops_and_short() {
        assert!(nm(b"\xc0\x00", 0).unwrap().0.contains("loops"));
        assert!(nm(b"\x01a\xc0\x00", 0).unwrap().1 == 4);
        assert!(nm(b"\xc0\x02\xc0\x00", 0).unwrap().0.contains("loops"));
        assert!(nm(b"\x05ab", 0).is_err() && nm(b"\xc0", 0).is_err() && nm(b"", 0).is_err() && nm(b"\xc0\xff", 0).is_err());
    }
    #[test] fn b32() { assert_eq!(base32hex(b"foobar"), "cpnmuoj1e8"); }
}
