//! ISAKMP/IKEv1 (RFC 2407-2409) and IKEv2 (RFC 7296) headers and cleartext payloads, with RFC 3948 UDP encapsulation.
use super::tls::Notes;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;
use std::collections::BTreeMap;
use std::sync::OnceLock;

type Tab = &'static [(u64, &'static str)];
const YN: (&str, &str) = ("True", "False");
const FMT: (&str, &str) = ("Type/Value (TV)", "Type/Length/Value (TLV)");
fields! {
    IKE = proto("isakmp", "Internet Security Association and Key Management Protocol", "ISAKMP");
    ENCAP = proto("udpencap", "UDP Encapsulation of IPsec Packets", "UDPENCAP");
    MARKER = none("udpencap.non_esp_marker", "Non-ESP Marker");
    KEEPALIVE = none("udpencap.nat_keepalive", "NAT-keepalive packet");
    ISPI = bytes("isakmp.ispi", "Initiator SPI");
    RSPI = bytes("isakmp.rspi", "Responder SPI");
    TYPEPAY = uint("isakmp.typepayload", "Payload").vals(PAYLOADS);
    NEXT = uint("isakmp.nextpayload", "Next payload").vals(PAYLOADS);
    CRIT = boolean("isakmp.criticalpayload", "Critical Bit").flag("Critical", "Not critical");
    RSVD7 = hex("isakmp.reserved7", "Reserved", 2);
    RSVD = bytes("isakmp.reserved", "Reserved");
    EXTRA = bytes("isakmp.extradata", "Extra data");
    DATAPAY = bytes("isakmp.datapayload", "Data Payload");
    VER = hex("isakmp.version", "Version", 2);
    MJ = hex("isakmp.mjver", "MjVer", 2);
    MN = hex("isakmp.mnver", "MnVer", 2);
    EXCH = uint("isakmp.exchangetype", "Exchange type").vals(EXCHANGES);
    FLAGS = hex("isakmp.flags", "Flags", 2);
    F_E = boolean("isakmp.flag_e", "Encryption").flag("Encrypted", "Not encrypted");
    F_C = boolean("isakmp.flag_c", "Commit").flag("Commit", "No commit");
    F_A = boolean("isakmp.flag_a", "Authentication").flag("Authentication", "No authentication");
    F_I = boolean("isakmp.flag_i", "Initiator").flag("Initiator", "Responder");
    F_V = boolean("isakmp.flag_v", "Version").flag("A higher version enabled", "No higher version");
    F_R = boolean("isakmp.flag_r", "Response").flag("Response", "Request");
    MID = hex("isakmp.messageid", "Message ID", 8);
    LEN = uint("isakmp.length", "Length");
    PLEN = uint("isakmp.payloadlength", "Payload length");
    DOI = uint("isakmp.sa.doi", "Domain of interpretation").vals(DOIS);
    SIT = bytes("isakmp.sa.situation", "Situation");
    SIT_I = boolean("isakmp.sa.situation.identity_only", "Identity Only").flag(YN.0, YN.1);
    SIT_S = boolean("isakmp.sa.situation.secrecy", "Secrecy").flag(YN.0, YN.1);
    SIT_N = boolean("isakmp.sa.situation.integrity", "Integrity").flag(YN.0, YN.1);
    P_NUM = uint("isakmp.prop.number", "Proposal number");
    P_PROTO = uint("isakmp.prop.protoid", "Protocol ID").vals(PROTO1);
    SPISZ = uint("isakmp.spisize", "SPI Size");
    P_TF = uint("isakmp.prop.transforms", "Proposal transforms");
    SPI = bytes("isakmp.spi", "SPI");
    T_NUM = uint("isakmp.trans.number", "Transform number");
    T_ID = uint("isakmp.trans.id", "Transform ID");
    TF_TYPE = uint("isakmp.tf.type", "Transform Type").vals(TF_TYPES);
    TF_ENCR = uint("isakmp.tf.id.encr", "Transform ID (ENCR)").vals(ENCR);
    TF_PRF = uint("isakmp.tf.id.prf", "Transform ID (PRF)").vals(PRF);
    TF_INTEG = uint("isakmp.tf.id.integ", "Transform ID (INTEG)").vals(INTEG);
    TF_KE = uint("isakmp.tf.id.dh", "Transform ID (KE)").vals(GROUPS);
    TF_ESN = uint("isakmp.tf.id.esn", "Transform ID (ESN)").vals(&[(0, "No Extended Sequence Numbers"), (1, "Extended Sequence Numbers")]);
    TF_ID = uint("isakmp.tf.id", "Transform ID");
    KE_GROUP = uint("isakmp.key_exchange.dh_group", "Key Exchange Method").vals(GROUPS);
    KE_DATA = bytes("isakmp.key_exchange.data", "Key Exchange Data");
    ID_TYPE = uint("isakmp.id.type", "ID type").vals(ID1);
    ID_PROTO = uint("isakmp.id.protoid", "Protocol ID").vals(IPPROTO);
    ID_PORT = uint("isakmp.id.port", "Port");
    ID_DATA = none("isakmp.id.data", "Identification Data:");
    ID_V4 = ipv4("isakmp.id.data.ipv4_addr", "ID_IPV4_ADDR");
    ID_FQDN = string("isakmp.id.data.fqdn", "ID_FQDN");
    ID_USER = string("isakmp.id.data.user_fqdn", "ID_FQDN");
    ID_V4NET = ipv4("isakmp.id.data.ipv4_subnet", "ID_IPV4_SUBNET");
    ID_V4A = ipv4("isakmp.id.data.ipv4_range_start", "ID_IPV4_RANGE (Start)");
    ID_V4B = ipv4("isakmp.id.data.ipv4_range_end", "ID_IPV4_RANGE (End)");
    ID_V6 = ipv6("isakmp.id.data.ipv6_addr", "ID_IPV6_ADDR");
    ID_V6NET = ipv6("isakmp.id.data.ipv6_subnet", "ID_IPV6A_ADDR_SUBNET");
    ID_V6A = ipv6("isakmp.id.data.ipv6_range_start", "ID_IPV6_ADDR_RANGE (Start)");
    ID_V6B = ipv6("isakmp.id.data.ipv6_range_end", "ID_IPV6_ADDR_RANGE (End)");
    ID_KEY = bytes("isakmp.id.data.key_id", "ID_KEY_ID");
    ID_DN = uint("isakmp.id.data.der_asn1_dn", "ID_DER_ASN1_DN");
    CERT_ENC = uint("isakmp.cert.encoding", "Certificate Encoding").vals(CERTS);
    CERT = none("isakmp.cert.data", "Certificate Data");
    CERT_HASH = bytes("isakmp.cert.x509.hash", "Hash");
    CERT_URL = string("isakmp.cert.x509.url", "URL");
    CR_TYPE = uint("isakmp.certreq.type", "Certificate Type").vals(CERTS);
    CR_SIG = uint("isakmp.ike.certreq.authority.sig", "Certificate Authority Signature");
    CR_DATA = bytes("isakmp.ike.certreq.authority", "Certificate Authority Data");
    HASH = bytes("isakmp.hash", "Hash DATA");
    SIG = bytes("isakmp.sig", "Signature DATA");
    NONCE = bytes("isakmp.nonce", "Nonce DATA");
    VID = bytes("isakmp.vid_bytes", "Vendor ID");
    VID_S = string("isakmp.vid_string", "Vendor ID");
    AUTH = uint("isakmp.auth.method", "Authentication Method").vals(AUTHS);
    AUTH_DATA = bytes("isakmp.auth.data", "Authentication Data");
    AUTH_ALEN = uint("isakmp.auth.data.sig.asn1.len", "ASN.1 Length");
    AUTH_ASN = bytes("isakmp.auth.data.sig.asn1.data", "ASN.1 Data");
    AUTH_SIG = bytes("isakmp.auth.data.sig.value", "Signature Value");
    N_DOI = uint("isakmp.notify.doi", "Domain of interpretation").vals(DOIS);
    N_PROTO = uint("isakmp.notify.protoid", "Protocol ID").vals(PROTO1);
    N_TYPE = uint("isakmp.notify.msgtype", "Notify Message Type").vals_fn(notify2);
    N_DATA = bytes("isakmp.notify.data", "Notification DATA");
    N_DPD = uint("isakmp.notify.data.dpd.are_you_there", "DPD ARE-YOU-THERE sequence");
    N_DPDA = uint("isakmp.notify.data.dpd.are_you_there_ack", "DPD ARE-YOU-THERE-ACK sequence");
    N_KE = uint("isakmp.notify.data.accepted_dh_group", "Accepted KE method").vals(GROUPS);
    N_CPI = uint("isakmp.notify.data.ipcomp.cpi", "IPCOMP CPI");
    N_COMP = uint("isakmp.notify.data.ipcomp.transform_id", "IPCOMP Transform ID").vals(&[(1, "OUI"), (2, "DEFLATE"), (3, "LZS"), (4, "LZJH")]);
    N_LIFE = uint("isakmp.notify.data.auth_lifetime", "Authentication Lifetime");
    N_GWT = uint("isakmp.notify.data.redirect.gw_ident.type", "Gateway Identity Type").vals(&[(1, "IPv4 address"), (2, "IPv6 address"), (3, "FQDN")]);
    N_GWL = uint("isakmp.notify.data.redirect.gw_ident.len", "Gateway Identity Length");
    N_GW4 = ipv4("isakmp.notify.data.redirect.new_resp_gw_ident.ipv4", "New Responder Gateway Identity (IPv4)");
    N_GW6 = ipv6("isakmp.notify.data.redirect.new_resp_gw_ident.ipv6", "New Responder Gateway Identity (IPv6)");
    N_GWN = string("isakmp.notify.data.redirect.new_resp_gw_ident.fqdn", "New Responder Gateway Identity (FQDN)");
    N_GWD = bytes("isakmp.notify.data.redirect.new_resp_gw_ident.data", "New Responder Gateway Identity (DATA)");
    N_OGW4 = ipv4("isakmp.notify.data.redirect.org_resp_gw_ident.ipv4", "Original Responder Gateway Identity (IPv4)");
    N_OGW6 = ipv6("isakmp.notify.data.redirect.org_resp_gw_ident.ipv6", "Original Responder Gateway Identity (IPv6)");
    N_OGWD = bytes("isakmp.notify.data.redirect.org_resp_gw_ident.data", "Original Responder Gateway Identity (DATA)");
    N_RNONCE = bytes("isakmp.notify.data.redirect.nonce_data", "Redirect Nonce Data");
    N_TKL = uint("isakmp.notify.data.ticket_opaque.lifetime", "TICKET OPAQUE Lifetime");
    N_TKD = bytes("isakmp.notify.data.ticket_opaque.data", "TICKET OPAQUE Data");
    N_QCD = bytes("isakmp.notify.data.qcd.token_secret_data", "Token Secret Data");
    N_HAN = hex("isakmp.notify.data.ha.nonce_data", "Nonce Data", 8);
    N_HAS = hex("isakmp.notify.data.ha.expected_send_req_message_id", "EXPECTED SEND REQ MESSAGE ID", 8);
    N_HAR = hex("isakmp.notify.data.ha.expected_recv_req_message_id", "EXPECTED RECV REQ MESSAGE ID", 8);
    N_HAD = bytes("isakmp.notify.data.ha.incoming_ipsec_sa_delta_value", "Incoming IPsec SA delta value");
    N_PWM = bytes("isakmp.notify.data.secure_password_methods", "Secure Password Methods");
    N_SIGH = uint("isakmp.notify.data.signature_hash_algorithms", "Supported Signature Hash Algorithm")
        .vals(&[(0, "RESERVED"), (1, "SHA1"), (2, "SHA2-256"), (3, "SHA2-384"), (4, "SHA2-512"), (5, "Identity"), (6, "STREEBOG_256"), (7, "STREEBOG_512")]);
    D_DOI = uint("isakmp.delete.doi", "Domain of interpretation").vals(DOIS);
    D_PROTO = uint("isakmp.delete.protoid", "Protocol ID").vals(PROTO1);
    D_NUM = uint("isakmp.spinum", "Number of SPIs");
    D_SPI = bytes("isakmp.delete.spi", "Delete SPI");
    NATD = bytes("isakmp.ike.nat_hash", "HASH of the address and port");
    NATOA4 = ipv4("isakmp.ike.nat_original_address_ipv4", "NAT Original IPv4 Address");
    NATOA6 = ipv6("isakmp.ike.nat_original_address_ipv6", "NAT Original IPv6 Address");
    NATK = none("isakmp.ike.nat_keepalive", "NAT Keepalive");
    TS_N = uint("isakmp.ts.number", "Number of Traffic Selectors");
    TS = none("isakmp.ts.data", "Traffic Selector");
    TS_TYPE = uint("isakmp.ts.type", "Traffic Selector Type").vals(TSTYPES);
    TS_PROTO = uint("isakmp.ts.protoid", "Protocol ID").vals(IPPROTO);
    TS_LEN = uint("isakmp.ts.selector_length", "Selector Length");
    TS_SP = uint("isakmp.ts.start_port", "Start Port");
    TS_EP = uint("isakmp.ts.end_port", "End Port");
    TS_S4 = ipv4("isakmp.ts.start_ipv4", "Starting Addr");
    TS_E4 = ipv4("isakmp.ts.end_ipv4", "Ending Addr");
    TS_S6 = ipv6("isakmp.ts.start_ipv6", "Starting Addr");
    TS_E6 = ipv6("isakmp.ts.end_ipv6", "Ending Addr");
    TS_SF = uint("isakmp.ts.start_fc", "Starting Addr");
    TS_EF = uint("isakmp.ts.end_fc", "Ending Addr");
    TS_SR = uint("isakmp.ts.start_r_ctl", "Starting R_CTL");
    TS_ER = uint("isakmp.ts.end_r_ctl", "Ending R_CTL");
    TS_ST = uint("isakmp.ts.start_type", "Starting Type");
    TS_ET = uint("isakmp.ts.end_type", "Ending Type");
    ENC = none("isakmp.enc.data", "Encrypted Data");
    FR_N = uint("isakmp.frag.number", "Fragment Number");
    FR_T = uint("isakmp.frag.total", "Total Fragments");
    CF_ID = hex("isakmp.frag.packetid", "Frag ID", 4);
    CF_SEQ = uint("isakmp.frag.seq", "Frag seq");
    CF_LAST = uint("isakmp.frag.last", "Frag last").vals(&[(0, "More fragments"), (1, "Last fragment")]);
    FRAGS = none("isakmp.fragments", "Message fragments");
    FRAG = framenum("isakmp.fragment", "Message fragment");
    FRAG_C = uint("isakmp.fragment.count", "Message fragment count");
    RE_LEN = uint("isakmp.reassembled.length", "Reassembled ISAKMP length");
    EAP = bytes("isakmp.eap.data", "EAP Message");
    GSPM = bytes("isakmp.gspm.data", "GSPM");
    SYMKEY = bytes("isakmp.symmetric_key", "symmetric key");
    SEQ = uint("isakmp.seq.seq", "Sequence Number");
    C_TYPE = uint("isakmp.cfg.type", "Type").vals(&[(0, "RESERVED"), (1, "CFG_REQUEST"), (2, "CFG_REPLY"), (3, "CFG_SET"), (4, "CFG_ACK")]);
    C_ID = uint("isakmp.cfg.identifier", "Identifier");
    // IKEv1 phase 1 attributes (RFC 2409 appendix A).
    A1 = none("isakmp.ike.attr", "IKE Attribute");
    A1_F = boolean("isakmp.ike.attr.format", "Format").flag(FMT.0, FMT.1);
    A1_T = uint("isakmp.ike.attr.type", "Type").vals_fn(ike_attr);
    A1_L = uint("isakmp.ike.attr.length", "Length");
    A1_V = bytes("isakmp.ike.attr.value", "Value");
    A1_ENC = uint("isakmp.ike.attr.encryption_algorithm", "Encryption Algorithm")
        .vals(&[(1, "DES-CBC"), (2, "IDEA-CBC"), (3, "BLOWFISH-CBC"), (4, "RC5-R16-B64-CBC"), (5, "3DES-CBC"), (6, "CAST-CBC"), (7, "AES-CBC"), (8, "CAMELLIA-CBC")]);
    A1_HASH = uint("isakmp.ike.attr.hash_algorithm", "HASH Algorithm").vals(&[(1, "MD5"), (2, "SHA"), (3, "TIGER"), (4, "SHA2-256"), (5, "SHA2-384"), (6, "SHA2-512")]);
    A1_AUTH = uint("isakmp.ike.attr.authentication_method", "Authentication Method").vals(AUTH1);
    A1_GD = uint("isakmp.ike.attr.group_description", "Group Description").vals(GROUPS);
    A1_GT = uint("isakmp.ike.attr.group_type", "Group Type").vals(&[(1, "MODP"), (2, "ECP"), (3, "EC2N")]);
    A1_GP = bytes("isakmp.ike.attr.group_prime", "Group Prime");
    A1_G1 = bytes("isakmp.ike.attr.group_generator_one", "Group Generator One");
    A1_G2 = bytes("isakmp.ike.attr.group_generator_two", "Group Generator Two");
    A1_CA = bytes("isakmp.ike.attr.group_curve_a", "Group Curve A");
    A1_CB = bytes("isakmp.ike.attr.group_curve_b", "Group Curve B");
    A1_LT = uint("isakmp.ike.attr.life_type", "Life Type").vals(LIFE);
    A1_LD = uint("isakmp.ike.attr.life_duration", "Life Duration");
    A1_LD8 = uint("isakmp.ike.attr.life_duration64", "Life Duration");
    A1_LDB = bytes("isakmp.ike.attr.life_duration_bytes", "Life Duration");
    A1_PRF = bytes("isakmp.ike.attr.prf", "PRF");
    A1_KL = uint("isakmp.ike.attr.key_length", "Key Length");
    A1_FS = bytes("isakmp.ike.attr.field_size", "Field Size");
    A1_GO = bytes("isakmp.ike.attr.group_order", "Group Order");
    // IPsec DOI attributes (RFC 2407 section 4.5).
    A2 = none("isakmp.ipsec.attr", "IPsec Attribute");
    A2_F = boolean("isakmp.ipsec.attr.format", "Format").flag(FMT.0, FMT.1);
    A2_T = uint("isakmp.ipsec.attr.type", "Type").vals_fn(ipsec_attr);
    A2_L = uint("isakmp.ipsec.attr.length", "Length");
    A2_V = bytes("isakmp.ipsec.attr.value", "Value");
    A2_LT = uint("isakmp.ipsec.attr.life_type", "Life Type").vals(LIFE);
    A2_LD = uint("isakmp.ipsec.attr.life_duration", "Life Duration");
    A2_LD8 = uint("isakmp.ipsec.attr.life_duration64", "Life Duration");
    A2_LDB = bytes("isakmp.ipsec.attr.life_duration_bytes", "Life Duration");
    A2_GD = uint("isakmp.ipsec.attr.group_description", "Group Description").vals(GROUPS);
    A2_EM = uint("isakmp.ipsec.attr.encap_mode", "Encapsulation Mode")
        .vals(&[(1, "Tunnel"), (2, "Transport"), (3, "UDP-Encapsulated-Tunnel"), (4, "UDP-Encapsulated-Transport"), (61443, "UDP-Encapsulated-Tunnel"), (61444, "UDP-Encapsulated-Transport")]);
    A2_AA = uint("isakmp.ipsec.attr.auth_algorithm", "Authentication Algorithm")
        .vals(&[(1, "HMAC-MD5"), (2, "HMAC-SHA"), (3, "DES-MAC"), (4, "KPDK"), (5, "HMAC-SHA2-256"), (6, "HMAC-SHA2-384"), (7, "HMAC-SHA2-512"), (8, "HMAC-RIPEMD"), (9, "AES-XCBC-MAC"), (10, "SIG-RSA"), (11, "AES-128-GMAC"), (12, "AES-192-GMAC"), (13, "AES-256-GMAC")]);
    A2_KL = uint("isakmp.ipsec.attr.key_length", "Key Length");
    A2_KR = uint("isakmp.ipsec.attr.key_rounds", "Key Rounds");
    A2_CD = uint("isakmp.ipsec.attr.cmpr_dict_size", "Compress Dictionary Size");
    A2_CA = bytes("isakmp.ipsec.attr.cmpr_algorithm", "Compress Private Algorithm");
    A2_ECN = uint("isakmp.ipsec.attr.ecn_tunnel", "ECN Tunnel").vals(&[(1, "Allowed"), (2, "Forbidden")]);
    A2_ESN = uint("isakmp.ipsec.attr.ext_seq_nbr", "Extended (64-bit) Sequence Number").vals(&[(1, "64-bit Sequence Number")]);
    A2_AKL = uint("isakmp.ipsec.attr.auth_key_length", "Authentication Key Length");
    A2_SEA = bytes("isakmp.ipsec.attr.sig_enco_algorithm", "Signature Encoding Algorithm");
    A2_AP = uint("isakmp.ipsec.attr.addr_preservation", "Address Preservation").vals(&[(1, "None"), (2, "Source-Only"), (3, "Destination-Only"), (4, "Source-And-Destination")]);
    A2_SD = uint("isakmp.ipsec.attr.sa_direction", "SA Direction").vals(&[(1, "Sender-Only"), (2, "Receiver-Only"), (3, "Symmetric")]);
    // IKEv2 transform attributes.
    A3 = none("isakmp.ike2.attr", "Transform Attribute");
    A3_F = boolean("isakmp.ike2.attr.format", "Format").flag(FMT.0, FMT.1);
    A3_T = uint("isakmp.ike2.attr.type", "Type").vals_fn(ike2_attr);
    A3_L = uint("isakmp.ike2.attr.length", "Length");
    A3_V = bytes("isakmp.ike2.attr.value", "Value");
    A3_KL = uint("isakmp.ike2.attr.key_length", "Key Length");
    // RESPONDER-LIFETIME notification attributes.
    A4 = none("isakmp.notify.data.resp_lifetime.ike.attr", "IKE Attribute");
    A4_F = boolean("isakmp.notify.data.resp_lifetime.ike.attr.format", "Format").flag(FMT.0, FMT.1);
    A4_T = uint("isakmp.notify.data.resp_lifetime.ike.attr.type", "Type").vals_fn(ike_attr);
    A4_L = uint("isakmp.notify.data.resp_lifetime.ike.attr.length", "Length");
    A4_V = bytes("isakmp.notify.data.resp_lifetime.ike.attr.value", "Value");
    A4_LT = uint("isakmp.notify.data.resp_lifetime.ike.attr.life_type", "Life Type").vals(LIFE);
    A4_LD = uint("isakmp.notify.data.resp_lifetime.ike.attr.life_duration", "Life Duration");
    A4_LD8 = uint("isakmp.notify.data.resp_lifetime.ike.attr.life_duration64", "Life Duration");
    A4_LDB = bytes("isakmp.notify.data.resp_lifetime.ike.attr.life_duration_bytes", "Life Duration");
    A5 = none("isakmp.notify.data.resp_lifetime.ipsec.attr", "IPsec Attribute");
    A5_F = boolean("isakmp.notify.data.resp_lifetime.ipsec.attr.format", "Format").flag(FMT.0, FMT.1);
    A5_T = uint("isakmp.notify.data.resp_lifetime.ipsec.attr.type", "Type").vals_fn(ipsec_attr);
    A5_L = uint("isakmp.notify.data.resp_lifetime.ipsec.attr.length", "Length");
    A5_V = bytes("isakmp.notify.data.resp_lifetime.ipsec.attr.value", "Value");
    A5_LT = uint("isakmp.notify.data.resp_lifetime.ipsec.attr.life_type", "Life Type").vals(LIFE);
    A5_LD = uint("isakmp.notify.data.resp_lifetime.ipsec.attr.life_duration", "Life Duration");
    A5_LD8 = uint("isakmp.notify.data.resp_lifetime.ipsec.attr.life_duration64", "Life Duration");
    A5_LDB = bytes("isakmp.notify.data.resp_lifetime.ipsec.attr.life_duration_bytes", "Life Duration");
    // Configuration attributes (RFC 7296 section 3.15.1, draft-dukes-ike-mode-cfg, draft-beaulieu-ike-xauth).
    CA = none("isakmp.cfg.attr", "Config Attribute");
    CA_F = boolean("isakmp.cfg.attr.format", "Format").flag(FMT.0, FMT.1);
    CA_T = uint("isakmp.cfg.attr.type", "Type").vals_fn(cfg_attr);
    CA_L = uint("isakmp.cfg.attr.length", "Length");
    CA_V = bytes("isakmp.cfg.attr.value", "Value");
    CA_IP4 = ipv4("isakmp.cfg.attr.internal_ip4_address", "INTERNAL IP4 ADDRESS");
    CA_MASK4 = ipv4("isakmp.cfg.attr.internal_ip4_netmask", "INTERNAL IP4 NETMASK");
    CA_DNS4 = ipv4("isakmp.cfg.attr.internal_ip4_dns", "INTERNAL IP4 DNS");
    CA_NB4 = ipv4("isakmp.cfg.attr.internal_ip4_nbns", "INTERNAL IP4 NBNS");
    CA_EXP = uint("isakmp.cfg.attr.internal_address_expiry", "INTERNAL ADDRESS EXPIRY (Secs)");
    CA_DH4 = ipv4("isakmp.cfg.attr.internal_ip4_dhcp", "INTERNAL IP4 DHCP");
    CA_APP = string("isakmp.cfg.attr.application_version", "APPLICATION VERSION");
    CA_IP6 = ipv6("isakmp.cfg.attr.internal_ip6_address", "INTERNAL IP6 ADDRESS");
    CA_IP6P = uint("isakmp.cfg.attr.internal_ip6_address.prefix", "INTERNAL IP6 ADDRESS (PREFIX)");
    CA_MASK6 = ipv6("isakmp.cfg.attr.internal_ip6_netmask", "INTERNAL IP6 NETMASK");
    CA_DNS6 = ipv6("isakmp.cfg.attr.internal_ip6_dns", "INTERNAL IP6 DNS");
    CA_NB6 = ipv6("isakmp.cfg.attr.internal_ip6_nbns", "INTERNAL IP6 NBNS");
    CA_DH6 = ipv6("isakmp.cfg.attr.internal_ip6_dhcp", "INTERNAL IP6 DHCP");
    CA_NET4 = ipv4("isakmp.cfg.attr.internal_ip4_subnet_ip", "INTERNAL IP4 SUBNET (IP)");
    CA_NET4M = ipv4("isakmp.cfg.attr.internal_ip4_subnet_netmask", "INTERNAL IP4 SUBNET (NETMASK)");
    CA_SUP = uint("isakmp.cfg.attr.supported_attributes", "SUPPORTED ATTRIBUTES");
    CA_NET6 = ipv6("isakmp.cfg.attr.internal_ip6_subnet_ip", "INTERNAL_IP6_SUBNET (IP)");
    CA_NET6P = uint("isakmp.cfg.attr.internal_ip6_subnet_prefix", "INTERNAL_IP6_SUBNET (PREFIX)");
    CA_LINK = uint("isakmp.cfg.attr.internal_ip6_link_interface", "INTERNAL_IP6_LINK (Link-Local Interface ID)");
    CA_LINKID = bytes("isakmp.cfg.attr.internal_ip6_link_id", "INTERNAL_IP6_LINK (IKEv2 Link ID)");
    CA_PFX = ipv6("isakmp.cfg.attr.internal_ip6_prefix_ip", "INTERNAL_IP6_PREFIX (IP)");
    CA_PFXL = uint("isakmp.cfg.attr.internal_ip6_prefix_length", "INTERNAL_IP6_PREFIX (Length)");
    CA_PC4 = ipv4("isakmp.cfg.attr.p_cscf_ip4_address", "P_CSCF_IP4_ADDRESS (IP)");
    CA_PC6 = ipv6("isakmp.cfg.attr.p_cscf_ip6_address", "P_CSCF_IP6_ADDRESS (IP)");
    CA_XT = uint("isakmp.cfg.attr.xauth.type", "XAUTH TYPE").vals(&[(0, "Generic"), (1, "RADIUS-CHAP"), (2, "OTP"), (3, "S/KEY")]);
    CA_XU = string("isakmp.cfg.attr.xauth.user_name", "XAUTH USER NAME");
    CA_XP = string("isakmp.cfg.attr.xauth.user_password", "XAUTH USER PASSWORD");
    CA_XC = string("isakmp.cfg.attr.xauth.passcode", "XAUTH PASSCODE");
    CA_XM = string("isakmp.cfg.attr.xauth.message", "XAUTH MESSAGE");
    CA_XH = string("isakmp.cfg.attr.xauth.challenge", "XAUTH CHALLENGE");
    CA_XD = string("isakmp.cfg.attr.xauth.domain", "XAUTH DOMAIN");
    CA_XS = uint("isakmp.cfg.attr.xauth.status", "XAUTH STATUS").vals(&[(0, "Fail"), (1, "Success")]);
    CA_XN = string("isakmp.cfg.attr.xauth.next_pin", "XAUTH TYPE");
    CA_XA = string("isakmp.cfg.attr.xauth.answer", "XAUTH ANSWER");
    CA_UB = string("isakmp.cfg.attr.unity.banner", "UNITY BANNER");
    CA_UD = string("isakmp.cfg.attr.unity.def_domain", "UNITY DEF DOMAIN");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&IKE, isakmp).on(&[On(Udp, 500), On(Tcp, 500)]).decoder(|| Box::<Dec>::default()),
    Dissector::new(&ENCAP, encap).on(&[On(Udp, 4500)]).decoder(|| Box::new(Dec { marker: true, ..Dec::default() })),
] };

// RFC 2408 section 3.1, RFC 6407, RFC 7296 section 3.2 and the IANA ikev2-parameters registry.
const PAYLOADS: Tab = &[(0, "NONE / No Next Payload"), (1, "Security Association"), (2, "Proposal"), (3, "Transform"), (4, "Key Exchange"), (5, "Identification"), (6, "Certificate"), (7, "Certificate Request"), (8, "Hash"), (9, "Signature"),
    (10, "Nonce"), (11, "Notification"), (12, "Delete"), (13, "Vendor ID"), (14, "Attributes"), (15, "SA KEK Payload"), (16, "SA TEK Payload"), (17, "Key Download"), (18, "Sequence Number"), (19, "Proof of Possession"), (20, "NAT-D (RFC 3947)"),
    (21, "NAT-OA (RFC 3947)"), (22, "Group Associated Policy"), (33, "Security Association"), (34, "Key Exchange"), (35, "Identification - Initiator"), (36, "Identification - Responder"), (37, "Certificate"), (38, "Certificate Request"),
    (39, "Authentication"), (40, "Nonce"), (41, "Notify"), (42, "Delete"), (43, "Vendor ID"), (44, "Traffic Selector - Initiator"), (45, "Traffic Selector - Responder"), (46, "Encrypted and Authenticated"), (47, "Configuration"),
    (48, "Extensible Authentication"), (49, "Generic Secure Password Method"), (50, "Group Identification"), (51, "Group Security Association"), (52, "Key Download"), (53, "Encrypted and Authenticated Fragment"),
    (128, "Symmetric-key"), (130, "NAT-D (draft-ietf-ipsec-nat-t-ike-01 to 03)"), (131, "NAT-OA (draft-ietf-ipsec-nat-t-ike-01 to 03)"), (132, "Cisco-Fragmentation")];
const EXCHANGES: Tab = &[(0, "NONE"), (1, "Base"), (2, "Identity Protection (Main Mode)"), (3, "Authentication Only"), (4, "Aggressive"), (5, "Informational"), (6, "Transaction (Config Mode)"), (32, "Quick Mode"), (33, "New Group Mode"),
    (34, "IKE_SA_INIT"), (35, "IKE_AUTH"), (36, "CREATE_CHILD_SA"), (37, "INFORMATIONAL"), (38, "IKE_SESSION_RESUME"), (39, "GSA_AUTH"), (40, "GSA_REGISTRATION"), (41, "GSA_REKEY"), (43, "IKE_INTERMEDIATE"), (44, "IKE_FOLLOWUP_KE")];
const DOIS: Tab = &[(0, "ISAKMP"), (1, "IPSEC"), (2, "GDOI")];
const PROTO1: Tab = &[(0, "RESERVED"), (1, "ISAKMP"), (2, "IPSEC_AH"), (3, "IPSEC_ESP"), (4, "IPCOMP")];
const PROTO2: Tab = &[(0, "RESERVED"), (1, "IKE"), (2, "AH"), (3, "ESP"), (4, "FC_ESP_HEADER"), (5, "FC_CT_AUTHENTICATION")];
const IPPROTO: Tab = &[(0, "Unused"), (1, "ICMP"), (2, "IGMP"), (4, "IPIP"), (6, "TCP"), (17, "UDP"), (41, "IPv6"), (47, "GRE"), (50, "ESP"), (51, "AH"), (58, "ICMPv6"), (89, "OSPF"), (115, "L2TP"), (132, "SCTP")];
const TF_TYPES: Tab = &[(1, "Encryption Algorithm (ENCR)"), (2, "Pseudo-random Function (PRF)"), (3, "Integrity Algorithm (INTEG)"), (4, "Key Exchange Method (KE)"), (5, "Extended Sequence Numbers (ESN)"),
    (6, "Additional Key Exchange 1"), (7, "Additional Key Exchange 2"), (8, "Additional Key Exchange 3"), (9, "Additional Key Exchange 4"), (10, "Additional Key Exchange 5"), (11, "Additional Key Exchange 6"), (12, "Additional Key Exchange 7")];
const ENCR: Tab = &[(1, "ENCR_DES_IV64"), (2, "ENCR_DES"), (3, "ENCR_3DES"), (4, "ENCR_RC5"), (5, "ENCR_IDEA"), (6, "ENCR_CAST"), (7, "ENCR_BLOWFISH"), (8, "ENCR_3IDEA"), (9, "ENCR_DES_IV32"), (11, "ENCR_NULL"), (12, "ENCR_AES_CBC"), (13, "ENCR_AES_CTR"),
    (14, "AES-CCM with a 8 octet ICV"), (15, "AES-CCM with a 12 octet ICV"), (16, "AES-CCM with a 16 octet ICV"), (18, "AES-GCM with a 8 octet ICV"), (19, "AES-GCM with a 12 octet ICV"), (20, "AES-GCM with a 16 octet ICV"), (21, "ENCR_NULL_AUTH_AES_GMAC"),
    (23, "ENCR_CAMELLIA_CBC"), (24, "ENCR_CAMELLIA_CTR"), (25, "ENCR_CAMELLIA_CCM_8"), (26, "ENCR_CAMELLIA_CCM_12"), (27, "ENCR_CAMELLIA_CCM_16"), (28, "ENCR_CHACHA20_POLY1305"), (29, "ENCR_AES_CCM_8_IIV"), (30, "ENCR_AES_GCM_16_IIV"),
    (31, "ENCR_CHACHA20_POLY1305_IIV"), (32, "ENCR_KUZNYECHIK_MGM_KTREE"), (33, "ENCR_MAGMA_MGM_KTREE"), (34, "ENCR_KUZNYECHIK_MGM_MAC_KTREE"), (35, "ENCR_MAGMA_MGM_MAC_KTREE")];
const PRF: Tab = &[(1, "PRF_HMAC_MD5"), (2, "PRF_HMAC_SHA1"), (3, "PRF_HMAC_TIGER"), (4, "PRF_AES128_XCBC"), (5, "PRF_HMAC_SHA2_256"), (6, "PRF_HMAC_SHA2_384"), (7, "PRF_HMAC_SHA2_512"), (8, "PRF_AES128_CMAC"), (9, "PRF_HMAC_STREEBOG_512")];
const INTEG: Tab = &[(0, "NONE"), (1, "AUTH_HMAC_MD5_96"), (2, "AUTH_HMAC_SHA1_96"), (3, "AUTH_DES_MAC"), (4, "AUTH_KPDK_MD5"), (5, "AUTH_AES_XCBC_96"), (6, "AUTH_HMAC_MD5_128"), (7, "AUTH_HMAC_SHA1_160"), (8, "AUTH_AES_CMAC_96"),
    (9, "AUTH_AES_128_GMAC"), (10, "AUTH_AES_192_GMAC"), (11, "AUTH_AES_256_GMAC"), (12, "AUTH_HMAC_SHA2_256_128"), (13, "AUTH_HMAC_SHA2_384_192"), (14, "AUTH_HMAC_SHA2_512_256")];
const GROUPS: Tab = &[(0, "NONE"), (1, "Default 768-bit MODP group"), (2, "Alternate 1024-bit MODP group"), (3, "EC2N group on GP[2^155] group"), (4, "EC2N group on GP[2^185] group"), (5, "1536 bit MODP group"), (14, "2048 bit MODP group"), (15, "3072 bit MODP group"),
    (16, "4096 bit MODP group"), (17, "6144 bit MODP group"), (18, "8192 bit MODP group"), (19, "256-bit random ECP group"), (20, "384-bit random ECP group"), (21, "521-bit random ECP group"), (22, "1024-bit MODP Group with 160-bit Prime Order Subgroup"),
    (23, "2048-bit MODP Group with 224-bit Prime Order Subgroup"), (24, "2048-bit MODP Group with 256-bit Prime Order Subgroup"), (25, "192-bit Random ECP Group"), (26, "224-bit Random ECP Group"), (27, "brainpoolP224r1"), (28, "brainpoolP256r1"),
    (29, "brainpoolP384r1"), (30, "brainpoolP512r1"), (31, "Curve25519"), (32, "Curve448"), (33, "GOST3410_2012_256"), (34, "GOST3410_2012_512"), (35, "ml-kem-512"), (36, "ml-kem-768"), (37, "ml-kem-1024")];
const AUTH1: Tab = &[(1, "Pre-shared key"), (2, "DSS signatures"), (3, "RSA signatures"), (4, "Encryption with RSA"), (5, "Revised encryption with RSA"), (9, "ECDSA with SHA-256 on the P-256 curve"), (10, "ECDSA with SHA-384 on the P-384 curve"),
    (11, "ECDSA with SHA-512 on the P-521 curve"), (64221, "HybridInitRSA"), (64222, "HybridRespRSA"), (64223, "HybridInitDSS"), (64224, "HybridRespDSS"), (65001, "XAUTHInitPreShared"), (65002, "XAUTHRespPreShared"), (65003, "XAUTHInitDSS"),
    (65004, "XAUTHRespDSS"), (65005, "XAUTHInitRSA"), (65006, "XAUTHRespRSA"), (65007, "XAUTHInitRSAEncryption"), (65008, "XAUTHRespRSAEncryption"), (65009, "XAUTHInitRSARevisedEncryption"), (65010, "XAUTHRespRSARevisedEncryption")];
const AUTHS: Tab = &[(1, "RSA Digital Signature"), (2, "Shared Key Message Integrity Code"), (3, "DSS Digital Signature"), (9, "ECDSA with SHA-256 on the P-256 curve"), (10, "ECDSA with SHA-384 on the P-384 curve"), (11, "ECDSA with SHA-512 on the P-521 curve"),
    (12, "Generic Secure Password Authentication Method"), (13, "NULL Authentication"), (14, "Digital Signature")];
const LIFE: Tab = &[(1, "Seconds"), (2, "Kilobytes")];
const ID1: Tab = &[(1, "IPV4_ADDR"), (2, "FQDN"), (3, "USER_FQDN"), (4, "IPV4_ADDR_SUBNET"), (5, "IPV6_ADDR"), (6, "IPV6_ADDR_SUBNET"), (7, "IPV4_ADDR_RANGE"), (8, "IPV6_ADDR_RANGE"), (9, "DER_ASN1_DN"), (10, "DER_ASN1_GN"), (11, "KEY_ID")];
const ID2: Tab = &[(1, "IPV4_ADDR"), (2, "FQDN"), (3, "RFC822_ADDR"), (5, "IPV6_ADDR"), (9, "DER_ASN1_DN"), (10, "DER_ASN1_GN"), (11, "KEY_ID"), (4, "Unassigned"), (12, "FC_NAME"), (13, "NULL")];
const CERTS: Tab = &[(0, "NONE"), (1, "PKCS #7 wrapped X.509 certificate"), (2, "PGP Certificate"), (3, "DNS Signed Key"), (4, "X.509 Certificate - Signature"), (5, "X.509 Certificate - Key Exchange"), (6, "Kerberos Tokens"), (7, "Certificate Revocation List (CRL)"),
    (8, "Authority Revocation List (ARL)"), (9, "SPKI Certificate"), (10, "X.509 Certificate - Attribute"), (11, "Raw RSA Key"), (12, "Hash and URL of X.509 certificate"), (13, "Hash and URL of X.509 bundle"), (14, "OCSP Content"), (15, "Raw Public Key")];
const TSTYPES: Tab = &[(7, "TS_IPV4_ADDR_RANGE"), (8, "TS_IPV6_ADDR_RANGE"), (9, "TS_FC_ADDR_RANGE"), (10, "TS_SECLABEL")];
const TF1_ESP: Tab = &[(1, "DES-IV64"), (2, "DES"), (3, "3DES"), (4, "RC5"), (5, "IDEA"), (6, "CAST"), (7, "BLOWFISH"), (8, "3IDEA"), (9, "DES-IV32"), (10, "RC4"), (11, "NULL"), (12, "AES"), (13, "AES-CTR"), (14, "AES-CCM_8"), (15, "AES-CCM_12"), (16, "AES-CCM_16"),
    (18, "AES-GCM_8"), (19, "AES-GCM_12"), (20, "AES-GCM_16"), (21, "SEED_CBC"), (22, "CAMELLIA"), (23, "NULL_AUTH_AES-GMAC")];
const TF1_AH: Tab = &[(2, "MD5"), (3, "SHA"), (4, "DES"), (5, "SHA2-256"), (6, "SHA2-384"), (7, "SHA2-512"), (8, "RIPEMD"), (9, "AES-XCBC-MAC"), (10, "RSA"), (11, "AES-128-GMAC"), (12, "AES-192-GMAC"), (13, "AES-256-GMAC")];
const TF1_COMP: Tab = &[(1, "OUI"), (2, "DEFLATE"), (3, "LZS"), (4, "LZJH")];
const NOTIFY1: Tab = &[(1, "INVALID-PAYLOAD-TYPE"), (2, "DOI-NOT-SUPPORTED"), (3, "SITUATION-NOT-SUPPORTED"), (4, "INVALID-COOKIE"), (5, "INVALID-MAJOR-VERSION"), (6, "INVALID-MINOR-VERSION"), (7, "INVALID-EXCHANGE-TYPE"), (8, "INVALID-FLAGS"),
    (9, "INVALID-MESSAGE-ID"), (10, "INVALID-PROTOCOL-ID"), (11, "INVALID-SPI"), (12, "INVALID-TRANSFORM-ID"), (13, "ATTRIBUTES-NOT-SUPPORTED"), (14, "NO-PROPOSAL-CHOSEN"), (15, "BAD-PROPOSAL-SYNTAX"), (16, "PAYLOAD-MALFORMED"), (17, "INVALID-KEY-INFORMATION"),
    (18, "INVALID-ID-INFORMATION"), (19, "INVALID-CERT-ENCODING"), (20, "INVALID-CERTIFICATE"), (21, "CERT-TYPE-UNSUPPORTED"), (22, "INVALID-CERT-AUTHORITY"), (23, "INVALID-HASH-INFORMATION"), (24, "AUTHENTICATION-FAILED"), (25, "INVALID-SIGNATURE"),
    (26, "ADDRESS-NOTIFICATION"), (27, "NOTIFY-SA-LIFETIME"), (28, "CERTIFICATE-UNAVAILABLE"), (29, "UNSUPPORTED-EXCHANGE-TYPE"), (30, "UNEQUAL-PAYLOAD-LENGTHS"), (16384, "CONNECTED"), (24576, "RESPONDER-LIFETIME"), (24577, "REPLAY-STATUS"), (24578, "INITIAL-CONTACT"),
    (36136, "R-U-THERE"), (36137, "R-U-THERE-ACK")];
const NOTIFY2_ERR: Tab = &[(1, "UNSUPPORTED_CRITICAL_PAYLOAD"), (4, "INVALID_IKE_SPI"), (5, "INVALID_MAJOR_VERSION"), (7, "INVALID_SYNTAX"), (9, "INVALID_MESSAGE_ID"), (11, "INVALID_SPI"), (14, "NO_PROPOSAL_CHOSEN"), (17, "INVALID_KE_PAYLOAD"),
    (24, "AUTHENTICATION_FAILED"), (34, "SINGLE_PAIR_REQUIRED"), (35, "NO_ADDITIONAL_SAS"), (36, "INTERNAL_ADDRESS_FAILURE"), (37, "FAILED_CP_REQUIRED"), (38, "TS_UNACCEPTABLE"), (39, "INVALID_SELECTORS"), (40, "UNACCEPTABLE_ADDRESSES"),
    (41, "UNEXPECTED_NAT_DETECTED"), (42, "USE_ASSIGNED_HoA"), (43, "TEMPORARY_FAILURE"), (44, "CHILD_SA_NOT_FOUND"), (45, "INVALID_GROUP_ID"), (46, "AUTHORIZATION_FAILED"), (47, "STATE_NOT_FOUND"), (48, "TS_MAX_QUEUE"), (49, "REGISTRATION_FAILED")];
/// Status types, numbered upwards from 16384.
const NOTIFY2_ST: &[&str] = &["INITIAL_CONTACT", "SET_WINDOW_SIZE", "ADDITIONAL_TS_POSSIBLE", "IPCOMP_SUPPORTED", "NAT_DETECTION_SOURCE_IP", "NAT_DETECTION_DESTINATION_IP", "COOKIE", "USE_TRANSPORT_MODE", "HTTP_CERT_LOOKUP_SUPPORTED", "REKEY_SA",
    "ESP_TFC_PADDING_NOT_SUPPORTED", "NON_FIRST_FRAGMENTS_ALSO", "MOBIKE_SUPPORTED", "ADDITIONAL_IP4_ADDRESS", "ADDITIONAL_IP6_ADDRESS", "NO_ADDITIONAL_ADDRESSES", "UPDATE_SA_ADDRESSES", "COOKIE2", "NO_NATS_ALLOWED", "AUTH_LIFETIME", "MULTIPLE_AUTH_SUPPORTED",
    "ANOTHER_AUTH_FOLLOWS", "REDIRECT_SUPPORTED", "REDIRECT", "REDIRECTED_FROM", "TICKET_LT_OPAQUE", "TICKET_REQUEST", "TICKET_ACK", "TICKET_NACK", "TICKET_OPAQUE", "LINK_ID", "USE_WESP_MODE", "ROHC_SUPPORTED", "EAP_ONLY_AUTHENTICATION",
    "CHILDLESS_IKEV2_SUPPORTED", "QUICK_CRASH_DETECTION", "IKEV2_MESSAGE_ID_SYNC_SUPPORTED", "IPSEC_REPLAY_COUNTER_SYNC_SUPPORTED", "IKEV2_MESSAGE_ID_SYNC", "IPSEC_REPLAY_COUNTER_SYNC", "SECURE_PASSWORD_METHODS", "PSK_PERSIST", "PSK_CONFIRM", "ERX_SUPPORTED",
    "IFOM_CAPABILITY", "GROUP_SENDER", "IKEV2_FRAGMENTATION_SUPPORTED", "SIGNATURE_HASH_ALGORITHMS", "CLONE_IKE_SA_SUPPORTED", "CLONE_IKE_SA", "PUZZLE", "USE_PPK", "PPK_IDENTITY", "NO_PPK_AUTH", "INTERMEDIATE_EXCHANGE_SUPPORTED", "IP4_ALLOWED", "IP6_ALLOWED",
    "ADDITIONAL_KEY_EXCHANGE", "USE_AGGFRAG", "SUPPORTED_AUTH_METHODS", "SA_RESOURCE_INFO", "USE_PPK_INT", "PPK_IDENTITY_KEY", "IKE_SA_INIT_FULL_TRANSCRIPT_AUTH", "CHILD_SA_PFS_INFO_SUPPORTED", "OPTIMIZED_REKEY_SUPPORTED", "OPTIMIZED_REKEY"];

fn find(t: Tab, v: u64) -> Option<&'static str> { t.iter().find(|e| e.0 == v).map(|e| e.1) }
fn notify2(v: u64) -> Option<&'static str> {
    if let Some(n) = v.checked_sub(16384).and_then(|i| NOTIFY2_ST.get(i as usize)) { return Some(n); }
    find(NOTIFY2_ERR, v).or(match v { 8192..=16383 | 40960..=65535 => Some("Private Use"), 0..=8191 => Some("RESERVED"), _ => Some("Unassigned") })
}
fn ike_attr(v: u64) -> Option<&'static str> {
    const N: &[&str] = &["Encryption-Algorithm", "Hash-Algorithm", "Authentication-Method", "Group-Description", "Group-Type", "Group-Prime", "Group-Generator-One", "Group-Generator-Two", "Group-Curve-A", "Group-Curve-B", "Life-Type", "Life-Duration", "PRF",
        "Key-Length", "Field-Size", "Group-Order"];
    N.get((v as usize).wrapping_sub(1)).copied().or(Some(if v < 16384 { "Unassigned (Future use)" } else { "Private Use" }))
}
fn ipsec_attr(v: u64) -> Option<&'static str> {
    const N: &[&str] = &["SA-Life-Type", "SA-Life-Duration", "Group-Description", "Encapsulation-Mode", "Authentication-Algorithm", "Key-Length", "Key-Rounds", "Compress-Dictionary-Size", "Compress-Private-Algorithm", "ECN Tunnel", "Extended (64-bit) Sequence Number",
        "Authentication Key Length", "Signature Encoding Algorithm", "Address Preservation", "SA Direction"];
    N.get((v as usize).wrapping_sub(1)).copied().or(Some(if v < 32001 { "Unassigned (Future use)" } else { "Private use" }))
}
fn ike2_attr(v: u64) -> Option<&'static str> { Some(match v { 14 => "Key Length", 0..=17 => "Reserved", 18..=16383 => "Unassigned (Future use)", _ => "Private use" }) }
fn cfg_attr(v: u64) -> Option<&'static str> {
    const N: &[&str] = &["RESERVED", "INTERNAL_IP4_ADDRESS", "INTERNAL_IP4_NETMASK", "INTERNAL_IP4_DNS", "INTERNAL_IP4_NBNS", "INTERNAL_ADDRESS_EXPIRY", "INTERNAL_IP4_DHCP", "APPLICATION_VERSION", "INTERNAL_IP6_ADDRESS", "INTERNAL_IP6_NETMASK", "INTERNAL_IP6_DNS",
        "INTERNAL_IP6_NBNS", "INTERNAL_IP6_DHCP", "INTERNAL_IP4_SUBNET", "SUPPORTED_ATTRIBUTES", "INTERNAL_IP6_SUBNET", "MIP6_HOME_PREFIX", "INTERNAL_IP6_LINK", "INTERNAL_IP6_PREFIX", "HOME_AGENT_ADDRESS", "P_CSCF_IP4_ADDRESS", "P_CSCF_IP6_ADDRESS"];
    const X: &[&str] = &["XAUTH_TYPE", "XAUTH_USER_NAME", "XAUTH_USER_PASSWORD", "XAUTH_PASSCODE", "XAUTH_MESSAGE", "XAUTH_CHALLENGE", "XAUTH_DOMAIN", "XAUTH_STATUS", "XAUTH_NEXT_PIN", "XAUTH_ANSWER"];
    const U: &[&str] = &["UNITY_BANNER", "UNITY_SAVE_PASSWD", "UNITY_DEF_DOMAIN", "UNITY_SPLIT_DNS", "UNITY_SPLIT_INCLUDE", "UNITY_NATT_PORT", "UNITY_SPLIT_EXCLUDE", "UNITY_PFS", "UNITY_FW_TYPE", "UNITY_BACKUP_SERVERS", "UNITY_DDNS_HOSTNAME"];
    let at = |t: &[&'static str], b: u64| v.checked_sub(b).and_then(|i| t.get(i as usize).copied());
    at(N, 0).or_else(|| at(X, 16520)).or_else(|| at(U, 28672)).or(Some(if v < 16384 { "RESERVED TO IANA" } else { "PRIVATE USE" }))
}

/// Replaces the label of the node just added.
macro_rules! relabel { ($cx:expr, $($a:tt)*) => { if let Some(i) = $cx.nodes.len().checked_sub(1) { label!($cx, i, $($a)*); } }; }

/// Names a vendor ID, most of which are MD5 digests of a published phrase.
fn vendor(d: &[u8]) -> &'static str {
    static T: OnceLock<Vec<(String, &str)>> = OnceLock::new();
    let t = T.get_or_init(|| [("RFC 3947", "RFC 3947 Negotiation of NAT-Traversal in the IKE"), ("FRAGMENTATION", "Cisco Fragmentation"), ("MS NT5 ISAKMPOAKLEY", "MS NT5 ISAKMPOAKLEY"),
        ("draft-stenberg-ipsec-nat-traversal-01", ""), ("draft-stenberg-ipsec-nat-traversal-02", ""), ("draft-ietf-ipsec-nat-t-ike", ""), ("draft-ietf-ipsec-nat-t-ike-00", ""), ("draft-ietf-ipsec-nat-t-ike-01", ""), ("draft-ietf-ipsec-nat-t-ike-02", ""),
        ("draft-ietf-ipsec-nat-t-ike-02\n", "draft-ietf-ipsec-nat-t-ike-02\\n"), ("draft-ietf-ipsec-nat-t-ike-03", ""), ("draft-ietf-ipsec-nat-t-ike-04", ""), ("draft-ietf-ipsec-nat-t-ike-05", ""), ("draft-ietf-ipsec-nat-t-ike-06", ""),
        ("draft-ietf-ipsec-nat-t-ike-07", ""), ("draft-ietf-ipsec-nat-t-ike-08", "")].iter().map(|(p, n)| (super::crypt::md5_hex(p.as_bytes()), if n.is_empty() { *p } else { *n }))
        // CISCO-UNITY ends in its version; XAUTH and DPD are fixed by their drafts and RFC 3706.
        .chain([(super::crypt::md5_hex(b"CISCO-UNITY")[..28].to_string(), "CISCO-UNITY"), ("09002689dfd6b712".into(), "XAUTH"), ("afcad71368a1f1c96b8696fc77570100".into(), "RFC 3706 DPD (Dead Peer Detection)")]).collect());
    let h = hexstr(d);
    t.iter().find(|e| h.starts_with(&e.0)).map_or("Unknown Vendor ID", |e| e.1)
}

super::tls::notes! { M_DATA M_PART }
/// Reassembles Cisco message fragments, and frames IKE over TCP by its own length field.
#[derive(Default)]
struct Dec { marker: bool, parts: BTreeMap<(u8, u16), Parts> }
#[derive(Default)]
struct Parts { got: BTreeMap<u8, (u32, Vec<u8>)>, last: u8 }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if !cx.datagram {
            if d.len() < 28 { return Frame::Need(28); }
            let n = u32::from_be_bytes([d[24], d[25], d[26], d[27]]) as usize;
            if !matches!(d[17] >> 4, 1 | 2) || !(28..=0x10_0000).contains(&n) { return Frame::Reject; }
            return Frame::Pdu(n);
        }
        let m = if self.marker { if d.len() < 4 || d[..4] != [0; 4] { return Frame::Pdu(d.len()); } &d[4..] } else { d };
        if m.len() >= 36 && m[16] == 132 && m[17] >> 4 == 1 {
            let n = (u16::from_be_bytes([m[30], m[31]]) as usize).min(m.len() - 28);
            if n > 8 {
                let key = (cx.dir, u16::from_be_bytes([m[32], m[33]]));
                if self.parts.len() >= 64 { self.parts.clear(); }
                let p = self.parts.entry(key).or_default();
                p.got.insert(m[34], (cx.pkt + 1, m[36..28 + n].to_vec()));
                if m[35] & 1 == 1 { p.last = m[34]; }
                if p.last > 0 && (1..=p.last).all(|i| p.got.contains_key(&i)) {
                    let p = self.parts.remove(&key).unwrap_or_default();
                    let mut v = vec![];
                    for (_, (f, b)) in p.got.range(..=p.last).filter(|e| *e.0 > 0) { cx.meta.note(&M_PART, Val::U((*f as u64) << 32 | b.len() as u64)); v.extend_from_slice(b); }
                    cx.meta.note(&M_DATA, Val::Y(v.into()));
                }
            }
        }
        Frame::Pdu(d.len())
    }
}

fn encap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&ENCAP, b, b.len().min(4));
    if b.len() == 1 && b.u8(0)? == 0xff { cx.add(&KEEPALIVE, b, 0, 1, Value::None); info!(cx, "NAT-keepalive"); return Ok(()); }
    if b.be32(0)? == 0 { cx.add(&MARKER, b, 0, 4, Value::None); cx.call(isakmp, b.at(4)); }
    else if !cx.call_named("esp", b) { cx.data(b); }
    Ok(())
}
fn isakmp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() == 1 && b.u8(0)? == 0xff { cx.layer(&IKE, b, 1); cx.add(&NATK, b, 0, 1, Value::None); info!(cx, ""); return Ok(()); }
    if b.len() < 28 || !matches!(b.u8(17)? >> 4, 1 | 2) { cx.data(b); return Ok(()); }
    let notes = Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    info!(cx, "");
    message(cx, b, notes, 0)
}
/// One whole message; `deep` counts the reassembled messages around it.
fn message<'a>(cx: &mut Cx<'a>, b: Buf<'a>, notes: Notes<'a>, deep: u8) -> R {
    let n = b.be32(24)? as usize;
    cx.layer(&IKE, b, b.len());
    cx.bytes(&ISPI, b, 0, 8)?; cx.bytes(&RSPI, b, 8, 8)?;
    let np = cx.be(&NEXT, b, 16, 1)? as u8;
    let (v, fl) = (b.u8(17)?, b.u8(19)?);
    cx.be(&VER, b, 17, 1)?;
    relabel!(cx, "Version: {}.{}", v >> 4, v & 15);
    cx.open();
    for (f, m) in [(&MJ, 0xf0), (&MN, 0x0f)] { let x = cx.bits(f, b, 17, 1, m)?; relabel!(cx, "{}: 0x{x:x}", f.label); }
    cx.close();
    let two = v >> 4 == 2;
    let ex = cx.be(&EXCH, b, 18, 1)?;
    let f = cx.add(&FLAGS, b, 19, 1, Value::U(fl as u64));
    let mid = b.be32(20)?;
    let name = EXCH.lookup(ex).unwrap_or("Unknown");
    let (who, what) = (if fl & 8 != 0 { "Initiator" } else { "Responder" }, if fl & 32 != 0 { "Response" } else { "Request" });
    cx.open();
    if two {
        label!(cx, f, "Flags: 0x{fl:02x} ({who}, {}, {what})", if fl & 16 != 0 { "A higher version enabled" } else { "No higher version" });
        cx.flags(b, 19, 1, &[(&F_I, 8), (&F_V, 16), (&F_R, 32)])?;
        info_add!(cx, "{name} MID={mid:02} {who} {what}");
    } else { cx.flags(b, 19, 1, &[(&F_E, 1), (&F_C, 2), (&F_A, 4)])?; if deep == 0 { info_add!(cx, "{name}"); } }
    cx.close();
    cx.be(&MID, b, 20, 4)?; cx.be(&LEN, b, 24, 4)?;
    let end = n.clamp(28, b.len());
    let body = b.sub(28, end - 28);
    if !two && fl & 1 != 0 { if !body.is_empty() { let k = cx.add(&ENC, body, 0, body.len(), Value::None); label!(cx, k, "Encrypted Data ({} bytes)", body.len()); } }
    else { payloads(cx, body, np, two, notes, deep)?; }
    if end < b.len() { cx.bytes(&EXTRA, b, end, b.len() - end)?; }
    Ok(())
}
fn payloads<'a>(cx: &mut Cx<'a>, b: Buf<'a>, first: u8, two: bool, notes: Notes<'a>, deep: u8) -> R {
    let (mut o, mut np) = (0, first);
    while np != 0 && o < b.len() {
        let (next, n) = (b.u8(o)?, b.be16(o + 2)? as usize);
        let k = cx.add(&TYPEPAY, b, o, n.clamp(4, b.len() - o), Value::U(np as u64));
        if TYPEPAY.lookup(np as u64).is_none() { label!(cx, k, "Payload: {} ({np})", if np >= 128 { "Private Use" } else { "Unassigned" }); }
        cx.open();
        head(cx, b.at(o), two)?;
        if n < 4 { cx.expert(Sev::Error, "Malformed", "Invalid payload length"); cx.close(); return Ok(()); }
        let r = payload(cx, b.sub(o + 4, n - 4), np, two, k, notes, deep);
        cx.close();
        r?;
        if matches!(np, 46 | 53) { return Ok(()); }
        o += n; np = next;
    }
    rest(cx, &EXTRA, b, o)
}
/// Generic payload header.
fn head<'a>(cx: &mut Cx<'a>, b: Buf<'a>, two: bool) -> R {
    cx.be(&NEXT, b, 0, 1)?;
    if two { cx.bits(&CRIT, b, 1, 1, 0x80)?; cx.bits(&RSVD7, b, 1, 1, 0x7f)?; } else { cx.bytes(&RSVD, b, 1, 1)?; }
    cx.be(&PLEN, b, 2, 2)?;
    Ok(())
}
/// A number whose meaning depends on the version, named from `t`.
fn named<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize, t: Tab) -> R<u64> {
    let v = b.be(o, n)?;
    let k = cx.add(f, b, o, n, Value::U(v));
    label!(cx, k, "{}: {} ({v})", f.label, find(t, v).unwrap_or("Unknown"));
    Ok(v)
}
fn rest<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R { if o < b.len() { cx.bytes(f, b, o, b.len() - o)?; } Ok(()) }

fn payload<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, two: bool, k: N, notes: Notes<'a>, deep: u8) -> R {
    let protos = if two { PROTO2 } else { PROTO1 };
    match t {
        1 => {
            let doi = cx.be(&DOI, b, 0, 4)?;
            if doi != 1 { return rest(cx, &SIT, b, 4); }
            let s = b.be32(4)?;
            cx.bytes(&SIT, b, 4, 4)?;
            cx.open(); cx.flags(b, 4, 4, &[(&SIT_I, 1), (&SIT_S, 2), (&SIT_N, 4)])?; cx.close();
            // Labelled situations carry extra fields before the proposals.
            if s & 6 == 0 || b.u8(8)? <= 2 { proposals(cx, b.at(8), false)?; }
        }
        33 => proposals(cx, b, true)?,
        4 => rest(cx, &KE_DATA, b, 0)?,
        34 => { cx.be(&KE_GROUP, b, 0, 2)?; cx.bytes(&RSVD, b, 2, 2)?; rest(cx, &KE_DATA, b, 4)?; }
        5 | 35 | 36 => ident(cx, b, two)?,
        6 | 37 => {
            let e = cx.be(&CERT_ENC, b, 0, 1)?;
            if two && e == 12 { cx.bytes(&CERT_HASH, b, 1, 20)?; let n = b.len() - 21; cx.str(&CERT_URL, b, 21, n)?; }
            else if b.len() > 1 { let k = cx.add(&CERT, b, 1, b.len() - 1, Value::None); if matches!(e, 4 | 5) { cx.open(); let r = super::x509::certificate(cx, b.at(1)); cx.close(); r?; } else { let _ = k; } }
        }
        7 | 38 => {
            let e = cx.be(&CR_TYPE, b, 0, 1)?;
            if b.len() > 1 {
                if !two && e == 4 { cx.add(&CR_SIG, b, 1, b.len() - 1, Value::U(0)); cx.open(); let r = super::x509::dname(cx, b.at(1)); cx.close(); r?; }
                else if two { let mut o = 1; while o < b.len() { let n = 20.min(b.len() - o); cx.bytes(&CR_DATA, b, o, n)?; o += n; } }
                else { rest(cx, &CR_DATA, b, 1)?; }
            }
        }
        8 => rest(cx, &HASH, b, 0)?,
        9 => rest(cx, &SIG, b, 0)?,
        10 | 40 => rest(cx, &NONCE, b, 0)?,
        11 | 41 => notify(cx, b, two, k)?,
        12 | 42 => {
            let mut o = 0;
            if !two { cx.be(&D_DOI, b, 0, 4)?; o = 4; }
            named(cx, &D_PROTO, b, o, 1, protos)?;
            let z = cx.be(&SPISZ, b, o + 1, 1)? as usize; let n = cx.be(&D_NUM, b, o + 2, 2)?;
            o += 4;
            for _ in 0..n { if z == 0 { break; } cx.bytes(&D_SPI, b, o, z)?; o += z; }
        }
        13 | 43 => {
            let v = vendor(b.d);
            cx.bytes(&VID, b, 0, b.len())?;
            cx.add(&VID_S, b, 0, b.len(), Value::S(v));
            append!(cx, k, " : {v}");
        }
        14 | 47 => {
            let ty = named(cx, &C_TYPE, b, 0, 1, if two { &[(1, "CFG_REQUEST"), (2, "CFG_REPLY"), (3, "CFG_SET"), (4, "CFG_ACK")] } else { &[(1, "ISAKMP_CFG_REQUEST"), (2, "ISAKMP_CFG_REPLY"), (3, "ISAKMP_CFG_SET"), (4, "ISAKMP_CFG_ACK")] })?;
            if two { cx.bytes(&RSVD, b, 1, 3)?; } else { cx.bytes(&RSVD, b, 1, 1)?; cx.be(&C_ID, b, 2, 2)?; }
            config(cx, b.at(4), ty != 1)?;
        }
        18 => { cx.be(&SEQ, b, 0, 4)?; }
        20 | 130 => rest(cx, &NATD, b, 0)?,
        21 | 131 => {
            let e = named(cx, &ID_TYPE, b, 0, 1, ID1)?; cx.bytes(&RSVD, b, 1, 3)?;
            match e { 1 => { cx.ip4(&NATOA4, b, 4)?; } 5 => { cx.ip6(&NATOA6, b, 4)?; } _ => {} }
        }
        39 => {
            let m = cx.be(&AUTH, b, 0, 1)?; cx.bytes(&RSVD, b, 1, 3)?;
            rest(cx, &AUTH_DATA, b, 4)?;
            if m == 14 && b.len() > 4 {
                cx.open();
                let n = cx.be(&AUTH_ALEN, b, 4, 1)? as usize;
                if n > 0 && 5 + n <= b.len() { cx.bytes(&AUTH_ASN, b, 5, n)?; rest(cx, &AUTH_SIG, b, 5 + n)?; }
                cx.close();
            }
        }
        44 | 45 => selectors(cx, b, k)?,
        46 => { if !b.is_empty() { cx.add(&ENC, b, 0, b.len(), Value::None); } }
        53 => {
            let (i, n) = (cx.be(&FR_N, b, 0, 2)?, cx.be(&FR_T, b, 2, 2)?);
            info_add!(cx, " (fragment {i}/{n})");
            if b.len() > 4 { cx.add(&ENC, b, 4, b.len() - 4, Value::None); }
        }
        48 => if !b.is_empty() && !cx.call_named("eap", b) { rest(cx, &EAP, b, 0)?; },
        49 => rest(cx, &GSPM, b, 0)?,
        128 => rest(cx, &SYMKEY, b, 0)?,
        132 => {
            cx.be(&CF_ID, b, 0, 2)?; let s = cx.be(&CF_SEQ, b, 2, 1)?; let l = cx.be(&CF_LAST, b, 3, 1)?;
            let last = if l == 1 { " - last" } else { "" };
            // A reassembled message may itself be a whole single fragment.
            let whole = if deep == 0 { notes.bytes(&M_DATA) } else if s == 1 && l == 1 && b.len() > 4 { Some(&b.d[4..]) } else { None };
            let Some(d) = whole.filter(|_| deep < 8) else { info_add!(cx, " (Message fragment {s}{last})"); return Ok(()); };
            info_add!(cx, " (Reassembled + Message fragment {s}{last})");
            let parts: Vec<(u64, u64)> = if deep == 0 { notes.0.iter().filter(|e| std::ptr::eq(e.0, &M_PART)).filter_map(|e| if let Val::U(v) = e.1 { Some((v >> 32, v & 0xffff_ffff)) } else { None }).collect() } else { vec![(cx.pkt as u64 + 1, d.len() as u64)] };
            let w = cx.source("Reassembled ISAKMP", d);
            let k = cx.gen(&FRAGS, Value::None);
            label!(cx, k, "{} Message fragment{} ({} bytes): {}", parts.len(), if parts.len() == 1 { "" } else { "s" }, d.len(), parts.iter().map(|p| format!("#{}({})", p.0, p.1)).collect::<Vec<_>>().join(", "));
            cx.open();
            let mut a = 0;
            for (f, n) in &parts { let k = cx.gen(&FRAG, Value::U(*f)); label!(cx, k, "Frame: {f}, payload: {a}-{} ({n} bytes)", (a + n).saturating_sub(1)); a += n; }
            cx.gen(&FRAG_C, Value::U(parts.len() as u64)); cx.gen(&RE_LEN, Value::U(d.len() as u64));
            cx.close();
            if w.len() >= 28 { message(cx, w, notes, deep + 1)?; }
        }
        _ => rest(cx, &DATAPAY, b, 0)?,
    }
    Ok(())
}

fn proposals<'a>(cx: &mut Cx<'a>, b: Buf<'a>, two: bool) -> R {
    let mut o = 0;
    while o < b.len() {
        let (next, n) = (b.u8(o)?, b.be16(o + 2)? as usize);
        let p = b.sub(o, n);
        let k = cx.add(&TYPEPAY, b, o, p.len(), Value::U(2));
        cx.open();
        head(cx, b.at(o), false)?;
        if n < 8 { cx.expert(Sev::Error, "Malformed", "Invalid payload length"); cx.close(); return Ok(()); }
        let num = cx.be(&P_NUM, p, 4, 1)?;
        label!(cx, k, "Payload: Proposal (2) # {num}");
        let proto = named(cx, &P_PROTO, p, 5, 1, if two { PROTO2 } else { PROTO1 })?;
        let z = cx.be(&SPISZ, p, 6, 1)? as usize;
        cx.be(&P_TF, p, 7, 1)?;
        if z > 0 { cx.bytes(&SPI, p, 8, z)?; }
        let mut q = 8 + z;
        while q < p.len() {
            let (next, n) = (p.u8(q)?, p.be16(q + 2)? as usize);
            let t = p.sub(q, n);
            let k = cx.add(&TYPEPAY, p, q, t.len(), Value::U(3));
            cx.open();
            head(cx, p.at(q), false)?;
            if n < 8 { cx.expert(Sev::Error, "Malformed", "Invalid payload length"); cx.close(); break; }
            if two {
                let ty = cx.be(&TF_TYPE, t, 4, 1)?; cx.bytes(&RSVD, t, 5, 1)?;
                cx.be(match ty { 1 => &TF_ENCR, 2 => &TF_PRF, 3 => &TF_INTEG, 4 => &TF_KE, 5 => &TF_ESN, _ => &TF_ID }, t, 6, 2)?;
                attrs(cx, t.at(8), &IKE2)?;
            } else {
                let i = cx.be(&T_NUM, t, 4, 1)?;
                label!(cx, k, "Payload: Transform (3) # {i}");
                let id = named(cx, &T_ID, t, 5, 1, match proto { 1 => &[(1, "KEY_IKE")], 2 => TF1_AH, 3 => TF1_ESP, 4 => TF1_COMP, _ => &[] })?;
                cx.bytes(&RSVD, t, 6, 2)?;
                attrs(cx, t.at(8), if proto == 1 && id == 1 { &IKE1 } else { &IPSEC })?;
            }
            cx.close();
            q += n;
            if next == 0 { break; }
        }
        cx.close();
        o += n;
        if next == 0 { break; }
    }
    Ok(())
}

/// How an attribute's value is shown: a number (named or not), a quiet number, raw bytes, or a lifetime.
#[derive(Clone, Copy)]
enum K { Num(&'static Field), Quiet(&'static Field), Raw(&'static Field), Life(&'static Field, &'static Field, &'static Field) }
/// Field family of one attribute list.
struct Set { node: &'static Field, fmt: &'static Field, ty: &'static Field, len: &'static Field, val: &'static Field, typed: fn(u16) -> Option<K> }
static IKE1: Set = Set { node: &A1, fmt: &A1_F, ty: &A1_T, len: &A1_L, val: &A1_V, typed: |t| Some(match t { 1 => K::Num(&A1_ENC), 2 => K::Num(&A1_HASH), 3 => K::Num(&A1_AUTH), 4 => K::Num(&A1_GD), 5 => K::Num(&A1_GT), 6 => K::Raw(&A1_GP), 7 => K::Raw(&A1_G1),
    8 => K::Raw(&A1_G2), 9 => K::Raw(&A1_CA), 10 => K::Raw(&A1_CB), 11 => K::Num(&A1_LT), 12 => K::Life(&A1_LD, &A1_LD8, &A1_LDB), 13 => K::Raw(&A1_PRF), 14 => K::Num(&A1_KL), 15 => K::Raw(&A1_FS), 16 => K::Raw(&A1_GO), _ => return None }) };
static IPSEC: Set = Set { node: &A2, fmt: &A2_F, ty: &A2_T, len: &A2_L, val: &A2_V, typed: |t| Some(match t { 1 => K::Num(&A2_LT), 2 => K::Life(&A2_LD, &A2_LD8, &A2_LDB), 3 => K::Num(&A2_GD), 4 => K::Num(&A2_EM), 5 => K::Num(&A2_AA), 6 => K::Num(&A2_KL), 7 => K::Num(&A2_KR),
    8 => K::Quiet(&A2_CD), 9 => K::Raw(&A2_CA), 10 => K::Num(&A2_ECN), 11 => K::Num(&A2_ESN), 12 => K::Num(&A2_AKL), 13 => K::Raw(&A2_SEA), 14 => K::Num(&A2_AP), 15 => K::Num(&A2_SD), _ => return None }) };
static IKE2: Set = Set { node: &A3, fmt: &A3_F, ty: &A3_T, len: &A3_L, val: &A3_V, typed: |t| if t == 14 { Some(K::Num(&A3_KL)) } else { None } };
static IKE1_LIFE: Set = Set { node: &A4, fmt: &A4_F, ty: &A4_T, len: &A4_L, val: &A4_V, typed: |t| match t { 11 => Some(K::Num(&A4_LT)), 12 => Some(K::Life(&A4_LD, &A4_LD8, &A4_LDB)), _ => None } };
static IPSEC_LIFE: Set = Set { node: &A5, fmt: &A5_F, ty: &A5_T, len: &A5_L, val: &A5_V, typed: |t| match t { 1 => Some(K::Num(&A5_LT)), 2 => Some(K::Life(&A5_LD, &A5_LD8, &A5_LDB)), _ => None } };
static CONFIG: Set = Set { node: &CA, fmt: &CA_F, ty: &CA_T, len: &CA_L, val: &CA_V, typed: |_| None };

/// Opens one attribute's node with its type, length and raw value; returns (node, type, value, total length).
fn attr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, s: &'static Set, note_empty: bool) -> R<(N, u16, Buf<'a>, usize)> {
    let h = b.be16(o)?;
    let (t, tv) = (h & 0x7fff, h & 0x8000 != 0);
    let n = if tv { 2 } else { b.be16(o + 2)? as usize };
    let start = if tv { o + 2 } else { o + 4 };
    let v = b.sub(start, n);
    let k = cx.add(s.node, b, o, start - o + v.len(), Value::None);
    label!(cx, k, "{} (t={t},l={n}): {}", s.node.label, s.ty.lookup(t as u64).unwrap_or("Unknown"));
    cx.open();
    cx.bits(s.fmt, b, o, 2, 0x8000)?;
    cx.add(s.ty, b, o, 2, Value::U(t as u64));
    if !tv { cx.be(s.len, b, o + 2, 2)?; }
    if n == 0 { if note_empty { cx.expert(Sev::Note, "Protocol", "Attribute value is empty"); } } else { cx.bytes(s.val, v, 0, n)?; }
    Ok((k, t, v, start - o + n))
}
fn attrs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: &'static Set) -> R {
    let mut o = 0;
    while o < b.len() {
        let (k, t, v, n) = attr(cx, b, o, s, true)?;
        if !v.is_empty() {
            match (s.typed)(t) {
                Some(K::Num(f)) if v.len() <= 8 => { let x = cx.be(f, v, 0, v.len())?; if matches!(f.vals, Vals::None) { append!(cx, k, ": {x}"); } else { append!(cx, k, ": {}", f.lookup(x).unwrap_or("Unknown")); } }
                Some(K::Quiet(f)) if v.len() <= 8 => { cx.be(f, v, 0, v.len())?; }
                Some(K::Raw(f)) => { cx.bytes(f, v, 0, v.len())?; }
                Some(K::Life(a, c, d)) => {
                    if v.len() <= 8 { let x = cx.be(if v.len() <= 4 { a } else { c }, v, 0, v.len())?; append!(cx, k, ": {x}"); }
                    else { cx.bytes(d, v, 0, v.len())?; append!(cx, k, ": {:x} ...", v.be64(0)?); }
                }
                _ => {}
            }
        }
        cx.close();
        o += n;
    }
    Ok(())
}
fn config<'a>(cx: &mut Cx<'a>, b: Buf<'a>, note_empty: bool) -> R {
    let mut o = 0;
    while o < b.len() {
        let (k, t, v, n) = attr(cx, b, o, &CONFIG, note_empty)?;
        let z = v.len();
        let v4 = |cx: &mut Cx<'a>, f| -> R { for i in 0..z / 4 { cx.ip4(f, v, i * 4)?; } Ok(()) };
        let v6 = |cx: &mut Cx<'a>, f| -> R { for i in 0..z / 16 { cx.ip6(f, v, i * 16)?; } Ok(()) };
        let net6 = |cx: &mut Cx<'a>, f, p| -> R { if z >= 16 { cx.ip6(f, v, 0)?; if z > 16 { cx.be(p, v, 16, 1)?; } } Ok(()) };
        let text = |cx: &mut Cx<'a>, f| -> R { let s = cx.str(f, v, 0, z)?; append!(cx, k, ": {s}"); Ok(()) };
        if z > 0 {
            match t {
                1 => v4(cx, &CA_IP4)?, 2 => v4(cx, &CA_MASK4)?, 3 => v4(cx, &CA_DNS4)?, 4 => v4(cx, &CA_NB4)?, 6 => v4(cx, &CA_DH4)?, 20 => v4(cx, &CA_PC4)?,
                5 => { cx.be(&CA_EXP, v, 0, z.min(8))?; }
                7 => text(cx, &CA_APP)?,
                8 => net6(cx, &CA_IP6, &CA_IP6P)?, 15 => net6(cx, &CA_NET6, &CA_NET6P)?, 18 => net6(cx, &CA_PFX, &CA_PFXL)?,
                9 => v6(cx, &CA_MASK6)?, 10 => v6(cx, &CA_DNS6)?, 11 => v6(cx, &CA_NB6)?, 12 => v6(cx, &CA_DH6)?, 21 => v6(cx, &CA_PC6)?,
                13 => for i in 0..z / 8 { cx.ip4(&CA_NET4, v, i * 8)?; cx.ip4(&CA_NET4M, v, i * 8 + 4)?; },
                14 => for i in 0..z / 2 { cx.be(&CA_SUP, v, i * 2, 2)?; },
                17 => { cx.be(&CA_LINK, v, 0, 8)?; rest(cx, &CA_LINKID, v, 8)?; }
                16520 | 16527 if z <= 8 => { let f = if t == 16520 { &CA_XT } else { &CA_XS }; let x = cx.be(f, v, 0, z)?; append!(cx, k, ": {}", f.lookup(x).unwrap_or("Unknown")); }
                16521 => text(cx, &CA_XU)?, 16522 => text(cx, &CA_XP)?, 16523 => text(cx, &CA_XC)?, 16524 => text(cx, &CA_XM)?, 16525 => text(cx, &CA_XH)?, 16526 => text(cx, &CA_XD)?,
                16528 => text(cx, &CA_XN)?, 16529 => text(cx, &CA_XA)?, 28672 => text(cx, &CA_UB)?, 28674 => text(cx, &CA_UD)?,
                _ => {}
            }
        }
        cx.close();
        o += n;
    }
    Ok(())
}
fn ident<'a>(cx: &mut Cx<'a>, b: Buf<'a>, two: bool) -> R {
    let t = named(cx, &ID_TYPE, b, 0, 1, if two { ID2 } else { ID1 })?;
    if two { cx.bytes(&RSVD, b, 1, 3)?; }
    else {
        if cx.be(&ID_PROTO, b, 1, 1)? == 0 { relabel!(cx, "Protocol ID: Unused"); }
        if cx.be(&ID_PORT, b, 2, 2)? == 0 { relabel!(cx, "Port: Unused"); }
    }
    let v = b.at(4);
    if v.is_empty() { return Ok(()); }
    let k = cx.add(&ID_DATA, v, 0, v.len(), Value::None);
    cx.open();
    let ip4 = |o| v.arr::<4>(o).map(|a| std::net::Ipv4Addr::from(a)); let ip6 = |o| v.arr::<16>(o).map(|a| std::net::Ipv6Addr::from(a));
    match t {
        1 => { cx.ip4(&ID_V4, v, 0)?; append!(cx, k, "{}", ip4(0)?); }
        2 | 3 => { let s = cx.str(if t == 2 { &ID_FQDN } else { &ID_USER }, v, 0, v.len())?; append!(cx, k, "{s}"); }
        4 | 7 => { let (x, y) = if t == 4 { (&ID_V4, &ID_V4NET) } else { (&ID_V4A, &ID_V4B) }; cx.ip4(x, v, 0)?; cx.ip4(y, v, 4)?; append!(cx, k, "{}/{}", ip4(0)?, ip4(4)?); }
        5 => { cx.ip6(&ID_V6, v, 0)?; append!(cx, k, "{}", ip6(0)?); }
        6 | 8 => { let (x, y) = if t == 6 { (&ID_V6, &ID_V6NET) } else { (&ID_V6A, &ID_V6B) }; cx.ip6(x, v, 0)?; cx.ip6(y, v, 16)?; append!(cx, k, "{}/{}", ip6(0)?, ip6(16)?); }
        9 => { cx.add(&ID_DN, v, 0, v.len(), Value::U(0)); cx.open(); let r = super::x509::dname(cx, v); cx.close(); r?; }
        11 => { cx.bytes(&ID_KEY, v, 0, v.len())?; }
        _ => { append!(cx, k, "{}", hexstr(v.d)); }
    }
    cx.close();
    Ok(())
}
fn notify<'a>(cx: &mut Cx<'a>, b: Buf<'a>, two: bool, k: N) -> R {
    let mut o = 0;
    if !two { cx.be(&N_DOI, b, 0, 4)?; o = 4; }
    let p = named(cx, &N_PROTO, b, o, 1, if two { PROTO2 } else { PROTO1 })?;
    let z = cx.be(&SPISZ, b, o + 1, 1)? as usize;
    let t = b.be16(o + 2)?;
    if two { cx.be(&N_TYPE, b, o + 2, 2)?; append!(cx, k, " - {}", notify2(t as u64).unwrap_or("")); }
    else { let n = cx.add(&N_TYPE, b, o + 2, 2, Value::U(t as u64)); label!(cx, n, "Notify Message Type: {} ({t})", find(NOTIFY1, t as u64).unwrap_or(if t >= 32768 { "Private use" } else { "Unknown" })); }
    o += 4;
    if z > 0 { cx.bytes(&SPI, b, o, z)?; }
    let v = b.at(o + z);
    let n = v.len();
    cx.bytes(&N_DATA, v, 0, n)?;
    if n == 0 { return Ok(()); }
    match (two, t) {
        (false, 24576) => { cx.open(); let r = attrs(cx, v, if p == 1 { &IKE1_LIFE } else { &IPSEC_LIFE }); cx.close(); r }
        (false, 36136) => cx.be(&N_DPD, v, 0, 4).map(|_| ()),
        (false, 36137) => cx.be(&N_DPDA, v, 0, 4).map(|_| ()),
        (true, 17) => cx.be(&N_KE, v, 0, 2).map(|_| ()),
        (true, 16387) => cx.be(&N_CPI, v, 0, 2).and_then(|_| cx.be(&N_COMP, v, 2, 1)).map(|_| ()),
        (true, 16403) => cx.be(&N_LIFE, v, 0, 4).map(|s| {
            relabel!(cx, "Authentication Lifetime: {s} seconds ({} hour(s) {:02} minute(s) {:02} second(s))", s / 3600, s / 60 % 60, s % 60); }),
        (true, 16407 | 16408) => redirect(cx, v, t == 16407),
        (true, 16409) => cx.be(&N_TKL, v, 0, 4).and_then(|_| rest(cx, &N_TKD, v, 4)),
        (true, 16413) => rest(cx, &N_TKD, v, 0),
        (true, 16419) => rest(cx, &N_QCD, v, 0),
        (true, 16422) => cx.be(&N_HAN, v, 0, 4).and_then(|_| cx.be(&N_HAS, v, 4, 4)).and_then(|_| cx.be(&N_HAR, v, 8, 4)).map(|_| ()),
        (true, 16423) => rest(cx, &N_HAD, v, 0),
        (true, 16424) => rest(cx, &N_PWM, v, 0),
        (true, 16431) => (0..n / 2).try_for_each(|i| cx.be(&N_SIGH, v, i * 2, 2).map(|_| ())),
        _ => Ok(()),
    }
}
/// RFC 5685 gateway identity, then the initiator's nonce.
fn redirect<'a>(cx: &mut Cx<'a>, v: Buf<'a>, new: bool) -> R {
    let t = cx.be(&N_GWT, v, 0, 1)?; let n = cx.be(&N_GWL, v, 1, 1)? as usize;
    match (t, n, new) {
        (1, 4, _) => { cx.ip4(if new { &N_GW4 } else { &N_OGW4 }, v, 2)?; }
        (2, 16, _) => { cx.ip6(if new { &N_GW6 } else { &N_OGW6 }, v, 2)?; }
        (3, _, true) => { cx.str(&N_GWN, v, 2, n)?; }
        _ => { cx.bytes(if new { &N_GWD } else { &N_OGWD }, v, 2, n)?; }
    }
    if new { rest(cx, &N_RNONCE, v, 2 + n)?; }
    Ok(())
}
fn selectors<'a>(cx: &mut Cx<'a>, b: Buf<'a>, k: N) -> R {
    let c = cx.be(&TS_N, b, 0, 1)?; cx.bytes(&RSVD, b, 1, 3)?;
    append!(cx, k, " # {c}");
    let mut o = 4;
    for _ in 0..c {
        let (t, n) = (b.u8(o)?, b.be16(o + 2)? as usize);
        let v = b.sub(o, n.max(4));
        let k = cx.add(&TS, v, 0, v.len(), Value::None);
        label!(cx, k, "Traffic Selector: {}", TS_TYPE.lookup(t as u64).unwrap_or("Unknown"));
        cx.open();
        cx.be(&TS_TYPE, v, 0, 1)?;
        if !matches!(t, 7..=9) { label!(cx, k, "Traffic Selector: Reserved"); cx.close(); if n < 4 { break; } o += n; continue; }
        if t == 9 { cx.bytes(&RSVD, v, 1, 1)?; } else { cx.be(&TS_PROTO, v, 1, 1)?; if v.u8(1)? == 0 { relabel!(cx, "Protocol ID: Unused"); } }
        cx.be(&TS_LEN, v, 2, 2)?;
        match t {
            7 | 8 => {
                cx.be(&TS_SP, v, 4, 2)?; cx.be(&TS_EP, v, 6, 2)?;
                if t == 7 { cx.ip4(&TS_S4, v, 8)?; cx.ip4(&TS_E4, v, 12)?; } else { cx.ip6(&TS_S6, v, 8)?; cx.ip6(&TS_E6, v, 24)?; }
            }
            9 => { cx.bytes(&RSVD, v, 4, 1)?; cx.be(&TS_SF, v, 5, 3)?; cx.bytes(&RSVD, v, 8, 1)?; cx.be(&TS_EF, v, 9, 3)?; for (i, f) in [&TS_SR, &TS_ER, &TS_ST, &TS_ET].into_iter().enumerate() { cx.be(f, v, 12 + i, 1)?; } }
            _ => {}
        }
        cx.close();
        if n < 4 { break; }
        o += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vendor_ids() {
        let v = |h: &str| vendor(&(0..h.len() / 2).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<_>>());
        assert_eq!(v("4a131c81070358455c5728f20e95452f"), "RFC 3947 Negotiation of NAT-Traversal in the IKE"); // RFC 3947 section 3.1
        assert_eq!(v("afcad71368a1f1c96b8696fc77570100"), "RFC 3706 DPD (Dead Peer Detection)");
        assert_eq!(v("0102"), "Unknown Vendor ID");
    }
    #[test]
    fn notify_numbers() { assert_eq!(notify2(16431), Some("SIGNATURE_HASH_ALGORITHMS")); assert_eq!(notify2(16450), Some("OPTIMIZED_REKEY")); assert_eq!(notify2(14), Some("NO_PROPOSAL_CHOSEN")); }
}
