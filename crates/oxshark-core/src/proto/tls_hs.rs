//! TLS handshake messages (RFC 5246, RFC 8446, RFC 9147), shared by TLS, DTLS and QUIC.
use super::crypt::{md5_hex, sha256, suite, Kx};
use super::tls_tables::*;
use crate::dissect::*;
use crate::field::*;
use std::fmt::Write;

/// Declares the same handshake fields under the `tls.` and `dtls.` prefixes, indexed by constant.
macro_rules! hs_fields {
    ($($id:ident = $c:ident($n:literal, $l:literal $(, $d:literal)?) $(. $m:ident($($a:tt)*))*;)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)] #[repr(usize)] enum Ix { $($id),*, COUNT }
        $(pub const $id: usize = Ix::$id as usize;)*
        pub static TLS: [Field; Ix::COUNT as usize] = [$($c(concat!("tls", $n), $l $(, $d)?) $(.$m($($a)*))*),*];
        pub static DTLS: [Field; Ix::COUNT as usize] = [$($c(concat!("dtls", $n), $l $(, $d)?) $(.$m($($a)*))*),*];
    };
}
const fn refs<const N: usize>(a: &'static [Field]) -> [&'static Field; N] { let mut r = [&a[0]; N]; let mut i = 0; while i < N { r[i] = &a[i]; i += 1; } r }

/// One prefix's field set.
#[derive(Clone, Copy)]
pub struct Hf(pub &'static [Field; Ix::COUNT as usize]);
impl Hf { #[inline] pub fn f(self, i: usize) -> &'static Field { &self.0[i] } }
/// The last nine fields exist for DTLS only.
pub static TLS_REFS: [&Field; Ix::COUNT as usize - 9] = refs(&TLS);
pub static DTLS_REFS: [&Field; Ix::COUNT as usize] = refs(&DTLS);

hs_fields! {
    HS = none(".handshake", "Handshake Protocol");
    TYPE = uint(".handshake.type", "Handshake Type").vals(HS_TYPES);
    LENGTH = uint(".handshake.length", "Length");
    VERSION = hex(".handshake.version", "Version", 4).vals_fn(version);
    RANDOM = bytes(".handshake.random", "Random");
    RANDOM_TIME = time(".handshake.random_time", "GMT Unix Time");
    RANDOM_BYTES = bytes(".handshake.random_bytes", "Random Bytes");
    SID_LEN = uint(".handshake.session_id_length", "Session ID Length");
    SID = bytes(".handshake.session_id", "Session ID");
    SUITES_LEN = uint(".handshake.cipher_suites_length", "Cipher Suites Length");
    CSUITES = none(".handshake.ciphersuites", "Cipher Suites");
    CSUITE = hex(".handshake.ciphersuite", "Cipher Suite", 4).vals_fn(suite_name);
    COMP_LEN = uint(".handshake.comp_methods_length", "Compression Methods Length");
    COMPS = none(".handshake.comp_methods", "Compression Methods");
    COMP = uint(".handshake.comp_method", "Compression Method").vals(&[(0, "null"), (1, "DEFLATE"), (64, "LZS")]);
    EXTS_LEN = uint(".handshake.extensions_length", "Extensions Length");
    EXT = none(".handshake.extension", "Extension");
    EXT_TYPE = uint(".handshake.extension.type", "Type").vals_fn(ext_name);
    EXT_LEN = uint(".handshake.extension.len", "Length");
    EXT_DATA = bytes(".handshake.extension.data", "Data");
    SNI_LLEN = uint(".handshake.extensions_server_name_list_len", "Server Name list length");
    SNI_TYPE = uint(".handshake.extensions_server_name_type", "Server Name Type").vals(&[(0, "host_name")]);
    SNI_LEN = uint(".handshake.extensions_server_name_len", "Server Name length");
    SNI = string(".handshake.extensions_server_name", "Server Name");
    MAXFRAG = uint(".handshake.max_fragment_length", "Maximum Fragment Length").vals(&[(1, "512"), (2, "1024"), (3, "2048"), (4, "4096")]);
    ST_TYPE = uint(".handshake.extensions_status_request_type", "Certificate Status Type").vals(&[(1, "OCSP"), (2, "OCSP Multi")]);
    ST_LEN = uint(".handshake.extensions_status_request_len", "Certificate Status Length");
    ST_LLEN = uint(".handshake.extensions_status_request_list_len", "Certificate Status List Length");
    ST_RLEN = uint(".handshake.extensions_status_request_responder_ids_len", "Responder ID list Length");
    ST_ELEN = uint(".handshake.extensions_status_request_exts_len", "Request Extensions Length");
    OCSP_LEN = uint(".handshake.ocsp_response_len", "OCSP Response Length");
    GROUPS_LEN = uint(".handshake.extensions_supported_groups_length", "Supported Groups List Length");
    GROUP_LIST = none(".handshake.extensions_supported_groups", "Supported Groups List");
    GROUP = hex(".handshake.extensions_supported_group", "Supported Group", 4).vals_fn(group_name);
    ECPF_LEN = uint(".handshake.extensions_ec_point_formats_length", "EC point formats Length");
    ECPFS = none(".handshake.extensions_ec_point_formats", "EC point formats");
    ECPF = uint(".handshake.extensions_ec_point_format", "EC point format").vals(&[(0, "uncompressed"), (1, "ansiX962_compressed_prime"), (2, "ansiX962_compressed_char2")]);
    SIGS_LEN = uint(".handshake.sig_hash_alg_len", "Signature Hash Algorithms Length");
    SIGS = none(".handshake.sig_hash_algs", "Signature Algorithms");
    SIGALG = hex(".handshake.sig_hash_alg", "Signature Algorithm", 4).vals_fn(sig_name);
    SIG_HASH = uint(".handshake.sig_hash_hash", "Signature Hash Algorithm Hash").vals(SIG_HASHES);
    SIG_SIG = uint(".handshake.sig_hash_sig", "Signature Hash Algorithm Signature").vals(SIG_SIGS);
    HB_MODE = uint(".handshake.extension.heartbeat.mode", "Mode").vals(&[(1, "Peer allowed to send requests"), (2, "Peer not allowed to send requests")]);
    ALPN_LEN = uint(".handshake.extensions_alpn_len", "ALPN Extension Length");
    ALPN_LIST = none(".handshake.extensions_alpn_list", "ALPN Protocol");
    ALPN_SLEN = uint(".handshake.extensions_alpn_str_len", "ALPN string length");
    ALPN = string(".handshake.extensions_alpn_str", "ALPN Next Protocol");
    NPN_LEN = uint(".handshake.extensions_npn_str_len", "Protocol string length");
    NPN = string(".handshake.extensions_npn", "Next Protocol");
    NPN_SLEN = uint(".handshake.npn_selected_protocol_len", "Selected Protocol Length");
    NPN_SEL = string(".handshake.npn_selected_protocol", "Selected Protocol");
    NPN_PLEN = uint(".handshake.npn_padding_len", "Padding Length");
    NPN_PAD = bytes(".handshake.npn_padding", "Padding");
    PADDING = bytes(".handshake.extensions_padding_data", "Padding Data");
    CC_LEN = uint(".compress_certificate.algorithms_length", "Algorithms Length");
    CC_ALG = uint(".compress_certificate.algorithm", "Algorithm").vals(&[(1, "zlib"), (2, "brotli"), (3, "zstd")]);
    CC_ULEN = uint(".compress_certificate.uncompressed_length", "Uncompressed Length");
    CC_CLEN = uint(".compress_certificate.compressed_certificate_message.length", "Length");
    CC_MSG = bytes(".compress_certificate.compressed_certificate_message", "Compressed Certificate Message");
    RSL = uint(".record_size_limit", "Record Size Limit");
    X_TICKET = bytes(".handshake.extensions.session_ticket", "Session Ticket");
    PSK_ILEN = uint(".handshake.extensions.psk.identities.length", "Identities Length");
    PSK_IDLEN = uint(".handshake.extensions.psk.identity.identity_length", "Identity Length");
    PSK_ID = bytes(".handshake.extensions.psk.identity.identity", "Identity");
    PSK_AGE = uint(".handshake.extensions.psk.identity.obfuscated_ticket_age", "Obfuscated Ticket Age");
    PSK_BLEN = uint(".handshake.extensions.psk.binders_len", "PSK Binders length");
    PSK_BS = none(".handshake.extensions.psk.binders", "PSK Binders");
    PSK_B = none(".handshake.extensions.psk.binder", "PSK Binder");
    PSK_B1LEN = uint(".handshake.extensions.psk.binder.binder_length", "Binder Length");
    PSK_BINDER = bytes(".handshake.extensions.psk.binder.binder", "Binder");
    PSK_SEL = uint(".handshake.extensions.psk.identity.selected", "Selected Identity");
    EARLY_MAX = uint(".early_data.max_early_data_size", "Maximum Early Data Size");
    VERS_LEN = uint(".handshake.extensions.supported_versions_len", "Supported Versions length");
    VERS = hex(".handshake.extensions.supported_version", "Supported Version", 4).vals_fn(version);
    COOKIE_LEN = uint(".handshake.extensions.cookie_len", "Cookie length");
    COOKIE = bytes(".handshake.extensions.cookie", "Cookie");
    PKM_LEN = uint(".extension.psk_ke_modes_length", "PSK Key Exchange Modes Length");
    PKM = uint(".extension.psk_ke_mode", "PSK Key Exchange Mode").vals(&[(0, "PSK-only key establishment (psk_ke)"), (1, "PSK with (EC)DHE key establishment (psk_dhe_ke)")]);
    KS_LEN = uint(".handshake.extensions_key_share_client_length", "Client Key Share Length");
    KS_GROUP = uint(".handshake.extensions_key_share_group", "Group").vals_fn(group_name);
    KS_KLEN = uint(".handshake.extensions_key_share_key_exchange_length", "Key Exchange Length");
    KS_KEY = bytes(".handshake.extensions_key_share_key_exchange", "Key Exchange");
    KS_SEL = uint(".handshake.extensions_key_share_selected_group", "Selected Group").vals_fn(group_name);
    CID_LEN = uint(".connection_id_length", "Connection ID length");
    CID = bytes(".connection_id", "Connection ID");
    ALPS_LEN = uint(".handshake.extensions_alps_len", "ALPS Extension Length");
    ALPS_LIST = none(".handshake.extensions_alps_alpn_list", "Supported ALPN List");
    ALPS_SLEN = uint(".handshake.extensions_alps_alpn_str_len", "Supported ALPN Length");
    ALPS = string(".handshake.extensions_alps_alpn_str", "Supported ALPN");
    ALPS_SET = bytes(".handshake.extensions_alps.settings", "ALPN Opaque Settings");
    ECH_TYPE = uint(".ech.client_hello_type", "Client Hello type").vals(&[(0, "Outer Client Hello"), (1, "Inner Client Hello")]);
    ECH_SUITE = none(".ech.cipher_suite", "Cipher Suite");
    ECH_KDF = uint(".ech.hpke.keyconfig.cipher_suite.kdf_id", "KDF Id").vals(&[(1, "HKDF-SHA256"), (2, "HKDF-SHA384"), (3, "HKDF-SHA512")]);
    ECH_AEAD = uint(".ech.hpke.keyconfig.cipher_suite.aead_id", "AEAD Id").vals(&[(1, "AES-128-GCM"), (2, "AES-256-GCM"), (3, "ChaCha20Poly1305")]);
    ECH_CFG = uint(".ech.config_id", "Config Id");
    ECH_ELEN = uint(".ech.enc_length", "Enc length");
    ECH_ENC = bytes(".ech.enc", "Enc");
    ECH_PLEN = uint(".ech.payload_length", "Payload length");
    ECH_PAY = bytes(".ech.payload", "Payload");
    ECH_CONF = bytes(".ech.confirmation", "Confirmation");
    RENEG_LEN = uint(".handshake.extensions_reneg_info_len", "Renegotiation info extension length");
    RENEG = bytes(".handshake.extensions_reneg_info", "Renegotiation info");
    CERTS_LEN = uint(".handshake.certificates_length", "Certificates Length");
    CERTS = none(".handshake.certificates", "Certificates");
    CERT_LEN = uint(".handshake.certificate_length", "Certificate Length");
    CERT = bytes(".handshake.certificate", "Certificate");
    CRC_LEN = uint(".handshake.certificate_request_context_length", "Certificate Request Context Length");
    CRC = bytes(".handshake.certificate_request_context", "Certificate Request Context");
    CT_COUNT = uint(".handshake.cert_types_count", "Certificate types count");
    CTS = none(".handshake.cert_types", "Certificate types");
    CT = uint(".handshake.cert_type", "Certificate type").vals(&[(1, "RSA Sign"), (2, "DSS Sign"), (3, "RSA Fixed DH"), (4, "DSS Fixed DH"), (64, "ECDSA Sign"), (65, "RSA Fixed ECDH"), (66, "ECDSA Fixed ECDH")]);
    DNS_LEN = uint(".handshake.dnames_len", "Distinguished Names Length");
    DNS = none(".handshake.dnames", "Distinguished Names");
    DN_LEN = uint(".handshake.dname_len", "Distinguished Name Length");
    DN = none(".handshake.dname", "Distinguished Name");
    CURVE_TYPE = hex(".handshake.server_curve_type", "Curve Type", 2).vals(&[(1, "explicit_prime"), (2, "explicit_char2"), (3, "named_curve")]);
    CURVE = hex(".handshake.server_named_curve", "Named Curve", 4).vals_fn(group_name);
    SPOINT_LEN = uint(".handshake.server_point_len", "Pubkey Length");
    SPOINT = bytes(".handshake.server_point", "Pubkey");
    CPOINT_LEN = uint(".handshake.client_point_len", "Pubkey Length");
    CPOINT = bytes(".handshake.client_point", "Pubkey");
    P_LEN = uint(".handshake.p_len", "p Length");
    P = bytes(".handshake.p", "p");
    G_LEN = uint(".handshake.g_len", "g Length");
    G = bytes(".handshake.g", "g");
    YS_LEN = uint(".handshake.ys_len", "Pubkey Length");
    YS = bytes(".handshake.ys", "Pubkey");
    YC_LEN = uint(".handshake.yc_len", "Pubkey Length");
    YC = bytes(".handshake.yc", "Pubkey");
    SIG_LEN = uint(".handshake.sig_len", "Signature Length");
    SIG = bytes(".handshake.sig", "Signature");
    HINT_LEN = uint(".handshake.hint_len", "Hint Length");
    HINT = bytes(".handshake.hint", "Hint");
    IDENT_LEN = uint(".handshake.identity_len", "Identity Length");
    IDENT = bytes(".handshake.identity", "Identity");
    EPMS_LEN = uint(".handshake.epms_len", "Encrypted PreMaster length");
    EPMS = bytes(".handshake.epms", "Encrypted PreMaster");
    CV_LEN = uint(".handshake.client_cert_vrfy.sig_len", "Signature length");
    CV_SIG = bytes(".handshake.client_cert_vrfy.sig", "Signature");
    VERIFY = bytes(".handshake.verify_data", "Verify Data");
    T_HINT = uint(".handshake.session_ticket_lifetime_hint", "Session Ticket Lifetime Hint");
    T_AGE = uint(".handshake.session_ticket_age_add", "Session Ticket Age Add");
    T_NLEN = uint(".handshake.session_ticket_nonce_length", "Session Ticket Nonce Length");
    T_NONCE = bytes(".handshake.session_ticket_nonce", "Session Ticket Nonce");
    T_LEN = uint(".handshake.session_ticket_length", "Session Ticket Length");
    TICKET = bytes(".handshake.session_ticket", "Session Ticket");
    KEYUPD = uint(".handshake.key_update.request_update", "Key Update Request").vals(&[(0, "update_not_requested"), (1, "update_requested")]);
    JA3F = string(".handshake.ja3_full", "JA3 Fullstring");
    JA3 = string(".handshake.ja3", "JA3");
    JA3SF = string(".handshake.ja3s_full", "JA3S Fullstring");
    JA3S = string(".handshake.ja3s", "JA3S");
    JA4 = string(".handshake.ja4", "JA4");
    JA4R = string(".handshake.ja4_r", "JA4_r");
    SCTS_LEN = uint(".sct.scts_length", "Serialized SCT List Length");
    SCT_LEN = uint(".sct.sct_length", "Serialized SCT Length");
    SCT_VER = uint(".sct.sct_version", "SCT Version");
    SCT_LOG = bytes(".sct.sct_logid", "Log ID");
    SCT_TIME = time(".sct.sct_timestamp", "Timestamp");
    SCT_XLEN = uint(".sct.sct_extensions_length", "Extensions length");
    SCT_SLEN = uint(".sct.sct_signature_length", "Signature Length");
    SCT_SIG = bytes(".sct.sct_signature", "Signature");

    QP_TYPE = uint(".quic.parameter.type", "Type").vals_fn(qp_name);
    QP_LEN = uint(".quic.parameter.length", "Length");
    QP_VAL = bytes(".quic.parameter.value", "Value");
    QP_ODCID = bytes(".quic.parameter.original_destination_connection_id", "original_destination_connection_id");
    QP_IDLE = uint(".quic.parameter.max_idle_timeout", "max_idle_timeout");
    QP_SRT = bytes(".quic.parameter.stateless_reset_token", "stateless_reset_token");
    QP_UDP = uint(".quic.parameter.max_udp_payload_size", "max_udp_payload_size");
    QP_MD = uint(".quic.parameter.initial_max_data", "initial_max_data");
    QP_BL = uint(".quic.parameter.initial_max_stream_data_bidi_local", "initial_max_stream_data_bidi_local");
    QP_BR = uint(".quic.parameter.initial_max_stream_data_bidi_remote", "initial_max_stream_data_bidi_remote");
    QP_UNI = uint(".quic.parameter.initial_max_stream_data_uni", "initial_max_stream_data_uni");
    QP_SB = uint(".quic.parameter.initial_max_streams_bidi", "initial_max_streams_bidi");
    QP_SU = uint(".quic.parameter.initial_max_streams_uni", "initial_max_streams_uni");
    QP_ADE = uint(".quic.parameter.ack_delay_exponent", "ack_delay_exponent");
    QP_MAD = uint(".quic.parameter.max_ack_delay", "max_ack_delay");
    QP_CIDS = uint(".quic.parameter.active_connection_id_limit", "Active Connection ID Limit");
    QP_ISCID = bytes(".quic.parameter.initial_source_connection_id", "Initial Source Connection ID");
    QP_RSCID = bytes(".quic.parameter.retry_source_connection_id", "Retry Source Connection ID");
    QP_DG = uint(".quic.parameter.max_datagram_frame_size", "max_datagram_frame_size");
    QP_CV = hex(".quic.parameter.vi.chosen_version", "Chosen Version", 8).vals_fn(super::quic::ver_name);
    QP_OV = hex(".quic.parameter.vi.other_version", "Other Version", 8).vals_fn(super::quic::ver_name);
    QP_PA4 = ipv4(".quic.parameter.preferred_address.ipv4address", "ipv4Address");
    QP_PP4 = uint(".quic.parameter.preferred_address.ipv4port", "ipv4Port");
    QP_PA6 = ipv6(".quic.parameter.preferred_address.ipv6address", "ipv6Address");
    QP_PP6 = uint(".quic.parameter.preferred_address.ipv6port", "ipv6Port");
    QP_PCL = uint(".quic.parameter.preferred_address.connectionid.length", "Length");
    QP_PCID = bytes(".quic.parameter.preferred_address.connectionid", "connectionId");
    QP_PSRT = bytes(".quic.parameter.preferred_address.statelessresettoken", "statelessResetToken");
    QP_GRTT = uint(".quic.parameter.google.initial_rtt", "Google Initial RTT");
    QP_GUA = string(".quic.parameter.google.user_agent", "Google UserAgent");
    QP_GOPT = bytes(".quic.parameter.google.connection_options", "Google Connection options");
    QP_GV = hex(".quic.parameter.google.quic_version", "Google QUIC version", 8).vals_fn(super::quic::ver_name);
    QP_GSL = uint(".quic.parameter.google.supported_versions_length", "Google Supported Versions Length");
    QP_GSV = hex(".quic.parameter.google.supported_version", "Google Supported Version", 8).vals_fn(super::quic::ver_name);
    SRTP_LEN = uint(".use_srtp.protection_profiles_length", "SRTP Protection Profiles Length");
    SRTP = hex(".use_srtp.protection_profile", "SRTP Protection Profile", 4).vals(&[(1, "SRTP_AES128_CM_HMAC_SHA1_80"), (2, "SRTP_AES128_CM_HMAC_SHA1_32"), (5, "SRTP_NULL_HMAC_SHA1_80"), (6, "SRTP_NULL_HMAC_SHA1_32"), (7, "SRTP_AEAD_AES_128_GCM"), (8, "SRTP_AEAD_AES_256_GCM")]);
    MKI_LEN = uint(".use_srtp.mki_length", "MKI Length");
    MKI = bytes(".use_srtp.mki", "MKI");
    MSG_SEQ = uint(".handshake.message_seq", "Message Sequence");
    FRAG_OFF = uint(".handshake.fragment_offset", "Fragment Offset");
    FRAG_LEN = uint(".handshake.fragment_length", "Fragment Length");
    HV_CLEN = uint(".handshake.cookie_length", "Cookie Length");
    HV_COOKIE = bytes(".handshake.cookie", "Cookie");
}

pub const HS_TYPES: &[(u64, &str)] = &[(0, "Hello Request"), (1, "Client Hello"), (2, "Server Hello"), (3, "Hello Verify Request"), (4, "New Session Ticket"), (5, "End of Early Data"), (6, "Hello Retry Request"), (8, "Encrypted Extensions"),
    (11, "Certificate"), (12, "Server Key Exchange"), (13, "Certificate Request"), (14, "Server Hello Done"), (15, "Certificate Verify"), (16, "Client Key Exchange"), (20, "Finished"), (21, "Client Certificate URL"),
    (22, "Certificate Status"), (23, "Supplemental Data"), (24, "Key Update"), (25, "Compressed Certificate"), (67, "Encrypted Extensions")];
const SIG_HASHES: &[(u64, &str)] = &[(0, "None"), (1, "MD5"), (2, "SHA1"), (3, "SHA224"), (4, "SHA256"), (5, "SHA384"), (6, "SHA512"), (7, "SM3")];
const SIG_SIGS: &[(u64, &str)] = &[(0, "Anonymous"), (1, "RSA"), (2, "DSA"), (3, "ECDSA"), (7, "ED25519"), (8, "ED448")];
/// Random value that marks a ServerHello as a HelloRetryRequest: SHA-256("HelloRetryRequest").
pub const HRR: [u8; 32] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c];

fn find(t: &'static [(u64, &'static str)], v: u64) -> Option<&'static str> { t.iter().find(|x| x.0 == v).map(|x| x.1) }
pub fn grease(v: u64) -> bool { v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff }
const GREASE: &str = "Reserved (GREASE)";
pub fn suite_name(v: u64) -> Option<&'static str> { if grease(v) { Some(GREASE) } else { find(SUITES, v) } }
fn ext_name(v: u64) -> Option<&'static str> { if grease(v) { Some(GREASE) } else { find(EXTENSIONS, v) } }
fn group_name(v: u64) -> Option<&'static str> { if grease(v) { Some(GREASE) } else { find(GROUPS, v) } }
fn sig_name(v: u64) -> Option<&'static str> {
    find(SIG_SCHEMES, v).or_else(|| Some(match v {
        0x0101 => "MD5 RSA", 0x0202 => "SHA1 DSA", 0x0301 => "SHA224 RSA", 0x0302 => "SHA224 DSA", 0x0303 => "SHA224 ECDSA", 0x0402 => "SHA256 DSA", 0x0502 => "SHA384 DSA", 0x0602 => "SHA512 DSA",
        _ if grease(v) => GREASE, _ => return None,
    }))
}
pub fn version(v: u64) -> Option<&'static str> {
    Some(match v {
        0x0002 => "SSL 2.0", 0x0101 => "TLCP", 0x0300 => "SSL 3.0", 0x0301 => "TLS 1.0", 0x0302 => "TLS 1.1", 0x0303 => "TLS 1.2", 0x0304 => "TLS 1.3",
        0x0100 => "DTLS 1.0 (OpenSSL pre 0.9.8f)", 0xfeff => "DTLS 1.0", 0xfefd => "DTLS 1.2", 0xfefc => "DTLS 1.3",
        0x7f12 => "TLS 1.3 (draft 18)", 0x7f13 => "TLS 1.3 (draft 19)", 0x7f14 => "TLS 1.3 (draft 20)", 0x7f15 => "TLS 1.3 (draft 21)", 0x7f16 => "TLS 1.3 (draft 22)", 0x7f17 => "TLS 1.3 (draft 23)", 0x7f18 => "TLS 1.3 (draft 24)",
        0x7f19 => "TLS 1.3 (draft 25)", 0x7f1a => "TLS 1.3 (draft 26)", 0x7f1b => "TLS 1.3 (draft 27)", 0x7f1c => "TLS 1.3 (draft 28)", 0xfb17 => "TLS 1.3 (Facebook draft 23)", 0xfb1a => "TLS 1.3 (Facebook draft 26)",
        _ if grease(v) => GREASE, _ => return None,
    })
}
/// Drafts before 22 had no session ID or compression method in ServerHello.
fn short_sh(v: u16) -> bool { matches!(v, 0x7f00..=0x7f15) }
/// Folds draft and DTLS 1.3 versions onto 0x0304, DTLS onto the TLS version it derives from.
pub fn norm(v: u16) -> u16 { match v { 0xfefc => 0x0304, 0xfefd => 0x0303, 0xfeff | 0x0100 => 0x0302, 0x7f00..=0x7fff | 0xfb17 | 0xfb1a => 0x0304, v => v } }
fn qp_name(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "original_destination_connection_id", 1 => "max_idle_timeout", 2 => "stateless_reset_token", 3 => "max_udp_payload_size", 4 => "initial_max_data", 5 => "initial_max_stream_data_bidi_local",
        6 => "initial_max_stream_data_bidi_remote", 7 => "initial_max_stream_data_uni", 8 => "initial_max_streams_bidi", 9 => "initial_max_streams_uni", 10 => "ack_delay_exponent", 11 => "max_ack_delay",
        12 => "disable_active_migration", 13 => "preferred_address", 14 => "active_connection_id_limit", 15 => "initial_source_connection_id", 16 => "retry_source_connection_id", 17 => "version_information",
        32 => "max_datagram_frame_size", 0x2ab2 => "grease_quic_bit", 0x3127 => "google_initial_rtt", 0x3128 => "google_connection_options", 0x3129 => "google_user_agent", 0x4752 => "google_quic_version", 0xff73db => "version_information_draft",
        _ if v >= 27 && (v - 27) % 31 == 0 => "GREASE", _ => return None,
    })
}

/// What the message parsers need to know about the connection.
#[derive(Clone, Copy, Default, Debug)]
pub struct Ctx { /** Negotiated version folded by [`norm`], 0 if unknown. */ pub ver: u16, pub suite: u16, /** JA4 transport letter. */ pub proto: char }
impl Ctx { fn v13(&self) -> bool { self.ver == 0x0304 } fn dtls(&self) -> bool { self.proto == 'd' } }

pub fn name(typ: u8, body: &[u8]) -> &'static str {
    if typ == 2 && body.get(2..34) == Some(&HRR) { return "Hello Retry Request"; }
    find(HS_TYPES, typ as u64).unwrap_or("Unknown")
}
fn secs(v: u64) -> String {
    let (mut s, mut r) = (vec![], v);
    for (n, u) in [(86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")] { let k = r / n; r %= n; if k > 0 { s.push(format!("{k} {u}{}", if k == 1 { "" } else { "s" })); } }
    s.join(", ")
}
fn vec8<'a>(cx: &mut Cx<'a>, h: Hf, l: usize, f: usize, b: Buf<'a>, o: usize) -> R<usize> { let n = cx.be(h.f(l), b, o, 1)? as usize; cx.bytes(h.f(f), b, o + 1, n)?; Ok(o + 1 + n) }
fn vec16<'a>(cx: &mut Cx<'a>, h: Hf, l: usize, f: usize, b: Buf<'a>, o: usize) -> R<usize> { let n = cx.be(h.f(l), b, o, 2)? as usize; cx.bytes(h.f(f), b, o + 2, n)?; Ok(o + 2 + n) }
/// A bounds-checked sub-buffer (unlike `Buf::sub`, which clamps).
fn need<'a>(b: Buf<'a>, o: usize, n: usize) -> R<Buf<'a>> { b.bytes(o, n)?; Ok(b.sub(o, n)) }

/// Dissects one message under a "Handshake Protocol" node. `hdr` holds the 4-byte (DTLS: 12-byte) header.
pub fn message<'a>(cx: &mut Cx<'a>, h: Hf, hdr: Buf<'a>, b: Buf<'a>, c: Ctx) -> R {
    let t = hdr.u8(0)?;
    let nm = name(t, b.d);
    let n = cx.add(h.f(HS), hdr, 0, hdr.len() + b.len(), Value::None);
    label!(cx, n, "Handshake Protocol: {nm}");
    cx.open();
    header(cx, h, hdr)?;
    let r = body(cx, h, t, b, c);
    cx.close();
    r
}
pub fn header<'a>(cx: &mut Cx<'a>, h: Hf, hdr: Buf<'a>) -> R {
    cx.be(h.f(TYPE), hdr, 0, 1)?;
    cx.be(h.f(LENGTH), hdr, 1, 3)?;
    if hdr.len() >= 12 { cx.be(h.f(MSG_SEQ), hdr, 4, 2)?; cx.be(h.f(FRAG_OFF), hdr, 6, 3)?; cx.be(h.f(FRAG_LEN), hdr, 9, 3)?; }
    Ok(())
}
fn body<'a>(cx: &mut Cx<'a>, h: Hf, t: u8, b: Buf<'a>, c: Ctx) -> R {
    let len = b.len();
    match t {
        1 | 2 | 6 => hello(cx, h, t, b, c)?,
        3 => { cx.be(h.f(VERSION), b, 0, 2)?; vec8(cx, h, HV_CLEN, HV_COOKIE, b, 2)?; }
        4 => {
            text!(cx, b, 0, len, "TLS Session Ticket"); cx.open();
            let v = cx.be(h.f(T_HINT), b, 0, 4)?;
            if cx.full() { let i = cx.nodes.len() - 1; label!(cx, i, "Session Ticket Lifetime Hint: {v} seconds{}", if v > 0 { format!(" ({})", secs(v)) } else { String::new() }); }
            let mut o = 4;
            if c.v13() { 
                cx.be(h.f(T_AGE), b, 4, 4)?;
                // Drafts before 21 had no nonce: the ticket and extensions then fill the message exactly.
                let old = b.be16(8).is_ok_and(|n| { let e = 10 + n as usize; b.be16(e).is_ok_and(|m| e + 2 + m as usize == len) });
                o = if old { 8 } else { vec8(cx, h, T_NLEN, T_NONCE, b, 8)? };
            }
            let n = cx.be(h.f(T_LEN), b, o, 2)? as usize;
            let n = n.min(len.saturating_sub(o + 2));
            cx.bytes(h.f(TICKET), b, o + 2, n)?;
            if c.v13() { extensions(cx, h, t, b, o + 2 + n, c, &mut Hello::default())?; }
            cx.close();
        }
        8 => { extensions(cx, h, t, b, 0, c, &mut Hello::default())?; }
        11 => certs(cx, h, b, c)?,
        12 => server_kx(cx, h, b, c)?,
        13 => {
            let mut o = 0;
            if c.v13() { o = ctx8(cx, h, b, 0)?; extensions(cx, h, t, b, o, c, &mut Hello::default())?; return Ok(()); }
            let n = cx.be(h.f(CT_COUNT), b, o, 1)? as usize;
            let i = cx.add(h.f(CTS), b, 1, n, Value::None); label!(cx, i, "Certificate types ({n} type{})", if n == 1 { "" } else { "s" });
            cx.open(); for k in 0..n { cx.be(h.f(CT), b, 1 + k, 1)?; } cx.close();
            o = 1 + n;
            if c.ver >= 0x0303 { o = sig_algs(cx, h, b, o)?; }
            dnames(cx, h, b, o)?;
        }
        15 => {
            let mut o = 0;
            if c.ver >= 0x0303 || c.ver == 0 { sig_alg(cx, h, b, 0)?; o = 2; }
            vec16(cx, h, CV_LEN, CV_SIG, b, o)?;
        }
        16 => client_kx(cx, h, b, c)?,
        20 => { cx.bytes(h.f(VERIFY), b, 0, len)?; }
        22 => { let k = cx.be(h.f(ST_TYPE), b, 0, 1)?; if k == 1 { cx.be(h.f(OCSP_LEN), b, 1, 3)?; } }
        24 => { cx.be(h.f(KEYUPD), b, 0, 1)?; }
        25 => {
            let a = cx.be(h.f(CC_ALG), b, 0, 2)?;
            let u = cx.be(h.f(CC_ULEN), b, 2, 3)? as usize;
            let n = cx.be(h.f(CC_CLEN), b, 5, 3)? as usize;
            let d = cx.bytes(h.f(CC_MSG), b, 8, n)?;
            if cx.mode != Mode::Columns { if let Some(v) = inflate(a, d, u) { let s = cx.source_vec("Decompressed certificate", &v); certs(cx, h, s, c)?; } }
        }
        67 => { let o = { let n = cx.be(h.f(NPN_SLEN), b, 0, 1)? as usize; cx.str(h.f(NPN_SEL), b, 1, n)?; 1 + n }; vec8(cx, h, NPN_PLEN, NPN_PAD, b, o)?; }
        _ => {}
    }
    Ok(())
}
/// RFC 8879 certificate decompression, bounded by the declared size.
fn inflate(alg: u64, d: &[u8], max: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let (mut v, lim) = (vec![], max.min(1 << 20) as u64);
    match alg {
        1 => flate2::read::ZlibDecoder::new(d).take(lim).read_to_end(&mut v).ok()?,
        2 => brotli_decompressor::Decompressor::new(d, 4096).take(lim).read_to_end(&mut v).ok()?,
        3 => zstd::stream::read::Decoder::new(d).ok()?.take(lim).read_to_end(&mut v).ok()?,
        _ => return None,
    };
    Some(v)
}
fn ctx8<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, o: usize) -> R<usize> {
    let n = cx.be(h.f(CRC_LEN), b, o, 1)? as usize;
    if n > 0 { cx.bytes(h.f(CRC), b, o + 1, n)?; }
    Ok(o + 1 + n)
}
fn certs<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, c: Ctx) -> R {
    let mut o = if c.v13() { ctx8(cx, h, b, 0)? } else { 0 };
    let n = cx.be(h.f(CERTS_LEN), b, o, 3)? as usize;
    o += 3;
    let e = o + n;
    if n == 0 { return Ok(()); }
    need(b, o, n)?;
    let i = cx.add(h.f(CERTS), b, o, n, Value::None); label!(cx, i, "Certificates ({n} bytes)");
    cx.open();
    while o < e {
        let l = cx.be(h.f(CERT_LEN), b, o, 3)? as usize;
        let d = cx.bytes(h.f(CERT), b, o + 3, l)?;
        if !d.is_empty() && cx.mode != Mode::Columns {
            cx.open();
            let depth = cx.depth;
            if super::x509::certificate(cx, b.sub(o + 3, l)).is_err() { cx.depth = depth; cx.expert(Sev::Warn, "Malformed", "Certificate could not be decoded"); }
            cx.close();
        }
        o += 3 + l;
        if c.v13() { o = extensions(cx, h, 11, b, o, c, &mut Hello::default())?; }
    }
    cx.close();
    Ok(())
}
fn dnames<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, o: usize) -> R {
    let n = cx.be(h.f(DNS_LEN), b, o, 2)? as usize;
    if n == 0 { return Ok(()); }
    let d = need(b, o + 2, n)?;
    let i = cx.add(h.f(DNS), d, 0, n, Value::None); label!(cx, i, "Distinguished Names ({n} byte{})", if n == 1 { "" } else { "s" });
    cx.open();
    let mut o = 0;
    while o < n {
        let l = cx.be(h.f(DN_LEN), d, o, 2)? as usize;
        let x = need(d, o + 2, l)?;
        cx.add(h.f(DN), x, 0, l, Value::None);
        cx.open(); if cx.mode != Mode::Columns { super::x509::dname(cx, x)?; } cx.close();
        o += 2 + l;
    }
    cx.close();
    Ok(())
}
fn sig_alg<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, o: usize) -> R<u64> {
    let v = cx.be(h.f(SIGALG), b, o, 2)?;
    cx.open(); cx.be(h.f(SIG_HASH), b, o, 1)?; cx.be(h.f(SIG_SIG), b, o + 1, 1)?; cx.close();
    Ok(v)
}
fn sig_algs<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, o: usize) -> R<usize> {
    let n = cx.be(h.f(SIGS_LEN), b, o, 2)? as usize;
    need(b, o + 2, n)?;
    let i = cx.add(h.f(SIGS), b, o + 2, n, Value::None); label!(cx, i, "Signature Hash Algorithms ({} algorithm{})", n / 2, if n == 2 { "" } else { "s" });
    cx.open(); for k in 0..n / 2 { sig_alg(cx, h, b, o + 2 + 2 * k)?; } cx.close();
    Ok(o + 2 + n)
}
fn server_kx<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, c: Ctx) -> R {
    let Some(s) = suite(c.suite) else { return Ok(()) };
    let anon = suite_name(c.suite as u64).is_some_and(|n| n.contains("anon"));
    let len = b.len();
    let title = match s.kx { Kx::Ecdhe => "EC Diffie-Hellman Server Params", Kx::Dhe => "Diffie-Hellman Server Params", Kx::Psk | Kx::RsaPsk => "PSK Server Params", Kx::EcdhePsk => "EC Diffie-Hellman PSK Server Params", Kx::DhePsk => "Diffie-Hellman PSK Server Params", _ => return Ok(()) };
    text!(cx, b, 0, len, "{title}");
    cx.open();
    let mut o = 0;
    if matches!(s.kx, Kx::Psk | Kx::RsaPsk | Kx::EcdhePsk | Kx::DhePsk) { o = vec16(cx, h, HINT_LEN, HINT, b, 0)?; }
    if matches!(s.kx, Kx::Ecdhe | Kx::EcdhePsk) {
        if cx.be(h.f(CURVE_TYPE), b, o, 1)? != 3 { cx.close(); return Ok(()); }
        cx.be(h.f(CURVE), b, o + 1, 2)?;
        o = vec8(cx, h, SPOINT_LEN, SPOINT, b, o + 3)?;
    } else if matches!(s.kx, Kx::Dhe | Kx::DhePsk) { o = vec16(cx, h, P_LEN, P, b, o)?; o = vec16(cx, h, G_LEN, G, b, o)?; o = vec16(cx, h, YS_LEN, YS, b, o)?; }
    if matches!(s.kx, Kx::Ecdhe | Kx::Dhe) && !anon && o < len {
        if c.ver >= 0x0303 { sig_alg(cx, h, b, o)?; o += 2; }
        vec16(cx, h, SIG_LEN, SIG, b, o)?;
    }
    cx.close();
    Ok(())
}
fn client_kx<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>, c: Ctx) -> R {
    let Some(s) = suite(c.suite) else { return Ok(()) };
    let len = b.len();
    let title = match s.kx { Kx::Rsa => "RSA Encrypted PreMaster Secret", Kx::Ecdhe => "EC Diffie-Hellman Client Params", Kx::Dhe => "Diffie-Hellman Client Params", Kx::Psk => "PSK Client Params", Kx::EcdhePsk => "EC Diffie-Hellman PSK Client Params", Kx::DhePsk => "Diffie-Hellman PSK Client Params", Kx::RsaPsk => "RSA PSK Client Params", _ => return Ok(()) };
    text!(cx, b, 0, len, "{title}");
    cx.open();
    let mut o = 0;
    if matches!(s.kx, Kx::Psk | Kx::EcdhePsk | Kx::DhePsk | Kx::RsaPsk) { o = vec16(cx, h, IDENT_LEN, IDENT, b, 0)?; }
    match s.kx {
        Kx::Ecdhe | Kx::EcdhePsk => { vec8(cx, h, CPOINT_LEN, CPOINT, b, o)?; }
        Kx::Dhe | Kx::DhePsk => { vec16(cx, h, YC_LEN, YC, b, o)?; }
        // SSL 3.0 omits the length.
        Kx::Rsa | Kx::RsaPsk => if c.ver == 0x0300 { cx.bytes(h.f(EPMS), b, o, len - o)?; } else { vec16(cx, h, EPMS_LEN, EPMS, b, o)?; },
        _ => {}
    }
    cx.close();
    Ok(())
}

/// Values collected from a hello for fingerprinting.
#[derive(Default)]
struct Hello { sni: bool, ver: u16, ciphers: Vec<u16>, exts: Vec<u16>, groups: Vec<u16>, fmts: Vec<u8>, sigs: Vec<u16>, vers: Vec<u16>, alpn: Option<Vec<u8>> }
fn join<T: std::fmt::Display>(v: impl Iterator<Item = T>, sep: char) -> String { let mut s = String::new(); for (i, x) in v.enumerate() { if i > 0 { s.push(sep); } let _ = write!(s, "{x}"); } s }
fn hex4(v: &[u16]) -> String { join(v.iter().map(|x| format!("{x:04x}")), ',') }
impl Hello {
    fn ja3(&self) -> String {
        let f = |v: &[u16]| join(v.iter().filter(|x| !grease(**x as u64)), '-');
        format!("{},{},{},{},{}", self.ver, f(&self.ciphers), f(&self.exts), f(&self.groups), join(self.fmts.iter(), '-'))
    }
    /// JA4 and its raw form.
    fn ja4(&self, proto: char) -> (String, String) {
        let ng = |v: &[u16]| -> Vec<u16> { v.iter().copied().filter(|x| !grease(*x as u64)).collect() };
        let (mut cs, mut ex, sg) = (ng(&self.ciphers), ng(&self.exts), &self.sigs);
        let dt = proto == 'd';
        let v = ng(&self.vers).into_iter().reduce(|a, b| if dt { a.min(b) } else { a.max(b) }).unwrap_or(self.ver);
        let v = match v { 0x0304 => "13", 0x0303 => "12", 0x0302 => "11", 0x0301 => "10", 0x0300 => "s3", 0x0002 => "s2", 0xfeff => "d1", 0xfefd => "d2", 0xfefc => "d3", _ => "00" };
        let al = match self.alpn.as_deref() {
            Some([]) | None => "00".to_string(),
            Some(a) => { let (x, y) = (a[0], a[a.len() - 1]); if x.is_ascii_alphanumeric() && y.is_ascii_alphanumeric() { format!("{}{}", x as char, y as char) } else { format!("{:x}{:x}", x >> 4, y & 15) } }
        };
        let a = format!("{proto}{v}{}{:02}{:02}{al}", if self.exts.contains(&0) { 'd' } else { 'i' }, cs.len().min(99), ex.len().min(99));
        cs.sort_unstable();
        ex.retain(|e| *e != 0 && *e != 16);
        ex.sort_unstable();
        let (b, mut e) = (hex4(&cs), hex4(&ex));
        if !sg.is_empty() { e = format!("{e}_{}", hex4(sg)); }
        let hash = |s: &str, none: bool| if none { "000000000000".to_string() } else { hexstr(&sha256(s.as_bytes())[..6]) };
        (format!("{a}_{}_{}", hash(&b, cs.is_empty()), hash(&e, ex.is_empty())), format!("{a}_{b}_{e}"))
    }
}

fn hello<'a>(cx: &mut Cx<'a>, h: Hf, t: u8, b: Buf<'a>, c: Ctx) -> R {
    let ch = t == 1;
    let mut x = Hello { ver: cx.be(h.f(VERSION), b, 0, 2)? as u16, ..Default::default() };
    if t == 6 {
        // Drafts before 22 had a separate message type.
        x.ciphers.push(cx.be(h.f(CSUITE), b, 2, 2)? as u16);
        extensions(cx, h, t, b, 4, c, &mut x)?;
        return Ok(());
    }
    cx.bytes(h.f(RANDOM), b, 2, 32)?;
    // TLS 1.3 made all 32 bytes random.
    if !c.v13() {
        cx.open();
        let s = b.be32(2)?; cx.add(h.f(RANDOM_TIME), b, 2, 4, Value::T(s as i64 * 1_000_000_000));
        cx.bytes(h.f(RANDOM_BYTES), b, 6, 28)?;
        cx.close();
    }
    let short = !ch && short_sh(x.ver);
    let mut o = 34;
    if !short { let n = cx.be(h.f(SID_LEN), b, 34, 1)? as usize; if n > 0 { cx.bytes(h.f(SID), b, 35, n)?; } o += 1 + n; }
    if ch {
        if c.dtls() { let n = cx.be(h.f(HV_CLEN), b, o, 1)? as usize; if n > 0 { cx.bytes(h.f(HV_COOKIE), b, o + 1, n)?; } o += 1 + n; }
        let n = cx.be(h.f(SUITES_LEN), b, o, 2)? as usize;
        need(b, o + 2, n)?;
        let i = cx.add(h.f(CSUITES), b, o + 2, n, Value::None); label!(cx, i, "Cipher Suites ({} suite{})", n / 2, if n == 2 { "" } else { "s" });
        cx.open(); for k in 0..n / 2 { x.ciphers.push(cx.be(h.f(CSUITE), b, o + 2 + 2 * k, 2)? as u16); } cx.close();
        o += 2 + n;
        let n = cx.be(h.f(COMP_LEN), b, o, 1)? as usize;
        let i = cx.add(h.f(COMPS), b, o + 1, n, Value::None); label!(cx, i, "Compression Methods ({n} method{})", if n == 1 { "" } else { "s" });
        cx.open(); for k in 0..n { cx.be(h.f(COMP), b, o + 1 + k, 1)?; } cx.close();
        o += 1 + n;
    } else {
        x.ciphers.push(cx.be(h.f(CSUITE), b, o, 2)? as u16);
        if short { o += 2; } else { cx.be(h.f(COMP), b, o + 2, 1)?; o += 3; }
    }
    if o < b.len() { extensions(cx, h, if name(t, b.d) == "Hello Retry Request" { 6 } else { t }, b, o, c, &mut x)?; }
    if cx.mode == Mode::Columns { return Ok(()); }
    let gen = |cx: &mut Cx<'a>, f: usize, s: &str| { let s = cx.arena.alloc_str(s); cx.gen(h.f(f), Value::S(s)); };
    if ch {
        let (a, r) = x.ja4(c.proto);
        gen(cx, JA4, &a); gen(cx, JA4R, &r);
        let j = x.ja3();
        gen(cx, JA3F, &j); gen(cx, JA3, &md5_hex(j.as_bytes()));
    } else {
        let j = format!("{},{},{}", x.ver, x.ciphers[0], join(x.exts.iter().filter(|e| !grease(**e as u64)), '-'));
        gen(cx, JA3SF, &j); gen(cx, JA3S, &md5_hex(j.as_bytes()));
    }
    Ok(())
}

/// An extensions block (2-byte length first) at `o`; returns the offset after it.
fn extensions<'a>(cx: &mut Cx<'a>, h: Hf, t: u8, b: Buf<'a>, o: usize, c: Ctx, x: &mut Hello) -> R<usize> {
    let n = cx.be(h.f(EXTS_LEN), b, o, 2)? as usize;
    let e = need(b, o + 2, n)?;
    let mut p = 0;
    while p < n {
        let (ty, l) = (e.be16(p)?, e.be16(p + 2)? as usize);
        let v = need(e, p + 4, l)?;
        x.exts.push(ty);
        let i = cx.add(h.f(EXT), e, p, 4 + l, Value::None);
        let nm = ext_name(ty as u64);
        match nm { Some(s) => label!(cx, i, "Extension: {s} (len={l})"), None => label!(cx, i, "Extension: Unknown type {ty} (len={l})") }
        cx.open();
        cx.be(h.f(EXT_TYPE), e, p, 2)?; cx.be(h.f(EXT_LEN), e, p + 2, 2)?;
        let depth = cx.depth;
        // One bad extension does not hide the rest.
        if extension(cx, h, t, ty, v, c, x, i).is_err() { cx.depth = depth; cx.expert(Sev::Error, "Malformed", "Extension is truncated"); }
        cx.close();
        p += 4 + l;
    }
    Ok(o + 2 + n)
}
fn extension<'a>(cx: &mut Cx<'a>, h: Hf, t: u8, ty: u16, b: Buf<'a>, c: Ctx, x: &mut Hello, i: N) -> R {
    let (n, ch) = (b.len(), t == 1);
    match ty {
        0 if n > 0 => {
            text!(cx, b, 0, n, "Server Name Indication extension"); cx.open();
            let l = cx.be(h.f(SNI_LLEN), b, 0, 2)? as usize;
            let mut o = 2;
            while o < (2 + l).min(n) { cx.be(h.f(SNI_TYPE), b, o, 1)?; let k = cx.be(h.f(SNI_LEN), b, o + 1, 2)? as usize; let s = cx.str(h.f(SNI), b, o + 3, k)?; append!(cx, i, " name={s}"); if ch && !std::mem::replace(&mut x.sni, true) { info_add!(cx, " (SNI={s})"); } o += 3 + k; }
            cx.close();
        }
        1 if n > 0 => { cx.be(h.f(MAXFRAG), b, 0, 1)?; }
        5 if ch => { cx.be(h.f(ST_TYPE), b, 0, 1)?; let r = cx.be(h.f(ST_RLEN), b, 1, 2)? as usize; cx.be(h.f(ST_ELEN), b, 3 + r, 2)?; }
        5 if n > 0 => { cx.be(h.f(ST_TYPE), b, 0, 1)?; cx.be(h.f(OCSP_LEN), b, 1, 3)?; }
        10 => {
            let l = cx.be(h.f(GROUPS_LEN), b, 0, 2)? as usize;
            let k = cx.add(h.f(GROUP_LIST), b, 2, l, Value::None); label!(cx, k, "Supported Groups ({} group{})", l / 2, if l == 2 { "" } else { "s" });
            cx.open(); for k in 0..l / 2 { x.groups.push(cx.be(h.f(GROUP), b, 2 + 2 * k, 2)? as u16); } cx.close();
        }
        11 => {
            let l = cx.be(h.f(ECPF_LEN), b, 0, 1)? as usize;
            let k = cx.add(h.f(ECPFS), b, 1, l, Value::None); label!(cx, k, "Elliptic curves point formats ({l})");
            cx.open(); for k in 0..l { x.fmts.push(cx.be(h.f(ECPF), b, 1 + k, 1)? as u8); } cx.close();
        }
        13 | 50 => { sig_algs(cx, h, b, 0)?; if ty == 13 { for k in 0..b.be16(0)? as usize / 2 { x.sigs.push(b.be16(2 + 2 * k)?); } } }
        34 if ch => { sig_algs(cx, h, b, 0)?; }
        14 if c.dtls() => { let l = cx.be(h.f(SRTP_LEN), b, 0, 2)? as usize; for k in 0..l / 2 { cx.be(h.f(SRTP), b, 2 + 2 * k, 2)?; } let m = cx.be(h.f(MKI_LEN), b, 2 + l, 1)? as usize; if m > 0 { cx.bytes(h.f(MKI), b, 3 + l, m)?; } }
        15 => { cx.be(h.f(HB_MODE), b, 0, 1)?; }
        16 => {
            let l = cx.be(h.f(ALPN_LEN), b, 0, 2)? as usize;
            cx.add(h.f(ALPN_LIST), b, 2, l, Value::None); cx.open();
            let mut o = 2;
            while o < (2 + l).min(n) { let k = cx.be(h.f(ALPN_SLEN), b, o, 1)? as usize; cx.str(h.f(ALPN), b, o + 1, k)?; x.alpn.get_or_insert_with(|| b.d[o + 1..o + 1 + k].to_vec()); o += 1 + k; }
            cx.close();
        }
        17 if ch => {
            let l = cx.be(h.f(ST_LLEN), b, 0, 2)? as usize;
            let mut o = 2;
            while o < (2 + l).min(n) { cx.be(h.f(ST_TYPE), b, o, 1)?; let k = cx.be(h.f(ST_LEN), b, o + 1, 2)? as usize; let r = cx.be(h.f(ST_RLEN), b, o + 3, 2)? as usize; cx.be(h.f(ST_ELEN), b, o + 5 + r, 2)?; o += 3 + k; }
        }
        18 if n > 0 => sct_list(cx, h, b)?,
        21 => { cx.bytes(h.f(PADDING), b, 0, n)?; }
        27 => { let l = cx.be(h.f(CC_LEN), b, 0, 1)? as usize; for k in 0..l / 2 { cx.be(h.f(CC_ALG), b, 1 + 2 * k, 2)?; } }
        28 => { cx.be(h.f(RSL), b, 0, 2)?; }
        35 => { cx.bytes(h.f(X_TICKET), b, 0, n)?; }
        41 => {
            text!(cx, b, 0, n, "Pre-Shared Key extension"); cx.open();
            if ch {
                let l = cx.be(h.f(PSK_ILEN), b, 0, 2)? as usize;
                let mut o = 2;
                while o < 2 + l { let k = b.be16(o)? as usize; text!(cx, b, o, k + 6, "PSK Identity (length: {k})"); cx.open(); o = vec16(cx, h, PSK_IDLEN, PSK_ID, b, o)?; cx.be(h.f(PSK_AGE), b, o, 4)?; cx.close(); o += 4; }
                let l = cx.be(h.f(PSK_BLEN), b, o, 2)? as usize;
                cx.add(h.f(PSK_BS), b, o + 2, l, Value::None); cx.open();
                o += 2;
                let e = o + l;
                while o < e { let k = b.u8(o)? as usize; let j = cx.add(h.f(PSK_B), b, o, k + 1, Value::None); label!(cx, j, "PSK Binder (length: {k})"); cx.open(); o = vec8(cx, h, PSK_B1LEN, PSK_BINDER, b, o)?; cx.close(); }
                cx.close();
            } else if t == 2 { cx.be(h.f(PSK_SEL), b, 0, 2)?; }
            cx.close();
        }
        42 if t == 4 => { cx.be(h.f(EARLY_MAX), b, 0, 4)?; }
        42 => {}
        43 => {
            let (mut o, e) = if ch { let l = cx.be(h.f(VERS_LEN), b, 0, 1)? as usize; (1, (1 + l).min(n)) } else { (0, 2) };
            let first = o;
            while o < e { let v = cx.be(h.f(VERS), b, o, 2)?; x.vers.push(v as u16); append!(cx, i, "{}{}", if o == first { " " } else { ", " }, version(v).unwrap_or("Unknown")); o += 2; }
        }
        44 => { vec16(cx, h, COOKIE_LEN, COOKIE, b, 0)?; }
        45 => { let l = cx.be(h.f(PKM_LEN), b, 0, 1)? as usize; for k in 0..l { cx.be(h.f(PKM), b, 1 + k, 1)?; } }
        47 => dnames(cx, h, b, 0)?,
        51 | 40 => {
            text!(cx, b, 0, n, "Key Share extension"); cx.open();
            if t == 6 { let g = cx.be(h.f(KS_SEL), b, 0, 2)?; append!(cx, i, " {}", group_name(g).unwrap_or("Unknown")); }
            else {
                let (mut o, e) = if ch { let l = cx.be(h.f(KS_LEN), b, 0, 2)? as usize; (2, (2 + l).min(n)) } else { (0, n) };
                let first = o;
                while o < e {
                    let (g, l) = (b.be16(o)? as u64, b.be16(o + 2)? as usize);
                    let gn = group_name(g).unwrap_or("Unknown");
                    append!(cx, i, "{}{gn}", if o == first { " " } else { ", " });
                    text!(cx, b, o, 4 + l, "Key Share Entry: Group: {gn}, Key Exchange length: {l}");
                    cx.open(); cx.be(h.f(KS_GROUP), b, o, 2)?; o = vec16(cx, h, KS_KLEN, KS_KEY, b, o + 2)?; cx.close();
                }
            }
            cx.close();
        }
        53 | 54 => { let l = cx.be(h.f(CID_LEN), b, 0, 1)? as usize; if l > 0 { cx.bytes(h.f(CID), b, 1, l)?; } }
        57 | 65445 => quic_params(cx, h, b)?,
        13172 if n > 0 => { text!(cx, b, 0, n, "Next Protocol Negotiation"); cx.open(); let mut o = 0; while o < n { let k = cx.be(h.f(NPN_LEN), b, o, 1)? as usize; cx.str(h.f(NPN), b, o + 1, k)?; o += 1 + k; } cx.close(); }
        17513 | 17613 if ch => {
            let l = cx.be(h.f(ALPS_LEN), b, 0, 2)? as usize;
            cx.add(h.f(ALPS_LIST), b, 2, l, Value::None); cx.open();
            let mut o = 2;
            while o < (2 + l).min(n) { let k = cx.be(h.f(ALPS_SLEN), b, o, 1)? as usize; cx.str(h.f(ALPS), b, o + 1, k)?; o += 1 + k; }
            cx.close();
        }
        17513 | 17613 => { cx.bytes(h.f(ALPS_SET), b, 0, n)?; }
        65037 if ch => {
            if cx.be(h.f(ECH_TYPE), b, 0, 1)? == 0 {
                let (k, a) = (b.be16(1)?, b.be16(3)?);
                let j = cx.add(h.f(ECH_SUITE), b, 1, 4, Value::None);
                label!(cx, j, "Cipher Suite: {}/{}", h.f(ECH_KDF).lookup(k as u64).unwrap_or("Unknown"), h.f(ECH_AEAD).lookup(a as u64).unwrap_or("Unknown"));
                cx.open(); cx.be(h.f(ECH_KDF), b, 1, 2)?; cx.be(h.f(ECH_AEAD), b, 3, 2)?; cx.close();
                cx.be(h.f(ECH_CFG), b, 5, 1)?;
                let o = vec16(cx, h, ECH_ELEN, ECH_ENC, b, 6)?;
                vec16(cx, h, ECH_PLEN, ECH_PAY, b, o)?;
            }
        }
        65037 if t == 6 => { cx.bytes(h.f(ECH_CONF), b, 0, n)?; }
        65281 => { text!(cx, b, 0, n, "Renegotiation Info extension"); cx.open(); let l = cx.be(h.f(RENEG_LEN), b, 0, 1)? as usize; if l > 0 { cx.bytes(h.f(RENEG), b, 1, l)?; } cx.close(); }
        0 | 1 | 5 | 17 | 18 | 22 | 23 | 49 | 13172 => {}
        _ => { cx.bytes(h.f(EXT_DATA), b, 0, n)?; }
    }
    Ok(())
}
/// SignedCertificateTimestampList (RFC 6962 section 3.3).
pub fn sct_list<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>) -> R {
    let l = cx.be(h.f(SCTS_LEN), b, 0, 2)? as usize;
    let mut o = 2;
    while o < (2 + l).min(b.len()) {
        let n = b.be16(o)? as usize;
        let s = need(b, o + 2, n)?;
        text!(cx, b, o, n + 2, "Signed Certificate Timestamp"); cx.open();
        cx.be(h.f(SCT_LEN), b, o, 2)?;
        if cx.be(h.f(SCT_VER), s, 0, 1)? != 0 { cx.close(); o += 2 + n; continue; }
        cx.bytes(h.f(SCT_LOG), s, 1, 32)?;
        let ms = s.be64(33)?; cx.add(h.f(SCT_TIME), s, 33, 8, Value::T((ms as i64).wrapping_mul(1_000_000)));
        let x = cx.be(h.f(SCT_XLEN), s, 41, 2)? as usize;
        sig_alg(cx, h, s, 43 + x)?;
        vec16(cx, h, SCT_SLEN, SCT_SIG, s, 45 + x)?;
        cx.close();
        o += 2 + n;
    }
    Ok(())
}
/// QUIC variable-length integer: value and size.
pub fn varint(b: &[u8], o: usize) -> R<(u64, usize)> {
    let f = *b.get(o).ok_or(Short)?;
    let n = 1usize << (f >> 6);
    let d = b.get(o..o + n).ok_or(Short)?;
    Ok((d[1..].iter().fold((f & 0x3f) as u64, |a, x| a << 8 | *x as u64), n))
}
fn quic_params<'a>(cx: &mut Cx<'a>, h: Hf, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let (id, a) = varint(b.d, o)?;
        let (l, k) = varint(b.d, o + a)?;
        let l = l as usize;
        let v = need(b, o + a + k, l)?;
        let i = text!(cx, b, o, a + k + l, "Parameter: {} (len={l})", qp_name(id).unwrap_or("Unknown"));
        cx.open();
        let j = cx.add(h.f(QP_TYPE), b, o, a, Value::U(id));
        label!(cx, j, "Type: {} ({id:#04x})", qp_name(id).unwrap_or("Unknown")); cx.add(h.f(QP_LEN), b, o + a, k, Value::U(l as u64));
        if l > 0 { cx.bytes(h.f(QP_VAL), v, 0, l)?; }
        let f = match id { 1 => QP_IDLE, 3 => QP_UDP, 4 => QP_MD, 5 => QP_BL, 6 => QP_BR, 7 => QP_UNI, 8 => QP_SB, 9 => QP_SU, 10 => QP_ADE, 11 => QP_MAD, 14 => QP_CIDS, 32 => QP_DG, 0x3127 => QP_GRTT, _ => 0 };
        if f != 0 {
            let (n, s) = varint(v.d, 0)?;
            cx.add(h.f(f), v, 0, s, Value::U(n));
            append!(cx, i, " {n}{}", match id { 1 | 11 => " ms", 0x3127 => " us", _ => "" });
        }
        match id {
            0 => { cx.bytes(h.f(QP_ODCID), v, 0, l)?; }
            2 => { cx.bytes(h.f(QP_SRT), v, 0, l)?; }
            15 => { cx.bytes(h.f(QP_ISCID), v, 0, l)?; }
            16 => { cx.bytes(h.f(QP_RSCID), v, 0, l)?; }
            13 => {
                cx.ip4(h.f(QP_PA4), v, 0)?; cx.be(h.f(QP_PP4), v, 4, 2)?; cx.ip6(h.f(QP_PA6), v, 6)?; cx.be(h.f(QP_PP6), v, 22, 2)?;
                let n = cx.be(h.f(QP_PCL), v, 24, 1)? as usize; cx.bytes(h.f(QP_PCID), v, 25, n)?; cx.bytes(h.f(QP_PSRT), v, 25 + n, 16)?;
            }
            17 | 0xff73db => for (j, k) in (0..l / 4).enumerate() { cx.be(h.f(if j == 0 { QP_CV } else { QP_OV }), v, 4 * k, 4)?; },
            0x3128 => { cx.bytes(h.f(QP_GOPT), v, 0, l)?; }
            0x3129 => { cx.str(h.f(QP_GUA), v, 0, l)?; }
            0x4752 => { cx.be(h.f(QP_GV), v, 0, 4)?; if l > 4 { let n = cx.be(h.f(QP_GSL), v, 4, 1)? as usize; for k in 0..n / 4 { cx.be(h.f(QP_GSV), v, 5 + 4 * k, 4)?; } } }
            _ => {}
        }
        cx.close();
        o += a + k + l;
    }
    Ok(())
}

/// Facts a decoder extracts from hellos to follow the connection.
#[derive(Default, Clone, Debug)]
pub struct HelloFacts { pub ver: u16, pub random: [u8; 32], pub suite: u16, pub etm: bool, pub early: bool, pub hrr: bool, /** Oldest version offered in supported_versions, or 0. */ pub low: u16, pub alpn: Option<Box<str>>, /** Connection ID the sender wants to receive (DTLS). */ pub cid: Option<u8> }
fn ext_facts(b: Buf, o: usize, ch: bool, f: &mut HelloFacts) -> R {
    let n = b.be16(o)? as usize;
    let e = need(b, o + 2, n)?;
    let mut p = 0;
    while p < n {
        let (ty, l) = (e.be16(p)?, e.be16(p + 2)? as usize);
        let v = need(e, p + 4, l)?;
        match ty {
            16 => { let k = v.u8(2)? as usize; f.alpn = Some(String::from_utf8_lossy(v.bytes(3, k)?).into()); }
            22 => f.etm = true, 42 => f.early = true,
            43 if !ch => f.ver = v.be16(0)?,
            43 => f.low = v.at(1).d.chunks_exact(2).map(|x| u16::from_be_bytes([x[0], x[1]])).filter(|x| !grease(*x as u64)).map(norm).min().unwrap_or(0),

            54 => f.cid = v.u8(0).ok(),
            _ => {}
        }
        p += 4 + l;
    }
    Ok(())
}
/// Parses a ClientHello/ServerHello body.
pub fn facts(t: u8, d: &[u8], dtls: bool) -> R<HelloFacts> {
    let b = Buf::new(d);
    let mut f = HelloFacts { ver: b.be16(0)?, random: b.arr(2)?, ..Default::default() };
    f.hrr = f.random == HRR;
    if t != 1 && short_sh(f.ver) { f.suite = b.be16(34)?; ext_facts(b, 36, false, &mut f)?; return Ok(f); }
    let mut o = 35 + b.u8(34)? as usize;
    if t == 1 {
        if dtls { o += 1 + b.u8(o)? as usize; }
        o += 2 + b.be16(o)? as usize;
        o += 1 + b.u8(o)? as usize;
    } else { f.suite = b.be16(o)?; o += 3; }
    if o < d.len() { ext_facts(b, o, t == 1, &mut f)?; }
    Ok(f)
}
/// Newest version in a DTLS ClientHello's supported_versions (lower numbers are newer).
pub fn offered(d: &[u8]) -> Option<u16> {
    let b = Buf::new(d);
    let mut o = 35 + b.u8(34).ok()? as usize;
    o += 1 + b.u8(o).ok()? as usize;
    o += 2 + b.be16(o).ok()? as usize;
    o += 3 + b.u8(o).ok()? as usize;
    while let (Ok(t), Ok(l)) = (b.be16(o), b.be16(o + 2)) {
        if t == 43 { return b.bytes(o + 5, (l as usize).saturating_sub(1)).ok()?.chunks_exact(2).map(|v| u16::from_be_bytes([v[0], v[1]])).filter(|v| v >> 8 == 0xfe).min(); }
        o += 4 + l as usize;
    }
    None
}
/// ALPN choice carried by a TLS 1.3 EncryptedExtensions body.
pub fn ee_facts(d: &[u8]) -> HelloFacts { let mut f = HelloFacts::default(); let _ = ext_facts(Buf::new(d), 0, false, &mut f); f }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprints() {
        let x = Hello { ver: 0x0303, ciphers: vec![0x2f, 0xff], exts: vec![35, 13, 15], sigs: vec![0x0601, 0x0203], ..Default::default() };
        assert_eq!(x.ja3(), "771,47-255,35-13-15,,");
        assert_eq!(md5_hex(x.ja3().as_bytes()), "4ca5b7a4ac1cb43284f26f312d508b2d");
        let (a, r) = x.ja4('t');
        assert!(a.starts_with("t12i020300_a5878986a7c9_"));
        assert_eq!(r, "t12i020300_002f,00ff_000d,000f,0023_0601,0203");
    }
    #[test]
    fn varints() {
        // RFC 9000 appendix A.1.
        assert_eq!(varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 0), Ok((151_288_809_941_952_652, 8)));
        assert_eq!(varint(&[0x9d, 0x7f, 0x3e, 0x7d], 0), Ok((494_878_333, 4)));
        assert_eq!(varint(&[0x7b, 0xbd], 0), Ok((15_293, 2)));
        assert_eq!(varint(&[0x40], 0), Err(Short));
    }
    #[test]
    fn truncated_hello() { for n in 0..60 { let _ = facts(1, &vec![0xff; n], false); let _ = facts(2, &vec![3; n], true); } }
}
