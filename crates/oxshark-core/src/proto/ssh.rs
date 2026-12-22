//! SSH transport, user authentication and connection messages (RFC 4251-4254, 4419, 5656, 8308).
use super::crypt::md5_hex;
use super::tls::Notes;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::*;

fields! {
    SSH = proto("ssh", "SSH Protocol", "SSH");
    PROTOCOL = string("ssh.protocol", "Protocol");
    PLEN = uint("ssh.packet_length", "Packet Length");
    PLEN_ENC = bytes("ssh.packet_length_encrypted", "Packet Length (encrypted)");
    PAD = uint("ssh.padding_length", "Padding Length");
    PAYLOAD = bytes("ssh.payload", "Payload");
    ENC = bytes("ssh.encrypted_packet", "Encrypted Packet");
    PADDING = bytes("ssh.padding_string", "Padding String");
    SEQ = uint("ssh.seq_num", "Sequence number");
    MAC = bytes("ssh.mac", "MAC");
    DIR = boolean("ssh.direction", "Direction").flag("Server to Client", "Client to Server");
    CODE = uint("ssh.message_code", "Message Code").vals_fn(plain_name);
    COOKIE = bytes("ssh.cookie", "Cookie");
    KEX_A = string("ssh.kex_algorithms", "kex_algorithms string"); KEX_L = uint("ssh.kex_algorithms_length", "kex_algorithms length");
    HK_A = string("ssh.server_host_key_algorithms", "server_host_key_algorithms string"); HK_L = uint("ssh.server_host_key_algorithms_length", "server_host_key_algorithms length");
    EC_A = string("ssh.encryption_algorithms_client_to_server", "encryption_algorithms_client_to_server string"); EC_L = uint("ssh.encryption_algorithms_client_to_server_length", "encryption_algorithms_client_to_server length");
    ES_A = string("ssh.encryption_algorithms_server_to_client", "encryption_algorithms_server_to_client string"); ES_L = uint("ssh.encryption_algorithms_server_to_client_length", "encryption_algorithms_server_to_client length");
    MC_A = string("ssh.mac_algorithms_client_to_server", "mac_algorithms_client_to_server string"); MC_L = uint("ssh.mac_algorithms_client_to_server_length", "mac_algorithms_client_to_server length");
    MS_A = string("ssh.mac_algorithms_server_to_client", "mac_algorithms_server_to_client string"); MS_L = uint("ssh.mac_algorithms_server_to_client_length", "mac_algorithms_server_to_client length");
    CC_A = string("ssh.compression_algorithms_client_to_server", "compression_algorithms_client_to_server string"); CC_L = uint("ssh.compression_algorithms_client_to_server_length", "compression_algorithms_client_to_server length");
    CS_A = string("ssh.compression_algorithms_server_to_client", "compression_algorithms_server_to_client string"); CS_L = uint("ssh.compression_algorithms_server_to_client_length", "compression_algorithms_server_to_client length");
    LC_A = string("ssh.languages_client_to_server", "languages_client_to_server string"); LC_L = uint("ssh.languages_client_to_server_length", "languages_client_to_server length");
    LS_A = string("ssh.languages_server_to_client", "languages_server_to_client string"); LS_L = uint("ssh.languages_server_to_client_length", "languages_server_to_client length");
    FOLLOWS = uint("ssh.first_kex_packet_follows", "First KEX Packet Follows");
    RESERVED = bytes("ssh.kex.reserved", "Reserved");
    HASSH_A = string("ssh.kex.hassh_algorithms", "hasshAlgorithms"); HASSH = string("ssh.kex.hassh", "hassh");
    HASSHS_A = string("ssh.kex.hasshserver_algorithms", "hasshServerAlgorithms"); HASSHS = string("ssh.kex.hasshserver", "hasshServer");
    K_LEN = uint("ssh.host_key.length", "Host key length");
    K_TL = uint("ssh.host_key.type_length", "Host key type length"); K_TYPE = string("ssh.host_key.type", "Host key type");
    K_DATA = bytes("ssh.host_key.data", "Host key data");
    K_RN = bytes("ssh.host_key.rsa.n", "RSA modulus (N)"); K_RE = bytes("ssh.host_key.rsa.e", "RSA public exponent (e)");
    K_DP = bytes("ssh.host_key.dsa.p", "DSA prime modulus (p)"); K_DQ = bytes("ssh.host_key.dsa.q", "DSA prime divisor (q)"); K_DG = bytes("ssh.host_key.dsa.g", "DSA subgroup generator (g)"); K_DY = bytes("ssh.host_key.dsa.y", "DSA public key (y)");
    K_CI = string("ssh.host_key.ecdsa.id", "ECDSA elliptic curve identifier"); K_CIL = uint("ssh.host_key.ecdsa.id_length", "ECDSA elliptic curve identifier length");
    K_CQ = bytes("ssh.host_key.ecdsa.q", "ECDSA public key (Q)"); K_CQL = uint("ssh.host_key.ecdsa.q_length", "ECDSA public key length");
    K_ED = bytes("ssh.host_key.eddsa.key", "EdDSA public key"); K_EDL = uint("ssh.host_key.eddsa.key_length", "EdDSA public key length");
    S_LEN = uint("ssh.host_sig.length", "Host signature length");
    S_TL = uint("ssh.host_sig.type_length", "Host signature type length"); S_TYPE = string("ssh.host_sig.type", "Host signature type");
    S_DATA = bytes("ssh.host_sig.data", "Host signature data"); S_RSA = bytes("ssh.host_sig.rsa", "RSA signature"); S_DSA = bytes("ssh.host_sig.dsa", "DSA signature");
    MPINT = uint("ssh.mpint_length", "Multi Precision Integer Length");
    DH_E = bytes("ssh.dh.e", "DH client e"); DH_F = bytes("ssh.dh.f", "DH server f");
    G_MIN = uint("ssh.dh_gex.min", "DH GEX Min"); G_N = uint("ssh.dh_gex.nbits", "DH GEX Number of Bits"); G_MAX = uint("ssh.dh_gex.max", "DH GEX Max");
    G_P = bytes("ssh.dh_gex.p", "DH GEX modulus (P)"); G_G = bytes("ssh.dh_gex.g", "DH GEX base (G)");
    QC = bytes("ssh.ecdh.q_c", "ECDH client's ephemeral public key (Q_C)"); QC_L = uint("ssh.ecdh.q_c_length", "ECDH client's ephemeral public key length");
    QS = bytes("ssh.ecdh.q_s", "ECDH server's ephemeral public key (Q_S)"); QS_L = uint("ssh.ecdh.q_s_length", "ECDH server's ephemeral public key length");
    HB_CL = uint("ssh.kex_hybrid_blob_client_len", "Hybrid Key Exchange Blob Client Length"); HB_SL = uint("ssh.kex_hybrid_blob_server_len", "Hybrid Key Exchange Blob Server Length");
    PQ_C = bytes("ssh.kex.pq_kem_client", "Client PQ KEM Public Key"); PQ_S = bytes("ssh.kex.pq_kem_server", "Server PQ KEM Response");
    IGN_L = uint("ssh.ignore_data_length", "Debug message length"); IGN = bytes("ssh.ignore_data", "Ignore data");
    DBG_ON = boolean("ssh.debug_always_display", "Always Display"); DBG_L = uint("ssh.debug_name_length", "Debug message length"); DBG = string("ssh.debug_name", "Debug message");
    SVC_L = uint("ssh.service_name_length", "Service Name length"); SVC = string("ssh.service_name", "Service Name");
    DISC = hex("ssh.disconnect_reason", "Disconnect reason", 8).vals(REASONS); DISC_L = uint("ssh.disconnect_description_length", "Disconnect description length"); DISC_D = string("ssh.disconnect_description", "Disconnect description");
    LANG_L = uint("ssh.lang_tag_length", "Language tag length"); LANG = string("ssh.lang_tag", "Language tag");
    X_N = uint("ssh.extension.count", "Extension count"); X_NL = uint("ssh.extension.name_length", "Extension name length"); X_NAME = string("ssh.extension.name", "Extension name");
    X_VL = uint("ssh.extension.value_length", "Extension value length"); X_V = bytes("ssh.extension.value", "Extension value");
    X_SIG = string("ssh.extension.server_sig_algs.algorithms", "Accepted signature algorithms");
    PING_L = uint("ssh.ping_data_length", "Data length"); PING = bytes("ssh.ping_data", "Data"); PONG_L = uint("ssh.pong_data_length", "Data length"); PONG = bytes("ssh.pong_data", "Data");
    U_NL = uint("ssh.userauth_user_name_length", "User Name length"); U_NAME = string("ssh.userauth_user_name", "User Name");
    U_SL = uint("ssh.userauth_service_name_length", "Service Name length"); U_SVC = string("ssh.userauth_service_name", "Service Name");
    U_ML = uint("ssh.userauth_method_name_length", "Method Name length"); U_METH = string("ssh.userauth_method_name", "Method Name");
    U_CHG = boolean("ssh.userauth.change_password", "Change password"); U_PL = uint("ssh.userauth_password_length", "Password length"); U_PASS = string("ssh.userauth_password", "Password");
    U_NPL = uint("ssh.userauth_new_password_length", "New password length"); U_NPASS = string("ssh.userauth_new_password", "New password");
    U_SIG = boolean("ssh.userauth.have_signature", "Have signature"); U_AL = uint("ssh.userauth_pka_name_length", "Public key algorithm name length"); U_ALG = string("ssh.userauth_pka_name", "Public key algorithm name");
    U_FL = uint("ssh.auth_failure_cont_list_length", "Authentications that can continue list len"); U_FLIST = string("ssh.auth_failure_cont_list", "Authentications that can continue list"); U_PART = boolean("ssh.userauth.partial_success", "Partial success");
    B_LEN = uint("ssh.pk_blob_length", "Public key blob length"); B_NODE = none("ssh.pk_blob", "Public key blob");
    B_TL = uint("ssh.pk_blob_name_length", "Public key blob algorithm name length"); B_TYPE = string("ssh.pk_blob_name", "Public key blob algorithm name");
    B_DATA = bytes("ssh.pk_blob.data", "Public key blob data");
    B_RN = bytes("ssh.pk_blob.ssh-rsa.n", "ssh-rsa modulus (n)"); B_RE = bytes("ssh.pk_blob.ssh-rsa.e", "ssh-rsa public exponent (e)");
    B_DP = bytes("ssh.pk_blob.dsa.p", "DSA prime modulus (p)"); B_DQ = bytes("ssh.pk_blob.dsa.q", "DSA prime divisor (q)"); B_DG = bytes("ssh.pk_blob.dsa.g", "DSA subgroup generator (g)"); B_DY = bytes("ssh.pk_blob.dsa.y", "DSA public key (y)");
    B_CI = string("ssh.pk_blob.ecdsa.id", "ECDSA elliptic curve identifier"); B_CIL = uint("ssh.pk_blob.ecdsa.id_length", "ECDSA elliptic curve identifier length");
    B_CQ = bytes("ssh.pk_blob.ecdsa.q", "ECDSA public key (Q)"); B_CQL = uint("ssh.pk_blob.ecdsa.q_length", "ECDSA public key length");
    B_ED = bytes("ssh.pk_blob.eddsa.key", "EdDSA public key"); B_EDL = uint("ssh.pk_blob.eddsa.key_length", "EdDSA public key length");
    BS_LEN = uint("ssh.pk_sig_blob_length", "Public key signature blob length"); BS_TL = uint("ssh.pk_sig_blob_name_length", "Public key signature blob algorithm name length"); BS_TYPE = string("ssh.pk_sig_blob_name", "Public key signature blob algorithm name");
    BS_L = uint("ssh.sig.ssh-rsa.length", "ssh-rsa signature length"); BS_S = bytes("ssh.sig.ssh-rsa.s", "ssh-rsa signature (s)");
    G_NL = uint("ssh.global_request_name_length", "Global request name length"); G_NAME = string("ssh.global_request_name", "Global request name"); G_WANT = uint("ssh.global_request_want_reply", "Global request want reply");
    C_TL = uint("ssh.connection_type_name_length", "Channel type name length"); C_TYPE = string("ssh.connection_type_name", "Channel type name");
    C_SND = uint("ssh.connection_sender_channel", "Sender channel"); C_RCP = uint("ssh.connection_recipient_channel", "Recipient channel");
    C_WIN = uint("ssh.connection_initial_window_size", "Initial window size"); C_MAX = uint("ssh.userauth_maximum_packet_size", "Maximum packet size");
    C_RL = uint("ssh.channel_request_name_length", "Channel request name length"); C_REQ = string("ssh.channel_request_name", "Channel request name"); C_WANT = uint("ssh.channel_request_want_reply", "Channel request want reply");
    C_SUBL = uint("ssh.subsystem_name_length", "Subsystem name length"); C_SUB = string("ssh.subsystem_name", "Subsystem name");
    C_EXEC = string("ssh.exec_command", "Command"); C_ENV = string("ssh.env_name", "Variable name"); C_ENVV = string("ssh.env_value", "Variable value"); C_TERM = string("ssh.pty_term", "TERM environment variable");
    C_EXIT = hex("ssh.exit_status", "Exit status", 8); C_ADJ = uint("ssh.channel_window_adjust", "Bytes to add");
    C_DL = uint("ssh.channel_data_length", "Data length"); C_DT = uint("ssh.channel_data_type_code", "Data Type Code").vals(&[(1, "Standard Error")]);
}
/// RFC 4253 section 11.1.
const REASONS: &[(u64, &str)] = &[(1, "Host not allowed to connect"), (2, "Protocol error"), (3, "Key exchange failed"), (4, "Reserved"), (5, "MAC error"), (6, "Compression error"), (7, "Service not available"), (8, "Protocol version not supported"), (9, "Host key not verifiable"), (10, "Connection lost"), (11, "By application"), (12, "Too many connections"), (13, "Auth cancelled by user"), (14, "No more auth methods available"), (15, "Illegal user name")];
/// IANA "SSH Protocol Parameters: Message Numbers"; the range 30-49 depends on the key exchange.
const CODES: &[(u64, &str)] = &[(1, "Disconnect"), (2, "Ignore"), (3, "Unimplemented"), (4, "Debug"), (5, "Service Request"), (6, "Service Accept"), (7, "Extension Information"), (20, "Key Exchange Init"), (21, "New Keys"),
    (50, "User Authentication Request"), (51, "User Authentication Failure"), (52, "User Authentication Success"), (53, "User Authentication Banner"), (60, "Public Key algorithm accepted"),
    (80, "Global Request"), (81, "Request Success"), (82, "Request Failure"), (90, "Channel Open"), (91, "Channel Open Confirmation"), (92, "Channel Open Failure"), (93, "Window Adjust"), (94, "Channel Data"), (95, "Channel Extended Data"), (96, "Channel EOF"), (97, "Channel Close"), (98, "Channel Request"), (99, "Channel Success"), (100, "Channel Failure"), (192, "Ping"), (193, "Pong")];
fn plain_name(c: u64) -> Option<&'static str> { CODES.iter().find(|x| x.0 == c).map(|x| x.1) }

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&SSH, ssh).on(&[On(Tcp, 22), HeurTcp]).heur(|d| d.starts_with(b"SSH-")).decoder(|| Box::<Dec>::default())] };

super::tls::notes! { M_KIND M_V2 M_CLIENT M_SEQ M_KEX M_ALGS M_MAC }
const BANNER: u64 = 0;
const CLEAR: u64 = 1;
/// Sent under the "none" cipher.
const NONE: u64 = 2;
/// Encrypted behind a readable length.
const LENGTH: u64 = 3;
const OPAQUE: u64 = 4;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Family { Dh, Gex, Ecdh, Hybrid }
fn family(kex: &str) -> Family {
    if kex.starts_with("diffie-hellman-group-exchange") { Family::Gex }
    else if kex.starts_with("mlkem") || kex.starts_with("sntrup") { Family::Hybrid }
    else if kex.starts_with("ecdh-") || kex.starts_with("curve") { Family::Ecdh } else { Family::Dh }
}
fn name(c: u8, f: Family) -> Option<&'static str> {
    Some(match (f, c) {
        (Family::Dh, 30) => "Diffie-Hellman Key Exchange Init", (Family::Dh, 31) => "Diffie-Hellman Key Exchange Reply",
        (Family::Gex, 30) => "Diffie-Hellman Group Exchange Request (Old)", (Family::Gex, 31) => "Diffie-Hellman Group Exchange Group", (Family::Gex, 32) => "Diffie-Hellman Group Exchange Init", (Family::Gex, 33) => "Diffie-Hellman Group Exchange Reply", (Family::Gex, 34) => "Diffie-Hellman Group Exchange Request",
        (Family::Ecdh, 30) => "Elliptic Curve Diffie-Hellman Key Exchange Init", (Family::Ecdh, 31) => "Elliptic Curve Diffie-Hellman Key Exchange Reply",
        (Family::Hybrid, 30) => "PQ/T Hybrid Key Exchange Init", (Family::Hybrid, 31) => "PQ/T Hybrid Key Exchange Reply",
        _ => return plain_name(c as u64),
    })
}
/// The ten name-lists of a KEXINIT payload.
fn lists(p: &[u8]) -> Option<Vec<String>> {
    let mut o = 17;
    (0..10).map(|_| { let n = u32::from_be_bytes(p.get(o..o + 4)?.try_into().ok()?) as usize; let s = p.get(o + 4..(o + 4).checked_add(n)?)?; o += 4 + n; Some(String::from_utf8_lossy(s).into()) }).collect()
}
/// First client algorithm the server also has.
fn agree<'s>(c: &'s str, s: &str) -> &'s str { c.split(',').find(|a| s.split(',').any(|b| b == *a)).unwrap_or("") }
fn implicit_mac(enc: &str) -> bool { enc.contains("gcm") || enc.contains("chacha20-poly1305") }
fn mac_len(mac: &str) -> usize {
    let m = mac.split('@').next().unwrap_or("").trim_end_matches("-etm");
    match m { "none" | "" => 0, "hmac-sha2-256" => 32, "hmac-sha2-512" => 64, "hmac-sha1" | "hmac-ripemd160" => 20, "hmac-md5" | "umac-128" => 16, "umac-64" => 8, "hmac-sha1-96" | "hmac-md5-96" => 12, _ => 0 }
}

#[derive(Default)]
struct Side { banner: bool, v2: bool, init: Option<Vec<String>>, seq: u32, algs: Option<(String, String, String)> }
#[derive(Default)]
struct Dec { side: [Side; 2], client: Option<u8>, kex: String }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        let di = cx.dir as usize & 1;
        let client = *self.client.get_or_insert(if cx.ports.1 == 22 { cx.dir } else if cx.ports.0 == 22 { 1 - (cx.dir & 1) } else { 0 }) == cx.dir;
        cx.meta.note(&M_CLIENT, Val::B(client));
        let note = |cx: &mut FrameCx, k: u64| cx.meta.note(&M_KIND, Val::U(k));
        if !self.side[di].banner {
            // A server may send other lines before its version (RFC 4253 section 4.2).
            let Some(n) = d.iter().take(1024).position(|b| *b == b'\n') else { return if d.len() < 1024 && (d.is_ascii()) { Frame::Need(d.len() + 1) } else { self.lost(d, cx) } };
            if d.starts_with(b"SSH-") { let s = &mut self.side[di]; s.banner = true; s.v2 = d.starts_with(b"SSH-2") || d.starts_with(b"SSH-1.99"); }
            else if !d[..n].is_ascii() { return self.lost(d, cx); }
            note(cx, BANNER);
            self.v2(cx);
            return Frame::Pdu(n + 1);
        }
        self.v2(cx);
        if let Some((e, m, _)) = self.side[di].algs.clone().filter(|a| a.0 != "none") {
            note(cx, if m.contains("-etm@") || e.contains("gcm") { LENGTH } else { OPAQUE });
            cx.meta.note(&M_MAC, Val::U(if implicit_mac(&e) { 16 } else { mac_len(&m) } as u64));
            self.algs(di, cx);
            return Frame::Pdu(d.len());
        }
        if d.len() < 6 { return Frame::Need(6); }
        let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
        if !(2..=1 << 18).contains(&n) || d[4] as usize + 1 > n { return self.lost(d, cx); }
        let mac = self.side[di].algs.as_ref().map_or(0, |a| mac_len(&a.1));
        if d.len() < 4 + n + mac { return Frame::Need(4 + n + mac); }
        let clear = self.side[di].algs.is_none();
        note(cx, if clear { CLEAR } else { NONE });
        cx.meta.note(&M_MAC, Val::U(mac as u64));
        cx.meta.note(&M_SEQ, Val::U(self.side[di].seq as u64));
        self.side[di].seq = self.side[di].seq.wrapping_add(1);
        let p = &d[5..4 + n - d[4] as usize];
        match p.first() {
            Some(20) => { self.side[di].init = lists(p); if self.side.iter().all(|s| s.init.is_some()) { let c = client as usize ^ 1 ^ di; self.kex = agree(self.list(c, 0), self.list(1 - c, 0)).to_string(); } }
            Some(21) => self.new_keys(di, client),
            _ => {}
        }
        if !self.kex.is_empty() && p.first() != Some(&20) { cx.meta.note(&M_KEX, Val::S(self.kex.as_str().into())); }
        self.algs(di, cx);
        Frame::Pdu(4 + n + mac)
    }
}
impl Dec {
    fn list(&self, side: usize, i: usize) -> &str { self.side[side].init.as_ref().map_or("", |l| &l[i]) }
    fn v2(&self, cx: &mut FrameCx) { cx.meta.note(&M_V2, Val::B(self.side.iter().all(|s| s.v2))); }
    fn algs(&self, di: usize, cx: &mut FrameCx) { if let Some((e, m, c)) = &self.side[di].algs { cx.meta.note(&M_ALGS, Val::S(format!("encryption:{e} mac:{} compression:{c}", if implicit_mac(e) { "<implicit>" } else { m }).into())); } }
    /// Data that cannot be split into packets.
    fn lost(&self, d: &[u8], cx: &mut FrameCx) -> Frame { if !self.side[cx.dir as usize & 1].banner && !self.side[1 - (cx.dir as usize & 1)].banner { return Frame::Reject; } cx.meta.note(&M_KIND, Val::U(OPAQUE)); Frame::Pdu(d.len()) }
    fn new_keys(&mut self, di: usize, client: bool) {
        let c = if client { di } else { 1 - di };
        if self.side.iter().any(|s| s.init.is_none()) { return; }
        let k = if client { 0 } else { 1 };
        let pick = |i: usize| agree(self.list(c, i + k), self.list(1 - c, i + k)).to_string();
        let a = (pick(2), pick(4), pick(6));
        let strict = self.list(c, 0).contains("kex-strict-c-v00@openssh.com") && self.list(1 - c, 0).contains("kex-strict-s-v00@openssh.com");
        if strict { self.side[di].seq = 0; }
        self.side[di].algs = Some(a);
    }
}

/// Reads through length-prefixed values.
struct Cur<'a> { b: Buf<'a>, o: usize }
impl<'a> Cur<'a> {
    fn len(&mut self) -> R<usize> { let n = self.b.be32(self.o)? as usize; if n > self.b.len().saturating_sub(self.o + 4) { return Err(Short); } Ok(n) }
    /// A length field followed by its string; returns the text.
    fn text(&mut self, cx: &mut Cx<'a>, l: &'static Field, f: &'static Field) -> R<&'a str> {
        let n = self.len()?;
        cx.be(l, self.b, self.o, 4)?;
        cx.str(f, self.b, self.o + 4, n)?;
        let s = std::str::from_utf8(self.b.bytes(self.o + 4, n)?).unwrap_or("");
        self.o += 4 + n;
        Ok(s)
    }
    /// A string shown without its length.
    fn word(&mut self, cx: &mut Cx<'a>, f: &'static Field) -> R { let n = self.len()?; cx.str(f, self.b, self.o + 4, n)?; self.o += 4 + n; Ok(()) }
    fn data(&mut self, cx: &mut Cx<'a>, l: &'static Field, f: &'static Field) -> R { let n = self.len()?; cx.be(l, self.b, self.o, 4)?; cx.bytes(f, self.b, self.o + 4, n)?; self.o += 4 + n; Ok(()) }
    fn mpint(&mut self, cx: &mut Cx<'a>, f: &'static Field) -> R { self.data(cx, &MPINT, f) }
    fn num(&mut self, cx: &mut Cx<'a>, f: &'static Field, n: usize) -> R<u64> { let v = cx.be(f, self.b, self.o, n)?; self.o += n; Ok(v) }
    fn sub(&mut self) -> R<Cur<'a>> { let n = self.len()?; let c = Cur { b: self.b.sub(self.o + 4, n), o: 0 }; self.o += 4 + n; Ok(c) }
    fn left(&self) -> usize { self.b.len().saturating_sub(self.o) }
}
/// Fields for a public key: type, RSA e n, DSA p q g y, curve id and point, EdDSA key, rest.
struct KeyFields { ty: [&'static Field; 2], rsa: [&'static Field; 2], dsa: [&'static Field; 4], ec: [&'static Field; 4], ed: [&'static Field; 2], data: &'static Field }
static HOST: KeyFields = KeyFields { ty: [&K_TL, &K_TYPE], rsa: [&K_RE, &K_RN], dsa: [&K_DP, &K_DQ, &K_DG, &K_DY], ec: [&K_CIL, &K_CI, &K_CQL, &K_CQ], ed: [&K_EDL, &K_ED], data: &K_DATA };
static BLOB: KeyFields = KeyFields { ty: [&B_TL, &B_TYPE], rsa: [&B_RE, &B_RN], dsa: [&B_DP, &B_DQ, &B_DG, &B_DY], ec: [&B_CIL, &B_CI, &B_CQL, &B_CQ], ed: [&B_EDL, &B_ED], data: &B_DATA };
fn public_key<'a>(cx: &mut Cx<'a>, k: &mut Cur<'a>, f: &KeyFields) -> R {
    match k.text(cx, f.ty[0], f.ty[1])? {
        "ssh-rsa" => for x in f.rsa { k.mpint(cx, x)?; },
        "ssh-dss" => for x in f.dsa { k.mpint(cx, x)?; },
        t if t.starts_with("ecdsa-sha2-") && !t.contains("cert") => { k.text(cx, f.ec[0], f.ec[1])?; k.data(cx, f.ec[2], f.ec[3])?; }
        "ssh-ed25519" | "ssh-ed448" => k.data(cx, f.ed[0], f.ed[1])?,
        _ => if k.left() > 0 { cx.bytes(f.data, k.b, k.o, k.left())?; },
    }
    Ok(())
}
fn type_of<'a>(c: &Cur<'a>) -> &'a str { let mut t = Cur { b: c.b, o: c.o }; t.sub().ok().and_then(|x| std::str::from_utf8(x.b.d).ok()).unwrap_or("") }
fn host_key<'a>(cx: &mut Cx<'a>, c: &mut Cur<'a>, what: &str) -> R {
    let at = c.o;
    let mut k = c.sub()?;
    text!(cx, c.b, at, 4 + k.b.len(), "{what} host key (type: {})", type_of(&k));
    cx.open(); cx.be(&K_LEN, c.b, at, 4)?; public_key(cx, &mut k, &HOST)?; cx.close();
    Ok(())
}
fn host_sig<'a>(cx: &mut Cx<'a>, c: &mut Cur<'a>) -> R {
    let at = c.o;
    let mut k = c.sub()?;
    text!(cx, c.b, at, 4 + k.b.len(), "KEX host signature (type: {})", type_of(&k));
    cx.open(); cx.be(&S_LEN, c.b, at, 4)?;
    match k.text(cx, &S_TL, &S_TYPE)? { "ssh-rsa" => k.mpint(cx, &S_RSA)?, "ssh-dss" => k.mpint(cx, &S_DSA)?, _ => { cx.bytes(&S_DATA, k.b, k.o, k.left())?; } }
    cx.close();
    Ok(())
}
fn blob<'a>(cx: &mut Cx<'a>, c: &mut Cur<'a>) -> R {
    let at = c.o;
    let mut k = c.sub()?;
    cx.be(&B_LEN, c.b, at, 4)?;
    let n = cx.add(&B_NODE, k.b, 0, k.b.len(), Value::None);
    label!(cx, n, "Public key blob (type: {})", type_of(&k));
    cx.open(); public_key(cx, &mut k, &BLOB)?; cx.close();
    Ok(())
}

/// Shows one message; `p` is the packet's payload.
fn message<'a>(cx: &mut Cx<'a>, p: Buf<'a>, f: Family, client: bool, shown: bool) -> R {
    let t = p.u8(0)?;
    let i = cx.nodes.len();
    cx.be(&CODE, p, 0, 1)?;
    if cx.full() { label!(cx, i, "Message Code: {} ({t})", name(t, f).unwrap_or("Unknown")); }
    let mut c = Cur { b: p, o: 1 };
    let c = &mut c;
    match t {
        // Fillers sent before encryption are not looked into.
        1..=19 if !shown => {}
        20 => {
            text!(cx, p, 1, p.len() - 1, "Algorithms"); cx.open();
            cx.bytes(&COOKIE, p, 1, 16)?; c.o = 17;
            let mut v = vec![];
            for (l, a) in [(&KEX_L, &KEX_A), (&HK_L, &HK_A), (&EC_L, &EC_A), (&ES_L, &ES_A), (&MC_L, &MC_A), (&MS_L, &MS_A), (&CC_L, &CC_A), (&CS_L, &CS_A), (&LC_L, &LC_A), (&LS_L, &LS_A)] { v.push(c.text(cx, l, a)?); }
            c.num(cx, &FOLLOWS, 1)?;
            cx.bytes(&RESERVED, p, c.o, 4)?;
            // github.com/salesforce/hassh
            let k = if client { 0 } else { 1 };
            let s = format!("{};{};{};{}", v[0], v[2 + k], v[4 + k], v[6 + k]);
            let h = md5_hex(s.as_bytes());
            for (f, v) in if client { [(&HASSH_A, &s), (&HASSH, &h)] } else { [(&HASSHS_A, &s), (&HASSHS, &h)] } { let v = cx.arena.alloc_str(v); cx.gen(f, Value::S(v)); }
            cx.close();
        }
        30..=49 => match (f, t) {
            (Family::Dh, 30) => c.mpint(cx, &DH_E)?,
            (Family::Dh, 31) => { host_key(cx, c, "KEX")?; c.mpint(cx, &DH_F)?; host_sig(cx, c)?; }
            (Family::Gex, 30) => { c.num(cx, &G_N, 4)?; }
            (Family::Gex, 34) => { for f in [&G_MIN, &G_N, &G_MAX] { c.num(cx, f, 4)?; } }
            (Family::Gex, 31) => { c.mpint(cx, &G_P)?; c.mpint(cx, &G_G)?; }
            (Family::Gex, 32) => c.mpint(cx, &DH_E)?,
            (Family::Gex, 33) => { host_key(cx, c, "KEX")?; c.mpint(cx, &DH_F)?; host_sig(cx, c)?; }
            (Family::Ecdh, 30) => c.data(cx, &QC_L, &QC)?,
            (Family::Ecdh, 31) => { host_key(cx, c, "KEX")?; c.data(cx, &QS_L, &QS)?; host_sig(cx, c)?; }
            (Family::Hybrid, 30 | 31) => {
                let init = t == 30;
                if !init { host_key(cx, c, "KEX")?; }
                let at = c.o;
                let b = c.sub()?.b;
                cx.be(if init { &HB_CL } else { &HB_SL }, p, at, 4)?;
                text!(cx, b, 0, b.len(), "Hybrid Key Exchange Blob {}", if init { "Client" } else { "Server" }); cx.open();
                // The post-quantum part comes first, the curve point last (draft-ietf-sshm-mlkem-hybrid-kex).
                if b.len() > 32 { cx.bytes(if init { &PQ_C } else { &PQ_S }, b, 0, b.len() - 32)?; cx.bytes(if init { &QC } else { &QS }, b, b.len() - 32, 32)?; }
                cx.close();
                if !init { host_sig(cx, c)?; }
            }
            _ => {}
        },
        1 => { c.num(cx, &DISC, 4)?; c.text(cx, &DISC_L, &DISC_D)?; c.text(cx, &LANG_L, &LANG)?; }
        2 => c.data(cx, &IGN_L, &IGN)?,
        4 => { c.num(cx, &DBG_ON, 1)?; c.text(cx, &DBG_L, &DBG)?; c.text(cx, &LANG_L, &LANG)?; }
        5 | 6 => { c.text(cx, &SVC_L, &SVC)?; }
        7 => {
            let n = c.num(cx, &X_N, 4)?;
            for _ in 0..n {
                if c.left() < 8 { break; }
                let at = c.o;
                let nm = type_of(c);
                let mut e = Cur { b: p, o: at }; e.sub()?; e.sub()?;
                text!(cx, p, at, e.o - at, "Extension: {nm}"); cx.open();
                c.text(cx, &X_NL, &X_NAME)?;
                let v = c.o + 4;
                c.data(cx, &X_VL, &X_V)?;
                if nm == "server-sig-algs" { cx.str(&X_SIG, p, v, c.o - v)?; }
                cx.close();
            }
        }
        50 => {
            c.text(cx, &U_NL, &U_NAME)?; c.text(cx, &U_SL, &U_SVC)?;
            match c.text(cx, &U_ML, &U_METH)? {
                "publickey" => {
                    let sig = c.num(cx, &U_SIG, 1)? != 0;
                    c.text(cx, &U_AL, &U_ALG)?; blob(cx, c)?;
                    if sig {
                        cx.be(&BS_LEN, p, c.o, 4)?;
                        let mut s = c.sub()?;
                        text!(cx, s.b, 0, s.b.len(), "Public key signature"); cx.open(); s.text(cx, &BS_TL, &BS_TYPE)?; s.data(cx, &BS_L, &BS_S)?; cx.close();
                    }
                }
                "password" => { let chg = c.num(cx, &U_CHG, 1)? != 0; c.text(cx, &U_PL, &U_PASS)?; if chg { c.text(cx, &U_NPL, &U_NPASS)?; } }
                _ => {}
            }
        }
        51 => { c.text(cx, &U_FL, &U_FLIST)?; c.num(cx, &U_PART, 1)?; }
        60 => { c.text(cx, &U_AL, &U_ALG)?; blob(cx, c)?; }
        80 => {
            let nm = c.text(cx, &G_NL, &G_NAME)?;
            c.num(cx, &G_WANT, 1)?;
            if nm.starts_with("hostkeys-") { while c.left() > 4 { host_key(cx, c, "Server")?; } }
        }
        90 => { c.text(cx, &C_TL, &C_TYPE)?; for f in [&C_SND, &C_WIN, &C_MAX] { c.num(cx, f, 4)?; } }
        91 => for f in [&C_RCP, &C_SND, &C_WIN, &C_MAX] { c.num(cx, f, 4)?; },
        92..=100 => {
            c.num(cx, &C_RCP, 4)?;
            match t {
                93 => { c.num(cx, &C_ADJ, 4)?; }
                94 => { c.num(cx, &C_DL, 4)?; }
                95 => { c.num(cx, &C_DT, 4)?; c.num(cx, &C_DL, 4)?; }
                98 => {
                    let nm = c.text(cx, &C_RL, &C_REQ)?;
                    c.num(cx, &C_WANT, 1)?;
                    match nm { "subsystem" => { c.text(cx, &C_SUBL, &C_SUB)?; } "exec" => c.word(cx, &C_EXEC)?, "env" => { c.word(cx, &C_ENV)?; c.word(cx, &C_ENVV)?; } "pty-req" => c.word(cx, &C_TERM)?, "exit-status" => { c.num(cx, &C_EXIT, 4)?; } _ => {} }
                }
                _ => {}
            }
        }
        192 => c.data(cx, &PING_L, &PING)?,
        193 => c.data(cx, &PONG_L, &PONG)?,
        _ => {}
    }
    Ok(())
}

fn ssh<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let m = Notes::of(cx.pdu.and_then(|p| p.meta.as_deref()));
    let client = !matches!(m.get(&M_CLIENT), Some(Val::B(false)));
    // Packets that share a segment share one layer.
    let join = cx.layers.last().is_some_and(|l| std::ptr::eq(*l, &SSH));
    if join {
        cx.depth = 1;
        if let Some(n) = cx.nodes.iter_mut().rev().find(|n| std::ptr::eq(n.field, &SSH)) { n.len = (b.base + b.len() as u32).saturating_sub(n.off); }
        if cx.nodes.last().is_some_and(|n| std::ptr::eq(n.field, &DIR)) { cx.nodes.pop(); }
    } else { cx.layer(&SSH, b, b.len()); }
    if matches!(m.get(&M_V2), Some(Val::B(true))) { cx.protocol = "SSHv2"; }
    let who = if join { "" } else if client { "Client: " } else { "Server: " };
    let kind = m.num(&M_KIND).unwrap_or(if b.d.starts_with(b"SSH-") { BANNER } else { OPAQUE });
    let algs = m.text(&M_ALGS).map_or(String::new(), |a| format!(" ({a})"));
    let mac = (m.num(&M_MAC).unwrap_or(0) as usize).min(b.len().saturating_sub(4));
    let r = body(cx, b, m, kind, client, who, &algs, mac);
    cx.depth = 1;
    if r.is_err() { cx.expert(Sev::Error, "Malformed", "Message is truncated"); }
    cx.gen(&DIR, Value::B(!client));
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, m: Notes<'a>, kind: u64, client: bool, who: &str, algs: &str, mac: usize) -> R {
    if kind == BANNER {
        let n = b.d.iter().rposition(|c| !matches!(c, b'\r' | b'\n')).map_or(0, |i| i + 1);
        cx.str(&PROTOCOL, b, 0, n)?;
        info!(cx, "{who}Protocol ({})", String::from_utf8_lossy(&b.d[..n]));
        return Ok(());
    }
    text!(cx, b, 0, b.len(), "SSH Version 2{algs}"); cx.open();
    if kind >= LENGTH {
        info!(cx, "{who}Encrypted packet (len={})", b.len());
        if b.len() <= 4 { cx.bytes(&ENC, b, 0, b.len())?; return Ok(()); }
        if kind == LENGTH { cx.be(&PLEN, b, 0, 4)?; } else { cx.bytes(&PLEN_ENC, b, 0, 4)?; }
        let n = b.len() - 4 - mac;
        cx.bytes(&ENC, b, 4, n)?;
        if mac > 0 { cx.bytes(&MAC, b, 4 + n, mac)?; }
        return Ok(());
    }
    let n = cx.be(&PLEN, b, 0, 4)? as usize;
    let pad = cx.be(&PAD, b, 4, 1)? as usize;
    let p = b.sub(5, n.saturating_sub(1 + pad));
    let kex = m.text(&M_KEX).unwrap_or("");
    let f = family(kex);
    let t = p.d.first().copied().unwrap_or(0);
    let nm = name(t, f).map_or_else(|| format!("Unknown ({t})"), Into::into);
    if kind == NONE { info!(cx, "{who}Encrypted packet (plaintext_len={}), {nm}", 4 + n); } else { info!(cx, "{who}{nm}"); }
    let group = if kind == CLEAR || (20..50).contains(&t) { if kex.is_empty() { "Key Exchange".into() } else { format!("Key Exchange (method:{kex})") } }
        else { match t { 1..=19 => "Message: Transport (generic)", 50..=59 => "Message: User Authentication (generic)", 60..=79 => "Message: User Authentication: (method specific)", 80..=89 => "Message: Connection (generic)", 90..=127 => "Message: Connection: (channel related message)", 192..=255 => "Message: Local extension", _ => "Message: Reserved" }.into() };
    text!(cx, p, 0, p.len(), "{group}"); cx.open();
    let depth = cx.depth;
    let shown = kind == NONE;
    let r = message(cx, p, f, client, shown);
    cx.depth = depth;
    if shown && !(20..50).contains(&t) { cx.bytes(&PAYLOAD, p, 0, p.len())?; }
    cx.close();
    cx.bytes(&PADDING, b, 5 + p.len(), pad)?;
    if mac > 0 { cx.bytes(&MAC, b, 4 + n, mac)?; }
    if let Some(s) = m.num(&M_SEQ) { cx.gen(&SEQ, Value::U(s)); }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_keys::KeyLog;
    #[test]
    fn negotiation() {
        assert_eq!(agree("a,b,c", "c,b"), "b");
        assert_eq!(agree("a", "b"), "");
        assert_eq!((family("curve25519-sha256"), family("diffie-hellman-group14-sha256"), family("mlkem768x25519-sha256")), (Family::Ecdh, Family::Dh, Family::Hybrid));
        assert_eq!((mac_len("hmac-sha2-256-etm@openssh.com"), mac_len("umac-64@openssh.com"), mac_len("none")), (32, 8, 0));
    }
    #[test]
    fn framing_and_garbage() {
        let keys = KeyLog::default();
        let run = |d: &mut Dec, p: &[u8], dir| { let mut cx = FrameCx { dir, pkt: 0, ts: 0, datagram: false, ports: if dir == 0 { (9, 22) } else { (22, 9) }, keys: &keys, meta: Meta::default(), switch: None }; d.frame(p, &mut cx) };
        let mut d = Dec::default();
        assert_eq!(run(&mut d, b"SSH-2.0-x\r\n", 0), Frame::Pdu(11));
        assert_eq!(run(&mut d, b"hello\nSSH-2.0-y\n", 1), Frame::Pdu(6));
        assert_eq!(run(&mut d, &[0, 0, 0, 12, 10, 21], 0), Frame::Need(16));
        for f in [0u8, 1, 20, 255] { for n in 0..64 { let mut p = vec![0, 0, 0, n as u8, 4, 20]; p.extend(vec![f; n]); run(&mut d, &p, 0); run(&mut d, &p, 1); } }
    }
}
