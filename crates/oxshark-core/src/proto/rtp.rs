//! RTP (RFC 3550, RFC 8285 header extensions) and RTCP (RFC 3550, 3611, 4585, 5104, 8888).
use super::ntp::ntp_time;
use crate::dissect::{Bind::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

const VER: &[(u64, &str)] = &[(0, "Old VAT Version"), (1, "First Draft Version"), (2, "RFC 1889 Version"), (3, "Unknown")];
const PTYPE: &[(u64, &str)] = &[(192, "Full Intra-frame Request (H.261)"), (193, "Negative Acknowledgement (H.261)"), (200, "Sender Report"), (201, "Receiver Report"), (202, "Source description"), (203, "Goodbye"), (204, "Application specific"), (205, "Generic RTP Feedback"), (206, "Payload-specific Feedback"), (207, "Extended report (RFC 3611)"), (208, "AVB RTCP packet (IEEE1733)"), (209, "Receiver Summary Information"), (210, "Port Mapping")];
const fn hexdec(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Uint).disp(Disp::HexDec(8)) }
const fn dechex(n: &'static str, l: &'static str, d: u8) -> Field { Field::new(n, l, Ty::Uint).disp(Disp::DecHex(d)) }
const fn tf(n: &'static str, l: &'static str) -> Field { boolean(n, l).flag("True", "False") }
fn rtpfb(v: u64) -> Option<&'static str> { Some(match v { 1 => "Generic negative acknowledgement (NACK)", 3 => "Temporary Maximum Media Stream Bit Rate Request (TMMBR)", 4 => "Temporary Maximum Media Stream Bit Rate Notification (TMMBN)", 5 => "RTCP Rapid Resynchronisation Request (RTCP-SR-REQ)", 6 => "Rapid Acquisition of Multicast Sessions (RAMS)", 7 => "Transport-Layer Third-Party Loss Early Indication (TLLEI)", 8 => "RTCP ECN Feedback (RTCP-ECN-FB)", 9 => "Media Pause/Resume (PAUSE-RESUME)", 10 => "Delay Budget Information (DBI)", 11 => "RTP Congestion Control Feedback (CCFB)", 15 => "Transport-wide Congestion Control (Transport-cc)", 31 => "Reserved for future extensions", _ => "Unknown" }) }
fn psfb(v: u64) -> Option<&'static str> { Some(match v { 1 => "Picture Loss Indication", 2 => "Slice Loss Indication", 3 => "Reference Picture Selection Indication", 4 => "Full Intra Request (FIR) Command", 5 => "Temporal-Spatial Trade-off Request (TSTR)", 6 => "Temporal-Spatial Trade-off Notification (TSTN)", 7 => "Video Back Channel Message (VBCM)", 8 => "Payload-Specific Third-Party Loss Early Indication (PSLEI)", 15 => "Application Layer Feedback", 31 => "Reserved for future extensions", _ => "Unknown" }) }
fn sdes_name(v: u64) -> Option<&'static str> { Some(match v { 0 => "END", 1 => "CNAME (user and domain)", 2 => "NAME (common name)", 3 => "EMAIL (e-mail address)", 4 => "PHONE (phone number)", 5 => "LOC (geographic location)", 6 => "TOOL (name/version of source app)", 7 => "NOTE (note about source)", 8 => "PRIV (private extensions)", 9 => "H323-CADDR (H.323 callable address)", 10 => "Application Specific Identifier", _ => "Unknown" }) }
fn xr_name(v: u64) -> Option<&'static str> { Some(match v { 1 => "Loss Run Length Encoding Report Block", 2 => "Duplicate Run Length Encoding Report Block", 3 => "Packet Receipt Times Report Block", 4 => "Receiver Reference Time Report Block", 5 => "DLRR Report Block", 6 => "Statistics Summary Report Block", 7 => "VoIP Metrics Report Block", 8 => "BT XNQ RTCP XR (RFC5093) Report Block", 9 => "Texas Instruments Extended VoIP Quality Block", 10 => "Post-repair Loss RLE Report Block", 11 => "Multicast Acquisition Report Block", 12 => "Inter-destination Media Synchronization Block", 25 => "Discard Run Length Encoding Report Block", _ => "Unknown" }) }
fn payload_name(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "ITU-T G.711 PCMU", 2 => "ITU-T G.721", 3 => "GSM 06.10", 4 => "ITU-T G.723", 5 => "DVI4 8000 samples/s", 6 => "DVI4 16000 samples/s", 7 => "Experimental linear predictive encoding from Xerox PARC", 8 => "ITU-T G.711 PCMA", 9 => "ITU-T G.722", 10 => "16-bit uncompressed audio, stereo", 11 => "16-bit uncompressed audio, monaural", 12 => "Qualcomm Code Excited Linear Predictive coding", 13 => "Comfort noise", 14 => "MPEG-I/II Audio", 15 => "ITU-T G.728", 16 => "DVI4 11025 samples/s", 17 => "DVI4 22050 samples/s", 18 => "ITU-T G.729", 25 => "Sun CellB video encoding", 26 => "JPEG-compressed video", 28 => "'nv' program", 31 => "ITU-T H.261", 32 => "MPEG-I/II Video", 33 => "MPEG-II transport streams", 34 => "ITU-T H.263", 96..=127 => DYN[v as usize - 96], _ => return None })
}
const DYN: [&str; 32] = ["DynamicRTP-Type-96", "DynamicRTP-Type-97", "DynamicRTP-Type-98", "DynamicRTP-Type-99", "DynamicRTP-Type-100", "DynamicRTP-Type-101", "DynamicRTP-Type-102", "DynamicRTP-Type-103", "DynamicRTP-Type-104", "DynamicRTP-Type-105", "DynamicRTP-Type-106", "DynamicRTP-Type-107", "DynamicRTP-Type-108", "DynamicRTP-Type-109", "DynamicRTP-Type-110", "DynamicRTP-Type-111", "DynamicRTP-Type-112", "DynamicRTP-Type-113", "DynamicRTP-Type-114", "DynamicRTP-Type-115", "DynamicRTP-Type-116", "DynamicRTP-Type-117", "DynamicRTP-Type-118", "DynamicRTP-Type-119", "DynamicRTP-Type-120", "DynamicRTP-Type-121", "DynamicRTP-Type-122", "DynamicRTP-Type-123", "DynamicRTP-Type-124", "DynamicRTP-Type-125", "DynamicRTP-Type-126", "DynamicRTP-Type-127"];
fields! {
    RTP = proto("rtp", "Real-Time Transport Protocol", "RTP");
    VERSION = uint("rtp.version", "Version").vals(VER);
    PAD = tf("rtp.padding", "Padding"); EXT = tf("rtp.ext", "Extension");
    CC = uint("rtp.cc", "Contributing source identifiers count");
    MARK = tf("rtp.marker", "Marker");
    PT = uint("rtp.p_type", "Payload type").vals_fn(payload_name);
    SEQ = uint("rtp.seq", "Sequence number"); XSEQ = uint("rtp.extseq", "Extended sequence number");
    TS = uint("rtp.timestamp", "Timestamp"); XTS = uint("rtp.timestamp_ext", "Extended timestamp");
    SSRC = hexdec("rtp.ssrc", "Synchronization Source identifier");
    CSRCS = none("rtp.csrc.items", "Contributing Source identifiers"); CSRC = hexdec("rtp.csrc.item", "CSRC item");
    PROF = Field::new("rtp.ext.profile", "Defined by profile", Ty::Uint).disp(Disp::Hex(4)).vals_fn(profile); XLEN = uint("rtp.ext.len", "Extension length");
    XS = none("rtp.hdr_exts", "Header extensions"); X1 = hexdec("rtp.hdr_ext", "Header extension");
    X_ID = uint("rtp.ext.rfc5285.id", "Identifier"); X_LEN = uint("rtp.ext.rfc5285.len", "Length"); X_APP = uint("rtp.ext.rfc5285.appbits", "Application Bits"); X_DATA = bytes("rtp.ext.rfc5285.data", "Extension Data");
    PAYLOAD = bytes("rtp.payload", "Payload"); PADDATA = bytes("rtp.padding.data", "Padding data"); PADCOUNT = uint("rtp.padding.count", "Padding count");
    RTCP = proto("rtcp", "Real-time Transport Control Protocol", "RTCP");
    C_VER = uint("rtcp.version", "Version").vals(VER); C_PAD = tf("rtcp.padding", "Padding");
    C_RC = uint("rtcp.rc", "Reception report count"); C_SC = uint("rtcp.sc", "Source count"); C_PT = uint("rtcp.pt", "Packet type").vals(PTYPE); C_LEN = uint("rtcp.length", "Length");
    C_SND = hexdec("rtcp.senderssrc", "Sender SSRC"); C_MED = hexdec("rtcp.mediassrc", "Media source SSRC");
    C_MSW = dechex("rtcp.timestamp.ntp.msw", "Timestamp, MSW", 8); C_LSW = dechex("rtcp.timestamp.ntp.lsw", "Timestamp, LSW", 8); C_NTP = time("rtcp.timestamp.ntp", "MSW and LSW as NTP timestamp");
    C_RTS = uint("rtcp.timestamp.rtp", "RTP timestamp"); C_PKT = uint("rtcp.sender.packetcount", "Sender's packet count"); C_OCT = uint("rtcp.sender.octetcount", "Sender's octet count");
    S_ID = hexdec("rtcp.ssrc.identifier", "Identifier"); S_FR = uint("rtcp.ssrc.fraction", "Fraction lost"); S_CUM = int("rtcp.ssrc.cum_nr", "Cumulative number of packets lost"); S_EXT = uint("rtcp.ssrc.ext_high", "Extended highest sequence number received");
    S_CYC = uint("rtcp.ssrc.high_cycles", "Sequence number cycles count"); S_HI = uint("rtcp.ssrc.high_seq", "Highest sequence number received"); S_JIT = uint("rtcp.ssrc.jitter", "Interarrival jitter"); S_LSR = dechex("rtcp.ssrc.lsr", "Last SR timestamp", 8); S_DL = uint("rtcp.ssrc.dlsr", "Delay since last SR timestamp"); S_DIS = uint("rtcp.ssrc.discarded", "Fraction discarded");
    D_TY = uint("rtcp.sdes.type", "Type").vals_fn(sdes_name); D_LEN = uint("rtcp.sdes.length", "Length"); D_TXT = string("rtcp.sdes.text", "Text"); D_PL = uint("rtcp.sdes.prefix.length", "Prefix length"); D_PS = string("rtcp.sdes.prefix.string", "Prefix string");
    PSE = bytes("rtcp.profile-specific-extension", "Profile-specific extension");
    PS_T = uint("rtcp.profile-specific-extension.type", "Extension Type").vals(&[(1, "MS - Estimated Bandwidth"), (4, "MS - Packet Loss Notification"), (5, "MS - Video Preference"), (6, "MS - Padding"), (7, "MS - Policy Server Bandwidth"), (8, "MS - TURN Server Bandwidth"), (9, "MS - Audio Healer Metrics"), (10, "MS - Receiver-side Bandwidth Limit"), (11, "MS - Packet Train Packet"), (12, "MS - Peer Info Exchange"), (13, "MS - Network Congestion Notification"), (14, "MS - Modality Send Bandwidth Limit")]); PS_L = uint("rtcp.profile-specific-extension.length", "Extension Length");
    A_SUB = uint("rtcp.app.subtype", "Subtype"); A_NAME = string("rtcp.app.name", "Name (ASCII)"); A_DATA = bytes("rtcp.app.data", "Application specific data");
    N_FSN = uint("rtcp.nack.fsn", "First sequence number"); N_BLP = uint("rtcp.nack.blp", "Bitmask of following lost packets");
    AV_TB = dechex("rtcp.timebase_indicator", "Timebase Indicator", 4); AV_ID = bytes("rtcp.identity", "Identity"); AV_ST = hex("rtcp.stream_id", "Stream id", 16); AV_TS = uint("rtcp.timestamp.as", "AS timestamp");
    C_PADD = bytes("rtcp.padding.data", "Padding data"); C_PADC = uint("rtcp.padding.count", "Padding count"); CHECK = tf("rtcp.length_check", "RTCP frame length check");
    T_FMT = uint("rtcp.rtpfb.fmt", "RTCP Feedback message type (FMT)").vals_fn(rtpfb); P_FMT = uint("rtcp.psfb.fmt", "RTCP Feedback message type (FMT)").vals_fn(psfb); FCI = bytes("rtcp.fci", "Feedback Control Information (FCI)");
    T_PID = uint("rtcp.rtpfb.nack_pid", "RTCP Transport Feedback NACK PID"); T_BLP = hex("rtcp.rtpfb.nack_blp", "RTCP Transport Feedback NACK BLP", 4);
    M_SSRC = hexdec("rtcp.rtpfb.tmmbr.fci.ssrc", "SSRC"); M_EXP = uint("rtcp.rtpfb.tmmbr.fci.exp", "MxTBR Exp"); M_MAN = uint("rtcp.rtpfb.tmmbr.fci.mantissa", "MxTBR Mantissa"); M_BR = string("rtcp.rtpfb.tmmbr.fci.bitrate", "Maximum total media bit rate"); M_OH = uint("rtcp.rtpfb.tmmbr.fci.measuredoverhead", "Measured Overhead");
    CF_B = uint("rtcp.rtpfb.ccfb.beginseq", "Begin Sequence Number"); CF_N = uint("rtcp.rtpfb.ccfb.numreports", "Number of metric blocks"); CF_R = uint("rtcp.rtpfb.ccfb.received", "Received"); CF_E = uint("rtcp.rtpfb.ccfb.ecn", "Explicit Congestion Notification"); CF_A = uint("rtcp.rtpfb.ccfb.ato", "Arrival Time Offset"); CF_P = uint("rtcp.rtpfb.ccfb.padding", "Padding"); CF_T = hex("rtcp.rtpfb.ccfb.timestamp", "Timestamp", 8);
    TC_B = dechex("rtcp.rtpfb.transportcc.baseseq", "Base Sequence Number", 4); TC_N = dechex("rtcp.rtpfb.transportcc.statuscount", "Packet Status Count", 4); TC_R = int("rtcp.rtpfb.transportcc.reftime", "Reference Time"); TC_C = dechex("rtcp.rtpfb.transportcc.pktcount", "Feedback Packets Count", 2);
    TC_K = dechex("rtcp.rtpfb.transportcc.pktchunk", "Packet Chunk", 4); TC_D = hex("rtcp.rtpfb.transportcc.recv_delta", "Recv Delta", 2); TC_P = hex("rtcp.rtpfb.transportcc.recv_delta.padding", "Recv Delta Padding", 4);
    F_SSRC = hexdec("rtcp.psfb.fir.fci.ssrc", "SSRC"); F_CSN = uint("rtcp.psfb.fir.fci.csn", "Command Sequence Number"); F_RES = uint("rtcp.psfb.fir.fci.reserved", "Reserved");
    L_F = uint("rtcp.psfb.fir.sli.first", "First MB"); L_N = uint("rtcp.psfb.fir.sli.number", "Number of MBs"); L_P = uint("rtcp.psfb.fir.sli.picture_id", "Picture ID");
    R_ID = string("rtcp.psfb.remb.identifier", "Unique Identifier"); R_N = uint("rtcp.psfb.remb.fci.number_ssrcs", "Number of Ssrcs"); R_E = uint("rtcp.psfb.remb.fci.br_exp", "BR Exp"); R_M = uint("rtcp.psfb.remb.fci.br_mantissa", "Br Mantissa"); R_B = string("rtcp.psfb.remb.fci.bitrate", "Maximum bit rate"); R_S = hexdec("rtcp.psfb.remb.fci.ssrc", "SSRC");
    X_BT = uint("rtcp.xr.bt", "Type").vals_fn(xr_name); X_BS = uint("rtcp.xr.bs", "Type Specific"); X_BL = uint("rtcp.xr.bl", "Length"); X_TF = uint("rtcp.xr.tf", "Thinning factor"); X_E = tf("rtcp.xr.drle.e", "Early bit");
    X_BEG = uint("rtcp.xr.beginseq", "Begin Sequence Number"); X_END = uint("rtcp.xr.endseq", "End Sequence Number"); X_NUL = none("rtcp.xr.chunk.null_terminator", "Null Terminator"); X_RUN = uint("rtcp.xr.chunk.length", "Check length"); X_VEC = uint("rtcp.xr.chunk.bit_vector", "Bit Vector"); X_RCP = uint("rtcp.xr.receipt_time_seq", "Receipt Time");
    X_NTP = time("rtcp.xr.timestamp", "Timestamp"); X_LRR = uint("rtcp.xr.lrr", "Last RR timestamp"); X_DLRR = uint("rtcp.xr.dlrr", "Delay since last RR timestamp");
    X_LF = tf("rtcp.xr.stats.lrflag", "Loss Report Flag"); X_DF = tf("rtcp.xr.stats.dupflag", "Duplicates Report Flag"); X_JF = tf("rtcp.xr.stats.jitterflag", "Jitter Report Flag"); X_TT = uint("rtcp.xr.stats.ttl", "TTL or Hop Limit Flag").vals(&[(0, "None"), (1, "IPv4"), (2, "IPv6"), (3, "Undefined")]);
    X_LO = uint("rtcp.xr.stats.lost", "Lost Packets"); X_DU = uint("rtcp.xr.stats.dups", "Duplicate Packets"); X_J0 = uint("rtcp.xr.stats.minjitter", "Minimum Jitter"); X_J1 = uint("rtcp.xr.stats.maxjitter", "Maximum Jitter"); X_J2 = uint("rtcp.xr.stats.meanjitter", "Mean Jitter"); X_J3 = uint("rtcp.xr.stats.devjitter", "Standard Deviation of Jitter");
    X_T0 = uint("rtcp.xr.stats.minttl", "Minimum TTL or Hop Limit"); X_T1 = uint("rtcp.xr.stats.maxttl", "Maximum TTL or Hop Limit"); X_T2 = uint("rtcp.xr.stats.meanttl", "Mean TTL or Hop Limit"); X_T3 = uint("rtcp.xr.stats.devttl", "Standard Deviation of TTL");
    V_BD = uint("rtcp.xr.voipmetrics.burstdensity", "Burst Density"); V_GD = uint("rtcp.xr.voipmetrics.gapdensity", "Gap Density"); V_BU = uint("rtcp.xr.voipmetrics.burstduration", "Burst Duration(ms)"); V_GU = uint("rtcp.xr.voipmetrics.gapduration", "Gap Duration(ms)"); V_RT = uint("rtcp.xr.voipmetrics.rtdelay", "Round Trip Delay(ms)"); V_ES = uint("rtcp.xr.voipmetrics.esdelay", "End System Delay(ms)");
    V_SL = int("rtcp.xr.voipmetrics.signallevel", "Signal Level"); V_NL = int("rtcp.xr.voipmetrics.noiselevel", "Noise Level"); V_RE = uint("rtcp.xr.voipmetrics.rerl", "Residual Echo Return Loss"); V_GM = uint("rtcp.xr.voipmetrics.gmin", "Gmin"); V_RF = uint("rtcp.xr.voipmetrics.rfactor", "R Factor"); V_XR = uint("rtcp.xr.voipmetrics.extrfactor", "External R Factor");
    V_LQ = float("rtcp.xr.voipmetrics.moslq", "MOS - Listening Quality"); V_CQ = float("rtcp.xr.voipmetrics.moscq", "MOS - Conversational Quality");
    V_PL = uint("rtcp.xr.voipmetrics.plc", "Packet Loss Concealment Algorithm").vals(&[(0, "Unspecified"), (1, "Disabled"), (2, "Enhanced"), (3, "Standard")]); V_JA = uint("rtcp.xr.voipmetrics.jba", "Adaptive Jitter Buffer Algorithm").vals(&[(0, "Unknown"), (1, "Reserved"), (2, "Non-Adaptive"), (3, "Adaptive")]);
    V_JR = uint("rtcp.xr.voipmetrics.jbrate", "Jitter Buffer Rate"); V_JN = uint("rtcp.xr.voipmetrics.jbnominal", "Nominal Jitter Buffer Size"); V_JM = uint("rtcp.xr.voipmetrics.jbmax", "Maximum Jitter Buffer Size"); V_JX = uint("rtcp.xr.voipmetrics.jbabsmax", "Absolute Maximum Jitter Buffer Size");
}
fn profile(v: u64) -> Option<&'static str> { Some(match v { 0xbede => "RFC 5285 One-Byte Header Extensions", 0x1000..=0x100f => "RFC 5285 Two-Byte Header Extensions", 0x0067 => "ED137", 0x0167 => "ED137A", _ => "Unknown" }) }
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RTP, rtp).on(&[HeurUdp]).heur(is_rtp).decoder(|| Box::new(Track::default())),
    Dissector::new(&RTCP, rtcp).on(&[HeurUdp]).heur(is_rtcp),
] };

/// Strict: plain audio with a payload size its codec can produce, or a one-byte header extension with a dynamic type.
fn is_rtp(d: &[u8]) -> bool {
    if d.len() < 20 { return false; }
    let n = d.len() - 12;
    match (d[0], d[1] & 0x7f) {
        (0x80, 0 | 8 | 9) => matches!(n, 80 | 160 | 240 | 320 | 480), (0x80, 3) => n % 33 == 0 && n <= 198, (0x80, 18) => matches!(n, 20 | 30 | 40 | 60),
        (0x90, 0 | 8 | 9 | 96..=127) => d[12..14] == [0xbe, 0xde] && { let x = u16::from_be_bytes([d[14], d[15]]) as usize * 4; x > 0 && x <= 64 && 16 + x < d.len() && d[4..8] != [0; 4] },
        _ => false,
    }
}
/// Compound packet whose lengths add up exactly.
fn is_rtcp(d: &[u8]) -> bool {
    if d.len() < 8 || !(200..=207).contains(&d[1]) { return false; }
    let mut o = 0;
    while o + 4 <= d.len() { if d[o] >> 6 != 2 || !(200..=210).contains(&d[o + 1]) { return false; } o += 4 + 4 * u16::from_be_bytes([d[o + 2], d[o + 3]]) as usize; }
    o == d.len()
}
/// Unwraps sequence numbers and timestamps per direction and source.
#[derive(Default)]
struct Track { s: Vec<(u8, u32, u64, u64)> }
fn unwrap(last: u64, v: u64, bits: u32) -> u64 { let m = 1u64 << bits; let c = (last & !(m - 1)) | v; if c + m / 2 < last { c + m } else if c > last + m / 2 && c >= m { c - m } else { c } }
impl Decoder for Track {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() >= 12 {
            let b = Buf::new(d); let (q, t, s) = (b.be(2, 2).unwrap_or(0), b.be(4, 4).unwrap_or(0), b.be32(8).unwrap_or(0));
            let i = self.s.iter().position(|x| x.0 == cx.dir && x.1 == s).unwrap_or_else(|| { if self.s.len() >= 64 { self.s.clear(); } self.s.push((cx.dir, s, 65536 + q, (1 << 32) + t)); self.s.len() - 1 });
            let e = &mut self.s[i]; e.2 = unwrap(e.2, q, 16); e.3 = unwrap(e.3, t, 32);
            cx.meta.kv.push((&XSEQ, Val::U(e.2))); cx.meta.kv.push((&XTS, Val::U(e.3)));
        }
        Frame::Pdu(d.len())
    }
}
fn rtp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() >= 8 && is_rtcp(b.d) { cx.call_named("rtcp", b); return Ok(()); }
    cx.layer(&RTP, b, b.len());
    let v = cx.bits(&VERSION, b, 0, 1, 0xc0)?; if v != 2 { cx.data(b.at(1)); return Ok(()); }
    let f = b.u8(0)?; cx.flags(b, 0, 1, &[(&PAD, 0x20), (&EXT, 0x10)])?; let cc = cx.bits(&CC, b, 0, 1, 15)? as usize;
    cx.flags(b, 1, 1, &[(&MARK, 0x80)])?; let pt = cx.bits(&PT, b, 1, 1, 0x7f)?; if cx.full() { let k = cx.nodes.len() - 1; cx.nodes[k].mask = 0; if PT.lookup(pt).is_none() { label!(cx, k, "Payload type: Unknown ({pt})"); } }
    let (x, y) = (cx.meta_u64(&XSEQ), cx.meta_u64(&XTS));
    let q = cx.be(&SEQ, b, 2, 2)?; cx.gen(&XSEQ, Value::U(x.unwrap_or(65536 + q))); let t = cx.be(&TS, b, 4, 4)?; cx.gen(&XTS, Value::U(y.unwrap_or((1 << 32) + t))); let s = cx.be(&SSRC, b, 8, 4)?;
    info!(cx, "PT={}, SSRC=0x{s:X}, Seq={q}, Time={t}{}", PT.lookup(pt).unwrap_or("Unknown"), if b.u8(1)? & 0x80 != 0 { ", Mark" } else { "" });
    let mut o = 12;
    if cc > 0 { let k = cx.add(&CSRCS, b, o, 4 * cc, Value::None); append!(cx, k, " ({cc} items)"); cx.open(); for i in 0..cc { let v = cx.be(&CSRC, b, o, 4)?; let k = cx.last(); label!(cx, k, "CSRC item {i}: 0x{v:X}"); o += 4; } cx.close(); }
    if f & 0x10 != 0 {
        let p = cx.be(&PROF, b, o, 2)?; let n = cx.be(&XLEN, b, o + 2, 2)? as usize * 4; o += 4;
        if n > 0 { b.bytes(o, n)?; cx.add(&XS, b, o, n, Value::None); cx.open(); extensions(cx, b.sub(o, n), p)?; cx.close(); } o += n;
    }
    let pad = if f & 0x20 != 0 && b.len() > o { b.u8(b.len() - 1)? as usize } else { 0 };
    if pad > b.len() - o.min(b.len()) { cx.data(b.at(o)); return Ok(()); }
    let end = b.len() - pad; if end > o { cx.bytes(&PAYLOAD, b, o, end - o)?; }
    if pad > 1 { cx.bytes(&PADDATA, b, end, pad - 1)?; } if pad > 0 { cx.be(&PADCOUNT, b, b.len() - 1, 1)?; }
    Ok(())
}
fn extensions<'a>(cx: &mut Cx<'a>, b: Buf<'a>, p: u64) -> R {
    let two = p & 0xfff0 == 0x1000; let mut o = 0;
    if p != 0xbede && !two { while o + 4 <= b.len() { cx.be(&X1, b, o, 4)?; o += 4; } return Ok(()); }
    while o < b.len() {
        let z = b.d[o..].iter().take_while(|c| **c == 0).count(); if z > 0 { cx.bytes(&PADDATA, b, o, z)?; o += z; continue; }
        let (id, n) = if two { (b.u8(o)? as u64, b.u8(o + 1)? as usize) } else { ((b.d[o] >> 4) as u64, (b.d[o] & 15) as usize + 1) };
        if !two && id == 15 { break; }
        let h = 1 + two as usize; text!(cx, b, o, h + n, "RFC 5285 Header Extension ({}-Byte Header)", if two { "Two" } else { "One" }); cx.open();
        if two { cx.gen_app(p & 15, b, o); }
        cx.add(&X_ID, b, o, 1, Value::U(id)); cx.add(&X_LEN, b, o + h - 1, 1, Value::U(n as u64)); if n > 0 { cx.bytes(&X_DATA, b, o + h, n)?; } cx.close(); o += h + n;
    }
    Ok(())
}
impl<'a> Cx<'a> {
    /// Index of the node added last.
    pub fn last(&self) -> N { self.nodes.len().wrapping_sub(1) }
    fn gen_app(&mut self, v: u64, b: Buf<'a>, o: usize) { self.add(&X_APP, b, o, 0, Value::U(v)); }
}

fn rtcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() < 4 || b.d[0] >> 6 != 2 { cx.data(b); return Ok(()); }
    cx.info.clear(); let base = cx.depth; let mut o = 0; let mut bad = 0;
    while o + 4 <= b.len() && b.d[o] >> 6 == 2 && PTYPE.iter().any(|p| p.0 == b.d[o + 1] as u64) {
        cx.depth = base; let n = b.be16(o + 2)? as usize * 4 + 4; let v = b.sub(o, n.min(b.len() - o)); let top = cx.layer(&RTCP, v, v.len()); let d = cx.depth;
        let pt = v.d[1] as u64; let name = C_PT.lookup(pt).unwrap_or(""); append!(cx, top, " ({name})"); info_add!(cx, "{name}   ");
        let pad = if v.d[0] & 0x20 != 0 && v.len() > 4 { v.d[v.len() - 1] as usize } else { 0 }; let pad = if pad > v.len() - 4 { 0 } else { pad };
        if packet(cx, b.sub(o, v.len() - pad), pt).is_err() { cx.depth = d; cx.expert(Sev::Error, "Malformed", "RTCP packet is cut short"); }
        cx.depth = d;
        if pad > 1 { cx.bytes(&C_PADD, v, v.len() - pad, pad - 1)?; } if pad > 0 { cx.be(&C_PADC, v, v.len() - 1, 1)?; if o + n < b.len() { cx.expert(Sev::Warn, "Protocol", "Padding flag set on not final packet (see RFC3550, section 6.4.1)"); } }
        o += n; bad = o;
    }
    let ok = bad == b.len(); let k = cx.gen(&CHECK, Value::B(ok));
    label!(cx, k, "RTCP frame length check: {}", if ok { format!("OK - {bad} bytes") } else { "Wrong".into() });
    if !ok { cx.open(); cx.expert(Sev::Warn, "Protocol", &format!("Incorrect RTCP packet length information (expected {} bytes, found {bad})", b.len())); cx.close(); }
    Ok(())
}
fn packet<'a>(cx: &mut Cx<'a>, b: Buf<'a>, pt: u64) -> R {
    cx.bits(&C_VER, b, 0, 1, 0xc0)?; cx.flags(b, 0, 1, &[(&C_PAD, 0x20)])?;
    let f = match pt { 200 | 201 | 207 | 209 | 210 | 192 | 193 => Some(&C_RC), 204 => Some(&A_SUB), 205 => Some(&T_FMT), 206 => Some(&P_FMT), 208 => None, _ => Some(&C_SC) };
    let c = b.u8(0)? as u64 & 31; if let Some(f) = f { if !matches!(pt, 207 | 192 | 193) { cx.bits(f, b, 0, 1, 31)?; } }
    cx.be(&C_PT, b, 1, 1)?; let n = cx.be(&C_LEN, b, 2, 2)?; let k = cx.last(); append!(cx, k, " ({} bytes)", n * 4 + 4);
    if b.len() < 8 { return Ok(()); }
    match pt {
        200 | 201 => {
            cx.be(&C_SND, b, 4, 4)?; let mut o = 8;
            if pt == 200 { cx.be(&C_MSW, b, 8, 4)?; cx.be(&C_LSW, b, 12, 4)?; cx.add(&C_NTP, b, 8, 8, Value::T(ntp_time(b.be64(8)?))); cx.be(&C_RTS, b, 16, 4)?; cx.be(&C_PKT, b, 20, 4)?; cx.be(&C_OCT, b, 24, 4)?; o = 28; }
            for i in 1..=c { b.bytes(o, 24)?; text!(cx, b, o, 24, "Source {i}"); cx.open(); report(cx, b.sub(o, 24))?; cx.close(); o += 24; }
            while o < b.len() {
                let n = if b.len() - o >= 4 { b.be16(o + 2)? as usize } else { 0 }; let name = (n >= 4 && n <= b.len() - o).then(|| PS_T.lookup(b.d[o] as u64 * 256 + b.d[o + 1] as u64)).flatten(); let l = if name.is_some() { n } else { b.len() - o };
                let s = name.unwrap_or("Unknown"); info_add!(cx, "(PSE:{s} )   "); text!(cx, b, o, l, "Profile Specific Extension ({s})"); cx.open();
                if name.is_some() { cx.be(&PS_T, b, o, 2)?; cx.be(&PS_L, b, o + 2, 2)?; if l > 4 { cx.bytes(&PSE, b, o + 4, l - 4)?; } } else { cx.bytes(&PSE, b, o, l)?; } cx.close(); o += l;
            }
        }
        202 => { let mut o = 4; for i in 1..=c { o = chunk(cx, b, o, i)?; } }
        203 => {
            for i in 0..c as usize { cx.be(&S_ID, b, 4 + 4 * i, 4)?; } let o = 4 + 4 * c as usize;
            if o < b.len() { let n = cx.be(&D_LEN, b, o, 1)? as usize; if n > 0 { cx.str(&D_TXT, b, o + 1, n)?; } }
        }
        204 => {
            cx.be(&S_ID, b, 4, 4)?; let s = cx.str(&A_NAME, b, 8, 4)?; info_add!(cx, "( {s} ) subtype={c}"); if b.len() > 12 { cx.bytes(&A_DATA, b, 12, b.len() - 12)?; }
        }
        205 | 206 => feedback(cx, b, pt, c)?,
        207 => { cx.be(&C_SND, b, 4, 4)?; let (mut o, mut i) = (8, 1); while o + 4 <= b.len() { let n = 4 + 4 * b.be16(o + 2)? as usize; let m = n.min(b.len() - o); text!(cx, b, o, m, "Block {i}"); cx.open(); let d = cx.depth; if xr(cx, b.sub(o, m)).is_err() { cx.expert(Sev::Warn, "Protocol", "Block length is greater than packet length"); } cx.depth = d; cx.close(); o += n; i += 1; } }
        208 => { cx.be(&S_ID, b, 4, 4)?; cx.be(&AV_TB, b, 12, 2)?; cx.bytes(&AV_ID, b, 14, 10)?; cx.be(&AV_ST, b, 24, 8)?; cx.be(&AV_TS, b, 32, 4)?; cx.be(&C_RTS, b, 36, 4)?; }
        192 => { cx.be(&S_ID, b, 4, 4)?; }
        193 => { cx.be(&S_ID, b, 4, 4)?; cx.be(&N_FSN, b, 8, 2)?; cx.be(&N_BLP, b, 10, 2)?; }
        _ => { cx.be(&S_ID, b, 4, 4)?; if b.len() > 8 { cx.data(b.at(8)); } }
    }
    Ok(())
}
fn report<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.be(&S_ID, b, 0, 4)?; text!(cx, b, 4, 20, "SSRC contents"); cx.open(); cx.be(&S_FR, b, 4, 1)?; let k = cx.last(); append!(cx, k, " / 256"); cx.be_i(&S_CUM, b, 5, 3)?; cx.close();
    cx.be(&S_EXT, b, 8, 4)?; cx.open(); cx.be(&S_CYC, b, 8, 2)?; cx.be(&S_HI, b, 10, 2)?; cx.close(); cx.be(&S_JIT, b, 12, 4)?; cx.be(&S_LSR, b, 16, 4)?;
    let v = cx.be(&S_DL, b, 20, 4)?; let k = cx.last(); append!(cx, k, " ({} milliseconds)", (v as f64 / 65536.0 * 1000.0) as u32); Ok(())
}
fn chunk<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: usize, i: u64) -> R<usize> {
    let id = b.be32(s)?; let top = text!(cx, b, s, 4, "Chunk {i}, SSRC/CSRC 0x{id:X}"); cx.open(); cx.be(&S_ID, b, s, 4)?; let mut o = s + 4; let items = text!(cx, b, o, b.len().saturating_sub(o), "SDES items"); cx.open();
    let mut ended = false;
    while o < b.len() {
        if cx.be(&D_TY, b, o, 1)? == 0 { o += 1; ended = true; break; }
        let ty = b.u8(o)?; let n = cx.be(&D_LEN, b, o + 1, 1)? as usize; o += 2; let e = b.sub(o, n.min(b.len() - o)); o += n;
        if ty == 8 && n > 0 { let p = cx.be(&D_PL, e, 0, 1)? as usize; if p + 1 > n { let k = cx.last(); append!(cx, k, " (bogus, must be <= {})", n - 1); continue; } cx.str(&D_PS, e, 1, p)?; if n > p + 1 { cx.str(&D_TXT, e, p + 1, n - p - 1)?; } } else if n > 0 { cx.str(&D_TXT, e, 0, n)?; }
    }
    if !ended { cx.expert(Sev::Warn, "Protocol", "The list of items in each chunk MUST be terminated by one or more null octets (see RFC3550, section 6.5)"); }
    let o = o.next_multiple_of(4).min(b.len().max(o)); cx.set_len(top, o - s); cx.set_len(items, o - s - 4); cx.close(); cx.close(); Ok(o)
}
fn feedback<'a>(cx: &mut Cx<'a>, b: Buf<'a>, pt: u64, fmt: u64) -> R {
    cx.be(&C_SND, b, 4, 4)?; let ps = pt == 206;
    if ps { info_add!(cx, "{}  ", match fmt { 1 => "PLI", 2 => "SLI", 3 => "RPSI", 4 => "FIR", 5 => "TSTR", 6 => "TSTN", 7 => "VBCM", 15 => "ALFB", _ => "Unknown" }); }
    if !ps && fmt == 11 { return ccfb(cx, b); }
    cx.be(&C_MED, b, 8, 4)?; let mut o = 12; let n = b.len(); let mut i = 1;
    match (ps, fmt) {
        (false, 1) => while o + 4 <= n {
            let p = cx.be(&T_PID, b, o, 2)?; let m = cx.be(&T_BLP, b, o + 2, 2)?; let k = cx.last();
            if cx.full() { let mut s = String::new(); if m != 0 { s = format!(" (Frames {p}"); for j in 0..16 { if m >> j & 1 == 1 { s += &format!(" {}", (p + j + 1) & 0xffff); } } s += " lost)"; } else { s += &format!(" (Frame {p} lost)"); } append!(cx, k, "{s}"); }
            for j in 0..16 { if m >> j & 1 == 1 { let h = cx.add(&T_PID, b, o + 2, 2, Value::U((p + j + 1) & 0xffff)); cx.hide(h); } } o += 4;
        },
        (false, 3 | 4) => while o + 8 <= n {
            text!(cx, b, o, 8, "{} {i}", if fmt == 3 { "TMMBR" } else { "TMMBN" }); cx.open(); cx.be(&M_SSRC, b, o, 4)?; let e = cx.bits(&M_EXP, b, o + 4, 1, 0xfc)?; let m = cx.bits(&M_MAN, b, o + 4, 4, 0x03ff_fe00)?; cx.add_str(&M_BR, b, o + 4, 3, &(m as u128 * (1u128 << e)).to_string()); cx.bits(&M_OH, b, o + 6, 2, 0x1ff)?; cx.close(); o += 8; i += 1;
        },
        (false, 5) => {}
        (false, 15) => transport_cc(cx, b)?,
        (true, 1) => {}
        (true, 2) => while o + 4 <= n { text!(cx, b, o, 4, "SLI {i}"); cx.open(); cx.bits(&L_F, b, o, 4, 0xfff8_0000)?; cx.bits(&L_N, b, o, 4, 0x0007_ffc0)?; cx.bits(&L_P, b, o, 4, 0x3f)?; cx.close(); o += 4; i += 1; },
        (true, 4) => while o + 8 <= n { text!(cx, b, o, 8, "FIR {i}"); cx.open(); cx.be(&F_SSRC, b, o, 4)?; cx.be(&F_CSN, b, o + 4, 1)?; cx.be(&F_RES, b, o + 5, 3)?; cx.close(); o += 8; i += 1; },
        (true, 15) if b.bytes(12, 4).is_ok_and(|d| d == b"REMB") => {
            text!(cx, b, 12, n - 12, "REMB 0"); cx.open(); cx.str(&R_ID, b, 12, 4)?; let c = cx.be(&R_N, b, 16, 1)?; let e = cx.bits(&R_E, b, 17, 1, 0xfc)?; let m = cx.bits(&R_M, b, 17, 3, 0x03_ffff)?; cx.add_str(&R_B, b, 17, 3, &(m as u128 * (1u128 << e)).to_string());
            for j in 0..c as usize { cx.be(&R_S, b, 20 + 4 * j, 4)?; } cx.close();
        }
        _ => if n > 12 { cx.bytes(&FCI, b, 12, n - 12)?; },
    }
    Ok(())
}
fn ccfb<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let end = b.len().saturating_sub(4).max(8); let mut o = 8; text!(cx, b, o, end - o, "Feedback Control Information (FCI)"); cx.open();
    while o + 8 <= end {
        let s = b.be32(o)?; let n = b.be16(o + 6)? as usize; let l = 8 + 2 * n; b.bytes(o, l)?; text!(cx, b, o, l, "Media Source Stream: 0x{s:08x} ({s})"); cx.open(); cx.be(&C_MED, b, o, 4)?; cx.be(&CF_B, b, o + 4, 2)?; cx.be(&CF_N, b, o + 6, 2)?; o += 8;
        text!(cx, b, o, 2 * n, "Metric Blocks"); cx.open();
        for _ in 0..n { let v = b.be16(o)?; let ms = (v & 0x1fff) as f64 * 1000.0 / 1024.0; text!(cx, b, o, 2, "Metric Block (R:{}, ECN:{}, ATO:{ms:.6} ms)", v >> 15, v >> 13 & 3); cx.open(); cx.bits(&CF_R, b, o, 2, 0x8000)?; cx.bits(&CF_E, b, o, 2, 0x6000)?; cx.bits(&CF_A, b, o, 2, 0x1fff)?; let k = cx.last(); append!(cx, k, " ({ms:.6} ms)"); cx.close(); o += 2; }
        cx.close(); if n % 2 == 1 { cx.be(&CF_P, b, o, 2)?; o += 2; } cx.close();
    }
    cx.close(); cx.be(&CF_T, b, end, 4)?; Ok(())
}
fn transport_cc<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    text!(cx, b, 12, b.len() - 12, "Transport-cc"); cx.open(); let base = cx.be(&TC_B, b, 12, 2)?; let n = cx.be(&TC_N, b, 14, 2)? as usize; cx.be_i(&TC_R, b, 16, 3)?; cx.be(&TC_C, b, 19, 1)?;
    let mut o = 20; let mut sym: Vec<u8> = Vec::with_capacity(n.min(4096)); let ck = text!(cx, b, o, 0, "Packet Chunks"); cx.open();
    while sym.len() < n {
        let v = cx.be(&TC_K, b, o, 2)?; let k = cx.last(); o += 2; let left = n - sym.len();
        if v >> 15 == 0 {
            let (s, r) = ((v >> 13 & 3) as u8, (v & 0x1fff) as usize); append!(cx, k, " [Run Length Chunk] {}. Length : {r}", ["Not received", "Small Delta", "Large or Negative Delta", "Reserved"][s as usize]); if r == 0 { break; } sym.extend(std::iter::repeat_n(s, r.min(left)));
        } else {
            let two = v >> 14 & 1 == 1; let c = if two { 7 } else { 14 }; let mut t = String::from(" |");
            for j in 0..c { let s = if two { (v >> (12 - 2 * j) & 3) as u8 } else { (v >> (13 - j) & 1) as u8 }; if j < left { sym.push(s); t += match (two, s) { (_, 0) => " N |", (false, _) => " R |", (_, 1) => " SD |", (_, 2) => " LD |", _ => " _ |" }; } else { t += " _ |"; } }
            append!(cx, k, " [{} Status Vector Chunk]:{t}", if two { "2 bits" } else { "1 bit" });
        }
    }
    cx.set_len(ck, o - 20); cx.close(); let ds = o; let dn = text!(cx, b, o, b.len() - o, "Recv Delta"); cx.open();
    for (i, s) in sym.iter().enumerate() {
        let seq = (base + i as u64) & 0xffff;
        match s {
            1 => { let v = cx.be(&TC_D, b, o, 1)?; let k = cx.last(); append!(cx, k, " Small Delta: [seq: {seq}] {:.6} ms", v as f64 * 0.25); o += 1; }
            2 => { let v = cx.be(&TC_D, b, o, 2)? as u16 as i16; let k = cx.last(); label!(cx, k, "Recv Delta: 0x{:04x} {} Delta: [seq: {seq}] {:.6} ms", v as u16, if v < 0 { "Negative" } else { "Large" }, v as f64 * 0.25); o += 2; }
            _ => {}
        }
    }
    if o < b.len() { cx.add(&TC_P, b, o, b.len() - o, Value::U(b.be(o, (b.len() - o).min(8))?)); } let _ = (ds, dn); cx.close(); cx.close(); Ok(())
}
fn xr<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = cx.be(&X_BT, b, 0, 1)?;
    match t { 1 | 2 | 3 => { cx.bits(&X_TF, b, 1, 1, 15)?; } 25 => { cx.flags(b, 1, 1, &[(&X_E, 0x10)])?; cx.bits(&X_TF, b, 1, 1, 15)?; } 6 => { cx.flags(b, 1, 1, &[(&X_LF, 0x80), (&X_DF, 0x40), (&X_JF, 0x20)])?; cx.bits(&X_TT, b, 1, 1, 0x18)?; } _ => { cx.be(&X_BS, b, 1, 1)?; } }
    let n = cx.be(&X_BL, b, 2, 2)? as usize; let k = cx.last(); append!(cx, k, " ({} bytes)", n * 4); if n == 0 { return Ok(()); } text!(cx, b, 4, b.len() - 4, "Contents"); cx.open();
    match t {
        1 | 2 | 25 | 10 => {
            cx.be(&S_ID, b, 4, 4)?; cx.be(&X_BEG, b, 8, 2)?; cx.be(&X_END, b, 10, 2)?; text!(cx, b, 12, b.len().saturating_sub(12), "Report Chunks"); cx.open(); let (mut o, mut i) = (12, 1);
            while o + 2 <= 4 + n * 4 { let v = b.be16(o)? as u64; let k;
                if v == 0 { k = cx.add(&X_NUL, b, o, 2, Value::None); label!(cx, k, "Chunk: {i} -- Null Terminator "); } else if v & 0x8000 != 0 { k = cx.add(&X_VEC, b, o, 2, Value::U(v & 0x7fff)); label!(cx, k, "Chunk: {i} -- Bit Vector 0x{:x}", v & 0x7fff); }
                else { k = cx.add(&X_RUN, b, o, 2, Value::U(v & 0x3fff)); label!(cx, k, "Chunk: {i} -- Length Run {}s, length: {}", v >> 14, v & 0x3fff); } o += 2; i += 1; }
            cx.close();
        }
        3 => { cx.be(&S_ID, b, 4, 4)?; let s = cx.be(&X_BEG, b, 8, 2)?; cx.be(&X_END, b, 10, 2)?; let th = b.u8(1)? & 15; let step = 1u64 << th; let first = s.next_multiple_of(step); for (i, o) in (12..4 + n * 4).step_by(4).enumerate() { let v = cx.be(&X_RCP, b, o, 4)?; let k = cx.last(); label!(cx, k, "Seq: {}, Receipt Time: {v}", first + i as u64 * step); } }
        4 => { cx.add(&X_NTP, b, 4, 8, Value::T(ntp_time(b.be64(4)?))); }
        5 => for (i, o) in (4..4 + n * 4).step_by(12).enumerate() { text!(cx, b, o, 12, "Source {}", i + 1); cx.open(); cx.be(&S_ID, b, o, 4)?; cx.be(&X_LRR, b, o + 4, 4)?; cx.be(&X_DLRR, b, o + 8, 4)?; cx.close(); },
        6 => { cx.be(&S_ID, b, 4, 4)?; cx.be(&X_BEG, b, 8, 2)?; cx.be(&X_END, b, 10, 2)?; for (i, f) in [&X_LO, &X_DU, &X_J0, &X_J1, &X_J2, &X_J3].into_iter().enumerate() { cx.be(f, b, 12 + 4 * i, 4)?; } for (i, f) in [&X_T0, &X_T1, &X_T2, &X_T3].into_iter().enumerate() { cx.be(f, b, 36 + i, 1)?; } }
        7 => {
            cx.be(&S_ID, b, 4, 4)?; for (i, f) in [&S_FR, &S_DIS].into_iter().enumerate() { cx.be(f, b, 8 + i, 1)?; let k = cx.last(); append!(cx, k, " / 256"); } cx.be(&V_BD, b, 10, 1)?; cx.be(&V_GD, b, 11, 1)?; for (i, f) in [&V_BU, &V_GU, &V_RT, &V_ES].into_iter().enumerate() { cx.be(f, b, 12 + 2 * i, 2)?; }
            let na = |cx: &mut Cx<'a>, v: u64, f: &'static Field| if v & 0xff == 127 { let k = cx.last(); label!(cx, k, "{}: Unavailable", f.label); };
            for (i, f) in [&V_SL, &V_NL].into_iter().enumerate() { let v = cx.be_i(f, b, 20 + i, 1)?; na(cx, v as u64, f); }
            for (i, f) in [&V_RE, &V_GM, &V_RF, &V_XR].into_iter().enumerate() { let v = cx.be(f, b, 22 + i, 1)?; if i != 1 { na(cx, v, f); } }
            for (i, f) in [&V_LQ, &V_CQ].into_iter().enumerate() { let v = b.u8(26 + i)?; cx.add(f, b, 26 + i, 1, Value::F(if v == 127 { 127.0 } else { v as f64 / 10.0 })); na(cx, v as u64, f); }
            cx.bits(&V_PL, b, 28, 1, 0xc0)?; cx.bits(&V_JA, b, 28, 1, 0x30)?; cx.bits(&V_JR, b, 28, 1, 15)?; for (i, f) in [&V_JN, &V_JM, &V_JX].into_iter().enumerate() { cx.be(f, b, 30 + 2 * i, 2)?; }
        }
        _ => cx.data(b.at(4)),
    }
    cx.close(); Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn wrapping() { assert_eq!(unwrap(65536 + 65535, 2, 16), 131074); assert_eq!(unwrap(131074, 65535, 16), 131071); assert_eq!(unwrap(65536, 65535, 16), 65535); }
    #[test] fn compound() { let mut d = vec![0x80, 201, 0, 1, 1, 2, 3, 4]; assert!(is_rtcp(&d)); d.push(0); assert!(!is_rtcp(&d)); assert!(!is_rtp(&[0x80; 40])); }
}
