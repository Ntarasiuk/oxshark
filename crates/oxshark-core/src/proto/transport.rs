//! Transport layer: TCP, UDP(-Lite) and SCTP, handing payloads to application dissectors.
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{an, Pdu, Val};

fields! {
    TCP = proto("tcp", "Transmission Control Protocol", "TCP");
    SPORT = uint("tcp.srcport", "Source Port").alias(&["tcp.port"]);
    DPORT = uint("tcp.dstport", "Destination Port").alias(&["tcp.port"]);
    STREAM = uint("tcp.stream", "Stream index");
    COMPLETE = uint("tcp.completeness", "Conversation completeness");
    PNUM = uint("tcp.stream.pnum", "Stream Packet Number");
    C_RST = boolean("tcp.completeness.rst", "RST").flag("Present", "Absent");
    C_FIN = boolean("tcp.completeness.fin", "FIN").flag("Present", "Absent");
    C_DATA = boolean("tcp.completeness.data", "Data").flag("Present", "Absent");
    C_ACK = boolean("tcp.completeness.ack", "ACK").flag("Present", "Absent");
    C_SYNACK = boolean("tcp.completeness.syn-ack", "SYN-ACK").flag("Present", "Absent");
    C_SYN = boolean("tcp.completeness.syn", "SYN").flag("Present", "Absent");
    C_STR = string("tcp.completeness.str", "Completeness Flags");
    LEN = uint("tcp.len", "TCP Segment Len");
    SEQ = uint("tcp.seq", "Sequence Number");
    SEQ_RAW = uint("tcp.seq_raw", "Sequence Number (raw)");
    NXTSEQ = uint("tcp.nxtseq", "Next Sequence Number");
    ACK = uint("tcp.ack", "Acknowledgment Number");
    ACK_RAW = uint("tcp.ack_raw", "Acknowledgment number (raw)");
    HLEN = uint("tcp.hdr_len", "Header Length").units("bytes");
    FLAGS = hex("tcp.flags", "Flags", 4);
    F_RES = boolean("tcp.flags.res", "Reserved").width(12);
    F_AE = boolean("tcp.flags.ae", "Accurate ECN").width(12);
    F_CWR = boolean("tcp.flags.cwr", "Congestion Window Reduced").width(12);
    F_ECE = boolean("tcp.flags.ece", "ECN-Echo").width(12);
    F_URG = boolean("tcp.flags.urg", "Urgent").width(12);
    F_ACK = boolean("tcp.flags.ack", "Acknowledgment").width(12);
    F_PSH = boolean("tcp.flags.push", "Push").width(12);
    F_RST = boolean("tcp.flags.reset", "Reset").width(12);
    F_SYN = boolean("tcp.flags.syn", "Syn").width(12);
    F_FIN = boolean("tcp.flags.fin", "Fin").width(12);
    F_STR = string("tcp.flags.str", "TCP Flags");
    WIN_RAW = uint("tcp.window_size_value", "Window");
    WIN = uint("tcp.window_size", "Calculated window size");
    WIN_SCALE = int("tcp.window_size_scalefactor", "Window size scaling factor");
    CSUM = hex("tcp.checksum", "Checksum", 4);
    CSUM_ST = uint("tcp.checksum.status", "Checksum Status").vals(&super::ip::CSUM);
    URG = uint("tcp.urgent_pointer", "Urgent Pointer");
    OPTS = bytes("tcp.options", "TCP Options");
    O_MSS = uint("tcp.options.mss_val", "MSS Value");
    O_WS = uint("tcp.options.wscale.shift", "Shift count");
    O_WSM = uint("tcp.options.wscale.multiplier", "Multiplier");
    O_KIND = uint("tcp.option_kind", "Kind").vals_fn(opt_kind);
    O_LEN = uint("tcp.option_len", "Length");
    O_EOL = none("tcp.options.eol", "TCP Option - End of Option List (EOL)");
    O_NOP = none("tcp.options.nop", "TCP Option - No-Operation (NOP)");
    O_MSSP = none("tcp.options.mss", "TCP Option - Maximum segment size");
    O_WSP = none("tcp.options.wscale", "TCP Option - Window scale");
    O_SACKP = none("tcp.options.sack_perm", "TCP Option - SACK permitted");
    O_SACK = none("tcp.options.sack", "TCP Option - SACK");
    O_SACKN = uint("tcp.options.sack.count", "TCP SACK Count");
    O_TS = none("tcp.options.timestamp", "TCP Option - Timestamps");
    O_MD5 = none("tcp.options.md5", "TCP Option - TCP MD5 signature");
    O_MD5D = bytes("tcp.options.md5.digest", "MD5 digest");
    O_UTO = none("tcp.options.user_to", "TCP Option - User Timeout");
    O_UTOV = uint("tcp.options.user_to_val", "User Timeout");
    O_AO = none("tcp.options.ao", "TCP Option - TCP AO");
    O_AOK = uint("tcp.options.ao.keyid", "AO KeyID");
    O_AOR = uint("tcp.options.ao.rnextkeyid", "AO RNextKeyID");
    O_AOM = bytes("tcp.options.ao.mac", "AO MAC");
    O_TFOP = none("tcp.options.tfo", "TCP Option - TCP Fast Open");
    O_EXP = none("tcp.options.experimental", "TCP Option - Experimental");
    O_EXID = hex("tcp.options.experimental.exid", "Experiment Identifier", 4);
    O_EXD = bytes("tcp.options.experimental.data", "Data");
    O_UNK = none("tcp.options.unknown", "TCP Option - Unknown");
    O_UNKP = bytes("tcp.options.unknown.payload", "Payload");
    O_SLE = uint("tcp.options.sack_le", "TCP SACK Left Edge");
    O_SRE = uint("tcp.options.sack_re", "TCP SACK Right Edge");
    O_TSV = uint("tcp.options.timestamp.tsval", "Timestamp value");
    O_TSE = uint("tcp.options.timestamp.tsecr", "Timestamp echo reply");
    O_TFO = bytes("tcp.options.tfo.cookie", "Fast Open Cookie");
    O_MPTCPP = none("tcp.options.mptcp", "TCP Option - Multipath TCP");
    O_MPTCP = uint("tcp.options.mptcp.subtype", "Multipath TCP subtype").vals(&[(0, "Multipath Capable"), (1, "Join Connection"), (2, "Data Sequence Signal"), (3, "Add Address"), (4, "Remove Address"), (5, "Change Subflow Priority"), (6, "TCP Fallback"), (7, "Fast Close"), (8, "TCP Reset")]);
    TIME_REL = duration("tcp.time_relative", "Time since first frame in this TCP stream");
    TIME_DELTA = duration("tcp.time_delta", "Time since previous frame in this TCP stream");
    AN = none("tcp.analysis", "SEQ/ACK analysis");
    AN_IRTT = duration("tcp.analysis.initial_rtt", "iRTT");
    AN_ACKS = framenum("tcp.analysis.acks_frame", "This is an ACK to the segment in frame");
    AN_RTT = duration("tcp.analysis.ack_rtt", "The RTT to ACK the segment was");
    AN_BIF = uint("tcp.analysis.bytes_in_flight", "Bytes in flight");
    AN_FLAGS = none("tcp.analysis.flags", "TCP Analysis Flags");
    AN_RETR = none("tcp.analysis.retransmission", "This frame is a (suspected) retransmission");
    AN_FRETR = none("tcp.analysis.fast_retransmission", "This frame is a (suspected) fast retransmission");
    AN_SRETR = none("tcp.analysis.spurious_retransmission", "This frame is a (suspected) spurious retransmission");
    AN_OOO = none("tcp.analysis.out_of_order", "This frame is a (suspected) out-of-order segment");
    AN_LOST = none("tcp.analysis.lost_segment", "Previous segment(s) not captured (common at capture start)");
    AN_DUP = none("tcp.analysis.duplicate_ack", "Duplicate ACK");
    AN_DUPN = uint("tcp.analysis.duplicate_ack_num", "Duplicate ACK #");
    AN_DUPF = framenum("tcp.analysis.duplicate_ack_frame", "Duplicate to the ACK in frame");
    AN_ZW = none("tcp.analysis.zero_window", "TCP Zero Window segment");
    AN_KA = none("tcp.analysis.keep_alive", "TCP keep-alive segment");
    AN_KAA = none("tcp.analysis.keep_alive_ack", "ACK to a TCP keep-alive segment");
    AN_WU = none("tcp.analysis.window_update", "TCP window update");
    AN_WF = none("tcp.analysis.window_full", "TCP window specified by the receiver is now completely full");
    AN_AL = none("tcp.analysis.ack_lost_segment", "ACKed segment that wasn't captured (common at capture start)");
    AN_PR = none("tcp.analysis.zero_window_probe", "This is a TCP zero-window-probe");
    AN_PRA = none("tcp.analysis.zero_window_probe_ack", "This is an ACK to a TCP zero-window-probe");
    AN_REUSE = none("tcp.analysis.reused_ports", "A new tcp session is started with the same ports as an earlier session in this trace");
    PAYLOAD = bytes("tcp.payload", "TCP payload");
    SEGDATA = bytes("tcp.segment_data", "TCP segment data");
    REASM_IN = framenum("tcp.reassembled_in", "Reassembled PDU in frame");
    SEGMENT = framenum("tcp.segment", "TCP Segment");
    SEG_CNT = uint("tcp.segment.count", "Segment count");
    REASM_LEN = uint("tcp.reassembled.length", "Reassembled TCP length");
    UDP = proto("udp", "User Datagram Protocol", "UDP");
    USPORT = uint("udp.srcport", "Source Port").alias(&["udp.port"]);
    UDPORT = uint("udp.dstport", "Destination Port").alias(&["udp.port"]);
    ULEN = uint("udp.length", "Length");
    UCSUM = hex("udp.checksum", "Checksum", 4);
    UCSUM_ST = uint("udp.checksum.status", "Checksum Status").vals(&super::ip::CSUM);
    USTREAM = uint("udp.stream", "Stream index");
    UTIME_REL = duration("udp.time_relative", "Time since first frame");
    UTIME_DELTA = duration("udp.time_delta", "Time since previous frame");
    UPAYLOAD = bytes("udp.payload", "UDP payload");
    UDPLITE = proto("udplite", "Lightweight User Datagram Protocol", "UDPLITE");
    SCTP = proto("sctp", "Stream Control Transmission Protocol", "SCTP");
    SCTP_SP = uint("sctp.srcport", "Source port").alias(&["sctp.port"]);
    SCTP_DP = uint("sctp.dstport", "Destination port").alias(&["sctp.port"]);
    SCTP_VT = hex("sctp.verification_tag", "Verification tag", 8);
    SCTP_CS = hex("sctp.checksum", "Checksum", 8);
    SCTP_CT = uint("sctp.chunk_type", "Chunk type").vals_fn(sctp_chunk);
    SCTP_CF = hex("sctp.chunk_flags", "Chunk flags", 2);
    SCTP_CL = uint("sctp.chunk_length", "Chunk length");
    SCTP_RTSN = uint("sctp.data_tsn", "Transmission sequence number (relative)");
    SCTP_TSN = uint("sctp.data_tsn_raw", "Transmission sequence number (absolute)");
    SCTP_FRAG = framenum("sctp.fragment", "SCTP Fragment");
    SCTP_REASM = framenum("sctp.reassembled_in", "Reassembled Message in frame");
    SCTP_SID = hex("sctp.data_sid", "Stream identifier", 4);
    SCTP_SSN = uint("sctp.data_ssn", "Stream sequence number");
    SCTP_PPID = uint("sctp.data_payload_proto_id", "Payload protocol identifier");
    SCTP_ITAG = hex("sctp.init_initiate_tag", "Initiate tag", 8);
    SCTP_RWND = uint("sctp.init_credit", "Advertised receiver window credit (a_rwnd)");
    SCTP_OS = uint("sctp.init_nr_out_streams", "Number of outbound streams");
    SCTP_IS = uint("sctp.init_nr_in_streams", "Number of inbound streams");
    SCTP_ITSN = uint("sctp.init_initial_tsn", "Initial TSN");
    SCTP_CTSN = uint("sctp.sack_cumulative_tsn_ack", "Cumulative TSN ACK (relative)");
}
static AN_NODES: [(u16, &Field); 15] = [(an::RETRANS, &AN_RETR), (an::FAST_RETRANS, &AN_FRETR), (an::SPURIOUS, &AN_SRETR), (an::OOO, &AN_OOO), (an::LOST, &AN_LOST), (an::DUP_ACK, &AN_DUP), (an::ZERO_WIN, &AN_ZW), (an::KEEPALIVE, &AN_KA), (an::KEEPALIVE_ACK, &AN_KAA), (an::WIN_UPDATE, &AN_WU), (an::WIN_FULL, &AN_WF), (an::ACK_LOST, &AN_AL), (an::PROBE, &AN_PR), (an::PROBE_ACK, &AN_PRA), (an::PORT_REUSE, &AN_REUSE)];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&TCP, tcp).on(&[On(Ip, 6)]),
    Dissector::new(&UDP, udp).on(&[On(Ip, 17)]),
    Dissector::new(&UDPLITE, udp).on(&[On(Ip, 136)]),
    Dissector::new(&SCTP, sctp).on(&[On(Ip, 132)]),
] };

fn pseudo_ok(cx: &Cx, proto: u8, b: Buf) -> bool {
    let l = (b.len() as u32).to_be_bytes(); let p = [0, 0, 0, proto];
    let z = match (&cx.src, &cx.dst) { (Addr::V4(s), Addr::V4(d)) => super::ip::checksum(&[s, d, &l, &p, b.d]), (Addr::V6(s), Addr::V6(d)) => super::ip::checksum(&[s, d, &l, &p, b.d]), _ => 0 };
    z == 0
}

fn tcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (sp, dp) = (b.be16(0)?, b.be16(2)?);
    let (seq, ack) = (b.be32(4)?, b.be32(8)?);
    let w = b.be16(12)?;
    let hl = (w >> 12) as usize * 4;
    let fl = w & 0xfff;
    let win = b.be16(14)?;
    b.be32(16)?;
    let pay = b.at(hl.max(20));
    let nth = cx.nflow;
    if cx.mode == Mode::Index {
        let mut ws = None;
        if fl & 2 != 0 { let mut o = 20; while o < hl { match b.u8(o)? { 0 => break, 1 => o += 1, t => { let l = b.u8(o + 1)? as usize; if l < 2 { break; } if t == 3 { ws = Some(b.u8(o + 2)?); } o += l; } } } }
        let (cap, len) = cx.t.lens(cx.pkt);
        let missing = if pay.src == 0 { len - cap } else { 0 };
        if nth < 2 {
            cx.flows[nth] = Some(FlowRec { kind: Kind::Tcp, src: cx.src, dst: cx.dst, sport: sp, dport: dp, seq, ack, win, flags: fl, wscale: ws,
                pay_src: pay.src, pay_off: pay.base, pay_len: pay.len() as u32, wire_len: pay.len() as u32 + missing });
            cx.nflow += 1;
        }
        return if hl < 20 { Err(Short) } else { Ok(()) };
    }
    cx.sport = Some(sp); cx.dport = Some(dp);
    let n = cx.layer(&TCP, b, hl);
    let sid = cx.t.stream_id(cx.pkt, nth);
    cx.nflow += 1;
    let t = cx.t;
    let st = sid.map(|s| &t.streams[s as usize]);
    let a = st.and_then(|s| s.an_for(cx.pkt)).copied().unwrap_or(crate::stream::TcpAn { acks: u32::MAX, win: win as u32, ..Default::default() });
    let abs = t.prefs.absolute_seq || st.is_none();
    let rel = |v: u32, d: u8| if abs { v } else { v.wrapping_sub(st.and_then(|s| s.isn(d)).unwrap_or(0)) };
    let rs = rel(seq, a.dir);
    let ra = if fl & 16 != 0 { rel(ack, 1 - a.dir) } else { 0 };
    let (cap, wl) = t.lens(cx.pkt);
    let plen = pay.len() as u32 + if b.src == 0 { wl - cap } else { 0 };
    append!(cx, n, ", Src Port: {sp}, Dst Port: {dp}, Seq: {rs}");
    if fl & 16 != 0 { append!(cx, n, ", Ack: {ra}"); }
    append!(cx, n, ", Len: {plen}");

    if cx.wants_info() {
        let mut tag = String::new();
        for (m, s) in an::LIST { if a.flags & m != 0 {
            if m == an::RETRANS && a.flags & (an::FAST_RETRANS | an::SPURIOUS) != 0 { continue; }
            use std::fmt::Write;
            if m == an::DUP_ACK { let _ = write!(tag, "[{s} {}#{}] ", a.acks.wrapping_add(1), a.dup_num); } else { let _ = write!(tag, "[{s}] "); }
        } }
        info!(cx, "{tag}{sp} → {dp} [{}] Seq={rs}", flag_names(fl));
        if fl & 16 != 0 { info_add!(cx, " Ack={ra}"); }
        info_add!(cx, " Win={} Len={plen}", a.win);
    }
    if cx.mode != Mode::Columns {
        cx.be(&SPORT, b, 0, 2)?; cx.be(&DPORT, b, 2, 2)?;
        if let Some(s) = st { cx.gen(&STREAM, Value::U(s.num as u64)); completeness(cx, s, b); }
        cx.gen(&LEN, Value::U(plen as u64));
        let i = cx.add(&SEQ, b, 4, 4, Value::U(rs as u64)); if !abs { append!(cx, i, "    (relative sequence number)"); }
        cx.be(&SEQ_RAW, b, 4, 4)?;
        let i = cx.gen(&NXTSEQ, Value::U(rs.wrapping_add(plen + (fl & 1) as u32 + (fl >> 1 & 1) as u32) as u64)); if !abs { append!(cx, i, "    (relative sequence number)"); }
        let i = cx.add(&ACK, b, 8, 4, Value::U(ra as u64)); if !abs && fl & 16 != 0 { append!(cx, i, "    (relative ack number)"); }
        cx.be(&ACK_RAW, b, 8, 4)?;
        let i = cx.add(&HLEN, b, 12, 1, Value::U(hl as u64)); label!(cx, i, "{:04b} .... = Header Length: {hl} bytes ({})", hl / 4, hl / 4);
        let i = cx.add(&FLAGS, b, 12, 2, Value::U(fl as u64)); label!(cx, i, "Flags: 0x{fl:03x} ({})", flag_names(fl));
        cx.open();
        cx.flags(b, 12, 2, &[(&F_RES, 0xe00), (&F_AE, 0x100), (&F_CWR, 0x80), (&F_ECE, 0x40), (&F_URG, 0x20), (&F_ACK, 0x10), (&F_PSH, 8), (&F_RST, 4), (&F_SYN, 2), (&F_FIN, 1)])?;
        if cx.interest.is_none_or(|i| i.iter().any(|f| std::ptr::eq(*f, &F_STR))) {
            let mut s = String::new();
            for (i, c) in "RRRACEUAPRSF".chars().enumerate() { s.push(if fl >> (11 - i) & 1 == 1 { c } else { '·' }); }
            let s = cx.arena.alloc_str(&s); cx.gen(&F_STR, Value::S(s));
        }
        cx.close();
        if fl & 2 != 0 { cx.expert(Sev::Chat, "Sequence", if fl & 16 != 0 { "Connection establish acknowledge (SYN+ACK)" } else { "Connection establish request (SYN)" }); }
        if fl & 1 != 0 { cx.expert(Sev::Chat, "Sequence", "Connection finish (FIN)"); }
        if fl & 4 != 0 { cx.expert(Sev::Warn, "Sequence", "Connection reset (RST)"); }
        cx.be(&WIN_RAW, b, 14, 2)?;
        cx.gen(&WIN, Value::U(a.win as u64));
        if fl & 2 == 0 {
            let f = match st { Some(s) if s.wscale(a.dir).is_some() => 1i64 << s.wscale(a.dir).unwrap().min(14), Some(s) if s.completeness & 3 != 0 => -2, _ => -1 };
            let i = cx.gen(&WIN_SCALE, Value::I(f));
            if f < 0 { append!(cx, i, " ({})", if f == -1 { "unknown" } else { "no window scaling used" }); }
        }
        cx.be(&CSUM, b, 16, 2)?;
        let i = cx.nodes.len().wrapping_sub(1);
        let verify = t.prefs.verify_checksums && (b.src != 0 || cap == wl);
        let ok = verify && pseudo_ok(cx, 6, b);
        append!(cx, i, "{}", if !verify { " [unverified]" } else if ok { " [correct]" } else { " [incorrect]" });
        super::ip::csum_status(cx, &CSUM_ST, verify, ok);
        if verify && !ok { cx.expert(Sev::Error, "Checksum", "Bad checksum"); }
        cx.be(&URG, b, 18, 2)?;
    }
    if hl > 20 { tcp_opts(cx, b.sub(20, hl - 20), st.and_then(|s| s.isn(1 - a.dir)).filter(|_| !abs).unwrap_or(0))?; }
    if cx.mode != Mode::Columns {
        if let Some(s) = st {
            let ts = t.pkts[cx.pkt as usize].ts;
            let i = s.pkts.partition_point(|p| *p < cx.pkt);
            text!(cx, b, 0, 0, "[Timestamps]"); cx.open();
            cx.gen(&TIME_REL, Value::D(ts - s.first));
            cx.gen(&TIME_DELTA, Value::D(if i > 0 { ts - t.pkts[s.pkts[i - 1] as usize].ts } else { 0 }));
            cx.close();
            if a.acks != u32::MAX || a.flags != 0 || s.irtt.is_some() || plen > 0 {
                let i = cx.gen(&AN, Value::None); let _ = i;
                cx.open();
                if let Some(r) = s.irtt.filter(|_| fl & 0x12 != 2) { cx.gen(&AN_IRTT, Value::D(r)); }
                if a.acks != u32::MAX && a.flags & an::DUP_ACK == 0 { cx.gen(&AN_ACKS, Value::U(a.acks as u64 + 1)); cx.gen(&AN_RTT, Value::D(a.ack_rtt as i64)); }
                if a.in_flight > 0 && fl & 2 == 0 { cx.gen(&AN_BIF, Value::U(a.in_flight as u64)); }
                if a.flags != 0 {
                    cx.gen(&AN_FLAGS, Value::None); cx.open();
                    for (m, f) in AN_NODES { if a.flags & m != 0 {
                        cx.gen(f, Value::None);
                        let sev = match m { an::LOST | an::OOO | an::ZERO_WIN | an::WIN_FULL | an::ACK_LOST => Sev::Warn, an::WIN_UPDATE => Sev::Chat, _ => Sev::Note };
                        if m == an::RETRANS && a.flags & (an::FAST_RETRANS | an::SPURIOUS) != 0 { continue; }
                        cx.expert(sev, "Sequence", f.label);
                    } }
                    if a.flags & an::DUP_ACK != 0 { cx.gen(&AN_DUPN, Value::U(a.dup_num as u64)); cx.gen(&AN_DUPF, Value::U(a.acks as u64 + 1)); }
                    cx.close();
                }
                cx.close();
            }
        }
        if !pay.is_empty() { let i = cx.add(&PAYLOAD, pay, 0, pay.len(), Value::Y(pay.d)); label!(cx, i, "TCP payload ({} bytes)", pay.len()); }
    }
    if hl < 20 { return Err(Short); }
    if cx.stop_l4 { return Ok(()); }
    let Some(s) = st else { cx.data(pay); return Ok(()) };
    let pdus = s.pdus_for(cx.pkt);
    if pay.is_empty() && pdus.is_empty() { return Ok(()); }
    cx.stream = Some(s); cx.dir = a.dir;
    if pdus.is_empty() {
        // Nothing completed here: either part of a later message or unrecognised data.
        let later = if a.flags & (an::RETRANS) != 0 || s.proto.is_none_or(|p| p.frame.is_none() && p.decoder.is_none()) { None } else {
            let k = s.pdus.partition_point(|p| p.pkt <= cx.pkt);
            s.pdus[k..].iter().take(4096).filter(|p| p.dir == a.dir).take(1).find(|p| p.segs.as_ref().is_some_and(|v| v.iter().any(|x| x.pkt == cx.pkt)))
        };
        if let Some(p) = later {
            cx.gen(&REASM_IN, Value::U(p.pkt as u64 + 1));
            cx.add(&SEGDATA, pay, 0, pay.len(), Value::Y(pay.d));
            if let Some(pr) = p.proto { if !pr.proto.short.is_empty() { cx.protocol = "TCP"; } }
            info_add!(cx, " [TCP PDU reassembled in {}]", p.pkt + 1);
        } else if s.proto.is_none() || a.flags & (an::RETRANS | an::OOO | an::KEEPALIVE | an::PROBE) == 0 {
            if s.proto.is_some_and(|p| p.frame.is_some() || p.decoder.is_some()) { cx.add(&SEGDATA, pay, 0, pay.len(), Value::Y(pay.d)); if let Some(p) = s.proto { cx.protocol = p.proto.short; } info_add!(cx, " [TCP segment of a reassembled PDU]"); }
            else { cx.data(pay); }
        }
        return Ok(());
    }
    let base_info = std::mem::take(&mut cx.info);
    let mut infos: Vec<String> = vec![];
    for p in pdus {
        let d = match &p.segs {
            None => { let o = p.off.wrapping_sub(pay.base) as usize; if o + p.len as usize <= pay.len() { pay.sub(o, p.len as usize) } else { cx.source_vec("Reassembled TCP", &t.pdu_bytes(p)) } }
            Some(segs) => {
                if cx.mode != Mode::Columns {
                    text!(cx, pay, 0, pay.len(), "[{} Reassembled TCP Segments ({} bytes)]", segs.len(), p.len);
                    cx.open();
                    for s in segs.iter() { let n = cx.gen(&SEGMENT, Value::U(s.pkt as u64 + 1)); label!(cx, n, "Frame: {}, payload: {} bytes", s.pkt + 1, s.len); }
                    cx.gen(&SEG_CNT, Value::U(segs.len() as u64)); cx.gen(&REASM_LEN, Value::U(p.len as u64));
                    cx.close();
                }
                cx.source_vec("Reassembled TCP", &t.pdu_bytes(p))
            }
        };
        cx.info.clear();
        run_pdu(cx, p, p.proto.or(s.proto), d);
        if !cx.info.is_empty() { infos.push(cx.info.clone()); }
    }
    cx.info = if infos.is_empty() { base_info } else {
        // HTTP/1 lines end in a space, which is all that separates them.
        let mut s = String::new();
        for i in &infos { if !s.is_empty() && !s.ends_with(' ') { s.push_str(", "); } s.push_str(i); }
        s
    };
    Ok(())
}
/// Dissects one message, then whatever its decoder unpacked from it.
pub fn run_pdu<'a>(cx: &mut Cx<'a>, p: &'a Pdu, d: Option<&'static Dissector>, b: Buf<'a>) {
    let save = cx.pdu.replace(p);
    match d { Some(d) => cx.call(d.run, b), None => cx.data(b) }
    if let Some(m) = &p.meta {
        for (k, i) in m.inner.iter().enumerate() {
            let b = cx.source(i.name, &i.data);
            let outer = std::mem::take(&mut cx.info);
            run_pdu(cx, &i.pdu, i.proto, b);
            if cx.info.is_empty() { cx.info = outer; }
            // Several messages in one record are all listed; the first replaces the record's own summary.
            else if k > 0 && !outer.is_empty() { cx.info.insert_str(0, ", "); cx.info.insert_str(0, &outer); }
        }
    }
    cx.pdu = save;
}
impl<'a> Cx<'a> {
    /// Adds the generated fields a decoder attached to the current message.
    pub fn add_meta(&mut self) {
        let Some(m) = self.pdu.and_then(|p| p.meta.as_deref()) else { return };
        for (f, v) in &m.kv {
            let v = match v { Val::U(v) => Value::U(*v), Val::S(s) => Value::S(s), Val::D(d) => Value::D(*d), Val::B(b) => Value::B(*b), Val::Y(y) => Value::Y(y) };
            self.gen(f, v);
        }
    }
}
fn completeness<'a>(cx: &mut Cx<'a>, s: &crate::stream::Stream, b: Buf<'a>) {
    let c = s.completeness as u64;
    if cx.interest.is_none_or(|i| i.iter().any(|f| std::ptr::eq(*f, &PNUM))) { cx.gen(&PNUM, Value::U(s.pkts.partition_point(|p| *p <= cx.pkt) as u64)); }
    let n = cx.gen(&COMPLETE, Value::U(c));
    label!(cx, n, "Conversation completeness: {} ({c})", match c { 1 => "Incomplete, SYN_SENT", 3 => "Incomplete, CLIENT_ESTABLISHED", 7 => "Incomplete, ESTABLISHED", 15 => "Incomplete, DATA", _ if c & 7 == 7 && c & 8 != 0 => "Complete, WITH_DATA", _ if c & 7 == 7 => "Complete, NO_DATA", _ => "Incomplete" });
    cx.open();
    let at = Buf { d: &[], src: b.src, base: 0 };
    for (f, m) in [(&C_RST, 32), (&C_FIN, 16), (&C_DATA, 8), (&C_ACK, 4), (&C_SYNACK, 2), (&C_SYN, 1)] { let i = cx.add(f, at, 0, 0, Value::B(c & m != 0)); if i != NOP { cx.nodes[i].mask = m; } }
    let t: String = "RFDASS".chars().enumerate().map(|(i, x)| if c >> (5 - i) & 1 == 1 { x } else { '·' }).collect();
    let t = if c == 0 { "[ Null ]" } else { cx.arena.alloc_str(&t) }; cx.gen(&C_STR, Value::S(t));
    cx.close();
}
fn flag_names(f: u16) -> String {
    let v: Vec<&str> = [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR"), (256, "AE")].iter().filter(|x| f & x.0 != 0).map(|x| x.1).collect();
    if v.is_empty() { "<None>".into() } else { v.join(", ") }
}
fn opt_kind(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "End of Option List", 1 => "No-Operation", 2 => "Maximum Segment Size", 3 => "Window Scale", 4 => "SACK Permitted", 5 => "SACK", 6 => "Echo", 7 => "Echo Reply", 8 => "Time Stamp Option", 14 => "TCP Alternate Checksum Request", 19 => "MD5 Signature Option", 28 => "User Timeout Option", 29 => "The TCP Authentication Option (TCP-AO)", 30 => "Multipath TCP (MPTCP)", 34 => "TCP Fast Open Cookie", 253 | 254 => "RFC3692-style Experiment", _ => return None })
}
fn tcp_opts<'a>(cx: &mut Cx<'a>, b: Buf<'a>, peer_isn: u32) -> R {
    cx.add(&OPTS, b, 0, b.len(), Value::Y(b.d));
    let k = cx.nodes.len().wrapping_sub(1);
    if cx.full() { label!(cx, k, "Options: ({} bytes)", b.len()); }
    cx.open();
    let mut o = 0;
    while o < b.len() {
        let t = b.u8(o)?;
        if t < 2 { cx.add(if t == 0 { &O_EOL } else { &O_NOP }, b, o, 1, Value::None); append!(cx, k, ", {}", if t == 0 { "End of Option List (EOL)" } else { "No-Operation (NOP)" }); cx.open(); cx.be(&O_KIND, b, o, 1)?; cx.close(); o += 1; if t == 0 { break; } continue; }
        let l = b.u8(o + 1)? as usize;
        if l < 2 { break; }
        append!(cx, k, ", {}", match t { 2 => "Maximum segment size", 3 => "Window scale", 4 => "SACK permitted", 5 => "SACK", 8 => "Timestamps", 19 => "TCP MD5 signature", 28 => "User Timeout", 29 => "TCP AO", 30 => "Multipath TCP", 34 => "TCP Fast Open", 253 | 254 => "Experimental", _ => "Unknown" });
        let f = match t { 2 => &O_MSSP, 3 => &O_WSP, 4 => &O_SACKP, 5 => &O_SACK, 8 => &O_TS, 19 => &O_MD5, 28 => &O_UTO, 29 => &O_AO, 30 => &O_MPTCPP, 34 => &O_TFOP, 253 | 254 => &O_EXP, _ => &O_UNK };
        let n = cx.add(f, b, o, l, Value::None);
        cx.open(); cx.be(&O_KIND, b, o, 1)?; cx.be(&O_LEN, b, o + 1, 1)?;
        match (t, l) {
            (2, 4) => { let v = b.be16(o + 2)?; label!(cx, n, "TCP Option - Maximum segment size: {v} bytes"); cx.be(&O_MSS, b, o + 2, 2)?; info_add!(cx, " MSS={v}"); }
            (3, 3) => { let v = b.u8(o + 2)?; label!(cx, n, "TCP Option - Window scale: {v} (multiply by {})", 1u64 << v.min(14)); cx.be(&O_WS, b, o + 2, 1)?; cx.gen(&O_WSM, Value::U(1 << v.min(14))); info_add!(cx, " WS={}", 1u64 << v.min(14)); }
            (4, 2) => info_add!(cx, " SACK_PERM"),
            (5, _) => {
                let mut i = o + 2;
                while i + 8 <= o + l { let (x, y) = (b.be32(i)?.wrapping_sub(peer_isn), b.be32(i + 4)?.wrapping_sub(peer_isn)); cx.add(&O_SLE, b, i, 4, Value::U(x as u64)); cx.add(&O_SRE, b, i + 4, 4, Value::U(y as u64)); info_add!(cx, " SLE={x} SRE={y}"); i += 8; }
                cx.gen(&O_SACKN, Value::U((l as u64 - 2) / 8));
            }
            (8, 10) => { let (v, e) = (b.be32(o + 2)?, b.be32(o + 6)?); label!(cx, n, "TCP Option - Timestamps: TSval {v}, TSecr {e}"); cx.be(&O_TSV, b, o + 2, 4)?; cx.be(&O_TSE, b, o + 6, 4)?; info_add!(cx, " TSval={v} TSecr={e}"); }
            (19, 18) => { cx.bytes(&O_MD5D, b, o + 2, 16)?; }
            (28, 4) => { cx.bits(&O_UTOV, b, o + 2, 2, 0x7fff)?; }
            (29, 4..) => { cx.be(&O_AOK, b, o + 2, 1)?; cx.be(&O_AOR, b, o + 3, 1)?; if l > 4 { cx.bytes(&O_AOM, b, o + 4, l - 4)?; } }
            (30, 3..) => { cx.bits(&O_MPTCP, b, o + 2, 1, 0xf0)?; }
            (34, _) => { if l > 2 { cx.bytes(&O_TFO, b, o + 2, l - 2)?; } info_add!(cx, " TFO={}", if l > 2 { "C" } else { "R" }); }
            (253 | 254, 4..) => { cx.be(&O_EXID, b, o + 2, 2)?; if l > 4 { cx.bytes(&O_EXD, b, o + 4, l - 4)?; } }
            (_, 3..) if std::ptr::eq(f, &O_UNK) => { cx.bytes(&O_UNKP, b, o + 2, l - 2)?; }
            _ => {}
        }
        cx.close();
        o += l;
    }
    cx.close();
    Ok(())
}

fn udp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (sp, dp, l) = (b.be16(0)?, b.be16(2)?, b.be16(4)? as usize);
    b.be16(6)?;
    let lite = cx.lite();
    let pay = if l < 8 || lite { b.at(8) } else { b.sub(8, l - 8) };
    let nth = cx.nflow;
    let prefs = &cx.t.prefs.decode_as;
    if cx.mode == Mode::Index {
        if nth < 2 {
            cx.flows[nth] = Some(FlowRec { kind: Kind::Udp, src: cx.src, dst: cx.dst, sport: sp, dport: dp, seq: 0, ack: 0, win: 0, flags: 0, wscale: None, pay_src: pay.src, pay_off: pay.base, pay_len: pay.len() as u32, wire_len: pay.len() as u32 });
            cx.nflow += 1;
        }
        if let Some(d) = REG.pick(Kind::Udp, sp, dp, pay.d).filter(|d| d.tunnel) { cx.call(d.run, pay); }
        return Ok(());
    }
    cx.sport = Some(sp); cx.dport = Some(dp);
    let n = cx.layer(if lite { &UDPLITE } else { &UDP }, b, 8);
    let sid = cx.t.stream_id(cx.pkt, nth); cx.nflow += 1;
    let t = cx.t;
    let st = sid.map(|s| &t.streams[s as usize]);
    append!(cx, n, ", Src Port: {sp}, Dst Port: {dp}");
    info!(cx, "{sp} → {dp} Len={}", l.saturating_sub(8));
    if cx.mode != Mode::Columns {
        cx.be(&USPORT, b, 0, 2)?; cx.be(&UDPORT, b, 2, 2)?; cx.be(&ULEN, b, 4, 2)?; let c = cx.be(&UCSUM, b, 6, 2)?;
        let (cap, wl) = t.lens(cx.pkt);
        let verify = t.prefs.verify_checksums && cap == wl;
        let st_v = if c == 0 { 3 } else if !verify { 2 } else { pseudo_ok(cx, 17, b.sub(0, l)) as u64 };
        cx.gen(&UCSUM_ST, Value::U(st_v));
        if st_v == 0 { cx.expert(Sev::Error, "Checksum", "Bad checksum"); }
        if let Some(s) = st {
            cx.gen(&USTREAM, Value::U(s.num as u64));
            let ts = t.pkts[cx.pkt as usize].ts; let i = s.pkts.partition_point(|p| *p < cx.pkt);
            text!(cx, b, 0, 0, "[Timestamps]"); cx.open();
            cx.gen(&UTIME_REL, Value::D(ts - s.first)); cx.gen(&UTIME_DELTA, Value::D(if i > 0 { ts - t.pkts[s.pkts[i - 1] as usize].ts } else { 0 }));
            cx.close();
        }
        if !pay.is_empty() { cx.add(&UPAYLOAD, pay, 0, pay.len(), Value::Y(pay.d)); }
    }
    if pay.is_empty() { return Ok(()); }
    if cx.stop_l4 { if let Some(d) = REG.pick(Kind::Udp, sp, dp, pay.d).filter(|d| d.tunnel) { cx.call(d.run, pay); } return Ok(()); }
    if let Some(s) = st {
        cx.stream = Some(s); cx.dir = s.dir_of(cx.src, sp);
        if let Some(p) = s.pdus_for(cx.pkt).first() { run_pdu(cx, p, s.proto, pay); return Ok(()); }
        if let Some(p) = s.proto.filter(|p| p.decoder.is_some() || p.heur.is_none_or(|h| h(pay.d))) { cx.call(p.run, pay); return Ok(()); }
    }
    let forced = prefs.iter().find(|d| d.kind == Kind::Udp && (d.port == sp || d.port == dp)).and_then(|d| REG.by_name.get(d.proto.as_str()).copied());
    match forced.or_else(|| REG.pick(Kind::Udp, sp, dp, pay.d)) { Some(d) => cx.call(d.run, pay), None => cx.data(pay) }
    Ok(())
}
impl Cx<'_> { fn lite(&self) -> bool { self.nodes.iter().rev().find(|n| n.field.name == "ip.proto").is_some_and(|n| n.val == Value::U(136)) } }

fn sctp_chunk(v: u64) -> Option<&'static str> { Some(match v { 0 => "DATA", 1 => "INIT", 2 => "INIT_ACK", 3 => "SACK", 4 => "HEARTBEAT", 5 => "HEARTBEAT_ACK", 6 => "ABORT", 7 => "SHUTDOWN", 8 => "SHUTDOWN_ACK", 9 => "ERROR", 10 => "COOKIE_ECHO", 11 => "COOKIE_ACK", 12 => "ECNE", 13 => "CWR", 14 => "SHUTDOWN_COMPLETE", 15 => "AUTH", 64 => "I_DATA", 0x10 => "NR_SACK", 0x81 => "PKTDROP", 0x82 => "RE_CONFIG", 0x84 => "PAD", 0xc2 => "I_FORWARD_TSN", 0x80 => "ASCONF_ACK", 0xc0 => "FORWARD_TSN", 0xc1 => "ASCONF", _ => return None }) }
fn sctp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (sp, dp) = (b.be16(0)?, b.be16(2)?);
    if cx.mode == Mode::Index {
        if cx.nflow < 2 { cx.flows[cx.nflow] = Some(FlowRec { kind: Kind::Sctp, src: cx.src, dst: cx.dst, sport: sp, dport: dp, seq: 0, ack: 0, win: 0, flags: 0, wscale: None, pay_src: b.src, pay_off: b.base, pay_len: b.len() as u32, wire_len: b.len() as u32 }); cx.nflow += 1; }
        return Ok(());
    }
    let st = cx.t.stream_id(cx.pkt, cx.nflow).map(|s| &cx.t.streams[s as usize]);
    let dir = st.map_or(0, |s| s.dir_of(cx.src, sp));
    let rel = |v: u32, d: u8| v.wrapping_sub(st.and_then(|s| s.isn(d)).unwrap_or(0));
    cx.sport = Some(sp); cx.dport = Some(dp); cx.nflow += 1;
    let n = cx.layer(&SCTP, b, b.len());
    append!(cx, n, ", Src Port: {sp}, Dst Port: {dp}");
    cx.be(&SCTP_SP, b, 0, 2)?; cx.be(&SCTP_DP, b, 2, 2)?; cx.be(&SCTP_VT, b, 4, 4)?; cx.be(&SCTP_CS, b, 8, 4)?;
    let mut o = 12;
    let mut payloads = vec![];
    cx.info.clear();
    while o + 4 <= b.len() {
        let (t, f, l) = (b.u8(o)?, b.u8(o + 1)?, b.be16(o + 2)? as usize);
        if l < 4 { return Err(Short); }
        let nm = sctp_chunk(t as u64).unwrap_or("Unknown");
        text!(cx, b, o, l, "{nm} chunk");
        info_add!(cx, "{nm} ");
        cx.open();
        cx.be(&SCTP_CT, b, o, 1)?; cx.be(&SCTP_CF, b, o + 1, 1)?; cx.be(&SCTP_CL, b, o + 2, 2)?;
        match t {
            0 => {
                let ts = rel(b.be32(o + 4)?, dir); cx.add(&SCTP_RTSN, b, o + 4, 4, Value::U(ts as u64)); cx.be(&SCTP_TSN, b, o + 4, 4)?; cx.be(&SCTP_SID, b, o + 8, 2)?; cx.be(&SCTP_SSN, b, o + 10, 2)?;
                let pp = cx.be(&SCTP_PPID, b, o + 12, 4)?;
                info_add!(cx, "(TSN={ts}) ");
                let data = b.sub(o + 16, l.saturating_sub(16));
                if f & 3 == 3 { payloads.push((pp as u32, data)); }
                else if let Some(s) = st {
                    let at = |g: &crate::stream::Seg| g.pkt == cx.pkt && g.off == data.base;
                    let has = |p: &&Pdu| p.dir == dir && p.segs.as_ref().is_some_and(|v| v.iter().any(at));
                    let k = s.pdus.partition_point(|p| p.pkt < cx.pkt);
                    match s.pdus[k..].iter().take(4096).find(has) {
                        Some(p) if p.pkt == cx.pkt => {
                            for g in p.segs.iter().flat_map(|v| v.iter()) { let n = cx.gen(&SCTP_FRAG, Value::U(g.pkt as u64 + 1)); label!(cx, n, "Frame: {}, payload: {} bytes", g.pkt + 1, g.len); }
                            let v = cx.t.pdu_bytes(p); payloads.push((pp as u32, cx.source_vec("Reassembled SCTP", &v)));
                        }
                        p => { info_add!(cx, "(Message Fragment) "); if let Some(p) = p { cx.gen(&SCTP_REASM, Value::U(p.pkt as u64 + 1)); } }
                    }
                }
            }
            1 | 2 => { cx.be(&SCTP_ITAG, b, o + 4, 4)?; cx.be(&SCTP_RWND, b, o + 8, 4)?; cx.be(&SCTP_OS, b, o + 12, 2)?; cx.be(&SCTP_IS, b, o + 14, 2)?; cx.be(&SCTP_ITSN, b, o + 16, 4)?; }
            3 => { let a = rel(b.be32(o + 4)?, 1 - dir); cx.add(&SCTP_CTSN, b, o + 4, 4, Value::U(a as u64)); let w = cx.be(&SCTP_RWND, b, o + 8, 4)?; let gaps = if b.be16(o + 12)? > 0 && l >= 20 { format!("+{}", b.be16(o + 18)?) } else { String::new() }; info_add!(cx, "(Ack={a}{gaps}, Arwnd={w}) "); }
            _ => {}
        }
        cx.close();
        o += l + 3 & !3;
    }
    if cx.stop_l4 { return Ok(()); }
    for (pp, p) in payloads {
        match REG.get(SctpPpid, pp).filter(|_| pp != 0).or_else(|| REG.get(Table::Sctp, sp.min(dp) as u32)).or_else(|| REG.get(Table::Sctp, sp.max(dp) as u32)) { Some(d) => cx.call(d.run, p), None => cx.data(p) }
    }
    Ok(())
}
