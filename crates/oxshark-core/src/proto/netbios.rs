//! NetBIOS name service and datagram service over UDP (RFC 1001/1002).
use super::appkit::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

const OPS: &[(u64, &str)] = &[(0, "Name query"), (5, "Registration"), (6, "Release"), (7, "Wait for acknowledgment"), (8, "Refresh"), (9, "Refresh (alternate opcode)"), (15, "Multi-homed registration")];
const RC: &[(u64, &str)] = &[(0, "No error"), (1, "Request was invalidly formatted"), (2, "Server failure"), (3, "Requested name does not exist"), (4, "Request is not implemented"), (5, "Request was refused"), (6, "Name is owned by another node"), (7, "Name is in conflict")];
const NODE: &[(u64, &str)] = &[(0, "B-node"), (1, "P-node"), (2, "M-node"), (3, "H-node")];
const DG: &[(u64, &str)] = &[(16, "Direct_unique datagram"), (17, "Direct_group datagram"), (18, "Broadcast datagram"), (19, "Datagram error"), (20, "Datagram query request"), (21, "Datagram positive query response"), (22, "Datagram negative query response")];
fields! {
    NBNS = proto("nbns", "NetBIOS Name Service", "NBNS");
    ID = hex("nbns.id", "Transaction ID", 4);
    FLAGS = hex("nbns.flags", "Flags", 4);
    F_R = boolean("nbns.flags.response", "Response").flag("Message is a response", "Message is a query");
    F_OP = uint("nbns.flags.opcode", "Opcode").vals(OPS);
    F_AA = boolean("nbns.flags.authoritative", "Authoritative").flag("Server is an authority for domain", "Server is not an authority for domain");
    F_TC = boolean("nbns.flags.truncated", "Truncated").flag("Message is truncated", "Message is not truncated");
    F_RD = boolean("nbns.flags.recdesired", "Recursion desired").flag("Do query recursively", "Don't do query recursively");
    F_RA = boolean("nbns.flags.recavail", "Recursion available").flag("Server can do recursive queries", "Server can't do recursive queries");
    F_B = boolean("nbns.flags.broadcast", "Broadcast").flag("Broadcast packet", "Not a broadcast packet");
    F_RC = uint("nbns.flags.rcode", "Reply code").vals(RC);
    C_Q = uint("nbns.count.queries", "Questions");
    C_AN = uint("nbns.count.answers", "Answer RRs");
    C_NS = uint("nbns.count.auth_rr", "Authority RRs");
    C_AR = uint("nbns.count.add_rr", "Additional RRs");
    NAME = string("nbns.name", "Name");
    TYPE = uint("nbns.type", "Type").vals(&[(32, "NB"), (33, "NBSTAT")]);
    CLASS = uint("nbns.class", "Class").vals(&[(1, "IN")]);
    TTL = uint("nbns.ttl", "Time to live");
    DLEN = uint("nbns.data_length", "Data length");
    NBF = hex("nbns.nb_flags", "Name flags", 4);
    NBF_G = boolean("nbns.nb_flags.group", "Name type").flag("Group name", "Unique name");
    NBF_O = uint("nbns.nb_flags.ont", "ONT").vals(NODE);
    ADDR = ipv4("nbns.addr", "Addr");
    NNAMES = uint("nbns.number_of_names", "Number of names");
    SNAME = string("nbns.netbios_name", "Name");
    NF = hex("nbns.name_flags", "Name flags", 4);
    NF_G = boolean("nbns.name_flags.group", "Name type").flag("Group name", "Unique name");
    NF_O = uint("nbns.name_flags.ont", "ONT").vals(NODE);
    NF_D = boolean("nbns.name_flags.drg", "Name is being deregistered").flag("Yes", "No");
    NF_C = boolean("nbns.name_flags.cnf", "Name is in conflict").flag("Yes", "No");
    NF_A = boolean("nbns.name_flags.act", "Name is active").flag("Yes", "No");
    NF_P = boolean("nbns.name_flags.prm", "Permanent node name").flag("Yes", "No");
    UNIT = mac("nbns.unit_id", "Unit ID");
    JUMP = hex("nbns.jumpers", "Jumpers", 2);
    TESTR = hex("nbns.test_result", "Test result", 2);
    VER = hex("nbns.version_number", "Version number", 4);
    PERIOD = hex("nbns.period_of_statistics", "Period of statistics", 4);
    S1 = uint("nbns.num_crcs", "Number of CRCs");
    S2 = uint("nbns.num_alignment_errors", "Number of alignment errors");
    S3 = uint("nbns.num_collisions", "Number of collisions");
    S4 = uint("nbns.num_send_aborts", "Number of send aborts");
    S5 = uint("nbns.num_good_sends", "Number of good sends");
    S6 = uint("nbns.num_good_receives", "Number of good receives");
    S7 = uint("nbns.numretransmits", "Number of retransmits");
    S8 = uint("nbns.num_no_resource_conditions", "Number of no resource conditions");
    S9 = uint("nbns.numcommand_blocks", "Number of command blocks");
    S10 = uint("nbns.numpending_sessions", "Number of pending sessions");
    S11 = uint("nbns.max_num_pending_sessions", "Max number of pending sessions");
    S12 = uint("nbns.max_total_sessions_possible", "Max total sessions possible");
    S13 = uint("nbns.session_data_packet_size", "Session data packet size");
    RDATA = bytes("nbns.data", "Data");
    NBDGM = proto("nbdgm", "NetBIOS Datagram Service", "NBDS");
    D_TYPE = uint("nbdgm.type", "Message Type").vals(DG);
    D_FL = hex("nbdgm.flags", "Flags", 2);
    D_MORE = boolean("nbdgm.next", "More fragments follow").flag("Yes", "No");
    D_FIRST = boolean("nbdgm.first", "This is first fragment").flag("Yes", "No");
    D_NODE = uint("nbdgm.node_type", "Node Type").vals(&[(0, "B node"), (1, "P node"), (2, "M node"), (3, "NBDD")]);
    D_ID = hex("nbdgm.dgram_id", "Datagram ID", 4);
    D_IP = ipv4("nbdgm.src.ip", "Source IP");
    D_PORT = uint("nbdgm.src.port", "Source Port");
    D_LEN = uint("nbdgm.dgram_len", "Datagram length").units("bytes");
    D_OFF = uint("nbdgm.pkt_offset", "Packet offset").units("bytes");
    D_ERR = hex("nbdgm.error_code", "Error code", 2).vals(&[(0x82, "Destination name not present"), (0x83, "Invalid source name format"), (0x84, "Invalid destination name format")]);
    D_SRC = string("nbdgm.source_name", "Source name");
    D_DST = string("nbdgm.destination_name", "Destination name");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&NBNS, nbns).on(&[On(Udp, 137)]),
    Dissector::new(&NBDGM, nbdgm).on(&[On(Udp, 138)]),
] };

/// Meaning of the 16th byte of a NetBIOS name (Microsoft suffix assignments).
pub fn suffix(c: u8) -> &'static str {
    match c { 0 => "Workstation/Redirector", 1 => "Browser", 2 => "Workstation/Redirector", 3 => "Messenger service/Main name", 5 => "Forwarded name", 6 => "RAS Server service", 0x1b => "Domain Master Browser", 0x1c => "Domain Controllers",
        0x1d => "Local Master Browser", 0x1e => "Browser Election Service", 0x1f => "Net DDE Service", 0x20 => "Server service", 0x21 => "RAS client service", 0x22 => "Exchange Interchange (MSMail Connector)", 0x23 => "Exchange Store", 0x24 => "Exchange Directory",
        0x2b => "Lotus Notes Server service", 0x30 => "Modem sharing server service", 0x31 => "Modem sharing client service", 0x43 => "SMS Clients Remote Control", 0x44 => "SMS Administrators Remote Control Tool", 0x45 => "SMS Clients Remote Chat",
        0x46 => "SMS Clients Remote Transfer", 0x4c => "DEC Pathworks TCP/IP Service on Windows NT", 0x52 => "DEC Pathworks TCP/IP Service on Windows NT", 0x87 => "Exchange MTA", 0x6a => "Exchange IMC", 0xbe => "Network Monitor Agent", 0xbf => "Network Monitor Application", _ => "Unknown" }
}
/// 16 raw bytes as "NAME<20>".
fn raw_name(n: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let (t, sfx) = n.split_at(n.len() - 1);
    let e = t.iter().rposition(|c| *c != b' ').map_or(0, |i| i + 1);
    for c in &t[..e] { if (0x20..0x7f).contains(c) { s.push(*c as char); } else { let _ = write!(s, "<{c:02x}>"); } }
    let _ = write!(s, "<{:02x}>", sfx[0]);
    s
}
/// First- and second-level encoded name at `o`; compression pointers are relative to `b`. Returns text, length here, suffix byte.
pub fn nb_name(b: &[u8], o: usize) -> R<(String, usize, Option<u8>)> {
    let c = *b.get(o).ok_or(Short)? as usize;
    if c & 0xc0 == 0xc0 {
        let p = (c & 0x3f) << 8 | *b.get(o + 1).ok_or(Short)? as usize;
        if b.get(p).is_none_or(|c| c & 0xc0 != 0) { return Err(Short); }
        return nb_name(b, p).map(|(s, _, x)| (s, 2, x));
    }
    if c & 0xc0 != 0 { return Err(Short); }
    let lab = b.get(o + 1..o + 1 + c).ok_or(Short)?;
    let mut end = o + 1 + c;
    let mut scope = String::new();
    let mut here = 0;
    for _ in 0..64 {
        let l = *b.get(end).ok_or(Short)? as usize;
        if l == 0 { here = end + 1 - o; break; }
        if l & 0xc0 != 0 { here = end + 2 - o; break; }
        scope.push('.'); scope.push_str(&String::from_utf8_lossy(b.get(end + 1..end + 1 + l).ok_or(Short)?));
        end += 1 + l;
    }
    if here == 0 { return Err(Short); }
    let bad = |w: &str| Ok((format!("Illegal NetBIOS name ({w})"), here, None));
    let mut raw = vec![];
    for p in lab.chunks(2) {
        if p.len() < 2 { return bad("odd number of bytes"); }
        if !p[0].is_ascii_uppercase() { return bad("1st character not between A and Z in first-level encoding"); }
        if !p[1].is_ascii_uppercase() { return bad("2nd character not between A and Z in first-level encoding"); }
        raw.push((p[0] - b'A') << 4 | (p[1] - b'A') & 15);
    }
    if raw.len() != 16 { return bad(&format!("{} bytes long", raw.len())); }
    Ok((raw_name(&raw) + &scope, here, Some(raw[15])))
}
fn add_nb<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<(String, usize)> {
    let (s, l, x) = nb_name(b.d, o)?;
    let k = cx.add_str(f, b, o, l, &s);
    if let Some(x) = x { append!(cx, k, " ({})", suffix(x)); }
    Ok((s, l))
}
fn ty(t: u64) -> &'static str { TYPE.lookup(t).unwrap_or("Unknown") }

fn nbns<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&NBNS, b, b.len());
    cx.info.clear();
    cx.be(&ID, b, 0, 2)?;
    let f = cx.be(&FLAGS, b, 2, 2)?;
    let (resp, op, rc) = (f & 0x8000 != 0, f >> 11 & 15, f & 15);
    match F_OP.lookup(op) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown operation ({op})") }
    if resp { info_add!(cx, " response"); if rc != 0 { info_add!(cx, ", {}", F_RC.lookup(rc).unwrap_or("Unknown error")); } }
    cx.open();
    cx.flags(b, 2, 2, &[(&F_R, 0x8000), (&F_OP, 0x7800)])?;
    if resp { cx.bits(&F_AA, b, 2, 2, 0x400)?; }
    cx.flags(b, 2, 2, &[(&F_TC, 0x200), (&F_RD, 0x100)])?;
    if resp { cx.bits(&F_RA, b, 2, 2, 0x80)?; }
    cx.bits(&F_B, b, 2, 2, 0x10)?;
    if resp { cx.bits(&F_RC, b, 2, 2, 15)?; }
    cx.close();
    let q = cx.be(&C_Q, b, 4, 2)?;
    let secs = [(cx.be(&C_AN, b, 6, 2)?, "Answers"), (cx.be(&C_NS, b, 8, 2)?, "Authoritative nameservers"), (cx.be(&C_AR, b, 10, 2)?, "Additional records")];
    let mut o = 12;
    if q > 0 {
        text!(cx, b, o, 0, "Queries"); cx.open();
        for _ in 0..q {
            let (s, l, _) = nb_name(b.d, o)?;
            let (t, c) = (b.be16(o + l)? as u64, b.be16(o + l + 2)? as u64);
            text!(cx, b, o, l + 4, "{s}: type {}, class {}", ty(t), CLASS.lookup(c).unwrap_or("Unknown"));
            if !resp { info_add!(cx, " {} {s}", ty(t)); }
            cx.open(); add_nb(cx, &NAME, b, o)?; cx.be(&TYPE, b, o + l, 2)?; cx.be(&CLASS, b, o + l + 2, 2)?; cx.close();
            o += l + 4;
        }
        cx.close();
    }
    for (n, nm) in secs {
        if n == 0 { continue; }
        text!(cx, b, o, 0, "{nm}"); cx.open();
        for _ in 0..n { o += rr(cx, b, o, nm == "Additional records" && !resp)?; }
        cx.close();
    }
    Ok(())
}
fn rr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, quiet: bool) -> R<usize> {
    let (s, l, _) = nb_name(b.d, o)?;
    let h = o + l;
    let (t, c, n) = (b.be16(h)? as u64, b.be16(h + 2)? as u64, b.be16(h + 8)? as usize);
    let k = text!(cx, b, o, l + 10 + n, "{s}: type {}, class {}", ty(t), CLASS.lookup(c).unwrap_or("Unknown"));
    if !quiet && n != 2 { info_add!(cx, " {}", ty(t)); }
    cx.open();
    let (s, l, x) = nb_name(b.d, o)?; cx.add_str(&NAME, b, o, l, &x.map_or(s.clone(), |x| format!("{s} ({})", suffix(x)))); cx.be(&TYPE, b, h, 2)?; cx.be(&CLASS, b, h + 2, 2)?;
    let v = cx.be(&TTL, b, h + 4, 4)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Time to live: {}", span(v)); }
    cx.be(&DLEN, b, h + 8, 2)?;
    let (mut p, end) = (h + 10, h + 10 + n);
    match t {
        32 => {
            let mut first = true;
            while p < end {
                if n == 2 { cx.be(&FLAGS, b, p, 2)?; cx.open(); cx.flags(b, p, 2, &[(&F_R, 0x8000), (&F_OP, 0x7800), (&F_AA, 0x400), (&F_TC, 0x200), (&F_RD, 0x100), (&F_RA, 0x80), (&F_B, 0x10)])?; cx.close(); }
                if end - p < 6 { break; }
                cx.be(&NBF, b, p, 2)?; cx.open(); cx.bits(&NBF_G, b, p, 2, 0x8000)?; cx.bits(&NBF_O, b, p, 2, 0x6000)?; cx.close();
                let a = std::net::Ipv4Addr::from(cx.ip4(&ADDR, b, p + 2)?);
                if first && !quiet { append!(cx, k, ", addr {a}"); info_add!(cx, " {a}"); first = false; }
                p += 6;
            }
        }
        33 => {
            let cnt = cx.be(&NNAMES, b, p, 1)?; p += 1;
            for _ in 0..cnt {
                if p + 18 > end { break; }
                let raw = b.bytes(p, 16)?;
                let nm = raw_name(raw);
                let i = nm.len() - 4;
                let n = cx.add_str(&SNAME, b, p, 16, &nm[..i]);
                label!(cx, n, "Name: {nm} ({})", suffix(raw[15]));
                cx.be(&NF, b, p + 16, 2)?; cx.open();
                cx.flags(b, p + 16, 2, &[(&NF_G, 0x8000), (&NF_O, 0x6000), (&NF_D, 0x1000), (&NF_C, 0x800), (&NF_A, 0x400), (&NF_P, 0x200)])?;
                cx.close(); p += 18;
            }
            if p + 6 <= end { cx.mac(&UNIT, b, p)?; p += 6; }
            let list: [(&'static Field, usize); 17] = [(&JUMP, 1), (&TESTR, 1), (&VER, 2), (&PERIOD, 2), (&S1, 2), (&S2, 2), (&S3, 2), (&S4, 2), (&S5, 4), (&S6, 4), (&S7, 2), (&S8, 2), (&S9, 2), (&S10, 2), (&S11, 2), (&S12, 2), (&S13, 2)];
            for (f, w) in list { if p + w > end { break; } cx.be(f, b, p, w)?; p += w; }
        }
        _ => { cx.bytes(&RDATA, b, p, n)?; }
    }
    cx.close();
    Ok(l + 10 + n)
}

fn nbdgm<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&NBDGM, b, b.len());
    let t = cx.be(&D_TYPE, b, 0, 1)?;
    match D_TYPE.lookup(t) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown message type (0x{t:02x})") }
    cx.be(&D_FL, b, 1, 1)?; cx.open(); cx.flags(b, 1, 1, &[(&D_MORE, 1), (&D_FIRST, 2), (&D_NODE, 0xc)])?; cx.close();
    cx.be(&D_ID, b, 2, 2)?; cx.ip4(&D_IP, b, 4)?; cx.be(&D_PORT, b, 8, 2)?;
    match t {
        16..=18 => {
            cx.be(&D_LEN, b, 10, 2)?; cx.be(&D_OFF, b, 12, 2)?;
            let mut o = 14;
            // Names are only present in the first fragment.
            if b.be16(12)? == 0 { o += add_nb(cx, &D_SRC, b, o)?.1; o += add_nb(cx, &D_DST, b, o)?.1; }
            let r = b.at(o);
            if !r.is_empty() && !(r.d.starts_with(b"\xffSMB") && cx.call_named("smb", r)) { cx.data(r); }
        }
        19 => { cx.be(&D_ERR, b, 10, 1)?; }
        20..=22 => { add_nb(cx, &D_DST, b, 10)?; }
        _ => cx.data(b.at(10)),
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn names() {
        let mut d = vec![32]; for c in *b"HOST            " { d.push(b'A' + (c >> 4)); d.push(b'A' + (c & 15)); } d.push(0);
        assert_eq!(nb_name(&d, 0).unwrap(), ("HOST<20>".into(), 34, Some(0x20)));
        assert!(nb_name(b"\xc0\x00", 0).is_err() && nb_name(b"\x20A", 0).is_err() && nb_name(b"", 0).is_err());
    }
}
