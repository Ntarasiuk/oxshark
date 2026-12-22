//! RIP (RFC 1058, 2453, 4822) and RIPng (RFC 2080).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    RIP = proto("rip", "Routing Information Protocol", "RIP");
    CMD = uint("rip.command", "Command").vals(&[(1, "Request"), (2, "Response"), (3, "Traceon"), (4, "Traceoff"), (5, "Vendor specific (Sun)")]);
    VER = uint("rip.version", "Version").vals(&[(1, "RIPv1"), (2, "RIPv2")]);
    DOMAIN = uint("rip.routing_domain", "Routing Domain");
    FAM = uint("rip.family", "Address Family").vals(&[(0, "Unspecified"), (2, "IP")]);
    TAG = uint("rip.route_tag", "Route Tag");
    IPA = ipv4("rip.ip", "IP Address");
    MASK = ipv4("rip.netmask", "Netmask");
    NH = ipv4("rip.next_hop", "Next Hop");
    METRIC = uint("rip.metric", "Metric");
    AUTH = uint("rip.auth.type", "Authentication type").vals(&[(1, "IP Route"), (2, "Simple Password"), (3, "Keyed Message Digest")]);
    PASS = string("rip.auth.passwd", "Password");
    A_OFF = uint("rip.digest_offset", "Digest Offset");
    A_KEY = uint("rip.key_id", "Key ID");
    A_LEN = uint("rip.auth_data_len", "Auth Data Len");
    A_SEQ = uint("rip.seq_num", "Seq num");
    A_ZERO = string("rip.zero_padding", "Zero adding");
    A_DATA = bytes("rip.authentication_data", "Authentication Data");
    RIPNG = proto("ripng", "RIPng", "RIPng");
    N_CMD = uint("ripng.cmd", "Command").vals(&[(1, "Request"), (2, "Response")]);
    N_VER = uint("ripng.version", "Version");
    N_RES = bytes("ripng.reserved", "Reserved");
    N_RTE = none("ripng.rte", "Route Table Entry");
    N_PFX = ipv6("ripng.rte.ipv6_prefix", "IPv6 Prefix");
    N_TAG = hex("ripng.rte.route_tag", "Route Tag", 4);
    N_PL = uint("ripng.rte.prefix_length", "Prefix Length");
    N_MET = uint("ripng.rte.metric", "Metric");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RIP, rip).on(&[On(Udp, 520)]),
    Dissector::new(&RIPNG, ripng).on(&[On(Udp, 521)]),
] };

fn rip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RIP, b, b.len());
    let c = cx.be(&CMD, b, 0, 1)?; let v = cx.be(&VER, b, 1, 1)?;
    if let Some(s) = VER.lookup(v) { cx.protocol = s; }
    match CMD.lookup(c) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown command ({c})") }
    if v == 2 && b.be16(2)? != 0 { cx.be(&DOMAIN, b, 2, 2)?; }
    let (mut o, mut end) = (4, b.len());
    while o + 20 <= end {
        let f = b.be16(o)? as u64;
        match f {
            0xffff if v == 2 && o == 4 => {
                let t = b.be16(o + 2)? as u64;
                let nm = AUTH.lookup(t).map(String::from).unwrap_or_else(|| format!("Unknown ({t})"));
                text!(cx, b, o, 20, "Authentication: {nm}"); cx.open();
                cx.be(&AUTH, b, o + 2, 2)?;
                match t {
                    2 => { cx.str(&PASS, b, o + 4, 16)?; }
                    3 => {
                        let off = cx.be(&A_OFF, b, o + 4, 2)? as usize; cx.be(&A_KEY, b, o + 6, 1)?; let n = cx.be(&A_LEN, b, o + 7, 1)? as usize; cx.be(&A_SEQ, b, o + 8, 4)?; cx.str(&A_ZERO, b, o + 12, 8)?;
                        if off >= o + 20 && off < b.len() {
                            end = off;
                            text!(cx, b, off, b.len() - off, "Authentication Data Trailer"); cx.open();
                            let n = n.min(b.len().saturating_sub(off + 4)); if n > 0 { cx.bytes(&A_DATA, b, off + 4, n)?; }
                            cx.close();
                        }
                    }
                    _ => {}
                }
                cx.close();
            }
            0 | 2 => {
                let m = b.be32(o + 16)?; let a = std::net::Ipv4Addr::from(b.arr::<4>(o + 4)?);
                if f == 0 { text!(cx, b, o, 20, "Address not specified, Metric: {m}"); } else { text!(cx, b, o, 20, "IP Address: {a}, Metric: {m}"); }
                cx.open();
                cx.be(&FAM, b, o, 2)?;
                if v == 2 { cx.be(&TAG, b, o + 2, 2)?; } if f == 2 { cx.ip4(&IPA, b, o + 4)?; } if v == 2 { cx.ip4(&MASK, b, o + 8)?; cx.ip4(&NH, b, o + 12)?; }
                cx.be(&METRIC, b, o + 16, 4)?;
                cx.close();
            }
            _ => { let k = text!(cx, b, o, 20, "Unknown address family {f}"); let _ = k; cx.expert(Sev::Warn, "Protocol", "Unknown address family"); }
        }
        o += 20;
    }
    Ok(())
}

fn ripng<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RIPNG, b, b.len());
    let (c, v) = (b.u8(0)? as u64, b.u8(1)?);
    match N_CMD.lookup(c) { Some(s) => info!(cx, "Command {s}, Version {v}"), None => info!(cx, "Command Unknown ({c}), Version {v}") }
    cx.be(&N_CMD, b, 0, 1)?; cx.be(&N_VER, b, 1, 1)?; cx.bytes(&N_RES, b, 2, 2)?;
    let mut o = 4;
    while o + 20 <= b.len() {
        let k = cx.add(&N_RTE, b, o, 20, Value::None);
        label!(cx, k, "Route Table Entry: IPv6 Prefix: {}/{} Metric: {}", std::net::Ipv6Addr::from(b.arr::<16>(o)?), b.u8(o + 18)?, b.u8(o + 19)?);
        cx.open(); cx.ip6(&N_PFX, b, o)?; cx.be(&N_TAG, b, o + 16, 2)?; cx.be(&N_PL, b, o + 18, 1)?; cx.be(&N_MET, b, o + 19, 1)?; cx.close();
        o += 20;
    }
    Ok(())
}
