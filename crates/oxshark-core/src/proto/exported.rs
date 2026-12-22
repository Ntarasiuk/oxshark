//! Wireshark upper-PDU export link type (DLT 252).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    EXPORTED_PDU = proto("exported_pdu", "EXPORTED_PDU", "Exported PDU");
    EXPORTED_PDU_TAG = uint("exported_pdu.tag", "Tag").vals(&[(0, "End-of-options"), (10, "Linktype value"), (11, "Dissector name"), (12, "PDU content dissector name"), (13, "PDU content heuristic dissector name"), (14, "PDU content dissector table name"), (20, "IPv4 source address"), (21, "IPv4 destination address"), (22, "IPv6 source address"), (23, "IPv6 destination address"), (24, "Port type"), (25, "Source port"), (26, "Destination port"), (30, "Original frame number"), (31, "DVB-CI event"), (32, "PDU content dissector table value"), (33, "Column protocol text"), (34, "TCP dissector data")]);
    EXPORTED_PDU_TAG_LEN = uint("exported_pdu.tag_len", "Length");
    EXPORTED_PDU_PROT_NAME = string("exported_pdu.prot_name", "Protocol Name");
    EXPORTED_PDU_HEUR_PROT_NAME = string("exported_pdu.heur_prot_name", "Heuristic Protocol Name");
    EXPORTED_PDU_DIS_TABLE_NAME = string("exported_pdu.dis_table_name", "Dissector Table Name");
    EXPORTED_PDU_IPV4_SRC = ipv4("exported_pdu.ipv4_src", "IPv4 Src");
    EXPORTED_PDU_IPV4_DST = ipv4("exported_pdu.ipv4_dst", "IPv4 Dst");
    EXPORTED_PDU_IPV6_SRC = ipv6("exported_pdu.ipv6_src", "IPv6 Src");
    EXPORTED_PDU_IPV6_DST = ipv6("exported_pdu.ipv6_dst", "IPv6 Dst");
    EXPORTED_PDU_PORT_TYPE = uint("exported_pdu.port_type", "Port Type");
    EXPORTED_PDU_SRC_PORT = uint("exported_pdu.src_port", "Src Port");
    EXPORTED_PDU_DST_PORT = uint("exported_pdu.dst_port", "Dst Port");
    EXPORTED_PDU_ORIG_FNO = uint("exported_pdu.orig_fno", "Original Frame Number");
    EXPORTED_PDU_DIS_TABLE_VAL = uint("exported_pdu.dis_table_val", "Value to use when calling dissector table");
    EXPORTED_PDU_EXPORTED_PDU = bytes("exported_pdu.exported_pdu", "Exported PDU data");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&EXPORTED_PDU, exported).on(&[On(Dlt, 252)])] };
fn exported<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&EXPORTED_PDU, b, b.len()); let (mut o, mut p, mut tab, mut val, mut pt) = (0, "", "", 0u32, 0);
    loop {
        let (t, l) = (b.be16(o)?, b.be16(o + 2)? as usize); let v = o + 4; b.bytes(v, l)?;
        cx.be(&EXPORTED_PDU_TAG, b, o, 2)?; cx.open(); cx.be(&EXPORTED_PDU_TAG_LEN, b, o + 2, 2)?;
        match t {
            12 => p = cx.str(&EXPORTED_PDU_PROT_NAME, b, v, l)?.trim_end_matches('\0'), 13 => { cx.str(&EXPORTED_PDU_HEUR_PROT_NAME, b, v, l)?; } 14 => tab = cx.str(&EXPORTED_PDU_DIS_TABLE_NAME, b, v, l)?.trim_end_matches('\0'),
            20 => cx.src = Addr::V4(cx.ip4(&EXPORTED_PDU_IPV4_SRC, b, v)?), 21 => cx.dst = Addr::V4(cx.ip4(&EXPORTED_PDU_IPV4_DST, b, v)?), 22 => cx.src = Addr::V6(cx.ip6(&EXPORTED_PDU_IPV6_SRC, b, v)?), 23 => cx.dst = Addr::V6(cx.ip6(&EXPORTED_PDU_IPV6_DST, b, v)?),
            24 => pt = cx.be(&EXPORTED_PDU_PORT_TYPE, b, v, l.min(4))?, 25 => cx.sport = Some(cx.be(&EXPORTED_PDU_SRC_PORT, b, v, l.min(4))? as u16), 26 => cx.dport = Some(cx.be(&EXPORTED_PDU_DST_PORT, b, v, l.min(4))? as u16), 30 => { cx.be(&EXPORTED_PDU_ORIG_FNO, b, v, l.min(4))?; } 32 => val = cx.be(&EXPORTED_PDU_DIS_TABLE_VAL, b, v, l.min(4))? as u32,
            _ => {}
        }
        cx.close(); o = v + l; if t == 0 { break; }
    }
    let _ = pt; let r = b.at(o); if !r.is_empty() { cx.bytes(&EXPORTED_PDU_EXPORTED_PDU, r, 0, r.len())?; }
    let t = match tab { "tcp.port" => Some(Tcp), "udp.port" => Some(Udp), "ip.proto" => Some(Ip), "ethertype" => Some(Eth), _ => None };
    if let Some(t) = t { if cx.dispatch(t, val, r) { return Ok(()); } }
    if p.is_empty() || !(cx.call_named(p, r) || p.split_once(['.', '_']).is_some_and(|(q, _)| cx.call_named(q, r))) { cx.data(r); }
    Ok(())
}
