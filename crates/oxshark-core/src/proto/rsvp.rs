//! RSVP and RSVP-TE (RFC 2205, 2961, 3209, 3473).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    RSVP_VERSION = uint("rsvp.version", "RSVP Version");
    RSVP_FLAGS = hex("rsvp.flags", "Flags", 2);
    RSVP_ERROR_FLAGS_PATH_STATE_REMOVED = boolean("rsvp.error_flags.path_state_removed", "Path State Removed").flag("Set", "Not set");
    RSVP_ERROR_FLAGS_NOT_GUILTY = boolean("rsvp.error_flags.not_guilty", "NotGuilty").flag("Set", "Not set");
    RSVP_ERROR_FLAGS_IN_PLACE = boolean("rsvp.error_flags.in_place", "InPlace").flag("Set", "Not set");
    RSVP_MSG = uint("rsvp.msg", "Message Type").vals(&MSG);
    RSVP_SENDING_TTL = uint("rsvp.sending_ttl", "Sending TTL");
    RSVP_MESSAGE_LENGTH = uint("rsvp.message_length", "Message length");
    RSVP_LENGTH = uint("rsvp.length", "Length");
    RSVP_OBJECT = uint("rsvp.object", "Object class").vals(&[(0, "NULL object"), (1, "SESSION object"), (3, "HOP object"), (4, "INTEGRITY object"), (5, "TIME VALUES object"), (6, "ERROR object"), (7, "SCOPE object"), (8, "STYLE object"), (9, "FLOWSPEC object"), (10, "FILTER SPEC object"), (11, "SENDER TEMPLATE object"), (12, "SENDER TSPEC object"), (13, "ADSPEC object"), (14, "POLICY object"), (15, "CONFIRM object"), (16, "LABEL object"), (19, "LABEL REQUEST object"), (20, "EXPLICIT ROUTE object"), (21, "RECORD ROUTE object"), (22, "HELLO object"), (23, "MESSAGE-ID object"), (24, "MESSAGE-ID ACK/NACK object"), (25, "MESSAGE-ID LIST object"), (34, "RECOVERY-LABEL object"), (35, "UPSTREAM-LABEL object"), (36, "LABEL-SET object"), (37, "PROTECTION object"), (63, "DETOUR object"), (129, "SUGGESTED-LABEL object"), (131, "RESTART-CAPABILITY object"), (196, "NOTIFY-REQUEST object"), (196, "ADMIN-STATUS object"), (197, "LSP ATTRIBUTES object"), (198, "ASSOCIATION object"), (205, "FAST-REROUTE object"), (207, "SESSION ATTRIBUTE object")]);
    RSVP_CTYPE_SESSION = uint("rsvp.ctype.session", "C-type").vals(&[(1, "IPv4"), (7, "IPv4-LSP"), (8, "IPv6-LSP"), (9, "IPv4-Aggregate"), (11, "IPv4-UNI"), (13, "IPv4-P2MP LSP TUNNEL"), (14, "IPv6-P2MP LSP TUNNEL"), (15, "IPv4-E-NNI")]);
    RSVP_SESSION_IP = ipv4("rsvp.session.ip", "Destination address");
    RSVP_SESSION_PROTO = uint("rsvp.session.proto", "Protocol");
    RSVP_SESSION_FLAGS = hex("rsvp.session.flags", "Flags", 2);
    RSVP_SESSION_PORT = uint("rsvp.session.port", "Port number");
    RSVP_SESSION_SHORT_CALL_ID = uint("rsvp.session.short_call_id", "Short Call ID");
    RSVP_SESSION_TUNNEL_ID = uint("rsvp.session.tunnel_id", "Tunnel ID");
    RSVP_EXTENDED_TUNNEL_ID = uint("rsvp.extended_tunnel_id", "Extended Tunnel ID");
    RSVP_SESSION_P2MP_ID = uint("rsvp.session.p2mp_id", "P2MP ID");
    RSVP_CTYPE_HOP = uint("rsvp.ctype.hop", "C-Type").vals(&[(1, "IPv4"), (2, "IPv6"), (3, "IPv4  IF-ID"), (4, "IPv6  IF-ID")]);
    RSVP_HOP_NEIGHBOR_ADDRESS_IPV4 = ipv4("rsvp.hop.neighbor_address_ipv4", "Neighbor address");
    RSVP_HOP_LOGICAL_INTERFACE = uint("rsvp.hop.logical_interface", "Logical interface");
    RSVP_NEIGHBOR_ADDRESS_IPV6 = ipv6("rsvp.neighbor_address_ipv6", "Neighbor address");
    RSVP_CTYPE_TIME_VALUES = uint("rsvp.ctype.time_values", "C-Type").vals(&[(1, "Time Values")]);
    RSVP_CTYPE_ERROR = uint("rsvp.ctype.error", "C-Type").vals(&[(1, "IPv4"), (3, "IPv4 IF-ID")]);
    RSVP_ERROR_ERROR_NODE_IPV4 = ipv4("rsvp.error.error_node_ipv4", "Error node");
    RSVP_ERROR_FLAGS = hex("rsvp.error_flags", "Flags", 2);
    RSVP_ERROR_ERROR_CODE = uint("rsvp.error.error_code", "Error code").vals(&[(0, "Confirmation"), (1, "Admission Control Failure"), (2, "Policy Control Failure"), (3, "No Path information for this Resv message"), (4, "No sender information for this Resv message"), (5, "Conflicting reservation style"), (6, "Unknown reservation style"), (7, "Conflicting destination ports"), (8, "Conflicting source ports"), (12, "Service preempted"), (13, "Unknown object class"), (14, "Unknown object C-type"), (21, "Traffic Control Error"), (22, "Traffic Control System Error"), (23, "RSVP System Error"), (24, "Routing Problem"), (25, "RSVP Notify Error")]);
    RSVP_ERROR_VALUE = uint("rsvp.error_value", "Error value");
    RSVP_CTYPE_STYLE = uint("rsvp.ctype.style", "C-Type").vals(&[(1, "Style")]);
    RSVP_STYLE_FLAGS = hex("rsvp.style.flags", "Flags", 2);
    RSVP_STYLE_STYLE = hex("rsvp.style.style", "Style", 6).vals(&[(10, "Fixed Filter"), (17, "Wildcard Filter"), (18, "Shared-Explicit")]);
    RSVP_CTYPE_TEMPLATE = uint("rsvp.ctype.template", "C-Type").vals(&[(1, "IPv4"), (7, "IPv4 LSP"), (8, "IPv6 LSP")]);
    RSVP_SENDER_IP = ipv4("rsvp.sender.ip", "Sender IPv4 address");
    RSVP_SENDER_PORT = uint("rsvp.sender.port", "Sender port number");
    RSVP_SENDER_SHORT_CALL_ID = uint("rsvp.sender.short_call_id", "Short Call ID");
    RSVP_SENDER_LSP_ID = uint("rsvp.sender.lsp_id", "LSP ID");
    RSVP = proto("rsvp", "Resource ReserVation Protocol (RSVP)", "RSVP");
    RSVP_PATH = boolean("rsvp.path", "Path Message");
    RSVP_RESV = boolean("rsvp.resv", "Resv Message");
    RSVP_PERR = boolean("rsvp.perr", "Path Error Message");
    RSVP_RERR = boolean("rsvp.rerr", "Resv Error Message");
    RSVP_PTEAR = boolean("rsvp.ptear", "Path Tear Message");
    RSVP_RTEAR = boolean("rsvp.rtear", "Resv Tear Message");
    RSVP_RESVCONF = boolean("rsvp.resvconf", "Resv Confirm Message");
    RSVP_RTEARCONF = boolean("rsvp.rtearconf", "Resv Tear Confirm Message");
    RSVP_BUNDLE = boolean("rsvp.bundle", "Bundle Message");
    RSVP_ACK = boolean("rsvp.ack", "Ack Message");
    RSVP_SREFRESH = boolean("rsvp.srefresh", "Srefresh Message");
    RSVP_HELLO = boolean("rsvp.hello", "HELLO Message");
    RSVP_NOTIFY = boolean("rsvp.notify", "Notify Message");
    RSVP_MESSAGE_CHECKSUM = hex("rsvp.message_checksum", "Message Checksum", 4);
    RSVP_SESSION = none("rsvp.session", "SESSION");
    RSVP_HOP = none("rsvp.hop", "HOP");
    RSVP_INTEGRITY = none("rsvp.integrity", "INTEGRITY");
    RSVP_TIME = none("rsvp.time", "TIME VALUES");
    RSVP_ERROR = none("rsvp.error", "ERROR");
    RSVP_SCOPE = none("rsvp.scope", "SCOPE");
    RSVP_STYLE = none("rsvp.style", "STYLE");
    RSVP_FLOWSPEC = none("rsvp.flowspec", "FLOWSPEC");
    RSVP_FILTER = none("rsvp.filter", "FILTERSPEC");
    RSVP_SENDER = none("rsvp.sender", "SENDER TEMPLATE");
    RSVP_TSPEC = none("rsvp.tspec", "SENDER TSPEC");
    RSVP_ADSPEC = none("rsvp.adspec", "ADSPEC");
    RSVP_POLICY = none("rsvp.policy", "POLICY");
    RSVP_CONFIRM = none("rsvp.confirm", "CONFIRM");
    RSVP_LABEL = none("rsvp.label", "LABEL");
    RSVP_LABEL_REQUEST = none("rsvp.label_request", "LABEL REQUEST");
    RSVP_EXPLICIT_ROUTE = none("rsvp.explicit_route", "EXPLICIT ROUTE");
    RSVP_RECORD_ROUTE = none("rsvp.record_route", "RECORD ROUTE");
    RSVP_HELLO_OBJ = none("rsvp.hello_obj", "HELLO Request/Ack");
    RSVP_SESSION_ATTRIBUTE = none("rsvp.session_attribute", "SESSION ATTRIBUTE");
    RSVP_OBJ_UNKNOWN = none("rsvp.obj_unknown", "Unknown object");
    RSVP_CTYPE = uint("rsvp.ctype", "C-type");
    RSVP_SESSION_EXT_TUNNEL_ID = uint("rsvp.session.ext_tunnel_id", "Extended tunnel ID");
    RSVP_REFRESH_INTERVAL = uint("rsvp.refresh_interval", "Refresh interval");
}
static MSG: [(u64, &str); 14] = [(1, "PATH Message. "), (2, "RESV Message. "), (3, "PATH ERROR Message. "), (4, "RESV ERROR Message. "), (5, "PATH TEAR Message. "), (6, "RESV TEAR Message. "), (7, "CONFIRM Message. "), (10, "RESV TEAR CONFIRM Message. "), (12, "BUNDLE Message. "), (13, "ACK Message. "), (15, "SREFRESH Message. "), (20, "HELLO Message. "), (21, "NOTIFY Message. "), (25, "INTEGRITY CHALLENGE Message. ")];

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&RSVP, rsvp).on(&[On(Ip, 46), On(Ip, 134), On(Udp, 1698), On(Udp, 1699), On(Udp, 3455)])] };

fn rsvp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let t = b.u8(1)?; let l = b.be16(6)? as usize; let n = cx.layer(&RSVP, b, l);
    match MSG.iter().find(|x| x.0 == t as u64) { Some(x) => info!(cx, "{}", x.1), None => info!(cx, "Unknown ({t}). ") }
    text!(cx, b, 0, 8, "RSVP Header. {}", RSVP_MSG.lookup(t as u64).unwrap_or("Unknown Message. ")); cx.open(); cx.flags(b, 0, 1, &[(&RSVP_VERSION, 0xf0), (&RSVP_FLAGS, 0xf)])?; seq(cx, b, 1, &[(&RSVP_MSG, 1)])?;
    let f: Option<&'static Field> = match t { 1 => Some(&RSVP_PATH), 2 => Some(&RSVP_RESV), 3 => Some(&RSVP_PERR), 4 => Some(&RSVP_RERR), 5 => Some(&RSVP_PTEAR), 6 => Some(&RSVP_RTEAR), 7 => Some(&RSVP_RESVCONF), 10 => Some(&RSVP_RTEARCONF), 12 => Some(&RSVP_BUNDLE), 13 => Some(&RSVP_ACK), 15 => Some(&RSVP_SREFRESH), 20 => Some(&RSVP_HELLO), 21 => Some(&RSVP_NOTIFY), _ => None };
    if let Some(f) = f { cx.gen(f, Value::U(1)); }
    cx.be(&RSVP_MESSAGE_CHECKSUM, b, 2, 2)?; let k = last(cx); if let Ok(d) = b.bytes(0, l) { let ok = super::ip::checksum(&[d]) == 0; append!(cx, k, "{}", if b.be16(2)? == 0 { " [missing]" } else if ok { " [correct]" } else { " [incorrect]" }); }
    seq(cx, b, 4, &[(&RSVP_SENDING_TTL, 1)])?; seq(cx, b, 6, &[(&RSVP_MESSAGE_LENGTH, 2)])?; cx.close();
    if t == 12 { info!(cx, "Component Messages Dissected"); let mut o = 8; while o + 8 <= l { let m = b.be16(o + 6)? as usize; if m < 8 { return Err(Short); } let s = std::mem::take(&mut cx.info); objs(cx, b.sub(o, m), m, b.u8(o + 1)?, n)?; cx.info = s; o += m; } return Ok(()); }
    objs(cx, b, l, t, n)
}
fn objs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, end: usize, _t: u8, _n: N) -> R {
    let mut o = 8;
    while o + 4 <= end {
        let (l, c, k) = (b.be16(o)? as usize, b.u8(o + 2)?, b.u8(o + 3)?); if l < 4 { return Err(Short); } let e = b.sub(o, l); b.bytes(o, l.min(end - o))?;
        let f: &'static Field = match c { 1 => &RSVP_SESSION, 3 => &RSVP_HOP, 4 => &RSVP_INTEGRITY, 5 => &RSVP_TIME, 6 => &RSVP_ERROR, 7 => &RSVP_SCOPE, 8 => &RSVP_STYLE, 9 => &RSVP_FLOWSPEC, 10 => &RSVP_FILTER, 11 => &RSVP_SENDER, 12 => &RSVP_TSPEC, 13 => &RSVP_ADSPEC, 14 => &RSVP_POLICY, 15 => &RSVP_CONFIRM, 16 => &RSVP_LABEL, 19 => &RSVP_LABEL_REQUEST, 20 => &RSVP_EXPLICIT_ROUTE, 21 => &RSVP_RECORD_ROUTE, 22 => &RSVP_HELLO_OBJ, 207 => &RSVP_SESSION_ATTRIBUTE, _ => &RSVP_OBJ_UNKNOWN };
        let i = if std::ptr::eq(f, &RSVP_OBJ_UNKNOWN) { text!(cx, b, o, l, "{}", RSVP_OBJECT.lookup(c as u64).unwrap_or("Unknown object")) } else { cx.add(f, b, o, l, Value::None) }; cx.open(); seq(cx, e, 0, &[(&RSVP_LENGTH, 2), (&RSVP_OBJECT, 1)])?; cx.add(&RSVP_CTYPE, e, 3, 1, Value::U(k as u64));
        let d = cx.depth; if obj(cx, e, l, c, k, i).is_err() && o + l > end { return Err(Short); } cx.depth = d; cx.close(); o += l;
    }
    Ok(())
}
fn obj<'a>(cx: &mut Cx<'a>, b: Buf<'a>, l: usize, c: u8, k: u8, i: N) -> R {
    match c {
        1 => {
            seq(cx, b, 3, &[(&RSVP_CTYPE_SESSION, 1)])?; let s = match k {
                1 => { seq(cx, b, 4, &[(&RSVP_SESSION_IP, 4), (&RSVP_SESSION_PROTO, 1), (&RSVP_SESSION_FLAGS, 1), (&RSVP_SESSION_PORT, 2)])?; format!("IPv4, Destination {}, Protocol {}, Port {}. ", v4(b.arr(4)?), b.u8(8)?, b.be16(10)?) }
                7 => { seq(cx, b, 4, &[(&RSVP_SESSION_IP, 4), (&RSVP_SESSION_SHORT_CALL_ID, 2), (&RSVP_SESSION_TUNNEL_ID, 2), (&RSVP_EXTENDED_TUNNEL_ID, 4)])?; cx.add(&RSVP_SESSION_EXT_TUNNEL_ID, b, 12, 4, Value::U(b.be32(12)? as u64)); format!("IPv4-LSP, Destination {}, Short Call ID {}, Tunnel ID {}, Ext ID {:x}. ", v4(b.arr(4)?), b.be16(8)?, b.be16(10)?, b.be32(12)?) }
                8 => { seq(cx, b, 20, &[(&RSVP_SESSION_SHORT_CALL_ID, 2), (&RSVP_SESSION_TUNNEL_ID, 2)])?; format!("IPv6-LSP, Destination {}, Short Call ID {}, Tunnel ID {}, Ext ID {:x}{:x}{:x}{:x}. ", v6(b.arr(4)?), b.be16(20)?, b.be16(22)?, b.be32(24)?, b.be32(28)?, b.be32(32)?, b.be32(36)?) }
                9 => { seq(cx, b, 4, &[(&RSVP_SESSION_IP, 4)])?; format!("IPv4-Aggregate, Destination {}, DSCP {}. ", v4(b.arr(4)?), b.u8(11)?) }
                11 | 15 => { seq(cx, b, 4, &[(&RSVP_SESSION_IP, 4)])?; seq(cx, b, 10, &[(&RSVP_SESSION_TUNNEL_ID, 2)])?; format!("IPv4-{}, Destination {}, Tunnel ID {}, Ext Address {}. ", if k == 11 { "UNI" } else { "E-NNI" }, v4(b.arr(4)?), b.be16(10)?, v4(b.arr(12)?)) }
                13 => { seq(cx, b, 4, &[(&RSVP_SESSION_P2MP_ID, 4)])?; seq(cx, b, 10, &[(&RSVP_SESSION_TUNNEL_ID, 2)])?; format!("IPv4-P2MP LSP TUNNEL, P2MP ID {}, Tunnel ID {}, Ext Tunnel {}. ", b.be32(4)?, b.be16(10)?, v4(b.arr(12)?)) }
                14 => { seq(cx, b, 4, &[(&RSVP_SESSION_P2MP_ID, 4)])?; seq(cx, b, 10, &[(&RSVP_SESSION_TUNNEL_ID, 2)])?; format!("IPv6-P2MP LSP TUNNEL, P2MP ID {}, Tunnel ID {}, Ext Tunnel {}. ", b.be32(4)?, b.be16(10)?, v6(b.arr(12)?)) }
                _ => format!("Type {k}. ") };
            info_add!(cx, "SESSION: {s}"); append!(cx, i, ": {s}");
        }
        3 => { seq(cx, b, 3, &[(&RSVP_CTYPE_HOP, 1)])?; match k { 1 | 3 => { seq(cx, b, 4, &[(&RSVP_HOP_NEIGHBOR_ADDRESS_IPV4, 4), (&RSVP_HOP_LOGICAL_INTERFACE, 4)])?; append!(cx, i, ": IPv4, {}", v4(b.arr(4)?)); } 2 | 4 => { seq(cx, b, 4, &[(&RSVP_NEIGHBOR_ADDRESS_IPV6, 16), (&RSVP_HOP_LOGICAL_INTERFACE, 4)])?; } _ => {} } }
        5 => { seq(cx, b, 3, &[(&RSVP_CTYPE_TIME_VALUES, 1)])?; if k == 1 { let v = cx.be(&RSVP_REFRESH_INTERVAL, b, 4, 4)?; append!(cx, i, ": {v} ms"); } }
        6 => { seq(cx, b, 3, &[(&RSVP_CTYPE_ERROR, 1)])?; if matches!(k, 1 | 3) { seq(cx, b, 4, &[(&RSVP_ERROR_ERROR_NODE_IPV4, 4), (&RSVP_ERROR_FLAGS, 1)])?; cx.open(); cx.flags(b, 8, 1, &[(&RSVP_ERROR_FLAGS_PATH_STATE_REMOVED, 0x4), (&RSVP_ERROR_FLAGS_NOT_GUILTY, 0x2), (&RSVP_ERROR_FLAGS_IN_PLACE, 0x1)])?; cx.close(); seq(cx, b, 9, &[(&RSVP_ERROR_ERROR_CODE, 1), (&RSVP_ERROR_VALUE, 2)])?; append!(cx, i, ": IPv4, Error code: {}, Value: {}, Error Node: {}", name(&RSVP_ERROR_ERROR_CODE, b.u8(9)? as u64), b.be16(10)?, v4(b.arr(4)?)); } }
        8 => { seq(cx, b, 3, &[(&RSVP_CTYPE_STYLE, 1)])?; if k == 1 { seq(cx, b, 4, &[(&RSVP_STYLE_FLAGS, 1), (&RSVP_STYLE_STYLE, 3)])?; append!(cx, i, ": {} ({})", name(&RSVP_STYLE_STYLE, b.be24(5)? as u64), b.be24(5)?); } }
        10 | 11 => {
            if k == 1 || k == 7 || k == 8 || c == 11 { seq(cx, b, 3, &[(&RSVP_CTYPE_TEMPLATE, 1)])?; }
            let s = match k {
                1 => { seq(cx, b, 4, &[(&RSVP_SENDER_IP, 4)])?; seq(cx, b, 10, &[(&RSVP_SENDER_PORT, 2)])?; format!("IPv4, Sender {}, Port {}. ", v4(b.arr(4)?), b.be16(10)?) }
                7 => { seq(cx, b, 4, &[(&RSVP_SENDER_IP, 4), (&RSVP_SENDER_SHORT_CALL_ID, 2), (&RSVP_SENDER_LSP_ID, 2)])?; format!("IPv4-LSP, Tunnel Source: {}, Short Call ID: {}, LSP ID: {}. ", v4(b.arr(4)?), b.be16(8)?, b.be16(10)?) }
                8 => { seq(cx, b, 20, &[(&RSVP_SENDER_SHORT_CALL_ID, 2), (&RSVP_SENDER_LSP_ID, 2)])?; format!("IPv6-LSP, Tunnel Source: {}, Short Call ID: {}, LSP ID: {}. ", v6(b.arr(4)?), b.be16(20)?, b.be16(22)?) }
                _ => format!("Type {k}. ") };
            let w = if c == 10 { "FILTERSPEC" } else { "SENDER TEMPLATE" }; info_add!(cx, "{w}: {s}"); append!(cx, i, ": {s}");
        }
        16 if l == 8 => { let v = b.be32(4)?; text!(cx, b, 4, 4, "Label: {v}"); append!(cx, i, ": {v}"); }
        20 | 21 if k == 1 => { let mut o = 4; while o + 2 <= l { let n = b.u8(o + 1)? as usize; if n < 2 { break; } if b.u8(o)? & 127 == 1 && n == 8 { let s = format!("IPv4 {}{}", v4(b.arr(o + 2)?), if c == 20 { if b.u8(o)? & 128 != 0 { " [L]" } else { "" } } else { "" }); append!(cx, i, "{}{s}", if o == 4 { ": " } else { ", " }); text!(cx, b, o, n, "{s}"); } o += n; } }
        _ => {}
    }
    Ok(())
}
