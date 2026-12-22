//! Gateway redundancy (HSRP RFC 2281, VRRP RFC 5798, GLBP) and BFD (RFC 5880).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    VRRP_VERSION = uint("vrrp.version", "VRRP protocol version");
    VRRP_TYPE = uint("vrrp.type", "VRRP packet type").vals(&[(1, "Advertisement")]);
    VRRP_RESERVED_MBZ = uint("vrrp.reserved_mbz", "Reserved");
    VRRP_SHORT_ADVER_INT = uint("vrrp.short_adver_int", "Adver Int");
    BFD_VERSION = uint("bfd.version", "Protocol Version");
    BFD_DIAG = hex("bfd.diag", "Diagnostic Code", 2).vals(&[(0, "No Diagnostic"), (1, "Control Detection Time Expired"), (2, "Echo Function Failed"), (3, "Neighbor Signaled Session Down"), (4, "Forwarding Plane Reset"), (5, "Path Down"), (6, "Concatenated Path Down"), (7, "Administratively Down"), (8, "Reverse Concatenated Path Down"), (9, "Mis-Connectivity Defect")]);
    BFD_STA = hex("bfd.sta", "Session State", 2).vals(&[(0, "AdminDown"), (1, "Down"), (2, "Init"), (3, "Up")]);
    BFD_FLAGS_P = boolean("bfd.flags.p", "Poll").flag("Set", "Not set");
    BFD_FLAGS_F = boolean("bfd.flags.f", "Final").flag("Set", "Not set");
    BFD_FLAGS_C = boolean("bfd.flags.c", "Control Plane Independent").flag("Set", "Not set");
    BFD_FLAGS_A = boolean("bfd.flags.a", "Authentication Present").flag("Set", "Not set");
    BFD_FLAGS_D = boolean("bfd.flags.d", "Demand").flag("Set", "Not set");
    BFD_FLAGS_M = boolean("bfd.flags.m", "Multipoint").flag("Set", "Not set");
    BFD_FLAGS_H = boolean("bfd.flags.h", "I hear you").flag("Set", "Not set");
    HSRP_VERSION = uint("hsrp.version", "Version");
    HSRP_ADV_TLVTYPE = uint("hsrp.adv.tlvtype", "Adv type").vals(&[(1, "HSRP interface state"), (2, "IP redundancy")]);
    HSRP_ADV_TLVLENGTH = uint("hsrp.adv.tlvlength", "Adv length");
    HSRP_ADV_STATE = uint("hsrp.adv.state", "Adv state").vals(&[(1, "Dormant"), (2, "Passive"), (3, "Active")]);
    HSRP_ADV_RESERVED1 = uint("hsrp.adv.reserved1", "Adv reserved1");
    HSRP_ADV_ACTIVEGRP = uint("hsrp.adv.activegrp", "Adv active groups");
    HSRP_ADV_PASSIVEGRP = uint("hsrp.adv.passivegrp", "Adv passive groups");
    HSRP_ADV_RESERVED2 = uint("hsrp.adv.reserved2", "Adv reserved2");
    HSRP_STATE = uint("hsrp.state", "State").vals(&[(0, "Initial"), (1, "Learn"), (2, "Listen"), (4, "Speak"), (8, "Standby"), (16, "Active")]);
    HSRP_HELLOTIME = uint("hsrp.hellotime", "Hellotime");
    HSRP_HOLDTIME = uint("hsrp.holdtime", "Holdtime");
    HSRP_PRIORITY = uint("hsrp.priority", "Priority");
    HSRP_GROUP = uint("hsrp.group", "Group");
    HSRP_RESERVED = uint("hsrp.reserved", "Reserved");
    HSRP2_VERSION = uint("hsrp2.version", "Version");
    HSRP2_OPCODE = uint("hsrp2.opcode", "Op Code").vals(&[(0, "Hello"), (1, "Coup"), (2, "Resign")]);
    HSRP2_STATE = uint("hsrp2.state", "State").vals(&[(1, "Init"), (2, "Learn"), (3, "Listen"), (4, "Speak"), (5, "Standby"), (6, "Active")]);
    HSRP2_IPVERSION = uint("hsrp2.ipversion", "IP Ver.").vals(&[(4, "IPv4"), (6, "IPv6")]);
    HSRP2_GROUP = uint("hsrp2.group", "Group");
    HSRP2_IDENTIFIER = mac("hsrp2.identifier", "Identifier");
    HSRP2_PRIORITY = uint("hsrp2.priority", "Priority");
    HSRP2_ACTIVE_GROUPS = uint("hsrp2.active_groups", "Active Groups");
    HSRP2_PASSIVE_GROUPS = uint("hsrp2.passive_groups", "Passive Groups");
    HSRP2_MD5_ALGORITHM = uint("hsrp2.md5_algorithm", "MD5 Algorithm").vals(&[(1, "MD5")]);
    HSRP2_MD5_PADDING = hex("hsrp2.md5_padding", "Padding", 2);
    HSRP2_MD5_FLAGS = uint("hsrp2.md5_flags", "MD5 Flags");
    HSRP_MD5_IP_ADDRESS = ipv4("hsrp.md5_ip_address", "Sender's IP Address");
    HSRP2_MD5_KEY_ID = uint("hsrp2.md5_key_id", "MD5 Key ID");
    HSRP2_MD5_AUTH_DATA = bytes("hsrp2.md5_auth_data", "MD5 Authentication Data");
    VRRP_VIRT_RTR_ID = uint("vrrp.virt_rtr_id", "Virtual Rtr ID");
    VRRP_PRIO = uint("vrrp.prio", "Priority").vals(&[(0, "Current Master has stopped participating in VRRP"), (100, "Default priority for a backup VRRP router"), (255, "This VRRP router owns the virtual router's IP address(es)")]);
    VRRP_ADDR_COUNT = uint("vrrp.addr_count", "Addr Count");
    VRRP_ADVER_INT = uint("vrrp.adver_int", "Adver Int");
    GLBP_VERSION = uint("glbp.version", "Version?");
    GLBP_UNKNOWN1 = uint("glbp.unknown1", "Unknown1");
    GLBP_GROUP = uint("glbp.group", "Group");
    GLBP_UNKNOWN2 = bytes("glbp.unknown2", "Unknown2");
    GLBP_OWNERID = mac("glbp.ownerid", "Owner ID");
    GLBP_TYPE = uint("glbp.type", "Type").vals(&[(1, "Hello"), (2, "Request/Response?"), (3, "Auth")]);
    GLBP_LENGTH = uint("glbp.length", "Length");
    GLBP_HELLO_UNKNOWN10 = bytes("glbp.hello.unknown10", "Unknown1-0");
    GLBP_HELLO_VGSTATE = uint("glbp.hello.vgstate", "VG state?").vals(&[(4, "Listen"), (8, "Speak"), (16, "Standby"), (32, "Active")]);
    GLBP_HELLO_UNKNOWN11 = bytes("glbp.hello.unknown11", "Unknown1-1");
    GLBP_HELLO_PRIORITY = uint("glbp.hello.priority", "Priority");
    GLBP_HELLO_UNKNOWN12 = bytes("glbp.hello.unknown12", "Unknown1-2");
    GLBP_HELLO_HELLOINT = uint("glbp.hello.helloint", "Helloint");
    GLBP_HELLO_HOLDINT = uint("glbp.hello.holdint", "Holdint");
    GLBP_HELLO_REDIRECT = uint("glbp.hello.redirect", "Redirect");
    GLBP_HELLO_TIMEOUT = uint("glbp.hello.timeout", "Timeout");
    GLBP_HELLO_UNKNOWN13 = bytes("glbp.hello.unknown13", "Unknown1-3");
    GLBP_HELLO_ADDRTYPE = uint("glbp.hello.addrtype", "Address type").vals(&[(1, "IPv4"), (2, "IPv6")]);
    GLBP_HELLO_ADDRLEN = uint("glbp.hello.addrlen", "Address length");
    GLBP_REQRESP_FORWARDER = uint("glbp.reqresp.forwarder", "Forwarder?");
    GLBP_REQRESP_VFSTATE = uint("glbp.reqresp.vfstate", "VF state?").vals(&[(4, "Listen"), (8, "Speak"), (16, "Standby"), (32, "Active")]);
    GLBP_REQRESP_UNKNOWN21 = bytes("glbp.reqresp.unknown21", "Unknown2-1");
    GLBP_REQRESP_PRIORITY = uint("glbp.reqresp.priority", "Priority");
    GLBP_REQRESP_WEIGHT = uint("glbp.reqresp.weight", "Weight");
    GLBP_REQRESP_UNKNOWN22 = bytes("glbp.reqresp.unknown22", "Unknown2-2");
    GLBP_REQRESP_VIRTUALMAC = mac("glbp.reqresp.virtualmac", "Virtualmac");
    GLBP_AUTH_AUTHTYPE = uint("glbp.auth.authtype", "Authtype").vals(&[(0, "None"), (1, "Plain text"), (2, "MD5 string"), (3, "MD5 chain")]);
    GLBP_AUTH_AUTHLENGTH = uint("glbp.auth.authlength", "Authlength");
    GLBP_AUTH_MD5CHAININDEX = uint("glbp.auth.md5chainindex", "MD5-chain index");
    GLBP_AUTH_MD5CHAINHASH = bytes("glbp.auth.md5chainhash", "MD5-chain hash");
    BFD_DETECT_TIME_MULTIPLIER = uint("bfd.detect_time_multiplier", "Detect Time Multiplier");
    BFD_MESSAGE_LENGTH = uint("bfd.message_length", "Message Length");
    BFD_MY_DISCRIMINATOR = hex("bfd.my_discriminator", "My Discriminator", 8);
    BFD_YOUR_DISCRIMINATOR = hex("bfd.your_discriminator", "Your Discriminator", 8);
    BFD_AUTH_TYPE = uint("bfd.auth.type", "Authentication Type").vals(&[(1, "Simple Password"), (2, "Keyed MD5"), (3, "Meticulous Keyed MD5"), (4, "Keyed SHA1"), (5, "Meticulous Keyed SHA1")]);
    BFD_AUTH_LEN = uint("bfd.auth.len", "Authentication Length");
    BFD_AUTH_KEY = uint("bfd.auth.key", "Authentication Key ID");
    BFD_AUTH_SEQ_NUM = hex("bfd.auth.seq_num", "Sequence Number", 8);
    BFD_CHECKSUM = bytes("bfd.checksum", "Checksum");
    HSRP = proto("hsrp", "Cisco Hot Standby Router Protocol", "HSRP");
    VRRP = proto("vrrp", "Virtual Router Redundancy Protocol", "VRRP");
    GLBP = proto("glbp", "Gateway Load Balancing Protocol", "GLBP");
    BFD = proto("bfd", "Bidirectional Forwarding Detection Control Message", "BFD Control");
    BFD_ECHO = proto("bfd_echo", "Bidirectional Forwarding Detection Echo Packet", "BFD Echo");
    HSRP_OPCODE = uint("hsrp.opcode", "Op Code").vals(&[(0, "Hello"), (1, "Coup"), (2, "Resign"), (3, "Advertise")]);
    HSRP_AUTH_DATA = string("hsrp.auth_data", "Authentication Data");
    HSRP_VIRT_IP = ipv4("hsrp.virt_ip", "Virtual IP Address");
    HSRP2_GROUP_STATE_TLV = uint("hsrp2.group_state_tlv", "Group State TLV");
    HSRP2_INTERFACE_STATE_TLV = uint("hsrp2.interface_state_tlv", "Interface State TLV");
    HSRP2_TEXT_AUTH_TLV = uint("hsrp2.text_auth_tlv", "Text Authentication TLV");
    HSRP2_MD5_AUTH_TLV = uint("hsrp2.md5_auth_tlv", "MD5 Authentication TLV");
    HSRP2_HELLOTIME = uint("hsrp2.hellotime", "Hellotime");
    HSRP2_HOLDTIME = uint("hsrp2.holdtime", "Holdtime");
    HSRP2_VIRT_IP = ipv4("hsrp2.virt_ip", "Virtual IP Address");
    HSRP2_VIRT_IP_V6 = ipv6("hsrp2.virt_ip_v6", "Virtual IPv6 Address");
    HSRP2_AUTH_DATA = string("hsrp2.auth_data", "Authentication Data");
    VRRP_TYPEVER = uint("vrrp.typever", "VRRP message version and type");
    VRRP_AUTH_TYPE = uint("vrrp.auth_type", "Auth Type").vals(&[(0, "No Authentication"), (1, "Simple Text Authentication [RFC 2338] / Reserved [RFC 3768]"), (2, "IP Authentication Header [RFC 2338] / Reserved [RFC 3768]"), (254, "Cisco VRRP MD5 authentication")]);
    VRRP_CHECKSUM = hex("vrrp.checksum", "Checksum", 4);
    VRRP_CHECKSUM_STATUS = uint("vrrp.checksum.status", "Checksum Status").vals(&[(0, "Bad"), (1, "Good"), (2, "Unverified")]);
    VRRP_IPV6_ADDR = ipv6("vrrp.ipv6_addr", "IPv6 Address");
    VRRP_IP_ADDR = ipv4("vrrp.ip_addr", "IP Address");
    VRRP_AUTH_STRING = string("vrrp.auth_string", "Authentication String");
    VRRP_MD5_AUTH_DATA = bytes("vrrp.md5_auth_data", "MD5 Authentication Data");
    GLBP_TLV = none("glbp.tlv", "TLV");
    GLBP_HELLO_VIRTUALIPV4 = ipv4("glbp.hello.virtualipv4", "Virtual IPv4");
    GLBP_HELLO_VIRTUALIPV6 = ipv6("glbp.hello.virtualipv6", "Virtual IPv6");
    GLBP_HELLO_VIRTUALUNK = bytes("glbp.hello.virtualunk", "Virtual Unknown");
    GLBP_UNKNOWN_DATA = bytes("glbp.unknown.data", "Unknown TLV data");
    GLBP_AUTH_PLAINPASS = string("glbp.auth.plainpass", "Plain pass");
    GLBP_AUTH_MD5HASH = bytes("glbp.auth.md5hash", "MD5-string hash");
    GLBP_AUTH_AUTHUNKNOWN = bytes("glbp.auth.authunknown", "Unknown auth value");
    BFD_ECHO_PACKET = bytes("bfd_echo.packet", "Echo");
    BFD_FLAGS = hex("bfd.flags", "Message Flags", 2);
    BFD_DESIRED_MIN_TX_INTERVAL = uint("bfd.desired_min_tx_interval", "Desired Min TX Interval");
    BFD_REQUIRED_MIN_RX_INTERVAL = uint("bfd.required_min_rx_interval", "Required Min RX Interval");
    BFD_REQUIRED_MIN_ECHO_INTERVAL = uint("bfd.required_min_echo_interval", "Required Min Echo Interval");
    BFD_AUTH_PASSWORD = string("bfd.auth.password", "Password");
}

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&HSRP, hsrp).on(&[On(Udp, 1985), On(Udp, 2029)]),
    Dissector::new(&VRRP, vrrp).on(&[On(Ip, 112)]),
    Dissector::new(&GLBP, glbp).on(&[On(Udp, 3222)]),
    Dissector::new(&BFD, bfd).on(&[On(Udp, 3784), On(Udp, 4784), On(Udp, 6784), On(Udp, 7784)]),
    Dissector::new(&BFD_ECHO, bfd_echo).on(&[On(Udp, 3785)]),
] };

fn deft(v: u64, d: u64) -> &'static str { if v == d { "Default" } else { "Non-Default" } }
fn hsrp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v2 = matches!(cx.dst, Addr::V6(_)) || matches!(cx.dst, Addr::V4([224, 0, 0, 102]));
    if !matches!(cx.dport, Some(1985 | 2029) | None) { cx.data(b); return Ok(()); }
    if v2 { return hsrp2(cx, b); }
    cx.layer(&HSRP, b, b.len());
    seq(cx, b, 0, &[(&HSRP_VERSION, 1)])?; let op = cx.be(&HSRP_OPCODE, b, 1, 1)?;
    if op == 3 {
        seq(cx, b, 2, &[(&HSRP_ADV_TLVTYPE, 2), (&HSRP_ADV_TLVLENGTH, 2)])?; let s = b.u8(6)? as u64;
        info!(cx, "Advertise (state {})", name(&HSRP_ADV_STATE, s));
        seq(cx, b, 6, &[(&HSRP_ADV_STATE, 1), (&HSRP_ADV_RESERVED1, 1), (&HSRP_ADV_ACTIVEGRP, 2), (&HSRP_ADV_PASSIVEGRP, 2), (&HSRP_ADV_RESERVED2, 4)])?;
    } else if op < 3 {
        info!(cx, "{} (state {})", name(&HSRP_OPCODE, op), name(&HSRP_STATE, b.u8(2)? as u64));
        seq(cx, b, 2, &[(&HSRP_STATE, 1), (&HSRP_HELLOTIME, 1), (&HSRP_HOLDTIME, 1), (&HSRP_PRIORITY, 1), (&HSRP_GROUP, 1), (&HSRP_RESERVED, 1)])?;
        cx.str(&HSRP_AUTH_DATA, b, 8, 8)?; cx.ip4(&HSRP_VIRT_IP, b, 16)?;
        if b.len() > 24 { hsrp_tlv(cx, b, 20)?; }
    } else { info!(cx, "Unknown"); cx.data(b.at(2)); }
    Ok(())
}
fn hsrp2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&HSRP, b, b.len()); cx.protocol = "HSRPv2"; hsrp_tlv(cx, b, 0)
}
fn hsrp_tlv<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R {
    while o + 2 <= b.len() {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize); let e = b.sub(o + 2, l);
        let f = match t { 1 => &HSRP2_GROUP_STATE_TLV, 2 => &HSRP2_INTERFACE_STATE_TLV, 3 => &HSRP2_TEXT_AUTH_TLV, 4 => &HSRP2_MD5_AUTH_TLV, _ => { cx.expert(Sev::Warn, "Undecoded", "Unknown TLV sequence"); break } };
        let n = cx.add(f, b, o, 2 + l, Value::U(t as u64));
        label!(cx, n, "{} TLV: Type={t} Len={l}", ["Group State", "Interface State", "Text Authentication", "MD5 Authentication"][t as usize - 1]); cx.open();
        match t {
            1 => {
                let v = e.u8(3)?; let (h, d) = (e.be32(16)? as u64, e.be32(20)? as u64);
                info!(cx, "{} (state {})", name(&HSRP2_OPCODE, e.u8(1)? as u64), name(&HSRP2_STATE, e.u8(2)? as u64));
                seq(cx, e, 0, &[(&HSRP2_VERSION, 1), (&HSRP2_OPCODE, 1), (&HSRP2_STATE, 1), (&HSRP2_IPVERSION, 1), (&HSRP2_GROUP, 2), (&HSRP2_IDENTIFIER, 6), (&HSRP2_PRIORITY, 4)])?;
                let n = cx.add(&HSRP2_HELLOTIME, e, 16, 4, Value::U(h)); label!(cx, n, "Hellotime: {} ({h})", deft(h, 3000));
                let n = cx.add(&HSRP2_HOLDTIME, e, 20, 4, Value::U(d)); label!(cx, n, "Holdtime: {} ({d})", deft(d, 10000));
                if v == 4 { cx.ip4(&HSRP2_VIRT_IP, e, 24)?; } else if v == 6 { cx.ip6(&HSRP2_VIRT_IP_V6, e, 24)?; }
            }
            2 => { let (a, p) = (e.be16(0)?, e.be16(2)?); seq(cx, e, 0, &[(&HSRP2_ACTIVE_GROUPS, 2), (&HSRP2_PASSIVE_GROUPS, 2)])?; info!(cx, "Interface State TLV (Act={a} Pass={p})"); }
            3 => { cx.str(&HSRP2_AUTH_DATA, e, 0, l)?; }
            _ => { seq(cx, e, 0, &[(&HSRP2_MD5_ALGORITHM, 1), (&HSRP2_MD5_PADDING, 1), (&HSRP2_MD5_FLAGS, 2), (&HSRP_MD5_IP_ADDRESS, 4), (&HSRP2_MD5_KEY_ID, 4), (&HSRP2_MD5_AUTH_DATA, 16)])?; }
        }
        cx.close(); o += 2 + l;
    }
    Ok(())
}
fn vrrp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let v = b.u8(0)?; let (ver, ty) = (v >> 4, v & 15); let v6 = matches!(cx.src, Addr::V6(_));
    cx.layer(&VRRP, b, b.len());
    info!(cx, "{} (v{ver})", if ty == 1 { "Announcement" } else { "Unknown" });
    let n = cx.be(&VRRP_TYPEVER, b, 0, 1).map(|_| cx.nodes.len().wrapping_sub(1))?;
    label!(cx, n, "Version {ver}, Packet type {ty} ({})", name(&VRRP_TYPE, ty as u64)); cx.open(); cx.flags(b, 0, 1, &[(&VRRP_VERSION, 0xf0), (&VRRP_TYPE, 0xf)])?; cx.close();
    seq(cx, b, 1, &[(&VRRP_VIRT_RTR_ID, 1), (&VRRP_PRIO, 1), (&VRRP_ADDR_COUNT, 1)])?; let k = b.u8(3)? as usize;
    let mut auth = 0;
    let ok = if ver == 3 { cx.flags(b, 4, 2, &[(&VRRP_RESERVED_MBZ, 0xf000), (&VRRP_SHORT_ADVER_INT, 0xfff)])?; pseudo_ok(cx, 112, b) || super::ip::checksum(&[b.d]) == 0 && !v6 } else { auth = cx.be(&VRRP_AUTH_TYPE, b, 4, 1)?; seq(cx, b, 5, &[(&VRRP_ADVER_INT, 1)])?; super::ip::checksum(&[b.d]) == 0 };
    cksum(cx, &VRRP_CHECKSUM, &VRRP_CHECKSUM_STATUS, b, 6, Some(ok))?;
    let mut o = 8;
    for _ in 0..k { if v6 { cx.ip6(&VRRP_IPV6_ADDR, b, o)?; o += 16; } else { cx.ip4(&VRRP_IP_ADDR, b, o)?; o += 4; } }
    if auth == 1 { cx.str(&VRRP_AUTH_STRING, b, o, 8)?; } else if auth == 254 { cx.bytes(&VRRP_MD5_AUTH_DATA, b, o, 16)?; }
    Ok(())
}
fn glbp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&GLBP, b, b.len());
    seq(cx, b, 0, &[(&GLBP_VERSION, 1), (&GLBP_UNKNOWN1, 1), (&GLBP_GROUP, 2), (&GLBP_UNKNOWN2, 2), (&GLBP_OWNERID, 6)])?; info!(cx, "G: {}", b.be16(2)?);
    let mut o = 12;
    while o < b.len() {
        let (t, l) = (b.u8(o)? as u64, b.u8(o + 1)? as usize); if l < 2 { cx.expert(Sev::Error, "Malformed", "Length: Bogus"); return Err(Short); }
        let e = b.sub(o, l); b.bytes(o, l)?;
        let n = cx.add(&GLBP_TLV, b, o, l, Value::None); label!(cx, n, "TLV l={l}, t={}", name(&GLBP_TYPE, t)); cx.open(); seq(cx, e, 0, &[(&GLBP_TYPE, 1), (&GLBP_LENGTH, 1)])?;
        match GLBP_TYPE.lookup(t) { Some(s) => info_add!(cx, ", {s}"), None => info_add!(cx, ", {t}") }
        match t {
            1 => {
                seq(cx, e, 2, &[(&GLBP_HELLO_UNKNOWN10, 1), (&GLBP_HELLO_VGSTATE, 1), (&GLBP_HELLO_UNKNOWN11, 1), (&GLBP_HELLO_PRIORITY, 1), (&GLBP_HELLO_UNKNOWN12, 2), (&GLBP_HELLO_HELLOINT, 4), (&GLBP_HELLO_HOLDINT, 4), (&GLBP_HELLO_REDIRECT, 2), (&GLBP_HELLO_TIMEOUT, 2), (&GLBP_HELLO_UNKNOWN13, 2), (&GLBP_HELLO_ADDRTYPE, 1), (&GLBP_HELLO_ADDRLEN, 1)])?;
                let (at, al) = (e.u8(22)? as u64, e.u8(23)? as usize);
                match GLBP_HELLO_ADDRTYPE.lookup(at) { Some(s) => info_add!(cx, ", {s}"), None => info_add!(cx, ", {at}") }
                match (at, al) { (1, 4) => { cx.ip4(&GLBP_HELLO_VIRTUALIPV4, e, 24)?; } (2, 16) => { cx.ip6(&GLBP_HELLO_VIRTUALIPV6, e, 24)?; } (1 | 2, _) => {} _ => { cx.bytes(&GLBP_HELLO_VIRTUALUNK, e, 24, al)?; } }
                if e.len() > 24 + al { cx.bytes(&GLBP_UNKNOWN_DATA, e, 24 + al, e.len() - 24 - al)?; }
            }
            2 => { seq(cx, e, 2, &[(&GLBP_REQRESP_FORWARDER, 1), (&GLBP_REQRESP_VFSTATE, 1), (&GLBP_REQRESP_UNKNOWN21, 1), (&GLBP_REQRESP_PRIORITY, 1), (&GLBP_REQRESP_WEIGHT, 1), (&GLBP_REQRESP_UNKNOWN22, 7), (&GLBP_REQRESP_VIRTUALMAC, 6)])?; }
            3 => {
                let o = seq(cx, e, 2, &[(&GLBP_AUTH_AUTHTYPE, 1), (&GLBP_AUTH_AUTHLENGTH, 1)])?; let al = e.u8(3)? as usize;
                match e.u8(2)? {
                    1 => { cx.str(&GLBP_AUTH_PLAINPASS, e, o, al)?; } 2 => { cx.bytes(&GLBP_AUTH_MD5HASH, e, o, al)?; }
                    3 => { seq(cx, e, o, &[(&GLBP_AUTH_MD5CHAININDEX, 4), (&GLBP_AUTH_MD5CHAINHASH, al.saturating_sub(4))])?; }
                    _ => { cx.bytes(&GLBP_AUTH_AUTHUNKNOWN, e, o, al)?; }
                }
            }
            _ => { cx.bytes(&GLBP_UNKNOWN_DATA, e, 2, l - 2)?; }
        }
        cx.close(); o += l;
    }
    Ok(())
}
fn bfd_echo<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&BFD_ECHO, b, b.len()); info!(cx, "Originator specific content"); cx.bytes(&BFD_ECHO_PACKET, b, 0, b.len())?; Ok(())
}
fn us<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R { let v = b.be32(o)? as u64; let n = cx.add(f, b, o, 4, Value::U(v)); label!(cx, n, "{}: {:4} ms ({v} us)", f.label, v / 1000); Ok(()) }
fn bfd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (v, f) = (b.u8(0)?, b.u8(1)?); let v1 = v >> 5 != 0;
    let l = b.u8(3)? as usize;
    cx.layer(&BFD, b, l.clamp(24, b.len().max(24)));
    cx.flags(b, 0, 1, &[(&BFD_VERSION, 0xe0), (&BFD_DIAG, 0x1f)])?;
    info!(cx, "Diag: {}", if !v1 && v & 31 > 7 { "Unknown" } else { name(&BFD_DIAG, v as u64 & 31) });
    if v1 { cx.flags(b, 1, 1, &[(&BFD_STA, 0xc0)])?; info_add!(cx, ", State: {}", name(&BFD_STA, f as u64 >> 6)); }
    // Version 1 packets report the bits below the state only.
    info_add!(cx, ", Flags: 0x{:02x}", if v1 { f & 0x3e } else { f });
    let n = cx.add(&BFD_FLAGS, b, 1, 1, Value::U(f as u64)); let _ = n; cx.open();
    if v1 { cx.flags(b, 1, 1, &[(&BFD_FLAGS_P, 0x20), (&BFD_FLAGS_F, 0x10), (&BFD_FLAGS_C, 8), (&BFD_FLAGS_A, 4), (&BFD_FLAGS_D, 2), (&BFD_FLAGS_M, 1)])?; } else { cx.flags(b, 1, 1, &[(&BFD_FLAGS_H, 0x80), (&BFD_FLAGS_D, 0x40), (&BFD_FLAGS_P, 0x20), (&BFD_FLAGS_F, 0x10)])?; }
    cx.close();
    seq(cx, b, 2, &[(&BFD_DETECT_TIME_MULTIPLIER, 1), (&BFD_MESSAGE_LENGTH, 1), (&BFD_MY_DISCRIMINATOR, 4), (&BFD_YOUR_DISCRIMINATOR, 4)])?;
    us(cx, &BFD_DESIRED_MIN_TX_INTERVAL, b, 12)?; us(cx, &BFD_REQUIRED_MIN_RX_INTERVAL, b, 16)?; us(cx, &BFD_REQUIRED_MIN_ECHO_INTERVAL, b, 20)?;
    if v1 && f & 4 != 0 {
        if l < 26 { cx.expert(Sev::Warn, "Malformed", "Length of the BFD frame is invalid"); return Err(Short); }
        let (t, al) = (b.u8(24)?, b.u8(25)? as usize);
        text!(cx, b, 24, al, "Authentication: {}", name(&BFD_AUTH_TYPE, t as u64)); cx.open(); seq(cx, b, 24, &[(&BFD_AUTH_TYPE, 1), (&BFD_AUTH_LEN, 1), (&BFD_AUTH_KEY, 1)])?;
        match t { 1 => { cx.str(&BFD_AUTH_PASSWORD, b, 27, al.saturating_sub(3))?; } 2..=5 => { let k = if t < 4 { 16 } else { 20 }; seq(cx, b, 28, &[(&BFD_AUTH_SEQ_NUM, 4), (&BFD_CHECKSUM, k)])?; } _ => {} }
        cx.close();
    }
    Ok(())
}
