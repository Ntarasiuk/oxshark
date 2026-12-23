//! Hand-built packets for the tunnel, routing, wireless and industrial dissectors.
use oxshark_core::{Mode, Prefs, Session};

fn hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s.bytes().filter(|c| c.is_ascii_hexdigit()).collect();
    d.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}
fn session(link: u32, frame: &[u8]) -> Session {
    let mut f = Vec::new();
    for v in [0xa1b2c3d4u32, 0x0004_0002, 0, 0, 0x40000, link, 1, 0, frame.len() as u32, frame.len() as u32] { f.extend_from_slice(&v.to_le_bytes()); }
    f.extend_from_slice(frame);
    Session::from_bytes(f, Prefs::default()).unwrap()
}
fn ip(proto: u8, p: &[u8]) -> Vec<u8> {
    let mut f = hex("020000000001 020000000002 0800 4500 0000 0001 0000 40 00 0000 c0000201 c0000202");
    f[16..18].copy_from_slice(&(20 + p.len() as u16).to_be_bytes());
    f[23] = proto;
    f.extend_from_slice(p);
    f
}
fn udp(port: u16, p: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    for v in [50000, port, 8 + p.len() as u16, 0] { u.extend_from_slice(&v.to_be_bytes()); }
    u.extend_from_slice(p);
    ip(17, &u)
}
fn tcp(port: u16, p: &[u8]) -> Vec<u8> {
    let mut t = hex("c350 0000 00000001 00000001 5018 ffff 0000 0000");
    t[2..4].copy_from_slice(&port.to_be_bytes());
    t.extend_from_slice(p);
    ip(6, &t)
}
/// Checks the columns, some field values, and that every truncation of the frame dissects without panicking.
fn check(link: u32, frame: &[u8], protocol: &str, info: &str, fields: &[(&str, &str)]) {
    let s = session(link, frame);
    s.t.with(0, Mode::Full, |cx| {
        assert_eq!((cx.protocol, cx.info.trim_end()), (protocol, info));
        for (name, want) in fields {
            let got: Vec<_> = cx.nodes.iter().filter(|n| n.field.name == *name).map(|n| n.val.show(n.field).into_owned()).collect();
            assert!(got.iter().any(|g| g == want), "{name}: wanted {want}, got {got:?}");
        }
    });
    for n in 0..frame.len() {
        let s = session(link, &frame[..n]);
        for m in [Mode::Full, Mode::Columns, Mode::Filter] { s.t.with(0, m, |_| ()); }
    }
}

#[test]
fn vxlan_carries_ethernet() {
    let mut p = hex("08000000 00002a00");
    p.extend(udp(47808, &hex("810a000c 0120ffff00ff1008")));
    check(1, &udp(4789, &p), "BACnet-APDU", "Unconfirmed-REQ who-Is", &[("vxlan.vni", "42"), ("bacnet.dnet", "65535"), ("bacnet.hopc", "255")]);
}
#[test]
fn bacnet_read_property() {
    check(1, &udp(47808, &hex("810a0011 0104 0005 01 0c 0c02000001 1955")), "BACnet-APDU", "Confirmed-REQ   readProperty[  1] device,1 present-value",
        &[("bacapp.instance_number", "1"), ("bacapp.invoke_id", "1")]);
}
#[test]
fn bgp_open() {
    check(1, &tcp(179, &hex("ffffffffffffffffffffffffffffffff 001d 01 04 fde8 00b4 c0000201 00")), "BGP", "OPEN Message", &[("bgp.open.myas", "65000"), ("bgp.open.holdtime", "180")]);
}
#[test]
fn ospf_hello() {
    check(1, &ip(89, &hex("0201002c c0000201 00000000 0000 0000 0000000000000000 ffffff00 000a 02 01 00000028 c0000201 00000000")), "OSPF", "Hello Packet",
        &[("ospf.hello.hello_interval", "10"), ("ospf.area_id", "0.0.0.0")]);
}
#[test]
fn modbus_read_holding() {
    check(1, &tcp(502, &hex("0001 0000 0006 01 03 0000 000a")), "Modbus/TCP", "   Query: Trans:     1; Unit:   1, Func:   3: Read Holding Registers", &[("modbus.func_code", "3"), ("mbtcp.trans_id", "1")]);
}
#[test]
fn mqtt_connect() {
    check(1, &tcp(1883, &hex("10 0f 0004 4d515454 04 02 003c 0003 616263")), "MQTT", "Connect Command", &[("mqtt.clientid", "abc"), ("mqtt.kalive", "60")]);
}
#[test]
fn coap_get() {
    check(1, &udp(5683, &hex("40 01 1234 b1 61 01 62")), "CoAP", "CON, MID:4660, GET, /a/b", &[("coap.mid", "4660"), ("coap.opt.uri_path", "a")]);
}
#[test]
fn enip_register_session() {
    check(1, &tcp(44818, &hex("6500 0400 00000000 00000000 0000000000000000 00000000 0100 0000")), "ENIP", "Register Session (Req), Session: 0x00000000", &[("enip.rs.version", "1")]);
}
#[test]
fn beacon_ssid() {
    check(105, &hex("8000 0000 ffffffffffff 020000000001 020000000001 1000 0000000000000000 6400 0100 0003 616263 0101 82"), "802.11",
        "Beacon frame, SN=1, FN=0, Flags=........, BI=100, SSID=\"abc\"", &[("wlan.fixed.beacon", "100")]);
}
#[test]
fn can_frame() {
    check(227, &hex("00000123 02 000000 abcd"), "CAN", "ID: 291 (0x123), Length: 2", &[("can.id", "291"), ("can.len", "2")]);
}

#[test]
fn outline_protocols_are_partial() {
    let part = |f: &[u8]| session(1, f).t.with(0, oxshark_core::Mode::Columns, |cx| cx.partial());
    assert!(part(&tcp(44818, &hex("65000400000000000000000000000000000000000000000001000000"))), "EtherNet/IP");
    assert!(part(&udp(40001, b"unknown payload")), "undecoded data");
    assert!(part(&udp(53, &hex("12340100000100000000000003777777"))), "malformed");
    assert!(!part(&tcp(502, &hex("000100000006010300000002"))), "Modbus is complete");
}
#[test]
fn outline_names_exist() {
    for n in oxshark_core::dissect::OUTLINE { assert!(oxshark_core::dissect::REG.by_name.contains_key(n) || oxshark_core::dissect::REG.fields.contains_key(n), "{n}"); }
}
