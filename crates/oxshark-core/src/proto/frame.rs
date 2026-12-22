//! The `frame` pseudo-protocol: capture metadata, then dispatch by link type.
use crate::dissect::*;
use crate::field::*;

fields! {
    FRAME = proto("frame", "Frame", "");
    NUMBER = uint("frame.number", "Frame Number");
    LEN = uint("frame.len", "Frame Length").units("bytes");
    CAP_LEN = uint("frame.cap_len", "Capture Length").units("bytes");
    TIME = Field::new("frame.time", "Arrival Time", Ty::Time).alias(&["frame.time_utc"]);
    TIME_EPOCH = duration("frame.time_epoch", "Epoch Arrival Time");
    TIME_DELTA = duration("frame.time_delta", "Time delta from previous captured frame");
    TIME_REL = duration("frame.time_relative", "Time since first frame");
    ENCAP = uint("frame.encap_type", "Encapsulation type").vals_fn(encap);
    IFACE_ID = uint("frame.interface_id", "Interface id");
    IFACE_NAME = string("frame.interface_name", "Interface name");
    PROTOCOLS = string("frame.protocols", "Protocols in frame");
    COMMENT = string("frame.comment", "Packet comments").alias(&["pkt_comment"]);
    IGNORED = boolean("frame.ignored", "Frame is ignored");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[] };

/// Wireshark numbers encapsulations itself; these are the ones it shares with common link types.
fn wtap(link: u16) -> u64 {
    match link { 0 | 108 => 15, 1 => 1, 6 => 2, 9 => 4, 12 | 14 | 101 => 7, 105 => 20, 107 => 27, 113 => 25, 127 => 23, 187 => 41, 189 => 95, 195 => 104, 201 => 99, 220 => 115, 227 => 125, 228 => 129, 229 => 130, 249 => 152, 276 => 210, _ => 0 }
}
fn encap(v: u64) -> Option<&'static str> {
    Some(match v { 1 => "Ethernet", 2 => "Token Ring", 4 => "PPP", 7 => "Raw IP", 15 => "NULL/Loopback", 20 => "IEEE 802.11 Wireless LAN", 23 => "IEEE 802.11 plus radiotap radio header", 25 => "Linux cooked-mode capture v1", 210 => "Linux cooked-mode capture v2", 95 => "USB packets with Linux header", 115 => "USB packets with Linux header and padding", 125 => "SocketCAN", 152 => "USB packets with USBPcap header", 129 => "Raw IPv4", 130 => "Raw IPv6", 99 => "Bluetooth H4 with linux header", 104 => "IEEE 802.15.4", _ => return None })
}

pub fn dissect<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    let t = cx.t;
    let i = cx.pkt;
    let Some(m) = t.pkts.get(i as usize) else { return };
    let link = t.link(i);
    let mut protos = NOP;
    if matches!(cx.mode, Mode::Full | Mode::Filter) {
        let n = cx.layer(&FRAME, b, b.len());
        label!(cx, n, "Frame {}: Packet, {} bytes on wire ({} bits), {} bytes captured ({} bits)", i + 1, m.len, m.len as u64 * 8, m.cap, m.cap as u64 * 8);
        let record = m.iface >= crate::capture::RECORD;
        if t.side.info.format == "pcapng" && !record { cx.gen_plain(&IFACE_ID, Value::U(m.iface as u64)); }
        if let Some(ifc) = t.side.ifaces.get(m.iface as usize) { if !ifc.name.is_empty() { append!(cx, n, " on interface {}, id {}", ifc.name, m.iface); cx.gen_plain(&IFACE_NAME, Value::S(&ifc.name)); } }
        if !record { cx.gen_plain(&ENCAP, Value::U(wtap(link))); }
        if m.iface != crate::capture::CUSTOM {
        cx.gen_plain(&TIME, Value::T(m.ts));
        cx.gen_plain(&TIME_EPOCH, Value::D(m.ts));
        if i > 0 { cx.gen(&TIME_DELTA, Value::D(m.ts - t.pkts[i as usize - 1].ts)); }
        cx.gen(&TIME_REL, Value::D(m.ts - t.first_ts()));
        }
        cx.gen_plain(&NUMBER, Value::U(i as u64 + 1));
        cx.gen_plain(&LEN, Value::U(m.len as u64));
        cx.gen_plain(&CAP_LEN, Value::U(m.cap as u64));
        protos = cx.gen(&PROTOCOLS, Value::S(""));
        if !t.side.comments.is_empty() { for c in t.side.comments.get(&i).into_iter().flatten() { cx.gen_plain(&COMMENT, Value::S(c)); } }
        let ign = !t.ignored.is_empty() && t.ignored.contains(&i);
        cx.gen(&IGNORED, Value::B(ign));
    }
    if !t.ignored.is_empty() && t.ignored.contains(&i) { info!(cx, "<Ignored>"); return; }
    cx.dispatch(Table::Dlt, link as u32, b);
    if protos != NOP {
        let mut s = String::with_capacity(48);
        for l in cx.layers.iter().skip(1).filter(|l| !l.name.starts_with('_')) {
            if !s.is_empty() { s.push(':'); }
            s.push_str(l.name);
            if matches!(l.name, "eth" | "sll" | "vlan") { s.push_str(":ethertype"); }
        }
        cx.nodes[protos].val = Value::S(cx.arena.alloc_str(&s));
    }
}
impl<'a> Cx<'a> {
    /// Computed node shown without brackets.
    pub fn gen_plain(&mut self, f: &'static Field, v: Value<'a>) -> N { self.add(f, Buf { d: &[], src: 0, base: 0 }, 0, 0, v) }
}
