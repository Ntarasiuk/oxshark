//! End-to-end checks on captures built in memory, so no binary fixtures are needed.
use oxshark_core::{capture::writer::*, capture::Iface, filter, follow, stats, Kind, Mode, Prefs, Session};

fn tcp(src: u8, dst: u8, sp: u16, dp: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut p = vec![2, 0, 0, 0, 0, dst, 2, 0, 0, 0, 0, src, 8, 0];
    let len = (40 + data.len()) as u16;
    p.extend([0x45, 0]); p.extend(len.to_be_bytes()); p.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, src, 10, 0, 0, dst]);
    p.extend(sp.to_be_bytes()); p.extend(dp.to_be_bytes()); p.extend(seq.to_be_bytes()); p.extend(ack.to_be_bytes());
    p.extend([0x50, flags, 0x20, 0, 0, 0, 0, 0]); p.extend(data); p
}
fn sample() -> Vec<Vec<u8>> {
    vec![
        tcp(1, 2, 5000, 9999, 100, 0, 0x02, b""), tcp(2, 1, 9999, 5000, 900, 101, 0x12, b""), tcp(1, 2, 5000, 9999, 101, 901, 0x10, b""),
        tcp(1, 2, 5000, 9999, 106, 901, 0x18, b"world"), // arrives before the segment it follows
        tcp(1, 2, 5000, 9999, 101, 901, 0x18, b"hello"),
        tcp(2, 1, 9999, 5000, 901, 111, 0x18, b"reply"),
        tcp(2, 1, 9999, 5000, 901, 111, 0x18, b"reply"), // retransmission
    ]
}
fn capture(f: Format, pk: &[Vec<u8>]) -> Vec<u8> {
    let i = Iface { link: 1, snaplen: 65535, ..Default::default() };
    let mut w = Writer::new(Vec::new(), f, &[i]).unwrap();
    for (n, p) in pk.iter().enumerate() { w.packet(1_700_000_000_000_000_000 + n as i64 * 1_000_000, 0, p.len() as u32, p, &[]).unwrap(); }
    w.into_inner()
}
fn load(f: Format) -> Session { Session::from_bytes(capture(f, &sample()), Prefs::default()).unwrap() }
fn hits(s: &Session, f: &str) -> Vec<u32> { filter::compile(f).unwrap_or_else(|e| panic!("{f}: {}", e.msg)).unwrap().run(&s.t, &s.t.all()).iter().map(|i| i + 1).collect() }

#[test]
fn formats_round_trip() {
    for f in [Format::Pcap, Format::PcapNano, Format::Pcapng] {
        let s = load(f);
        assert_eq!(s.t.pkts.len(), 7);
        for (i, p) in sample().iter().enumerate() { assert_eq!(s.t.frame(i as u32), &p[..], "{f:?}"); }
        assert_eq!(s.t.pkts[3].ts - s.t.pkts[0].ts, 3_000_000);
    }
}
#[test]
fn filters() {
    let s = load(Format::Pcapng);
    assert_eq!(hits(&s, "tcp.flags.syn == 1"), [1, 2]);
    assert_eq!(hits(&s, "ip.src == 10.0.0.2 && tcp.len > 0"), [6, 7]);
    assert_eq!(hits(&s, "tcp.port in {5000, 80} and not tcp.len == 5"), [1, 2, 3]);
    assert_eq!(hits(&s, "frame.number >= 6 || tcp.flags.syn == 1"), [1, 2, 6, 7]);
    assert_eq!(hits(&s, "frame contains \"world\""), [4]);
    assert_eq!(hits(&s, "ip.addr == 10.0.0.0/8 and tcp.seq == 1 and tcp.ack == 1"), [3, 5]);
    assert_eq!(hits(&s, "udp"), [] as [u32; 0]);
    assert!(filter::compile("tcp.nonsense == 1").is_err());
    assert!(filter::compile("tcp.port ==").is_err());
}
#[test]
fn tcp_analysis() {
    let s = load(Format::Pcap);
    assert_eq!(hits(&s, "tcp.analysis.lost_segment"), [4]);
    assert_eq!(hits(&s, "tcp.analysis.out_of_order"), [5]);
    assert_eq!(hits(&s, "tcp.analysis.retransmission"), [7]);
}
#[test]
fn stream_reassembly() {
    let s = load(Format::Pcap);
    let st = follow::stream(&s.t, Kind::Tcp, 0).unwrap();
    let side = |d: u8| -> Vec<u8> { follow::raw(&s.t, st).into_iter().filter(|p| p.dir == d).flat_map(|p| p.data).collect() };
    assert_eq!(side(0), b"helloworld"); assert_eq!(side(1), b"reply");
}
#[test]
fn statistics() {
    let s = load(Format::Pcap);
    let c = stats::conversations(&s.t, &s.t.all(), stats::Level::Tcp);
    assert_eq!(c.len(), 1); assert_eq!(c[0].total_pkts(), 7); assert_eq!(c[0].pkts, [4, 3]);
    assert_eq!(stats::io_graph(&s.t, &s.t.all(), 1_000_000_000, stats::Agg::Packets, None).iter().sum::<f64>(), 7.0);
}
/// Live capture appends in arbitrary batches; the result must equal loading the file at once.
#[test]
fn incremental_equals_whole() {
    let whole = load(Format::Pcap); let mut live = Session::empty(Prefs::default());
    live.t.side.ifaces = whole.t.side.ifaces.clone();
    for i in 0..7u32 { let m = whole.t.pkts[i as usize]; live.append(whole.t.frame(i).to_vec(), &[oxshark_core::capture::PktMeta { off: 0, ..m }]); }
    for i in 0..7 { let f = |s: &Session| s.t.with(i, Mode::Columns, |cx| (cx.protocol, cx.info.clone())); assert_eq!(f(&whole), f(&live)); }
}
/// Truncated and corrupted packets must never panic.
#[test]
fn damaged_input() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let mut pk = vec![];
    for p in sample() { for cut in 0..p.len() { pk.push(p[..cut].to_vec()); } for _ in 0..300 { let mut q = p.clone(); for _ in 0..1 + rnd() % 6 { let i = rnd() as usize % q.len(); q[i] = rnd() as u8; } pk.push(q); } }
    let file = capture(Format::Pcapng, &pk);
    let s = Session::from_bytes(file.clone(), Prefs::default()).unwrap();
    assert_eq!(s.t.pkts.len(), pk.len());
    for m in [Mode::Full, Mode::Columns] { for i in s.t.all() { s.t.with(i, m, |_| ()); } }
    for _ in 0..200 { let mut f = file.clone(); for _ in 0..4 { let i = rnd() as usize % f.len(); f[i] = rnd() as u8; } let _ = Session::from_bytes(f, Prefs::default()); }
}
