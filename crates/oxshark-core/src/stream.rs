//! Per-conversation state: TCP sequence analysis, reassembly and message framing.
use crate::dissect::*;
use crate::field::Field;
use crate::tls_keys::KeyLog;

/// What a framing function makes of the bytes at the front of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// A complete message of this many bytes.
    Pdu(usize),
    /// Incomplete; total bytes needed, or 0 if unknown.
    Need(usize),
    /// Not this protocol: show the rest of this segment raw.
    Reject,
}

/// Bytes `off..off+len` of packet `pkt` (or of its derived payload, see `Tables::owned`).
#[derive(Clone, Copy, Debug)]
pub struct Seg { pub pkt: u32, pub off: u32, pub len: u32 }

/// Owned value attached to a message by a decoder.
#[derive(Clone, Debug)]
pub enum Val { U(u64), S(Box<str>), D(i64), B(bool), Y(Box<[u8]>) }

/// Results a stateful decoder attaches to one message.
#[derive(Default, Debug)]
pub struct Meta {
    pub kv: Vec<(&'static Field, Val)>,
    pub headers: Vec<(Box<str>, Box<str>)>,
    /// Decrypted/decoded inner messages, dissected after the outer one.
    pub inner: Vec<Inner>,
}
impl Meta { fn boxed(self) -> Option<Box<Meta>> { (!(self.kv.is_empty() && self.headers.is_empty() && self.inner.is_empty())).then(|| Box::new(self)) } }
pub struct Inner { pub proto: Option<&'static Dissector>, pub name: &'static str, pub pdu: Pdu, pub data: Box<[u8]> }
impl std::fmt::Debug for Inner { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "Inner({}, {} bytes)", self.name, self.data.len()) } }

#[derive(Debug)]
pub struct Pdu {
    /// Packet in which the message completes.
    pub pkt: u32,
    /// Location within that packet when it was not split.
    pub off: u32,
    pub len: u32,
    pub segs: Option<Box<[Seg]>>,
    pub meta: Option<Box<Meta>>,
    pub dir: u8,
    /// Protocol of this message when the stream switched protocols part-way.
    pub proto: Option<&'static Dissector>,
}
impl std::fmt::Debug for Dissector { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(self.proto.name) } }

pub struct FrameCx<'t> {
    pub dir: u8, pub pkt: u32, pub ts: i64, pub datagram: bool,
    /// Source and destination port of this packet.
    pub ports: (u16, u16),
    pub keys: &'t KeyLog,
    pub meta: Meta,
    /// Set to hand all following messages in both directions to another protocol.
    pub switch: Option<&'static Dissector>,
}
pub trait Decoder: Send + Sync {
    fn frame(&mut self, data: &[u8], cx: &mut FrameCx) -> Frame;
    /// Called at FIN with bytes that never completed a message; return true to emit them as one.
    fn finish(&mut self, _dir: u8) -> bool { false }
    /// Like `finish`, for decoders that also attach results to that message.
    fn finish_with(&mut self, dir: u8, _cx: &mut FrameCx) -> bool { self.finish(dir) }
}

pub mod an {
    pub const RETRANS: u16 = 1; pub const FAST_RETRANS: u16 = 2; pub const OOO: u16 = 4; pub const LOST: u16 = 8;
    pub const DUP_ACK: u16 = 16; pub const ZERO_WIN: u16 = 32; pub const KEEPALIVE: u16 = 64; pub const KEEPALIVE_ACK: u16 = 128;
    pub const WIN_UPDATE: u16 = 256; pub const WIN_FULL: u16 = 512; pub const SPURIOUS: u16 = 1024; pub const ACK_LOST: u16 = 2048;
    pub const PROBE: u16 = 4096; pub const PROBE_ACK: u16 = 8192; pub const PORT_REUSE: u16 = 16384;
    pub const LIST: [(u16, &str); 15] = [(RETRANS, "TCP Retransmission"), (FAST_RETRANS, "TCP Fast Retransmission"), (OOO, "TCP Out-Of-Order"), (LOST, "TCP Previous segment not captured"),
        (DUP_ACK, "TCP Dup ACK"), (ZERO_WIN, "TCP ZeroWindow"), (KEEPALIVE, "TCP Keep-Alive"), (KEEPALIVE_ACK, "TCP Keep-Alive ACK"), (WIN_UPDATE, "TCP Window Update"),
        (WIN_FULL, "TCP Window Full"), (SPURIOUS, "TCP Spurious Retransmission"), (ACK_LOST, "TCP ACKed unseen segment"), (PROBE, "TCP ZeroWindowProbe"), (PROBE_ACK, "TCP ZeroWindowProbeAck"), (PORT_REUSE, "TCP Port numbers reused")];
}

/// TCP analysis results for one packet of a stream.
#[derive(Clone, Copy, Default, Debug)]
pub struct TcpAn {
    pub flags: u16,
    pub dir: u8,
    pub dup_num: u16,
    /// Packet acknowledged by this one, or the original of a duplicate ACK (`u32::MAX` = none).
    pub acks: u32,
    pub ack_rtt: u32,
    pub in_flight: u32,
    pub win: u32,
}

#[derive(Default)]
struct Dir {
    isn: Option<u32>,
    next: Option<u32>,
    last_ack: Option<u32>,
    last_win: u16,
    wscale: Option<u8>,
    dups: u16,
    dup_frame: u32,
    last_ts: i64,
    fin: bool,
    /// Sent but unacknowledged (end seq, packet, time).
    unacked: std::collections::VecDeque<(u32, u32, i64)>,
    // Reassembly.
    rnext: Option<u32>,
    ooo: Vec<(u32, Seg, Box<[u8]>)>,
    ooo_bytes: usize,
    pend: Vec<u8>,
    pend_segs: Vec<Seg>,
    need: usize,
}

pub struct Stream {
    /// A RST was seen; the next SYN starts a new stream.
    reset: bool,
    pub kind: Kind,
    /// Per-kind index (`tcp.stream`, `udp.stream`).
    pub num: u32,
    pub a: (Addr, u16),
    pub b: (Addr, u16),
    pub proto: Option<&'static Dissector>,
    pub pkts: Vec<u32>,
    pub an: Vec<TcpAn>,
    pub pdus: Vec<Pdu>,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub first: i64,
    pub last: i64,
    /// Handshake round-trip time in ns, when the handshake was captured.
    pub irtt: Option<i64>,
    /// Bit set of observed handshake/teardown events (`tcp.completeness`).
    pub completeness: u8,
    dirs: Box<[Dir; 2]>,
    decoder: Option<Box<dyn Decoder>>,
    tries: u8,
    forced: bool,
    syn: Option<(u32, i64)>,
}

/// One packet's worth of input to a stream.
pub struct Feed<'t> { pub pkt: u32, pub ts: i64, pub wire: u32, pub f: FlowRec, pub data: &'t [u8] }

fn lt(a: u32, b: u32) -> bool { (a.wrapping_sub(b) as i32) < 0 }
const MAX_PEND: usize = 64 << 20;

impl Stream {
    pub fn new(num: u32, f: &FlowRec, ts: i64, forced: Option<&'static Dissector>) -> Self {
        // SYN+ACK or a well-known source port means the first packet seen came from the server.
        let flip = f.kind == Kind::Tcp && f.flags & 0x12 == 0x12;
        let (mut a, mut b) = ((f.src, f.sport), (f.dst, f.dport));
        if flip { std::mem::swap(&mut a, &mut b); }
        Stream { reset: false, kind: f.kind, num, a, b, proto: forced, pkts: vec![], an: vec![], pdus: vec![], packets: [0; 2], bytes: [0; 2], first: ts, last: ts, irtt: None, completeness: 0,
            dirs: Default::default(), decoder: forced.and_then(|d| d.decoder).map(|d| d()), tries: 0, forced: forced.is_some(), syn: None }
    }
    pub fn dir_of(&self, src: Addr, sport: u16) -> u8 { ((src, sport) != self.a) as u8 }
    /// First sequence number of a direction, for relative display.
    pub fn isn(&self, dir: u8) -> Option<u32> { self.dirs[dir as usize].isn }
    pub fn wscale(&self, dir: u8) -> Option<u8> {
        // Scaling only applies if both sides offered it.
        if self.dirs[0].wscale.is_some() && self.dirs[1].wscale.is_some() { self.dirs[dir as usize].wscale } else { None }
    }
    pub fn an_for(&self, pkt: u32) -> Option<&TcpAn> { self.pkts.binary_search(&pkt).ok().and_then(|i| self.an.get(i)) }
    pub fn pdus_for(&self, pkt: u32) -> &[Pdu] {
        let s = self.pdus.partition_point(|p| p.pkt < pkt);
        let e = s + self.pdus[s..].partition_point(|p| p.pkt == pkt);
        &self.pdus[s..e]
    }
    pub fn app_name(&self) -> &'static str {
        self.proto.map_or(match self.kind { Kind::Tcp => "TCP", Kind::Udp => "UDP", Kind::Sctp => "SCTP" }, |p| p.proto.short)
    }
    /// A SYN with a new ISN on a stream already in use starts a new conversation.
    pub fn is_reuse(&self, f: &FlowRec) -> bool {
        self.kind == Kind::Tcp && f.flags & 0x12 == 0x02 && (self.reset || self.dirs[self.dir_of(f.src, f.sport) as usize].isn.is_some_and(|i| i != f.seq))
    }

    /// Gives up on message framing after a decoder bug; packets stay visible as raw segments.
    pub(crate) fn poison(&mut self, _pkt: u32) {
        self.decoder = None; self.tries = u8::MAX;
        for d in self.dirs.iter_mut() { d.pend.clear(); d.pend_segs.clear(); d.need = 0; d.ooo.clear(); d.ooo_bytes = 0; }
        if self.kind == Kind::Tcp { self.an.resize_with(self.pkts.len(), Default::default); }
    }

    pub fn feed(&mut self, x: &Feed, keys: &KeyLog, reused: bool) {
        let d = self.dir_of(x.f.src, x.f.sport);
        self.pkts.push(x.pkt);
        self.packets[d as usize] += 1;
        self.bytes[d as usize] += x.wire as u64;
        self.last = self.last.max(x.ts);
        match self.kind {
            Kind::Tcp => {
                let mut a = self.analyze(d, x);
                self.reset |= x.f.flags & 4 != 0;
                if reused { a.flags |= an::PORT_REUSE; }
                self.an.push(a);
                self.reassemble(d, x, keys);
            }
            Kind::Udp => if !x.data.is_empty() {
                self.choose(x);
                if self.decoder.is_some() {
                    let mut cx = FrameCx { dir: d, pkt: x.pkt, ts: x.ts, datagram: true, ports: (x.f.sport, x.f.dport), keys, meta: Meta::default(), switch: None };
                    self.decoder.as_mut().unwrap().frame(x.data, &mut cx);
                    let m = cx.meta;
                    if !(m.kv.is_empty() && m.headers.is_empty() && m.inner.is_empty()) {
                        self.pdus.push(Pdu { pkt: x.pkt, off: 0, len: x.data.len() as u32, segs: None, meta: Some(Box::new(m)), dir: d, proto: None });
                    }
                }
            },
            Kind::Sctp => self.sctp(d, x),
        }
    }

    /// Notes initial TSNs and joins messages split over several DATA chunks.
    fn sctp(&mut self, d: u8, x: &Feed) {
        let be = |o: usize| x.data.get(o..o + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()));
        let mut o = 12;
        while let Some(h) = be(o) {
            let (t, f, l) = (h >> 24, h >> 16 & 3, (h & 0xffff) as usize);
            if l < 4 { break; }
            let dir = &mut self.dirs[d as usize];
            if let (1 | 2, Some(n)) = (t, be(o + 16)) { dir.isn = Some(n); dir.ooo.clear(); }
            if let (0, Some(tsn), 16.., true) = (t, be(o + 4), l, x.data.len() >= o + l) {
                dir.isn.get_or_insert(tsn);
                if f != 3 && !dir.ooo.iter().any(|p| p.0 == tsn) {
                    if dir.ooo.len() >= 1024 { dir.ooo.remove(0); }
                    let at = dir.ooo.partition_point(|p| (p.0.wrapping_sub(tsn) as i32) < 0);
                    dir.ooo.insert(at, (tsn, Seg { pkt: x.pkt, off: x.f.pay_off + o as u32 + 16, len: l as u32 - 16 }, Box::new([f as u8])));
                    let joined = |w: &[(u32, Seg, Box<[u8]>)]| w[1].0 == w[0].0.wrapping_add(1);
                    let (mut a, mut z) = (at, at);
                    while a > 0 && dir.ooo[a].2[0] & 2 == 0 && joined(&dir.ooo[a - 1..=a]) { a -= 1; }
                    while z + 1 < dir.ooo.len() && dir.ooo[z].2[0] & 1 == 0 && joined(&dir.ooo[z..=z + 1]) { z += 1; }
                    if dir.ooo[a].2[0] & 2 != 0 && dir.ooo[z].2[0] & 1 != 0 {
                        let segs: Box<[Seg]> = dir.ooo.drain(a..=z).map(|p| p.1).collect();
                        self.pdus.push(Pdu { pkt: x.pkt, off: 0, len: segs.iter().map(|s| s.len).sum(), segs: Some(segs), meta: None, dir: d, proto: None });
                    }
                }
            }
            o += l + 3 & !3;
        }
    }

    fn choose(&mut self, x: &Feed) {
        if self.proto.is_some() || self.tries >= 12 { return; }
        self.tries += 1;
        if let Some(p) = REG.pick(self.kind, x.f.sport, x.f.dport, x.data) {
            self.proto = Some(p);
            self.decoder = p.decoder.map(|d| d());
        }
    }

    fn analyze(&mut self, d: u8, x: &Feed) -> TcpAn {
        let f = &x.f;
        let (syn, fin, rst, ack) = (f.flags & 2 != 0, f.flags & 1 != 0, f.flags & 4 != 0, f.flags & 16 != 0);
        let len = f.wire_len;
        let seg = len + syn as u32 + fin as u32;
        let end = f.seq.wrapping_add(seg);
        let mut r = TcpAn { dir: d, acks: u32::MAX, ..Default::default() };
        let (lo, hi) = self.dirs.split_at_mut(1);
        let (me, peer) = if d == 0 { (&mut lo[0], &mut hi[0]) } else { (&mut hi[0], &mut lo[0]) };

        if syn { me.isn = Some(f.seq); me.wscale = f.wscale; self.completeness |= if ack { 2 } else { 1 }; }
        else { me.isn.get_or_insert(f.seq.wrapping_sub(1)); }
        if ack && !syn { if len == 0 { self.completeness |= 4; } peer.isn.get_or_insert(f.ack.wrapping_sub(1)); }
        if len > 0 { self.completeness |= 8; }
        if fin { self.completeness |= 16; }
        if rst { self.completeness |= 32; }
        if syn && !ack { self.syn = Some((x.pkt, x.ts)); }
        else if ack && !syn && d == 0 && self.irtt.is_none() && self.completeness & 3 == 3 { if let Some((_, t)) = self.syn { self.irtt = Some(x.ts - t); } }

        let shift = if syn { 0 } else if me.wscale.is_some() && peer.wscale.is_some() { me.wscale.unwrap().min(14) } else { 0 };
        r.win = (f.win as u32) << shift;

        if !rst {
            if f.win == 0 && !syn && !fin { r.flags |= an::ZERO_WIN; }
            if let Some(next) = me.next {
                if seg == 1 && len == 1 && f.seq == next && peer.last_ack.is_some() && peer.last_win == 0 { r.flags |= an::PROBE; }
                else if len <= 1 && !syn && !fin && f.seq == next.wrapping_sub(1) { r.flags |= an::KEEPALIVE; }
                else if seg > 0 && lt(next, f.seq) { r.flags |= an::LOST; }
                else if seg > 0 && lt(f.seq, next) {
                    let acked = peer.last_ack.is_some_and(|a| !lt(a, end));
                    r.flags |= if acked && len > 0 { an::RETRANS | an::SPURIOUS }
                        else if peer.dups >= 2 && peer.last_ack == Some(f.seq) && x.ts - peer.last_ts < 20_000_000 { an::RETRANS | an::FAST_RETRANS }
                        else if me.unacked.iter().any(|u| u.0 == end) { an::RETRANS }
                        else if x.ts - me.last_ts < self.irtt.unwrap_or(3_000_000).max(1) && !syn { an::OOO }
                        else { an::RETRANS };
                }
            }
            if ack {
                if let Some(pn) = peer.next { if lt(pn, f.ack) { r.flags |= an::ACK_LOST; peer.next = Some(f.ack); } }
                if seg == 0 && me.last_ack == Some(f.ack) {
                    let peer_probe = peer.dup_frame == u32::MAX - 1;
                    if peer_probe { r.flags |= if f.win == 0 { an::PROBE_ACK } else { an::KEEPALIVE_ACK }; }
                    else if f.win == me.last_win && peer.next.is_some_and(|n| n != f.ack) {
                        me.dups += 1; r.flags |= an::DUP_ACK; r.dup_num = me.dups; r.acks = me.dup_frame;
                    } else if f.win != me.last_win && me.next == Some(f.seq) { r.flags |= an::WIN_UPDATE; }
                } else if me.last_ack != Some(f.ack) { me.dups = 0; }
                if r.flags & an::DUP_ACK == 0 {
                    while let Some(&(e, p, t)) = peer.unacked.front() {
                        if lt(f.ack, e) { break; }
                        if e == f.ack { r.acks = p; r.ack_rtt = (x.ts - t).clamp(0, u32::MAX as i64) as u32; }
                        peer.unacked.pop_front();
                    }
                }
            }
        }
        // `dup_frame` doubles as a marker that the last segment was a keep-alive or probe.
        me.dup_frame = if r.flags & (an::KEEPALIVE | an::PROBE) != 0 { u32::MAX - 1 }
            else if ack && (me.last_ack != Some(f.ack) || me.dup_frame >= u32::MAX - 1) { x.pkt } else { me.dup_frame };
        if seg > 0 && r.flags & (an::KEEPALIVE | an::PROBE) == 0 {
            if me.next.is_none_or(|n| lt(n, end)) { me.next = Some(end); }
            if me.unacked.len() < 4096 { me.unacked.push_back((end, x.pkt, x.ts)); }
            if let (Some(n), Some(a)) = (me.next, peer.last_ack) {
                r.in_flight = n.wrapping_sub(a);
                let sh = if me.wscale.is_some() && peer.wscale.is_some() { peer.wscale.unwrap().min(14) } else { 0 };
                let w = (peer.last_win as u32) << sh;
                if r.in_flight == w && w > 0 && !syn && len > 0 { r.flags |= an::WIN_FULL; }
                if r.in_flight > 1 << 30 { r.in_flight = 0; }
            } else { r.in_flight = seg; }
        } else if me.next.is_none() { me.next = Some(f.seq); }
        if ack { me.last_ack = Some(f.ack); }
        me.last_win = f.win;
        me.last_ts = x.ts;
        if fin || rst { me.fin = true; }
        r
    }

    fn reassemble(&mut self, d: u8, x: &Feed, keys: &KeyLog) {
        let di = d as usize;
        let seq = x.f.seq.wrapping_add((x.f.flags & 2 != 0) as u32);
        let mut data = x.data;
        if x.f.flags & 2 != 0 { self.dirs[di].rnext = Some(seq); }
        if !data.is_empty() {
            let next = *self.dirs[di].rnext.get_or_insert(seq);
            let mut skip = 0;
            if lt(seq, next) {
                skip = next.wrapping_sub(seq) as usize;
                if skip >= data.len() { return; } // pure retransmission
                data = &data[skip..];
            }
            let seq = seq.wrapping_add(skip as u32);
            let s = Seg { pkt: x.pkt, off: x.f.pay_off + skip as u32, len: data.len() as u32 };
            if lt(next, seq) {
                let dir = &mut self.dirs[di];
                dir.ooo_bytes += data.len();
                dir.ooo.push((seq, s, data.into()));
                // The gap is not going to be filled: resynchronise.
                if dir.ooo.len() > 512 || dir.ooo_bytes > 4 << 20 { self.resync(d, x, keys); }
                return;
            }
            self.accept(d, x, s, data, keys);
            // Data cut short by the snap length leaves a hole we can only step over.
            let end = seq.wrapping_add(x.f.wire_len.saturating_sub(skip as u32));
            self.dirs[di].rnext = Some(end);
            if (data.len() as u32) < x.f.wire_len.saturating_sub(skip as u32) { self.flush(d, x, keys); self.drop_pend(di); }
            self.drain(d, x, keys);
        }
        if x.f.flags & 5 != 0 {
            if !self.dirs[di].ooo.is_empty() { self.resync(d, x, keys); }
            self.flush(d, x, keys);
        }
    }
    /// Emits an unfinished message whose remaining bytes will never come, if its decoder wants it.
    fn flush(&mut self, d: u8, x: &Feed, keys: &KeyLog) {
        let di = d as usize;
        if self.dirs[di].pend.is_empty() { return; }
        let mut cx = FrameCx { dir: d, pkt: x.pkt, ts: x.ts, datagram: false, ports: (x.f.sport, x.f.dport), keys, meta: Meta::default(), switch: None };
        if !self.decoder.as_mut().is_some_and(|c| c.finish_with(d, &mut cx)) { return; }
        let dir = &mut self.dirs[di];
        let segs = std::mem::take(&mut dir.pend_segs);
        let len = dir.pend.len() as u32;
        dir.pend.clear(); dir.need = 0;
        self.pdus.push(Pdu { pkt: x.pkt, off: 0, len, segs: Some(segs.into()), meta: cx.meta.boxed(), dir: d, proto: self.proto });
    }
    fn drop_pend(&mut self, di: usize) { let d = &mut self.dirs[di]; d.pend.clear(); d.pend_segs.clear(); d.need = 0; }
    fn drain(&mut self, d: u8, x: &Feed, keys: &KeyLog) {
        let di = d as usize;
        while let Some(i) = { let n = self.dirs[di].rnext.unwrap_or(0); self.dirs[di].ooo.iter().position(|o| !lt(n, o.0)) } {
            let (seq, mut s, b) = self.dirs[di].ooo.swap_remove(i);
            self.dirs[di].ooo_bytes -= b.len();
            let skip = self.dirs[di].rnext.unwrap().wrapping_sub(seq) as usize;
            if skip >= b.len() { continue; }
            s.off += skip as u32; s.len -= skip as u32;
            self.accept(d, x, s, &b[skip..], keys);
            self.dirs[di].rnext = Some(seq.wrapping_add(b.len() as u32));
        }
    }
    fn resync(&mut self, d: u8, x: &Feed, keys: &KeyLog) {
        let di = d as usize;
        while !self.dirs[di].ooo.is_empty() {
            self.flush(d, x, keys); self.drop_pend(di);
            let base = self.dirs[di].rnext.unwrap_or(0);
            let m = self.dirs[di].ooo.iter().map(|o| o.0).min_by_key(|s| s.wrapping_sub(base)).unwrap();
            self.dirs[di].rnext = Some(m);
            self.drain(d, x, keys);
        }
    }

    /// In-order bytes: split them into messages. Messages are reported in packet `x.pkt`.
    fn accept(&mut self, d: u8, x: &Feed, s: Seg, data: &[u8], keys: &KeyLog) {
        let di = d as usize;
        if self.proto.is_none() {
            if self.tries >= 12 { return; }
            self.tries += 1;
            match REG.pick(self.kind, x.f.sport, x.f.dport, data) {
                Some(p) => { self.proto = Some(p); self.decoder = p.decoder.map(|c| c()); }
                None => return,
            }
        }
        let here = s.pkt == x.pkt;
        if self.dirs[di].pend.is_empty() && here {
            let used = self.split(d, x, data, keys, |o, l| (s.off + o, l, None));
            if used < data.len() {
                let dir = &mut self.dirs[di];
                dir.pend.extend_from_slice(&data[used..]);
                dir.pend_segs.push(Seg { pkt: s.pkt, off: s.off + used as u32, len: (data.len() - used) as u32 });
            }
            return;
        }
        let dir = &mut self.dirs[di];
        dir.pend.extend_from_slice(data);
        dir.pend_segs.push(s);
        if dir.need != 0 && dir.pend.len() < dir.need { return; }
        if dir.pend.len() > MAX_PEND { self.drop_pend(di); return; }
        let buf = std::mem::take(&mut dir.pend);
        let segs = std::mem::take(&mut dir.pend_segs);
        let used = self.split(d, x, &buf, keys, |o, l| {
            let v = slice_segs(&segs, o, l);
            if v.len() == 1 && v[0].pkt == x.pkt { (v[0].off, l, None) } else { (0, l, Some(v.into())) }
        });
        let dir = &mut self.dirs[di];
        if used < buf.len() {
            dir.pend_segs = slice_segs(&segs, used as u32, (buf.len() - used) as u32);
            if used == 0 { dir.pend = buf; } else { dir.pend.extend_from_slice(&buf[used..]); }
        }
    }

    fn split(&mut self, d: u8, x: &Feed, data: &[u8], keys: &KeyLog, loc: impl Fn(u32, u32) -> (u32, u32, Option<Box<[Seg]>>)) -> usize {
        let mut o = 0;
        self.dirs[d as usize].need = 0;
        while o < data.len() {
            let rest = &data[o..];
            let Some(p) = self.proto else { return data.len() };
            let mut cx = FrameCx { dir: d, pkt: x.pkt, ts: x.ts, datagram: false, ports: (x.f.sport, x.f.dport), keys, meta: Meta::default(), switch: None };
            let r = match (&mut self.decoder, p.frame) {
                (Some(c), _) => c.frame(rest, &mut cx),
                (None, Some(f)) => f(rest),
                _ => Frame::Pdu(rest.len()),
            };
            match r {
                Frame::Pdu(n) if n > 0 && n <= rest.len() => {
                    let (off, len, segs) = loc(o as u32, n as u32);
                    let m = cx.meta;
                    let meta = (!(m.kv.is_empty() && m.headers.is_empty() && m.inner.is_empty())).then(|| Box::new(m));
                    self.pdus.push(Pdu { pkt: x.pkt, off, len, segs, meta, dir: d, proto: Some(p) });
                    o += n;
                }
                Frame::Need(n) | Frame::Pdu(n) if n <= MAX_PEND => { self.dirs[d as usize].need = n; return o; }
                _ => {
                    if !self.forced && self.pdus.is_empty() { self.proto = None; self.decoder = None; }
                    return data.len();
                }
            }
            if let Some(s) = cx.switch { self.proto = Some(s); self.decoder = s.decoder.map(|c| c()); }
        }
        o
    }
}

/// The part of `segs` covering bytes `off..off+len` of their concatenation.
fn slice_segs(segs: &[Seg], off: u32, len: u32) -> Vec<Seg> {
    let (mut pos, end, mut out) = (0u32, off + len, vec![]);
    for s in segs {
        let (a, b) = (pos.max(off), (pos + s.len).min(end));
        if a < b { out.push(Seg { pkt: s.pkt, off: s.off + (a - pos), len: b - a }); }
        pos += s.len;
        if pos >= end { break; }
    }
    out
}
