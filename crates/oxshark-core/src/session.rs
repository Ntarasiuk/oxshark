//! A loaded or growing capture: packet index, conversation tables and random-access dissection.
use crate::capture::*;
use crate::dissect::*;
use crate::field::Field;
use crate::stream::*;
use crate::tls_keys::KeyLog;
use anyhow::Result;
use bumpalo::Bump;
use hashbrown::{HashMap, HashSet};
use rayon::prelude::*;
use std::path::Path;
use std::sync::Arc;

pub const NO_FLOW: u32 = u32::MAX;

#[derive(Clone, Debug)]
pub struct DecodeAs { pub kind: Kind, pub port: u16, pub proto: String }

#[derive(Clone, Debug, Default)]
pub struct Prefs {
    pub decode_as: Vec<DecodeAs>,
    pub keylog: Option<std::path::PathBuf>,
    pub absolute_seq: bool,
    pub verify_checksums: bool,
}

/// What the index phase learns from one packet.
type Rec = ([Option<FlowRec>; 2], Option<FragRec>, Option<Arc<[u8]>>, Option<Box<Echo>>);

/// Everything dissectors may look up. Read-only while dissecting.
#[derive(Default)]
pub struct Tables {
    pub chunks: Vec<Arc<Chunk>>,
    pub pkts: Vec<PktMeta>,
    pub side: Side,
    pub flow: Vec<u32>,
    /// Second (inner) transport stream of tunnelled packets.
    pub flow2: HashMap<u32, u32>,
    pub streams: Vec<Stream>,
    /// Packet that completes an IP datagram -> its fragments in order.
    pub defrag: HashMap<u32, Box<[Seg]>>,
    /// Fragment -> packet in which the datagram was reassembled.
    pub frag_in: HashMap<u32, u32>,
    /// Ping request <-> reply, both ways.
    pub echo: HashMap<u32, u32>,
    /// Protocol and Info supplied by another engine.
    pub rows: HashMap<u32, (&'static str, String)>,
    /// Transport payloads that do not sit contiguously in the frame.
    pub owned: HashMap<u32, Arc<[u8]>>,
    pub names: HashMap<Addr, String>,
    pub keys: KeyLog,
    pub prefs: Prefs,
    pub ignored: HashSet<u32>,
}

impl Tables {
    #[inline] pub fn frame(&self, i: u32) -> &[u8] {
        let m = &self.pkts[i as usize];
        &self.chunks[m.chunk as usize][m.off as usize..m.off as usize + m.cap as usize]
    }
    pub fn lens(&self, i: u32) -> (u32, u32) { self.pkts.get(i as usize).map_or((0, 0), |m| (m.cap, m.len)) }
    /// Type and private enterprise number of a pcapng custom block.
    pub fn custom_block(&self, i: u32) -> Option<(u32, u32)> {
        let m = self.pkts.get(i as usize).filter(|m| m.iface == crate::capture::CUSTOM)?;
        let h: &[u8; 12] = self.chunks[m.chunk as usize].get((m.off as usize).checked_sub(12)?..)?.first_chunk()?;
        let g = |o: usize, le: bool| { let a = h[o..o + 4].try_into().unwrap(); if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) } };
        let le = g(4, true) == m.cap + 16;
        Some((g(0, le), g(8, le)))
    }
    pub fn link(&self, i: u32) -> u16 { self.pkts.get(i as usize).and_then(|m| if m.iface >= crate::capture::RECORD { return Some(m.iface) } else { self.side.ifaces.get(m.iface as usize).map(|i| i.link) }).unwrap_or(1) }
    pub fn first_ts(&self) -> i64 { self.pkts.first().map_or(0, |m| m.ts) }
    /// Stream of the `nth` transport layer in a packet.
    pub fn stream_id(&self, pkt: u32, nth: usize) -> Option<u32> {
        let s = match nth { 0 => *self.flow.get(pkt as usize)?, 1 => *self.flow2.get(&pkt)?, _ => return None };
        (s != NO_FLOW).then_some(s)
    }
    pub fn seg_bytes(&self, s: &Seg) -> &[u8] {
        let d: &[u8] = if self.owned.is_empty() { self.frame(s.pkt) } else { match self.owned.get(&s.pkt) { Some(o) => o, None => self.frame(s.pkt) } };
        d.get(s.off as usize..(s.off + s.len) as usize).unwrap_or(&[])
    }
    pub fn gather(&self, segs: &[Seg], out: &mut Vec<u8>) { for s in segs { out.extend_from_slice(self.seg_bytes(s)); } }
    /// Fragments always live in the frame itself, never in `owned`.
    pub fn gather_frags(&self, segs: &[Seg], out: &mut Vec<u8>) {
        for s in segs { out.extend_from_slice(self.frame(s.pkt).get(s.off as usize..(s.off + s.len) as usize).unwrap_or(&[])); }
    }
    pub fn pdu_bytes(&self, p: &Pdu) -> Vec<u8> {
        let mut v = Vec::with_capacity(p.len as usize);
        match &p.segs { Some(s) => self.gather(s, &mut v), None => self.gather(&[Seg { pkt: p.pkt, off: p.off, len: p.len }], &mut v) }
        v
    }

    /// Dissects packet `i` into `cx`, which is reset first.
    pub fn dissect<'a>(&'a self, cx: &mut Cx<'a>, i: u32) {
        cx.reset();
        cx.pkt = i;
        let d = self.frame(i);
        cx.sources.push(("Frame", d));
        crate::proto::frame::dissect(cx, Buf::new(d));
        if !self.rows.is_empty() && cx.wants_info() { if let Some((p, x)) = self.rows.get(&i) { cx.protocol = p; cx.info.clone_from(x); } }
    }
    /// Runs `f` on one fully dissected packet.
    pub fn with<T>(&self, i: u32, mode: Mode, f: impl FnOnce(&Cx) -> T) -> T {
        let a = Bump::new();
        let mut cx = Cx::new(&a, self, mode);
        self.dissect(&mut cx, i);
        f(&cx)
    }
    /// Dissects `ids` in parallel and folds per-thread state in packet order.
    pub fn scan<T: Send, F>(&self, ids: &[u32], mode: Mode, interest: Option<&[&'static Field]>, stop_l4: bool, make: impl Fn() -> T + Sync, f: F) -> Vec<T>
    where F: for<'x> Fn(&mut T, &Cx<'x>) + Sync {
        ids.par_chunks(1024).map(|c| {
            let mut st = make();
            let a = Bump::with_capacity(1 << 16);
            let mut cx = Cx::new(&a, self, mode);
            cx.interest = interest; cx.stop_l4 = stop_l4;
            for &i in c { self.dissect(&mut cx, i); f(&mut st, &cx); }
            st
        }).collect()
    }
    pub fn all(&self) -> Vec<u32> { (0..self.pkts.len() as u32).collect() }
    pub fn name_of(&self, a: Addr) -> Option<&str> { self.names.get(&a).map(|s| s.as_str()) }
}

#[derive(Default)]
struct Frags { parts: Vec<(u32, Seg)>, end: Option<u32> }
#[derive(PartialEq, Eq, Hash, Clone, Copy)]
struct Key(Kind, (Addr, u16), (Addr, u16));

pub struct Session {
    pub t: Tables,
    parser: Option<Parser>,
    lookup: HashMap<Key, u32>,
    frags: HashMap<(Addr, Addr, u32, u8), Frags>,
    /// Pings still waiting for a reply.
    pings: HashMap<(Addr, Addr, u32), u32>,
    counts: [u32; 3],
}

impl Default for Session { fn default() -> Self { Session::empty(Prefs::default()) } }

const BATCH: usize = 1 << 17;

impl Session {
    pub fn empty(prefs: Prefs) -> Session {
        let mut t = Tables { prefs, ..Default::default() };
        if let Some(k) = &t.prefs.keylog { if let Ok(s) = std::fs::read_to_string(k) { t.keys.parse(&s); } }
        Session { t, parser: None, lookup: HashMap::new(), frags: HashMap::new(), pings: HashMap::new(), counts: [0; 3] }
    }
    /// Opens a file without indexing it; call [`Session::load_batch`] until it returns false.
    pub fn open(path: &Path, prefs: Prefs) -> Result<Session> {
        let (chunk, info) = crate::capture::open(path)?;
        Self::from_chunk(chunk, info, prefs)
    }
    pub fn from_bytes(data: Vec<u8>, prefs: Prefs) -> Result<Session> {
        let info = FileInfo { size: data.len() as u64, ..Default::default() };
        let mut s = Self::from_chunk(Chunk::Vec(data), info, prefs)?;
        while s.load_batch() {}
        Ok(s)
    }
    fn from_chunk(chunk: Chunk, info: FileInfo, prefs: Prefs) -> Result<Session> {
        let mut s = Session::empty(prefs);
        s.t.side.info = info;
        s.parser = Some(Parser::new(&chunk, &mut s.t.side)?);
        s.t.chunks.push(Arc::new(chunk));
        Ok(s)
    }
    pub fn load(path: &Path, prefs: Prefs) -> Result<Session> {
        let mut s = Self::open(path, prefs)?;
        while s.load_batch() {}
        Ok(s)
    }
    /// Fraction of the file parsed so far.
    pub fn progress(&self) -> f32 {
        match (&self.parser, self.t.chunks.first()) { (Some(p), Some(c)) if !c.is_empty() => p.progress() as f32 / c.len() as f32, _ => 1.0 }
    }
    pub fn load_batch(&mut self) -> bool {
        let Some(p) = &mut self.parser else { return false };
        let start = self.t.pkts.len();
        let c = self.t.chunks[0].clone();
        p.next(&c, 0, &mut self.t.pkts, BATCH, start as u32, &mut self.t.side);
        self.take_side();
        let n = self.t.pkts.len() - start;
        self.index(start);
        if n < BATCH { self.parser = None; }
        n == BATCH
    }
    fn take_side(&mut self) {
        for s in self.t.side.secrets.drain(..) { self.t.keys.parse(&s); }
        for (a, n) in self.t.side.names.drain(..) {
            let k = match a.len() { 4 => Addr::V4(a.try_into().unwrap()), _ => Addr::V6(a.try_into().unwrap()) };
            self.t.names.insert(k, n);
        }
    }
    /// Appends live packets; `metas[..].off` are offsets into `data`.
    pub fn append(&mut self, data: Vec<u8>, metas: &[PktMeta]) {
        let start = self.t.pkts.len();
        // Coalesce small batches so the chunk table stays short.
        let last = self.t.chunks.len().wrapping_sub(1);
        let (ci, base) = match self.t.chunks.last_mut().and_then(Arc::get_mut) {
            Some(Chunk::Vec(v)) if v.len() + data.len() <= v.capacity() => { let b = v.len(); v.extend_from_slice(&data); (last, b) }
            _ => {
                let mut v = Vec::with_capacity((64 << 20).max(data.len())); v.extend_from_slice(&data);
                self.t.chunks.push(Arc::new(Chunk::Vec(v))); (self.t.chunks.len() - 1, 0)
            }
        };
        self.t.pkts.extend(metas.iter().map(|m| PktMeta { off: m.off + base as u64, chunk: ci as u16, ..*m }));
        self.index(start);
    }
    /// Re-runs all analysis, for example after changing keys or decode-as rules.
    pub fn reindex(&mut self, prefs: Prefs) {
        let t = &mut self.t;
        t.prefs = prefs;
        if let Some(k) = &t.prefs.keylog { if let Ok(s) = std::fs::read_to_string(k) { t.keys.parse(&s); } }
        t.flow.clear(); t.flow2.clear(); t.streams.clear(); t.defrag.clear(); t.frag_in.clear(); t.owned.clear();
        t.echo.clear(); self.pings.clear(); self.lookup.clear(); self.frags.clear(); self.counts = [0; 3];
        let n = t.pkts.len();
        let all = std::mem::take(&mut t.pkts);
        // Same batching as the first load, to bound peak memory.
        let mut i = 0;
        while i < n { let e = (i + BATCH).min(n); self.t.pkts.extend_from_slice(&all[i..e]); self.index(i); i = e; }
    }

    fn index(&mut self, start: usize) {
        let n = self.t.pkts.len();
        fn one<'a>(t: &'a Tables, cx: &mut Cx<'a>, i: u32) -> Rec {
            t.dissect(cx, i);
            let own = cx.flows.iter().flatten().last().filter(|f| f.pay_src != 0).and_then(|f| cx.sources.get(f.pay_src as usize)).map(|s| Arc::from(s.1));
            (cx.flows, cx.frag, own, cx.echo.take())
        }
        let t = &self.t;
        let blocks: Vec<Vec<Rec>> = (0..(n - start).div_ceil(2048)).into_par_iter().map(|c| {
            let a = Bump::new();
            let mut cx = Cx::new(&a, t, Mode::Index);
            (start + c * 2048..(start + c * 2048 + 2048).min(n)).map(|i| one(t, &mut cx, i as u32)).collect()
        }).collect();
        let mut recs: Vec<Rec> = Vec::with_capacity(n - start);
        for b in blocks { recs.extend(b); }

        let mut work: Vec<(u32, u32, bool, bool)> = Vec::with_capacity(n - start);
        self.t.flow.reserve(n - start);
        for k in 0..recs.len() {
            let pkt = (start + k) as u32;
            if let Some(fr) = recs[k].1 {
                if self.add_frag(pkt, fr) {
                    let a = Bump::new();
                    recs[k] = one(&self.t, &mut Cx::new(&a, &self.t, Mode::Index), pkt);
                }
            }
            if let Some(e) = recs[k].3.take() {
                if !e.reply { self.pings.insert((e.src, e.dst, e.id), pkt); }
                else if let Some(q) = self.pings.remove(&(e.dst, e.src, e.id)) { self.t.echo.insert(q, pkt); self.t.echo.insert(pkt, q); }
            }
            if let Some(o) = recs[k].2.take() { self.t.owned.insert(pkt, o); }
            let mut ids = [NO_FLOW; 2];
            for (j, f) in recs[k].0.iter().enumerate() {
                let Some(f) = f else { continue };
                let (x, y) = ((f.src, f.sport), (f.dst, f.dport));
                let key = if x <= y { Key(f.kind, x, y) } else { Key(f.kind, y, x) };
                let ts = self.t.pkts[pkt as usize].ts;
                let prefs = &self.t.prefs;
                let forced = || prefs.decode_as.iter().find(|d| d.kind == f.kind && (d.port == f.sport || d.port == f.dport)).and_then(|d| REG.by_name.get(d.proto.as_str()).copied());
                let mut reused = false;
                let id = match self.lookup.get(&key) {
                    // Only SYNs can reuse ports; checking them needs the previous state, which a batch may not have fed yet.
                    Some(&id) if !(f.kind == Kind::Tcp && f.flags & 0x12 == 2) => id,
                    Some(&id) if !self.syn_differs(id, f, &work, &recs, start) => id,
                    old => {
                        reused = old.is_some();
                        let id = self.t.streams.len() as u32;
                        let c = &mut self.counts[f.kind as usize];
                        self.t.streams.push(Stream::new(*c, f, ts, forced()));
                        *c += 1;
                        self.lookup.insert(key, id);
                        id
                    }
                };
                ids[j] = id;
                work.push((id, pkt, j == 1, reused));
            }
            self.t.flow.push(ids[0]);
            if ids[1] != NO_FLOW { self.t.flow2.insert(pkt, ids[1]); }
        }
        // Feed each stream its packets in order, streams in parallel.
        work.par_sort_by_key(|w| ((w.0 as u64) << 32) | w.1 as u64);
        let mut streams = std::mem::take(&mut self.t.streams);
        {
            let mut jobs: Vec<(&mut Stream, &[(u32, u32, bool, bool)])> = vec![];
            let (mut rest, mut base): (&mut [Stream], u32) = (&mut streams, 0);
            for run in work.chunk_by(|a, b| a.0 == b.0) {
                let (_, tail) = rest.split_at_mut((run[0].0 - base) as usize);
                let (s, tail) = tail.split_first_mut().unwrap();
                rest = tail; base = run[0].0 + 1;
                jobs.push((s, run));
            }
            let t = &self.t;
            jobs.into_par_iter().for_each(|(s, run)| for w in run {
                let f = recs[w.1 as usize - start].0[w.2 as usize].unwrap();
                let m = &t.pkts[w.1 as usize];
                let data = if f.pay_src == 0 { t.frame(w.1).get(f.pay_off as usize..(f.pay_off + f.pay_len) as usize) } else { t.owned.get(&w.1).and_then(|o| o.get(f.pay_off as usize..(f.pay_off + f.pay_len) as usize)) };
                let x = Feed { pkt: w.1, ts: m.ts, wire: m.len, f, data: data.unwrap_or(&[]) };
                if cfg!(debug_assertions) { s.feed(&x, &t.keys, w.3); }
                else if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.feed(&x, &t.keys, w.3))).is_err() { s.poison(w.1); }
            });
        }
        self.t.streams = streams;
    }

    /// Whether a SYN starts a new conversation on known endpoints, considering packets still queued in this batch.
    fn syn_differs(&self, id: u32, f: &FlowRec, work: &[(u32, u32, bool, bool)], recs: &[Rec], start: usize) -> bool {
        let s = &self.t.streams[id as usize];
        if s.is_reuse(f) { return true; }
        let known = s.isn(s.dir_of(f.src, f.sport)).is_some();
        work.iter().rev().take(4096).filter(|w| w.0 == id).filter_map(|w| recs[w.1 as usize - start].0[w.2 as usize])
            .find(|p| p.flags & 4 != 0 || !known && p.src == f.src && p.sport == f.sport && p.flags & 2 != 0).is_some_and(|p| p.flags & 4 != 0 || p.seq != f.seq)
    }

    fn add_frag(&mut self, pkt: u32, f: FragRec) -> bool {
        let key = (f.src, f.dst, f.id, f.proto);
        let e = self.frags.entry(key).or_default();
        if !f.more { e.end = Some(f.off + f.len); }
        e.parts.push((f.off, Seg { pkt, off: f.frame_off, len: f.len }));
        let Some(end) = e.end else { return false };
        e.parts.sort_by_key(|p| p.0);
        let (mut pos, mut out) = (0, vec![]);
        for (o, s) in &e.parts {
            if *o > pos { return false; }
            let skip = pos - o;
            if skip < s.len { out.push(Seg { pkt: s.pkt, off: s.off + skip, len: s.len - skip }); pos = o + s.len; }
        }
        if pos < end { return false; }
        for (_, s) in &e.parts { self.t.frag_in.insert(s.pkt, pkt); }
        self.t.defrag.insert(pkt, out.into());
        self.frags.remove(&key);
        true
    }
}
