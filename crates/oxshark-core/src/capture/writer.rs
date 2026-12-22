//! pcap and pcapng writers.
use super::Iface;
use anyhow::{bail, Context, Result};
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format { Pcap, PcapNano, Pcapng }
impl Format {
    pub fn parse(s: &str) -> Option<Format> { Some(match s { "pcap" => Format::Pcap, "nsecpcap" | "pcap-nano" => Format::PcapNano, "pcapng" => Format::Pcapng, _ => return None }) }
    /// Chosen from a file name; pcapng unless the extension says otherwise.
    pub fn from_path(p: &std::path::Path) -> Format {
        let s = p.to_string_lossy();
        let s = s.trim_end_matches(".gz").trim_end_matches(".zst");
        if s.ends_with(".pcap") || s.ends_with(".cap") || s.ends_with(".dmp") { Format::Pcap } else { Format::Pcapng }
    }
}

pub struct Writer<W: Write> { w: W, fmt: Format, ifaces: Vec<Iface>, pub written: u64 }
impl<W: Write> Writer<W> {
    pub fn new(mut w: W, fmt: Format, ifaces: &[Iface]) -> Result<Self> {
        let mut n = 24;
        match fmt {
            Format::Pcapng => {
                let mut o = vec![];
                opt(&mut o, 4, concat!("oxshark ", env!("CARGO_PKG_VERSION")).as_bytes());
                let mut b = vec![]; b.extend(0x1a2b3c4du32.to_le_bytes()); b.extend(1u16.to_le_bytes()); b.extend(0u16.to_le_bytes()); b.extend((-1i64).to_le_bytes()); b.extend(o); b.extend([0; 4]);
                n = block(&mut w, 0x0a0d0d0a, &b)?;
                for i in ifaces {
                    let mut b = vec![]; b.extend(i.link.to_le_bytes()); b.extend([0, 0]); b.extend(i.snaplen.to_le_bytes());
                    if !i.name.is_empty() { opt(&mut b, 2, i.name.as_bytes()); }
                    if !i.desc.is_empty() { opt(&mut b, 3, i.desc.as_bytes()); }
                    if !i.filter.is_empty() { let mut f = vec![0]; f.extend(i.filter.as_bytes()); opt(&mut b, 11, &f); }
                    if !i.os.is_empty() { opt(&mut b, 12, i.os.as_bytes()); }
                    opt(&mut b, 9, &[9]); b.extend([0; 4]);
                    n += block(&mut w, 1, &b)?;
                }
            }
            _ => {
                let link = ifaces.first().map_or(1, |i| i.link);
                if ifaces.iter().any(|i| i.link != link) { bail!("the packets use several link types; save as pcapng instead"); }
                let snap = ifaces.iter().map(|i| i.snaplen).max().unwrap_or(0);
                w.write_all(&if fmt == Format::PcapNano { 0xa1b23c4du32 } else { 0xa1b2c3d4 }.to_le_bytes())?;
                w.write_all(&2u16.to_le_bytes())?; w.write_all(&4u16.to_le_bytes())?; w.write_all(&[0; 8])?;
                w.write_all(&if snap == 0 { 262144 } else { snap }.to_le_bytes())?; w.write_all(&(link as u32).to_le_bytes())?;
            }
        }
        Ok(Writer { w, fmt, ifaces: ifaces.to_vec(), written: n })
    }
    /// Copies a pcapng record that is not a packet. Other formats cannot hold it, so it is left out.
    fn record(&mut self, t: &crate::Tables, i: u32) -> Result<()> {
        if self.fmt != Format::Pcapng { return Ok(()); }
        let (d, m) = (t.frame(i), &t.pkts[i as usize]);
        let (ty, mut b) = match (m.iface, t.custom_block(i)) { (super::CUSTOM, Some((ty, pen))) => (ty, pen.to_le_bytes().to_vec()), (super::JOURNAL, _) => (9, vec![]), _ => return Ok(()) };
        b.extend(d); while b.len() % 4 != 0 { b.push(0); }
        self.written += block(&mut self.w, ty, &b)?;
        Ok(())
    }
    /// Writes packet `i` of `t`, renumbering its interface by `base`.
    pub fn copy(&mut self, t: &crate::Tables, i: u32, base: u16) -> Result<()> {
        let m = &t.pkts[i as usize];
        if m.iface >= super::RECORD { return self.record(t, i); }
        self.packet(m.ts, base + m.iface, m.len, t.frame(i), t.side.comments.get(&i).map_or(&[], |c| c))
    }
    pub fn packet(&mut self, ts: i64, iface: u16, len: u32, data: &[u8], comments: &[String]) -> Result<()> {
        if self.fmt == Format::Pcapng {
            let mut h = Vec::with_capacity(32 + data.len());
            let t = ts as u64;
            h.extend((iface as u32).min(self.ifaces.len().saturating_sub(1) as u32).to_le_bytes());
            h.extend(((t >> 32) as u32).to_le_bytes()); h.extend((t as u32).to_le_bytes());
            h.extend((data.len() as u32).to_le_bytes()); h.extend(len.to_le_bytes()); h.extend(data);
            while h.len() % 4 != 0 { h.push(0); }
            if !comments.is_empty() { for c in comments { opt(&mut h, 1, c.as_bytes()); } h.extend([0; 4]); }
            self.written += block(&mut self.w, 6, &h)?;
        } else {
            let (s, n) = (ts.div_euclid(1_000_000_000), ts.rem_euclid(1_000_000_000));
            let mut h = [0u8; 16];
            h[..4].copy_from_slice(&(s as u32).to_le_bytes());
            h[4..8].copy_from_slice(&(if self.fmt == Format::PcapNano { n } else { n / 1000 } as u32).to_le_bytes());
            h[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes()); h[12..].copy_from_slice(&len.to_le_bytes());
            self.w.write_all(&h)?; self.w.write_all(data)?;
            self.written += 16 + data.len() as u64;
        }
        Ok(())
    }
    /// Embeds TLS secrets so the file decrypts on its own (pcapng only).
    pub fn secrets(&mut self, keylog: &str) -> Result<()> {
        if self.fmt != Format::Pcapng { bail!("only pcapng can carry decryption secrets"); }
        let mut b = vec![]; b.extend(0x544c534bu32.to_le_bytes()); b.extend((keylog.len() as u32).to_le_bytes()); b.extend(keylog.as_bytes());
        while b.len() % 4 != 0 { b.push(0); }
        self.written += block(&mut self.w, 10, &b)?;
        Ok(())
    }
    pub fn flush(&mut self) -> Result<()> { self.w.flush()?; Ok(()) }
    pub fn into_inner(self) -> W { self.w }
}
fn opt(b: &mut Vec<u8>, code: u16, v: &[u8]) {
    b.extend(code.to_le_bytes()); b.extend((v.len().min(65535) as u16).to_le_bytes()); b.extend(&v[..v.len().min(65535)]);
    while b.len() % 4 != 0 { b.push(0); }
}
fn block(w: &mut impl Write, ty: u32, body: &[u8]) -> Result<u64> {
    let l = (body.len() + 12) as u32;
    w.write_all(&ty.to_le_bytes())?; w.write_all(&l.to_le_bytes())?; w.write_all(body)?; w.write_all(&l.to_le_bytes())?;
    Ok(l as u64)
}

/// Output stream for `path`: `-` is stdout; `.gz` and `.zst` names are compressed.
pub fn create(path: &std::path::Path) -> Result<Box<dyn Write>> {
    if path.as_os_str() == "-" { return Ok(Box::new(std::io::BufWriter::new(std::io::stdout()))); }
    let f = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(path)?);
    Ok(match path.extension().and_then(|e| e.to_str()) {
        Some("gz") => Box::new(flate2::write::GzEncoder::new(f, flate2::Compression::fast())),
        Some("zst") => Box::new(zstd::stream::write::Encoder::new(f, 3)?.auto_finish()),
        _ => Box::new(f),
    })
}

/// Writes `ids` of an open capture to `path`; the format follows the extension unless given.
pub fn save(t: &crate::Tables, ids: &[u32], path: &std::path::Path, f: Option<Format>) -> Result<()> {
    let mut w = Writer::new(create(path)?, f.unwrap_or_else(|| Format::from_path(path)), &t.side.ifaces)?;
    for &i in ids { w.copy(t, i, 0)?; }
    w.flush()
}
/// Merges captures by time (or end to end with `append`). Returns the packet count.
pub fn merge(out: &std::path::Path, files: &[std::path::PathBuf], append: bool) -> Result<usize> {
    if files.is_empty() { bail!("give files to merge"); }
    let s: Vec<crate::Session> = files.iter().map(|f| crate::Session::load(f, Default::default()).with_context(|| f.display().to_string())).collect::<Result<_>>()?;
    let (mut ifaces, mut base) = (vec![], vec![]);
    for x in &s { base.push(ifaces.len() as u16); ifaces.extend(x.t.side.ifaces.iter().cloned()); }
    let mut all: Vec<(i64, usize, u32)> = s.iter().enumerate().flat_map(|(k, x)| x.t.pkts.iter().enumerate().map(move |(i, m)| (m.ts, k, i as u32))).collect();
    if !append { all.sort_by_key(|x| x.0); }
    let mut w = Writer::new(create(out)?, Format::from_path(out), &ifaces)?;
    for (_, k, i) in &all { w.copy(&s[*k].t, *i, base[*k])?; }
    w.flush()?;
    Ok(all.len())
}
