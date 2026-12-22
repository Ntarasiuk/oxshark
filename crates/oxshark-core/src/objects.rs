//! Extracting transferred files (Export Objects).
use crate::dissect::*;
use crate::field::*;
use crate::session::Tables;

#[derive(Clone, Debug)]
pub struct Object { pub pkt: u32, pub proto: &'static str, pub host: String, pub ctype: String, pub name: String, pub data: Vec<u8> }

pub fn http(t: &Tables, ids: &[u32]) -> Vec<Object> {
    let g = |n: &str| REG.fields.get(n).cloned().unwrap_or_default();
    let (data, ct, host, uri) = (g("http.file_data"), g("http.content_type"), g("http.host"), [g("http.response_for.uri"), g("http.request.full_uri"), g("http.request.uri")].concat());
    let want: Vec<&'static Field> = [data.clone(), ct.clone(), host.clone(), uri.clone()].concat();
    let has = |v: &[&'static Field], n: &Node| v.iter().any(|f| std::ptr::eq(*f, n.field));
    t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<Object>, cx| {
        for n in cx.nodes.iter().filter(|n| has(&data, n)) {
            let b = match n.val { Value::Y(b) => b.to_vec(), Value::S(s) => s.as_bytes().to_vec(), _ => continue };
            let s = |f: &[&'static Field]| cx.nodes.iter().filter(|x| has(f, x)).last().map(|x| x.val.show(x.field).into_owned()).unwrap_or_default();
            let u = s(&uri);
            let host = { let h = s(&host); if h.is_empty() { u.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or("").into() } else { h } };
            let name = u.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
            o.push(Object { pkt: cx.pkt, proto: "HTTP", host, ctype: s(&ct), name: if name.is_empty() { "index.html".into() } else { name }, data: b });
        }
    }).concat()
}
/// TFTP transfers, reassembled from data blocks per conversation.
pub fn tftp(t: &Tables, ids: &[u32]) -> Vec<Object> {
    let g = |n: &str| REG.fields.get(n).and_then(|v| v.first()).copied();
    let (Some(op), Some(blk)) = (g("tftp.opcode"), g("tftp.block")) else { return vec![] };
    let names = [g("tftp.source_file"), g("tftp.destination_file")];
    let want: Vec<&'static Field> = [Some(op), Some(blk), names[0], names[1]].into_iter().flatten().collect();
    let mut open: Vec<(Addr, u16, Object, u16)> = vec![]; let mut done = vec![];
    for (i, src, dst, sp, dp, name, block, data) in t.scan(ids, Mode::Filter, Some(&want), false, Vec::new, |o: &mut Vec<_>, cx| {
        let Some(c) = cx.node(op).and_then(|n| n.val.as_u64()) else { return };
        let name = names.iter().flatten().find_map(|f| cx.node(f)).map(|n| n.val.show(n.field).into_owned());
        let b = cx.node(blk).filter(|_| c == 3);
        let data = b.and_then(|n| cx.sources.get(n.src as usize).map(|s| s.1[(n.off + n.len) as usize..].to_vec()));
        o.push((cx.pkt, cx.src, cx.dst, cx.sport.unwrap_or(0), cx.dport.unwrap_or(0), name, b.and_then(|n| n.val.as_u64()).unwrap_or(0) as u16, data));
    }).into_iter().flatten() {
        if let Some(n) = name { open.push((src, sp, Object { pkt: i, proto: "TFTP", host: dst.to_string(), ctype: String::new(), name: n, data: vec![] }, 0)); continue; }
        if let (Some(d), Some(k)) = (data, open.iter().rposition(|o| (o.0, o.1) == (src, sp) || (o.0, o.1) == (dst, dp))) {
            let o = &mut open[k];
            if block == o.3.wrapping_add(1) { let last = d.len() < 512; o.2.data.extend(d); o.3 = block; o.2.pkt = i; if last { done.push(open.remove(k).2); } }
        }
    }
    done.extend(open.into_iter().map(|o| o.2).filter(|o| !o.data.is_empty())); done
}
/// File name safe to create locally.
pub fn safe_name(n: &str) -> String {
    let s: String = n.chars().map(|c| if c.is_control() || "/\\:*?\"<>|%".contains(c) { '_' } else { c }).take(120).collect();
    if s.trim_matches('.').is_empty() { "object".into() } else { s }
}
pub fn save_all(o: &[Object], dir: &std::path::Path) -> std::io::Result<usize> {
    std::fs::create_dir_all(dir)?;
    for x in o {
        let n = safe_name(&x.name); let mut p = dir.join(&n); let mut k = 1;
        while p.exists() { p = dir.join(format!("{k}_{n}")); k += 1; }
        std::fs::write(p, &x.data)?;
    }
    Ok(o.len())
}
