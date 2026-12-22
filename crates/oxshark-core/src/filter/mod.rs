//! Wireshark-compatible display filters, compiled against the field registry.
mod parse;
use crate::dissect::*;
use crate::field::*;
use crate::session::Tables;
use std::borrow::Cow;
use std::cmp::Ordering;

pub use parse::compile;

#[derive(Clone, Debug, PartialEq)]
pub struct FilterError { pub msg: String, /** Byte range in the filter text. */ pub at: (usize, usize) }
impl std::fmt::Display for FilterError { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(&self.msg) } }
impl std::error::Error for FilterError {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CmpOp { Eq, Ne, Gt, Ge, Lt, Le, Contains, Matches }

/// Inclusive or offset:length sub-range; negatives count from the end.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Rng { Len(i64, usize), To(i64, i64), From(i64) }

/// Literal already converted to the type it is compared with.
#[derive(Clone, Debug)]
pub(crate) enum K { U(u64), I(i64), F(f64), S(String), Y(Vec<u8>), Net4(u32, u32), Net6(u128, u128), D(i64), T(i64), Re(regex::bytes::Regex) }

#[derive(Clone)]
pub(crate) struct Ref { pub fields: Vec<&'static Field>, pub layers: Vec<Rng>, pub raw: bool }

#[derive(Clone)]
pub(crate) enum Op {
    Field(Ref), Lit(K), Slice(Box<Op>, Vec<Rng>), Func(&'static str, Vec<Op>), Arith(char, Box<Op>, Box<Op>), Neg(Box<Op>),
}
#[derive(Clone)]
pub(crate) enum Expr {
    And(Box<Expr>, Box<Expr>), Or(Box<Expr>, Box<Expr>), Xor(Box<Expr>, Box<Expr>), Not(Box<Expr>),
    Exists(Ref), Truthy(Op),
    /// `all`: every left-hand value must satisfy the relation.
    Cmp { op: CmpOp, all: bool, a: Op, b: Op },
    In { all: bool, not: bool, a: Op, set: Vec<(Op, Option<Op>)> },
}

#[derive(Clone)]
pub struct Filter {
    pub(crate) e: Expr,
    /// Fields the filter reads; everything else can be skipped while dissecting.
    pub fields: Vec<&'static Field>,
    /// Answerable from transport headers alone.
    pub l4: bool,
}

enum V<'a> { V(Value<'a>, &'static Field), S(String), Y(Cow<'a, [u8]>) }

impl Filter {
    pub fn matches(&self, cx: &Cx) -> bool { eval(&self.e, cx) }
    /// Applies the filter to `ids` in parallel, preserving order.
    pub fn run(&self, t: &Tables, ids: &[u32]) -> Vec<u32> {
        t.scan(ids, Mode::Filter, Some(&self.fields), self.l4, Vec::new, |v: &mut Vec<u32>, cx| if self.matches(cx) { v.push(cx.pkt) }).concat()
    }
}

fn in_layers(l: &[Rng], n: u8, total: impl Fn() -> i64) -> bool {
    if l.is_empty() { return true; }
    let n = n as i64;
    let fix = |x: i64| if x < 0 { total() + x + 1 } else { x };
    l.iter().any(|r| match *r { Rng::Len(a, c) => { let a = fix(a); n >= a && n < a + c as i64 } Rng::To(a, b) => n >= fix(a) && n <= fix(b), Rng::From(a) => n >= fix(a) })
}
fn nodes<'c, 'a>(r: &'c Ref, cx: &'c Cx<'a>) -> impl Iterator<Item = &'c Node<'a>> + 'c {
    cx.nodes.iter().filter(move |n| r.fields.iter().any(|f| std::ptr::eq(*f, n.field)) && (r.layers.is_empty() || in_layers(&r.layers, n.layer, || {
        cx.nodes.iter().filter(|m| r.fields.iter().any(|f| std::ptr::eq(*f, m.field))).map(|m| m.layer as i64).max().unwrap_or(1)
    })))
}
fn raw<'a>(n: &Node<'a>, cx: &Cx<'a>) -> &'a [u8] {
    let s: &'a [u8] = cx.sources.get(n.src as usize).map_or(&[], |s| s.1);
    let end = if n.field.ty == Ty::Proto { s.len() } else { ((n.off + n.len) as usize).min(s.len()) };
    s.get(n.off as usize..end).unwrap_or(&[])
}
fn node_bytes<'a>(n: &Node<'a>, cx: &Cx<'a>) -> Cow<'a, [u8]> {
    match n.val {
        Value::Y(b) => Cow::Borrowed(b), Value::S(s) => Cow::Borrowed(s.as_bytes()),
        Value::Ip4(a) => Cow::Owned(a.to_vec()), Value::Ip6(a) => Cow::Owned(a.to_vec()), Value::Mac(a) => Cow::Owned(a.to_vec()),
        _ => Cow::Borrowed(raw(n, cx)),
    }
}
fn is_true(e: &Op, cx: &Cx) -> bool {
    ops(e, cx).iter().any(|v| match v { V::V(Value::U(0), _) | V::V(Value::B(false), _) | V::V(Value::I(0), _) => false, V::V(Value::F(f), _) => *f != 0.0, V::S(s) => !s.is_empty(), _ => true })
}
fn eval(e: &Expr, cx: &Cx) -> bool {
    match e {
        Expr::And(a, b) => eval(a, cx) && eval(b, cx),
        Expr::Or(a, b) => eval(a, cx) || eval(b, cx),
        Expr::Xor(a, b) => eval(a, cx) != eval(b, cx),
        Expr::Not(a) => !eval(a, cx),
        Expr::Exists(r) => nodes(r, cx).next().is_some(),
        Expr::Truthy(o) => is_true(o, cx),
        // Hot path: a field against a constant needs no allocation.
        Expr::Cmp { op, all, a: Op::Field(r), b: Op::Lit(k) } if !r.raw => {
            let mut any = false;
            for n in nodes(r, cx) {
                let ok = test_node(n, *op, k, cx);
                if ok && !all { return true; }
                if !ok && *all { return false; }
                any = true;
            }
            any && *all
        }
        Expr::Cmp { op, all, a, b } => {
            let (a, b) = (ops(a, cx), ops(b, cx));
            if a.is_empty() || b.is_empty() { return false; }
            let t = |x: &V, y: &V| test(x, *op, y);
            if *all { a.iter().all(|x| b.iter().all(|y| t(x, y))) } else { a.iter().any(|x| b.iter().any(|y| t(x, y))) }
        }
        Expr::In { all, not, a, set } => {
            let v = ops(a, cx);
            if v.is_empty() { return false; }
            let hit = |x: &V| set.iter().any(|(lo, hi)| match hi {
                None => ops(lo, cx).iter().any(|y| test(x, CmpOp::Eq, y)),
                Some(hi) => ops(lo, cx).iter().any(|y| test(x, CmpOp::Ge, y)) && ops(hi, cx).iter().any(|y| test(x, CmpOp::Le, y)),
            });
            if *all { v.iter().all(|x| hit(x) != *not) } else { v.iter().any(|x| hit(x) != *not) }
        }
    }
}
fn test_node(n: &Node, op: CmpOp, k: &K, cx: &Cx) -> bool {
    match (op, k, n.val) {
        (CmpOp::Contains | CmpOp::Matches, _, _) => {
            let b = if matches!(n.val, Value::S(_) | Value::Y(_)) || n.field.ty == Ty::Proto { node_bytes(n, cx) } else { Cow::Owned(n.val.show(n.field).into_owned().into_bytes()) };
            has(&b, op, k)
        }
        (_, _, Value::None) => ord(op, raw(n, cx).cmp(match k { K::Y(y) => y, K::S(s) => s.as_bytes(), _ => return false })),
        (_, _, v) => cmp_k(&v, k).is_some_and(|o| ord(op, o)),
    }
}
fn has(b: &[u8], op: CmpOp, k: &K) -> bool {
    match (op, k) {
        (CmpOp::Contains, K::S(s)) => memchr::memmem::find(b, s.as_bytes()).is_some(),
        (CmpOp::Contains, K::Y(y)) => memchr::memmem::find(b, y).is_some(),
        (CmpOp::Matches, K::Re(r)) => r.is_match(b),
        _ => false,
    }
}
fn ord(op: CmpOp, o: Ordering) -> bool {
    match op { CmpOp::Eq => o.is_eq(), CmpOp::Ne => o.is_ne(), CmpOp::Gt => o.is_gt(), CmpOp::Ge => o.is_ge(), CmpOp::Lt => o.is_lt(), CmpOp::Le => o.is_le(), _ => false }
}
fn cmp_k(v: &Value, k: &K) -> Option<Ordering> {
    match (v, k) {
        (Value::U(a), K::U(b)) => Some(a.cmp(b)),
        (Value::U(_), K::I(_)) => Some(Ordering::Greater), // only negative literals stay signed
        (Value::B(a), K::U(b)) => Some((*a as u64).cmp(&(*b != 0) .into())),
        (Value::I(a), K::I(b)) => Some(a.cmp(b)),
        (Value::I(a), K::U(b)) => Some((*a as i128).cmp(&(*b as i128))),
        (Value::Ip4(a), K::Net4(n, m)) => Some((u32::from_be_bytes(*a) & m).cmp(&(n & m))),
        (Value::Ip6(a), K::Net6(n, m)) => Some((u128::from_be_bytes(*a) & m).cmp(&(n & m))),
        (Value::Mac(a), K::Y(b)) => Some(a[..].cmp(b)),
        (Value::S(a), K::S(b)) => Some((*a).cmp(b.as_str())),
        (Value::S(a), K::Y(b)) => Some(a.as_bytes().cmp(b)),
        (Value::Y(a), K::Y(b)) => Some((*a).cmp(b)),
        (Value::Y(a), K::S(b)) => Some((*a).cmp(b.as_bytes())),
        (Value::T(a), K::T(b)) | (Value::D(a), K::D(b)) => Some(a.cmp(b)),
        (v, K::F(b)) => v.as_f64()?.partial_cmp(b),
        (Value::F(a), K::U(b)) => a.partial_cmp(&(*b as f64)),
        (Value::F(a), K::I(b)) => a.partial_cmp(&(*b as f64)),
        (Value::D(a) | Value::T(a), K::U(b)) => Some((*a as i128).cmp(&(*b as i128 * 1_000_000_000))),
        _ => None,
    }
}
fn test(a: &V, op: CmpOp, b: &V) -> bool {
    if matches!(op, CmpOp::Contains) { return memchr::memmem::find(&v_bytes(a), &v_bytes(b)).is_some(); }
    if let (V::V(x, _), V::V(y, _)) = (a, b) {
        let o = match (x, y) {
            (Value::U(a), Value::U(b)) => Some(a.cmp(b)), (Value::I(a), Value::I(b)) => Some(a.cmp(b)),
            (Value::Ip4(a), Value::Ip4(b)) => Some(a.cmp(b)), (Value::Ip6(a), Value::Ip6(b)) => Some(a.cmp(b)), (Value::Mac(a), Value::Mac(b)) => Some(a.cmp(b)),
            _ => match (x.as_f64(), y.as_f64()) { (Some(a), Some(b)) => a.partial_cmp(&b), _ => None },
        };
        if let Some(o) = o { return ord(op, o); }
    }
    ord(op, v_bytes(a).cmp(&v_bytes(b)))
}
fn v_bytes<'c>(v: &'c V) -> Cow<'c, [u8]> {
    match v {
        V::S(s) => Cow::Borrowed(s.as_bytes()), V::Y(y) => Cow::Borrowed(y),
        V::V(Value::S(s), _) => Cow::Borrowed(s.as_bytes()), V::V(Value::Y(y), _) => Cow::Borrowed(y),
        V::V(Value::Ip4(a), _) => Cow::Borrowed(a), V::V(Value::Ip6(a), _) => Cow::Borrowed(a), V::V(Value::Mac(a), _) => Cow::Borrowed(a),
        V::V(x, f) => Cow::Owned(x.show(f).into_owned().into_bytes()),
    }
}
fn slice(b: &[u8], r: &[Rng]) -> Vec<u8> {
    let n = b.len() as i64;
    let fix = |x: i64| (if x < 0 { n + x } else { x }).clamp(0, n);
    let mut o = vec![];
    for r in r {
        let (s, e) = match *r { Rng::Len(a, l) => (fix(a), (fix(a) + l as i64).min(n)), Rng::To(a, b) => (fix(a), if b < 0 { n + b + 1 } else { (b + 1).min(n) }), Rng::From(a) => (fix(a), n) };
        if s < e { o.extend_from_slice(&b[s as usize..e as usize]); }
    }
    o
}
static ANON: Field = uint("", "");
fn ops<'a>(o: &Op, cx: &Cx<'a>) -> Vec<V<'a>> {
    match o {
        Op::Field(r) => nodes(r, cx).map(|n| if r.raw { V::Y(Cow::Borrowed(raw(n, cx))) } else if n.val.is_none() { V::Y(node_bytes(n, cx)) } else { V::V(n.val, n.field) }).collect(),
        Op::Lit(k) => vec![match k {
            K::U(v) => V::V(Value::U(*v), &ANON), K::I(v) => V::V(Value::I(*v), &ANON), K::F(v) => V::V(Value::F(*v), &ANON),
            K::S(s) => V::S(s.clone()), K::Y(y) => V::Y(Cow::Owned(y.clone())), K::Net4(a, _) => V::V(Value::Ip4(a.to_be_bytes()), &ANON), K::Net6(a, _) => V::V(Value::Ip6(a.to_be_bytes()), &ANON),
            K::D(d) => V::V(Value::D(*d), &ANON), K::T(d) => V::V(Value::T(*d), &ANON), K::Re(_) => return vec![],
        }],
        Op::Slice(a, r) => ops_raw(a, cx).into_iter().map(|b| slice(&b, r)).filter(|b| !b.is_empty()).map(|b| V::Y(Cow::Owned(b))).collect(),
        Op::Neg(a) => ops(a, cx).into_iter().filter_map(|v| match v { V::V(Value::U(u), f) => Some(V::V(Value::I(-(u as i64)), f)), V::V(Value::I(i), f) => Some(V::V(Value::I(-i), f)), V::V(Value::F(x), f) => Some(V::V(Value::F(-x), f)), _ => None }).collect(),
        Op::Arith(c, a, b) => {
            let (a, b) = (ops(a, cx), ops(b, cx));
            let mut out = vec![];
            for x in &a { for y in &b { if let (V::V(x, _), V::V(y, _)) = (x, y) { if let Some(v) = arith(*c, x, y) { out.push(V::V(v, &ANON)); } } } }
            out
        }
        Op::Func(f, args) => func(f, args, cx),
    }
}
fn ops_raw<'a>(o: &Op, cx: &Cx<'a>) -> Vec<Cow<'a, [u8]>> {
    match o { Op::Field(r) => nodes(r, cx).map(|n| if r.raw { Cow::Borrowed(raw(n, cx)) } else { node_bytes(n, cx) }).collect(), _ => ops(o, cx).iter().map(|v| Cow::Owned(v_bytes(v).into_owned())).collect() }
}
fn arith(c: char, x: &Value, y: &Value) -> Option<Value<'static>> {
    if let (Value::U(a), Value::U(b)) = (x, y) {
        return Some(match c { '+' => Value::U(a.wrapping_add(*b)), '-' => if a >= b { Value::U(a - b) } else { Value::I(*a as i64 - *b as i64) }, '*' => Value::U(a.wrapping_mul(*b)), '/' => Value::U(a.checked_div(*b)?), '%' => Value::U(a.checked_rem(*b)?), _ => Value::U(a & b) });
    }
    if c == '&' { return Some(Value::U(x.as_u64()? & y.as_u64()?)); }
    if let (Value::D(a) | Value::T(a), Value::D(b) | Value::T(b)) = (x, y) { return Some(Value::D(match c { '+' => a + b, '-' => a - b, _ => return None })); }
    let (a, b) = (x.as_f64()?, y.as_f64()?);
    Some(Value::F(match c { '+' => a + b, '-' => a - b, '*' => a * b, '/' => a / b, _ => a % b }))
}
fn func<'a>(f: &str, args: &[Op], cx: &Cx<'a>) -> Vec<V<'a>> {
    let u = |n: u64| V::V(Value::U(n), &ANON);
    let text = |v: &V| String::from_utf8_lossy(&v_bytes(v)).into_owned();
    let Some(a0) = args.first() else { return vec![] };
    if f == "count" { return vec![u(ops(a0, cx).len() as u64)]; }
    if f == "len" { return ops_raw(a0, cx).iter().map(|b| u(b.len() as u64)).collect(); }
    if f == "max" || f == "min" {
        let all: Vec<V> = args.iter().flat_map(|a| ops(a, cx)).collect();
        return all.into_iter().reduce(|a, b| if test(&a, if f == "max" { CmpOp::Ge } else { CmpOp::Le }, &b) { a } else { b }).into_iter().collect();
    }
    ops(a0, cx).into_iter().filter_map(|v| Some(match f {
        "lower" => V::S(text(&v).to_lowercase()), "upper" => V::S(text(&v).to_uppercase()),
        "string" => V::S(text(&v)),
        "vals" => V::S(match &v { V::V(x, f) => f.lookup(x.as_u64()?)?.to_string(), _ => return None }),
        "dec" => V::S(match &v { V::V(x, _) => x.as_u64()?.to_string(), _ => return None }),
        "hex" => V::S(match &v { V::V(x, _) => format!("0x{:x}", x.as_u64()?), _ => return None }),
        "abs" => match v { V::V(Value::I(i), f) => V::V(Value::I(i.abs()), f), V::V(Value::F(x), f) => V::V(Value::F(x.abs()), f), v => v },
        "float" | "double" => match &v { V::V(x, _) => V::V(Value::F(x.as_f64()?), &ANON), _ => return None },
        _ => { let ip = match v { V::V(Value::Ip4(a), _) => std::net::IpAddr::from(a), V::V(Value::Ip6(a), _) => std::net::IpAddr::from(a), _ => return None };
            V::V(Value::B(ip_is(f, ip)), &ANON) }
    })).collect()
}
fn ip_is(f: &str, ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::*;
    match (f, ip) {
        ("ip_multicast", ip) => ip.is_multicast(),
        ("ip_linklocal", V4(a)) => a.is_link_local(), ("ip_linklocal", V6(a)) => a.segments()[0] & 0xffc0 == 0xfe80,
        ("ip_rfc1918", V4(a)) => a.is_private(),
        ("ip_ula", V6(a)) => a.segments()[0] & 0xfe00 == 0xfc00,
        ("ip_private", V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local(), ("ip_private", V6(a)) => a.is_loopback() || a.segments()[0] & 0xfe00 == 0xfc00 || a.segments()[0] & 0xffc0 == 0xfe80,
        _ => false,
    }
}

/// Field names starting with `prefix`, for completion.
pub fn complete(prefix: &str) -> Vec<&'static Field> {
    let p = prefix.to_ascii_lowercase();
    let mut v: Vec<&'static Field> = REG.fields.iter().filter(|(n, _)| n.starts_with(&p)).map(|(_, f)| f[0]).filter(|f| !f.name.is_empty()).collect();
    v.sort_by_key(|f| (f.name.matches('.').count(), f.name)); v.dedup_by_key(|f| f.name);
    v
}

/// Filter selecting packets with the same value as this node.
pub fn for_node(n: &Node, src: Option<&[u8]>) -> Option<String> {
    let f = n.field;
    if f.name.is_empty() || f.name == "_ws.text" { return None; }
    Some(match n.val {
        Value::None if f.ty == Ty::Proto || src.is_none() || n.len == 0 => f.name.to_string(), Value::None => f.name.to_string(),
        Value::S(s) => format!("{} == \"{}\"", f.name, s.replace('\\', "\\\\").replace('"', "\\\"").replace('\r', "\\r").replace('\n', "\\n")),
        Value::Y(b) => if b.is_empty() { f.name.to_string() } else { format!("{} == {}", f.name, mac_str(&b[..b.len().min(256)])) },
        Value::B(b) => format!("{} == {b}", f.name),
        Value::T(_) => format!("{} == \"{}\"", f.name, n.val.show(f)),
        v => format!("{} == {}", f.name, v.show(f)),
    })
}
