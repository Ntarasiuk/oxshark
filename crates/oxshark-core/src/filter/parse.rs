use super::*;

#[derive(Clone, Debug, PartialEq)]
enum Tok { Word(String), Str(String), Raw(String), Char(u8), Sym(&'static str), End }
struct Lexed { t: Tok, at: (usize, usize) }

const SYMS: [&str; 27] = ["===", "!==", "==", "!=", "~=", ">=", "<=", "&&", "||", "^^", "..", ">", "<", "!", "~", "(", ")", "[", "]", "{", "}", ",", "+", "*", "&", "#", "@"];
fn lex(s: &str) -> Result<Vec<Lexed>, FilterError> {
    let b = s.as_bytes();
    let (mut i, mut v) = (0, vec![]);
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() { i += 1; continue; }
        let st = i;
        let rawq = (c == b'r' || c == b'R') && b.get(i + 1) == Some(&b'"');
        if c == b'"' || rawq {
            i += 1 + rawq as usize;
            let mut o = vec![];
            loop {
                match b.get(i) {
                    None => return Err(FilterError { msg: "missing closing quote".into(), at: (st, b.len()) }),
                    Some(b'"') => { i += 1; break; }
                    Some(b'\\') if rawq => { o.push(b'\\'); if let Some(c) = b.get(i + 1) { o.push(*c); } i += 2; }
                    Some(b'\\') => {
                        i += 1;
                        match b.get(i).copied().unwrap_or(b'\\') {
                            b'n' => o.push(b'\n'), b'r' => o.push(b'\r'), b't' => o.push(b'\t'), b'0' => o.push(0),
                            b'x' => { let h = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()); match h { Some(x) => { o.push(x); i += 2; } None => o.push(b'x') } }
                            // Unknown escapes keep the backslash so regexes survive.
                            c @ (b'"' | b'\\') => o.push(c), c => { o.push(b'\\'); o.push(c); }
                        }
                        i += 1;
                    }
                    Some(c) => { o.push(*c); i += 1; }
                }
            }
            let o = String::from_utf8_lossy(&o).into_owned();
            v.push(Lexed { t: if rawq { Tok::Raw(o) } else { Tok::Str(o) }, at: (st, i) });
            continue;
        }
        if c == b'\'' && b.len() > i + 2 {
            let (x, n) = if b[i + 1] == b'\\' { (match b[i + 2] { b'n' => 10, b'r' => 13, b't' => 9, b'0' => 0, c => c }, 4) } else { (b[i + 1], 3) };
            i += n; v.push(Lexed { t: Tok::Char(x), at: (st, i.min(b.len())) }); continue;
        }
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b':' || c >= 0x80;
        if word(c) || (c == b'.' && b.get(i + 1).is_some_and(|c| c.is_ascii_digit())) {
            // A colon inside brackets separates offset and length, so stop at it there.
            let depth = v.iter().fold(0i32, |d, l: &Lexed| d + (l.t == Tok::Sym("[")) as i32 - (l.t == Tok::Sym("]")) as i32);
            if depth > 0 && c == b':' { i += 1; v.push(Lexed { t: Tok::Sym(":"), at: (st, i) }); continue; }
            while i < b.len() {
                let c = b[i];
                let nx = b.get(i + 1).copied().unwrap_or(b' ');
                let ok = if depth > 0 { c.is_ascii_alphanumeric() } else {
                    word(c) || (c == b'.' && nx != b'.') || (c == b'-' && word(nx) && nx != b':') || (c == b'/' && nx.is_ascii_digit())
                };
                if !ok { break; }
                i += 1;
            }
            v.push(Lexed { t: Tok::Word(s[st..i].to_string()), at: (st, i) });
            continue;
        }
        if let Some(y) = SYMS.iter().find(|y| s[i..].starts_with(**y)) { i += y.len(); v.push(Lexed { t: Tok::Sym(y), at: (st, i) }); continue; }
        if c == b'-' { i += 1; v.push(Lexed { t: Tok::Sym("-"), at: (st, i) }); continue; }
        if c == b'/' || c == b'%' { i += 1; v.push(Lexed { t: Tok::Sym(if c == b'/' { "/" } else { "%" }), at: (st, i) }); continue; }
        return Err(FilterError { msg: format!("unexpected character {:?}", s[i..].chars().next().unwrap()), at: (i, i + 1) });
    }
    v.push(Lexed { t: Tok::End, at: (s.len(), s.len()) });
    Ok(v)
}

/// A side of a comparison before literals are typed.
enum P { Op(Op, Option<&'static Field>, (usize, usize)), Lit(Tok, (usize, usize)) }
struct Parser { t: Vec<Lexed>, i: usize, fields: Vec<&'static Field> }
type Res<T> = Result<T, FilterError>;

const FUNCS: [&str; 18] = ["upper", "lower", "len", "count", "string", "vals", "dec", "hex", "float", "double", "max", "min", "abs", "ip_multicast", "ip_linklocal", "ip_rfc1918", "ip_ula", "ip_private"];

/// Compiles a display filter. An empty filter matches everything and is represented by `None`.
pub fn compile(s: &str) -> Result<Option<Filter>, FilterError> {
    if s.trim().is_empty() { return Ok(None); }
    let mut p = Parser { t: lex(s)?, i: 0, fields: vec![] };
    let e = p.or()?;
    if p.peek() != &Tok::End { return Err(p.err("unexpected input after the end of the filter")); }
    let mut fields = p.fields;
    fields.sort_by_key(|f| *f as *const Field as usize); fields.dedup_by(|a, b| std::ptr::eq(*a, *b));
    const L4: [&str; 12] = ["frame", "eth", "vlan", "arp", "ip", "ipv6", "icmp", "icmpv6", "igmp", "tcp", "udp", "sll"];
    let l4 = fields.iter().all(|f| {
        let root = f.name.split('.').next().unwrap();
        L4.contains(&root) && !matches!(f.name, "frame.protocols") && !f.name.starts_with("tcp.segment") && !f.name.starts_with("tcp.reassembled")
    });
    Ok(Some(Filter { e, fields, l4 }))
}

impl Parser {
    fn peek(&self) -> &Tok { &self.t[self.i].t }
    fn at(&self) -> (usize, usize) { self.t[self.i].at }
    fn next(&mut self) -> Tok { let t = self.t[self.i].t.clone(); if self.i + 1 < self.t.len() { self.i += 1; } t }
    fn err(&self, m: &str) -> FilterError { FilterError { msg: m.into(), at: self.at() } }
    fn sym(&mut self, s: &str) -> bool { if matches!(self.peek(), Tok::Sym(x) if *x == s) { self.next(); true } else { false } }
    fn kw(&mut self, w: &[&str]) -> bool {
        let ok = match self.peek() { Tok::Sym(x) => w.contains(x), Tok::Word(x) => w.contains(&x.as_str()), _ => false };
        if ok { self.next(); } ok
    }
    fn or(&mut self) -> Res<Expr> { let mut a = self.xor()?; while self.kw(&["||", "or"]) { a = Expr::Or(a.into(), self.xor()?.into()); } Ok(a) }
    fn xor(&mut self) -> Res<Expr> { let mut a = self.and()?; while self.kw(&["^^", "xor"]) { a = Expr::Xor(a.into(), self.and()?.into()); } Ok(a) }
    fn and(&mut self) -> Res<Expr> { let mut a = self.not()?; while self.kw(&["&&", "and"]) { a = Expr::And(a.into(), self.not()?.into()); } Ok(a) }
    fn not(&mut self) -> Res<Expr> {
        if self.kw(&["!", "not"]) { return Ok(Expr::Not(self.not()?.into())); }
        if self.peek() == &Tok::Sym("(") {
            // Either a grouped expression or a parenthesised operand such as `(a + 1) > 2`.
            let (save, nf) = (self.i, self.fields.len());
            self.next();
            let inner = self.or().and_then(|e| if self.sym(")") { Ok(e) } else { Err(self.err("expected )")) });
            match inner {
                Ok(e) if !self.at_operator() => return Ok(e),
                r => {
                    let stop = self.i;
                    self.i = save; self.fields.truncate(nf);
                    return match self.relation() { Ok(e) => Ok(e), Err(e2) => Err(match r { Err(e1) if stop >= self.i => e1, _ => e2 }) };
                }
            }
        }
        self.relation()
    }
    fn at_operator(&self) -> bool {
        match self.peek() { Tok::Sym(s) => matches!(*s, "==" | "!=" | "===" | "!==" | "~=" | ">" | ">=" | "<" | "<=" | "~" | "+" | "-" | "*" | "/" | "%" | "&"), Tok::Word(w) => cmp_word(w).is_some() || w == "in" || w == "bitand", _ => false }
    }
    fn cmp_op(&mut self) -> Option<(CmpOp, Option<bool>)> {
        let r = match self.peek() {
            Tok::Sym(s) => match *s { "==" => (CmpOp::Eq, None), "!=" => (CmpOp::Ne, Some(true)), "===" => (CmpOp::Eq, Some(true)), "!==" | "~=" => (CmpOp::Ne, Some(false)), ">" => (CmpOp::Gt, None), ">=" => (CmpOp::Ge, None), "<" => (CmpOp::Lt, None), "<=" => (CmpOp::Le, None), "~" => (CmpOp::Matches, None), _ => return None },
            Tok::Word(w) => cmp_word(w)?, _ => return None,
        };
        self.next(); Some(r)
    }
    fn relation(&mut self) -> Res<Expr> {
        let quant = match self.peek() { Tok::Word(w) if w == "any" || w == "all" => { let a = w == "all"; self.next(); Some(a) } _ => None };
        let mut a = self.sum()?;
        let mut out: Option<Expr> = None;
        loop {
            let not_in = matches!(self.peek(), Tok::Word(w) if w == "not") && matches!(self.t.get(self.i + 1).map(|l| &l.t), Some(Tok::Word(w)) if w == "in");
            if not_in { self.next(); }
            if self.kw(&["in"]) {
                let P::Op(op, f, _) = a else { return Err(self.err("the left side of \"in\" must be a field")) };
                if !self.sym("{") { return Err(self.err("expected { after \"in\"")); }
                let mut set = vec![];
                loop {
                    let lo = self.sum()?; let lo = self.typed(lo, f, CmpOp::Eq)?;
                    let hi = if self.sym("..") { let h = self.sum()?; Some(self.typed(h, f, CmpOp::Eq)?) } else { None };
                    set.push((lo, hi));
                    if self.sym("}") { break; }
                    if !self.sym(",") && self.peek() == &Tok::End { return Err(self.err("expected , or } in set")); }
                }
                return Ok(Expr::In { all: quant.unwrap_or(false), not: not_in, a: op, set });
            }
            let Some((op, all)) = self.cmp_op() else { break };
            let b = self.sum()?;
            let (oa, ob, keep);
            match (a, b) {
                (P::Op(x, f, r), P::Lit(t, l)) => { ob = self.typed(P::Lit(t, l), f, op)?; oa = x.clone(); keep = P::Op(x, f, r); }
                (P::Lit(t, l), P::Op(y, f, r)) => { oa = self.typed(P::Lit(t, l), f, op)?; ob = y.clone(); keep = P::Op(y, f, r); }
                (P::Op(x, _, _), P::Op(y, f, r)) => { oa = x; ob = y.clone(); keep = P::Op(y, f, r); }
                (P::Lit(Tok::Word(w), l), P::Lit(..)) if !w.starts_with(|c: char| c.is_ascii_digit()) => return Err(unknown(&w, l)),
                (P::Lit(_, l), P::Lit(..)) => return Err(FilterError { msg: "one side of a comparison must be a field".into(), at: l }),
            }
            let e = Expr::Cmp { op, all: quant.or(all).unwrap_or(false), a: oa, b: ob };
            out = Some(match out { Some(o) => Expr::And(o.into(), e.into()), None => e });
            a = keep;
        }
        if let Some(o) = out { return Ok(o); }
        match a {
            P::Op(Op::Field(r), _, _) => Ok(Expr::Exists(r)),
            P::Op(o, _, _) => Ok(Expr::Truthy(o)),
            P::Lit(Tok::Word(w), at) => Err(unknown(&w, at)),
            P::Lit(_, at) => Err(FilterError { msg: "a constant is not a filter on its own".into(), at }),
        }
    }
    fn sum(&mut self) -> Res<P> {
        let mut a = self.term()?;
        loop {
            let c = if self.sym("+") { '+' } else if self.sym("-") { '-' } else if self.kw(&["&", "bitand"]) { '&' } else { return Ok(a) };
            let b = self.term()?; a = self.arith(c, a, b)?;
        }
    }
    fn term(&mut self) -> Res<P> {
        let mut a = self.unary()?;
        loop {
            let c = if self.sym("*") { '*' } else if self.sym("/") { '/' } else if self.sym("%") { '%' } else { return Ok(a) };
            let b = self.unary()?; a = self.arith(c, a, b)?;
        }
    }
    fn arith(&mut self, c: char, a: P, b: P) -> Res<P> {
        let at = match &a { P::Op(_, _, r) | P::Lit(_, r) => *r };
        let (a, b) = (self.typed(a, None, CmpOp::Eq)?, self.typed(b, None, CmpOp::Eq)?);
        Ok(P::Op(Op::Arith(c, a.into(), b.into()), None, at))
    }
    fn unary(&mut self) -> Res<P> {
        let at = self.at();
        if self.sym("-") {
            return Ok(match self.unary()? { P::Lit(Tok::Word(w), r) => P::Lit(Tok::Word(format!("-{w}")), (at.0, r.1)), p => P::Op(Op::Neg(self.typed(p, None, CmpOp::Eq)?.into()), None, at) });
        }
        if self.sym("(") { let r = self.sum()?; if !self.sym(")") { return Err(self.err("expected )")); } return Ok(r); }
        let raw = self.sym("@");
        match self.next() {
            Tok::Word(w) => {
                if self.peek() == &Tok::Sym("(") && FUNCS.contains(&w.as_str()) {
                    self.next(); let mut args = vec![]; let mut f0 = None;
                    loop { let a = self.sum()?; if let P::Op(_, f, _) = &a { f0 = f0.or(*f); } args.push(self.typed(a, None, CmpOp::Eq)?); if self.sym(")") { break; } if !self.sym(",") { return Err(self.err("expected , or )")); } }
                    let name = FUNCS.iter().find(|f| **f == w).unwrap();
                    let f = if matches!(*name, "max" | "min" | "abs") { f0 } else { None };
                    return self.post(Op::Func(name, args), f, at);
                }
                if let Some(fs) = REG.fields.get(w.as_str()) {
                    self.fields.extend(fs);
                    let mut layers = vec![];
                    if self.sym("#") { layers = if self.sym("[") { self.ranges()? } else { match self.next() { Tok::Word(n) => vec![Rng::Len(n.parse().map_err(|_| self.err("expected a layer number"))?, 1)], _ => return Err(self.err("expected a layer number")) } }; }
                    return self.post(Op::Field(Ref { fields: fs.clone(), layers, raw }), if raw { None } else { Some(fs[0]) }, at);
                }
                Ok(P::Lit(Tok::Word(w), at))
            }
            t @ (Tok::Str(_) | Tok::Raw(_) | Tok::Char(_)) => Ok(P::Lit(t, at)),
            Tok::End => Err(FilterError { msg: "the filter is incomplete".into(), at }),
            Tok::Sym(s) => Err(FilterError { msg: format!("unexpected {s:?}"), at }),
        }
    }
    fn post(&mut self, o: Op, f: Option<&'static Field>, at: (usize, usize)) -> Res<P> {
        if self.sym("[") { let r = self.ranges()?; return Ok(P::Op(Op::Slice(o.into(), r), None, at)); }
        Ok(P::Op(o, f, at))
    }
    /// `[i:len]`, `[i-j]`, `[i]`, `[i:]`, `[:len]`, comma separated.
    fn ranges(&mut self) -> Res<Vec<Rng>> {
        let mut v = vec![];
        loop {
            let a = self.int()?;
            if self.sym(":") { let l = self.int()?; v.push(match l { Some(l) => Rng::Len(a.unwrap_or(0), l.max(0) as usize), None => Rng::From(a.unwrap_or(0)) }); }
            else if self.sym("-") { let b = self.int()?.ok_or_else(|| self.err("expected a number"))?; v.push(Rng::To(a.unwrap_or(0), b)); }
            else { v.push(Rng::Len(a.ok_or_else(|| self.err("expected a number"))?, 1)); }
            if self.sym("]") { return Ok(v); }
            if !self.sym(",") { return Err(self.err("expected ]")); }
        }
    }
    fn int(&mut self) -> Res<Option<i64>> {
        let neg = matches!(self.peek(), Tok::Sym("-")) && { self.next(); true };
        if let Tok::Word(w) = self.peek().clone() { self.next(); let n = num(&w).ok_or_else(|| self.err("expected a number"))? as i64; return Ok(Some(if neg { -n } else { n })); }
        Ok(None)
    }
    fn typed(&self, p: P, f: Option<&'static Field>, op: CmpOp) -> Res<Op> { match p { P::Op(o, ..) => Ok(o), P::Lit(t, at) => literal(t, at, f, op).map(Op::Lit) } }
}
fn cmp_word(w: &str) -> Option<(CmpOp, Option<bool>)> {
    Some(match w { "eq" | "any_eq" => (CmpOp::Eq, None), "ne" | "all_ne" => (CmpOp::Ne, Some(true)), "all_eq" => (CmpOp::Eq, Some(true)), "any_ne" => (CmpOp::Ne, Some(false)), "gt" => (CmpOp::Gt, None), "ge" => (CmpOp::Ge, None), "lt" => (CmpOp::Lt, None), "le" => (CmpOp::Le, None), "contains" => (CmpOp::Contains, None), "matches" => (CmpOp::Matches, None), _ => return None })
}
fn unknown(w: &str, at: (usize, usize)) -> FilterError {
    let near = REG.fields.keys().filter(|k| k.len().abs_diff(w.len()) <= 3).map(|k| (dist(k, w), *k)).min();
    FilterError { msg: match near { Some((d, k)) if d <= 2 => format!("\"{w}\" is not a known field or protocol; did you mean \"{k}\"?"), _ => format!("\"{w}\" is not a known field or protocol") }, at }
}
fn dist(a: &str, b: &str) -> usize {
    let mut r: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.bytes().enumerate() { let mut p = r[0]; r[0] = i + 1; for (j, y) in b.bytes().enumerate() { let c = r[j + 1]; r[j + 1] = (p + (x != y) as usize).min(r[j] + 1).min(c + 1); p = c; } }
    r[b.len()]
}
fn num(w: &str) -> Option<u64> {
    if let Some(h) = w.strip_prefix("0x").or(w.strip_prefix("0X")) { u64::from_str_radix(h, 16).ok() }
    else if let Some(h) = w.strip_prefix("0b") { u64::from_str_radix(h, 2).ok() }
    else if w.len() > 1 && w.starts_with('0') { u64::from_str_radix(w, 8).ok() } else { w.parse().ok() }
}
fn bytes_lit(w: &str) -> Option<Vec<u8>> {
    if w.contains([':', '-', '.']) { return w.split([':', '-', '.']).map(|p| if p.is_empty() || p.len() % 2 == 1 && p.len() > 1 { None } else { crate::tls_keys::unhex(&if p.len() == 1 { format!("0{p}") } else { p.to_string() }) }).collect::<Option<Vec<_>>>().map(|v| v.concat()); }
    crate::tls_keys::unhex(w.strip_prefix("0x").unwrap_or(w))
}
fn literal(t: Tok, at: (usize, usize), f: Option<&'static Field>, op: CmpOp) -> Res<K> {
    let bad = |what: &str, w: &str| FilterError { msg: format!("\"{w}\" is not a valid {what}"), at };
    if let Tok::Char(c) = t { return Ok(match f.map(|f| f.ty) { Some(Ty::Str) => K::S((c as char).to_string()), Some(Ty::Bytes) => K::Y(vec![c]), _ => K::U(c as u64) }); }
    let (w, quoted) = match t { Tok::Word(w) => (w, false), Tok::Str(s) | Tok::Raw(s) => (s, true), _ => return Err(FilterError { msg: "expected a value".into(), at }) };
    if op == CmpOp::Matches { return regex::bytes::RegexBuilder::new(&w).case_insensitive(true).unicode(false).build().map(K::Re).map_err(|e| FilterError { msg: format!("bad regular expression: {}", e.to_string().lines().last().unwrap_or("")), at }); }
    if op == CmpOp::Contains { return Ok(if !quoted && w.contains(':') { bytes_lit(&w).map(K::Y).unwrap_or(K::S(w)) } else { K::S(w) }); }
    let Some(f) = f else {
        if quoted { return Ok(K::S(w)); }
        if let Some(n) = num(&w) { return Ok(K::U(n)); }
        if let Ok(i) = w.parse::<i64>() { return Ok(K::I(i)); }
        if let Ok(x) = w.parse::<f64>() { return Ok(K::F(x)); }
        if let Some(y) = bytes_lit(&w) { return Ok(K::Y(y)); }
        return Err(unknown(&w, at));
    };
    match f.ty {
        Ty::Bool | Ty::Uint | Ty::Int | Ty::Frame => {
            if let Some(n) = num(&w) { return Ok(K::U(n)); }
            if let Ok(i) = w.parse::<i64>() { return Ok(K::I(i)); }
            if f.ty == Ty::Bool { match w.to_ascii_lowercase().as_str() { "true" => return Ok(K::U(1)), "false" => return Ok(K::U(0)), _ => {} } }
            if let Vals::Flag(t, x) = f.vals { if w.eq_ignore_ascii_case(t) { return Ok(K::U(1)); } if w.eq_ignore_ascii_case(x) { return Ok(K::U(0)); } }
            let hit = match f.vals { Vals::Map(m) => m.iter().find(|x| x.1.eq_ignore_ascii_case(&w)).map(|x| x.0), Vals::Fn(g) => (0..65536).find(|v| g(*v).is_some_and(|s| s.eq_ignore_ascii_case(&w))), _ => None };
            hit.map(K::U).ok_or_else(|| bad("number", &w))
        }
        Ty::Float => w.parse().map(K::F).map_err(|_| bad("number", &w)),
        Ty::Duration => { let neg = w.starts_with('-'); let x: f64 = w.parse().map_err(|_| bad("time offset", &w))?;
            // Parse digits exactly; f64 cannot hold epoch nanoseconds.
            let (s, n) = w.trim_start_matches('-').split_once('.').unwrap_or((w.trim_start_matches('-'), "")); let ns: String = format!("{n:0<9}").chars().take(9).collect();
            let v = match (s.parse::<i64>(), ns.parse::<i64>()) { (Ok(s), Ok(n)) => s * 1_000_000_000 + n, _ => (x.abs() * 1e9) as i64 }; Ok(K::D(if neg { -v } else { v })) }
        Ty::Time => parse_time(&w).map(K::T).ok_or_else(|| bad("date and time", &w)),
        Ty::Str => Ok(K::S(w)),
        Ty::Bytes | Ty::Proto | Ty::None => if quoted { Ok(K::S(w)) } else { bytes_lit(&w).map(K::Y).ok_or_else(|| bad("byte sequence", &w)) },
        Ty::Mac => bytes_lit(&w).filter(|b| b.len() == 6).map(K::Y).ok_or_else(|| bad("MAC address", &w)),
        Ty::Ipv4 => { let (a, l) = w.split_once('/').map_or((w.as_str(), 32), |(a, l)| (a, l.parse().unwrap_or(99))); let ip = a.parse::<std::net::Ipv4Addr>().ok();
            match ip { Some(i) if l <= 32 => Ok(K::Net4(i.into(), if l == 0 { 0 } else { u32::MAX << (32 - l) })), _ => Err(bad("IPv4 address or hostname", &w)) } }
        Ty::Ipv6 => { let (a, l) = w.split_once('/').map_or((w.as_str(), 128), |(a, l)| (a, l.parse().unwrap_or(999))); match a.parse::<std::net::Ipv6Addr>() { Ok(i) if l <= 128 => Ok(K::Net6(i.into(), if l == 0 { 0 } else { u128::MAX << (128 - l) })), _ => Err(bad("IPv6 address", &w)) } }
    }
}
fn parse_time(s: &str) -> Option<i64> {
    use chrono::{Local, NaiveDateTime, TimeZone};
    if let Ok(e) = s.parse::<f64>() { return Some((e * 1e9) as i64); }
    let (t, utc) = match s.strip_suffix('Z').or(s.strip_suffix(" UTC")) { Some(t) => (t, true), None => (s, false) };
    let t = t.replace('T', " ");
    let n = ["%Y-%m-%d %H:%M:%S%.f", "%b %d, %Y %H:%M:%S%.f", "%Y-%m-%d %H:%M"].iter().find_map(|f| NaiveDateTime::parse_from_str(&t, f).ok())
        .or_else(|| NaiveDateTime::parse_from_str(&format!("{t} 00:00:00"), "%Y-%m-%d %H:%M:%S").ok())?;
    if utc { n.and_utc().timestamp_nanos_opt() } else { Local.from_local_datetime(&n).earliest()?.timestamp_nanos_opt() }
}
