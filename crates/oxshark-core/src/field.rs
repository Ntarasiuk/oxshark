//! Static field definitions and the values dissectors attach to them.
use std::borrow::Cow;
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty { Proto, None, Bool, Uint, Int, Float, Str, Bytes, Ipv4, Ipv6, Mac, Time, Duration, Frame }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disp { Dec, Hex(u8), DecHex(u8), HexDec(u8), Oct, Char }

#[derive(Clone, Copy)]
pub enum Vals {
    None,
    Map(&'static [(u64, &'static str)]),
    Fn(fn(u64) -> Option<&'static str>),
    Flag(&'static str, &'static str),
}

/// A named, typed protocol field. Names follow Wireshark's registry so filters carry over.
pub struct Field {
    pub name: &'static str,
    pub label: &'static str,
    /// Protocol short name for the Protocol column (protocol fields only).
    pub short: &'static str,
    pub ty: Ty,
    pub disp: Disp,
    pub vals: Vals,
    pub alias: &'static [&'static str],
    pub units: &'static str,
    /// Bits drawn for a bit field when that is less than its whole bytes.
    pub width: u8,
}

impl std::fmt::Debug for Field { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(self.name) } }
impl Field {
    pub const fn new(name: &'static str, label: &'static str, ty: Ty) -> Self {
        Field { name, label, short: "", ty, disp: Disp::Dec, vals: Vals::None, alias: &[], units: "", width: 0 }
    }
    pub const fn alias(mut self, a: &'static [&'static str]) -> Self { self.alias = a; self }
    pub const fn vals(mut self, v: &'static [(u64, &'static str)]) -> Self { self.vals = Vals::Map(v); self }
    pub const fn vals_fn(mut self, f: fn(u64) -> Option<&'static str>) -> Self { self.vals = Vals::Fn(f); self }
    pub const fn flag(mut self, t: &'static str, f: &'static str) -> Self { self.vals = Vals::Flag(t, f); self }
    pub const fn units(mut self, u: &'static str) -> Self { self.units = u; self }
    pub const fn width(mut self, w: u8) -> Self { self.width = w; self }
    pub const fn disp(mut self, d: Disp) -> Self { self.disp = d; self }
    pub fn lookup(&self, v: u64) -> Option<&'static str> {
        match self.vals {
            Vals::Map(m) => m.iter().find(|x| x.0 == v).map(|x| x.1),
            Vals::Fn(f) => f(v),
            Vals::Flag(t, f) => Some(if v != 0 { t } else { f }),
            Vals::None => None,
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self.ty {
            Ty::Proto => "Protocol", Ty::None => "Label", Ty::Bool => "Boolean", Ty::Uint => "Unsigned integer",
            Ty::Int => "Signed integer", Ty::Float => "Floating point", Ty::Str => "Character string",
            Ty::Bytes => "Byte sequence", Ty::Ipv4 => "IPv4 address", Ty::Ipv6 => "IPv6 address",
            Ty::Mac => "Ethernet or other MAC address", Ty::Time => "Date and time", Ty::Duration => "Time offset",
            Ty::Frame => "Frame number",
        }
    }
}

// Terse constructors used inside `fields!`.
pub const fn proto(name: &'static str, label: &'static str, short: &'static str) -> Field {
    let mut f = Field::new(name, label, Ty::Proto); f.short = short; f
}
pub const fn none(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::None) }
pub const fn boolean(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Bool).flag("Set", "Not set") }
pub const fn uint(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Uint) }
/// Unsigned integer shown as hex; `digits` is the zero-padded width.
pub const fn hex(n: &'static str, l: &'static str, digits: u8) -> Field { Field::new(n, l, Ty::Uint).disp(Disp::Hex(digits)) }
pub const fn int(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Int) }
pub const fn float(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Float) }
pub const fn string(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Str) }
pub const fn bytes(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Bytes) }
pub const fn ipv4(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Ipv4) }
pub const fn ipv6(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Ipv6) }
pub const fn mac(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Mac) }
pub const fn time(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Time) }
pub const fn duration(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Duration) }
pub const fn framenum(n: &'static str, l: &'static str) -> Field { Field::new(n, l, Ty::Frame) }

/// Declares field statics plus a `FIELDS` slice for the registry.
#[macro_export]
macro_rules! fields {
    ($($id:ident = $e:expr;)*) => {
        $(pub static $id: $crate::field::Field = $e;)*
        pub static FIELDS: &[&$crate::field::Field] = &[$(&$id),*];
    };
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Value<'a> {
    None,
    U(u64),
    I(i64),
    F(f64),
    B(bool),
    S(&'a str),
    Y(&'a [u8]),
    Ip4([u8; 4]),
    Ip6([u8; 16]),
    Mac([u8; 6]),
    /// Absolute time, nanoseconds since the Unix epoch.
    T(i64),
    /// Relative time in nanoseconds.
    D(i64),
}

impl<'a> Value<'a> {
    pub fn as_u64(&self) -> Option<u64> {
        match *self { Value::U(v) => Some(v), Value::I(v) => Some(v as u64), Value::B(b) => Some(b as u64), _ => None }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Value::U(v) => Some(v as f64), Value::I(v) => Some(v as f64), Value::F(v) => Some(v),
            Value::B(b) => Some(b as u8 as f64), Value::D(v) | Value::T(v) => Some(v as f64 / 1e9), _ => None,
        }
    }
    pub fn is_none(&self) -> bool { matches!(self, Value::None) }
    /// Raw rendering, the same text `tshark -T fields` prints.
    pub fn show(&self, f: &Field) -> Cow<'a, str> {
        match *self {
            Value::None => Cow::Borrowed(""),
            Value::S(s) => Cow::Borrowed(s),
            Value::U(v) => Cow::Owned(match f.disp {
                Disp::Hex(w) | Disp::HexDec(w) => format!("0x{:0w$x}", v, w = w as usize),
<<<<<<< HEAD
=======
                Disp::Oct => format!("0{v:o}"),
                // tshark escapes the NUL twice in field output.
                Disp::Char => match v as u8 { 0 => "'\\\\0'".into(), c @ 0x20..=0x7e => format!("'{}'", c as char), c => format!("'\\\\x{c:02x}'") },
>>>>>>> t3/add-protocol-dissectors
                _ => v.to_string(),
            }),
            Value::I(v) => Cow::Owned(v.to_string()),
            Value::F(v) => Cow::Owned(v.to_string()),
            Value::B(b) => Cow::Borrowed(if b { "True" } else { "False" }),
            Value::Y([]) => Cow::Borrowed("<MISSING>"),
            Value::Y(b) => Cow::Owned(hexstr(b)),
            Value::Ip4(a) => Cow::Owned(std::net::Ipv4Addr::from(a).to_string()),
            Value::Ip6(a) => Cow::Owned(std::net::Ipv6Addr::from(a).to_string()),
            Value::Mac(a) => Cow::Owned(mac_str(&a)),
            Value::T(NO_TIME) => Cow::Borrowed("NULL"),
            Value::T(t) => Cow::Owned(fmt_time_utc(t)),
            Value::D(d) => Cow::Owned(fmt_dur(d)),
        }
    }
    /// Human rendering for the packet tree, with value strings and units applied.
    pub fn pretty(&self, f: &Field) -> String {
        match *self {
            Value::U(v) => {
                let n = match f.disp {
                    Disp::DecHex(w) => format!("{v} (0x{:0w$x})", v, w = w as usize),
                    Disp::HexDec(w) => format!("0x{:0w$x} ({v})", v, w = w as usize),
                    _ => self.show(f).into_owned(),
                };
                match f.lookup(v) {
                    Some(s) => format!("{s} ({n})"),
                    None if matches!(f.vals, Vals::None) => if f.units.is_empty() { n } else { format!("{n} {}", f.units) },
                    None => format!("Unknown ({n})"),
                }
            }
            Value::B(b) => f.lookup(b as u64).unwrap_or(if b { "True" } else { "False" }).to_string(),
            Value::Y(b) if b.is_empty() => "<MISSING>".into(),
            Value::Y(b) if b.len() > 64 => format!("{}…", hexstr(&b[..64])),
            Value::S(s) => escape(s),
            Value::D(d) => match d.unsigned_abs() {
                0 | 1_000_000_000.. => format!("{} seconds", self.show(f)),
                1 | 0..1_000 => format!("{d} nanosecond{}", if d.abs() == 1 { "" } else { "s" }),
                1_000..1_000_000 => format!("{:.3} microseconds", d as f64 / 1e3),
                _ => format!("{:.6} milliseconds", d as f64 / 1e6),
            },
            _ if !f.units.is_empty() => format!("{} {}", self.show(f), f.units),
            _ => self.show(f).into_owned(),
        }
    }
}

/// Timestamp value meaning "not set"; shown as `NULL`.
pub const NO_TIME: i64 = i64::MIN;
pub fn escape(s: &str) -> String {
    if !s.bytes().any(|c| c < 0x20 || c == 0x7f) { return s.to_string(); }
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\r' => o.push_str("\\r"), '\n' => o.push_str("\\n"), '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => { let _ = write!(o, "\\x{:02x}", c as u32); }
            c => o.push(c),
        }
    }
    o
}

pub fn hexstr(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b { s.push(H[(x >> 4) as usize] as char); s.push(H[(x & 15) as usize] as char); }
    s
}
pub fn mac_str(a: &[u8]) -> String {
    let mut s = String::with_capacity(a.len() * 3);
    for (i, x) in a.iter().enumerate() { if i > 0 { s.push(':'); } let _ = write!(s, "{x:02x}"); }
    s
}
pub fn fmt_dur(d: i64) -> String {
    let a = d.unsigned_abs();
    format!("{}{}.{:09}", if d < 0 { "-" } else { "" }, a / 1_000_000_000, a % 1_000_000_000)
}
/// (year, month, day, hour, minute, second, nanos) in UTC.
pub fn civil(t: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let secs = t.div_euclid(1_000_000_000);
    let ns = t.rem_euclid(1_000_000_000) as u32;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400) as u32;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d, sod / 3600, sod / 60 % 60, sod % 60, ns)
}
/// Inverse of [`civil`] for whole seconds.
pub fn from_civil(y: i64, m: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m as i64 - 3 } else { m as i64 + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    ((era * 146097 + doe - 719468) * 86400 + h as i64 * 3600 + mi as i64 * 60 + s as i64) * 1_000_000_000
}
pub fn fmt_time_utc(t: i64) -> String {
    let (y, m, d, h, mi, s, ns) = civil(t);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ns:09}Z")
}
