//! Attribute tables shared by RADIUS and Diameter.
use crate::dissect::*;
use crate::field::*;

/// Wire type of an attribute value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum K { Oct, Str, U32, U64, I32, I64, F32, F64, Ip4, Ip6, Prefix6, Addr, Time, Grp, /** Tagged (RFC 2868) */ TagInt, TagStr, Enc }
pub struct Attr { pub vendor: u32, pub code: u32, pub kind: K, pub f: Field }

pub const fn ty(k: K) -> Ty {
    match k { K::Oct | K::Prefix6 | K::Addr | K::Grp | K::Enc => Ty::Bytes, K::Str | K::TagStr => Ty::Str, K::U32 | K::U64 | K::TagInt => Ty::Uint, K::I32 | K::I64 => Ty::Int, K::F32 | K::F64 => Ty::Float, K::Ip4 => Ty::Ipv4, K::Ip6 => Ty::Ipv6, K::Time => Ty::Time }
}
pub const fn swap<const N: usize>(s: &str, from: u8, to: u8) -> [u8; N] {
    let b = s.as_bytes(); let mut o = [0; N]; let mut i = 0;
    while i < N { o[i] = if b[i] == from { to } else { b[i] }; i += 1; }
    o
}
pub const fn text(b: &'static [u8]) -> &'static str { match std::str::from_utf8(b) { Ok(s) => s, Err(_) => panic!("not UTF-8") } }
/// Declares `ATTRS` (sorted by vendor, code) and `FIELDS`. Names are written with the separator the field registry uses;
/// labels always use dashes.
#[macro_export]
macro_rules! attrs {
    ($pre:literal; $($vendor:literal $code:literal $kind:ident $name:literal $(= $vals:expr)?;)*) => {
        pub static ATTRS: [$crate::proto::attrs::Attr; [$($code as u32),*].len()] = [$($crate::proto::attrs::Attr { vendor: $vendor, code: $code, kind: $crate::proto::attrs::K::$kind, f: {
            const L: &[u8] = &$crate::proto::attrs::swap::<{ $name.len() }>($name, b'_', b'-');
            #[allow(unused_mut)]
            let mut f = $crate::field::Field::new(concat!($pre, $name), $crate::proto::attrs::text(L), $crate::proto::attrs::ty($crate::proto::attrs::K::$kind));
            $(f = f.vals($vals);)?
            f
        } }),*];
        pub static ATTR_FIELDS: [&$crate::field::Field; ATTRS.len()] = { let mut a = [&ATTRS[0].f; ATTRS.len()]; let mut i = 0; while i < a.len() { a[i] = &ATTRS[i].f; i += 1; } a };
    };
}
pub fn find(t: &'static [Attr], vendor: u32, code: u32) -> Option<&'static Attr> { t.binary_search_by_key(&(vendor, code), |a| (a.vendor, a.code)).ok().map(|i| &t[i]) }

impl<'a> Cx<'a> {
    /// Decodes a plain attribute value; `None` when the length does not fit the type.
    pub fn attr_value(&self, k: K, b: Buf<'a>) -> Option<Value<'a>> {
        let l = b.len();
        Some(match k {
            K::Str | K::TagStr => Value::S(self.utf8(b.d)),
            K::U32 | K::U64 | K::TagInt => { if !matches!(l, 1..=4 | 8) { return None; } Value::U(b.be(0, l).ok()?) }
            K::I32 => { if l != 4 { return None; } Value::I(b.be32(0).ok()? as i32 as i64) }
            K::I64 => { if l != 8 { return None; } Value::I(b.be64(0).ok()? as i64) }
            K::F32 => { if l != 4 { return None; } Value::F(f32::from_bits(b.be32(0).ok()?) as f64) }
            K::F64 => { if l != 8 { return None; } Value::F(f64::from_bits(b.be64(0).ok()?)) }
            K::Ip4 => { if l != 4 { return None; } Value::Ip4(b.arr(0).ok()?) }
            K::Ip6 => { if l != 16 { return None; } Value::Ip6(b.arr(0).ok()?) }
            K::Time => { if l != 4 { return None; } Value::T(b.be32(0).ok()? as i64 * 1_000_000_000) }
            K::Oct | K::Prefix6 | K::Addr | K::Grp | K::Enc => Value::Y(b.d),
        })
    }
}
