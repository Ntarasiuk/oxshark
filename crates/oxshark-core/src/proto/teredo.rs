//! Teredo: IPv6 tunnelled over UDP through NATs (RFC 4380).
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    TEREDO = proto("teredo", "Teredo IPv6 over UDP tunneling", "Teredo");
    AUTH = none("teredo.auth", "Teredo Authentication header");
    IDL = uint("teredo.auth.idlen", "Client identifier length");
    AUL = uint("teredo.auth.aulen", "Authentication value length");
    AID = bytes("teredo.auth.id", "Client identifier");
    AVAL = bytes("teredo.auth.value", "Authentication value");
    NONCE = bytes("teredo.auth.nonce", "Nonce value");
    CONF = bytes("teredo.auth.conf", "Confirmation byte");
    ORIG = none("teredo.orig", "Teredo Origin Indication header");
    OPORT = uint("teredo.orig.port", "Origin UDP port");
    OADDR = ipv4("teredo.orig.addr", "Origin IPv4 address");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&TEREDO, teredo).on(&[On(Udp, 3544)]).heur(|d| hdr(d).is_some()).tunnel()] };

/// Offset of the IPv6 header, if the optional headers and it are well formed.
fn hdr(d: &[u8]) -> Option<usize> {
    let mut o = 0;
    if d.get(..2)? == [0, 1] { o = 4 + 9 + d.get(2).copied()? as usize + d.get(3).copied()? as usize; }
    if d.get(o..o + 2)? == [0, 0] { o += 8; }
    (d.get(o)? >> 4 == 6 && d.len() >= o + 40).then_some(o)
}
fn teredo<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let end = hdr(b.d).ok_or(Short)?;
    cx.layer(&TEREDO, b, end);
    let mut o = 0;
    if b.be16(0)? == 1 {
        let (i, a) = (b.u8(2)? as usize, b.u8(3)? as usize);
        cx.add(&AUTH, b, 0, 13 + i + a, Value::None); cx.open();
        cx.be(&IDL, b, 2, 1)?; cx.be(&AUL, b, 3, 1)?; o = 4;
        if i > 0 { cx.bytes(&AID, b, o, i)?; o += i; }
        if a > 0 { cx.bytes(&AVAL, b, o, a)?; o += a; }
        cx.bytes(&NONCE, b, o, 8)?; cx.bytes(&CONF, b, o + 8, 1)?; o += 9;
        cx.close();
    }
    if b.be16(o)? == 0 {
        cx.add(&ORIG, b, o, 8, Value::None); cx.open();
        // Both are obfuscated with ones so NATs leave them alone.
        cx.add(&OPORT, b, o + 2, 2, Value::U(!b.be16(o + 2)? as u64)); cx.add(&OADDR, b, o + 4, 4, Value::Ip4((!b.be32(o + 4)?).to_be_bytes()));
        cx.close();
    }
    if !cx.call_named("ipv6", b.at(end)) { cx.data(b.at(end)); }
    Ok(())
}
