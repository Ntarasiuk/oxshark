# Writing a dissector

Each protocol family is one file in `crates/oxshark-core/src/proto/`, exporting `pub static MODULE: Module`,
listed in `proto/mod.rs`. Read `dissect.rs` (API) and `proto/link.rs` / `proto/ip.rs` (examples) first.

```rust
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::Frame;

fields! {
    FOO = proto("foo", "Foo Protocol", "FOO");               // name, tree label, Protocol column
    FOO_TYPE = uint("foo.type", "Type").vals(&[(1, "Request"), (2, "Reply")]);
    FOO_FLAGS = hex("foo.flags", "Flags", 2);                 // shown as 0x%02x
    FOO_URGENT = boolean("foo.flags.urgent", "Urgent");
    FOO_NAME = string("foo.name", "Name");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&FOO, foo).on(&[On(Tcp, 4242), On(Udp, 4242), HeurTcp]).heur(is_foo).frame(foo_frame),
] };

/// Cheap, strict content check. Rejects other traffic on our port; required for HeurTcp/HeurUdp.
fn is_foo(d: &[u8]) -> bool { d.len() >= 4 && d[0] == 0xf0 && matches!(d[1], 1 | 2) }

/// TCP framing: how long is the message at the front of `d`?
fn foo_frame(d: &[u8]) -> Frame {
    if d.len() < 4 { return Frame::Need(4); }
    if d[0] != 0xf0 { return Frame::Reject; }
    let n = 4 + u16::from_be_bytes([d[2], d[3]]) as usize;
    if d.len() < n { Frame::Need(n) } else { Frame::Pdu(n) }
}

fn foo<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&FOO, b, b.len());                       // starts a protocol layer
    let t = cx.be(&FOO_TYPE, b, 1, 1)?;                       // read + add node + return value
    cx.be(&FOO_FLAGS, b, 0, 1)?;
    cx.open();                                                // children of the last node
    cx.bits(&FOO_URGENT, b, 0, 1, 0x80)?;
    cx.close();
    let len = b.be16(2)? as usize;                            // read without adding
    let name = cx.str(&FOO_NAME, b, 4, len)?;
    append!(cx, n, ", {name}");                               // extends the layer's label
    info!(cx, "{} {name}", FOO_TYPE.lookup(t).unwrap_or("Unknown"));   // Info column
    Ok(())
}
```

Rules
- **Never panic.** Input is hostile. All `Buf` reads are bounds-checked and return `R`; use `?`. Guard loops
  against zero-length advances, bound recursion, use `checked_/wrapping_/saturating_` arithmetic on
  packet-supplied values, and never allocate a size taken from the packet.
- **Field names, types and values match Wireshark.** Check with `tshark -G fields | grep foo` and
  `tools/compare.py foo capture.pcap -v`. Info text should match `tshark -r` too where practical.
- Code must work in every mode: in `Filter`/`Columns` mode `add` stores little or nothing, so never read
  back `cx.nodes` to make parsing decisions. Skip expensive formatting via the macros
  (`info!`, `append!`, `label!`, `text!`), which only format when needed.
- `cx.be`/`cx.le` big/little-endian ints; `bits`/`bits_le`/`flags`/`flags_le` bitfields; `bytes`, `str`, `cstr`, `utf16`,
  `ip4`, `ip6`, `mac`; `gen` for computed `[bracketed]` nodes; `add` for full control; `add_str` for run-time strings.
- Nested protocols: `cx.dispatch(table, key, buf)`, `cx.call_named("http", buf)`, `cx.call(func, buf)`.
- Bytes not present in the frame (decompressed, decrypted, reassembled): `let b2 = cx.source_vec("Name", &vec);`
- Response/request matching, decryption, header compression: implement `stream::Decoder` and register with
  `.decoder(|| Box::new(MyDecoder::default()))`. It sees each direction's in-order bytes once, does the framing,
  and attaches `Meta` (`kv` generated fields, `headers`, `inner` decoded messages) that the dissector reads back
  through `cx.pdu` / `cx.add_meta()`. Dissection itself is random-access and must stay stateless.
  For UDP the decoder is called once per datagram and only its `meta` is used.
- Dissectors that carry IP inside UDP must be marked `.tunnel()`.
- Do not copy code or tables from Wireshark (GPL): write from the RFC/spec. Names and numeric assignments are facts.
