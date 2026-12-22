//! Redis serialization protocol (RESP2/RESP3), memcached (text and binary) and the MongoDB wire protocol.
use super::common::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};
use std::io::Read;

fields! {
    MC = proto("memcache", "Memcache Protocol", "MEMCACHE");
    MC_CAS = uint("memcache.cas", "CAS");
    MC_COMMAND = string("memcache.command", "Command");
    MC_DATA_TYPE = uint("memcache.data_type", "Data type").vals(&[(0,"Raw bytes")]);
    MC_EXPIRATION = uint("memcache.expiration", "Expiration");
    MC_EXTRAS = none("memcache.extras", "Extras");
    MC_EXTRAS_DELTA = uint("memcache.extras.delta", "Amount to add");
    MC_EXTRAS_EXPIRATION = uint("memcache.extras.expiration", "Expiration");
    MC_EXTRAS_FLAGS = hex("memcache.extras.flags", "Flags", 8);
    MC_EXTRAS_INITIAL = uint("memcache.extras.initial", "Initial value");
    MC_EXTRAS_LENGTH = uint("memcache.extras.length", "Extras length");
    MC_EXTRAS_RESPONSE = uint("memcache.extras.response", "Response");
    MC_EXTRAS_UNKNOWN = bytes("memcache.extras.unknown", "Unknown");
    MC_FLAGS = uint("memcache.flags", "Flags");
    MC_KEY = string("memcache.key", "Key");
    MC_KEY_LENGTH = uint("memcache.key.length", "Key Length");
    MC_MAGIC = uint("memcache.magic", "Magic").vals(&[(128,"Request"),(129,"Response")]);
    MC_NAME = string("memcache.name", "Stat name");
    MC_NAME_VALUE = string("memcache.name_value", "Stat value");
    MC_NOREPLY = string("memcache.noreply", "Noreply");
    MC_OPAQUE = uint("memcache.opaque", "Opaque");
    MC_OPCODE = uint("memcache.opcode", "Opcode").vals(&[(0,"Get"),(1,"Set"),(2,"Add"),(3,"Replace"),(4,"Delete"),(5,"Increment"),(6,"Decrement"),(7,"Quit"),(8,"Flush"),(9,"Get Quietly"),(10,"No-op"),(11,"Version"),(12,"Get Key"),(13,"Get Key Quietly"),(14,"Append"),(15,"Prepend"),(16,"Statistics"),(17,"Set Quietly"),(18,"Add Quietly"),(19,"Replace Quietly"),(20,"Delete Quietly"),(21,"Increment Quietly"),(22,"Decrement Quietly"),(23,"Quit Quietly"),(24,"Flush Quietly"),(25,"Append Quietly"),(26,"Prepend Quietly"),(27,"Verbosity"),(28,"Touch"),(29,"Get and Touch"),(30,"Get and Touch Quietly"),(32,"List SASL Mechanisms"),(33,"SASL Authenticate"),(34,"SASL Step")]);
    MC_RESERVED = uint("memcache.reserved", "Reserved");
    MC_RESPONSE = string("memcache.response", "Response");
    MC_SLABCLASS = uint("memcache.slabclass", "Slab class");
    MC_STATUS = uint("memcache.status", "Status").vals(&[(0,"No error"),(1,"Key not found"),(2,"Key exists"),(3,"Value too big"),(4,"Invalid arguments"),(5,"Item not stored"),(6,"Non-numeric value"),(0x20,"Authentication error"),(0x21,"Authentication continue"),(0x81,"Unknown command"),(0x82,"Out of memory")]);
    MC_STATUS_RESPONSE = none("memcache.status.response", "Error response");
    MC_SUBCOMMAND = string("memcache.subcommand", "Sub command");
    MC_TOTAL_BODY_LENGTH = uint("memcache.total_body_length", "Total body length");
    MC_VALUE = string("memcache.value", "Value");
    MC_VALUE_LENGTH = uint("memcache.value.length", "Value length");
    MC_VERSION = string("memcache.version", "Version");
    MG = proto("mongo", "Mongo Wire Protocol", "MONGO");
    MG_COLLECTION_NAME = string("mongo.collection_name", "Collection Name");
    MG_COMMANDARGS = none("mongo.commandargs", "CommandArgs");
    MG_COMMANDNAME = string("mongo.commandname", "commandName");
    MG_COMMANDREPLY = none("mongo.commandreply", "CommandReply");
    MG_COMPRESSION = none("mongo.compression", "Compression Info");
    MG_COMPRESSION_COMPRESSED_DATA = none("mongo.compression.compressed_data", "Compressed Data");
    MG_COMPRESSION_COMPRESSOR = int("mongo.compression.compressor", "Compressor").vals(&[(0,"Noop (Uncompressed)"),(1,"Snappy"),(2,"Zlib"),(3,"Zstd")]);
    MG_COMPRESSION_ORIGINAL_OPCODE = int("mongo.compression.original_opcode", "Original OpCode").vals(&[(1,"Reply"),(1000,"Message"),(2001,"Update document"),(2002,"Insert document"),(2003,"Reserved"),(2004,"Query"),(2005,"Get More"),(2006,"Delete document"),(2007,"Kill Cursors"),(2010,"Command Request"),(2011,"Command Reply"),(2012,"Compressed Data"),(2013,"Extensible Message Format")]);
    MG_COMPRESSION_ORIGINAL_SIZE = int("mongo.compression.original_size", "Uncompressed Size");
    MG_COMPRESSION_UNSUPPORTED_COMPRESSED = none("mongo.compression.unsupported_compressed", "Unsupported Compressed Data");
    MG_CURSOR_ID = int("mongo.cursor_id", "Cursor ID");
    MG_DATABASE = string("mongo.database", "database");
    MG_DATABASE_NAME = string("mongo.database_name", "Database Name");
    MG_DELETE_FLAGS = none("mongo.delete.flags", "Delete Flags");
    MG_DELETE_FLAGS_SINGLEREMOVE = boolean("mongo.delete.flags.singleremove", "Single Remove");
    MG_DOCUMENT = none("mongo.document", "Document");
    MG_DOCUMENT_EMPTY = none("mongo.document.empty", "Empty Document");
    MG_DOCUMENT_LENGTH = int("mongo.document.length", "Document length");
    MG_DOCUMENT_ZERO = bytes("mongo.document.zero", "Zero");
    MG_ELEMENT_LENGTH = int("mongo.element.length", "Length");
    MG_ELEMENT_NAME = string("mongo.element.name", "Element");
    MG_ELEMENT_TYPE = uint("mongo.element.type", "Type").disp(Disp::HexDec(2)).vals(&[(1,"Double"),(2,"String"),(3,"Document"),(4,"Array"),(5,"Binary"),(6,"Undefined"),(7,"Object ID"),(8,"Boolean"),(9,"Datetime"),(10,"NULL"),(11,"Regular Expression"),(12,"DBPointer"),(13,"JavaScript Code"),(14,"Symbol"),(15,"JavaScript Code w/Scope"),(16,"Int32"),(17,"Timestamp"),(18,"Int64"),(19,"128-bit decimal floating point"),(255,"Min Key"),(127,"Max Key")]);
    MG_ELEMENT_VALUE_BOOL = boolean("mongo.element.value.bool", "Value");
    MG_ELEMENT_VALUE_BYTES = bytes("mongo.element.value.bytes", "Value");
    MG_ELEMENT_VALUE_DECIMAL128 = bytes("mongo.element.value.decimal128", "Value");
    MG_ELEMENT_VALUE_DOUBLE = float("mongo.element.value.double", "Value");
    MG_ELEMENT_VALUE_INT = int("mongo.element.value.int", "Value");
    MG_ELEMENT_VALUE_INT64 = int("mongo.element.value.int64", "Value");
    MG_ELEMENT_VALUE_JS_CODE = none("mongo.element.value.js_code", "JavaScript code");
    MG_ELEMENT_VALUE_JS_SCOPE = none("mongo.element.value.js_scope", "JavaScript scope");
    MG_ELEMENT_VALUE_LENGTH = int("mongo.element.value.length", "Length");
    MG_ELEMENT_VALUE_OBJECTID = bytes("mongo.element.value.objectid", "ObjectID");
    MG_ELEMENT_VALUE_OBJECTID_HOST = hex("mongo.element.value.objectid.host", "ObjectID Host", 6);
    MG_ELEMENT_VALUE_OBJECTID_INC = uint("mongo.element.value.objectid.inc", "ObjectID Inc");
    MG_ELEMENT_VALUE_OBJECTID_MACHINE_ID = bytes("mongo.element.value.objectid.machine_id", "ObjectID Machine");
    MG_ELEMENT_VALUE_OBJECTID_PID = uint("mongo.element.value.objectid.pid", "ObjectID PID");
    MG_ELEMENT_VALUE_OBJECTID_TIME = int("mongo.element.value.objectid.time", "ObjectID Time");
    MG_ELEMENT_VALUE_REGEX_OPTIONS = string("mongo.element.value.regex.options", "Value");
    MG_ELEMENT_VALUE_REGEX_PATTERN = string("mongo.element.value.regex.pattern", "Value");
    MG_ELEMENT_VALUE_STRING = string("mongo.element.value.string", "Value");
    MG_ELEMENTS = none("mongo.elements", "Elements");
    MG_FULL_COLLECTION_NAME = string("mongo.full_collection_name", "fullCollectionName");
    MG_INSERT_FLAGS = none("mongo.insert.flags", "Insert Flags");
    MG_INSERT_FLAGS_CONTINUEONERROR = boolean("mongo.insert.flags.continueonerror", "ContinueOnError");
    MG_MESSAGE = string("mongo.message", "Message");
    MG_MESSAGE_LENGTH = int("mongo.message_length", "Message Length");
    MG_METADATA = none("mongo.metadata", "metadata");
    MG_MSG_CHECKSUM = hex("mongo.msg.checksum", "Checksum", 8);
    MG_MSG_CHECKSUM_STATUS = uint("mongo.msg.checksum.status", "Checksum Status").vals(&[(0,"Bad"),(1,"Good")]);
    MG_MSG_FLAGS = hex("mongo.msg.flags", "Message Flags", 8);
    MG_MSG_FLAGS_CHECKSUMPRESENT = boolean("mongo.msg.flags.checksumpresent", "ChecksumPresent");
    MG_MSG_FLAGS_EXHAUSTALLOWED = boolean("mongo.msg.flags.exhaustallowed", "ExhaustAllowed");
    MG_MSG_FLAGS_MORETOCOME = boolean("mongo.msg.flags.moretocome", "MoreToCome");
    MG_MSG_SECTIONS_SECTION = none("mongo.msg.sections.section", "Section");
    MG_MSG_SECTIONS_SECTION_BODY = none("mongo.msg.sections.section.body", "BodyDocument");
    MG_MSG_SECTIONS_SECTION_DOC_SEQUENCE = none("mongo.msg.sections.section.doc_sequence", "DocumentSequence");
    MG_MSG_SECTIONS_SECTION_DOC_SEQUENCE_ID = string("mongo.msg.sections.section.doc_sequence_id", "SeqID");
    MG_MSG_SECTIONS_SECTION_KIND = int("mongo.msg.sections.section.kind", "Kind").vals(&[(0,"Body"),(1,"Document Sequence")]);
    MG_MSG_SECTIONS_SECTION_SIZE = int("mongo.msg.sections.section.size", "Size");
    MG_NUMBER_RETURNED = int("mongo.number_returned", "Number Returned");
    MG_NUMBER_TO_CURSOR_IDS = int("mongo.number_to_cursor_ids", "Number of Cursor IDS");
    MG_NUMBER_TO_RETURN = int("mongo.number_to_return", "Number to Return");
    MG_NUMBER_TO_SKIP = int("mongo.number_to_skip", "Number To Skip");
    MG_OPCODE = int("mongo.opcode", "OpCode").vals(&[(1,"Reply"),(1000,"Message"),(2001,"Update document"),(2002,"Insert document"),(2003,"Reserved"),(2004,"Query"),(2005,"Get More"),(2006,"Delete document"),(2007,"Kill Cursors"),(2010,"Command Request"),(2011,"Command Reply"),(2012,"Compressed Data"),(2013,"Extensible Message Format")]);
    MG_OUTPUTDOCS = none("mongo.outputdocs", "OutputDocs");
    MG_QUERY = none("mongo.query", "Query");
    MG_QUERY_FLAGS = none("mongo.query.flags", "Query Flags");
    MG_QUERY_FLAGS_AWAITDATA = boolean("mongo.query.flags.awaitdata", "AwaitData");
    MG_QUERY_FLAGS_EXHAUST = boolean("mongo.query.flags.exhaust", "Exhaust");
    MG_QUERY_FLAGS_NO_CURSOR_TIMEOUT = boolean("mongo.query.flags.no_cursor_timeout", "No Cursor Timeout");
    MG_QUERY_FLAGS_OP_LOG_REPLY = boolean("mongo.query.flags.op_log_reply", "Op Log Reply");
    MG_QUERY_FLAGS_PARTIAL = boolean("mongo.query.flags.partial", "Partial");
    MG_QUERY_FLAGS_SLAVE_OK = boolean("mongo.query.flags.slave_ok", "Slave OK");
    MG_QUERY_FLAGS_TAILABLE_CURSOR = boolean("mongo.query.flags.tailable_cursor", "Tailable Cursor");
    MG_REPLY_FLAGS = none("mongo.reply.flags", "Reply Flags");
    MG_REPLY_FLAGS_AWAITCAPABLE = boolean("mongo.reply.flags.awaitcapable", "Await Capable");
    MG_REPLY_FLAGS_CURSORNOTFOUND = boolean("mongo.reply.flags.cursornotfound", "Cursor Not Found");
    MG_REPLY_FLAGS_QUERYFAILURE = boolean("mongo.reply.flags.queryfailure", "Query Failure");
    MG_REPLY_FLAGS_SHAREDCONFIGSTALE = boolean("mongo.reply.flags.sharedconfigstale", "Shared Config Stale");
    MG_REQUEST_ID = uint("mongo.request_id", "Request ID").disp(Disp::HexDec(8));
    MG_RESPONSE_TO = uint("mongo.response_to", "Response To").disp(Disp::HexDec(8));
    MG_RETURN_FIELD_SELECTOR = none("mongo.return_field_selector", "Return Field Selector");
    MG_SELECTOR = none("mongo.selector", "Selector");
    MG_STARTING_FROM = int("mongo.starting_from", "Starting From");
    MG_UNKNOWN = bytes("mongo.unknown", "Unknown");
    MG_UPDATE = none("mongo.update", "Update");
    MG_UPDATE_FLAGS = none("mongo.update.flags", "Update Flags");
    MG_UPDATE_FLAGS_MULTIUPDATE = boolean("mongo.update.flags.multiupdate", "Multi Update");
    MG_UPDATE_FLAGS_UPSERT = boolean("mongo.update.flags.upsert", "Upsert");
    RS = proto("resp", "REdis Serialization Protocol", "RESP");
    RS_ARRAY = none("resp.array", "Array");
    RS_ARRAY_LENGTH = int("resp.array.length", "Length");
    RS_BULK_STRING = none("resp.bulk_string", "Bulk String");
    RS_BULK_STRING_LENGTH = int("resp.bulk_string.length", "Length");
    RS_BULK_STRING_VALUE = bytes("resp.bulk_string.value", "Value");
    RS_ERROR = string("resp.error", "Error");
    RS_INTEGER = int("resp.integer", "Integer");
    RS_STRING = string("resp.string", "String");
}

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&RS, resp).on(&[On(Tcp, 6379)]).heur(is_resp).frame(resp_frame),
    Dissector::new(&RS, resp).on(&[HeurTcp]).heur(|d| is_resp(d) && d[0] == b'*' && d.len() > 7 && d[d.iter().position(|c| *c == b'\n').unwrap_or(0) + 1..].first() == Some(&b'$')).frame(resp_frame),
    Dissector::new(&MC, memcache).on(&[On(Tcp, 11211)]).heur(is_memcache).decoder(|| Box::new(Mc)),
    Dissector::new(&MG, mongo).on(&[HeurTcp]).heur(is_mongo_query).frame(|d| fixed(d, 16, |d| le32(d, 0).filter(|n| (16..1 << 28).contains(n)).map(|n| n as usize))),
    Dissector::new(&MG, mongo).on(&[On(Tcp, 27017)]).heur(is_mongo).frame(|d| fixed(d, 16, |d| le32(d, 0).filter(|n| (16..1 << 28).contains(n)).map(|n| n as usize))),
] };

// ---- RESP ----
/// A RESP array of bulk strings or a simple reply; ambiguous starts are refused.
fn is_resp(d: &[u8]) -> bool {
    let Some(e) = d.iter().take(64).position(|c| *c == b'\r') else { return false }; if e < 2 || d.get(e + 1).is_some_and(|c| *c != b'\n') { return false; }
    match d[0] { b'*' => d[1..e].iter().all(|c| c.is_ascii_digit()) && (d.len() < e + 3 || matches!(d[e + 2], b'$' | b':' | b'*' | b'+' | b'-')), b'$' => d[1..e].iter().all(|c| c.is_ascii_digit() || *c == b'-'), b':' => d[1..e].iter().all(|c| c.is_ascii_digit()), b'+' => matches!(&d[1..e], b"OK" | b"PONG" | b"QUEUED"), b'-' => d[1..].starts_with(b"ERR ") || d[1..].starts_with(b"NOAUTH") || d[1..].starts_with(b"WRONG") || d[1..].starts_with(b"MOVED "), _ => false }
}
fn num(d: &[u8]) -> Option<i64> { std::str::from_utf8(d).ok()?.parse().ok() }
/// End of the value at `o`; None when more bytes are needed, Some(0) when it is not RESP.
fn resp_end(d: &[u8], mut o: usize) -> Option<usize> {
    let mut left = 1u64;
    while left > 0 {
        let e = o + memchr::memchr(b'\n', d.get(o..)?)?; if e == o { return Some(0); } let l = &d[o..e - (d[e - 1] == b'\r') as usize]; if l.is_empty() { return Some(0); } left -= 1; let n = num(&l[1..]);
        o = e + 1;
        match l[0] {
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => {}
            b'$' | b'=' | b'!' => match n { Some(n) if n >= 0 => { o = o.checked_add(n as usize)?.checked_add(2)?; if o > d.len() { return None; } } Some(-1) => {} _ => return Some(0) },
            b'*' | b'~' | b'>' => match n { Some(n) if (-1..1 << 32).contains(&n) => left += n.max(0) as u64, _ => return Some(0) },
            b'%' | b'|' => match n { Some(n) if (0..1 << 32).contains(&n) => left += 2 * n as u64 + (l[0] == b'|') as u64, _ => return Some(0) },
            _ => return Some(0), // inline command
        }
    }
    Some(o)
}
fn resp_frame(d: &[u8]) -> Frame {
    let mut o = 0;
    while o < d.len() { match resp_end(d, o) { None if o == 0 => return Frame::Need(d.len() + 1), None => break, Some(0) => match memchr::memchr(b'\n', &d[o..]) { Some(n) => o += n + 1, None if o == 0 => return if d.len() < 4096 { Frame::Need(d.len() + 1) } else { Frame::Reject }, None => break }, Some(e) => o = e } }
    Frame::Pdu(o)
}
fn resp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&RS, b, b.len()); let fe = matches!(b.d.first(), Some(b'*')) && cx.dir == 0 || !matches!(b.d.first(), Some(b'+' | b'-' | b':' | b'$' | b'*' | b'_' | b'%' | b'>' | b'~' | b'#' | b',' | b'(' | b'='));
    info!(cx, "{}:", if fe { "Request" } else { "Response" }); let mut o = 0; let mut n = 0;
    while o < b.len() { o = resp_val(cx, b, o, 0, fe, &mut n)?; }
    Ok(())
}
fn resp_val<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, depth: usize, fe: bool, shown: &mut usize) -> R<usize> {
    let e = o + memchr::memchr(b'\n', b.bytes(o, b.len().saturating_sub(o))?).ok_or(Short)?; let e1 = e - (e > o && b.d[e - 1] == b'\r') as usize; let nx = e + 1; if e1 == o { return Ok(nx); }
    let s = cx.utf8(&b.d[o + 1..e1]); let all = nx - o; let ln = e1 - o - 1; let show = fe || depth == 0;
    macro_rules! say { ($($t:tt)*) => { if *shown < 40 { *shown += 1; info_add!(cx, $($t)*); } }; }
    match b.d[o] {
        b'+' | b',' | b'(' | b'#' => { cx.add_str(&RS_STRING, b, o, all, s); if show { say!(" {s}"); } }
        b'-' => { cx.add_str(&RS_ERROR, b, o, all, s); say!(" Error: {s}"); }
        b':' => { let v = num(s.as_bytes()).unwrap_or(0); cx.add(&RS_INTEGER, b, o, all, Value::I(v)); if show { say!(" {v}"); } }
        b'$' | b'=' | b'!' => {
            let n = num(s.as_bytes()).unwrap_or(-1); let k = cx.add(&RS_BULK_STRING, b, o, all + if n >= 0 { n as usize + 2 } else { 0 }, Value::None);
            cx.open(); cx.add(&RS_BULK_STRING_LENGTH, b, o + 1, ln, Value::I(n));
            if n < 0 { cx.close(); append!(cx, k, ": [NULL]"); return Ok(nx); }
            let n = n as usize; let v = b.bytes(nx, n)?; if n > 0 { cx.bytes(&RS_BULK_STRING_VALUE, b, nx, n)?; } cx.close();
            let t = std::str::from_utf8(v).ok().filter(|s| !s.chars().any(|c| c.is_control())); let t = t.map(|t| cx.utf8(t.as_bytes()));
            match t { Some(t) => append!(cx, k, ": {t}"), None => append!(cx, k, ": ") }
            if show { match t { Some(t) if n < 100 => say!(" {t}"), _ => say!(" BulkString({n})") } }
            return Ok(nx.saturating_add(n).saturating_add(2));
        }
        c @ (b'*' | b'~' | b'>' | b'%' | b'|') => {
            let n = num(s.as_bytes()).unwrap_or(-1); let k = cx.add(&RS_ARRAY, b, o, all, Value::None);
            if n < 0 { append!(cx, k, ": NULL"); } else { append!(cx, k, ": Length {n}"); } if !fe && n > 0 && depth == 0 { say!(" Array({n})"); }
            cx.open(); cx.add(&RS_ARRAY_LENGTH, b, o + 1, ln, Value::I(n)); let mut p = nx; let m = if matches!(c, b'%' | b'|') { n.saturating_mul(2) } else { n };
            if depth < 30 { for _ in 0..m.max(0) { if p >= b.len() { break; } p = resp_val(cx, b, p, depth + 1, fe, shown)?; } } else { p = resp_end(b.d, o).unwrap_or(b.len()).max(nx); }
            cx.close(); cx.set_len(k, p - o); if c == b'|' && p < b.len() { return resp_val(cx, b, p, depth + 1, fe, shown); } return Ok(p);
        }
        b'_' => { cx.add_str(&RS_STRING, b, o, all, "NULL"); }
        _ => { let l = cx.utf8(&b.d[o..e1]); cx.add_str(&RS_STRING, b, o, all, l); say!(" {l}"); }
    }
    Ok(nx)
}

// ---- memcached ----
fn is_memcache(d: &[u8]) -> bool { matches!(d[0], 0x80 | 0x81) || d[0].is_ascii_alphanumeric() }
struct Mc;
/// Value bytes following a text line, if the line announces any.
fn mc_value(l: &[u8]) -> Option<usize> { let mut t = l.split(|c| *c == b' ').filter(|t| !t.is_empty()); match t.next()? { b"set" | b"add" | b"replace" | b"append" | b"prepend" | b"cas" => num(t.nth(3)?), b"VALUE" => num(t.nth(2)?), _ => None }.filter(|n| (0..1 << 28).contains(n)).map(|n| n as usize) }
impl Decoder for Mc {
    fn frame(&mut self, d: &[u8], _: &mut FrameCx) -> Frame {
        if matches!(d[0], 0x80 | 0x81) { return fixed(d, 24, |d| be32(d, 8).filter(|n| *n < 1 << 28).map(|n| n as usize + 24)); }
        let mut o = 0;
        loop {
            let Some(e) = memchr::memchr(b'\n', &d[o..]) else { return if o > 0 { Frame::Pdu(o) } else if d.len() > 2048 { Frame::Pdu(d.len()) } else { Frame::Need(d.len() + 1) } };
            let l = &d[o..o + e]; let l = l.strip_suffix(b"\r").unwrap_or(l);
            if let Some(n) = mc_value(l) { let t = o + e + 1 + n + 2; if d.len() < t { return if o > 0 { Frame::Pdu(o) } else { Frame::Need(t) }; } if l[0] != b'V' || t == d.len() { return Frame::Pdu(t); } o = t; continue; }
            o += e + 1; if !l.starts_with(b"STAT ") || o >= d.len() { return Frame::Pdu(o); }
        }
    }
}
fn memcache<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if matches!(b.u8(0)?, 0x80 | 0x81) { return mc_bin(cx, b); }
    cx.layer(&MC, b, b.len()); let Some(e) = b.find(0, b'\n') else { info!(cx, "MEMCACHE Continuation"); return Ok(()); };
    let line = |o: usize, e: usize| { let mut v = vec![]; let mut s = o; for i in o..=e { if i == e || matches!(b.d[i], b' ' | b'\r') { if i > s { v.push((s, i - s)); } s = i + 1; } } v };
    let t = line(0, e); let Some(&(c0, cl)) = t.first() else { info!(cx, "MEMCACHE Continuation"); return Ok(()); }; let c = &b.d[c0..c0 + cl];
    if cx.wants_info() { let mut s = String::new(); for (o, n) in &t { s.push_str(cx.utf8(&b.d[*o..*o + *n])); s.push(' '); } info!(cx, "{s}"); }
    let nb = |i: usize| t.get(i).and_then(|(o, n)| num(&b.d[*o..*o + *n]));
    macro_rules! s { ($f:ident, $i:expr) => { if let Some(&(o, n)) = t.get($i) { cx.str(&$f, b, o, n)?; } }; }
    macro_rules! n { ($f:ident, $i:expr) => { if let (Some(&(o, n)), Some(v)) = (t.get($i), nb($i)) { cx.add(&$f, b, o, n, Value::U(v as u64)); } }; }
    let is_nr = |i: usize| t.get(i).is_some_and(|(o, n)| &b.d[*o..*o + *n] == b"noreply");
    match c {
        b"set" | b"add" | b"replace" | b"append" | b"prepend" | b"cas" => {
            s!(MC_COMMAND, 0); s!(MC_KEY, 1); n!(MC_FLAGS, 2); n!(MC_EXPIRATION, 3); n!(MC_VALUE_LENGTH, 4); let mut i = 5; if c == b"cas" { n!(MC_CAS, 5); i = 6; } if is_nr(i) { s!(MC_NOREPLY, i); }
            let n = nb(4).unwrap_or(0).max(0) as usize; if n > 0 { cx.str(&MC_VALUE, b, e + 1, n)?; }
        }
        b"VALUE" => {
            let mut o = 0;
            while let Some(e) = b.find(o, b'\n').filter(|_| b.d[o..].starts_with(b"VALUE ")) {
                let t = line(o, e); if t.len() < 4 { break; } cx.str(&MC_KEY, b, t[1].0, t[1].1)?; let v = |i: usize| t.get(i).and_then(|(o, n)| num(&b.d[*o..*o + *n])).unwrap_or(0).max(0) as u64;
                for (i, f) in [(2, &MC_FLAGS), (3, &MC_VALUE_LENGTH), (4, &MC_CAS)] { if let Some(t) = t.get(i) { cx.add(f, b, t.0, t.1, Value::U(v(i))); } }
                let n = v(3) as usize; if n > 0 { cx.str(&MC_VALUE, b, e + 1, n)?; } o = e + 3 + n;
            }
        }
        b"get" | b"gets" => { s!(MC_COMMAND, 0); for i in 1..t.len() { s!(MC_KEY, i); } }
        b"delete" => { s!(MC_COMMAND, 0); s!(MC_KEY, 1); if is_nr(2) { s!(MC_NOREPLY, 2); } else { n!(MC_EXPIRATION, 2); if is_nr(3) { s!(MC_NOREPLY, 3); } } }
        b"incr" | b"decr" => { s!(MC_COMMAND, 0); s!(MC_KEY, 1); s!(MC_VALUE, 2); if is_nr(3) { s!(MC_NOREPLY, 3); } }
        b"touch" => { s!(MC_COMMAND, 0); s!(MC_KEY, 1); n!(MC_EXPIRATION, 2); if is_nr(3) { s!(MC_NOREPLY, 3); } }
        b"flush_all" | b"verbosity" => { s!(MC_COMMAND, 0); if is_nr(1) { s!(MC_NOREPLY, 1); } else { n!(MC_EXPIRATION, 1); if is_nr(2) { s!(MC_NOREPLY, 2); } } }
        b"stats" => { s!(MC_COMMAND, 0); s!(MC_SUBCOMMAND, 1); }
        b"version" | b"quit" => s!(MC_COMMAND, 0),
        b"VERSION" => { s!(MC_RESPONSE, 0); s!(MC_VERSION, 1); }
        b"STAT" => {
            let mut o = 0;
            while let Some(e) = b.find(o, b'\n') {
                let t = line(o, e); if t.len() < 2 { break; } cx.str(&MC_COMMAND, b, t[0].0, t[0].1)?; let (mut k, n) = t[1]; let end = k + n; let name = &b.d[k..end];
                if let Some(r) = name.strip_prefix(b"items:") { cx.str(&MC_SUBCOMMAND, b, k, 5)?; if r.contains(&b':') { k += 6; } }
                if let Some(i) = b.d[k..end].iter().position(|c| *c == b':') { if let Some(v) = num(&b.d[k..k + i]) { cx.add(&MC_SLABCLASS, b, k, i, Value::U(v as u64)); k += i + 1; } }
                cx.str(&MC_NAME, b, k, end - k)?; if let Some(&(v, n)) = t.get(2) { cx.str(&MC_NAME_VALUE, b, v, n)?; } o = e + 1;
            }
        }
        _ if c[0].is_ascii_lowercase() => info!(cx, "MEMCACHE Continuation"),
        _ => s!(MC_RESPONSE, 0),
    }
    Ok(())
}
fn mc_bin<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let rq = b.u8(0)? == 0x80; let op = b.u8(1)? as u64; let nm = MC_OPCODE.lookup(op).unwrap_or("Unknown opcode"); let k = cx.layer(&MC, b, b.len()); let w = if rq { "Request" } else { "Response" };
    append!(cx, k, ", {nm} {w}"); if nm.starts_with("Unk") { info!(cx, "{nm} ({op}) {w}"); } else { info!(cx, "{nm} {w}"); } if !rq { let s = b.be16(6)? as u64; if s != 0 { match MC_STATUS.lookup(s) { Some(t) => info_add!(cx, " ({t})"), None => info_add!(cx, " (Unknown status: {s})") } } } cx.be(&MC_MAGIC, b, 0, 1)?; cx.be(&MC_OPCODE, b, 1, 1)?;
    let kl = cx.be(&MC_KEY_LENGTH, b, 2, 2)? as usize; let xl = cx.be(&MC_EXTRAS_LENGTH, b, 4, 1)? as usize; cx.be(&MC_DATA_TYPE, b, 5, 1)?; let st = b.be16(6)?; cx.be(if rq { &MC_RESERVED } else { &MC_STATUS }, b, 6, 2)?;
    let tl = b.be32(8)? as usize; let vl = tl.saturating_sub(kl + xl); cx.gen(&MC_VALUE_LENGTH, Value::U(vl as u64)); cx.be(&MC_TOTAL_BODY_LENGTH, b, 8, 4)?; cx.be(&MC_OPAQUE, b, 12, 4)?; cx.be(&MC_CAS, b, 16, 8)?;
    let mut o = 24;
    if xl > 0 {
        cx.add(&MC_EXTRAS, b, o, xl, Value::None); cx.open(); let x = b.sub(o, xl);
        match (rq, op, xl) {
            (true, 1..=3 | 17..=19, 8) => { cx.be(&MC_EXTRAS_FLAGS, x, 0, 4)?; cx.be(&MC_EXTRAS_EXPIRATION, x, 4, 4)?; }
            (true, 5 | 6 | 21 | 22, 20) => { cx.be(&MC_EXTRAS_DELTA, x, 0, 8)?; cx.be(&MC_EXTRAS_INITIAL, x, 8, 8)?; cx.be(&MC_EXTRAS_EXPIRATION, x, 16, 4)?; }
            (true, 8 | 24 | 28..=30, 4) => { cx.be(&MC_EXTRAS_EXPIRATION, x, 0, 4)?; }
            (false, 0 | 9 | 12 | 13 | 29 | 30, 4) => { cx.be(&MC_EXTRAS_FLAGS, x, 0, 4)?; }
            _ => { cx.bytes(&MC_EXTRAS_UNKNOWN, x, 0, xl)?; }
        }
        cx.close(); o += xl;
    }
    if kl > 0 { cx.str(&MC_KEY, b, o, kl)?; o += kl; }
    if vl > 0 {
        if !rq && st != 0 { let k = cx.add(&MC_STATUS_RESPONSE, b, o, vl, Value::None); label!(cx, k, "Error response: {nm}: {}", MC_STATUS.lookup(st as u64).unwrap_or("Unknown")); }
        if !rq && st == 0 && matches!(op, 5 | 6 | 21 | 22) && vl == 8 { cx.be(&MC_EXTRAS_RESPONSE, b, o, 8)?; } else { cx.str(&MC_VALUE, b, o, vl)?; }
    }
    Ok(())
}

// ---- MongoDB ----
/// A first request: OP_MSG or OP_QUERY that answers nothing and has plausible flags.
fn is_mongo_query(d: &[u8]) -> bool { is_mongo(d) && d.len() > 26 && le32(d, 8) == Some(0) && match le32(d, 12) { Some(2013) => le32(d, 16).is_some_and(|f| f & !0x1_0003 == 0) && d[20] < 2, Some(2004) => le32(d, 16).is_some_and(|f| f < 256) && d[20..].iter().take(120).position(|c| *c == 0).is_some_and(|e| d[20..20 + e].contains(&b'.') && d[20..20 + e].iter().all(|c| (0x20..0x7f).contains(c))), _ => false } }
fn is_mongo(d: &[u8]) -> bool { d.len() >= 16 && le32(d, 0).is_some_and(|n| (16..48 << 20).contains(&n) && d.len() >= (n as usize).min(1000)) && le32(d, 12).is_some_and(|o| matches!(o, 1 | 1000 | 2001..=2007 | 2010..=2013)) }
/// Raw Snappy block; None on corrupt input or when the output would exceed `max`.
pub fn snappy(d: &[u8], max: usize) -> Option<Vec<u8>> {
    let (mut n, mut o, mut s) = (0usize, 0, 0); loop { let c = *d.get(o)?; n |= ((c & 0x7f) as usize) << s; o += 1; if c < 0x80 { break; } s += 7; if s > 28 { return None; } }
    if n > max { return None; } let mut v: Vec<u8> = Vec::with_capacity(n.min(d.len() * 24));
    while o < d.len() {
        let t = d[o] as usize; o += 1;
        let (len, off) = match t & 3 {
            0 => { let mut l = t >> 2; if l >= 60 { let k = l - 59; l = d.get(o..o + k)?.iter().rev().fold(0usize, |a, c| a << 8 | *c as usize); o += k; } l += 1; v.extend_from_slice(d.get(o..o.checked_add(l)?)?); o += l; if v.len() > n { return None; } continue; }
            1 => { let r = ((t >> 2 & 7) + 4, (t >> 5) << 8 | *d.get(o)? as usize); o += 1; r }
            2 => { let r = ((t >> 2) + 1, le16(d, o)? as usize); o += 2; r }
            _ => { let r = ((t >> 2) + 1, le32(d, o)? as usize); o += 4; r }
        };
        if off == 0 || off > v.len() || v.len() + len > n { return None; } let b = v.len() - off; for i in 0..len { v.push(v[b + i]); }
    }
    (v.len() == n).then_some(v)
}
fn crc32c(d: &[u8]) -> u32 { !d.iter().fold(!0u32, |mut c, b| { c ^= *b as u32; for _ in 0..8 { c = if c & 1 != 0 { c >> 1 ^ 0x82f6_3b78 } else { c >> 1 }; } c }) }
fn mongo<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&MG, b, b.len()); info!(cx, ""); for (o, f) in [&MG_MESSAGE_LENGTH, &MG_REQUEST_ID, &MG_RESPONSE_TO, &MG_OPCODE].into_iter().enumerate() { if f.ty == Ty::Int { cx.le_i(f, b, o * 4, 4)?; } else { cx.le(f, b, o * 4, 4)?; } }
    let r = b.le32(8)? != 0; let op = b.le32(12)?; let mut body = b.at(16); let mut o2 = op;
    let name = |op: u32| MG_OPCODE.lookup(op as u64).unwrap_or("Unknown"); let w = if r { "Response" } else { "Request" };
    if op == 2012 {
        o2 = body.le32(0)?; info!(cx, "{w} : {} (Compressed)", name(o2)); cx.add(&MG_COMPRESSION, body, 0, body.len(), Value::None); cx.open(); cx.le_i(&MG_COMPRESSION_ORIGINAL_OPCODE, body, 0, 4)?; cx.le_i(&MG_COMPRESSION_ORIGINAL_SIZE, body, 4, 4)?; let c = cx.be_i(&MG_COMPRESSION_COMPRESSOR, body, 8, 1)?;
        let z = body.at(9); let max = (body.le32(4)? as usize).min(48 << 20); cx.add(&MG_COMPRESSION_COMPRESSED_DATA, z, 0, z.len(), Value::None);
        let v = match c { 0 => { body = z; None } 1 => snappy(z.d, max), 2 => { let mut v = vec![]; flate2::read::ZlibDecoder::new(z.d).take(max as u64).read_to_end(&mut v).ok().map(|_| v) } 3 => zstd::stream::read::Decoder::new(z.d).ok().and_then(|r| { let mut v = vec![]; r.take(max as u64).read_to_end(&mut v).ok().map(|_| v) }), _ => None };
        if c != 0 { match v { Some(v) => body = cx.source_vec("Decompressed Data", &v), None => { cx.add(&MG_COMPRESSION_UNSUPPORTED_COMPRESSED, z, 0, z.len(), Value::None); cx.close(); return Ok(()); } } }
        cx.close(); if o2 == 2012 { return Ok(()); }
    } else { info!(cx, "{w} : {}", name(op)); }
    let all = b; let b = body; let l = b.len(); let mut o;
    macro_rules! coll { ($o:expr) => {{ let (s, e) = cx.cstr(&MG_FULL_COLLECTION_NAME, b, $o)?; cx.open(); if let Some(i) = s.find('.') { cx.add_str(&MG_DATABASE_NAME, b, $o, i, &s[..i]); cx.add_str(&MG_COLLECTION_NAME, b, $o + i + 1, s.len() - i - 1, &s[i + 1..]); } cx.close(); $o + e }}; }
    macro_rules! wrap { ($f:ident) => {{ cx.add(&$f, b, o, b.le32(o)? as usize, Value::None); cx.open(); o = doc(cx, b, o, 0)?; cx.close(); }}; }
    macro_rules! flags { ($f:ident $(, $g:ident $m:literal)*) => {{ cx.add(&$f, b, o, 4, Value::None); cx.open(); $(cx.bits_le(&$g, b, o, 4, $m)?;)* cx.close(); o += 4; }}; }
    o = 0;
    match o2 {
        1 => { flags!(MG_REPLY_FLAGS, MG_REPLY_FLAGS_CURSORNOTFOUND 1, MG_REPLY_FLAGS_QUERYFAILURE 2, MG_REPLY_FLAGS_SHAREDCONFIGSTALE 4, MG_REPLY_FLAGS_AWAITCAPABLE 8); cx.le_i(&MG_CURSOR_ID, b, 4, 8)?; cx.le_i(&MG_STARTING_FROM, b, 12, 4)?; let n = cx.le_i(&MG_NUMBER_RETURNED, b, 16, 4)?; let _ = o; o = 20; for _ in 0..n { if o >= l { break; } wrap!(MG_DOCUMENT); } }
        1000 => { cx.cstr(&MG_MESSAGE, b, 0)?; }
        2001 => { cx.bytes(&MG_DOCUMENT_ZERO, b, 0, 4)?; o = coll!(4); flags!(MG_UPDATE_FLAGS, MG_UPDATE_FLAGS_UPSERT 1, MG_UPDATE_FLAGS_MULTIUPDATE 2); wrap!(MG_SELECTOR); wrap!(MG_UPDATE); }
        2002 => { flags!(MG_INSERT_FLAGS, MG_INSERT_FLAGS_CONTINUEONERROR 1); o = coll!(o); while o < l { wrap!(MG_DOCUMENT); } }
        2004 => {
            flags!(MG_QUERY_FLAGS, MG_QUERY_FLAGS_TAILABLE_CURSOR 2, MG_QUERY_FLAGS_SLAVE_OK 4, MG_QUERY_FLAGS_OP_LOG_REPLY 8, MG_QUERY_FLAGS_NO_CURSOR_TIMEOUT 16, MG_QUERY_FLAGS_AWAITDATA 32, MG_QUERY_FLAGS_EXHAUST 64, MG_QUERY_FLAGS_PARTIAL 128); o = coll!(o);
            cx.le_i(&MG_NUMBER_TO_SKIP, b, o, 4)?; cx.le_i(&MG_NUMBER_TO_RETURN, b, o + 4, 4)?; o += 8; wrap!(MG_QUERY); if o < l { wrap!(MG_RETURN_FIELD_SELECTOR); }
        }
        2005 => { cx.bytes(&MG_DOCUMENT_ZERO, b, 0, 4)?; o = coll!(4); cx.le_i(&MG_NUMBER_TO_RETURN, b, o, 4)?; cx.le_i(&MG_CURSOR_ID, b, o + 4, 8)?; }
        2006 => { cx.bytes(&MG_DOCUMENT_ZERO, b, 0, 4)?; o = coll!(4); flags!(MG_DELETE_FLAGS, MG_DELETE_FLAGS_SINGLEREMOVE 1); wrap!(MG_SELECTOR); }
        2007 => { cx.bytes(&MG_DOCUMENT_ZERO, b, 0, 4)?; let n = cx.le_i(&MG_NUMBER_TO_CURSOR_IDS, b, 4, 4)?; for i in 0..n.max(0) as usize { cx.le_i(&MG_CURSOR_ID, b, 8 + i * 8, 8)?; } }
        2010 => { o += cx.cstr(&MG_DATABASE, b, o)?.1; o += cx.cstr(&MG_COMMANDNAME, b, o)?.1; wrap!(MG_METADATA); wrap!(MG_COMMANDARGS); while o < l { wrap!(MG_DOCUMENT); } }
        2011 => { wrap!(MG_METADATA); wrap!(MG_COMMANDREPLY); while o < l { wrap!(MG_OUTPUTDOCS); } }
        2013 => {
            let f = b.le32(0)?; cx.le(&MG_MSG_FLAGS, b, 0, 4)?; cx.open(); cx.bits_le(&MG_MSG_FLAGS_CHECKSUMPRESENT, b, 0, 4, 1)?; cx.bits_le(&MG_MSG_FLAGS_MORETOCOME, b, 0, 4, 2)?; cx.bits_le(&MG_MSG_FLAGS_EXHAUSTALLOWED, b, 0, 4, 0x10000)?; cx.close();
            let end = l - if f & 1 != 0 && l >= 8 { 4 } else { 0 }; o = 4;
            while o < end {
                let k = b.u8(o)?; let n = b.le32(o + 1)? as usize; cx.add(&MG_MSG_SECTIONS_SECTION, b, o, n + 1, Value::None); cx.open(); cx.be_i(&MG_MSG_SECTIONS_SECTION_KIND, b, o, 1)?; o += 1;
                match k {
                    0 => { wrap!(MG_MSG_SECTIONS_SECTION_BODY); }
                    1 => { let e = o + n.max(5); cx.le_i(&MG_MSG_SECTIONS_SECTION_SIZE, b, o, 4)?; o += 4; o += cx.cstr(&MG_MSG_SECTIONS_SECTION_DOC_SEQUENCE_ID, b, o)?.1; cx.add(&MG_MSG_SECTIONS_SECTION_DOC_SEQUENCE, b, o, e.saturating_sub(o), Value::None); cx.open(); while o < e { wrap!(MG_DOCUMENT); } cx.close(); }
                    _ => { cx.close(); break; }
                }
                cx.close();
            }
            if end < l { let ok = op == 2013 && cx.full() && crc32c(&all.d[..all.len() - 4]) == b.le32(end)?; let n = cx.nodes.len(); cx.be(&MG_MSG_CHECKSUM, b, end, 4)?; if cx.full() { append!(cx, n, " [{}]", if ok { "correct" } else { "incorrect" }); cx.gen(&MG_MSG_CHECKSUM_STATUS, Value::U(ok as u64)); } }
            return Ok(());
        }
        _ => { if l > 0 { cx.bytes(&MG_UNKNOWN, b, 0, l)?; } return Ok(()); }
    }
    if o < l && matches!(o2, 2001 | 2005 | 2006) { let _ = cx.bytes(&MG_UNKNOWN, b, o, l - o); }
    Ok(())
}
/// A BSON document; returns the offset after it.
fn doc<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, depth: usize) -> R<usize> {
    let n = b.le32(o)? as usize; cx.le_i(&MG_DOCUMENT_LENGTH, b, o, 4)?; if n < 5 || depth > 40 { return Err(Short); } let e = o.saturating_add(n); b.bytes(o, n)?;
    if n == 5 { cx.add(&MG_DOCUMENT_EMPTY, b, o + 4, 1, Value::None); return Ok(e); }
    cx.add(&MG_ELEMENTS, b, o + 4, n - 5, Value::None); cx.open(); let mut p = o + 4;
    while p + 1 < e {
        let t = b.u8(p)?; let i = b.find(p + 1, 0).ok_or(Short)?; let s = cx.utf8(&b.d[p + 1..i]); let k = cx.add_str(&MG_ELEMENT_NAME, b, p, i + 1 - p, s); cx.open(); cx.be(&MG_ELEMENT_TYPE, b, p, 1)?; let s0 = p; p = i + 1;
        let st = |cx: &mut Cx<'a>, p: usize| -> R<usize> { let n = b.le32(p)? as usize; cx.le_i(&MG_ELEMENT_VALUE_LENGTH, b, p, 4)?; if n > 0 { cx.str(&MG_ELEMENT_VALUE_STRING, b, p + 4, n - 1)?; } Ok(p + 4 + n) };
        let oid = |cx: &mut Cx<'a>, p: usize| -> R<usize> {
            cx.bytes(&MG_ELEMENT_VALUE_OBJECTID, b, p, 12)?; cx.open(); cx.be_i(&MG_ELEMENT_VALUE_OBJECTID_TIME, b, p, 4)?; cx.bytes(&MG_ELEMENT_VALUE_OBJECTID_MACHINE_ID, b, p + 4, 5)?; cx.open(); cx.le(&MG_ELEMENT_VALUE_OBJECTID_HOST, b, p + 4, 3)?; cx.le(&MG_ELEMENT_VALUE_OBJECTID_PID, b, p + 7, 2)?; cx.close(); cx.be(&MG_ELEMENT_VALUE_OBJECTID_INC, b, p + 9, 3)?; cx.close(); Ok(p + 12)
        };
        let sub = |cx: &mut Cx<'a>, p: usize| -> R<usize> { cx.add(&MG_DOCUMENT, b, p, b.le32(p)? as usize, Value::None); cx.open(); let q = doc(cx, b, p, depth + 1)?; cx.close(); Ok(q) };
        p = match t {
            1 => { cx.add(&MG_ELEMENT_VALUE_DOUBLE, b, p, 8, Value::F(f64::from_le_bytes(b.arr(p)?))); p + 8 }
            2 | 13 | 14 => st(cx, p)?, 3 | 4 => sub(cx, p)?,
            5 => { let n = b.le32(p)? as usize; cx.le_i(&MG_ELEMENT_VALUE_LENGTH, b, p, 4)?; cx.bytes(&MG_ELEMENT_VALUE_BYTES, b, p + 5, n)?; p + 5 + n }
            7 => oid(cx, p)?, 8 => { cx.bits(&MG_ELEMENT_VALUE_BOOL, b, p, 1, 0xff)?; p + 1 }
            9 | 17 | 18 => { cx.le_i(&MG_ELEMENT_VALUE_INT64, b, p, 8)?; p + 8 } 16 => { cx.le_i(&MG_ELEMENT_VALUE_INT, b, p, 4)?; p + 4 }
            11 => { p += cx.cstr(&MG_ELEMENT_VALUE_REGEX_PATTERN, b, p)?.1; p + cx.cstr(&MG_ELEMENT_VALUE_REGEX_OPTIONS, b, p)?.1 }
            12 => { let q = st(cx, p)?; oid(cx, q)? }
            15 => { cx.le_i(&MG_ELEMENT_LENGTH, b, p, 4)?; let n = b.le32(p + 4)? as usize; cx.add(&MG_ELEMENT_VALUE_JS_CODE, b, p + 4, n + 4, Value::None); cx.open(); let q = st(cx, p + 4)?; cx.close(); cx.add(&MG_ELEMENT_VALUE_JS_SCOPE, b, q, b.le32(q)? as usize, Value::None); cx.open(); let q = sub(cx, q)?; cx.close(); q }
            19 => { cx.bytes(&MG_ELEMENT_VALUE_DECIMAL128, b, p, 16)?; p + 16 }
            6 | 10 | 127 | 255 => p, _ => return Err(Short),
        };
        cx.close(); cx.set_len(k, p.saturating_sub(s0));
    }
    cx.close(); Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn resp_values() { assert_eq!(resp_end(b"*2\r\n$3\r\nGET\r\n:1\r\n+x", 0), Some(17)); assert_eq!(resp_end(b"$5\r\nab", 0), None); assert_eq!(resp_end(b"PING\r\n", 0), Some(0)); }
    #[test] fn snappy_copy() { assert_eq!(snappy(&[6, 4, b'a', b'b', 0b0000_1110, 2, 0], 100).as_deref(), Some(&b"ababab"[..])); assert_eq!(snappy(&[6, 4, b'a'], 100), None); }
    #[test] fn crc() { assert_eq!(crc32c(b"123456789"), 0xe306_9283); }
}
