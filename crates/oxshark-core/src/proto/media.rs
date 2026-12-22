//! Message bodies shared by HTTP, HTTP/2, WebSocket and MIME: JSON, XML, forms, multipart, text lines and image headers.
use crate::dissect::*;
use crate::field::*;

fields! {
    TEXTL = proto("data-text-lines", "Line-based text data", "");
    MEDIA = proto("media", "Media Type", "");
    MEDIA_TYPE = bytes("media.type", "Media type");
    JSON = proto("json", "JavaScript Object Notation", "JSON");
    J_OBJ = string("json.object", "Object");
    J_ARR = none("json.array", "Array");
    J_MEMBER = string("json.member", "Member");
    J_KEY = string("json.key", "Key");
    J_PATH = string("json.path", "Path");
    J_PATHV = string("json.path_with_value", "Path with value");
    J_MEMV = string("json.member_with_value", "Member with value");
    J_STR = string("json.value.string", "String value");
    J_NUM = float("json.value.number", "Number value");
    J_FALSE = none("json.value.false", "False value");
    J_NULL = none("json.value.null", "Null value");
    J_TRUE = none("json.value.true", "True value");
    XML = proto("xml", "eXtensible Markup Language", "XML");
    X_CDS = string("xml.cdatasection", "CDATASection");
    X_COMMENT = string("xml.comment", "Comment");
    X_ATTR = string("xml.attribute", "Attribute");
    X_DOCTYPE = string("xml.doctype", "Doctype");
    X_CDATA = string("xml.cdata", "CDATA");
    X_TAG = string("xml.tag", "Tag");
    FORM = proto("urlencoded-form", "HTML Form URL Encoded", "URLENCODED-FORM");
    F_KEY = string("urlencoded-form.key", "Key");
    F_VALUE = string("urlencoded-form.value", "Value");
    MP = proto("mime_multipart", "MIME Multipart Media Encapsulation", "");
    MP_TYPE = string("mime_multipart.type", "Type");
    MP_PART = string("mime_multipart.part", "Encapsulated multipart part");
    MP_PRE = bytes("mime_multipart.preamble", "Preamble");
    MP_FIRST = string("mime_multipart.first_boundary", "First boundary");
    MP_BOUND = string("mime_multipart.boundary", "Boundary");
    MP_LAST = string("mime_multipart.last_boundary", "Last boundary");
    MP_TRAIL = bytes("mime_multipart.trailer", "Trailer");
    MP_DESC = string("mime_multipart.header.content-description", "Content-Description");
    MP_DISP = string("mime_multipart.header.content-disposition", "Content-Disposition");
    MP_ENC = string("mime_multipart.header.content-encoding", "Content-Encoding");
    MP_ID = string("mime_multipart.header.content-id", "Content-Id");
    MP_LANG = string("mime_multipart.header.content-language", "Content-Language");
    MP_LEN = string("mime_multipart.header.content-length", "Content-Length");
    MP_CTE = string("mime_multipart.header.content-transfer-encoding", "Content-Transfer-Encoding");
    MP_CT = string("mime_multipart.header.content-type", "Content-Type");
    PNG = proto("png", "Portable Network Graphics", "PNG");
    P_SIG = bytes("png.signature", "PNG Signature");
    P_LEN = uint("png.chunk.len", "Len");
    P_TYPE = string("png.chunk.type", "Type");
    P_ANC = boolean("png.chunk.flag.ancillary", "Ancillary").flag("This is an ANCILLARY chunk", "This is a CRITICAL chunk");
    P_PRIV = boolean("png.chunk.flag.private", "Private").flag("This is a PRIVATE chunk", "This is a PUBLIC chunk");
    P_STC = boolean("png.chunk.flag.stc", "Safe To Copy").flag("This chunk is SAFE TO COPY", "This chunk is NOT safe to copy");
    P_DATA = none("png.chunk.data", "Data");
    P_CRC = hex("png.chunk.crc", "CRC", 8);
    P_W = uint("png.ihdr.width", "Width");
    P_H = uint("png.ihdr.height", "Height");
    P_DEPTH = uint("png.ihdr.bitdepth", "Bit Depth");
    P_COL = uint("png.ihdr.colour_type", "Colour Type").vals(&[(0, "Greyscale"), (2, "Truecolour"), (3, "Indexed-colour"), (4, "Greyscale with alpha"), (6, "Truecolour with alpha")]);
    P_COMP = uint("png.ihdr.compression_method", "Compression Method").vals(&[(0, "Deflate")]);
    P_FILT = uint("png.ihdr.filter_method", "Filter Method").vals(&[(0, "Adaptive")]);
    P_INT = uint("png.ihdr.interlace_method", "Interlace Method").vals(&[(0, "No interlace"), (1, "Adam7")]);
    P_INTENT = uint("png.srgb.intent", "Intent").vals(&[(0, "Perceptual"), (1, "Relative colorimetric"), (2, "Saturation"), (3, "Absolute colorimetric")]);
    P_KEY = string("png.text.keyword", "Keyword");
    P_STR = string("png.text.string", "String");
    P_YEAR = uint("png.time.year", "Year");
    P_MONTH = uint("png.time.month", "Month");
    P_DAY = uint("png.time.day", "Day");
    P_HOUR = uint("png.time.hour", "Hour");
    P_MIN = uint("png.time.minute", "Minute");
    P_SEC = uint("png.time.second", "Second");
    P_PX = uint("png.phys.horiz", "Horizontal pixels per unit");
    P_PY = uint("png.phys.vert", "Vertical pixels per unit");
    P_UNIT = uint("png.phys.unit", "Unit").vals(&[(0, "Unit is unknown"), (1, "Unit is METRE")]);
    P_GAMMA = float("png.gama.gamma", "Gamma");
    GIF = proto("image-gif", "Compuserve GIF", "image-gif");
    G_VER = string("image-gif.version", "Version");
    G_W = uint("image-gif.screen.width", "Screen width");
    G_H = uint("image-gif.screen.height", "Screen height");
    G_GCP = uint("image-gif.global.color_map.present", "Global color map is present");
    G_GBPP = uint("image-gif.global.color_bpp", "Bits per color minus 1");
    G_GORD = uint("image-gif.global.color_map.ordered", "Global color map is ordered");
    G_GPIX = uint("image-gif.global.bpp", "Image bits per pixel minus 1");
    G_BG = uint("image-gif.image_background_index", "Background color index");
    G_MAP = bytes("image-gif.global.color_map", "Global color map");
    G_ASPECT = uint("image-gif.global.pixel_aspect_ratio", "Global pixel aspect ratio");
    G_EXT = none("image-gif.extension", "Extension");
    G_EXTL = hex("image-gif.extension.label", "Extension label", 2).vals(&[(0x01, "Plain Text"), (0xf9, "Graphics Control"), (0xfe, "Comment"), (0xff, "Application")]);
    G_IMG = none("image-gif.image", "Image");
    G_IL = uint("image-gif.image.left", "Image left position");
    G_IT = uint("image-gif.image.top", "Image top position");
    G_IW = uint("image-gif.image.width", "Image width");
    G_IH = uint("image-gif.image.height", "Image height");
    G_LCP = uint("image-gif.local.color_map.present", "Local color map is present");
    G_LBPP = uint("image-gif.local.color_bpp", "Bits per color minus 1");
    G_LORD = uint("image-gif.local.color_map.ordered", "Local color map is ordered");
    G_LMAP = bytes("image-gif.local.color_map", "Local color map");
    G_LZW = uint("image-gif.image.code_size", "LZW minimum code size");
    G_BLOCK = bytes("image-gif.data_block", "Data block");
    G_END = none("image-gif.end", "Trailer (End of the GIF stream)");
    JPG = proto("image-jfif", "JPEG File Interchange Format", "JFIF (JPEG) image");
    JP_MARK = hex("image-jfif.marker", "Marker", 4).vals_fn(jpeg_marker);
    JP_SEG = none("image-jfif.marker_segment", "Marker segment");
    JP_LEN = uint("image-jfif.length", "Length");
    JP_ID = string("image-jfif.identifier", "Identifier");
    JP_VER = none("image-jfif.version", "Version");
    JP_MAJ = uint("image-jfif.version.major", "Major Version");
    JP_MIN = uint("image-jfif.version.minor", "Minor Version");
    JP_UNITS = uint("image-jfif.units", "Units").vals(&[(0, "No units; Xdensity and Ydensity specify the pixel aspect ratio"), (1, "Dots per inch"), (2, "Dots per centimeter")]);
    JP_XD = uint("image-jfif.Xdensity", "Xdensity");
    JP_YD = uint("image-jfif.Ydensity", "Ydensity");
    JP_XT = uint("image-jfif.Xthumbnail", "Xthumbnail");
    JP_YT = uint("image-jfif.Ythumbnail", "Ythumbnail");
    JP_RGB = bytes("image-jfif.RGB", "RGB values of thumbnail pixels");
    JP_EXT = hex("image-jfif.extension.code", "Extension code", 2).vals(&[(0x10, "Thumbnail encoded using JPEG"), (0x11, "Thumbnail encoded using 1 byte per pixel"), (0x13, "Thumbnail encoded using 3 bytes per pixel")]);
    JP_SOF = none("image-jfif.sof", "Start of Frame header");
    JP_PREC = uint("image-jfif.sof.precision", "Sample Precision (bits)");
    JP_LINES = uint("image-jfif.sof.lines", "Lines");
    JP_SPL = uint("image-jfif.sof.samples_per_line", "Samples per line");
    JP_NF = uint("image-jfif.sof.nf", "Number of image components in frame");
    JP_CI = uint("image-jfif.sof.c_i", "Component identifier");
    JP_HI = uint("image-jfif.sof.h_i", "Horizontal sampling factor");
    JP_VI = uint("image-jfif.sof.v_i", "Vertical sampling factor");
    JP_TQ = uint("image-jfif.sof.tq_i", "Quantization table destination selector");
    JP_SOS = none("image-jfif.header.sos", "Start of Segment header");
    JP_NS = uint("image-jfif.sos.ns", "Number of image components in scan");
    JP_CS = uint("image-jfif.sos.component_selector", "Scan component selector");
    JP_DC = uint("image-jfif.sos.dc_entropy_selector", "DC entropy coding table destination selector");
    JP_AC = uint("image-jfif.sos.ac_entropy_selector", "AC entropy coding table destination selector");
    JP_SS = uint("image-jfif.sos.ss", "Start of spectral or predictor selection");
    JP_SE = uint("image-jfif.sos.se", "End of spectral selection");
    JP_AH = uint("image-jfif.sos.ah", "Successive approximation bit position high");
    JP_AL = uint("image-jfif.sos.al", "Successive approximation bit position low or point transform");
    JP_COMH = none("image-jfif.header.comment", "Comment header");
    JP_COM = string("image-jfif.comment", "Comment");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&JSON, |cx, b| { json(cx, b, ""); Ok(()) }), Dissector::new(&XML, xml).on(&[Bind::On(Table::Udp, 3702)]), Dissector::new(&FORM, |cx, b| { form(cx, b); Ok(()) }),
    Dissector::new(&MP, |cx, b| { multipart(cx, b, "", 0); Ok(()) }), Dissector::new(&TEXTL, |cx, b| { text_lines(cx, b, ""); Ok(()) }),
    Dissector::new(&MEDIA, |cx, b| { media(cx, b, ""); Ok(()) }), Dissector::new(&PNG, png), Dissector::new(&GIF, gif), Dissector::new(&JPG, jpeg),
] };

/// Media type without parameters, lower case.
pub fn essence(ct: &str) -> String { ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase() }
/// Value of a `name=value` parameter, unquoted.
pub fn param<'s>(ct: &'s str, name: &str) -> Option<&'s str> {
    ct.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case(name) { return None; }
        let v = v.trim();
        Some(v.strip_prefix('"').map_or(v, |q| q.split('"').next().unwrap_or(q)))
    })
}

/// Adds a layer that leaves the Protocol column to its carrier, as `HTTP` or `HTTP/JSON`.
fn layer<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>) -> N {
    let old = cx.protocol;
    let n = cx.layer(f, b, b.len());
    cx.protocol = match (old, f.short) {
        ("HTTP", "JSON") => "HTTP/JSON", ("HTTP2", "JSON") => "HTTP2/JSON", ("GRPC", "JSON") => "GRPC/JSON", ("GRPC-Web", "JSON") => "GRPC-Web/JSON", ("UDP", "JSON") => "UDP/JSON", ("TCP", "JSON") => "TCP/JSON", ("SSDP", "JSON") => "SSDP/JSON",
        ("HTTP", "XML") => "HTTP/XML", ("HTTP2", "XML") => "HTTP2/XML", ("UDP", "XML") => "UDP/XML", ("TCP", "XML") => "TCP/XML", ("SSDP", "XML") => "SSDP/XML",
        ("", s) => s, (o, _) => o };
    n
}
/// Runs a dissector from another module, joining its info text to ours.
pub fn sub_named<'a>(cx: &mut Cx<'a>, name: &str, b: Buf<'a>) -> bool {
    if !REG.by_name.contains_key(name) { return false; }
    let old = std::mem::take(&mut cx.info);
    cx.call_named(name, b);
    if cx.info.is_empty() { cx.info = old; }
    true
}

/// Dissects a body according to its media type. `ct` is the raw Content-Type value.
pub fn by_type<'a>(cx: &mut Cx<'a>, ct: &str, b: Buf<'a>, depth: u8) {
    if b.is_empty() || cx.mode == Mode::Index { return; }
    let t = essence(ct);
    match t.as_str() {
        "" if b.d.starts_with(PNG_SIG) => cx.call(png, b),
        "" if b.d.starts_with(b"GIF8") => cx.call(gif, b),
        "" if b.d.starts_with(&[0xff, 0xd8, 0xff]) => cx.call(jpeg, b),
        "" if b.d.trim_ascii_start().starts_with(b"<?xml") => cx.call(xml, b),
        "" | "application/octet-stream" => cx.data(b),
        "text/xml" => cx.call(xml, b),
        "application/x-www-form-urlencoded" => form(cx, b),
        "image/png" if b.d.starts_with(PNG_SIG) => cx.call(png, b),
        "image/gif" if b.d.starts_with(b"GIF8") => cx.call(gif, b),
        "image/jpeg" | "image/jpg" | "image/jfif" if b.d.starts_with(&[0xff, 0xd8]) => cx.call(jpeg, b),
        "image/png" | "image/gif" | "image/jpeg" | "image/jpg" | "image/jfif" => cx.data(b),
        "application/dns-message" if sub_named(cx, "dns", b) => {}
        "application/ocsp-request" | "application/ocsp-response" if sub_named(cx, "ocsp", b) => {}
        "application/sdp" if sub_named(cx, "sdp", b) => {}
        "application/ipp" if sub_named(cx, "ipp", b) => {}
        "application/x-protobuf" | "application/protobuf" | "application/vnd.google.protobuf" if sub_named(cx, "protobuf", b) => {}
        "application/msgpack" | "application/x-msgpack" if sub_named(cx, "msgpack", b) => {}
        "application/cbor" if sub_named(cx, "cbor", b) => {}
        "video/mp4" | "audio/mp4" if sub_named(cx, "mp4", b) => {}
        _ if t.starts_with("multipart/") && depth < 8 => multipart(cx, b, ct, depth),
        _ if t.starts_with("application/grpc") => super::http2::grpc_body(cx, b, &t, "", "", None),
        _ if t.ends_with("+json") || matches!(t.as_str(), "application/json" | "application/json-rpc" | "application/jsonrequest" | "application/x-ndjson" | "text/json") => json(cx, b, &t),
        _ if t.ends_with("+xml") || matches!(t.as_str(), "application/xml" | "application/xml-dtd" | "text/vnd.wap.wml") => cx.call(xml, b),
        _ if t.starts_with("text/") => text_lines(cx, b, &t),
        _ => media(cx, b, &t),
    }
}

pub fn media<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ct: &str) {
    layer(cx, &MEDIA, b);
    let n = cx.add(&MEDIA_TYPE, b, 0, b.len(), Value::Y(b.d));
    label!(cx, n, "Media type: {ct} ({} byte{})", b.len(), if b.len() == 1 { "" } else { "s" });
    if !ct.is_empty() { info_add!(cx, " ({ct})"); }
}

pub fn text_lines<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ct: &str) {
    let n = layer(cx, &TEXTL, b);
    if !ct.is_empty() { info_add!(cx, " ({ct})"); }
    if !cx.full() { return; }
    let count = memchr::memchr_iter(b'\n', b.d).count() + (b.d.last().is_some_and(|c| *c != b'\n')) as usize;
    if ct.is_empty() { append!(cx, n, " ({count} lines)"); } else { append!(cx, n, ": {ct} ({count} lines)"); }
    let mut o = 0;
    while o < b.len() {
        let e = b.find(o, b'\n').map_or(b.len(), |i| i + 1);
        let s = cx.utf8(&b.d[o..e.min(o + 2048)]);
        text!(cx, b, o, e - o, "{}", escape(s));
        o = e;
    }
}

pub fn unpercent(s: &[u8], plus: bool) -> String {
    let (mut v, mut i) = (Vec::with_capacity(s.len()), 0);
    let h = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16)).map(|x| x as u8);
    while i < s.len() {
        match (s[i], h(s.get(i + 1)), h(s.get(i + 2))) {
            (b'%', Some(a), Some(b)) => { v.push(a << 4 | b); i += 2; }
            (b'+', ..) if plus => v.push(b' '),
            (c, ..) => v.push(c),
        }
        i += 1;
    }
    String::from_utf8(v).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}
/// Lenient base64 (standard and URL alphabets, padding and whitespace skipped); `None` on other characters.
pub fn base64(s: &[u8]) -> Option<Vec<u8>> {
    let (mut v, mut acc, mut n) = (Vec::with_capacity(s.len() / 4 * 3 + 3), 0u32, 0);
    for &c in s {
        let x = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' | b'-' => 62, b'/' | b'_' => 63,
            b'=' => { n = 0; acc = 0; continue } b'\r' | b'\n' | b' ' | b'\t' => continue, _ => return None };
        acc = acc << 6 | x as u32; n += 6;
        if n >= 8 { n -= 8; v.push((acc >> n) as u8); acc &= (1 << n) - 1; }
    }
    Some(v)
}

fn form<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    let n = layer(cx, &FORM, b);
    append!(cx, n, ": application/x-www-form-urlencoded");
    info_add!(cx, " (application/x-www-form-urlencoded)");
    if cx.mode == Mode::Columns { return; }
    let mut o = 0;
    while o < b.len() {
        let e = b.find(o, b'&').unwrap_or(b.len());
        let q = b.find(o, b'=').filter(|q| *q < e);
        let (k, v) = (unpercent(&b.d[o..q.unwrap_or(e)], true), unpercent(&b.d[q.map_or(e, |q| q + 1)..e], true));
        text!(cx, b, o, e - o, "Form item: \"{}\" = \"{}\"", escape(&k), escape(&v));
        cx.open();
        cx.add_str(&F_KEY, b, o, q.unwrap_or(e) - o, &k);
        cx.add_str(&F_VALUE, b, q.map_or(e, |q| q + 1), q.map_or(0, |q| e - q - 1), &v);
        cx.close();
        o = e + 1;
    }
}

// --- multipart ---
/// Next delimiter line at or after `from`: (start including the preceding line break, end, is the closing one).
fn delimiter(d: &[u8], from: usize, bound: &[u8]) -> Option<(usize, usize, bool)> {
    let mut o = from;
    while let Some(i) = memchr::memmem::find(d.get(o..)?, bound) {
        let i = o + i;
        o = i + bound.len();
        if i < from + 2 || d.get(i - 2..i) != Some(b"--") { continue; }
        let mut s = i - 2;
        let last = d[o..].starts_with(b"--");
        if s > 0 && d[s - 1] != b'\n' && !last { continue; }
        if s > from && d[s - 1] == b'\n' { s -= 1; if s > from && d[s - 1] == b'\r' { s -= 1; } }
        let mut e = o + if last { 2 } else { 0 };
        while matches!(d.get(e), Some(b' ' | b'\t')) { e += 1; }
        if d[e..].starts_with(b"\r\n") { e += 2 } else if d.get(e) == Some(&b'\n') { e += 1 } else if !last { continue; }
        return Some((s, e, last));
    }
    None
}
pub fn multipart<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ct: &str, depth: u8) {
    let t = essence(ct);
    let bound = match param(ct, "boundary") {
        Some(x) => x.as_bytes().to_vec(),
        // Called without parameters: the body itself starts with the delimiter.
        None if b.d.starts_with(b"--") => b.d[2..].iter().copied().take_while(|c| *c != b'\r' && *c != b'\n').take(70).collect(),
        None => vec![],
    };
    let n = layer(cx, &MP, b);
    append!(cx, n, ", Type: {t}, Boundary: \"{}\"", String::from_utf8_lossy(&bound));
    if bound.is_empty() { cx.data(b); return; }
    if !t.is_empty() { let s = cx.arena.alloc_str(&t); cx.gen(&MP_TYPE, Value::S(s)); }
    let Some((s, mut o, mut last)) = delimiter(b.d, 0, &bound) else { cx.data(b); return };
    let s = s + b.d[s..o].iter().take_while(|c| matches!(c, b'\r' | b'\n')).count();
    if s > 0 { cx.add(&MP_PRE, b, 0, s, Value::Y(&b.d[..s])); }
    let _ = cx.str(&MP_FIRST, b, s, o - s);
    let mut parts = 0;
    while !last && parts < 1000 {
        parts += 1;
        let next = delimiter(b.d, o, &bound);
        let end = next.map_or(b.len(), |x| x.0);
        cx.depth = 1;
        part(cx, b.sub(o, end - o), depth);
        cx.depth = 1;
        let Some((s, e, l)) = next else { return };
        let _ = cx.str(if l { &MP_LAST } else { &MP_BOUND }, b, s, e - s);
        o = e; last = l;
    }
    if o < b.len() { cx.add(&MP_TRAIL, b, o, b.len() - o, Value::Y(&b.d[o..])); }
}
fn part<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) {
    let n = cx.add(&MP_PART, b, 0, b.len(), Value::None);
    if n != NOP { cx.nodes[n].val = Value::S(""); }
    label!(cx, n, "Encapsulated multipart part: ");
    cx.open();
    let (mut o, mut ct, mut cte, mut enc) = (0, String::new(), String::new(), String::new());
    while o < b.len() {
        let mut e = b.find(o, b'\n').map_or(b.len(), |i| i + 1);
        if matches!(&b.d[o..e], b"\r\n" | b"\n") { o = e; break; }
        while e < b.len() && matches!(b.d[e], b' ' | b'\t') { e = b.find(e, b'\n').map_or(b.len(), |i| i + 1); }
        let line = cx.utf8(&b.d[o..e]);
        let Some((k, v)) = line.split_once(':') else { if o == 0 { break; } o = e; continue };
        let v = v.trim();
        let f = match k.trim().to_ascii_lowercase().as_str() {
            "content-type" | "c" => { ct = v.into(); Some(&MP_CT) }
            "content-transfer-encoding" => { cte = v.to_ascii_lowercase(); Some(&MP_CTE) }
            "content-encoding" | "e" => { enc = v.to_ascii_lowercase(); Some(&MP_ENC) }
            "content-disposition" => Some(&MP_DISP), "content-id" => Some(&MP_ID), "content-description" => Some(&MP_DESC),
            "content-language" => Some(&MP_LANG), "content-length" | "l" => Some(&MP_LEN), _ => None,
        };
        let i = match f { Some(f) => { let v = if v.contains(';') { cx.arena.alloc_str(&v.split(';').map(str::trim).collect::<Vec<_>>().join(";")) } else { v }; cx.add(f, b, o, e - o, Value::S(v)) } None => text!(cx, b, o, e - o, "") };
        label!(cx, i, "{}", escape(line));
        o = e;
    }
    if !ct.is_empty() { append!(cx, n, " ({})", essence(&ct)); }
    let mut body = b.at(o);
    if cte == "base64" { if let Some(v) = base64(body.d) { body = cx.source_vec("Base64 decoded", &v); } }
    if !enc.is_empty() && enc != "identity" { if let Some(v) = super::http::decode_body(&enc, body.d) { body = cx.source_vec("Uncompressed entity body", &v); } }
    let from = cx.nodes.len();
    by_type(cx, &ct, body, depth + 1);
    // Nest the part's own layers below it.
    for nd in &mut cx.nodes[from..] { nd.depth = nd.depth.saturating_add(2); }
}

// --- JSON ---
struct Js<'a> { b: Buf<'a>, o: usize, path: String, budget: usize, paths: bool }
pub fn json<'a>(cx: &mut Cx<'a>, b: Buf<'a>, ct: &str) {
    let n = layer(cx, &JSON, b);
    if ct.is_empty() { info_add!(cx, ", JSON"); } else { append!(cx, n, ": {ct}"); info_add!(cx, ", JSON ({ct})"); }
    if cx.mode == Mode::Columns { return; }
    let paths = cx.interest.is_none_or(|i| i.iter().any(|f| [&J_PATH, &J_PATHV, &J_MEMV].iter().any(|g| std::ptr::eq(*f, *g))));
    let mut j = Js { b, o: 0, path: String::new(), budget: 4 << 20, paths };
    loop { let s = j.o; if jval(cx, &mut j, "", 0).is_none() || j.o <= s { break; } }
}
fn jws(j: &mut Js) -> Option<u8> { while matches!(j.b.d.get(j.o)?, b' ' | b'\t' | b'\r' | b'\n') { j.o += 1; } Some(j.b.d[j.o]) }
/// Contents of the string literal at the cursor, escapes left as written.
fn jstr<'a>(cx: &Cx<'a>, j: &mut Js<'a>) -> Option<&'a str> {
    let s = j.o + 1; let mut e = s;
    loop { match j.b.d.get(e)? { b'"' => break, b'\\' => e += 2, _ => e += 1 } }
    j.o = e + 1;
    Some(cx.utf8(&j.b.d[s..e]))
}
fn jval<'a>(cx: &mut Cx<'a>, j: &mut Js<'a>, key: &str, depth: usize) -> Option<()> {
    if depth > 100 { return None; }
    let (c, s) = (jws(j)?, j.o);
    if c == b'{' || c == b'[' {
        let n = cx.add(if c == b'{' { &J_OBJ } else { &J_ARR }, j.b, s, 0, Value::None);
        label!(cx, n, "{}", if c == b'{' { "Object" } else { "Array" });
        cx.open(); j.o += 1;
        let r = jitems(cx, j, c == b'{', depth);
        cx.close();
        if n != NOP { cx.nodes[n].len = (j.o - s) as u32; if c == b'{' { cx.nodes[n].val = Value::S(cx.utf8(&j.b.d[s..j.o])); } }
        return r;
    }
    let (f, v, shown): (&'static Field, Value<'a>, &'a str) = match c {
        b'"' => { let t = jstr(cx, j)?; (&J_STR, Value::S(t), t) }
        b'-' | b'0'..=b'9' => {
            while matches!(j.b.d.get(j.o), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) { j.o += 1; }
            let t = cx.utf8(&j.b.d[s..j.o]); (&J_NUM, Value::F(t.parse().ok()?), t)
        }
        _ => {
            let (f, w): (&'static Field, &'static str) = match c { b't' => (&J_TRUE, "true"), b'f' => (&J_FALSE, "false"), b'n' => (&J_NULL, "null"), _ => return None };
            if !j.b.d[s..].starts_with(w.as_bytes()) { return None; }
            j.o += w.len(); (f, Value::None, w)
        }
    };
    let l = j.o - s;
    if j.paths && depth > 0 && j.budget > 0 {
        j.budget = j.budget.saturating_sub(j.path.len() + key.len() + 2 * shown.len() + 64);
        let p = bump_fmt!(cx, "{}:{shown}", j.path); let i = cx.add(&J_PATHV, j.b, s, l, Value::S(p)); cx.flag(i, GENERATED);
        let p = bump_fmt!(cx, "{key}:{shown}"); let i = cx.add(&J_MEMV, j.b, s, l, Value::S(p)); cx.flag(i, GENERATED);
    }
    cx.add(f, j.b, s, l, v);
    Some(())
}
fn jitems<'a>(cx: &mut Cx<'a>, j: &mut Js<'a>, obj: bool, depth: usize) -> Option<()> {
    let base = j.path.len();
    let close = if obj { b'}' } else { b']' };
    if jws(j)? == close { j.o += 1; return Some(()); }
    loop {
        if obj {
            if jws(j)? != b'"' { return None; }
            let s = j.o;
            let k = jstr(cx, j)?;
            let ke = j.o;
            if jws(j)? != b':' { return None; }
            j.o += 1;
            let n = cx.add(&J_MEMBER, j.b, s, ke - s, Value::S(k));
            if j.path.len() < 1 << 16 { j.path.push('/'); j.path.push_str(k); }
            cx.open();
            let r = jval(cx, j, k, depth + 1);
            cx.add(&J_KEY, j.b, s, ke - s, Value::S(k));
            if j.paths && j.budget > 0 { j.budget = j.budget.saturating_sub(j.path.len() + 32); let p = cx.arena.alloc_str(&j.path); let i = cx.add(&J_PATH, j.b, s, ke - s, Value::S(p)); cx.flag(i, GENERATED); }
            cx.close();
            if n != NOP { cx.nodes[n].len = (j.o - s) as u32; }
            j.path.truncate(base);
            r?;
        } else {
            if j.path.len() < 1 << 16 { j.path.push_str("/[]"); }
            let r = jval(cx, j, "[]", depth + 1);
            j.path.truncate(base);
            r?;
        }
        match jws(j)? { b',' => j.o += 1, c if c == close => { j.o += 1; return Some(()); } _ => return None }
    }
}

// --- XML ---
fn xml<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    layer(cx, &XML, b);
    if cx.mode == Mode::Columns { return Ok(()); }
    let find = |o: usize, p: &[u8]| memchr::memmem::find(&b.d[o..], p).map_or(b.len(), |i| o + i + p.len());
    let (mut o, mut lvl) = (0, 0usize);
    while o < b.len() {
        if b.d[o].is_ascii_whitespace() { o += 1; continue; }
        let r = &b.d[o..];
        cx.depth = 1 + lvl.min(100) as u8;
        if r.starts_with(b"<!--") { let e = find(o, b"-->"); let s = cx.utf8(&b.d[o..e]); let n = cx.add(&X_COMMENT, b, o, e - o, Value::S(s)); label!(cx, n, "{}", escape(s)); o = e; }
        else if r.starts_with(b"<![CDATA[") { let e = find(o, b"]]>"); let s = cx.utf8(&b.d[o..e]); let n = cx.add(&X_CDS, b, o, e - o, Value::S(s)); label!(cx, n, "{}", escape(s)); o = e; }
        else if r.starts_with(b"<!") {
            let (mut e, mut sq) = (o, 0);
            while e < b.len() { match b.d[e] { b'[' => sq += 1, b']' => sq -= 1, b'>' if sq <= 0 => { e += 1; break } _ => {} } e += 1; }
            let s = cx.utf8(&b.d[o..e]); let name = s.split(|c: char| c.is_ascii_whitespace() || c == '>' || c == '[').nth(1).unwrap_or(""); let n = cx.add(&X_DOCTYPE, b, o, e - o, Value::S(name)); label!(cx, n, "{}", escape(s)); o = e;
        } else if r.starts_with(b"<?") { let e = find(o, b"?>"); let s = cx.utf8(&b.d[o..e]); text!(cx, b, o, e - o, "{}", escape(s)); o = e; }
        else if r.starts_with(b"</") { let e = find(o, b">"); lvl = lvl.saturating_sub(1); let s = cx.utf8(&b.d[o..e]); text!(cx, b, o, e - o, "{}", escape(s)); o = e; }
        else if r[0] == b'<' {
            let (mut e, mut q) = (o + 1, 0u8);
            while e < b.len() { let c = b.d[e]; e += 1; if q != 0 { if c == q { q = 0; } } else if c == b'"' || c == b'\'' { q = c; } else if c == b'>' { break; } }
            tag(cx, &X_TAG, b, o, e);
            if !b.d[o..e].ends_with(b"/>") { lvl += 1; }
            o = e;
        } else {
            let e = b.find(o, b'<').unwrap_or(b.len());
            let s = cx.utf8(b.d[o..e].trim_ascii_end());
            let n = cx.add(&X_CDATA, b, o, s.len(), Value::S(s)); label!(cx, n, "{}", escape(s)); o = e;
        }
    }
    Ok(())
}
fn tag<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, s: usize, e: usize) {
    let whole = cx.utf8(&b.d[s..e]);
    let d = &b.d[..e];
    let mut o = s + 1;
    let stop = |c: u8| c.is_ascii_whitespace() || matches!(c, b'>' | b'/');
    while o < e && !stop(d[o]) { o += 1; }
    let n = cx.add(f, b, s, e - s, Value::S(whole));
    label!(cx, n, "{}", String::from_utf8_lossy(&d[s..o]));
    cx.open();
    loop {
        while o < e && stop(d[o]) { o += 1; }
        if o >= e { break; }
        let a = o;
        while o < e && d[o] != b'=' && !stop(d[o]) { o += 1; }
        if d.get(o) != Some(&b'=') { if o == a { o += 1; } continue; }
        o += 1;
        match d.get(o) {
            Some(&q @ (b'"' | b'\'')) => o = memchr::memchr(q, &d[o + 1..]).map_or(e, |i| o + i + 2),
            _ => while o < e && !stop(d[o]) { o += 1; }
        }
        let v = cx.utf8(&d[a..o]); let n = cx.add(&X_ATTR, b, a, o - a, Value::S(v)); label!(cx, n, "{}", escape(v));
    }
    cx.close();
}

// --- images ---
const PNG_SIG: &[u8] = &[0x89, b'P', b'N', b'G', 13, 10, 26, 10];
fn png<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if !b.d.starts_with(PNG_SIG) { cx.data(b); return Ok(()); }
    layer(cx, &PNG, b);
    info_add!(cx, " (PNG)");
    if cx.mode == Mode::Columns { return Ok(()); }
    cx.bytes(&P_SIG, b, 0, 8)?;
    let mut o = 8;
    while o < b.len() {
        let l = b.be32(o)? as usize;
        let ty = b.bytes(o + 4, 4)?;
        let title = match ty { b"IHDR" => "Image Header", b"bKGD" => "Background colour", b"gAMA" => "Image gamma", b"cHRM" => "Primary chromaticities and white point", b"iCCP" => "Embedded ICC profile", b"IDAT" => "Image data chunk", b"IEND" => "Image Trailer",
            b"PLTE" => "Palette", b"pHYs" => "Physical pixel dimensions", b"sBIT" => "Significant bits", b"sRGB" => "Standard RGB colour space", b"tEXt" => "Textual data", b"tIME" => "Image last-modification time", b"tRNS" => "Transparency", b"zTXt" => "Compressed textual data", b"iTXt" => "International textual data", _ => "Unknown chunk" };
        text!(cx, b, o, l.saturating_add(12), "{title} ({})", String::from_utf8_lossy(ty));
        cx.open();
        cx.be(&P_LEN, b, o, 4)?; cx.str(&P_TYPE, b, o + 4, 4)?;
        cx.flags(b, o + 4, 4, &[(&P_ANC, 0x2000_0000), (&P_PRIV, 0x20_0000), (&P_STC, 0x20)])?;
        let d = o + 8;
        match ty {
            b"IHDR" => { cx.be(&P_W, b, d, 4)?; cx.be(&P_H, b, d + 4, 4)?; for (i, f) in [&P_DEPTH, &P_COL, &P_COMP, &P_FILT, &P_INT].into_iter().enumerate() { cx.be(f, b, d + 8 + i, 1)?; } }
            b"gAMA" => { let v = b.be32(d)?; cx.add(&P_GAMMA, b, d, 4, Value::F(format!("{:.8e}", v as f32 / 1e5).parse().unwrap_or(0.0))); }
            b"sRGB" => { cx.be(&P_INTENT, b, d, 1)?; }
            b"tIME" => { cx.be(&P_YEAR, b, d, 2)?; for (i, f) in [&P_MONTH, &P_DAY, &P_HOUR, &P_MIN, &P_SEC].into_iter().enumerate() { cx.be(f, b, d + 2 + i, 1)?; } }
            b"pHYs" => { cx.be(&P_PX, b, d, 4)?; cx.be(&P_PY, b, d + 4, 4)?; cx.be(&P_UNIT, b, d + 8, 1)?; }
            b"tEXt" => { let (_, n) = cx.cstr(&P_KEY, b.sub(0, d.saturating_add(l)), d)?; cx.str(&P_STR, b, d + n, l - n)?; }
            _ if l > 0 => { b.bytes(d, l)?; cx.add(&P_DATA, b, d, l, Value::None); }
            _ => {}
        }
        cx.be(&P_CRC, b, d.checked_add(l).ok_or(Short)?, 4)?;
        cx.close();
        o = d + l + 4;
    }
    Ok(())
}
fn gif_blocks<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize) -> R<usize> {
    loop {
        let l = b.u8(o)? as usize;
        let v = b.bytes(o + 1, l)?;
        let n = cx.add(&G_BLOCK, b, o, l + 1, Value::Y(v)); append!(cx, n, " (length = {l})");
        o += l + 1;
        if l == 0 { return Ok(o); }
    }
}
fn gif<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if !b.d.starts_with(b"GIF8") { cx.data(b); return Ok(()); }
    let n = layer(cx, &GIF, b);
    let v = cx.str(&G_VER, b, 0, 6)?;
    append!(cx, n, ", Version: {v}"); info_add!(cx, " ({v})");
    if cx.mode == Mode::Columns { return Ok(()); }
    cx.le(&G_W, b, 6, 2)?; cx.le(&G_H, b, 8, 2)?;
    let f = b.u8(10)?;
    text!(cx, b, 10, 1, "Global settings:{}", if f & 0x80 != 0 { " (Global color table present)" } else { "" });
    cx.open(); cx.flags(b, 10, 1, &[(&G_GCP, 0x80), (&G_GBPP, 0x70), (&G_GORD, 8), (&G_GPIX, 7)])?; cx.close();
    cx.be(&G_BG, b, 11, 1)?; if b.u8(12)? != 0 { cx.be(&G_ASPECT, b, 12, 1)?; }
    let mut o = 13;
    if f & 0x80 != 0 { let l = 3 << ((f & 7) + 1); cx.bytes(&G_MAP, b, o, l)?; o += l; }
    while o < b.len() {
        match b.u8(o)? {
            0x21 => {
                let n = cx.add(&G_EXT, b, o, 2, Value::None); cx.open();
                let t = cx.be(&G_EXTL, b, o + 1, 1)?;
                label!(cx, n, "Extension: {}", G_EXTL.lookup(t).unwrap_or("Unknown"));
                let e = gif_blocks(cx, b, o + 2)?; cx.set_len(n, e - o); o = e; cx.close();
            }
            0x2c => {
                let n = cx.add(&G_IMG, b, o, 10, Value::None); cx.open();
                for (i, f) in [&G_IL, &G_IT, &G_IW, &G_IH].into_iter().enumerate() { cx.le(f, b, o + 1 + i * 2, 2)?; }
                let f = b.u8(o + 9)?;
                text!(cx, b, o + 9, 1, "Local settings:{}", if f & 0x80 != 0 { " (Local color table present)" } else { "" });
                cx.open(); cx.flags(b, o + 9, 1, &[(&G_LCP, 0x80), (&G_LBPP, 0x70), (&G_LORD, 8), (&G_GPIX, 7)])?; cx.close();
                let mut p = o + 10;
                if f & 0x80 != 0 { let l = 3 << ((f & 7) + 1); cx.bytes(&G_LMAP, b, p, l)?; p += l; }
                cx.be(&G_LZW, b, p, 1)?;
                let e = gif_blocks(cx, b, p + 1)?; cx.set_len(n, e - o); o = e; cx.close();
            }
            0x3b => { cx.add(&G_END, b, o, 1, Value::None); break; }
            _ => { cx.expert(Sev::Warn, "Protocol", "Unknown GIF block type"); break; }
        }
    }
    Ok(())
}
fn jpeg_marker(v: u64) -> Option<&'static str> {
    Some(match v { 0xffd8 => "Start of Image", 0xffd9 => "End of Image", 0xffda => "Start of Scan", 0xffdb => "Define quantization table(s)", 0xffc4 => "Define Huffman table(s)", 0xffcc => "Define arithmetic coding conditioning(s)", 0xffdd => "Define restart interval",
        0xffdc => "Define number of lines", 0xfffe => "Comment", 0xffc0 => "Start of Frame (non-differential, Huffman coding) - Baseline DCT", 0xffc1 => "Start of Frame (non-differential, Huffman coding) - Extended sequential DCT", 0xffc2 => "Start of Frame (non-differential, Huffman coding) - Progressive DCT",
        0xffc3..=0xffcf => "Start of Frame", 0xffd0..=0xffd7 => "Restart interval termination", 0xffe0..=0xffef => "Reserved for application segments", _ => return None })
}
fn jpeg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.be16(0)? != 0xffd8 { cx.data(b); return Ok(()); }
    layer(cx, &JPG, b);
    info_add!(cx, " (JPEG JFIF image)");
    if cx.mode == Mode::Columns { return Ok(()); }
    cx.be(&JP_MARK, b, 0, 2)?;
    let mut o = 2;
    while o + 2 <= b.len() {
        let m = b.be16(o)?;
        if m < 0xff01 || m == 0xffff { o += 1; continue; } // entropy-coded data or fill
        if matches!(m, 0xffd0..=0xffd9 | 0xff01) { cx.be(&JP_MARK, b, o, 2)?; o += 2; continue; }
        let l = b.be16(o + 2)? as usize;
        if l < 2 { return Err(Short); }
        let s = b.sub(o, l + 2);
        let (f, t) = match m { 0xffda => (&JP_SOS, "Start of Segment header"), 0xfffe => (&JP_COMH, "Comment header"), 0xffc0..=0xffc3 | 0xffc5..=0xffc7 | 0xffc9..=0xffcb | 0xffc8 | 0xffcd..=0xffcf => (&JP_SOF, "Start of Frame header"), _ => (&JP_SEG, "Marker segment") };
        let n = cx.add(f, s, 0, s.len(), Value::None);
        label!(cx, n, "{t}: {} (0x{m:04X})", jpeg_marker(m as u64).unwrap_or("Unknown"));
        cx.open();
        cx.be(&JP_MARK, s, 0, 2)?; cx.be(&JP_LEN, s, 2, 2)?;
        match m {
            0xffe0..=0xffe2 => if let Ok((id, n)) = cx.cstr(&JP_ID, s, 4) { let p = 4 + n; match id {
                "JFIF" => {
                    let v = cx.add(&JP_VER, s, p, 2, Value::None); label!(cx, v, "Version: {}.{}", s.u8(p)?, s.u8(p + 1)?);
                    cx.open(); cx.be(&JP_MAJ, s, p, 1)?; cx.be(&JP_MIN, s, p + 1, 1)?; cx.close();
                    cx.be(&JP_UNITS, s, p + 2, 1)?; cx.be(&JP_XD, s, p + 3, 2)?; cx.be(&JP_YD, s, p + 5, 2)?;
                    let (x, y) = (cx.be(&JP_XT, s, p + 7, 1)?, cx.be(&JP_YT, s, p + 8, 1)?);
                    if x * y > 0 { cx.bytes(&JP_RGB, s, p + 9, (x * y * 3) as usize)?; }
                }
                "JFXX" => { cx.be(&JP_EXT, s, p, 1)?; }
                _ => {}
            } },
            0xfffe => { cx.str(&JP_COM, s, 4, l - 2)?; }
            0xffda => {
                let k = cx.be(&JP_NS, s, 4, 1)? as usize;
                for i in 0..k { cx.be(&JP_CS, s, 5 + i * 2, 1)?; cx.bits(&JP_DC, s, 6 + i * 2, 1, 0xf0)?; cx.bits(&JP_AC, s, 6 + i * 2, 1, 0xf)?; }
                let p = 5 + k * 2;
                cx.be(&JP_SS, s, p, 1)?; cx.be(&JP_SE, s, p + 1, 1)?; cx.bits(&JP_AH, s, p + 2, 1, 0xf0)?; cx.bits(&JP_AL, s, p + 2, 1, 0xf)?;
            }
            _ if std::ptr::eq(f, &JP_SOF) => {
                cx.be(&JP_PREC, s, 4, 1)?; cx.be(&JP_LINES, s, 5, 2)?; cx.be(&JP_SPL, s, 7, 2)?;
                let k = cx.be(&JP_NF, s, 9, 1)? as usize;
                for i in 0..k { let p = 10 + i * 3; cx.be(&JP_CI, s, p, 1)?; cx.bits(&JP_HI, s, p + 1, 1, 0xf0)?; cx.bits(&JP_VI, s, p + 1, 1, 0xf)?; cx.be(&JP_TQ, s, p + 2, 1)?; }
            }
            _ => {}
        }
        cx.close();
        o += l + 2;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn base64_and_percent() {
        assert_eq!(base64(b"dXNlcjpwYXNz").unwrap(), b"user:pass"); assert_eq!(base64(b"YQ==").unwrap(), b"a"); assert!(base64(b"a!").is_none());
        assert_eq!(unpercent(b"a+b%26%zz%4", true), "a b&%zz%4");
    }
    #[test] fn delimiters() {
        let d = b"pre\r\n--X\r\nA: b\r\n\r\nbody\r\n--X--\r\n";
        assert_eq!(delimiter(d, 0, b"X"), Some((3, 10, false)));
        assert_eq!(delimiter(d, 10, b"X"), Some((22, 31, true)));
        assert_eq!(param("multipart/form-data; Boundary=\"a b\"", "boundary"), Some("a b"));
    }
    #[test] fn json_tree() {
        let (a, t) = (bumpalo::Bump::new(), crate::Tables::default());
        let mut cx = Cx::new(&a, &t, Mode::Full);
        json(&mut cx, Buf::new(br#"{"a":[1,"x\u00e9"],"b":{"c":null}}"#), "");
        let v: Vec<_> = cx.nodes.iter().filter(|n| std::ptr::eq(n.field, &J_PATHV)).map(|n| n.val.show(n.field).into_owned()).collect();
        assert_eq!(v, ["/a/[]:1", "/a/[]:x\\u00e9", "/b/c:null"]);
        json(&mut cx, Buf::new(&[b'['; 5000]), "");
    }
}
