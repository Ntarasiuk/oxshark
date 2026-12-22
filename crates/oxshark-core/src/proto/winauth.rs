//! Windows authentication blobs: NTLMSSP (MS-NLMP), SPNEGO (RFC 4178) and the GSS-API token wrapper (RFC 2743).
use super::common::*;
use crate::dissect::*;
use crate::field::*;

fields! {
    NTLM = proto("ntlmssp", "NTLM Secure Service Provider", "");
    N_ID = string("ntlmssp.identifier", "NTLMSSP identifier");
    N_TYPE = hex("ntlmssp.messagetype", "NTLM Message Type", 8).vals(&[(1, "NTLMSSP_NEGOTIATE"), (2, "NTLMSSP_CHALLENGE"), (3, "NTLMSSP_AUTH")]);
    N_FLAGS = hex("ntlmssp.negotiateflags", "Negotiate Flags", 8);
    NF_56 = boolean("ntlmssp.negotiate56", "Negotiate 56");
    NF_KEYEXCH = boolean("ntlmssp.negotiatekeyexch", "Negotiate Key Exchange");
    NF_128 = boolean("ntlmssp.negotiate128", "Negotiate 128");
    NF_VERSION = boolean("ntlmssp.negotiateversion", "Negotiate Version");
    NF_TINFO = boolean("ntlmssp.negotiatetargetinfo", "Negotiate Target Info");
    NF_NONNT = boolean("ntlmssp.requestnonntsessionkey", "Request Non-NT Session Key");
    NF_IDENT = boolean("ntlmssp.negotiateidentify", "Negotiate Identify");
    NF_ESS = boolean("ntlmssp.negotiateextendedsessionsecurity", "Negotiate Extended Session Security");
    NF_TSERVER = boolean("ntlmssp.targettypeserver", "Target Type Server");
    NF_TDOMAIN = boolean("ntlmssp.targettypedomain", "Target Type Domain");
    NF_SIGNALWAYS = boolean("ntlmssp.negotiatealwayssign", "Negotiate Always Sign");
    NF_OEMWS = boolean("ntlmssp.negotiateoemworkstationsupplied", "Negotiate OEM Workstation Supplied");
    NF_OEMDOM = boolean("ntlmssp.negotiateoemdomainsupplied", "Negotiate OEM Domain Supplied");
    NF_ANON = boolean("ntlmssp.negotiateanonymous", "Negotiate Anonymous");
    NF_NTLM = boolean("ntlmssp.negotiatentlm", "Negotiate NTLM key");
    NF_LM = boolean("ntlmssp.negotiatelmkey", "Negotiate Lan Manager Key");
    NF_DGRAM = boolean("ntlmssp.negotiatedatagram", "Negotiate Datagram");
    NF_SEAL = boolean("ntlmssp.negotiateseal", "Negotiate Seal");
    NF_SIGN = boolean("ntlmssp.negotiatesign", "Negotiate Sign");
    NF_TARGET = boolean("ntlmssp.requesttarget", "Request Target");
    NF_OEM = boolean("ntlmssp.negotiateoem", "Negotiate OEM");
    NF_UNI = boolean("ntlmssp.negotiateunicode", "Negotiate UNICODE");
    N_SLEN = uint("ntlmssp.string.length", "Length");
    N_SMAX = uint("ntlmssp.string.maxlen", "Maxlen");
    N_SOFF = uint("ntlmssp.string.offset", "Offset");
    N_BLEN = uint("ntlmssp.blob.length", "Length");
    N_BMAX = uint("ntlmssp.blob.maxlen", "Maxlen");
    N_BOFF = uint("ntlmssp.blob.offset", "Offset");
    N_DOMAIN1 = string("ntlmssp.negotiate.domain", "Calling workstation domain");
    N_WS1 = string("ntlmssp.negotiate.callingworkstation", "Calling workstation name");
    N_VER = none("ntlmssp.version", "Version");
    N_VMAJ = uint("ntlmssp.version.major", "Major Version");
    N_VMIN = uint("ntlmssp.version.minor", "Minor Version");
    N_VBUILD = uint("ntlmssp.version.build_number", "Build Number");
    N_VREV = uint("ntlmssp.version.ntlm_current_revision", "NTLM Current Revision");
    N_TARGET = string("ntlmssp.challenge.target_name", "Target Name");
    N_CHAL = bytes("ntlmssp.ntlmserverchallenge", "NTLM Server Challenge");
    N_RSVD = bytes("ntlmssp.reserved", "Reserved");
    N_TI = none("ntlmssp.challenge.target_info", "Target Info");
    N_TILEN = uint("ntlmssp.challenge.target_info.length", "Length");
    N_TIMAX = uint("ntlmssp.challenge.target_info.maxlen", "Maxlen");
    N_TIOFF = uint("ntlmssp.challenge.target_info.offset", "Offset");
    CI_TYPE = hex("ntlmssp.challenge.target_info.item.type", "Target Info Item Type", 4).vals(&AV);
    CI_LEN = uint("ntlmssp.challenge.target_info.item.length", "Target Info Item Length");
    CI_NBC = string("ntlmssp.challenge.target_info.nb_computer_name", "NetBIOS Computer Name");
    CI_NBD = string("ntlmssp.challenge.target_info.nb_domain_name", "NetBIOS Domain Name");
    CI_DNSC = string("ntlmssp.challenge.target_info.dns_computer_name", "DNS Computer Name");
    CI_DNSD = string("ntlmssp.challenge.target_info.dns_domain_name", "DNS Domain Name");
    CI_DNST = string("ntlmssp.challenge.target_info.dns_tree_name", "DNS Tree Name");
    CI_FLAGS = hex("ntlmssp.challenge.target_info.flags", "Flags", 8);
    CI_TIME = time("ntlmssp.challenge.target_info.timestamp", "Timestamp");
    CI_RESTR = bytes("ntlmssp.challenge.target_info.restrictions", "Restrictions");
    CI_TNAME = string("ntlmssp.challenge.target_info.target_name", "Target Name");
    CI_CB = bytes("ntlmssp.challenge.target_info.channel_bindings", "Channel Bindings");
    RI_TYPE = hex("ntlmssp.ntlmv2_response.item.type", "NTLMV2 Response Item Type", 4).vals(&AV);
    RI_LEN = uint("ntlmssp.ntlmv2_response.item.length", "NTLMV2 Response Item Length");
    RI_NBC = string("ntlmssp.ntlmv2_response.nb_computer_name", "NetBIOS Computer Name");
    RI_NBD = string("ntlmssp.ntlmv2_response.nb_domain_name", "NetBIOS Domain Name");
    RI_DNSC = string("ntlmssp.ntlmv2_response.dns_computer_name", "DNS Computer Name");
    RI_DNSD = string("ntlmssp.ntlmv2_response.dns_domain_name", "DNS Domain Name");
    RI_DNST = string("ntlmssp.ntlmv2_response.dns_tree_name", "DNS Tree Name");
    RI_FLAGS = hex("ntlmssp.ntlmv2_response.flags", "Flags", 8);
    RI_TIME = time("ntlmssp.ntlmv2_response.timestamp", "Timestamp");
    RI_RESTR = bytes("ntlmssp.ntlmv2_response.restrictions", "Restrictions");
    RI_TNAME = string("ntlmssp.ntlmv2_response.target_name", "Target Name");
    RI_CB = bytes("ntlmssp.ntlmv2_response.channel_bindings", "Channel Bindings");
    N_LMRESP = bytes("ntlmssp.auth.lmresponse", "Lan Manager Response");
    N_CCHAL = bytes("ntlmssp.ntlmclientchallenge", "LMv2 Client Challenge");
    N_NTRESP = bytes("ntlmssp.auth.ntresponse", "NTLM Response");
    N_V2 = bytes("ntlmssp.ntlmv2_response", "NTLMv2 Response");
    N_PROOF = bytes("ntlmssp.ntlmv2_response.ntproofstr", "NTProofStr");
    N_RV = uint("ntlmssp.ntlmv2_response.rversion", "Response Version");
    N_HRV = uint("ntlmssp.ntlmv2_response.hirversion", "Hi Response Version");
    N_Z = bytes("ntlmssp.ntlmv2_response.z", "Z");
    N_V2TIME = time("ntlmssp.ntlmv2_response.time", "Time");
    N_V2CHAL = bytes("ntlmssp.ntlmv2_response.chal", "NTLMv2 Client Challenge");
    N_V2PAD = bytes("ntlmssp.ntlmv2_response.pad", "padding");
    N_ADOM = string("ntlmssp.auth.domain", "Domain name");
    N_AUSER = string("ntlmssp.auth.username", "User name");
    N_AHOST = string("ntlmssp.auth.hostname", "Host name");
    N_ASKEY = bytes("ntlmssp.auth.sesskey", "Session Key");
    N_MIC = bytes("ntlmssp.authenticate.mic", "MIC");
    N_VERF = none("ntlmssp.verf", "NTLMSSP Verifier");
    N_VERFV = uint("ntlmssp.verf.vers", "Version Number");
    N_VERFB = bytes("ntlmssp.verf.body", "Verifier Body");
    GSS = proto("gss-api", "GSS-API Generic Security Service Application Program Interface", "");
    GSS_OID = string("gss-api.OID", "OID");
    SPN = proto("spnego", "Simple Protected Negotiation", "");
    S_INIT = none("spnego.negTokenInit_element", "negTokenInit");
    S_TARG = none("spnego.negTokenTarg_element", "negTokenTarg");
    S_MECHS = uint("spnego.mechTypes", "mechTypes");
    S_MECH = string("spnego.MechType", "MechType");
    S_REQF = bytes("spnego.reqFlags", "reqFlags");
    S_TOKEN = bytes("spnego.mechToken", "mechToken");
    S_HINTS = none("spnego.negHints_element", "negHints");
    S_HINT = string("spnego.hintName", "hintName");
    S_MIC = bytes("spnego.mechListMIC", "mechListMIC");
    S_RESULT = uint("spnego.negResult", "negResult").vals(&[(0, "accept-completed"), (1, "accept-incomplete"), (2, "reject"), (3, "request-mic")]);
    S_SUPP = string("spnego.supportedMech", "supportedMech");
    S_RESP = bytes("spnego.responseToken", "responseToken");
    K_BLOB = bytes("spnego.krb5.blob", "krb5_blob");
    K_OID = string("spnego.krb5_oid", "KRB5 OID");
    K_TOK = hex("spnego.krb5.tok_id", "krb5_tok_id", 4).vals(&[(0x100, "KRB5_AP_REQ"), (0x200, "KRB5_AP_REP"), (0x300, "KRB5_ERROR"), (0x101, "KRB5_GSS_GetMIC"), (0x102, "KRB5_GSS_Delete_sec_context"), (0x201, "KRB5_GSS_Wrap")]);
    K_CFXF = hex("spnego.krb5.cfx_flags", "krb5_cfx_flags", 2);
    K_ACC = boolean("spnego.krb5.acceptor_subkey", "AcceptorSubkey");
    K_SEAL = boolean("spnego.krb5.sealed", "Sealed");
    K_SBA = boolean("spnego.krb5.send_by_acceptor", "SendByAcceptor");
    K_FILL = bytes("spnego.krb5.filler", "krb5_filler");
    K_EC = uint("spnego.krb5.cfx_ec", "krb5_cfx_ec");
    K_RRC = uint("spnego.krb5.cfx_rrc", "krb5_cfx_rrc");
    K_SEQ = uint("spnego.krb5.cfx_seq", "krb5_cfx_seq");
    K_CKSUM = bytes("spnego.krb5.sgn_cksum", "krb5_sgn_cksum");
}
static AV: [(u64, &str); 11] = [(0, "End of list"), (1, "NetBIOS computer name"), (2, "NetBIOS domain name"), (3, "DNS computer name"), (4, "DNS domain name"), (5, "DNS tree name"), (6, "Flags"), (7, "Timestamp"), (8, "Restrictions"), (9, "Target Name"), (10, "Channel Bindings")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&NTLM, ntlmssp), Dissector::new(&SPN, spnego), Dissector::new(&GSS, gss)] };

/// Picks the right dissector for an opaque security token.
pub fn blob<'a>(cx: &mut Cx<'a>, b: Buf<'a>) {
    if b.d.starts_with(b"NTLMSSP\0") { cx.call(ntlmssp, b); return; }
    if b.len() >= 16 && b.d[..4] == [1, 0, 0, 0] { cx.call(ntlmssp, b); return; }
    match b.d.first() { Some(0x60) => cx.call(gss, b), Some(0xa0 | 0xa1) => cx.call(spnego, b), _ => {} }
}

/// Security buffer descriptor (length, max length, offset) and the bytes it points to.
fn secbuf<'a>(cx: &mut Cx<'a>, f: [&'static Field; 3], b: Buf<'a>, o: usize) -> R<Buf<'a>> {
    cx.open(); let l = cx.le(f[0], b, o, 2)? as usize; cx.le(f[1], b, o + 2, 2)?; let p = cx.le(f[2], b, o + 4, 4)? as usize; cx.close();
    Ok(b.sub(p, l))
}
fn name<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, uni: bool) -> R<&'a str> {
    let (l, p) = (b.le16(o)? as usize, b.le32(o + 4)? as usize);
    let v = b.sub(p, l);
    let s = if v.is_empty() { cx.add(f, b, o, 8, Value::S("NULL")); return Ok("NULL"); } else if uni { cx.utf16(f, v, 0, v.len())? } else { cx.str(f, v, 0, v.len())? };
    secbuf(cx, [&N_SLEN, &N_SMAX, &N_SOFF], b, o)?;
    Ok(s)
}
fn data<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R<Buf<'a>> {
    let v = b.sub(b.le32(o + 4)? as usize, b.le16(o)? as usize);
    if v.is_empty() { cx.add(f, b, o, 8, Value::Y(&[])); return Ok(v); }
    cx.add(f, v, 0, v.len(), Value::Y(v.d));
    secbuf(cx, [&N_BLEN, &N_BMAX, &N_BOFF], b, o)
}
fn flags<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R<u64> {
    let v = cx.le(&N_FLAGS, b, o, 4)?;
    cx.open();
    cx.flags_le(b, o, 4, &[(&NF_56, 1 << 31), (&NF_KEYEXCH, 1 << 30), (&NF_128, 1 << 29), (&NF_VERSION, 1 << 25), (&NF_TINFO, 1 << 23), (&NF_NONNT, 1 << 22), (&NF_IDENT, 1 << 20), (&NF_ESS, 1 << 19), (&NF_TSERVER, 1 << 17), (&NF_TDOMAIN, 1 << 16), (&NF_SIGNALWAYS, 1 << 15),
        (&NF_OEMWS, 1 << 13), (&NF_OEMDOM, 1 << 12), (&NF_ANON, 1 << 11), (&NF_NTLM, 1 << 9), (&NF_LM, 1 << 7), (&NF_DGRAM, 1 << 6), (&NF_SEAL, 1 << 5), (&NF_SIGN, 1 << 4), (&NF_TARGET, 4), (&NF_OEM, 2), (&NF_UNI, 1)])?;
    cx.close();
    Ok(v)
}
fn version<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R {
    let n = cx.add(&N_VER, b, o, 8, Value::None);
    label!(cx, n, "Version {}.{} (Build {}); NTLM Current Revision {}", b.u8(o)?, b.u8(o + 1)?, b.le16(o + 2)?, b.u8(o + 7)?);
    cx.open(); cx.le(&N_VMAJ, b, o, 1)?; cx.le(&N_VMIN, b, o + 1, 1)?; cx.le(&N_VBUILD, b, o + 2, 2)?; cx.le(&N_VREV, b, o + 7, 1)?; cx.close();
    Ok(())
}
/// Attribute/value list; returns the offset past its terminator.
fn av_pairs<'a>(cx: &mut Cx<'a>, b: Buf<'a>, challenge: bool) -> R<usize> {
    static C: [&Field; 12] = [&CI_TYPE, &CI_LEN, &CI_NBC, &CI_NBD, &CI_DNSC, &CI_DNSD, &CI_DNST, &CI_FLAGS, &CI_TIME, &CI_RESTR, &CI_TNAME, &CI_CB];
    static V: [&Field; 12] = [&RI_TYPE, &RI_LEN, &RI_NBC, &RI_NBD, &RI_DNSC, &RI_DNSD, &RI_DNST, &RI_FLAGS, &RI_TIME, &RI_RESTR, &RI_TNAME, &RI_CB];
    let f = if challenge { &C } else { &V };
    let mut o = 0;
    while o + 4 <= b.len() {
        let (t, l) = (b.le16(o)? as usize, b.le16(o + 2)? as usize);
        text!(cx, b, o, 4 + l, "Attribute: {}", AV.get(t).map_or("Unknown", |x| x.1));
        cx.open(); cx.le(f[0], b, o, 2)?; cx.le(f[1], b, o + 2, 2)?;
        match t { 1..=5 | 9 => { cx.utf16(f[t + 1], b, o + 4, l)?; } 6 if l == 4 => { cx.le(f[7], b, o + 4, 4)?; } 7 if l == 8 => nttime(cx, f[8], b, o + 4)?, 8 | 10 => { cx.bytes(f[t + 1], b, o + 4, l)?; } _ => {} }
        cx.close();
        o += 4 + l;
        if t == 0 { break; }
    }
    Ok(o)
}
fn ntlmssp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&NTLM, b, b.len());
    if !b.d.starts_with(b"NTLMSSP\0") {
        // Message signature (MS-NLMP 2.2.2.9).
        if b.len() >= 16 && b.le32(0)? == 1 { cx.add(&N_VERF, b, 0, 16, Value::None); cx.open(); cx.le(&N_VERFV, b, 0, 4)?; cx.bytes(&N_VERFB, b, 4, 12)?; cx.close(); }
        return Ok(());
    }
    cx.str(&N_ID, b, 0, 8)?;
    let t = cx.le(&N_TYPE, b, 8, 4)?;
    if let Some(s) = N_TYPE.lookup(t) { info_add!(cx, ", {s}"); }
    match t {
        1 => {
            let f = flags(cx, b, 12)?;
            if b.len() < 32 { return Ok(()); }
            name(cx, &N_DOMAIN1, b, 16, false)?; name(cx, &N_WS1, b, 24, false)?;
            if f >> 25 & 1 == 1 && b.len() >= 40 { version(cx, b, 32)?; }
        }
        2 => {
            let f = b.le32(20)?;
            name(cx, &N_TARGET, b, 12, f & 1 == 1)?;
            flags(cx, b, 20)?; cx.bytes(&N_CHAL, b, 24, 8)?;
            if b.len() < 48 || (b.le16(12)? > 0 && b.le32(16)? < 48) { return Ok(()); }
            cx.bytes(&N_RSVD, b, 32, 8)?;
            cx.add(&N_TI, b, 40, 8, Value::None);
            let ti = secbuf(cx, [&N_TILEN, &N_TIMAX, &N_TIOFF], b, 40)?;
            cx.open(); av_pairs(cx, ti, true)?; cx.close();
            if f >> 25 & 1 == 1 && b.len() >= 56 { version(cx, b, 48)?; }
        }
        3 => {
            let f = if b.len() >= 64 && b.le32(16)? >= 64 { b.le32(60)? } else { 1 };
            let lm = data(cx, &N_LMRESP, b, 12)?;
            let nt_len = b.le16(20)?;
            if nt_len > 24 && lm.len() >= 24 { cx.bytes(&N_CCHAL, lm, 16, 8)?; }
            let nt = data(cx, &N_NTRESP, b, 20)?;
            if nt.len() > 32 {
                cx.open();
                cx.add(&N_V2, nt, 0, nt.len(), Value::Y(nt.d)); cx.open();
                cx.bytes(&N_PROOF, nt, 0, 16)?; cx.le(&N_RV, nt, 16, 1)?; cx.le(&N_HRV, nt, 17, 1)?; cx.bytes(&N_Z, nt, 18, 6)?;
                nttime(cx, &N_V2TIME, nt, 24)?; cx.bytes(&N_V2CHAL, nt, 32, 8)?; cx.bytes(&N_Z, nt, 40, 4)?;
                let e = 44 + av_pairs(cx, nt.at(44), false)?;
                if nt.len() >= e + 4 { cx.bytes(&N_Z, nt, e, 4)?; if nt.len() > e + 4 { cx.bytes(&N_V2PAD, nt, e + 4, nt.len() - e - 4)?; } }
                cx.close(); cx.close();
            }
            let uni = f & 1 == 1;
            let d = name(cx, &N_ADOM, b, 28, uni)?; let u = name(cx, &N_AUSER, b, 36, uni)?; name(cx, &N_AHOST, b, 44, uni)?;
            info_add!(cx, ", User: {}\\{}", if d == "NULL" { "" } else { d }, if u == "NULL" { "" } else { u });
            // The oldest clients end the header here.
            let start = [12, 20, 28, 36, 44].iter().filter(|o| b.le16(**o).unwrap_or(0) > 0).filter_map(|o| b.le32(o + 4).ok()).min().unwrap_or(u32::MAX) as usize;
            if start < 64 || b.len() < 64 { return Ok(()); }
            data(cx, &N_ASKEY, b, 52)?;
            flags(cx, b, 60)?;
            if start >= 72 && b.len() >= 72 { version(cx, b, 64)?; }
            if start >= 88 && b.len() >= 88 { cx.bytes(&N_MIC, b, 72, 16)?; }
        }
        _ => {}
    }
    Ok(())
}

fn gss<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&GSS, b, b.len());
    if b.u8(0)? != 0x60 { blob(cx, b); return Ok(()); }
    let (_, h, l) = ber(b, 0)?;
    let b = b.sub(h, l);
    let (t, h, l) = ber(b, 0)?;
    if t != 6 { return Err(Short); }
    let o = oid(b.bytes(h, l)?);
    cx.add_str(&GSS_OID, b, h, l, &o);
    let r = b.at(h + l);
    match o.as_str() {
        "1.3.6.1.5.5.2" => cx.call(spnego, r),
        "1.2.840.113554.1.2.2" | "1.2.840.48018.1.2.2" | "1.2.752.43.14.3" => { cx.layer(&SPN, r, r.len()); krb5(cx, r)?; }
        "1.3.6.1.4.1.311.2.2.10" => cx.call(ntlmssp, r),
        _ => {}
    }
    Ok(())
}
fn krb5<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.add(&K_BLOB, b, 0, b.len(), Value::Y(b.d)); cx.open();
    let mut b = b;
    if b.u8(0)? == 0x60 {
        let (_, h, l) = ber(b, 0)?; b = b.sub(h, l);
        let (_, h, l) = ber(b, 0)?; let s = oid(b.bytes(h, l)?); cx.add_str(&K_OID, b, h, l, &s); b = b.at(h + l);
    }
    // Token ids are quoted the way the wire bytes read in little-endian order.
    let t = cx.le(&K_TOK, b, 0, 2)?;
    match t {
        1 | 2 | 3 => { cx.close(); let r = b.at(2); cx.call_named("kerberos", r); cx.open(); }
        0x404 | 0x504 => {
            cx.le(&K_CFXF, b, 2, 1)?; cx.open(); cx.flags(b, 2, 1, &[(&K_ACC, 4), (&K_SEAL, 2), (&K_SBA, 1)])?; cx.close();
            if t == 0x504 { cx.bytes(&K_FILL, b, 3, 1)?; cx.be(&K_EC, b, 4, 2)?; cx.be(&K_RRC, b, 6, 2)?; } else { cx.bytes(&K_FILL, b, 3, 5)?; }
            cx.be(&K_SEQ, b, 8, 8)?;
            if b.len() > 16 { cx.bytes(&K_CKSUM, b, 16, b.len() - 16)?; }
        }
        _ => {}
    }
    cx.close();
    Ok(())
}
fn token<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() > 13 && b.d[0] == 0x60 {
        let (_, h, l) = ber(b, 0)?; let i = b.sub(h, l); let (_, h, l) = ber(i, 0)?; let o = oid(i.bytes(h, l)?);
        if o == "1.2.840.113554.1.2.2" || o == "1.2.840.48018.1.2.2" { return krb5(cx, b); }
    }
    blob(cx, b);
    Ok(())
}
fn spnego<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SPN, b, b.len());
    let (t, h, l) = ber(b, 0)?;
    let init = match t { 0xa0 => true, 0xa1 => false, _ => { return krb5(cx, b); } };
    cx.add(if init { &S_INIT } else { &S_TARG }, b, h, l, Value::None); cx.open();
    let b = b.sub(h, l);
    let (_, h, l) = ber(b, 0)?;
    let b = b.sub(h, l);
    let (mut o, mut tok) = (0, None);
    while o < b.len() {
        let (t, h, l) = ber(b, o)?;
        let e = b.sub(o + h, l);
        let (it, ih, il) = ber(e, 0)?;
        let v = e.sub(ih, il);
        match (init, t) {
            (true, 0xa0) => {
                let (mut i, mut n) = (0, 0);
                while i < v.len() { let (_, h, l) = ber(v, i)?; i += h + l; n += 1; }
                let k = cx.add(&S_MECHS, v, 0, v.len(), Value::U(n)); label!(cx, k, "mechTypes: {n} item{}", if n == 1 { "" } else { "s" }); cx.open();
                i = 0;
                while i < v.len() { let (_, h, l) = ber(v, i)?; let s = oid(v.bytes(i + h, l)?); cx.add_str(&S_MECH, v, i + h, l, &s); i += h + l; }
                cx.close();
            }
            (true, 0xa1) => { cx.bytes(&S_REQF, v, 1, v.len().saturating_sub(1))?; }
            (true, 0xa2) => { cx.add(&S_TOKEN, v, 0, v.len(), Value::Y(v.d)); tok = Some(v); }
            (true, 0xa3) if it == 0x30 => {
                cx.add(&S_HINTS, v, 0, v.len(), Value::None); cx.open();
                if v.u8(0) == Ok(0xa0) { let (_, h, l) = ber(v, 0)?; let x = v.sub(h, l); let (_, h, l) = ber(x, 0)?; cx.str(&S_HINT, x, h, l)?; }
                cx.close();
            }
            (_, 0xa3 | 0xa4) => { cx.add(&S_MIC, v, 0, v.len(), Value::Y(v.d)); }
            (false, 0xa0) => { cx.be(&S_RESULT, v, 0, il.clamp(1, 4))?; }
            (false, 0xa1) => { let s = oid(v.d); cx.add_str(&S_SUPP, v, 0, v.len(), &s); }
            (false, 0xa2) => { cx.add(&S_RESP, v, 0, v.len(), Value::Y(v.d)); tok = Some(v); }
            _ => {}
        }
        o += h + l;
    }
    cx.close();
    if let Some(v) = tok { token(cx, v)?; }
    Ok(())
}
