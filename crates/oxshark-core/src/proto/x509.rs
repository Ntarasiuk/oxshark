//! X.509 certificates: enough DER to show names, validity, keys and the common extensions.
use crate::dissect::*;
use crate::field::*;

fields! {
    PAD = uint("ber.bitstring.padding", "Padding");
    CERT = none("x509af.signedCertificate_element", "signedCertificate");
    VERSION = uint("x509af.version", "version").vals(&[(0, "v1"), (1, "v2"), (2, "v3")]);
    SERIAL = bytes("x509af.serialNumber", "serialNumber");
    SIG_ALG = none("x509af.signature_element", "signature");
    ALG_ID = none("x509af.algorithmIdentifier_element", "algorithmIdentifier");
    ALG = none("x509af.algorithm_element", "algorithm");
    ALG_OID = string("x509af.algorithm.id", "Algorithm Id");
    ISSUER = uint("x509af.issuer", "issuer").vals(&[(0, "rdnSequence")]);
    SUBJECT = uint("x509af.subject", "subject").vals(&[(0, "rdnSequence")]);
    SUBJ_RDN = uint("x509af.rdnSequence", "rdnSequence");
    VALIDITY = none("x509af.validity_element", "validity");
    NOT_BEFORE = uint("x509af.notBefore", "notBefore").vals(&TIME_KIND);
    NOT_AFTER = uint("x509af.notAfter", "notAfter").vals(&TIME_KIND);
    UTC = string("x509af.utcTime", "utcTime");
    GTIME = time("x509af.generalizedTime", "generalizedTime");
    SPKI = none("x509af.subjectPublicKeyInfo_element", "subjectPublicKeyInfo");
    PUBKEY = bytes("x509af.subjectPublicKey", "subjectPublicKey");
    RSA = none("x509af.subjectPublicKey.rsa", "RSA Public Key");
    EXTS = uint("x509af.extensions", "extensions");
    EXT = none("x509af.Extension_element", "Extension");
    EXT_ID = string("x509af.extension.id", "Extension Id");
    CRITICAL = boolean("x509af.critical", "critical").flag("True", "False");
    SIGNATURE = bytes("x509af.encrypted", "encrypted");
    MODULUS = bytes("pkixalgs.modulus", "modulus");
    EXPONENT = int("pkixalgs.publicExponent", "publicExponent");
    ECPARAMS = uint("pkixalgs.ECParameters", "ECParameters").vals(&[(0, "specifiedCurve"), (1, "namedCurve")]);
    CURVE = string("pkixalgs.namedCurve", "namedCurve");
    RDNS = uint("x509if.rdnSequence", "rdnSequence");
    RDN = uint("x509if.RDNSequence_item", "RDNSequence item");
    ATV = none("x509if.RelativeDistinguishedName_item_element", "RelativeDistinguishedName item");
    ATV_OID = string("x509if.oid", "Object Id");
    DIRSTR = uint("x509sat.DirectoryString", "DirectoryString").vals(&[(0, "teletexString"), (1, "printableString"), (2, "universalString"), (3, "bmpString"), (4, "uTF8String")]);
    TELETEX = string("x509sat.teletexString", "teletexString");
    PRINTABLE = string("x509sat.printableString", "printableString");
    UNIVERSAL = string("x509sat.universalString", "universalString");
    BMP = string("x509sat.bmpString", "bmpString");
    UTF8 = string("x509sat.uTF8String", "uTF8String");
    COUNTRY = string("x509sat.CountryName", "CountryName");
    IA5 = string("x509sat.IA5String", "IA5String");
    SKI = bytes("x509ce.SubjectKeyIdentifier", "SubjectKeyIdentifier");
    AKI = none("x509ce.AuthorityKeyIdentifier_element", "AuthorityKeyIdentifier");
    AKI_ID = bytes("x509ce.keyIdentifier", "keyIdentifier");
    AKI_ISSUER = uint("x509ce.authorityCertIssuer", "authorityCertIssuer");
    AKI_SERIAL = bytes("x509ce.authorityCertSerialNumber", "authorityCertSerialNumber");
    BASIC = none("x509ce.BasicConstraintsSyntax_element", "BasicConstraintsSyntax");
    CA = boolean("x509ce.cA", "cA").flag("True", "False");
    PATHLEN = uint("x509ce.pathLenConstraint", "pathLenConstraint");
    KU = bytes("x509ce.KeyUsage", "KeyUsage");
    KU_DS = boolean("x509ce.KeyUsage.digitalSignature", "digitalSignature").flag("True", "False");
    KU_CC = boolean("x509ce.KeyUsage.contentCommitment", "contentCommitment").flag("True", "False");
    KU_KE = boolean("x509ce.KeyUsage.keyEncipherment", "keyEncipherment").flag("True", "False");
    KU_DE = boolean("x509ce.KeyUsage.dataEncipherment", "dataEncipherment").flag("True", "False");
    KU_KA = boolean("x509ce.KeyUsage.keyAgreement", "keyAgreement").flag("True", "False");
    KU_CS = boolean("x509ce.KeyUsage.keyCertSign", "keyCertSign").flag("True", "False");
    KU_CRL = boolean("x509ce.KeyUsage.cRLSign", "cRLSign").flag("True", "False");
    KU_EO = boolean("x509ce.KeyUsage.encipherOnly", "encipherOnly").flag("True", "False");
    KU_DO = boolean("x509ce.KeyUsage.decipherOnly", "decipherOnly").flag("True", "False");
    EKU = uint("x509ce.KeyPurposeIDs", "KeyPurposeIDs");
    EKU_ID = string("x509ce.KeyPurposeId", "KeyPurposeId");
    GNS = uint("x509ce.GeneralNames", "GeneralNames");
    GN = uint("x509ce.GeneralName", "GeneralName").vals(&[(0, "otherName"), (1, "rfc822Name"), (2, "dNSName"), (3, "x400Address"), (4, "directoryName"), (5, "ediPartyName"), (6, "uniformResourceIdentifier"), (7, "iPAddress"), (8, "registeredID")]);
    GN_OTHER = none("x509ce.otherName_element", "otherName");
    GN_OTHER_ID = string("x509ce.type_id", "type-id");
    GN_MAIL = string("x509ce.rfc822Name", "rfc822Name");
    GN_DNS = string("x509ce.dNSName", "dNSName");
    GN_DIR = uint("x509ce.directoryName", "directoryName").vals(&[(0, "rdnSequence")]);
    GN_URI = string("x509ce.uniformResourceIdentifier", "uniformResourceIdentifier");
    GN_IP4 = ipv4("x509ce.IPAddress.ipv4", "iPAddress");
    GN_IP6 = ipv6("x509ce.IPAddress.ipv6", "iPAddress");
    GN_OID = string("x509ce.registeredID", "registeredID");
    CRLDP = uint("x509ce.CRLDistPointsSyntax", "CRLDistPointsSyntax");
    DP = none("x509ce.DistributionPoint_element", "DistributionPoint");
    DP_NAME = uint("x509ce.distributionPoint", "distributionPoint").vals(&[(0, "fullName"), (1, "nameRelativeToCRLIssuer")]);
    DP_FULL = uint("x509ce.fullName", "fullName");
    POLS = uint("x509ce.CertificatePoliciesSyntax", "CertificatePoliciesSyntax");
    POL = none("x509ce.PolicyInformation_element", "PolicyInformation");
    POL_ID = string("x509ce.policyIdentifier", "policyIdentifier");
    POL_QS = uint("x509ce.policyQualifiers", "policyQualifiers");
    POL_Q = none("x509ce.PolicyQualifierInfo_element", "PolicyQualifierInfo");
    POL_QID = string("x509ce.id", "Id");
    AIA = uint("pkix1implicit.AuthorityInfoAccessSyntax", "AuthorityInfoAccessSyntax");
    AD = none("pkix1implicit.AccessDescription_element", "AccessDescription");
    AD_M = string("pkix1implicit.accessMethod", "accessMethod");
    AD_L = uint("pkix1implicit.accessLocation", "accessLocation");
}
const TIME_KIND: [(u64, &str); 2] = [(0, "utcTime"), (1, "generalizedTime")];
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[] };

/// One DER element: tag byte, contents, and the whole encoding.
#[derive(Clone, Copy)]
pub struct Tlv<'a> { pub tag: u8, pub v: Buf<'a>, pub all: Buf<'a> }
/// Walks consecutive DER elements.
#[derive(Clone, Copy)]
pub struct Der<'a> { b: Buf<'a>, o: usize }
impl<'a> Der<'a> {
    pub fn new(b: Buf<'a>) -> Self { Der { b, o: 0 } }
    pub fn more(&self) -> bool { self.o < self.b.len() }
    pub fn peek(&self) -> u8 { self.b.d.get(self.o).copied().unwrap_or(0) }
    pub fn next(&mut self) -> R<Tlv<'a>> {
        let (tag, l0) = (self.b.u8(self.o)?, self.b.u8(self.o + 1)? as usize);
        let (h, len) = if l0 < 0x80 { (2, l0) } else {
            let n = l0 & 0x7f;
            if n == 0 || n > 4 { return Err(Short); }
            (2 + n, self.b.be(self.o + 2, n)? as usize)
        };
        self.b.bytes(self.o + h, len)?;
        let r = Tlv { tag, v: self.b.sub(self.o + h, len), all: self.b.sub(self.o, h + len) };
        self.o += h + len;
        Ok(r)
    }
    /// The next element, if it has this tag.
    pub fn opt(&mut self, tag: u8) -> R<Option<Tlv<'a>>> { if self.more() && self.peek() == tag { self.next().map(Some) } else { Ok(None) } }
    pub fn count(&self) -> usize { let (mut d, mut n) = (*self, 0); while d.more() && d.next().is_ok() { n += 1; } n }
}
impl<'a> Tlv<'a> { pub fn der(&self) -> Der<'a> { Der::new(self.v) } }

/// Dotted form of an encoded object identifier.
pub fn oid(d: &[u8]) -> String {
    let (mut s, mut v, mut first) = (String::new(), 0u64, true);
    for b in d {
        v = v.wrapping_shl(7) | (*b & 0x7f) as u64;
        if b & 0x80 != 0 { continue; }
        use std::fmt::Write;
        let _ = if first { let a = (v / 40).min(2); write!(s, "{a}.{}", v - a * 40) } else { write!(s, ".{v}") };
        first = false; v = 0;
    }
    s
}
pub fn oid_name(o: &str) -> Option<&'static str> {
    Some(match o {
        "2.5.4.2" => "id-at-knowledgeInformation", "2.5.4.3" => "id-at-commonName", "2.5.4.4" => "id-at-surname", "2.5.4.5" => "id-at-serialNumber", "2.5.4.6" => "id-at-countryName",
        "2.5.4.7" => "id-at-localityName", "2.5.4.8" => "id-at-stateOrProvinceName", "2.5.4.9" => "id-at-streetAddress", "2.5.4.10" => "id-at-organizationName",
        "2.5.4.11" => "id-at-organizationalUnitName", "2.5.4.12" => "id-at-title", "2.5.4.13" => "id-at-description", "2.5.4.15" => "id-at-businessCategory", "2.5.4.17" => "id-at-postalCode",
        "2.5.4.18" => "id-at-postOfficeBox", "2.5.4.41" => "id-at-name", "2.5.4.42" => "id-at-givenName", "2.5.4.43" => "id-at-initials", "2.5.4.44" => "id-at-generationQualifier",
        "2.5.4.46" => "id-at-dnQualifier", "2.5.4.65" => "id-at-pseudonym", "2.5.4.97" => "id-at-organizationIdentifier",
        "0.9.2342.19200300.100.1.1" => "id-at-userId", "0.9.2342.19200300.100.1.25" => "dc", "1.2.840.113549.1.9.1" => "pkcs-9-at-emailAddress",
        "1.3.6.1.4.1.311.60.2.1.1" => "jurisdictionOfIncorporationLocalityName", "1.3.6.1.4.1.311.60.2.1.2" => "jurisdictionOfIncorporationStateOrProvinceName", "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionOfIncorporationCountryName",
        "1.2.840.113549.1.1.1" => "rsaEncryption", "1.2.840.113549.1.1.4" => "md5WithRSAEncryption", "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption", "1.2.840.113549.1.1.10" => "id-RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption", "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption", "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "id-ecPublicKey", "1.2.840.10045.4.1" => "ecdsa-with-SHA1", "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256", "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384", "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10045.3.1.7" => "secp256r1", "1.3.132.0.34" => "secp384r1", "1.3.132.0.35" => "secp521r1", "1.2.840.10040.4.1" => "id-dsa", "1.2.840.10040.4.3" => "id-dsa-with-sha1",
        "1.3.101.110" => "id-X25519", "1.3.101.111" => "id-X448", "1.3.101.112" => "id-Ed25519", "1.3.101.113" => "id-Ed448",
        "2.5.29.9" => "id-ce-subjectDirectoryAttributes", "2.5.29.14" => "id-ce-subjectKeyIdentifier", "2.5.29.15" => "id-ce-keyUsage", "2.5.29.16" => "id-ce-privateKeyUsagePeriod", "2.5.29.17" => "id-ce-subjectAltName",
        "2.5.29.18" => "id-ce-issuerAltName", "2.5.29.19" => "id-ce-basicConstraints", "2.5.29.30" => "id-ce-nameConstraints", "2.5.29.31" => "id-ce-cRLDistributionPoints", "2.5.29.32" => "id-ce-certificatePolicies",
        "2.5.29.32.0" => "anyPolicy", "2.5.29.33" => "id-ce-policyMappings", "2.5.29.35" => "id-ce-authorityKeyIdentifier", "2.5.29.36" => "id-ce-policyConstraints", "2.5.29.37" => "id-ce-extKeyUsage",
        "2.5.29.46" => "id-ce-freshestCRL", "2.5.29.54" => "id-ce-inhibitAnyPolicy", "2.16.840.1.113730.1.1" => "ns_cert_exts.cert_type", "2.16.840.1.113730.1.13" => "ns_cert_exts.comment",
        "1.3.6.1.5.5.7.1.1" => "id-pe-authorityInfoAccess", "1.3.6.1.5.5.7.1.3" => "id-pe-qcStatements", "1.3.6.1.5.5.7.1.11" => "id-pe-subjectInfoAccess", "1.3.6.1.5.5.7.1.24" => "id-pe-tlsfeature",
        "1.3.6.1.5.5.7.2.1" => "id-qt-cps", "1.3.6.1.5.5.7.2.2" => "id-qt-unotice", "1.3.6.1.5.5.7.48.1" => "id-ad-ocsp", "1.3.6.1.5.5.7.48.2" => "id-ad-caIssuers",
        "1.3.6.1.5.5.7.3.1" => "id-kp-serverAuth", "1.3.6.1.5.5.7.3.2" => "id-kp-clientAuth", "1.3.6.1.5.5.7.3.3" => "id-kp-codeSigning", "1.3.6.1.5.5.7.3.4" => "id-kp-emailProtection",
        "1.3.6.1.5.5.7.3.8" => "id-kp-timeStamping", "1.3.6.1.5.5.7.3.9" => "id-kp-OCSPSigning", "1.3.6.1.4.1.11129.2.4.2" => "SignedCertificateTimestampList",
        _ => return None,
    })
}
/// Adds an OID node ("1.2.3 (name)") and returns its dotted form.
fn oid_node<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> String {
    let s = oid(t.v.d);
    let n = cx.add_str(f, t.v, 0, t.v.len(), &s);
    if let Some(m) = oid_name(&s) { append!(cx, n, " ({m})"); }
    s
}
fn named(s: &str) -> &str { oid_name(s).unwrap_or(s) }
fn plural(n: usize) -> &'static str { if n == 1 { "" } else { "s" } }
fn items(cx: &mut Cx, n: N, k: usize) { if cx.full() && n != NOP { let l = cx.nodes[n].field.label; label!(cx, n, "{l}: {k} item{}", plural(k)); } }
fn seq_of<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> N { let k = t.der().count(); let n = cx.add(f, t.v, 0, t.v.len(), Value::U(k as u64)); items(cx, n, k); n }

/// Text of any DirectoryString/IA5String form.
fn text_of<'a>(cx: &Cx<'a>, t: Tlv<'a>) -> &'a str {
    match t.tag {
        30 => { let s: String = char::decode_utf16(t.v.d.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))).map(|c| c.unwrap_or('\u{fffd}')).collect(); cx.arena.alloc_str(&s) }
        28 => { let s: String = t.v.d.chunks_exact(4).map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).unwrap_or('\u{fffd}')).collect(); cx.arena.alloc_str(&s) }
        20 => { let s: String = t.v.d.iter().map(|c| *c as char).collect(); cx.arena.alloc_str(&s) }
        _ => cx.utf8(t.v.d),
    }
}
/// `CN=..,O=..` summary of a Name's contents, most specific first.
fn summary(cx: &Cx, seq: Der) -> R<String> {
    let mut v = vec![];
    let mut d = seq;
    while d.more() { v.push(rdn_summary(cx, d.next()?)?); }
    v.reverse();
    Ok(v.join(","))
}
fn rdn_summary(cx: &Cx, set: Tlv) -> R<String> {
    let (mut d, mut v) = (set.der(), vec![]);
    while d.more() { let mut a = d.next()?.der(); let id = oid(a.next()?.v.d); let t = a.next()?; v.push(format!("{}={}", named(&id), String::from_utf8_lossy(t.v.d))); }
    let _ = cx;
    Ok(v.join(","))
}
/// A distinguished name (`t` is the RDNSequence), under a `f` node counting its RDNs.
pub fn name<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> R {
    let k = t.der().count();
    let n = seq_of(cx, f, t);
    if cx.full() && k > 0 { let s = summary(cx, t.der())?; append!(cx, n, " ({s})"); }
    cx.open();
    let mut d = t.der();
    while d.more() {
        let set = d.next()?;
        let n = seq_of(cx, &RDN, set);
        if cx.full() { let s = rdn_summary(cx, set)?; append!(cx, n, " ({s})"); }
        cx.open();
        let mut e = set.der();
        while e.more() {
            let atv = e.next()?;
            let n = cx.add(&ATV, atv.v, 0, atv.v.len(), Value::None);
            let mut a = atv.der();
            let (o, v) = (a.next()?, a.next()?);
            cx.open();
            let id = oid_node(cx, &ATV_OID, o);
            let s = text_of(cx, v);
            append!(cx, n, " ({}={s})", named(&id));
            let whole = (0, v.v.len());
            match id.as_str() {
                "2.5.4.6" | "1.3.6.1.4.1.311.60.2.1.3" => { cx.add(&COUNTRY, v.v, whole.0, whole.1, Value::S(s)); }
                "2.5.4.5" => { cx.add(&PRINTABLE, v.v, whole.0, whole.1, Value::S(s)); }
                _ => {
                    let (c, f): (u64, &'static Field) = match v.tag { 20 => (0, &TELETEX), 19 => (1, &PRINTABLE), 28 => (2, &UNIVERSAL), 30 => (3, &BMP), 12 => (4, &UTF8), _ => (9, &IA5) };
                    if c < 9 { cx.add(&DIRSTR, v.all, 0, v.all.len(), Value::U(c)); cx.open(); }
                    cx.add(f, v.v, whole.0, whole.1, Value::S(s));
                    if c < 9 { cx.close(); }
                }
            }
            cx.close();
        }
        cx.close();
    }
    cx.close();
    Ok(())
}
/// A Name found outside a certificate, such as in a CertificateRequest.
pub fn dname<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { name(cx, &RDNS, Der::new(b).next()?) }

fn algorithm<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> R<String> {
    let n = cx.add(f, t.v, 0, t.v.len(), Value::None);
    let mut d = t.der();
    let o = d.next()?;
    cx.open();
    let id = oid_node(cx, &ALG_OID, o);
    append!(cx, n, " ({})", named(&id));
    if id == "1.2.840.10045.2.1" { if let Some(c) = d.opt(6)? { cx.add(&ECPARAMS, c.all, 0, c.all.len(), Value::U(1)); cx.open(); oid_node(cx, &CURVE, c); cx.close(); } }
    cx.close();
    Ok(id)
}
fn when<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> R {
    let g = t.tag == 24;
    cx.add(f, t.all, 0, t.all.len(), Value::U(g as u64));
    let s = t.v.d;
    let dig = |o: usize, n: usize| s.get(o..o + n).ok_or(Short)?.iter().try_fold(0u32, |a, c| if c.is_ascii_digit() { Ok(a * 10 + (c - b'0') as u32) } else { Err(Short) });
    let (y, o) = if g { (dig(0, 4)?, 4) } else { let y = dig(0, 2)?; (if y < 50 { 2000 + y } else { 1900 + y }, 2) };
    let (m, d, h, mi) = (dig(o, 2)?, dig(o + 2, 2)?, dig(o + 4, 2)?, dig(o + 6, 2)?);
    let sec = dig(o + 8, 2).unwrap_or(0);
    cx.open();
    if g { if (1..=12).contains(&m) && y < 2262 { cx.add(&GTIME, t.v, 0, s.len(), Value::T(from_civil(y as i64, m, d, h, mi, sec))); } }
    else { cx.add_str(&UTC, t.v, 0, s.len(), &format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{sec:02} (UTC)")); }
    cx.close();
    Ok(())
}
/// A BIT STRING's payload, after adding its unused-bit count.
fn bit_string<'a>(cx: &mut Cx<'a>, t: Tlv<'a>) -> R<Buf<'a>> { cx.be(&PAD, t.v, 0, 1)?; Ok(t.v.at(1)) }

/// Dissects a DER certificate as children of the current node.
pub fn certificate<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut c = Der::new(b).next()?.der();
    let tbs = c.next()?;
    cx.add(&CERT, tbs.v, 0, tbs.v.len(), Value::None);
    cx.open();
    let mut d = tbs.der();
    if let Some(v) = d.opt(0xa0)? { let v = v.der().next()?; cx.be(&VERSION, v.v, 0, v.v.len().clamp(1, 8))?; }
    let sn = d.next()?;
    let n = cx.add(&SERIAL, sn.v, 0, sn.v.len(), Value::Y(sn.v.d));
    label!(cx, n, "serialNumber: 0x{}", hexstr(sn.v.d));
    algorithm(cx, &SIG_ALG, d.next()?)?;
    let is = d.next()?;
    cx.add(&ISSUER, is.all, 0, is.all.len(), Value::U(0)); cx.open(); name(cx, &RDNS, is)?; cx.close();
    let v = d.next()?;
    cx.add(&VALIDITY, v.v, 0, v.v.len(), Value::None); cx.open();
    let mut vd = v.der();
    when(cx, &NOT_BEFORE, vd.next()?)?; when(cx, &NOT_AFTER, vd.next()?)?;
    cx.close();
    let su = d.next()?;
    cx.add(&SUBJECT, su.all, 0, su.all.len(), Value::U(0)); cx.open(); name(cx, &SUBJ_RDN, su)?; cx.close();
    let k = d.next()?;
    cx.add(&SPKI, k.v, 0, k.v.len(), Value::None); cx.open();
    let mut kd = k.der();
    let alg = algorithm(cx, &ALG, kd.next()?)?;
    let key = bit_string(cx, kd.next()?)?;
    cx.add(&PUBKEY, key, 0, key.len(), Value::Y(key.d));
    if alg == "1.2.840.113549.1.1.1" {
        cx.open(); cx.add(&RSA, key, 0, key.len(), Value::None); cx.open();
        let mut r = Der::new(key).next()?.der();
        let (m, e) = (r.next()?, r.next()?);
        cx.add(&MODULUS, m.v, 0, m.v.len(), Value::Y(m.v.d));
        if (1..=8).contains(&e.v.len()) { cx.be(&EXPONENT, e.v, 0, e.v.len())?; }
        cx.close(); cx.close();
    }
    cx.close();
    while d.more() {
        let t = d.next()?;
        if t.tag != 0xa3 { continue; }
        let l = t.der().next()?;
        seq_of(cx, &EXTS, l);
        cx.open();
        let mut e = l.der();
        while e.more() { extension(cx, e.next()?)?; }
        cx.close();
    }
    cx.close();
    algorithm(cx, &ALG_ID, c.next()?)?;
    let s = bit_string(cx, c.next()?)?;
    cx.add(&SIGNATURE, s, 0, s.len(), Value::Y(s.d));
    Ok(())
}

fn extension<'a>(cx: &mut Cx<'a>, t: Tlv<'a>) -> R {
    let n = cx.add(&EXT, t.v, 0, t.v.len(), Value::None);
    let mut d = t.der();
    cx.open();
    let id = oid_node(cx, &EXT_ID, d.next()?);
    append!(cx, n, " ({})", named(&id));
    if let Some(c) = d.opt(1)? { cx.be(&CRITICAL, c.v, 0, 1)?; }
    let v = d.next()?;
    // Contents are untrusted: a broken extension must not hide the rest of the certificate.
    let depth = cx.depth;
    if ext_value(cx, &id, v.v).is_err() { cx.depth = depth; cx.expert(Sev::Warn, "Malformed", "Malformed certificate extension"); }
    cx.close();
    Ok(())
}
fn ext_value<'a>(cx: &mut Cx<'a>, id: &str, b: Buf<'a>) -> R {
    let t = Der::new(b).next()?;
    match id {
        "2.5.29.14" => { cx.add(&SKI, t.v, 0, t.v.len(), Value::Y(t.v.d)); }
        "2.5.29.35" => {
            cx.add(&AKI, t.v, 0, t.v.len(), Value::None); cx.open();
            let mut d = t.der();
            while d.more() {
                let x = d.next()?;
                match x.tag { 0x80 => { cx.add(&AKI_ID, x.v, 0, x.v.len(), Value::Y(x.v.d)); } 0xa1 => general_names(cx, &AKI_ISSUER, x)?, 0x82 => { cx.add(&AKI_SERIAL, x.v, 0, x.v.len(), Value::Y(x.v.d)); } _ => {} }
            }
            cx.close();
        }
        "2.5.29.19" => {
            cx.add(&BASIC, t.v, 0, t.v.len(), Value::None); cx.open();
            let mut d = t.der();
            if let Some(c) = d.opt(1)? { cx.be(&CA, c.v, 0, 1)?; }
            if let Some(p) = d.opt(2)? { cx.be(&PATHLEN, p.v, 0, p.v.len().clamp(1, 8))?; }
            cx.close();
        }
        "2.5.29.15" => {
            let k = bit_string(cx, t)?;
            cx.add(&KU, k, 0, k.len(), Value::Y(k.d)); cx.open();
            cx.flags(k, 0, 1, &[(&KU_DS, 0x80), (&KU_CC, 0x40), (&KU_KE, 0x20), (&KU_DE, 0x10), (&KU_KA, 8), (&KU_CS, 4), (&KU_CRL, 2), (&KU_EO, 1)])?;
            let hi = k.u8(1).unwrap_or(0) as u64;
            cx.bits_of(&KU_DO, k, 1, 1, 0x80, hi);
            cx.close();
        }
        "2.5.29.37" => { seq_of(cx, &EKU, t); cx.open(); let mut d = t.der(); while d.more() { let o = d.next()?; oid_node(cx, &EKU_ID, o); } cx.close(); }
        "2.5.29.17" | "2.5.29.18" => general_names(cx, &GNS, t)?,
        "2.5.29.31" | "2.5.29.46" => {
            seq_of(cx, &CRLDP, t); cx.open();
            let mut d = t.der();
            while d.more() {
                let p = d.next()?;
                cx.add(&DP, p.v, 0, p.v.len(), Value::None); cx.open();
                if let Some(x) = p.der().opt(0xa0)? {
                    let y = x.der().next()?;
                    cx.add(&DP_NAME, x.v, 0, x.v.len(), Value::U((y.tag & 0x1f) as u64));
                    if y.tag == 0xa0 { cx.open(); general_names(cx, &DP_FULL, y)?; cx.close(); }
                }
                cx.close();
            }
            cx.close();
        }
        "2.5.29.32" => {
            seq_of(cx, &POLS, t); cx.open();
            let mut d = t.der();
            while d.more() {
                let p = d.next()?;
                cx.add(&POL, p.v, 0, p.v.len(), Value::None); cx.open();
                let mut q = p.der();
                let o = q.next()?; oid_node(cx, &POL_ID, o);
                if q.more() {
                    let l = q.next()?;
                    seq_of(cx, &POL_QS, l); cx.open();
                    let mut l = l.der();
                    while l.more() { let i = l.next()?; cx.add(&POL_Q, i.v, 0, i.v.len(), Value::None); cx.open(); let o = i.der().next()?; oid_node(cx, &POL_QID, o); cx.close(); }
                    cx.close();
                }
                cx.close();
            }
            cx.close();
        }
        "1.3.6.1.5.5.7.1.1" => {
            seq_of(cx, &AIA, t); cx.open();
            let mut d = t.der();
            while d.more() {
                let a = d.next()?;
                cx.add(&AD, a.v, 0, a.v.len(), Value::None); cx.open();
                let mut a = a.der();
                let (m, l) = (a.next()?, a.next()?);
                oid_node(cx, &AD_M, m);
                cx.add(&AD_L, l.all, 0, l.all.len(), Value::U((l.tag & 0x1f) as u64));
                cx.open(); general_name(cx, l)?; cx.close();
                cx.close();
            }
            cx.close();
        }
        "1.3.6.1.4.1.11129.2.4.2" => super::tls_hs::sct_list(cx, super::tls::HF, t.v)?,
        _ => {}
    }
    Ok(())
}
fn general_names<'a>(cx: &mut Cx<'a>, f: &'static Field, t: Tlv<'a>) -> R {
    seq_of(cx, f, t); cx.open();
    let mut d = t.der();
    while d.more() {
        let g = d.next()?;
        cx.add(&GN, g.all, 0, g.all.len(), Value::U((g.tag & 0x1f) as u64));
        cx.open(); general_name(cx, g)?; cx.close();
    }
    cx.close();
    Ok(())
}
fn general_name<'a>(cx: &mut Cx<'a>, g: Tlv<'a>) -> R {
    let n = g.v.len();
    match g.tag & 0x1f {
        0 => { cx.add(&GN_OTHER, g.v, 0, n, Value::None); cx.open(); let o = g.der().next()?; oid_node(cx, &GN_OTHER_ID, o); cx.close(); }
        1 => { cx.str(&GN_MAIL, g.v, 0, n)?; }
        2 => { cx.str(&GN_DNS, g.v, 0, n)?; }
        4 => { cx.add(&GN_DIR, g.v, 0, n, Value::U(0)); cx.open(); let s = g.der().next()?; name(cx, &RDNS, s)?; cx.close(); }
        6 => { cx.str(&GN_URI, g.v, 0, n)?; }
        7 if n == 4 => { cx.ip4(&GN_IP4, g.v, 0)?; }
        7 if n == 16 => { cx.ip6(&GN_IP6, g.v, 0)?; }
        8 => { oid_node(cx, &GN_OID, g); }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oids_and_der() {
        assert_eq!(oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]), "1.2.840.113549.1.1.11");
        assert_eq!(oid(&[0x55, 4, 3]), "2.5.4.3");
        assert_eq!(oid(&[0x88, 0x37, 1]), "2.999.1");
        let mut d = Der::new(Buf::new(&[0x30, 3, 2, 1, 5, 0x04, 0x81, 1, 9]));
        assert_eq!(d.count(), 2);
        assert_eq!(d.next().unwrap().der().next().unwrap().v.d, [5]);
        assert_eq!(d.next().unwrap().v.d, [9]);
        assert!(d.next().is_err());
        assert!(Der::new(Buf::new(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff])).next().is_err());
    }
}
