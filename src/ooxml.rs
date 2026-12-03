//! Signatures inside OOXML documents (.docx / .xlsx / .pptx), as Microsoft Office creates them:
//! Open Packaging Conventions digital signatures (ECMA-376 part 2) with the Office details of
//! [MS-OFFCRYPTO] 2.5.2 and XAdES properties.
//!
//! Every signature is a part `_xmlsignatures/sigN.xml`, related to `_xmlsignatures/origin.sigs`,
//! which is related to the package. The parts are referenced in a `Manifest` in the signature;
//! relationship parts by the Relationship Transform, i.e. only the listed relationships, so that
//! further signatures can be added. Like Office and LibreOffice, the document properties
//! (`docProps/app.xml`, `core.xml`) and the content types are not signed.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::asic::{ZipWriter, xml_escape};
use crate::cms::{KeyAlg, SignerCert, read_tlv};
use crate::pdf::Timestamper;
use crate::xades::{NS_DS, NS_XADES, SIGNED_PROPERTIES};
use crate::xml::{self, C14N, C14n};

pub const CONTENT_TYPES: &str = "[Content_Types].xml";
const ROOT_RELS: &str = "_rels/.rels";
const ORIGIN: &str = "_xmlsignatures/origin.sigs";
const ORIGIN_RELS: &str = "_xmlsignatures/_rels/origin.sigs.rels";
const NS_TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const NS_RELS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
pub const NS_MDSSI: &str = "http://schemas.openxmlformats.org/package/2006/digital-signature";
const NS_OFFICE: &str = "http://schemas.microsoft.com/office/2006/digsig";
pub const REL_TRANSFORM: &str = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";
const REL_ORIGIN: &str = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";
const REL_SIGNATURE: &str = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature";
const CT_RELS: &str = "application/vnd.openxmlformats-package.relationships+xml";
const CT_ORIGIN: &str = "application/vnd.openxmlformats-package.digital-signature-origin";
const CT_SIGNATURE: &str = "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// Relationships that are never signed: document properties and the signatures themselves.
const UNSIGNED_RELS: [&str; 3] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties",
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
    REL_ORIGIN,
];

pub fn is_ooxml(path: &Path) -> bool {
    const EXT: [&str; 14] = ["docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm", "ppsx", "ppsm"];
    path.extension().map(|e| e.to_ascii_lowercase()).is_some_and(|e| EXT.iter().any(|x| e == *x))
}

/// Whether the document already has a signature (for the *Verify* button).
pub fn is_signed(path: &Path) -> bool {
    is_ooxml(path) && std::fs::read(path).is_ok_and(|b| crate::asic::read_zip(&b).is_ok_and(|e| e.iter().any(|(n, _)| is_signature(n))))
}

pub fn is_signature(name: &str) -> bool {
    name.strip_prefix("_xmlsignatures/").is_some_and(|n| n.ends_with(".xml") && !n.contains('/'))
}

/// Parts that a signature has to cover.
pub fn is_signed_part(name: &str) -> bool {
    !(name.ends_with('/') || name == CONTENT_TYPES || name == "docProps/app.xml" || name == "docProps/core.xml" || name.starts_with("_xmlsignatures/") || name.starts_with("[trash]/"))
}

pub fn is_rels(name: &str) -> bool {
    name.ends_with(".rels")
}

/// Reads the package; names that differ only in case are refused (part names ignore the case).
pub fn read_package(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    // Encrypted documents are OLE compound files.
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        bail!("{}", crate::i18n::t().ooxml_encrypted);
    }
    let entries = crate::asic::read_zip(bytes)?;
    let mut names = HashSet::new();
    if let Some((n, _)) = entries.iter().find(|(n, _)| !n.is_ascii() || !names.insert(n.to_ascii_lowercase())) {
        bail!("OOXML: invalid or duplicate part name {n}");
    }
    Ok(entries)
}

/// Content types of the parts (`[Content_Types].xml`).
pub struct ContentTypes {
    defaults: BTreeMap<String, String>,
    overrides: BTreeMap<String, String>,
}

impl ContentTypes {
    pub fn parse(data: &[u8]) -> Result<ContentTypes> {
        let doc = xml::parse(data)?;
        let root = doc.root().filter(|&r| doc.is(r, NS_TYPES, "Types")).ok_or_else(|| anyhow!("OOXML: {CONTENT_TYPES}"))?;
        let mut types = ContentTypes { defaults: BTreeMap::new(), overrides: BTreeMap::new() };
        for e in doc.elements(root) {
            let ct = doc.attr(e, "ContentType").unwrap_or_default().to_string();
            if doc.is(e, NS_TYPES, "Default") {
                types.defaults.insert(doc.attr(e, "Extension").unwrap_or_default().to_ascii_lowercase(), ct);
            } else if doc.is(e, NS_TYPES, "Override") {
                types.overrides.insert(doc.attr(e, "PartName").unwrap_or_default().trim_start_matches('/').to_ascii_lowercase(), ct);
            }
        }
        Ok(types)
    }

    pub fn of(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        let ext = name.rsplit('/').next()?.rsplit_once('.').map(|(_, e)| e);
        self.overrides.get(&name).or_else(|| self.defaults.get(ext?)).map(String::as_str)
    }
}

pub struct Relationship {
    pub id: String,
    pub kind: String,
    target: String,
    mode: String,
}

impl Relationship {
    /// Relationships that a signature has to cover.
    pub fn is_signed(&self) -> bool {
        !UNSIGNED_RELS.contains(&self.kind.as_str())
    }
}

pub fn relationships(data: &[u8]) -> Result<Vec<Relationship>> {
    let doc = xml::parse(data)?;
    let root = doc.root().filter(|&r| doc.is(r, NS_RELS, "Relationships")).ok_or_else(|| anyhow!("OOXML: relationships"))?;
    let mut ids = HashSet::new();
    doc.elements(root)
        .filter(|&e| doc.is(e, NS_RELS, "Relationship"))
        .map(|e| {
            let get = |a| doc.attr(e, a).unwrap_or_default().to_string();
            let mode = doc.attr(e, "TargetMode").unwrap_or("Internal").to_string();
            let r = Relationship { id: get("Id"), kind: get("Type"), target: get("Target"), mode };
            if r.id.is_empty() || !ids.insert(r.id.clone()) {
                bail!("OOXML: duplicate relationship {}", r.id);
            }
            Ok(r)
        })
        .collect()
}

/// Relationship Transform (ECMA-376 part 2, 13.2.4.24) followed by C14N: the relationships chosen
/// by `keep`, sorted by Id, with an explicit TargetMode.
pub fn transform_relationships(data: &[u8], keep: &dyn Fn(&Relationship) -> bool) -> Result<Vec<u8>> {
    let mut rels = relationships(data)?;
    rels.retain(|r| keep(r));
    rels.sort_by(|a, b| a.id.cmp(&b.id));
    let body: String = rels
        .iter()
        .map(|r| format!(r#"<Relationship Id="{}" Target="{}" TargetMode="{}" Type="{}"/>"#, xml_escape(&r.id), xml_escape(&r.target), xml_escape(&r.mode), xml_escape(&r.kind)))
        .collect();
    let doc = xml::parse(format!(r#"<Relationships xmlns="{NS_RELS}">{body}</Relationships>"#).as_bytes())?;
    Ok(xml::canonicalize(&doc, 0, &C14n::default(), None))
}

/// The same relationships without white space between the elements. The Relationship Transform
/// drops it, but xmlsec (LibreOffice) does not, so without it both get the same digest.
fn compact_relationships(data: &[u8]) -> Result<Vec<u8>> {
    let body: String = relationships(data)?
        .iter()
        .map(|r| {
            let mode = if r.mode == "Internal" { String::new() } else { format!(r#" TargetMode="{}""#, xml_escape(&r.mode)) };
            format!(r#"<Relationship Id="{}" Type="{}" Target="{}"{mode}/>"#, xml_escape(&r.id), xml_escape(&r.kind), xml_escape(&r.target))
        })
        .collect();
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<Relationships xmlns=\"{NS_RELS}\">{body}</Relationships>").into_bytes())
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// `<Reference>` elements of the manifest.
fn manifest(entries: &[(String, Vec<u8>)], types: &ContentTypes) -> Result<String> {
    let mut out = String::new();
    let mut parts: Vec<&(String, Vec<u8>)> = entries.iter().filter(|(n, _)| is_signed_part(n)).collect();
    parts.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, data) in parts {
        let ct = types.of(name).ok_or_else(|| anyhow!("OOXML: no content type for {name}"))?;
        let (transforms, digest) = if is_rels(name) {
            let signed: Vec<Relationship> = relationships(data)?.into_iter().filter(Relationship::is_signed).collect();
            let refs: String = signed.iter().map(|r| format!(r#"<mdssi:RelationshipReference xmlns:mdssi="{NS_MDSSI}" SourceId="{}"/>"#, xml_escape(&r.id))).collect();
            if refs.is_empty() {
                continue; // an empty transform would mean nothing
            }
            let t = format!(r#"<Transforms><Transform Algorithm="{REL_TRANSFORM}">{refs}</Transform><Transform Algorithm="{C14N}"/></Transforms>"#);
            (t, Sha256::digest(transform_relationships(data, &Relationship::is_signed)?))
        } else {
            (String::new(), Sha256::digest(data))
        };
        out += &format!(r#"<Reference URI="/{}?ContentType={}">{transforms}<DigestMethod Algorithm="{SHA256}"/><DigestValue>{}</DigestValue></Reference>"#, xml_escape(name), xml_escape(ct), b64(&digest));
    }
    Ok(out)
}

/// Distinguished name as Windows writes it: the most specific part first, `CN=..., O=..., C=...`.
fn issuer_name(der: &[u8]) -> Option<String> {
    let (_, mut rdns, _) = read_tlv(der).filter(|t| t.0 == 0x30)?;
    let mut parts = Vec::new();
    while let Some((_, rdn, more)) = read_tlv(rdns) {
        let mut set = rdn;
        let mut attrs = Vec::new();
        while let Some((_, atv, next)) = read_tlv(set) {
            let (_, oid, rest) = read_tlv(atv)?;
            let (tag, value, _) = read_tlv(rest)?;
            let key = match oid {
                [0x55, 4, 3] => "CN".into(),
                [0x55, 4, 4] => "SN".into(),
                [0x55, 4, 5] => "SERIALNUMBER".into(),
                [0x55, 4, 6] => "C".into(),
                [0x55, 4, 7] => "L".into(),
                [0x55, 4, 8] => "S".into(),
                [0x55, 4, 9] => "STREET".into(),
                [0x55, 4, 10] => "O".into(),
                [0x55, 4, 11] => "OU".into(),
                [0x55, 4, 12] => "T".into(),
                [0x55, 4, 42] => "G".into(),
                [0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 1, 25] => "DC".into(),
                [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 1] => "E".into(),
                _ => format!("OID.{}", dotted(oid)),
            };
            let text = match tag {
                0x1E => String::from_utf16_lossy(&value.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect::<Vec<_>>()),
                0x14 => value.iter().map(|&b| b as char).collect(),
                _ => String::from_utf8_lossy(value).into_owned(),
            };
            let quote = text.contains([',', '+', '=', '"', '\n', '<', '>', '#', ';']) || text.starts_with(' ') || text.ends_with(' ');
            attrs.push(if quote { format!("{key}=\"{}\"", text.replace('"', "\"\"")) } else { format!("{key}={text}") });
            set = next;
        }
        parts.push(attrs.join(" + "));
        rdns = more;
    }
    parts.reverse();
    Some(parts.join(", "))
}

fn dotted(oid: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut n = 0u64;
    for &b in oid {
        n = n << 7 | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (n / 40).min(2);
                arcs.extend([first, n - first * 40]);
            } else {
                arcs.push(n);
            }
            n = 0;
        }
    }
    arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Big-endian unsigned integer in decimal.
fn decimal(be: &[u8]) -> String {
    let mut digits = vec![0u8]; // least significant first
    for &b in be {
        let mut carry = u32::from(b);
        for d in &mut digits {
            carry += u32::from(*d) * 256;
            *d = (carry % 10) as u8;
            carry /= 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

/// Inclusive C14N of the element with `Id` = `id`.
fn canonical(text: &str, id: &str) -> Result<Vec<u8>> {
    let doc = xml::parse(text.as_bytes())?;
    let node = doc.by_id(id).ok_or_else(|| anyhow!("OOXML: {id}"))?;
    Ok(xml::canonicalize(&doc, node, &C14n::default(), None))
}

/// `sfx` is added to the Ids: LibreOffice mixes up signatures of different signers with equal Ids.
fn signature_xml(manifest: &str, sfx: &str, signer: &SignerCert, sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>, timestamp: Option<Timestamper>) -> Result<String> {
    let alg = match signer.alg {
        KeyAlg::Rsa => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        KeyAlg::Ecdsa => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    };
    let time = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    let issuer = issuer_name(&signer.issuer_der).unwrap_or_default();
    let package = format!(
        r##"<Object Id="idPackageObject{sfx}"><Manifest>{manifest}</Manifest><SignatureProperties><SignatureProperty Id="idSignatureTime{sfx}" Target="#idPackageSignature{sfx}"><mdssi:SignatureTime xmlns:mdssi="{NS_MDSSI}"><mdssi:Format>YYYY-MM-DDThh:mm:ssTZD</mdssi:Format><mdssi:Value>{time}</mdssi:Value></mdssi:SignatureTime></SignatureProperty></SignatureProperties></Object>"##
    );
    // Required by the schema in [MS-OFFCRYPTO] 2.5.2.5; SignatureType 1 = no visible signature line.
    let office = format!(
        concat!(
            r##"<Object Id="idOfficeObject{sfx}"><SignatureProperties><SignatureProperty Id="idOfficeV1Details{sfx}" Target="#idPackageSignature{sfx}"><SignatureInfoV1 xmlns="{ns}">"##,
            "<SetupID></SetupID><SignatureText></SignatureText><SignatureImage></SignatureImage><SignatureComments></SignatureComments>",
            "<WindowsVersion>10.0</WindowsVersion><OfficeVersion>16.0</OfficeVersion><ApplicationVersion>16.0</ApplicationVersion>",
            "<Monitors>1</Monitors><HorizontalResolution>1920</HorizontalResolution><VerticalResolution>1080</VerticalResolution><ColorDepth>32</ColorDepth>",
            "<SignatureProviderId>{{00000000-0000-0000-0000-000000000000}}</SignatureProviderId><SignatureProviderUrl></SignatureProviderUrl>",
            "<SignatureProviderDetails>9</SignatureProviderDetails><SignatureType>1</SignatureType>",
            "</SignatureInfoV1></SignatureProperty></SignatureProperties></Object>"
        ),
        ns = NS_OFFICE,
        sfx = sfx
    );
    let props = format!(
        concat!(
            r#"<xd:SignedProperties Id="idSignedProperties{sfx}"><xd:SignedSignatureProperties><xd:SigningTime>{time}</xd:SigningTime>"#,
            r#"<xd:SigningCertificate><xd:Cert><xd:CertDigest><DigestMethod Algorithm="{sha}"/><DigestValue>{digest}</DigestValue></xd:CertDigest>"#,
            r#"<xd:IssuerSerial><X509IssuerName>{issuer}</X509IssuerName><X509SerialNumber>{serial}</X509SerialNumber></xd:IssuerSerial></xd:Cert></xd:SigningCertificate>"#,
            r#"<xd:SignaturePolicyIdentifier><xd:SignaturePolicyImplied/></xd:SignaturePolicyIdentifier></xd:SignedSignatureProperties></xd:SignedProperties>"#
        ),
        sfx = sfx,
        time = time,
        sha = SHA256,
        digest = b64(&Sha256::digest(&signer.der)),
        issuer = xml_escape(&issuer),
        serial = decimal(&signer.serial_be),
    );
    let assemble = |signed_info: &str, value: &str, unsigned: &str| {
        format!(
            r##"<Signature xmlns="{NS_DS}" Id="idPackageSignature{sfx}">{signed_info}<SignatureValue Id="idSignatureValue{sfx}">{value}</SignatureValue><KeyInfo><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo>{package}{office}<Object><xd:QualifyingProperties xmlns:xd="{NS_XADES}" Target="#idPackageSignature{sfx}">{props}{unsigned}</xd:QualifyingProperties></Object></Signature>"##,
            b64(&signer.der)
        )
    };
    let draft = assemble("", "", "");
    let digest = |id: &str| -> Result<String> { Ok(b64(&Sha256::digest(canonical(&draft, id)?))) };
    let object = |id: &str| -> Result<String> {
        Ok(format!(r##"<Reference Type="{NS_DS}Object" URI="#{id}"><DigestMethod Algorithm="{SHA256}"/><DigestValue>{}</DigestValue></Reference>"##, digest(id)?))
    };
    let signed_info = format!(
        r##"<SignedInfo><CanonicalizationMethod Algorithm="{C14N}"/><SignatureMethod Algorithm="{alg}"/>{}{}<Reference Type="{SIGNED_PROPERTIES}" URI="#idSignedProperties{sfx}"><Transforms><Transform Algorithm="{C14N}"/></Transforms><DigestMethod Algorithm="{SHA256}"/><DigestValue>{}</DigestValue></Reference></SignedInfo>"##,
        object(&format!("idPackageObject{sfx}"))?,
        object(&format!("idOfficeObject{sfx}"))?,
        digest(&format!("idSignedProperties{sfx}"))?
    );
    let doc = xml::parse(assemble(&signed_info, "", "").as_bytes())?;
    let si = doc.root().and_then(|r| doc.child(r, NS_DS, "SignedInfo")).ok_or_else(|| anyhow!("OOXML: SignedInfo"))?;
    let value = b64(&sign(&xml::canonicalize(&doc, si, &C14n::default(), None))?);
    let mut unsigned = String::new();
    if let Some(ts) = timestamp {
        let token = ts(&canonical(&assemble(&signed_info, &value, ""), &format!("idSignatureValue{sfx}"))?)?;
        unsigned = format!(
            r#"<xd:UnsignedProperties><xd:UnsignedSignatureProperties><xd:SignatureTimeStamp><CanonicalizationMethod Algorithm="{C14N}"/><xd:EncapsulatedTimeStamp>{}</xd:EncapsulatedTimeStamp></xd:SignatureTimeStamp></xd:UnsignedSignatureProperties></xd:UnsignedProperties>"#,
            b64(&token)
        );
    }
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n{}", assemble(&signed_info, &value, &unsigned)))
}

/// Adds `<name attrs/>` as the last child of the document element, leaving the rest as it is.
fn append_child(data: &[u8], ns: &str, element: &str) -> Result<Vec<u8>> {
    let doc = xml::parse(data)?;
    let root = doc.root().ok_or_else(|| anyhow!("OOXML: no document element"))?;
    let node = &doc.nodes[root];
    let default_ns = doc.scope(root).get("").is_some_and(|d| d == ns);
    let child = if default_ns { format!("<{element}/>") } else { format!("<{element} xmlns=\"{ns}\"/>") };
    if node.end_tag != node.start {
        return Ok([&data[..node.end_tag], child.as_bytes(), &data[node.end_tag..]].concat());
    }
    bail!("OOXML: empty document element")
}

/// Returns the document with one more signature; existing signatures are kept.
pub fn sign(bytes: &[u8], signer: &SignerCert, sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>, timestamp: Option<Timestamper>) -> Result<Vec<u8>> {
    let mut entries = read_package(bytes)?;
    if !entries.iter().any(|(n, _)| is_signature(n)) {
        for (_, data) in entries.iter_mut().filter(|(n, _)| is_rels(n) && is_signed_part(n)) {
            *data = compact_relationships(data)?;
        }
    }
    let get = |entries: &[(String, Vec<u8>)], name: &str| entries.iter().find(|(n, _)| n == name).map(|(_, d)| d.clone());
    let mut types_xml = get(&entries, CONTENT_TYPES).ok_or_else(|| anyhow!("OOXML: no {CONTENT_TYPES}"))?;
    let mut root_rels = get(&entries, ROOT_RELS).ok_or_else(|| anyhow!("OOXML: no {ROOT_RELS}"))?;
    let types = ContentTypes::parse(&types_xml)?;
    let number = (1..).find(|n| !entries.iter().any(|(e, _)| e.eq_ignore_ascii_case(&format!("_xmlsignatures/sig{n}.xml")))).unwrap_or(1);
    let part = format!("sig{number}.xml");
    // The first signature has the same Ids as in Office.
    let sfx = if entries.iter().any(|(n, _)| is_signature(n)) { format!("_{number}") } else { String::new() };
    let signature = signature_xml(&manifest(&entries, &types)?, &sfx, signer, sign, timestamp)?;

    let free_id = |rels: &[Relationship]| (1..).map(|n| format!("rId{n}")).find(|id| !rels.iter().any(|r| r.id == *id)).unwrap_or_default();
    let rels = relationships(&root_rels)?;
    match rels.iter().find(|r| r.kind == REL_ORIGIN) {
        Some(r) if r.target.trim_start_matches('/') != ORIGIN => bail!("OOXML: unexpected signature origin {}", r.target),
        Some(_) => {}
        None => root_rels = append_child(&root_rels, NS_RELS, &format!(r#"Relationship Id="{}" Type="{REL_ORIGIN}" Target="{ORIGIN}""#, free_id(&rels)))?,
    }
    let origin_rels = match get(&entries, ORIGIN_RELS) {
        Some(old) if !relationships(&old)?.is_empty() => append_child(&old, NS_RELS, &format!(r#"Relationship Id="{}" Type="{REL_SIGNATURE}" Target="{part}""#, free_id(&relationships(&old)?)))?,
        _ => format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<Relationships xmlns=\"{NS_RELS}\"><Relationship Id=\"rId1\" Type=\"{REL_SIGNATURE}\" Target=\"{part}\"/></Relationships>").into_bytes(),
    };
    if types.of(ORIGIN) != Some(CT_ORIGIN) {
        types_xml = append_child(&types_xml, NS_TYPES, &format!(r#"Override PartName="/{ORIGIN}" ContentType="{CT_ORIGIN}""#))?;
    }
    if types.of(ORIGIN_RELS) != Some(CT_RELS) {
        bail!("OOXML: no content type for relationships");
    }
    types_xml = append_child(&types_xml, NS_TYPES, &format!(r#"Override PartName="/_xmlsignatures/{part}" ContentType="{CT_SIGNATURE}""#))?;

    let mut put = |name: &str, data: Vec<u8>| match entries.iter_mut().find(|(n, _)| n == name) {
        Some(e) => e.1 = data,
        None => entries.push((name.to_string(), data)),
    };
    put(CONTENT_TYPES, types_xml);
    put(ROOT_RELS, root_rels);
    put(ORIGIN, Vec::new());
    put(ORIGIN_RELS, origin_rels);
    put(&format!("_xmlsignatures/{part}"), signature.into_bytes());
    let mut zip = ZipWriter::default();
    for (name, data) in &entries {
        zip.add(name, data, !name.ends_with('/'))?;
    }
    zip.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{Status, verify_ooxml};

    fn signer() -> SignerCert {
        SignerCert { der: vec![0x30, 0], issuer_der: vec![0x30, 0], serial_be: vec![1], chain: vec![vec![0x30, 0]], alg: KeyAlg::Rsa }
    }

    fn fake(_: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![7; 256])
    }

    fn zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut z = ZipWriter::default();
        for (n, d) in entries {
            z.add(n, d, true).unwrap();
        }
        z.finish().unwrap()
    }

    fn package() -> Vec<(String, Vec<u8>)> {
        let office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        [
            (CONTENT_TYPES, format!(r#"<Types xmlns="{NS_TYPES}"><Default Extension="rels" ContentType="{CT_RELS}"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/x-main+xml"/></Types>"#)),
            (ROOT_RELS, format!(r#"<Relationships xmlns="{NS_RELS}"><Relationship Id="rId3" Type="{office}/extended-properties" Target="docProps/app.xml"/><Relationship Id="rId1" Type="{office}/officeDocument" Target="word/document.xml"/></Relationships>"#)),
            ("word/document.xml", "<w>Кафе</w>".into()),
            ("word/_rels/document.xml.rels", format!(r#"<Relationships xmlns="{NS_RELS}"><Relationship Id="rId2" Type="{office}/hyperlink" Target="http://x/?a=1&amp;b=2" TargetMode="External"/></Relationships>"#)),
            ("docProps/app.xml", "<p/>".into()),
        ]
        .map(|(n, d)| (n.to_string(), d.into_bytes()))
        .to_vec()
    }

    #[test]
    fn relationship_transform() {
        let rels = format!("<Relationships xmlns=\"{NS_RELS}\">\r\n <Relationship Id=\"rId2\" Type=\"t2\" Target=\"b&amp;c\" TargetMode=\"External\"/><Relationship Type=\"t1\" Target=\"a\" Id=\"rId10\"/><Relationship Id=\"x\" Type=\"t\" Target=\"z\"/></Relationships>");
        let out = String::from_utf8(transform_relationships(rels.as_bytes(), &|r| r.id != "x").unwrap()).unwrap();
        assert_eq!(out, format!(r#"<Relationships xmlns="{NS_RELS}"><Relationship Id="rId10" Target="a" TargetMode="Internal" Type="t1"></Relationship><Relationship Id="rId2" Target="b&amp;c" TargetMode="External" Type="t2"></Relationship></Relationships>"#));
    }

    #[test]
    fn compacting_keeps_the_relationships() {
        let rels = format!("<r:Relationships xmlns:r=\"{NS_RELS}\">\n  <r:Relationship Id=\"a\" Type=\"t\" Target=\"x&amp;y\" TargetMode=\"External\"/>\n<r:Relationship Id=\"b\" Type=\"t\" Target=\"z\"/>\n</r:Relationships>");
        let out = compact_relationships(rels.as_bytes()).unwrap();
        assert!(String::from_utf8(out.clone()).unwrap().ends_with("><Relationship Id=\"a\" Type=\"t\" Target=\"x&amp;y\" TargetMode=\"External\"/><Relationship Id=\"b\" Type=\"t\" Target=\"z\"/></Relationships>"));
        assert_eq!(transform_relationships(&out, &|_| true).unwrap(), transform_relationships(rels.as_bytes(), &|_| true).unwrap());
    }

    #[test]
    fn names_and_numbers() {
        assert_eq!(decimal(&[]), "0");
        assert_eq!(decimal(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), "18446744073709551616");
        // SEQUENCE { SET { C=BG }, SET { O="A, B" }, SET { CN=Кафе } }
        let atv = |id: u8, v: &str| {
            let t = crate::cms::tlv;
            t(0x31, &t(0x30, &[t(0x06, &[0x55, 4, id]), t(0x0C, v.as_bytes())].concat()))
        };
        let der = crate::cms::tlv(0x30, &[atv(6, "BG"), atv(10, "A, B"), atv(3, "Кафе")].concat());
        assert_eq!(issuer_name(&der).unwrap(), "CN=Кафе, O=\"A, B\", C=BG");
        assert_eq!(dotted(&[0x55, 4, 97]), "2.5.4.97");
    }

    #[test]
    fn signs_twice_and_detects_changes() {
        let once = sign(&zip(&package()), &signer(), &fake, None).unwrap();
        let twice = sign(&once, &signer(), &fake, None).unwrap();
        let entries = read_package(&twice).unwrap();
        assert_eq!(entries.iter().filter(|(n, _)| is_signature(n)).count(), 2);
        assert_eq!(entries.iter().find(|(n, _)| n == "_xmlsignatures/sig1.xml"), read_package(&once).unwrap().iter().find(|(n, _)| n == "_xmlsignatures/sig1.xml"));
        let integrity = |e: &[(String, Vec<u8>)]| verify_ooxml(&zip(e)).unwrap().iter().map(|r| r.checks[0].status).collect::<Vec<_>>();
        assert_eq!(integrity(&entries), [Status::Ok, Status::Ok], "the second signature leaves the first intact");

        let change = |name: &str, from: &str, to: &str| {
            let mut e = entries.clone();
            let part = &mut e.iter_mut().find(|(n, _)| n == name).unwrap().1;
            let text = String::from_utf8(part.clone()).unwrap();
            assert!(text.contains(from), "{name}: {text}");
            *part = text.replace(from, to).into_bytes();
            e
        };
        for (name, from, to) in [
            ("word/document.xml", "Кафе", "Чай"),
            ("word/_rels/document.xml.rels", "http://x/", "http://evil/"),
            (CONTENT_TYPES, "application/x-main+xml", "application/x-other+xml"),
            ("_xmlsignatures/sig1.xml", "<Manifest>", "<Manifest Id=\"x\">"),
        ] {
            assert_eq!(integrity(&change(name, from, to))[0], Status::Fail, "{name}");
        }
        // Properties are not signed, as in Office.
        assert_eq!(integrity(&change("docProps/app.xml", "<p/>", "<q/>"))[0], Status::Ok);
        // Added parts and relationships are reported.
        let mut added = change("word/_rels/document.xml.rels", "</Relationships>", "<Relationship Id=\"rId9\" Type=\"t\" Target=\"new.xml\"/></Relationships>");
        added.push(("word/new.xml".into(), b"<n/>".to_vec()));
        let r = &verify_ooxml(&zip(&added)).unwrap()[0];
        assert!(r.checks.iter().any(|c| c.status == Status::Warn && c.text.contains("word/new.xml") && c.text.contains("rId9")), "{:?}", r.checks);
    }

    #[test]
    fn refuses_encrypted_and_ambiguous_packages() {
        assert!(sign(&[0xD0, 0xCF, 0x11, 0xE0, 0, 0], &signer(), &fake, None).is_err());
        let mut p = package();
        p.push(("WORD/document.xml".into(), b"<x/>".to_vec()));
        assert!(sign(&zip(&p), &signer(), &fake, None).is_err());
    }

    /// With a real certificate (DOC_SIGNER_THUMB): signs `DOC_SIGNER_TEST_OOXML` twice, as
    /// `<file>.signed.<ext>`, and verifies it. Optional DOC_SIGNER_TSA.
    #[test]
    #[ignore]
    fn ooxml_with_real_certificate() {
        let (Ok(input), Ok(thumb_hex)) = (std::env::var("DOC_SIGNER_TEST_OOXML"), std::env::var("DOC_SIGNER_THUMB")) else {
            eprintln!("SKIPPED ooxml_with_real_certificate: set DOC_SIGNER_TEST_OOXML and DOC_SIGNER_THUMB to run it");
            return;
        };
        let thumb: Vec<u8> = (0..thumb_hex.len()).step_by(2).map(|i| u8::from_str_radix(&thumb_hex[i..i + 2], 16).unwrap()).collect();
        let signer = crate::certs::load_signer(&thumb).unwrap();
        let tsa = std::env::var("DOC_SIGNER_TSA").ok();
        let ts = |v: &[u8]| crate::tsa::timestamp(tsa.as_deref().unwrap(), v).map(|t| t.token);
        let ts_ref: Option<Timestamper> = if tsa.is_some() { Some(&ts) } else { None };
        let key = |d: &[u8]| crate::certs::sign_data(&thumb, d, signer.alg);
        let once = sign(&std::fs::read(&input).unwrap(), &signer, &key, ts_ref).unwrap();
        let twice = sign(&once, &signer, &key, None).unwrap();
        let ext = Path::new(&input).extension().unwrap().to_string_lossy().into_owned();
        std::fs::write(format!("{input}.signed.{ext}"), &twice).unwrap();
        let reports = verify_ooxml(&twice).unwrap();
        assert_eq!(reports.len(), 2);
        for r in reports {
            assert!(r.checks.iter().all(|l| l.status != Status::Fail), "{:?}", r.checks);
            assert_eq!(r.checks[0].status, Status::Ok);
        }
    }
}
