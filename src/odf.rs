//! Signatures inside ODF documents (OpenDocument 1.2 part 3, chapter 5), as LibreOffice and
//! Collabora / Nextcloud Office create them: `META-INF/documentsignatures.xml` with a XAdES
//! signature that references every file of the package except itself.
//!
//! The manifest is left alone: it need not list files in `META-INF/`, and it is itself signed, so
//! changing it would break existing signatures.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::asic::{ZipWriter, read_zip};
use crate::cms::SignerCert;
use crate::pdf::Timestamper;
use crate::xades::{self, DataRef};
use crate::xml::{self, C14n};

pub const SIGNATURES: &str = "META-INF/documentsignatures.xml";
const MANIFEST: &str = "META-INF/manifest.xml";
const NS_SIGNATURES: &str = "urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0";
const NS_MANIFEST: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const MIMETYPE_PREFIX: &str = "application/vnd.oasis.opendocument.";

pub fn is_odf(path: &Path) -> bool {
    path.extension().map(|e| e.to_ascii_lowercase()).is_some_and(|e| ["odt", "ods", "odp", "odg", "ott", "ots", "otp", "otg"].iter().any(|x| e == *x))
}

/// Whether the document already has a signature (for the *Verify* button).
pub fn is_signed(path: &Path) -> bool {
    is_odf(path) && std::fs::read(path).is_ok_and(|b| read_zip(&b).is_ok_and(|e| e.iter().any(|(n, _)| n == SIGNATURES)))
}

/// Files that a signature has to cover.
pub fn signed_files(entries: &[(String, Vec<u8>)]) -> impl Iterator<Item = &(String, Vec<u8>)> {
    entries.iter().filter(|(n, _)| n != SIGNATURES && !n.ends_with('/'))
}

/// Reads the package; duplicate names are refused, as readers disagree on which one counts.
pub fn read_package(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let entries = read_zip(bytes)?;
    let mut names = HashSet::new();
    if let Some((n, _)) = entries.iter().find(|(n, _)| !names.insert(n.as_str())) {
        bail!("ODF: duplicate entry {n}");
    }
    Ok(entries)
}

/// LibreOffice compares the reference URIs with its own encoding of the names
/// (`rtl_UriCharClassRelSegment`), so of the supported characters only the space is escaped.
/// It cannot resolve names with other characters (non-ASCII, `&`, `[`, ...) and would show the
/// signature as invalid, so these are refused.
fn encode_uri(name: &str) -> Result<String> {
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b" !$'()*+,-.;=@_~/".contains(&b)) {
        bail!("{}", crate::i18n::t().odf_name.replace("{name}", name));
    }
    Ok(name.replace(' ', "%20"))
}

fn data_ref(name: &str, data: &[u8]) -> Result<DataRef> {
    // LibreOffice only knows inclusive C14N 1.0 for package files; other files are plain octets.
    let doc = if name.ends_with(".xml") { xml::parse(data).ok() } else { None };
    let (digest, transforms, mime) = match doc {
        Some(d) => (Sha256::digest(xml::canonicalize(&d, 0, &C14n::default(), None)), vec![xml::C14N], "text/xml"),
        None => (Sha256::digest(data), vec![], crate::asic::mime_type(name)),
    };
    Ok(DataRef { uri: encode_uri(name)?, transforms, digest: digest.to_vec(), mime })
}

/// Returns the document with one more signature; existing signatures are kept.
pub fn sign(bytes: &[u8], signer: &SignerCert, sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>, timestamp: Option<Timestamper>) -> Result<Vec<u8>> {
    let entries = read_package(bytes)?;
    let get = |name: &str| entries.iter().find(|(n, _)| n == name).map(|(_, d)| d.as_slice());
    let mimetype = get("mimetype").ok_or_else(|| anyhow!("ODF: no mimetype"))?;
    if !mimetype.starts_with(MIMETYPE_PREFIX.as_bytes()) {
        bail!("ODF: unexpected mimetype");
    }
    let manifest = xml::parse(get(MANIFEST).ok_or_else(|| anyhow!("ODF: no {MANIFEST}"))?)?;
    if manifest.descendants(0).into_iter().any(|n| manifest.is(n, NS_MANIFEST, "encryption-data")) {
        bail!("{}", crate::i18n::t().odf_encrypted);
    }

    let refs = signed_files(&entries).map(|(n, d)| data_ref(n, d)).collect::<Result<Vec<DataRef>>>()?;
    let signature = xades::build_signature(&refs, signer, sign, timestamp)?;
    let signatures = add_signature(get(SIGNATURES), &signature)?;

    let mut zip = ZipWriter::default();
    zip.add("mimetype", mimetype, false)?;
    for (name, data) in entries.iter().filter(|(n, _)| n != "mimetype" && n != SIGNATURES) {
        zip.add(name, data, !name.ends_with('/'))?;
    }
    zip.add(SIGNATURES, &signatures, true)?;
    zip.finish()
}

fn add_signature(existing: Option<&[u8]>, signature: &str) -> Result<Vec<u8>> {
    if let Some(old) = existing {
        let doc = xml::parse(old)?;
        let root = doc.root().ok_or_else(|| anyhow!("ODF: {SIGNATURES}"))?;
        if !doc.is(root, NS_SIGNATURES, "document-signatures") {
            bail!("ODF: unexpected content of {SIGNATURES}");
        }
        if doc.elements(root).next().is_some() {
            let at = doc.nodes[root].end_tag;
            return Ok([&old[..at], signature.as_bytes(), &old[at..]].concat());
        }
    }
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document-signatures xmlns=\"{NS_SIGNATURES}\" version=\"1.2\">{signature}</document-signatures>").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cms::KeyAlg;
    use crate::verify::{Status, verify_odf};

    fn signer() -> SignerCert {
        SignerCert { der: vec![0x30, 0], issuer_der: vec![0x30, 0], serial_be: vec![1], chain: vec![vec![0x30, 0]], alg: KeyAlg::Rsa }
    }

    fn package(extra: &[(&str, &[u8])], manifest_body: &str) -> Vec<u8> {
        let manifest = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<manifest:manifest xmlns:manifest=\"{NS_MANIFEST}\" manifest:version=\"1.2\">{manifest_body}</manifest:manifest>");
        let mut z = ZipWriter::default();
        z.add("mimetype", b"application/vnd.oasis.opendocument.text", false).unwrap();
        z.add("content.xml", "<?xml version=\"1.0\"?>\n<a xmlns:u=\"urn:unused\"><b/>Кафе</a>".as_bytes(), true).unwrap();
        z.add("Configurations2/", b"", false).unwrap();
        z.add("Pictures/a (1).png", &[1, 2, 3], true).unwrap();
        for (n, d) in extra {
            z.add(n, d, true).unwrap();
        }
        z.add(MANIFEST, manifest.as_bytes(), true).unwrap();
        z.finish().unwrap()
    }

    fn fake(_: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![7; 256])
    }

    #[test]
    fn references_every_file_and_keeps_the_package() {
        let input = package(&[], "");
        let out = sign(&input, &signer(), &fake, None).unwrap();
        assert_eq!(&out[30..38], b"mimetype");
        assert_eq!(&out[8..10], [0, 0], "mimetype is stored");
        let (before, after) = (read_zip(&input).unwrap(), read_zip(&out).unwrap());
        assert_eq!(after[..before.len()], before[..], "no other file changes, the manifest included");
        let sigs = String::from_utf8(after.last().unwrap().1.clone()).unwrap();
        for uri in ["mimetype", "content.xml", "Pictures/a%20(1).png", MANIFEST] {
            assert!(sigs.contains(&format!("URI=\"{uri}\"")), "{uri}: {sigs}");
        }
        assert!(!sigs.contains("URI=\"Configurations2/\""));
        // The references match the files (the fake signature value does not).
        assert_eq!(verify_odf(&out).unwrap()[0].checks[0].status, Status::Ok);
    }

    #[test]
    fn second_signature_keeps_the_first() {
        let once = sign(&package(&[], ""), &signer(), &fake, None).unwrap();
        let twice = sign(&once, &signer(), &fake, None).unwrap();
        let first = read_zip(&once).unwrap().pop().unwrap().1;
        let both = read_zip(&twice).unwrap().pop().unwrap().1;
        let body = first.len() - "</document-signatures>".len();
        assert_eq!(both[..body], first[..body]);
        let reports = verify_odf(&twice).unwrap();
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|r| r.checks[0].status == Status::Ok));
    }

    #[test]
    fn changed_and_added_files_are_reported() {
        let signed = read_zip(&sign(&package(&[], ""), &signer(), &fake, None).unwrap()).unwrap();
        let rezip = |entries: &[(String, Vec<u8>)]| {
            let mut z = ZipWriter::default();
            for (n, d) in entries {
                z.add(n, d, false).unwrap();
            }
            z.finish().unwrap()
        };
        let mut changed = signed.clone();
        changed.iter_mut().find(|(n, _)| n == "content.xml").unwrap().1 = b"<a>other</a>".to_vec();
        assert_eq!(verify_odf(&rezip(&changed)).unwrap()[0].checks[0].status, Status::Fail);

        let has_uncovered_fail = |e: &[(String, Vec<u8>)]| verify_odf(&rezip(e)).unwrap()[0].checks.iter().any(|c| c.status == Status::Fail && c.text.contains("Basic/evil.xml"));
        assert!(!has_uncovered_fail(&signed));
        let mut added = signed.clone();
        added.push(("Basic/evil.xml".into(), b"<x/>".to_vec()));
        assert!(has_uncovered_fail(&added));

        let mut duplicate = signed;
        duplicate.push(("content.xml".into(), b"<x/>".to_vec()));
        assert!(verify_odf(&rezip(&duplicate)).is_err());
    }

    #[test]
    fn refuses_encrypted_and_foreign_packages() {
        let encrypted = package(&[], "<manifest:file-entry manifest:full-path=\"content.xml\"><manifest:encryption-data/></manifest:file-entry>");
        assert!(sign(&encrypted, &signer(), &fake, None).is_err());
        for name in ["Pictures/a&b.png", "Pictures/б.png", "Pictures/a[1].png"] {
            assert!(sign(&package(&[(name, b"x")], ""), &signer(), &fake, None).is_err(), "{name}");
        }
        let mut z = ZipWriter::default();
        z.add("mimetype", b"application/epub+zip", false).unwrap();
        assert!(sign(&z.finish().unwrap(), &signer(), &fake, None).is_err());
    }

    /// With a real certificate (DOC_SIGNER_THUMB): signs `DOC_SIGNER_TEST_ODF` twice, as
    /// `<file>.signed.<ext>`, and verifies it. Optional DOC_SIGNER_TSA.
    #[test]
    #[ignore]
    fn odf_with_real_certificate() {
        let (Ok(input), Ok(thumb_hex)) = (std::env::var("DOC_SIGNER_TEST_ODF"), std::env::var("DOC_SIGNER_THUMB")) else {
            eprintln!("SKIPPED odf_with_real_certificate: set DOC_SIGNER_TEST_ODF and DOC_SIGNER_THUMB to run it");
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
        let reports = verify_odf(&twice).unwrap();
        assert_eq!(reports.len(), 2);
        for r in reports {
            assert!(r.checks.iter().all(|l| l.status != Status::Fail), "{:?}", r.checks);
            assert_eq!(r.checks[0].status, Status::Ok);
        }
    }
}
