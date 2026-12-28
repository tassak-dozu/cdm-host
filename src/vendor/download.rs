//! SHA-512 verified Mozilla GMP -> Google `.crx3` downloader (`download` feature).

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sha2::{Digest, Sha512};

use super::{next_stage_suffix, set_executable, PLATFORM_DIR, SO_NAME};
use crate::{Error, Result};

/// Mozilla GMP manifest Firefox version & build ID (update if Mozilla retires this branch).
const GMP_FIREFOX_VERSION: &str = "140.0";
const GMP_BUILD_ID: &str = "20250801000000";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Mozilla GMP platform token for the `download` feature.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("Linux_x86_64-gcc3");
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const GMP_PLATFORM: Option<&str> = Some("Darwin_aarch64-gcc3");
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("Darwin_x86_64-gcc3-u-i386-x86_64");
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("WINNT_x86_64-msvc-x64");
#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
const GMP_PLATFORM: Option<&str> = Some("WINNT_aarch64-msvc-aarch64");
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
)))]
const GMP_PLATFORM: Option<&str> = None;

/// Upper bound on downloaded `.crx3` archive size (64 MiB).
const MAX_CRX_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on extracted `manifest.json` size inside a `.crx3` (1 MiB).
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Upper bound on extracted CDM shared library size (64 MiB).
const MAX_LIB_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct GmpAddon {
    version: String,
    url: String,
    sha512_hex: String,
    size: u64,
}

pub(super) fn download_into(dir: &Path, target: &Path) -> Result<()> {
    let gmp_platform = GMP_PLATFORM.ok_or_else(|| {
        Error::Package(format!(
            "no Widevine GMP package is published for {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    })?;
    let platform_dir = PLATFORM_DIR.ok_or_else(|| {
        Error::Package(format!(
            "unsupported CDM platform {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    })?;

    let manifest_url = format!(
        "https://aus5.mozilla.org/update/3/GMP/{GMP_FIREFOX_VERSION}/{GMP_BUILD_ID}/{gmp_platform}/en-US/release/default/default/default/update.xml"
    );
    let agent = build_agent();
    let xml = fetch_text(&agent, &manifest_url, "fetch Mozilla GMP manifest")?;
    let addon = parse_gmp_manifest(&xml)?;

    let crx = fetch_bounded(
        &agent,
        &addon.url,
        addon.size,
        "download Widevine .crx3 package",
    )?;
    verify_crx_digest(&crx, addon.size, &addon.sha512_hex)?;

    let zip_bytes = strip_crx3_header(&crx)?;
    let safe_version = sanitize_version(&addon.version);
    let staging_dir = dir.join(format!(".{safe_version}.{}.part", next_stage_suffix()));
    let _ = std::fs::remove_dir_all(&staging_dir);
    std::fs::create_dir_all(&staging_dir)
        .map_err(|e| Error::io(format!("create staging dir {}", staging_dir.display()), e))?;

    let staged_file = staging_dir.join(SO_NAME);
    let res = (|| {
        extract_cdm_from_zip(zip_bytes, platform_dir, SO_NAME, &staged_file)?;
        set_executable(&staged_file)?;
        std::fs::rename(&staged_file, target)
            .map_err(|e| Error::io(format!("move staged CDM into {}", target.display()), e))
    })();
    let _ = std::fs::remove_dir_all(&staging_dir);
    res
}

fn sanitize_version(version: &str) -> String {
    let cleaned: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        "cdm".to_string()
    } else {
        cleaned
    }
}

fn build_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
}

fn ensure_https(url: &str, context: &str) -> Result<()> {
    if url.starts_with("https://") {
        Ok(())
    } else {
        Err(Error::Package(format!(
            "refusing non-HTTPS URL ({context})"
        )))
    }
}

fn fetch_text(agent: &ureq::Agent, url: &str, context: &'static str) -> Result<String> {
    ensure_https(url, context)?;
    let resp = agent.get(url).call().map_err(|e| Error::Download {
        context,
        source: e.into(),
    })?;
    ensure_https(resp.get_url(), context)?;
    let mut body = String::new();
    resp.into_reader()
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|e| Error::io(context, e))?;
    if body.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(Error::Package("GMP manifest exceeded size limit".into()));
    }
    Ok(body)
}

fn fetch_bounded(
    agent: &ureq::Agent,
    url: &str,
    expected_size: u64,
    context: &'static str,
) -> Result<Vec<u8>> {
    ensure_https(url, context)?;
    if expected_size == 0 || expected_size > MAX_CRX_BYTES {
        return Err(Error::Package(format!(
            "unexpected CDM archive size {expected_size}"
        )));
    }
    let resp = agent.get(url).call().map_err(|e| Error::Download {
        context,
        source: e.into(),
    })?;
    ensure_https(resp.get_url(), context)?;
    let mut bytes = Vec::with_capacity(expected_size as usize);
    resp.into_reader()
        .take(expected_size + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::io(context, e))?;
    if bytes.len() as u64 > expected_size {
        return Err(Error::Package("CDM package exceeded expected size".into()));
    }
    Ok(bytes)
}

fn read_attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>> {
    for attr in e.attributes() {
        let attr = attr.map_err(|err| Error::Package(format!("invalid XML attr: {err}")))?;
        if attr.key.as_ref().eq_ignore_ascii_case(name) {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| Error::Package(format!("invalid XML value: {err}")))?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
}

struct RawArtifact {
    url: Option<String>,
    sha512_hex: Option<String>,
    size: Option<u64>,
}

fn read_integrity_attrs(e: &BytesStart<'_>, label: &str) -> Result<RawArtifact> {
    if let Some(hf) = read_attr(e, "hashFunction")? {
        if !hf.eq_ignore_ascii_case("sha512") {
            return Err(Error::Package(format!("unsupported hashFunction: {hf}")));
        }
    }
    let size = match read_attr(e, "size")? {
        Some(sz) => Some(
            sz.parse::<u64>()
                .map_err(|_| Error::Package(format!("invalid {label} size")))?,
        ),
        None => None,
    };
    Ok(RawArtifact {
        url: read_attr(e, "URL")?,
        sha512_hex: read_attr(e, "hashValue")?,
        size,
    })
}

fn parse_gmp_manifest(xml: &str) -> Result<GmpAddon> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_widevine = false;
    let mut found_widevine = false;
    let mut version: Option<String> = None;
    let mut artifact: Option<RawArtifact> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) => {
                let is_start = matches!(ev, Event::Start(_));
                let (Event::Start(e) | Event::Empty(e)) = ev else {
                    unreachable!();
                };
                match e.name().as_ref() {
                    "addon"
                        if !found_widevine
                            && read_attr(&e, "id")?.as_deref() == Some("gmp-widevinecdm") =>
                    {
                        found_widevine = true;
                        in_widevine = is_start;
                        version = read_attr(&e, "version")?;
                        let a = read_integrity_attrs(&e, "addon")?;
                        if a.url.is_some() {
                            artifact = Some(a);
                        }
                    }
                    "patch" if in_widevine => {
                        let is_complete = read_attr(&e, "type")?.as_deref() == Some("complete");
                        if is_complete || artifact.is_none() {
                            artifact = Some(read_integrity_attrs(&e, "patch")?);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) if e.name().as_ref() == "addon" && in_widevine => break,
            Ok(Event::Eof) => break,
            Err(err) => return Err(Error::Package(format!("invalid GMP XML: {err}"))),
            _ => {}
        }
        buf.clear();
    }

    let artifact =
        artifact.ok_or_else(|| Error::Package("no gmp-widevinecdm URL in GMP XML".into()))?;
    let url = artifact
        .url
        .ok_or_else(|| Error::Package("no gmp-widevinecdm URL in GMP XML".into()))?;
    ensure_https(&url, "GMP manifest")?;
    let sha512_hex = artifact
        .sha512_hex
        .ok_or_else(|| Error::Package("no SHA-512 hash in GMP XML".into()))?;
    if sha512_hex.len() != 128 || !sha512_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Package(
            "invalid SHA-512 hex digest in GMP XML".into(),
        ));
    }
    let size = artifact
        .size
        .ok_or_else(|| Error::Package("no package size in GMP XML".into()))?;
    if size == 0 || size > MAX_CRX_BYTES {
        return Err(Error::Package(format!(
            "unexpected GMP package size {size}"
        )));
    }
    let version = version.unwrap_or_else(|| "unknown".into());
    Ok(GmpAddon {
        version,
        url,
        sha512_hex: sha512_hex.to_ascii_lowercase(),
        size,
    })
}

fn verify_crx_digest(bytes: &[u8], expected_size: u64, expected_sha512_hex: &str) -> Result<()> {
    if bytes.len() as u64 != expected_size {
        return Err(Error::Package(format!(
            "CDM package size mismatch: expected {expected_size}, got {}",
            bytes.len()
        )));
    }
    let digest = Sha512::digest(bytes);
    let actual_hex = bytes_to_hex_lower(&digest);
    if !actual_hex.eq_ignore_ascii_case(expected_sha512_hex) {
        return Err(Error::Package("CDM package SHA-512 mismatch".into()));
    }
    Ok(())
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strip the `Cr24` CRX3 header (`magic + version(u32 LE) + header_len(u32 LE)
/// + header`) and return the embedded ZIP payload slice.
fn strip_crx3_header(crx: &[u8]) -> Result<&[u8]> {
    if crx.len() < 12 {
        return Err(Error::Package("CRX3 archive too short".into()));
    }
    if &crx[0..4] != b"Cr24" {
        return Err(Error::Package("invalid CRX3 magic".into()));
    }
    let version = u32::from_le_bytes(crx[4..8].try_into().expect("4 bytes"));
    if version != 3 {
        return Err(Error::Package(format!("unsupported CRX version {version}")));
    }
    let header_len = u32::from_le_bytes(crx[8..12].try_into().expect("4 bytes")) as usize;
    let zip_offset = 12usize
        .checked_add(header_len)
        .ok_or_else(|| Error::Package("CRX3 header length overflow".into()))?;
    if zip_offset >= crx.len() {
        return Err(Error::Package("CRX3 header exceeds archive length".into()));
    }
    Ok(&crx[zip_offset..])
}

fn is_safe_zip_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    let normalized = name.replace('\\', "/");
    !normalized.split('/').any(|seg| seg == "..")
}

fn select_sub_package_path(manifest_json: &str, platform_dir: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(manifest_json).ok()?;
    let platforms = val.get("platforms")?.as_array()?;
    let (want_os, want_arch) = match platform_dir {
        "linux_x64" => ("linux", "x64"),
        "linux_arm64" => ("linux", "arm64"),
        "mac_x64" => ("mac", "x64"),
        "mac_arm64" => ("mac", "arm64"),
        "win_x64" => ("win", "x64"),
        "win_arm64" => ("win", "arm64"),
        _ => return None,
    };
    for entry in platforms {
        let os = entry.get("os").and_then(|v| v.as_str());
        let arch = entry.get("arch").and_then(|v| v.as_str());
        if os == Some(want_os) && arch == Some(want_arch) {
            return entry
                .get("sub_package_path")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
        }
    }
    None
}

fn extract_cdm_from_zip(
    zip_bytes: &[u8],
    platform_dir: &str,
    so_name: &str,
    dest_file: &Path,
) -> Result<()> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| Error::Package(format!("open CRX3 zip payload: {e}")))?;

    let mut manifest_text = String::new();
    if let Ok(manifest_file) = archive.by_name("manifest.json") {
        manifest_file
            .take(MAX_MANIFEST_BYTES)
            .read_to_string(&mut manifest_text)
            .map_err(|e| Error::io("read manifest.json", e))?;
    }

    let preferred_dir = select_sub_package_path(&manifest_text, platform_dir)
        .map(|s| s.replace('\\', "/"))
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty());

    let fallback_suffix = format!("_platform_specific/{platform_dir}/{so_name}");
    let mut chosen_index: Option<usize> = None;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| Error::Package(format!("read zip entry {i}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| Error::Package(format!("invalid zip entry name {i}: {e}")))?
            .into_owned();
        if !is_safe_zip_path(&name) {
            return Err(Error::Package(format!("unsafe zip entry path: {name}")));
        }
        if !entry.is_file() {
            continue;
        }
        let norm = name.replace('\\', "/");
        if let Some(pref) = &preferred_dir {
            if norm == format!("{pref}/{so_name}") || norm == *pref {
                chosen_index = Some(i);
                break;
            }
        }
        if norm.ends_with(&fallback_suffix)
            || (chosen_index.is_none()
                && (norm == so_name || norm.ends_with(&format!("/{so_name}"))))
        {
            chosen_index = Some(i);
        }
    }

    let idx = chosen_index
        .ok_or_else(|| Error::Package(format!("no {so_name} found inside the CRX3 zip payload")))?;
    let entry = archive
        .by_index(idx)
        .map_err(|e| Error::Package(format!("open CDM zip entry: {e}")))?;
    let mut out = std::fs::File::create(dest_file)
        .map_err(|e| Error::io(format!("create {}", dest_file.display()), e))?;
    let written = std::io::copy(&mut entry.take(MAX_LIB_BYTES + 1), &mut out)
        .map_err(|e| Error::io("extract CDM binary", e))?;
    if written > MAX_LIB_BYTES {
        return Err(Error::Package(
            "extracted CDM binary exceeded maximum size".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gmp_manifest_extracts_widevine_fields() {
        let digest = "ab".repeat(64);
        let xml = format!(
            r#"<?xml version="1.0"?>
<updates>
  <addons>
    <addon id="gmp-gmpopenh264" version="2.3.2" URL="https://example.com/h264.zip" hashFunction="sha512" hashValue="{digest}" size="100"/>
    <addon id="gmp-widevinecdm" version="4.10.3112.0" URL="https://edgedl.me.gvt1.com/cdm.crx3" hashFunction="sha512" hashValue="{digest}" size="2048"/>
  </addons>
</updates>"#
        );
        let addon = parse_gmp_manifest(&xml).unwrap();
        assert_eq!(addon.version, "4.10.3112.0");
        assert_eq!(addon.url, "https://edgedl.me.gvt1.com/cdm.crx3");
        assert_eq!(addon.size, 2048);
        assert_eq!(addon.sha512_hex, digest);
    }

    #[test]
    fn parse_gmp_manifest_does_not_mix_partial_and_complete_patch_attrs() {
        let digest = "ab".repeat(64);
        let xml = format!(
            r#"<?xml version="1.0"?>
<updates>
  <addons>
    <addon id="gmp-widevinecdm" version="4.10.3112.0">
      <patch type="partial" URL="https://example.com/partial.mar" hashFunction="sha512" hashValue="{digest}" size="99"/>
      <patch type="complete" URL="https://edgedl.me.gvt1.com/full.crx3" hashFunction="sha512" hashValue="{digest}"/>
    </addon>
  </addons>
</updates>"#
        );
        // Complete patch lacks `size`: must fail instead of inheriting `99` from partial.
        assert!(parse_gmp_manifest(&xml).is_err());
    }

    #[test]
    fn verify_crx_digest_accepts_match_and_rejects_mismatch() {
        let payload = b"widevine-crx-bytes";
        let expected = bytes_to_hex_lower(&Sha512::digest(payload));
        assert!(verify_crx_digest(payload, payload.len() as u64, &expected).is_ok());
        assert!(verify_crx_digest(payload, payload.len() as u64 + 1, &expected).is_err());
        let bad = "00".repeat(64);
        assert!(verify_crx_digest(payload, payload.len() as u64, &bad).is_err());
    }

    #[test]
    fn strip_crx3_header_validates_magic_version_and_bounds() {
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&3u32.to_le_bytes());
        crx.extend_from_slice(&4u32.to_le_bytes());
        crx.extend_from_slice(&[1, 2, 3, 4]);
        crx.extend_from_slice(b"PK\x03\x04zip");
        assert_eq!(strip_crx3_header(&crx).unwrap(), b"PK\x03\x04zip");

        assert!(strip_crx3_header(b"Cr24").is_err());
        assert!(strip_crx3_header(b"NOPE\x03\x00\x00\x00\x00\x00\x00\x00data").is_err());
        assert!(strip_crx3_header(b"Cr24\x02\x00\x00\x00\x00\x00\x00\x00data").is_err());
        assert!(strip_crx3_header(b"Cr24\x03\x00\x00\x00\x99\x00\x00\x00data").is_err());
    }

    #[test]
    fn select_sub_package_path_matches_target_platform() {
        let manifest = r#"{
            "platforms": [
                {"os": "mac", "arch": "arm64", "sub_package_path": "_platform_specific/mac_arm64/"},
                {"os": "linux", "arch": "x64", "sub_package_path": "_platform_specific/linux_x64/"}
            ]
        }"#;
        assert_eq!(
            select_sub_package_path(manifest, "linux_x64").as_deref(),
            Some("_platform_specific/linux_x64/")
        );
        assert_eq!(
            select_sub_package_path(manifest, "mac_arm64").as_deref(),
            Some("_platform_specific/mac_arm64/")
        );
        assert_eq!(select_sub_package_path(manifest, "win_x64"), None);
    }

    #[test]
    fn is_safe_zip_path_rejects_traversal() {
        assert!(is_safe_zip_path(
            "_platform_specific/linux_x64/libwidevinecdm.so"
        ));
        assert!(!is_safe_zip_path("../evil.so"));
        assert!(!is_safe_zip_path("/etc/passwd"));
        assert!(!is_safe_zip_path("_platform_specific/../../evil.so"));
    }
}
