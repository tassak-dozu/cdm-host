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
/// Upper bound on extracted CDM signature file size (1 MiB).
const MAX_SIG_BYTES: u64 = 1024 * 1024;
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
    let sig_name = format!("{SO_NAME}.sig");
    let staged_sig = staging_dir.join(&sig_name);
    let target_sig = dir.join(&sig_name);
    let res = (|| {
        let has_sig =
            extract_cdm_from_zip(zip_bytes, platform_dir, SO_NAME, &staged_file, &staged_sig)?;
        set_executable(&staged_file)?;
        if has_sig {
            std::fs::rename(&staged_sig, &target_sig).map_err(|e| {
                Error::io(
                    format!("move staged CDM signature into {}", target_sig.display()),
                    e,
                )
            })?;
        }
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
        .https_only(true)
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
}

fn ensure_https(url: &str, context: &str) -> Result<()> {
    if url
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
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
    let mut raw = Vec::new();
    resp.into_reader()
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| Error::io(context, e))?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(Error::Package("GMP manifest exceeded size limit".into()));
    }
    String::from_utf8(raw).map_err(|e| Error::Package(format!("GMP manifest is not UTF-8: {e}")))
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
    label: &'static str,
    url: Option<String>,
    hash_function: Option<String>,
    sha512_hex: Option<String>,
    size_raw: Option<String>,
}

fn read_integrity_attrs(e: &BytesStart<'_>, label: &'static str) -> Result<RawArtifact> {
    Ok(RawArtifact {
        label,
        url: read_attr(e, "URL")?,
        hash_function: read_attr(e, "hashFunction")?,
        sha512_hex: read_attr(e, "hashValue")?,
        size_raw: read_attr(e, "size")?,
    })
}

fn parse_gmp_manifest(xml: &str) -> Result<GmpAddon> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_widevine = false;
    let mut found_widevine = false;
    let mut version: Option<String> = None;
    let mut artifact: Option<RawArtifact> = None;
    let mut saw_complete_patch = false;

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
                        let is_complete = read_attr(&e, "type")?
                            .is_some_and(|t| t.eq_ignore_ascii_case("complete"));
                        if is_complete || (!saw_complete_patch && artifact.is_none()) {
                            artifact = Some(read_integrity_attrs(&e, "patch")?);
                            if is_complete {
                                saw_complete_patch = true;
                            }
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
    if let Some(hf) = artifact.hash_function {
        if !hf.eq_ignore_ascii_case("sha512") {
            return Err(Error::Package(format!("unsupported hashFunction: {hf}")));
        }
    }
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
        .size_raw
        .ok_or_else(|| Error::Package("no package size in GMP XML".into()))?
        .parse::<u64>()
        .map_err(|_| Error::Package(format!("invalid {} size", artifact.label)))?;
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
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.contains(&0)
        || bytes[0] == b'/'
        || bytes[0] == b'\\'
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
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

fn extract_zip_file_bounded(
    archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>,
    index: usize,
    dest: &Path,
    max_bytes: u64,
    label: &'static str,
) -> Result<()> {
    let entry = archive
        .by_index(index)
        .map_err(|e| Error::Package(format!("open {label} zip entry: {e}")))?;
    let mut out = std::fs::File::create(dest)
        .map_err(|e| Error::io(format!("create {}", dest.display()), e))?;
    let written = std::io::copy(&mut entry.take(max_bytes + 1), &mut out)
        .map_err(|e| Error::io(format!("extract {label}"), e))?;
    if written > max_bytes {
        return Err(Error::Package(format!(
            "extracted {label} exceeded maximum size"
        )));
    }
    Ok(())
}

fn extract_cdm_from_zip(
    zip_bytes: &[u8],
    platform_dir: &str,
    so_name: &str,
    dest_file: &Path,
    dest_sig: &Path,
) -> Result<bool> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| Error::Package(format!("open CRX3 zip payload: {e}")))?;

    let mut manifest_text = String::new();
    if let Ok(manifest_file) = archive.by_name("manifest.json") {
        let mut raw = Vec::new();
        manifest_file
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| Error::io("read manifest.json", e))?;
        if raw.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::Package(
                "CRX3 manifest.json exceeded size limit".into(),
            ));
        }
        manifest_text = String::from_utf8(raw)
            .map_err(|e| Error::Package(format!("CRX3 manifest.json is not UTF-8: {e}")))?;
    }

    let preferred_dir = select_sub_package_path(&manifest_text, platform_dir)
        .map(|s| s.replace('\\', "/"))
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty());

    let fallback_suffix = format!("_platform_specific/{platform_dir}/{so_name}");
    let fallback_suffix_slash = format!("/{fallback_suffix}");
    let so_suffix_slash = format!("/{so_name}");
    let mut chosen: Option<(u8, usize, String)> = None;
    let mut file_indices: Vec<(String, usize)> = Vec::new();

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
        let rank = if preferred_dir
            .as_deref()
            .is_some_and(|pref| norm == format!("{pref}/{so_name}") || norm == pref)
        {
            3
        } else if norm == fallback_suffix || norm.ends_with(&fallback_suffix_slash) {
            2
        } else if norm == so_name || norm.ends_with(&so_suffix_slash) {
            1
        } else {
            0
        };
        if rank > 0 && chosen.as_ref().is_none_or(|(best, _, _)| rank > *best) {
            chosen = Some((rank, i, norm.clone()));
        }
        file_indices.push((norm, i));
    }

    let (_, idx, chosen_norm) = chosen
        .ok_or_else(|| Error::Package(format!("no {so_name} found inside the CRX3 zip payload")))?;
    extract_zip_file_bounded(&mut archive, idx, dest_file, MAX_LIB_BYTES, "CDM binary")?;

    let sig_norm = format!("{chosen_norm}.sig");
    if let Some((_, sig_idx)) = file_indices.iter().find(|(n, _)| *n == sig_norm) {
        extract_zip_file_bounded(
            &mut archive,
            *sig_idx,
            dest_sig,
            MAX_SIG_BYTES,
            "CDM signature",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
#[path = "download_tests.rs"]
mod tests;
