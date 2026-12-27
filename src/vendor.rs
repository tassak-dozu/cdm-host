//! Sourcing a Widevine CDM library for [`CdmHost::install_or_open`](crate::CdmHost::install_or_open).
//!
//! Order of preference:
//! 1. A CDM already present in the target directory.
//! 2. The globally newest dotted-numeric version across all Chromium-family
//!    install roots (including distro-packaged paths on Linux).
//! 3. Only if no Chromium-family CDM exists, secondary app caches and
//!    Firefox/Zen GMP directories.
//! 4. (With the `download` feature) Fetch the official `.crx3` package listed in
//!    Mozilla's GMP update manifest, verify its exact byte size and SHA-512
//!    digest, extract the platform library into a staging file, and rename it
//!    atomically into place.

use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// The CDM library's file name on this OS.
#[cfg(target_os = "macos")]
const SO_NAME: &str = "libwidevinecdm.dylib";
#[cfg(target_os = "windows")]
const SO_NAME: &str = "widevinecdm.dll";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const SO_NAME: &str = "libwidevinecdm.so";

/// The `_platform_specific/<dir>` subdirectory Chromium uses for this target.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PLATFORM_DIR: Option<&str> = Some("linux_x64");
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const PLATFORM_DIR: Option<&str> = Some("linux_arm64");
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const PLATFORM_DIR: Option<&str> = Some("mac_x64");
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const PLATFORM_DIR: Option<&str> = Some("mac_arm64");
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
const PLATFORM_DIR: Option<&str> = Some("win_x64");
#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
const PLATFORM_DIR: Option<&str> = Some("win_arm64");
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
)))]
const PLATFORM_DIR: Option<&str> = None;

/// Mozilla GMP platform token for the `download` feature.
#[cfg(feature = "download")]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("Linux_x86_64-gcc3");
#[cfg(feature = "download")]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const GMP_PLATFORM: Option<&str> = Some("Darwin_aarch64-gcc3");
#[cfg(feature = "download")]
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("Darwin_x86_64-gcc3-u-i386-x86_64");
#[cfg(feature = "download")]
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
const GMP_PLATFORM: Option<&str> = Some("WINNT_x86_64-msvc-x64");
#[cfg(feature = "download")]
#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
const GMP_PLATFORM: Option<&str> = Some("WINNT_aarch64-msvc-aarch64");
#[cfg(feature = "download")]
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
#[cfg(feature = "download")]
const MAX_CRX_BYTES: u64 = 64 * 1024 * 1024;

/// Upper bound on extracted `manifest.json` size inside a `.crx3` (1 MiB).
#[cfg(feature = "download")]
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Ensure the CDM library exists in `dir` and return its path. A leading `~`
/// in `dir` is expanded to the user's home directory.
pub fn ensure(dir: &Path) -> Result<PathBuf> {
    let dir = &expand_tilde(dir);
    let target = dir.join(SO_NAME);
    if target.exists() {
        return Ok(target);
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::io(format!("create CDM dir {}", dir.display()), e))?;

    // 1) copy from a CDM already installed on the system.
    if let Some(src) = locate_system_cdm() {
        std::fs::copy(&src, &target)
            .map_err(|e| Error::io(format!("copy CDM from {}", src.display()), e))?;
        set_executable(&target)?;
        return Ok(target);
    }

    // 2) download from Mozilla GMP manifest -> Google .crx3 CDN.
    #[cfg(feature = "download")]
    {
        download_into(dir, &target)?;
        Ok(target)
    }
    #[cfg(not(feature = "download"))]
    Err(Error::NoCdmFound)
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(path, perms)
            .map_err(|e| Error::io(format!("chmod 0755 {}", path.display()), e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Expand a leading `~` (alone or as `~/...`) to `$HOME` (or `%USERPROFILE%`).
fn expand_tilde(path: &Path) -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    expand_tilde_with(path, home)
}

fn expand_tilde_with(path: &Path, home: Option<PathBuf>) -> PathBuf {
    let Some(home) = home else {
        return path.to_path_buf();
    };
    match path.strip_prefix("~") {
        Ok(rest) if rest.as_os_str().is_empty() => home,
        Ok(rest) => home.join(rest),
        Err(_) => path.to_path_buf(),
    }
}

/// Find an existing Widevine CDM on the system.
///
/// Honours `$WIDEVINE_CDM` first (a direct path to the library file or a
/// `WidevineCdm` root). Next scans all Chromium-family roots and picks the
/// **globally newest** dotted-numeric version across them. Only falls back to
/// secondary app caches and Firefox/Zen GMP directories if no Chromium-family
/// CDM exists.
pub fn locate_system_cdm() -> Option<PathBuf> {
    let platform = PLATFORM_DIR?;
    if let Ok(p) = std::env::var("WIDEVINE_CDM") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
        if let Some(found) = newest_in_roots(&[p], platform, SO_NAME) {
            return Some(found);
        }
    }

    let (primary, secondary) = discovery_roots();
    newest_in_roots(&primary, platform, SO_NAME)
        .or_else(|| newest_in_roots(&secondary, platform, SO_NAME))
}

fn discovery_roots() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let config_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        let cache_home = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".cache")));

        if let Some(cfg) = &config_home {
            for rel in [
                "BraveSoftware/Brave-Browser/WidevineCdm",
                "google-chrome/WidevineCdm",
                "chromium/WidevineCdm",
                "vivaldi/WidevineCdm",
                "microsoft-edge/WidevineCdm",
                "opera/WidevineCdm",
            ] {
                primary.push(cfg.join(rel));
            }
            secondary.push(cfg.join("discord/WidevineCdm"));
            collect_profile_gmp_roots(&cfg.join("zen"), &mut secondary);
        }
        for abs in [
            "/usr/lib/chromium/WidevineCdm",
            "/usr/lib64/chromium-browser/WidevineCdm",
            "/usr/lib/chromium-browser/WidevineCdm",
            "/opt/google/chrome/WidevineCdm",
            "/opt/brave.com/brave/WidevineCdm",
            "/opt/vivaldi/WidevineCdm",
            "/opt/microsoft/msedge/WidevineCdm",
        ] {
            primary.push(PathBuf::from(abs));
        }

        if let Some(cache) = &cache_home {
            secondary.push(cache.join("spotify/WidevineCdm"));
        }
        if let Some(h) = &home {
            collect_profile_gmp_roots(&h.join(".mozilla/firefox"), &mut secondary);
            collect_profile_gmp_roots(
                &h.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
                &mut secondary,
            );
            collect_profile_gmp_roots(&h.join(".var/app/app.zen_browser.zen/.zen"), &mut secondary);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let support = home.join("Library/Application Support");
            for rel in [
                "Google/Chrome/WidevineCdm",
                "BraveSoftware/Brave-Browser/WidevineCdm",
                "Chromium/WidevineCdm",
                "Vivaldi/WidevineCdm",
                "Microsoft Edge/WidevineCdm",
                "com.operasoftware.Opera/WidevineCdm",
            ] {
                primary.push(support.join(rel));
            }
            collect_profile_gmp_roots(&support.join("Firefox/Profiles"), &mut secondary);
            collect_profile_gmp_roots(&support.join("zen/Profiles"), &mut secondary);
            secondary.push(home.join("Library/Caches/com.spotify.client/WidevineCdm"));
            secondary.push(support.join("discord/WidevineCdm"));
        }
        for abs in [
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Libraries/WidevineCdm",
            "/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Libraries/WidevineCdm",
            "/Applications/Chromium.app/Contents/Frameworks/Chromium Framework.framework/Libraries/WidevineCdm",
            "/Applications/Microsoft Edge.app/Contents/Frameworks/Microsoft Edge Framework.framework/Libraries/WidevineCdm",
        ] {
            primary.push(PathBuf::from(abs));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            for rel in [
                "Google/Chrome/User Data/WidevineCdm",
                "BraveSoftware/Brave-Browser/User Data/WidevineCdm",
                "Chromium/User Data/WidevineCdm",
                "Vivaldi/User Data/WidevineCdm",
                "Microsoft/Edge/User Data/WidevineCdm",
            ] {
                primary.push(local.join(rel));
            }
            secondary.push(local.join("Spotify/WidevineCdm"));
        }
        if let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) {
            primary.push(roaming.join("Opera Software/Opera Stable/WidevineCdm"));
            collect_profile_gmp_roots(&roaming.join("Mozilla/Firefox/Profiles"), &mut secondary);
            collect_profile_gmp_roots(&roaming.join("zen/Profiles"), &mut secondary);
            secondary.push(roaming.join("discord/WidevineCdm"));
        }
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                for rel in [
                    "Google/Chrome/Application",
                    "BraveSoftware/Brave-Browser/Application",
                    "Microsoft/Edge/Application",
                ] {
                    let app = base.join(rel);
                    primary.push(app.join("WidevineCdm"));
                    if let Ok(entries) = std::fs::read_dir(&app) {
                        for entry in entries.flatten() {
                            let child = entry.path().join("WidevineCdm");
                            if child.is_dir() {
                                primary.push(child);
                            }
                        }
                    }
                }
            }
        }
    }

    (primary, secondary)
}

fn collect_profile_gmp_roots(profiles_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(profiles_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let gmp = entry.path().join("gmp-widevinecdm");
        if gmp.is_dir() {
            out.push(gmp);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    version: Option<Vec<u64>>,
    path: PathBuf,
}

/// Return the globally newest CDM binary across all `roots`.
///
/// Supports three directory layouts:
/// * `<root>/<version>/_platform_specific/<platform>/<so_name>` (Chromium user data)
/// * `<root>/_platform_specific/<platform>/<so_name>` (distro packages; version read from `manifest.json`)
/// * `<root>/<version>/<so_name>` (Firefox/Zen GMP)
fn newest_in_roots(roots: &[PathBuf], platform: &str, so_name: &str) -> Option<PathBuf> {
    let mut best: Option<Candidate> = None;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        // Direct (unversioned) layout with optional manifest.json version.
        let direct = root.join("_platform_specific").join(platform).join(so_name);
        if direct.is_file() {
            let version = read_manifest_version(&root.join("manifest.json"));
            update_best(
                &mut best,
                Candidate {
                    version,
                    path: direct,
                },
            );
        }

        // Versioned subdirectories.
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let chromium_path = dir.join("_platform_specific").join(platform).join(so_name);
            let flat_path = dir.join(so_name);
            let found = if chromium_path.is_file() {
                Some(chromium_path)
            } else if flat_path.is_file() {
                Some(flat_path)
            } else {
                None
            };
            if let Some(path) = found {
                let version =
                    version_key(&dir).or_else(|| read_manifest_version(&dir.join("manifest.json")));
                update_best(&mut best, Candidate { version, path });
            }
        }
    }
    best.map(|c| c.path)
}

fn update_best(best: &mut Option<Candidate>, cand: Candidate) {
    let replace = match best {
        None => true,
        Some(cur) => (&cand.version, &cand.path) > (&cur.version, &cur.path),
    };
    if replace {
        *best = Some(cand);
    }
}

fn read_manifest_version(manifest_path: &Path) -> Option<Vec<u64>> {
    let text = std::fs::read_to_string(manifest_path).ok()?;
    let ver = parse_manifest_version_minimal(&text)?;
    parse_dotted_version(&ver)
}

fn parse_manifest_version_minimal(text: &str) -> Option<String> {
    let key = "\"version\"";
    let mut rest = text;
    while let Some(idx) = rest.find(key) {
        let after_key = rest[idx + key.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if let Some(after_quote) = after_ws.strip_prefix('"') {
                let end = after_quote.find('"')?;
                return Some(after_quote[..end].to_string());
            }
        }
        rest = &rest[idx + key.len()..];
    }
    None
}

fn version_key(path: &Path) -> Option<Vec<u64>> {
    parse_dotted_version(path.file_name()?.to_str()?)
}

fn parse_dotted_version(s: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = s.split('.').map(|part| part.parse().ok()).collect();
    parts.filter(|p| !p.is_empty())
}

// ---------------------------------------------------------------------------
// SHA-512 verified Mozilla GMP -> Google .crx3 downloader (`download` feature)
// ---------------------------------------------------------------------------

#[cfg(feature = "download")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct GmpAddon {
    version: String,
    url: String,
    sha512_hex: String,
    size: u64,
}

#[cfg(feature = "download")]
fn download_into(dir: &Path, target: &Path) -> Result<()> {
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
        "https://aus5.mozilla.org/update/3/GMP/140.0/20250801000000/{gmp_platform}/en-US/release/default/default/default/update.xml"
    );
    let xml = fetch_text(&manifest_url, "fetch Mozilla GMP manifest")?;
    let addon = parse_gmp_manifest(&xml)?;

    let crx = fetch_bounded(&addon.url, addon.size, "download Widevine .crx3 package")?;
    verify_crx_digest(&crx, addon.size, &addon.sha512_hex)?;

    let zip_bytes = strip_crx3_header(&crx)?;
    let safe_version = sanitize_version(&addon.version);
    let staging_dir = dir.join(format!(".{safe_version}.part"));
    let _ = std::fs::remove_dir_all(&staging_dir);
    std::fs::create_dir_all(&staging_dir)
        .map_err(|e| Error::io(format!("create staging dir {}", staging_dir.display()), e))?;

    let staged_file = staging_dir.join(SO_NAME);
    let extract_res = extract_cdm_from_zip(zip_bytes, platform_dir, SO_NAME, &staged_file);
    if let Err(err) = extract_res {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    if let Err(err) = set_executable(&staged_file) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    if let Err(e) = std::fs::rename(&staged_file, target) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(Error::io(
            format!("move staged CDM into {}", target.display()),
            e,
        ));
    }
    let _ = std::fs::remove_dir_all(&staging_dir);
    Ok(())
}

#[cfg(feature = "download")]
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

#[cfg(feature = "download")]
fn fetch_text(url: &str, context: &'static str) -> Result<String> {
    let resp = ureq::get(url).call().map_err(|e| Error::Download {
        context,
        source: e.into(),
    })?;
    let mut body = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(resp.into_reader(), MAX_MANIFEST_BYTES + 1),
        &mut body,
    )
    .map_err(|e| Error::io(context, e))?;
    if body.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(Error::Package("GMP manifest exceeded size limit".into()));
    }
    Ok(body)
}

#[cfg(feature = "download")]
fn fetch_bounded(url: &str, expected_size: u64, context: &'static str) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        return Err(Error::Package("refusing non-HTTPS CDM download URL".into()));
    }
    if expected_size == 0 || expected_size > MAX_CRX_BYTES {
        return Err(Error::Package(format!(
            "unexpected CDM archive size {expected_size}"
        )));
    }
    let resp = ureq::get(url).call().map_err(|e| Error::Download {
        context,
        source: e.into(),
    })?;
    let mut bytes = Vec::with_capacity(expected_size.min(MAX_CRX_BYTES) as usize);
    std::io::Read::read_to_end(
        &mut std::io::Read::take(resp.into_reader(), MAX_CRX_BYTES + 1),
        &mut bytes,
    )
    .map_err(|e| Error::io(context, e))?;
    if bytes.len() as u64 > MAX_CRX_BYTES {
        return Err(Error::Package("CDM package exceeded maximum size".into()));
    }
    Ok(bytes)
}

#[cfg(feature = "download")]
fn parse_gmp_manifest(xml: &str) -> Result<GmpAddon> {
    use quick_xml::events::{BytesStart, Event};
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_widevine = false;
    let mut version: Option<String> = None;
    let mut url: Option<String> = None;
    let mut sha512_hex: Option<String> = None;
    let mut size: Option<u64> = None;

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

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if e.name().as_ref() == "addon" {
                    let id = read_attr(&e, "id")?;
                    if id.as_deref() == Some("gmp-widevinecdm") {
                        in_widevine = true;
                        version = read_attr(&e, "version")?;
                        url = read_attr(&e, "URL")?;
                        if let Some(hf) = read_attr(&e, "hashFunction")? {
                            if !hf.eq_ignore_ascii_case("sha512") {
                                return Err(Error::Package(format!(
                                    "unsupported hashFunction: {hf}"
                                )));
                            }
                        }
                        sha512_hex = read_attr(&e, "hashValue")?;
                        if let Some(sz) = read_attr(&e, "size")? {
                            size = Some(
                                sz.parse::<u64>()
                                    .map_err(|_| Error::Package("invalid addon size".into()))?,
                            );
                        }
                    }
                } else if in_widevine && e.name().as_ref() == "patch" {
                    let kind = read_attr(&e, "type")?;
                    if kind.as_deref() == Some("complete") || url.is_none() {
                        if let Some(hf) = read_attr(&e, "hashFunction")? {
                            if !hf.eq_ignore_ascii_case("sha512") {
                                return Err(Error::Package(format!(
                                    "unsupported hashFunction: {hf}"
                                )));
                            }
                        }
                        url = read_attr(&e, "URL")?.or(url);
                        sha512_hex = read_attr(&e, "hashValue")?.or(sha512_hex);
                        if let Some(sz) = read_attr(&e, "size")? {
                            size = Some(
                                sz.parse::<u64>()
                                    .map_err(|_| Error::Package("invalid patch size".into()))?,
                            );
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) if in_widevine && e.name().as_ref() == "patch" => {
                let kind = read_attr(&e, "type")?;
                if kind.as_deref() == Some("complete") || url.is_none() {
                    if let Some(hf) = read_attr(&e, "hashFunction")? {
                        if !hf.eq_ignore_ascii_case("sha512") {
                            return Err(Error::Package(format!("unsupported hashFunction: {hf}")));
                        }
                    }
                    url = read_attr(&e, "URL")?.or(url);
                    sha512_hex = read_attr(&e, "hashValue")?.or(sha512_hex);
                    if let Some(sz) = read_attr(&e, "size")? {
                        size = Some(
                            sz.parse::<u64>()
                                .map_err(|_| Error::Package("invalid patch size".into()))?,
                        );
                    }
                }
            }
            Ok(Event::Empty(e)) if e.name().as_ref() == "addon" => {
                let id = read_attr(&e, "id")?;
                if id.as_deref() == Some("gmp-widevinecdm") {
                    version = read_attr(&e, "version")?;
                    url = read_attr(&e, "URL")?;
                    if let Some(hf) = read_attr(&e, "hashFunction")? {
                        if !hf.eq_ignore_ascii_case("sha512") {
                            return Err(Error::Package(format!("unsupported hashFunction: {hf}")));
                        }
                    }
                    sha512_hex = read_attr(&e, "hashValue")?;
                    if let Some(sz) = read_attr(&e, "size")? {
                        size = Some(
                            sz.parse::<u64>()
                                .map_err(|_| Error::Package("invalid addon size".into()))?,
                        );
                    }
                }
            }
            Ok(Event::End(e)) if e.name().as_ref() == "addon" => {
                in_widevine = false;
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(Error::Package(format!("invalid GMP XML: {err}"))),
            _ => {}
        }
        buf.clear();
    }

    let url = url.ok_or_else(|| Error::Package("no gmp-widevinecdm URL in GMP XML".into()))?;
    if !url.starts_with("https://") {
        return Err(Error::Package("GMP URL is not HTTPS".into()));
    }
    let sha512_hex =
        sha512_hex.ok_or_else(|| Error::Package("no SHA-512 hash in GMP XML".into()))?;
    if sha512_hex.len() != 128 || !sha512_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Package(
            "invalid SHA-512 hex digest in GMP XML".into(),
        ));
    }
    let size = size.ok_or_else(|| Error::Package("no package size in GMP XML".into()))?;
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

#[cfg(feature = "download")]
fn verify_crx_digest(bytes: &[u8], expected_size: u64, expected_sha512_hex: &str) -> Result<()> {
    use sha2::{Digest, Sha512};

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

#[cfg(feature = "download")]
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
#[cfg(feature = "download")]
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

#[cfg(feature = "download")]
fn is_safe_zip_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    let normalized = name.replace('\\', "/");
    !normalized.split('/').any(|seg| seg == "..")
}

#[cfg(feature = "download")]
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

#[cfg(feature = "download")]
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
        std::io::Read::read_to_string(
            &mut std::io::Read::take(manifest_file, MAX_MANIFEST_BYTES),
            &mut manifest_text,
        )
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
    let mut entry = archive
        .by_index(idx)
        .map_err(|e| Error::Package(format!("open CDM zip entry: {e}")))?;
    let mut out = std::fs::File::create(dest_file)
        .map_err(|e| Error::io(format!("create {}", dest_file.display()), e))?;
    std::io::copy(&mut entry, &mut out).map_err(|e| Error::io("extract CDM binary", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Option<PathBuf> {
        Some(PathBuf::from("/home/u"))
    }

    #[test]
    fn tilde_alone_is_home() {
        assert_eq!(
            expand_tilde_with(Path::new("~"), home()),
            Path::new("/home/u")
        );
    }

    #[test]
    fn tilde_slash_joins_home() {
        assert_eq!(
            expand_tilde_with(Path::new("~/.local/share/cdm"), home()),
            Path::new("/home/u/.local/share/cdm")
        );
    }

    #[test]
    fn other_paths_are_unchanged() {
        for p in ["~user/cdm", "/opt/~/cdm", "cdm/~", "./~"] {
            assert_eq!(expand_tilde_with(Path::new(p), home()), Path::new(p));
        }
    }

    #[test]
    fn tilde_without_home_is_unchanged() {
        assert_eq!(
            expand_tilde_with(Path::new("~/cdm"), None),
            Path::new("~/cdm")
        );
    }

    #[test]
    fn parse_dotted_version_sorts_numerically() {
        let mut v = [
            parse_dotted_version("4.10.2830.0"),
            parse_dotted_version("4.9.0.0"),
            parse_dotted_version("4.10.1679.0"),
            parse_dotted_version("10.0.0.0"),
        ];
        v.sort();
        assert_eq!(
            v,
            [
                Some(vec![4, 9, 0, 0]),
                Some(vec![4, 10, 1679, 0]),
                Some(vec![4, 10, 2830, 0]),
                Some(vec![10, 0, 0, 0]),
            ]
        );
    }

    #[test]
    fn newest_in_roots_picks_globally_newest_across_roots() {
        let base = std::env::temp_dir().join(format!(
            "cdm_host_vendor_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        let old_dir = root_a.join("4.10.2934.0/_platform_specific/linux_x64");
        let new_dir = root_b.join("4.10.3112.0/_platform_specific/linux_x64");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        let old_so = old_dir.join("libwidevinecdm.so");
        let new_so = new_dir.join("libwidevinecdm.so");
        std::fs::write(&old_so, b"old").unwrap();
        std::fs::write(&new_so, b"new").unwrap();

        let picked = newest_in_roots(&[root_a, root_b], "linux_x64", "libwidevinecdm.so");
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(picked, Some(new_so));
    }

    #[test]
    fn newest_in_roots_reads_manifest_version_for_unversioned_distro_layout() {
        let base = std::env::temp_dir().join(format!(
            "cdm_host_distro_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_distro = base.join("distro");
        let root_old = base.join("old");
        let distro_so_dir = root_distro.join("_platform_specific/linux_x64");
        let old_so_dir = root_old.join("4.10.2934.0/_platform_specific/linux_x64");
        std::fs::create_dir_all(&distro_so_dir).unwrap();
        std::fs::create_dir_all(&old_so_dir).unwrap();
        std::fs::write(
            root_distro.join("manifest.json"),
            r#"{"name":"Widevine","version":"4.10.3112.0"}"#,
        )
        .unwrap();
        let distro_so = distro_so_dir.join("libwidevinecdm.so");
        std::fs::write(&distro_so, b"distro").unwrap();
        std::fs::write(old_so_dir.join("libwidevinecdm.so"), b"old").unwrap();

        let picked = newest_in_roots(&[root_old, root_distro], "linux_x64", "libwidevinecdm.so");
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(picked, Some(distro_so));
    }

    #[test]
    fn newest_in_missing_root_is_none() {
        assert_eq!(
            newest_in_roots(
                &[PathBuf::from("/nonexistent/WidevineCdm")],
                "linux_x64",
                "libwidevinecdm.so"
            ),
            None
        );
    }

    #[cfg(feature = "download")]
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

    #[cfg(feature = "download")]
    #[test]
    fn verify_crx_digest_accepts_match_and_rejects_mismatch() {
        use sha2::{Digest, Sha512};

        let payload = b"widevine-crx-bytes";
        let expected = bytes_to_hex_lower(&Sha512::digest(payload));
        assert!(verify_crx_digest(payload, payload.len() as u64, &expected).is_ok());
        assert!(verify_crx_digest(payload, payload.len() as u64 + 1, &expected).is_err());
        let bad = "00".repeat(64);
        assert!(verify_crx_digest(payload, payload.len() as u64, &bad).is_err());
    }

    #[cfg(feature = "download")]
    #[test]
    fn strip_crx3_header_validates_magic_version_and_bounds() {
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&3u32.to_le_bytes());
        crx.extend_from_slice(&4u32.to_le_bytes());
        crx.extend_from_slice(&[1, 2, 3, 4]); // header
        crx.extend_from_slice(b"PK\x03\x04zip");
        assert_eq!(strip_crx3_header(&crx).unwrap(), b"PK\x03\x04zip");

        assert!(strip_crx3_header(b"Cr24").is_err());
        assert!(strip_crx3_header(b"NOPE\x03\x00\x00\x00\x00\x00\x00\x00data").is_err());
        assert!(strip_crx3_header(b"Cr24\x02\x00\x00\x00\x00\x00\x00\x00data").is_err());
        assert!(strip_crx3_header(b"Cr24\x03\x00\x00\x00\x99\x00\x00\x00data").is_err());
    }

    #[cfg(feature = "download")]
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

    #[cfg(feature = "download")]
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
