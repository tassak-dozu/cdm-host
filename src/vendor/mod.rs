//! Sourcing a Widevine CDM library for [`CdmHost::install_or_open`](crate::CdmHost::install_or_open).
//!
//! Order of preference:
//! 1. A CDM already present in the target directory.
//! 2. The globally newest dotted-numeric version across all Chromium-family
//!    install roots (including distro, Flatpak, and Snap paths on Linux).
//! 3. Only if no Chromium-family CDM exists, secondary app caches and
//!    Firefox/Zen GMP directories.
//! 4. (With the `download` feature) Fetch the official `.crx3` package listed in
//!    Mozilla's GMP update manifest, verify its exact byte size and SHA-512
//!    digest, extract the platform library into a staging file, and rename it
//!    atomically into place.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{Error, Result};

#[cfg(feature = "download")]
mod download;

static NEXT_STAGE_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) fn next_stage_suffix() -> String {
    let seq = NEXT_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    format!("{}.{seq}", std::process::id())
}

fn is_nonempty_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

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

/// Ensure the CDM library exists in `dir` and return its path. A leading `~`
/// in `dir` is expanded to the user's home directory.
pub fn ensure(dir: &Path) -> Result<PathBuf> {
    let dir = &expand_tilde(dir);
    let target = dir.join(SO_NAME);
    if is_nonempty_file(&target) {
        return Ok(target);
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::io(format!("create CDM dir {}", dir.display()), e))?;

    // 1) atomically copy from a CDM already installed on the system.
    if let Some(src) = locate_system_cdm() {
        copy_atomic(&src, dir, &target)?;
        return Ok(target);
    }

    // 2) download from Mozilla GMP manifest -> Google .crx3 CDN.
    #[cfg(feature = "download")]
    {
        download::download_into(dir, &target)?;
        Ok(target)
    }
    #[cfg(not(feature = "download"))]
    Err(Error::NoCdmFound)
}

fn copy_atomic(src: &Path, dir: &Path, target: &Path) -> Result<()> {
    let staged = dir.join(format!(".{SO_NAME}.{}.part", next_stage_suffix()));
    let res = (|| {
        std::fs::copy(src, &staged)
            .map_err(|e| Error::io(format!("copy CDM from {}", src.display()), e))?;
        set_executable(&staged)?;
        std::fs::rename(&staged, target)
            .map_err(|e| Error::io(format!("move staged CDM into {}", target.display()), e))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    res
}

pub(crate) fn set_executable(path: &Path) -> Result<()> {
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
    if let Some(raw) = std::env::var_os("WIDEVINE_CDM") {
        if !raw.is_empty() {
            let p = PathBuf::from(raw);
            if is_nonempty_file(&p) {
                return Some(p);
            }
            if let Some(found) = newest_in_roots(&[p], platform, SO_NAME) {
                return Some(found);
            }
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
            for rel in [
                ".var/app/com.google.Chrome/config/google-chrome/WidevineCdm",
                ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/WidevineCdm",
                ".var/app/org.chromium.Chromium/config/chromium/WidevineCdm",
                ".var/app/com.microsoft.Edge/config/microsoft-edge/WidevineCdm",
                ".var/app/com.vivaldi.Vivaldi/config/vivaldi/WidevineCdm",
                "snap/chromium/common/chromium/WidevineCdm",
                "snap/brave/current/.config/BraveSoftware/Brave-Browser/WidevineCdm",
            ] {
                primary.push(h.join(rel));
            }
            for rel in [
                ".var/app/com.discordapp.Discord/config/discord/WidevineCdm",
                ".var/app/com.spotify.Client/cache/spotify/WidevineCdm",
                "snap/spotify/common/.cache/spotify/WidevineCdm",
            ] {
                secondary.push(h.join(rel));
            }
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
        let direct = root.join("_platform_specific").join(platform).join(so_name);
        if is_nonempty_file(&direct) {
            let version = read_manifest_version(&root.join("manifest.json"));
            update_best(
                &mut best,
                Candidate {
                    version,
                    path: direct,
                },
            );
        }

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
            let found = if is_nonempty_file(&chromium_path) {
                Some(chromium_path)
            } else if is_nonempty_file(&flat_path) {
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
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut expect_value_for_version = false;

    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                expect_value_for_version = false;
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                expect_value_for_version = false;
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let (s, next) = parse_json_string(text, i)?;
                i = next;
                if depth == 1 {
                    if expect_value_for_version {
                        return Some(s);
                    }
                    let rest = text[i..].trim_start();
                    if s == "version" && rest.starts_with(':') {
                        expect_value_for_version = true;
                        i += text[i..].len() - rest.len() + 1;
                        continue;
                    }
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            _ => {
                expect_value_for_version = false;
                let step = text[i..].chars().next()?.len_utf8();
                i += step;
            }
        }
    }
    None
}

fn parse_json_string(text: &str, start_quote: usize) -> Option<(String, usize)> {
    let mut chars = text[start_quote + 1..].char_indices();
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, start_quote + 1 + idx + 1)),
            '\\' => {
                let (_, esc) = chars.next()?;
                out.push(esc);
            }
            other => out.push(other),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Option<PathBuf> {
        Some(PathBuf::from("/home/u"))
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "cdm_host_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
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
        let base = temp_test_dir("vendor_test");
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
        let base = temp_test_dir("distro_test");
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
    fn parse_manifest_version_minimal_ignores_nested_version() {
        let json = r#"{"meta":{"version":"0.0.1"},"name":"Widevine","version":"4.10.3112.0"}"#;
        assert_eq!(
            parse_manifest_version_minimal(json).as_deref(),
            Some("4.10.3112.0")
        );
    }

    #[test]
    fn parse_manifest_version_minimal_handles_object_value_and_non_ascii() {
        let obj_ver = r#"{"version":{"major":4},"name":"Widevine"}"#;
        assert_eq!(parse_manifest_version_minimal(obj_ver), None);

        let non_ascii = r#"/* üöç */ {"name":"Widevine","version":"4.10.3112.0"}"#;
        assert_eq!(
            parse_manifest_version_minimal(non_ascii).as_deref(),
            Some("4.10.3112.0")
        );
    }

    #[test]
    fn is_nonempty_file_rejects_empty_and_dir() {
        let base = temp_test_dir("nonempty");
        std::fs::create_dir_all(&base).unwrap();
        let empty = base.join("empty.so");
        let full = base.join("full.so");
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(&full, b"x").unwrap();

        assert!(!is_nonempty_file(&base));
        assert!(!is_nonempty_file(&empty));
        assert!(is_nonempty_file(&full));
        let _ = std::fs::remove_dir_all(&base);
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
}
