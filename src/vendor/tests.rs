use super::*;

fn home() -> Option<PathBuf> {
    Some(PathBuf::from("/home/u"))
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_test_dir(tag: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!(
        "cdm_host_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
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
    let root_a = base.0.join("root_a");
    let root_b = base.0.join("root_b");
    let old_dir = root_a.join("4.10.2934.0/_platform_specific/linux_x64");
    let new_dir = root_b.join("4.10.3112.0/_platform_specific/linux_x64");
    std::fs::create_dir_all(&old_dir).unwrap();
    std::fs::create_dir_all(&new_dir).unwrap();
    let old_so = old_dir.join("libwidevinecdm.so");
    let new_so = new_dir.join("libwidevinecdm.so");
    std::fs::write(&old_so, b"old").unwrap();
    std::fs::write(&new_so, b"new").unwrap();

    let picked = newest_in_roots(&[root_a, root_b], "linux_x64", "libwidevinecdm.so");
    assert_eq!(picked, Some(new_so));
}

#[test]
fn newest_in_roots_reads_manifest_version_for_unversioned_distro_layout() {
    let base = temp_test_dir("distro_test");
    let root_distro = base.0.join("distro");
    let root_old = base.0.join("old");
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
fn parse_manifest_version_minimal_decodes_unicode_escapes() {
    let escaped = r#"{"version":"\u0034.10.3112.0"}"#;
    assert_eq!(
        parse_manifest_version_minimal(escaped).as_deref(),
        Some("4.10.3112.0")
    );
}

#[test]
fn parse_dotted_version_rejects_signs() {
    assert_eq!(parse_dotted_version("+4.+10.0.0"), None);
    assert_eq!(parse_dotted_version("4.-10.0.0"), None);
    assert_eq!(parse_dotted_version("4..0"), None);
}

#[test]
fn copy_atomic_copies_companion_sig_when_present() {
    let src_dir = temp_test_dir("copy_src");
    let dst_dir = temp_test_dir("copy_dst");
    let src_so = src_dir.0.join(SO_NAME);
    let src_sig = src_dir.0.join(format!("{SO_NAME}.sig"));
    std::fs::write(&src_so, b"cdm-binary").unwrap();
    std::fs::write(&src_sig, b"cdm-signature").unwrap();

    let target = dst_dir.0.join(SO_NAME);
    copy_atomic(&src_so, &dst_dir.0, &target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"cdm-binary");
    assert_eq!(
        std::fs::read(dst_dir.0.join(format!("{SO_NAME}.sig"))).unwrap(),
        b"cdm-signature"
    );
}

#[test]
fn is_nonempty_file_rejects_empty_and_dir() {
    let base = temp_test_dir("nonempty");
    let empty = base.0.join("empty.so");
    let full = base.0.join("full.so");
    std::fs::write(&empty, b"").unwrap();
    std::fs::write(&full, b"x").unwrap();

    assert!(!is_nonempty_file(&base.0));
    assert!(!is_nonempty_file(&empty));
    assert!(is_nonempty_file(&full));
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
