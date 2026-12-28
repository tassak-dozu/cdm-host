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
    assert!(!is_safe_zip_path("C:/evil.so"));
    assert!(!is_safe_zip_path("C:evil.so"));
    assert!(!is_safe_zip_path("good\0evil.so"));
    assert!(!is_safe_zip_path("_platform_specific/../../evil.so"));
}

#[test]
fn ensure_https_is_case_insensitive_and_handles_short_and_utf8() {
    assert!(ensure_https("https://example.com", "test").is_ok());
    assert!(ensure_https("HTTPS://example.com", "test").is_ok());
    assert!(ensure_https("http://example.com", "test").is_err());
    assert!(ensure_https("ht", "test").is_err());
    assert!(ensure_https("üüüüü", "test").is_err());
}

#[test]
fn parse_gmp_manifest_ignores_bad_partial_patch_when_complete_exists() {
    let digest = "ab".repeat(64);
    let xml = format!(
        r#"<?xml version="1.0"?>
<updates>
  <addons>
    <addon id="gmp-widevinecdm" version="4.10.3112.0">
      <patch type="partial" URL="https://example.com/partial.mar" hashFunction="sha256" hashValue="deadbeef" size="not-a-num"/>
      <patch type="COMPLETE" URL="https://edgedl.me.gvt1.com/full.crx3" hashFunction="sha512" hashValue="{digest}" size="4096"/>
    </addon>
  </addons>
</updates>"#
    );
    let addon = parse_gmp_manifest(&xml).unwrap();
    assert_eq!(addon.url, "https://edgedl.me.gvt1.com/full.crx3");
    assert_eq!(addon.size, 4096);
}

#[test]
fn extract_cdm_from_zip_prefers_exact_platform_segment_and_extracts_sig() {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer
            .start_file("foo_platform_specific/linux_x64/libwidevinecdm.so", opts)
            .unwrap();
        writer.write_all(b"decoy").unwrap();
        writer
            .start_file("_platform_specific/linux_x64/libwidevinecdm.so", opts)
            .unwrap();
        writer.write_all(b"real-cdm").unwrap();
        writer
            .start_file("_platform_specific/linux_x64/libwidevinecdm.so.sig", opts)
            .unwrap();
        writer.write_all(b"real-sig").unwrap();
        writer.finish().unwrap();
    }
    let zip_bytes = cursor.into_inner();
    let dir = std::env::temp_dir().join(format!(
        "cdm_host_zip_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("libwidevinecdm.so");
    let dest_sig = dir.join("libwidevinecdm.so.sig");
    let res = extract_cdm_from_zip(
        &zip_bytes,
        "linux_x64",
        "libwidevinecdm.so",
        &dest,
        &dest_sig,
    );
    let cdm_bytes = std::fs::read(&dest).ok();
    let sig_bytes = std::fs::read(&dest_sig).ok();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(res.unwrap());
    assert_eq!(cdm_bytes.as_deref(), Some(b"real-cdm".as_slice()));
    assert_eq!(sig_bytes.as_deref(), Some(b"real-sig".as_slice()));
}
