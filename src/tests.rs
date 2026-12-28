use super::*;

#[test]
fn open_missing_library_fails_with_os_error() {
    let path = Path::new("/nonexistent/libwidevinecdm.so");
    assert!(matches!(CdmHost::open(path), Err(Error::Load { path: p, .. }) if p == path));
}

#[test]
fn init_data_type_and_encryption_scheme_mapping() {
    assert_eq!(InitDataType::Cenc.to_raw(), INIT_DATA_TYPE_CENC);
    assert_eq!(InitDataType::KeyIds.to_raw(), INIT_DATA_TYPE_KEY_IDS);
    assert_eq!(InitDataType::WebM.to_raw(), INIT_DATA_TYPE_WEBM);

    assert_eq!(
        EncryptionScheme::Cenc.to_raw(),
        (ENCRYPTION_SCHEME_CENC, Pattern::default())
    );
    assert_eq!(
        EncryptionScheme::Cbcs {
            crypt_byte_block: 1,
            skip_byte_block: 9,
        }
        .to_raw(),
        (
            ENCRYPTION_SCHEME_CBCS,
            Pattern {
                crypt_byte_block: 1,
                skip_byte_block: 9,
            }
        )
    );
}
