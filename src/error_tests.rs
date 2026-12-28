use super::*;

#[test]
fn status_and_exception_conversions_roundtrip_known_and_unknown() {
    assert_eq!(DecryptStatus::from_raw(2), DecryptStatus::NoKey);
    assert_eq!(DecryptStatus::from_raw(99), DecryptStatus::Unknown(99));
    assert_eq!(KeyStatus::from_raw(0), KeyStatus::Usable);
    assert_eq!(KeyStatus::from_raw(7), KeyStatus::UsableInFuture);
    assert_eq!(KeyStatus::from_raw(42), KeyStatus::Unknown(42));
    assert_eq!(Exception::from_raw(2), Exception::InvalidStateError);
    assert_eq!(Exception::from_raw(9), Exception::Unknown(9));
    assert_eq!(
        SessionMessageType::from_raw(1),
        SessionMessageType::LicenseRenewal
    );
    assert_eq!(
        SessionMessageType::from_raw(8),
        SessionMessageType::Unknown(8)
    );
}

#[test]
fn rejected_error_formats_details() {
    let err = Error::Rejected {
        exception: Exception::InvalidStateError,
        system_code: 17,
        message: "invalid cert".into(),
    };
    let text = err.to_string();
    assert!(text.contains("InvalidStateError"));
    assert!(text.contains("system_code=17"));
    assert!(text.contains("invalid cert"));
}
