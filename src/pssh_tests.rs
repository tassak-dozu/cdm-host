use super::*;

#[test]
fn unwrap_service_certificate_extracts_field_2_for_type_5() {
    let inner = b"fake-signed-drm-cert";
    let mut msg = vec![0x08, 0x05, 0x12, inner.len() as u8];
    msg.extend_from_slice(inner);
    assert_eq!(unwrap_service_certificate(&msg), Some(&inner[..]));
}

#[test]
fn unwrap_service_certificate_handles_reversed_field_order_and_extra_fields() {
    let inner = b"cert-bytes";
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x12, inner.len() as u8]);
    msg.extend_from_slice(inner);
    msg.extend_from_slice(&[0x1a, 0x02, b's', b'g']); // field 3 signature
    msg.extend_from_slice(&[0x0d, 1, 2, 3, 4]); // 32-bit fixed field
    msg.extend_from_slice(&[0x21, 1, 2, 3, 4, 5, 6, 7, 8]); // 64-bit fixed field
    msg.extend_from_slice(&[0x08, 0x05]); // field 1 = 5
    assert_eq!(unwrap_service_certificate(&msg), Some(&inner[..]));
}

#[test]
fn unwrap_service_certificate_rejects_wrong_type_raw_and_malformed() {
    let wrong_type = [0x08, 0x02, 0x12, 0x03, b'a', b'b', b'c'];
    assert_eq!(unwrap_service_certificate(&wrong_type), None);

    let raw_cert = [0x0a, 0x04, 0x08, 0x03, 0x12, 0x00];
    assert_eq!(unwrap_service_certificate(&raw_cert), None);

    let truncated_len = [0x08, 0x05, 0x12, 0x10, 0x01, 0x02];
    assert_eq!(unwrap_service_certificate(&truncated_len), None);

    let missing_body = [0x08, 0x05];
    assert_eq!(unwrap_service_certificate(&missing_body), None);

    let empty_body = [0x08, 0x05, 0x12, 0x00];
    assert_eq!(unwrap_service_certificate(&empty_body), None);

    let bad_wire_type = [0x0b, 0x00];
    assert_eq!(unwrap_service_certificate(&bad_wire_type), None);
}

#[test]
fn build_pssh_encodes_short_and_multi_key_ids() {
    let kid = [0xab; 16];
    let pssh = build_pssh(&kid);
    assert_eq!(pssh.len(), 50);
    assert_eq!(u32::from_be_bytes(pssh[0..4].try_into().unwrap()), 50);
    assert_eq!(&pssh[4..8], b"pssh");
    assert_eq!(&pssh[8..12], &[0, 0, 0, 0]);
    assert_eq!(&pssh[12..28], &WIDEVINE_SYSTEM_ID);
    assert_eq!(u32::from_be_bytes(pssh[28..32].try_into().unwrap()), 18);
    assert_eq!(&pssh[32..34], &[0x12, 16]);
    assert_eq!(&pssh[34..50], &kid);

    let kid2 = [0xcd; 16];
    let multi = build_pssh_multi(&[&kid, &kid2]).unwrap();
    assert_eq!(multi.len(), 68);
    assert_eq!(u32::from_be_bytes(multi[28..32].try_into().unwrap()), 36);
    assert_eq!(&multi[32..34], &[0x12, 16]);
    assert_eq!(&multi[34..50], &kid);
    assert_eq!(&multi[50..52], &[0x12, 16]);
    assert_eq!(&multi[52..68], &kid2);
}

#[test]
fn unwrap_service_certificate_rejects_overflowing_varint() {
    // 10-byte varint with bit 1 set on the 10th byte (exceeds u64::MAX).
    let mut overflow = vec![0x08];
    overflow.extend_from_slice(&[0x80; 9]);
    overflow.push(0x02);
    assert_eq!(unwrap_service_certificate(&overflow), None);
}

#[test]
fn build_pssh_encodes_multi_byte_varint_key_id() {
    let kid = vec![0x42u8; 130];
    let pssh = build_pssh(&kid);
    let expected_data_len = 1 + 2 + 130; // tag + 2-byte varint + kid
    assert_eq!(pssh.len(), 32 + expected_data_len);
    assert_eq!(
        u32::from_be_bytes(pssh[0..4].try_into().unwrap()) as usize,
        pssh.len()
    );
    assert_eq!(
        u32::from_be_bytes(pssh[28..32].try_into().unwrap()) as usize,
        expected_data_len
    );
    assert_eq!(&pssh[32..35], &[0x12, 0x82, 0x01]);
    assert_eq!(&pssh[35..], kid.as_slice());
}
