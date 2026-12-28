//! Pure-Rust Widevine service certificate unwrapping and ISO BMFF `pssh` box builders.

use crate::error::{Error, Result};

/// Standard Widevine system ID (UUID `edef8ba9-79d6-4ace-a3c8-27dcd51d21ed`).
pub const WIDEVINE_SYSTEM_ID: [u8; 16] = [
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
];

/// Widevine `SignedMessage::MessageType::SERVICE_CERTIFICATE`.
const SIGNED_MESSAGE_SERVICE_CERT: u64 = 5;

/// Unwrap the inner `SignedDrmCertificate` (field 2) from a Widevine
/// `SignedMessage` whose field 1 (`type`) equals `5` (`SERVICE_CERTIFICATE`).
///
/// Returns `None` if `bytes` is not a well-formed `SERVICE_CERTIFICATE`
/// `SignedMessage` (for example, if it is already a raw certificate).
pub fn unwrap_service_certificate(bytes: &[u8]) -> Option<&[u8]> {
    let mut pos = 0usize;
    let mut msg_type: Option<u64> = None;
    let mut msg_body: Option<&[u8]> = None;

    while pos < bytes.len() {
        let tag = read_varint(bytes, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 {
            return None;
        }
        match wire_type {
            // Varint
            0 => {
                let value = read_varint(bytes, &mut pos)?;
                if field_number == 1 {
                    msg_type = Some(value);
                }
            }
            // 64-bit fixed
            1 => {
                pos = pos.checked_add(8)?;
                if pos > bytes.len() {
                    return None;
                }
            }
            // Length-delimited
            2 => {
                let len = usize::try_from(read_varint(bytes, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > bytes.len() {
                    return None;
                }
                if field_number == 2 {
                    msg_body = Some(&bytes[pos..end]);
                }
                pos = end;
            }
            // 32-bit fixed
            5 => {
                pos = pos.checked_add(4)?;
                if pos > bytes.len() {
                    return None;
                }
            }
            // Deprecated groups (3, 4) or invalid wire types (6, 7)
            _ => return None,
        }
    }

    if msg_type == Some(SIGNED_MESSAGE_SERVICE_CERT) {
        msg_body
    } else {
        None
    }
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        // On the 10th byte of a u64 varint only bit 0 is valid.
        if shift == 63 && (b & 0xfe) != 0 {
            return None;
        }
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Build an ISO BMFF v0 Widevine `pssh` box carrying a single `key_id`
/// (`WidevineCencHeader` protobuf field 2), with no `protoc` dependency.
pub fn build_pssh(key_id: &[u8]) -> Vec<u8> {
    build_pssh_multi(&[key_id]).expect("single key_id fits in u32 PSSH box")
}

/// Build an ISO BMFF v0 Widevine `pssh` box carrying one or more `key_ids`
/// (`WidevineCencHeader` repeated protobuf field 2), with no `protoc` dependency.
pub fn build_pssh_multi(key_ids: &[&[u8]]) -> Result<Vec<u8>> {
    let mut init_data = Vec::new();
    for key_id in key_ids {
        init_data.push(0x12); // field 2 (key_id), wire type 2 (length-delimited)
        push_varint(&mut init_data, key_id.len() as u64);
        init_data.extend_from_slice(key_id);
    }

    let data_len = u32::try_from(init_data.len()).map_err(|_| Error::InvalidInput("pssh data"))?;
    let total_size = 32usize
        .checked_add(init_data.len())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::InvalidInput("pssh box size"))?;

    let mut pssh = Vec::with_capacity(total_size as usize);
    pssh.extend_from_slice(&total_size.to_be_bytes());
    pssh.extend_from_slice(b"pssh");
    pssh.extend_from_slice(&0u32.to_be_bytes()); // version 0, flags 0
    pssh.extend_from_slice(&WIDEVINE_SYSTEM_ID);
    pssh.extend_from_slice(&data_len.to_be_bytes());
    pssh.extend_from_slice(&init_data);
    Ok(pssh)
}

#[cfg(test)]
mod tests {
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
}
