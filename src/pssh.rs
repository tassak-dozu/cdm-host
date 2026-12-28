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
        msg_body.filter(|b| !b.is_empty())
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
///
/// # Panics
/// Panics if `key_id` is too large to fit in a `u32`-sized `pssh` box. Use
/// [`build_pssh_multi`] for fallible construction on untrusted lengths.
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
#[path = "pssh_tests.rs"]
mod tests;
