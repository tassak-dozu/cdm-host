//! Safe Rust wrapper over the C++ Widevine-CDM host shim.
//!
//! Drives a system Widevine CDM (`libwidevinecdm.so`, `libwidevinecdm.dylib`,
//! or `widevinecdm.dll`) through its official `cdm::ContentDecryptionModule`
//! interface to set server certificates, manage concurrent license sessions,
//! and decrypt CENC/CBCS buffers — without extracting any keys.
//!
//! Two ways to get a [`CdmHost`]:
//! * [`CdmHost::open`] — you supply the path to the CDM library.
//! * [`CdmHost::install_or_open`] — ensure a CDM exists under a directory you
//!   choose (copying one from an installed Chromium-family app, or — with the
//!   `download` feature — fetching a SHA-512-verified `.crx3` from Google's CDN
//!   via Mozilla's GMP manifest), then open it.

use std::cell::Cell;
use std::ffi::CString;
use std::marker::PhantomData;
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

mod error;
pub mod vendor;

pub use error::{DecryptStatus, Error, KeyStatus, Result};

/// Standard Widevine system ID (UUID `edef8ba9-79d6-4ace-a3c8-27dcd51d21ed`).
pub const WIDEVINE_SYSTEM_ID: [u8; 16] = [
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
];

/// Initialization data format passed to `CreateSessionAndGenerateRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitDataType {
    /// ISO Common Encryption (`cenc`) `pssh` box(es).
    Cenc,
    /// JSON `keyids` object.
    KeyIds,
    /// WebM key ID bytes.
    WebM,
}

impl InitDataType {
    fn to_raw(self) -> u32 {
        match self {
            Self::Cenc => 0,
            Self::KeyIds => 1,
            Self::WebM => 2,
        }
    }
}

/// Content encryption scheme passed to `Decrypt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionScheme {
    /// AES-CTR full-sample or subsample encryption (`cenc`).
    Cenc,
    /// AES-CBC pattern encryption (`cbcs`).
    Cbcs {
        crypt_byte_block: u32,
        skip_byte_block: u32,
    },
}

impl EncryptionScheme {
    fn to_raw(self) -> (u32, u32, u32) {
        match self {
            Self::Cenc => (0, 0, 0),
            Self::Cbcs {
                crypt_byte_block,
                skip_byte_block,
            } => (1, crypt_byte_block, skip_byte_block),
        }
    }
}

/// Widevine `MessageType::kLicenseRequest`.
const MSG_TYPE_LICENSE_REQUEST: u32 = 0;
/// Widevine `MessageType::kIndividualizationRequest`.
const MSG_TYPE_INDIVIDUALIZATION_REQUEST: u32 = 3;

/// Widevine `SignedMessage::MessageType::SERVICE_CERTIFICATE`.
const SIGNED_MESSAGE_SERVICE_CERT: u64 = 5;

extern "C" {
    fn ch_open(so_path: *const c_char) -> c_int;
    fn ch_close();
    fn ch_abi_version() -> c_int;
    fn ch_last_rejection(
        out_exception: *mut u32,
        out_system_code: *mut u32,
        out_msg: *mut *mut u8,
        out_msg_len: *mut u32,
    ) -> c_int;
    fn ch_set_server_certificate(cert: *const u8, len: u32) -> c_int;
    fn ch_create_session(
        init_data_type: u32,
        init_data: *const u8,
        len: u32,
        out_sid: *mut *mut u8,
        out_sid_len: *mut u32,
        out_challenge: *mut *mut u8,
        out_challenge_len: *mut u32,
        out_msg_type: *mut u32,
    ) -> c_int;
    fn ch_update_session(sid: *const u8, sid_len: u32, license: *const u8, len: u32) -> c_int;
    fn ch_close_session(sid: *const u8, sid_len: u32) -> c_int;
    fn ch_decrypt(
        data: *const u8,
        data_size: u32,
        key_id: *const u8,
        key_id_size: u32,
        iv: *const u8,
        iv_size: u32,
        encryption_scheme: u32,
        crypt_byte_block: u32,
        skip_byte_block: u32,
        subs: *const u32,
        num_subs: u32,
        out: *mut *mut u8,
        out_len: *mut u32,
    ) -> c_int;
    fn ch_free(p: *mut u8);
}

/// Copy a shim-allocated buffer into a `Vec` and free it.
///
/// # Safety
/// `out` must be null or a `len`-byte buffer allocated by the shim that is not
/// used again after this call.
unsafe fn take(out: *mut u8, len: u32) -> Vec<u8> {
    if out.is_null() {
        return Vec::new();
    }
    let v = std::slice::from_raw_parts(out, len as usize).to_vec();
    ch_free(out);
    v
}

/// Fetch the last `OnRejectPromise` payload recorded by the shim.
fn last_rejection_error() -> Error {
    let mut exception = 0u32;
    let mut system_code = 0u32;
    let mut msg_ptr = std::ptr::null_mut();
    let mut msg_len = 0u32;
    let rc =
        unsafe { ch_last_rejection(&mut exception, &mut system_code, &mut msg_ptr, &mut msg_len) };
    match rc {
        1 => {
            let bytes = unsafe { take(msg_ptr, msg_len) };
            Error::Rejected {
                exception,
                system_code,
                message: String::from_utf8_lossy(&bytes).into_owned(),
            }
        }
        -1 => Error::OutOfMemory,
        _ => Error::Rejected {
            exception: 0,
            system_code: 0,
            message: String::new(),
        },
    }
}

fn len_u32(len: usize, label: &str) -> Result<u32> {
    u32::try_from(len).map_err(|_| {
        Error::io(
            format!("{label} exceeds u32::MAX bytes"),
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "length overflow"),
        )
    })
}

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
    let mut init_data = Vec::with_capacity(1 + 10 + key_id.len());
    init_data.push(0x12); // field 2 (key_id), wire type 2 (length-delimited)
    push_varint(&mut init_data, key_id.len() as u64);
    init_data.extend_from_slice(key_id);

    let total_size = 32usize + init_data.len();
    let mut pssh = Vec::with_capacity(total_size);
    pssh.extend_from_slice(&(total_size as u32).to_be_bytes());
    pssh.extend_from_slice(b"pssh");
    pssh.extend_from_slice(&0u32.to_be_bytes()); // version 0, flags 0
    pssh.extend_from_slice(&WIDEVINE_SYSTEM_ID);
    pssh.extend_from_slice(&(init_data.len() as u32).to_be_bytes());
    pssh.extend_from_slice(&init_data);
    pssh
}

/// Bumped by every `open`; the live CDM belongs to the handle holding the
/// current value.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// A handle to the process Widevine CDM.
///
/// The underlying native CDM is a single global instance, so every `CdmHost`
/// drives the same CDM; opening again re-initializes it. Dropping the most
/// recently opened `CdmHost` destroys the CDM and unloads its library; dropping
/// an older one is a no-op.
///
/// The native shim keeps that instance in unsynchronized global state, so the
/// CDM must be driven from a single thread. `CdmHost` is therefore neither
/// `Send` nor `Sync`.
pub struct CdmHost {
    generation: u64,
    alive: Rc<Cell<bool>>,
    _not_sync: PhantomData<*mut ()>,
}

impl CdmHost {
    /// Load + initialize the CDM at `path`. Probes CDM ABI `v12 -> v11 -> v10`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let s = path
            .to_str()
            .ok_or_else(|| Error::NonUtf8Path(path.to_path_buf()))?;
        let c = CString::new(s).map_err(|_| Error::NulInPath(path.to_path_buf()))?;
        let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
        match unsafe { ch_open(c.as_ptr()) } {
            0 => Ok(CdmHost {
                generation,
                alive: Rc::new(Cell::new(true)),
                _not_sync: PhantomData,
            }),
            n => Err(Error::from_open(n, path.to_path_buf())),
        }
    }

    /// Ensure a CDM exists under `dir`, then [`open`](Self::open) it.
    pub fn install_or_open(dir: impl AsRef<Path>) -> Result<Self> {
        let path = vendor::ensure(dir.as_ref())?;
        Self::open(path)
    }

    fn is_active(&self) -> bool {
        self.alive.get() && GENERATION.load(Ordering::Relaxed) == self.generation
    }

    /// The negotiated `ContentDecryptionModule` ABI version (`12`, `11`, or `10`).
    pub fn abi_version(&self) -> u32 {
        if !self.is_active() {
            return 0;
        }
        let v = unsafe { ch_abi_version() };
        v.max(0) as u32
    }

    /// Pass a server certificate to the CDM for Widevine privacy mode.
    ///
    /// If the license server returned a `SignedMessage` (`type == 5`), unwrap
    /// it with [`unwrap_service_certificate`] first.
    pub fn set_server_certificate(&self, cert: &[u8]) -> Result<()> {
        if !self.is_active() {
            return Err(Error::NotOpen);
        }
        let len = len_u32(cert.len(), "server certificate")?;
        match unsafe { ch_set_server_certificate(cert.as_ptr(), len) } {
            0 => Ok(()),
            n => Err(Error::from_set_cert(n, last_rejection_error())),
        }
    }

    /// Open a temporary session and generate its initial license request.
    ///
    /// Returns [`Error::IndividualizationRequired`] if the CDM emits
    /// `kIndividualizationRequest` (message type `3`) because it lacks a device
    /// certificate.
    pub fn create_session(
        &self,
        init_data_type: InitDataType,
        init_data: &[u8],
    ) -> Result<CdmSession> {
        if !self.is_active() {
            return Err(Error::NotOpen);
        }
        let len = len_u32(init_data.len(), "init_data")?;
        let mut sid_ptr = std::ptr::null_mut();
        let mut sid_len = 0u32;
        let mut chal_ptr = std::ptr::null_mut();
        let mut chal_len = 0u32;
        let mut msg_type = 0u32;
        let rc = unsafe {
            ch_create_session(
                init_data_type.to_raw(),
                init_data.as_ptr(),
                len,
                &mut sid_ptr,
                &mut sid_len,
                &mut chal_ptr,
                &mut chal_len,
                &mut msg_type,
            )
        };
        if rc != 0 {
            return Err(Error::from_create_session(rc, last_rejection_error()));
        }
        let sid_bytes = unsafe { take(sid_ptr, sid_len) };
        let challenge = unsafe { take(chal_ptr, chal_len) };
        let session_id = String::from_utf8_lossy(&sid_bytes).into_owned();

        if msg_type != MSG_TYPE_LICENSE_REQUEST {
            let _ = unsafe { ch_close_session(session_id.as_ptr(), session_id.len() as u32) };
            return if msg_type == MSG_TYPE_INDIVIDUALIZATION_REQUEST {
                Err(Error::IndividualizationRequired)
            } else {
                Err(Error::UnexpectedMessageType(msg_type))
            };
        }

        Ok(CdmSession {
            generation: self.generation,
            alive: Rc::clone(&self.alive),
            session_id,
            challenge,
            closed: false,
            _not_sync: PhantomData,
        })
    }

    /// Decrypt one CENC or CBCS buffer using keys loaded in any open session.
    /// `subsamples` is `(clear, cipher)` byte counts per subsample; empty means
    /// the whole buffer is encrypted.
    pub fn decrypt(
        &self,
        data: &[u8],
        key_id: &[u8],
        iv: &[u8],
        scheme: EncryptionScheme,
        subsamples: &[(u32, u32)],
    ) -> Result<Vec<u8>> {
        if !self.is_active() {
            return Err(Error::NotOpen);
        }
        let data_size = len_u32(data.len(), "data")?;
        let key_id_size = len_u32(key_id.len(), "key_id")?;
        let iv_size = len_u32(iv.len(), "iv")?;
        let num_subs = len_u32(subsamples.len(), "subsamples")?;

        let (scheme_raw, crypt_byte_block, skip_byte_block) = scheme.to_raw();
        let mut subs: Vec<u32> = Vec::with_capacity(subsamples.len() * 2);
        for &(clear, cipher) in subsamples {
            subs.push(clear);
            subs.push(cipher);
        }
        let mut out = std::ptr::null_mut();
        let mut len = 0u32;
        match unsafe {
            ch_decrypt(
                data.as_ptr(),
                data_size,
                key_id.as_ptr(),
                key_id_size,
                iv.as_ptr(),
                iv_size,
                scheme_raw,
                crypt_byte_block,
                skip_byte_block,
                subs.as_ptr(),
                num_subs,
                &mut out,
                &mut len,
            )
        } {
            0 => Ok(unsafe { take(out, len) }),
            n => Err(Error::from_decrypt(n)),
        }
    }
}

impl Drop for CdmHost {
    fn drop(&mut self) {
        self.alive.set(false);
        if GENERATION.load(Ordering::Relaxed) == self.generation {
            unsafe { ch_close() };
        }
    }
}

/// An open temporary CDM session owning a license challenge and its loaded keys.
///
/// Multiple `CdmSession` values may stay alive simultaneously so the CDM holds
/// keys for overlapping tracks. Dropping a `CdmSession` calls `CloseSession` on
/// the CDM if its owning [`CdmHost`] is still active.
pub struct CdmSession {
    generation: u64,
    alive: Rc<Cell<bool>>,
    session_id: String,
    challenge: Vec<u8>,
    closed: bool,
    _not_sync: PhantomData<*mut ()>,
}

impl CdmSession {
    fn is_active(&self) -> bool {
        !self.closed && self.alive.get() && GENERATION.load(Ordering::Relaxed) == self.generation
    }

    /// The CDM-assigned session ID.
    pub fn id(&self) -> &str {
        &self.session_id
    }

    /// The initial license challenge bytes to send to the license server.
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Feed a license response into this session. Succeeds once at least one
    /// key in the session becomes usable.
    pub fn update(&mut self, license: &[u8]) -> Result<()> {
        if !self.is_active() {
            return Err(Error::NotOpen);
        }
        let sid_len = len_u32(self.session_id.len(), "session_id")?;
        let lic_len = len_u32(license.len(), "license")?;
        match unsafe {
            ch_update_session(self.session_id.as_ptr(), sid_len, license.as_ptr(), lic_len)
        } {
            0 => Ok(()),
            n => Err(Error::from_update(n, last_rejection_error())),
        }
    }

    /// Explicitly close this session and surface any CDM error.
    pub fn close(mut self) -> Result<()> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if !self.alive.get() || GENERATION.load(Ordering::Relaxed) != self.generation {
            return Ok(());
        }
        let sid_len = len_u32(self.session_id.len(), "session_id")?;
        match unsafe { ch_close_session(self.session_id.as_ptr(), sid_len) } {
            0 => Ok(()),
            n => Err(Error::from_close_session(n, last_rejection_error())),
        }
    }
}

impl Drop for CdmSession {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_missing_library_fails_to_load() {
        let path = Path::new("/nonexistent/libwidevinecdm.so");
        assert!(matches!(CdmHost::open(path), Err(Error::Load(p)) if p == path));
    }

    #[test]
    fn open_rejects_nul_in_path() {
        assert!(matches!(
            CdmHost::open("/tmp/a\0b"),
            Err(Error::NulInPath(_))
        ));
    }

    #[test]
    fn init_data_type_and_encryption_scheme_mapping() {
        assert_eq!(InitDataType::Cenc.to_raw(), 0);
        assert_eq!(InitDataType::KeyIds.to_raw(), 1);
        assert_eq!(InitDataType::WebM.to_raw(), 2);

        assert_eq!(EncryptionScheme::Cenc.to_raw(), (0, 0, 0));
        assert_eq!(
            EncryptionScheme::Cbcs {
                crypt_byte_block: 1,
                skip_byte_block: 9,
            }
            .to_raw(),
            (1, 1, 9)
        );
    }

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
    fn build_pssh_encodes_short_key_id() {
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
