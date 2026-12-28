//! Low-level `#[repr(C)]` ABI definitions matching `vendor/content_decryption_module.h`
//! for 64-bit Itanium (Linux, macOS, Windows-GNU) and MSVC (Windows-MSVC) C++ ABIs.
//!
//! No C++ compiler is used when building this crate. Struct sizes, field offsets,
//! and virtual table slot ordering are verified by:
//! - compile-time `const` assertions in this module,
//! - runtime integration tests against a mock CDM `cdylib` (`tests/mock_cdm.rs`), and
//! - a CI-only C++ layout verifier (`tests/abi/check_abi.cc`).

#[cfg(not(target_pointer_width = "64"))]
compile_error!("cdm-host supports 64-bit targets only");

use std::ffi::{c_char, c_int, c_void};
use std::mem::{offset_of, size_of};

pub const CDM_MODULE_VERSION_10: c_int = 10;
pub const CDM_MODULE_VERSION_11: c_int = 11;
/// Note: `ContentDecryptionModule_12::kIsStable` is currently `false` in the
/// vendored header (`vendor/content_decryption_module.h:1142`).
pub const CDM_MODULE_VERSION_12: c_int = 12;

pub const STATUS_SUCCESS: u32 = 0;

pub const ENCRYPTION_SCHEME_CENC: u32 = 1;
pub const ENCRYPTION_SCHEME_CBCS: u32 = 2;

pub const SESSION_TYPE_TEMPORARY: u32 = 0;

pub const INIT_DATA_TYPE_CENC: u32 = 0;
pub const INIT_DATA_TYPE_KEY_IDS: u32 = 1;
pub const INIT_DATA_TYPE_WEBM: u32 = 2;

pub type GetCdmHostFunc =
    unsafe extern "C" fn(host_interface_version: c_int, user_data: *mut c_void) -> *mut c_void;

pub type InitModuleFn = unsafe extern "C" fn();
pub type DeinitModuleFn = unsafe extern "C" fn();
pub type GetCdmVersionFn = unsafe extern "C" fn() -> *const c_char;
pub type CreateCdmInstanceFn = unsafe extern "C" fn(
    cdm_interface_version: c_int,
    key_system: *const c_char,
    key_system_size: u32,
    get_cdm_host_func: GetCdmHostFunc,
    user_data: *mut c_void,
) -> *mut c_void;

/// Pattern used for `cbcs` pattern encryption (16-byte blocks per ISO/IEC 23001-7).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pattern {
    pub crypt_byte_block: u32,
    pub skip_byte_block: u32,
}

/// Clear/cipher byte pair describing one subsample entry inside an encrypted sample.
///
/// Matches `cdm::SubsampleEntry` verbatim so `&[SubsampleEntry]` can be passed
/// straight into the CDM with zero allocation or copying.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsampleEntry {
    pub clear_bytes: u32,
    pub cipher_bytes: u32,
}

/// Matches `cdm::InputBuffer_2` on 64-bit platforms (`sizeof == 80`).
#[repr(C)]
pub struct InputBuffer2 {
    pub data: *const u8,
    pub data_size: u32,
    pub encryption_scheme: u32,
    pub key_id: *const u8,
    pub key_id_size: u32,
    pub _pad0: u32,
    pub iv: *const u8,
    pub iv_size: u32,
    pub _pad1: u32,
    pub subsamples: *const SubsampleEntry,
    pub num_subsamples: u32,
    pub _pad2: u32,
    pub pattern: Pattern,
    pub timestamp: i64,
}

/// Matches `cdm::KeyInformation` and `cdm::KeyInformation_2` on 64-bit platforms (`sizeof == 24`).
#[repr(C)]
pub struct KeyInformation {
    pub key_id: *const u8,
    pub key_id_size: u32,
    pub status: u32,
    pub system_code: u32,
}

/// Matches `cdm::Policy` (`sizeof == 4`).
#[repr(C)]
pub struct Policy {
    pub min_hdcp_version: u32,
}

// Stub destructor slot for protected virtual destructors (never invoked by the CDM).
pub unsafe extern "C" fn unreachable_dtor(_this: *mut c_void) {
    std::process::abort();
}

// ---------------------------------------------------------------------------
// Buffer & DecryptedBlock vtables
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct BufferVtable {
    pub destroy: unsafe extern "C" fn(this: *mut c_void),
    pub capacity: unsafe extern "C" fn(this: *const c_void) -> u32,
    pub data: unsafe extern "C" fn(this: *mut c_void) -> *mut u8,
    pub set_size: unsafe extern "C" fn(this: *mut c_void, size: u32),
    pub size: unsafe extern "C" fn(this: *const c_void) -> u32,
    pub dtor_0: unsafe extern "C" fn(this: *mut c_void),
    #[cfg(not(target_env = "msvc"))]
    pub dtor_1: unsafe extern "C" fn(this: *mut c_void),
}

#[repr(C)]
pub struct DecryptedBlockVtable {
    pub set_decrypted_buffer: unsafe extern "C" fn(this: *mut c_void, buffer: *mut c_void),
    pub decrypted_buffer: unsafe extern "C" fn(this: *mut c_void) -> *mut c_void,
    pub set_timestamp: unsafe extern "C" fn(this: *mut c_void, timestamp: i64),
    pub timestamp: unsafe extern "C" fn(this: *const c_void) -> i64,
    pub dtor_0: unsafe extern "C" fn(this: *mut c_void),
    #[cfg(not(target_env = "msvc"))]
    pub dtor_1: unsafe extern "C" fn(this: *mut c_void),
}

// ---------------------------------------------------------------------------
// Host_10 / Host_11 / Host_12 vtables
//
// `Host10Methods` holds the shared 18-slot prefix so `Host10Vtable` and
// `Host11PlusVtable` never duplicate field declarations or initializers.
// `KeyStatus`/`KeyStatus_2` and `KeyInformation`/`KeyInformation_2` share
// identical binary layout (u32 / 24-byte struct).
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Host10Methods {
    pub allocate: unsafe extern "C" fn(this: *mut c_void, capacity: u32) -> *mut c_void,
    pub set_timer: unsafe extern "C" fn(this: *mut c_void, delay_ms: i64, context: *mut c_void),
    pub get_current_wall_time: unsafe extern "C" fn(this: *mut c_void) -> f64,
    pub on_initialized: unsafe extern "C" fn(this: *mut c_void, success: bool),
    pub on_resolve_key_status_promise:
        unsafe extern "C" fn(this: *mut c_void, promise_id: u32, key_status: u32),
    pub on_resolve_new_session_promise: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub on_resolve_promise: unsafe extern "C" fn(this: *mut c_void, promise_id: u32),
    pub on_reject_promise: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        exception: u32,
        system_code: u32,
        error_message: *const c_char,
        error_message_size: u32,
    ),
    pub on_session_message: unsafe extern "C" fn(
        this: *mut c_void,
        session_id: *const c_char,
        session_id_size: u32,
        message_type: u32,
        message: *const c_char,
        message_size: u32,
    ),
    pub on_session_keys_change: unsafe extern "C" fn(
        this: *mut c_void,
        session_id: *const c_char,
        session_id_size: u32,
        has_additional_usable_key: bool,
        keys_info: *const KeyInformation,
        keys_info_count: u32,
    ),
    pub on_expiration_change: unsafe extern "C" fn(
        this: *mut c_void,
        session_id: *const c_char,
        session_id_size: u32,
        new_expiry_time: f64,
    ),
    pub on_session_closed:
        unsafe extern "C" fn(this: *mut c_void, session_id: *const c_char, session_id_size: u32),
    pub send_platform_challenge: unsafe extern "C" fn(
        this: *mut c_void,
        service_id: *const c_char,
        service_id_size: u32,
        challenge: *const c_char,
        challenge_size: u32,
    ),
    pub enable_output_protection:
        unsafe extern "C" fn(this: *mut c_void, desired_protection_mask: u32),
    pub query_output_protection_status: unsafe extern "C" fn(this: *mut c_void),
    pub on_deferred_initialization_done:
        unsafe extern "C" fn(this: *mut c_void, stream_type: u32, decoder_status: u32),
    pub create_file_io: unsafe extern "C" fn(this: *mut c_void, client: *mut c_void) -> *mut c_void,
    pub request_storage_id: unsafe extern "C" fn(this: *mut c_void, version: u32),
}

#[repr(C)]
pub struct Host10Vtable {
    pub base: Host10Methods,
    pub dtor_0: unsafe extern "C" fn(this: *mut c_void),
    #[cfg(not(target_env = "msvc"))]
    pub dtor_1: unsafe extern "C" fn(this: *mut c_void),
}

#[repr(C)]
pub struct Host11PlusVtable {
    pub base: Host10Methods,
    pub report_metrics: unsafe extern "C" fn(this: *mut c_void, metric_name: u32, value: u64),
    pub dtor_0: unsafe extern "C" fn(this: *mut c_void),
    #[cfg(not(target_env = "msvc"))]
    pub dtor_1: unsafe extern "C" fn(this: *mut c_void),
}

// ---------------------------------------------------------------------------
// ContentDecryptionModule_{10,11,12} vtable and owned instance wrapper
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct CdmVtable {
    pub initialize: unsafe extern "C" fn(
        this: *mut CdmRaw,
        allow_distinctive_identifier: bool,
        allow_persistent_state: bool,
        use_hw_secure_codecs: bool,
    ),
    pub get_status_for_policy:
        unsafe extern "C" fn(this: *mut CdmRaw, promise_id: u32, policy: *const Policy),
    pub set_server_certificate: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        server_certificate_data: *const u8,
        server_certificate_data_size: u32,
    ),
    pub create_session_and_generate_request: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        session_type: u32,
        init_data_type: u32,
        init_data: *const u8,
        init_data_size: u32,
    ),
    pub load_session: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        session_type: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub update_session: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
        response: *const u8,
        response_size: u32,
    ),
    pub close_session: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub remove_session: unsafe extern "C" fn(
        this: *mut CdmRaw,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub timer_expired: unsafe extern "C" fn(this: *mut CdmRaw, context: *mut c_void),
    pub decrypt: unsafe extern "C" fn(
        this: *mut CdmRaw,
        encrypted_buffer: *const InputBuffer2,
        decrypted_buffer: *mut c_void,
    ) -> u32,
    // Unused decoder and platform methods (slots 10..=18).
    pub initialize_audio_decoder: *const c_void,
    pub initialize_video_decoder: *const c_void,
    pub deinitialize_decoder: *const c_void,
    pub reset_decoder: *const c_void,
    pub decrypt_and_decode_frame: *const c_void,
    pub decrypt_and_decode_samples: *const c_void,
    pub on_platform_challenge_response: *const c_void,
    pub on_query_output_protection_status: *const c_void,
    pub on_storage_id: *const c_void,
    pub destroy: unsafe extern "C" fn(this: *mut CdmRaw),
    pub dtor_0: *const c_void,
    #[cfg(not(target_env = "msvc"))]
    pub dtor_1: *const c_void,
}

/// First field of any `cdm::ContentDecryptionModule_{10,11,12}` instance.
#[repr(C)]
pub struct CdmRaw {
    pub vtable: *const CdmVtable,
}

/// Owns a raw `cdm::ContentDecryptionModule_{10,11,12}` pointer and centralizes
/// every raw vtable dereference in one place. Calls `Destroy()` on `Drop`.
pub struct CdmInstance {
    raw: *mut CdmRaw,
}

impl CdmInstance {
    /// Wrap a non-null pointer returned by `CreateCdmInstance`.
    ///
    /// # Safety
    /// `raw` must point to a live `ContentDecryptionModule_{10,11,12}` instance
    /// whose `HostObject` and `LoadedModule` outlive this `CdmInstance`.
    pub unsafe fn from_raw(raw: *mut CdmRaw) -> Self {
        debug_assert!(!raw.is_null());
        Self { raw }
    }

    #[inline]
    unsafe fn vtable(&self) -> &CdmVtable {
        &*(*self.raw).vtable
    }

    pub fn initialize(&self, allow_distinctive_id: bool, allow_persistent: bool, hw_secure: bool) {
        unsafe {
            (self.vtable().initialize)(self.raw, allow_distinctive_id, allow_persistent, hw_secure)
        }
    }

    pub fn set_server_certificate(&self, promise_id: u32, cert: &[u8]) -> Result<(), &'static str> {
        let cert_len = u32::try_from(cert.len()).map_err(|_| "server certificate")?;
        let cert_ptr = if cert.is_empty() {
            std::ptr::null()
        } else {
            cert.as_ptr()
        };
        unsafe { (self.vtable().set_server_certificate)(self.raw, promise_id, cert_ptr, cert_len) };
        Ok(())
    }

    pub fn create_session(
        &self,
        promise_id: u32,
        session_type: u32,
        init_data_type: u32,
        init_data: &[u8],
    ) -> Result<(), &'static str> {
        let init_len = u32::try_from(init_data.len()).map_err(|_| "init_data")?;
        let init_ptr = if init_data.is_empty() {
            std::ptr::null()
        } else {
            init_data.as_ptr()
        };
        unsafe {
            (self.vtable().create_session_and_generate_request)(
                self.raw,
                promise_id,
                session_type,
                init_data_type,
                init_ptr,
                init_len,
            );
        }
        Ok(())
    }

    pub fn update_session(
        &self,
        promise_id: u32,
        sid: &[u8],
        license: &[u8],
    ) -> Result<(), &'static str> {
        let sid_len = u32::try_from(sid.len()).map_err(|_| "session_id")?;
        let lic_len = u32::try_from(license.len()).map_err(|_| "license")?;
        let sid_ptr = if sid.is_empty() {
            std::ptr::null()
        } else {
            sid.as_ptr().cast::<c_char>()
        };
        let lic_ptr = if license.is_empty() {
            std::ptr::null()
        } else {
            license.as_ptr()
        };
        unsafe {
            (self.vtable().update_session)(
                self.raw, promise_id, sid_ptr, sid_len, lic_ptr, lic_len,
            );
        }
        Ok(())
    }

    pub fn close_session(&self, promise_id: u32, sid: &[u8]) -> Result<(), &'static str> {
        let sid_len = u32::try_from(sid.len()).map_err(|_| "session_id")?;
        let sid_ptr = if sid.is_empty() {
            std::ptr::null()
        } else {
            sid.as_ptr().cast::<c_char>()
        };
        unsafe { (self.vtable().close_session)(self.raw, promise_id, sid_ptr, sid_len) };
        Ok(())
    }

    pub fn timer_expired(&self, context: *mut c_void) {
        unsafe { (self.vtable().timer_expired)(self.raw, context) }
    }

    pub fn decrypt(&self, input: &InputBuffer2, decrypted_block: *mut c_void) -> u32 {
        unsafe { (self.vtable().decrypt)(self.raw, input, decrypted_block) }
    }
}

impl Drop for CdmInstance {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { (self.vtable().destroy)(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

// Compile-time layout assertions mirroring CHECK_TYPE in content_decryption_module.h.
const _: () = {
    assert!(size_of::<Pattern>() == 8);
    assert!(size_of::<SubsampleEntry>() == 8);
    assert!(size_of::<Policy>() == 4);
    assert!(size_of::<KeyInformation>() == 24);
    assert!(offset_of!(KeyInformation, key_id) == 0);
    assert!(offset_of!(KeyInformation, key_id_size) == 8);
    assert!(offset_of!(KeyInformation, status) == 12);
    assert!(offset_of!(KeyInformation, system_code) == 16);
    assert!(size_of::<InputBuffer2>() == 80);
    assert!(offset_of!(InputBuffer2, data) == 0);
    assert!(offset_of!(InputBuffer2, data_size) == 8);
    assert!(offset_of!(InputBuffer2, encryption_scheme) == 12);
    assert!(offset_of!(InputBuffer2, key_id) == 16);
    assert!(offset_of!(InputBuffer2, key_id_size) == 24);
    assert!(offset_of!(InputBuffer2, iv) == 32);
    assert!(offset_of!(InputBuffer2, iv_size) == 40);
    assert!(offset_of!(InputBuffer2, subsamples) == 48);
    assert!(offset_of!(InputBuffer2, num_subsamples) == 56);
    assert!(offset_of!(InputBuffer2, pattern) == 64);
    assert!(offset_of!(InputBuffer2, timestamp) == 72);

    assert!(size_of::<Host10Methods>() == 18 * size_of::<usize>());
    assert!(offset_of!(Host11PlusVtable, report_metrics) == 18 * size_of::<usize>());
    assert!(offset_of!(CdmVtable, destroy) == 19 * size_of::<usize>());

    #[cfg(not(target_env = "msvc"))]
    {
        assert!(size_of::<BufferVtable>() == 7 * size_of::<usize>());
        assert!(size_of::<DecryptedBlockVtable>() == 6 * size_of::<usize>());
        assert!(size_of::<Host10Vtable>() == 20 * size_of::<usize>());
        assert!(size_of::<Host11PlusVtable>() == 21 * size_of::<usize>());
        assert!(size_of::<CdmVtable>() == 22 * size_of::<usize>());
    }
    #[cfg(target_env = "msvc")]
    {
        assert!(size_of::<BufferVtable>() == 6 * size_of::<usize>());
        assert!(size_of::<DecryptedBlockVtable>() == 5 * size_of::<usize>());
        assert!(size_of::<Host10Vtable>() == 19 * size_of::<usize>());
        assert!(size_of::<Host11PlusVtable>() == 20 * size_of::<usize>());
        assert!(size_of::<CdmVtable>() == 21 * size_of::<usize>());
    }
};
