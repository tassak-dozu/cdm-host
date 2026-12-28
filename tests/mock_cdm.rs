//! Integration tests exercising the real pure-Rust vtable dispatch, dynamic
//! loader, refcounted module lifetime, promise tracking, timer heap, session
//! lifecycle, and zero-copy `decrypt` / `decrypt_into` against a mock CDM
//! `cdylib` compiled at test time.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cdm_host::{
    CdmHost, DecryptStatus, EncryptionScheme, Error, Exception, InitDataType, KeyStatus,
    SessionMessageType, SubsampleEntry,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

const MOCK_CDM_SRC: &str = r#"
use std::ffi::{c_char, c_int, c_void};
use std::slice;
use std::sync::atomic::{AtomicU32, Ordering};

static INIT_COUNT: AtomicU32 = AtomicU32::new(0);
static DEINIT_COUNT: AtomicU32 = AtomicU32::new(0);
static CLOSE_CALL_COUNT: AtomicU32 = AtomicU32::new(0);
static INSTANCE_SEQ: AtomicU32 = AtomicU32::new(0);
static SUPPORTED_VERSION: AtomicU32 = AtomicU32::new(12);
static INIT_SUCCEEDS: AtomicU32 = AtomicU32::new(1);

#[repr(C)]
struct Pattern {
    crypt_byte_block: u32,
    skip_byte_block: u32,
}

#[repr(C)]
struct SubsampleEntry {
    clear_bytes: u32,
    cipher_bytes: u32,
}

#[repr(C)]
struct InputBuffer2 {
    data: *const u8,
    data_size: u32,
    encryption_scheme: u32,
    key_id: *const u8,
    key_id_size: u32,
    _pad0: u32,
    iv: *const u8,
    iv_size: u32,
    _pad1: u32,
    subsamples: *const SubsampleEntry,
    num_subsamples: u32,
    _pad2: u32,
    pattern: Pattern,
    timestamp: i64,
}

#[repr(C)]
struct KeyInformation {
    key_id: *const u8,
    key_id_size: u32,
    status: u32,
    system_code: u32,
}

#[repr(C)]
struct BufferVtable {
    destroy: unsafe extern "C" fn(*mut c_void),
    capacity: unsafe extern "C" fn(*const c_void) -> u32,
    data: unsafe extern "C" fn(*mut c_void) -> *mut u8,
    set_size: unsafe extern "C" fn(*mut c_void, u32),
    size: unsafe extern "C" fn(*const c_void) -> u32,
    dtor_0: unsafe extern "C" fn(*mut c_void),
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unsafe extern "C" fn(*mut c_void),
}

#[repr(C)]
struct DecryptedBlockVtable {
    set_decrypted_buffer: unsafe extern "C" fn(*mut c_void, *mut c_void),
    decrypted_buffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    set_timestamp: unsafe extern "C" fn(*mut c_void, i64),
    timestamp: unsafe extern "C" fn(*const c_void) -> i64,
    dtor_0: unsafe extern "C" fn(*mut c_void),
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unsafe extern "C" fn(*mut c_void),
}

#[repr(C)]
struct HostVtable {
    allocate: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void,
    set_timer: unsafe extern "C" fn(*mut c_void, i64, *mut c_void),
    get_current_wall_time: unsafe extern "C" fn(*mut c_void) -> f64,
    on_initialized: unsafe extern "C" fn(*mut c_void, bool),
    on_resolve_key_status_promise: unsafe extern "C" fn(*mut c_void, u32, u32),
    on_resolve_new_session_promise: unsafe extern "C" fn(*mut c_void, u32, *const c_char, u32),
    on_resolve_promise: unsafe extern "C" fn(*mut c_void, u32),
    on_reject_promise: unsafe extern "C" fn(*mut c_void, u32, u32, u32, *const c_char, u32),
    on_session_message: unsafe extern "C" fn(*mut c_void, *const c_char, u32, u32, *const c_char, u32),
    on_session_keys_change: unsafe extern "C" fn(*mut c_void, *const c_char, u32, bool, *const KeyInformation, u32),
    on_expiration_change: unsafe extern "C" fn(*mut c_void, *const c_char, u32, f64),
    on_session_closed: unsafe extern "C" fn(*mut c_void, *const c_char, u32),
}

#[repr(C)]
struct HostRaw {
    vt: *const HostVtable,
}

#[repr(C)]
struct BufferRaw {
    vt: *const BufferVtable,
}

#[repr(C)]
struct BlockRaw {
    vt: *const DecryptedBlockVtable,
}

#[repr(C)]
struct CdmVtable {
    initialize: unsafe extern "C" fn(*mut MockCdm, bool, bool, bool),
    get_status_for_policy: *const c_void,
    set_server_certificate: unsafe extern "C" fn(*mut MockCdm, u32, *const u8, u32),
    create_session_and_generate_request: unsafe extern "C" fn(*mut MockCdm, u32, u32, u32, *const u8, u32),
    load_session: *const c_void,
    update_session: unsafe extern "C" fn(*mut MockCdm, u32, *const c_char, u32, *const u8, u32),
    close_session: unsafe extern "C" fn(*mut MockCdm, u32, *const c_char, u32),
    remove_session: *const c_void,
    timer_expired: unsafe extern "C" fn(*mut MockCdm, *mut c_void),
    decrypt: unsafe extern "C" fn(*mut MockCdm, *const InputBuffer2, *mut c_void) -> u32,
    initialize_audio_decoder: *const c_void,
    initialize_video_decoder: *const c_void,
    deinitialize_decoder: *const c_void,
    reset_decoder: *const c_void,
    decrypt_and_decode_frame: *const c_void,
    decrypt_and_decode_samples: *const c_void,
    on_platform_challenge_response: *const c_void,
    on_query_output_protection_status: *const c_void,
    on_storage_id: *const c_void,
    destroy: unsafe extern "C" fn(*mut MockCdm),
    dtor_0: *const c_void,
    #[cfg(not(target_env = "msvc"))]
    dtor_1: *const c_void,
}

unsafe impl Sync for CdmVtable {}

static MOCK_VTABLE: CdmVtable = CdmVtable {
    initialize: mock_initialize,
    get_status_for_policy: std::ptr::null(),
    set_server_certificate: mock_set_server_cert,
    create_session_and_generate_request: mock_create_session,
    load_session: std::ptr::null(),
    update_session: mock_update_session,
    close_session: mock_close_session,
    remove_session: std::ptr::null(),
    timer_expired: mock_timer_expired,
    decrypt: mock_decrypt,
    initialize_audio_decoder: std::ptr::null(),
    initialize_video_decoder: std::ptr::null(),
    deinitialize_decoder: std::ptr::null(),
    reset_decoder: std::ptr::null(),
    decrypt_and_decode_frame: std::ptr::null(),
    decrypt_and_decode_samples: std::ptr::null(),
    on_platform_challenge_response: std::ptr::null(),
    on_query_output_protection_status: std::ptr::null(),
    on_storage_id: std::ptr::null(),
    destroy: mock_destroy,
    dtor_0: std::ptr::null(),
    #[cfg(not(target_env = "msvc"))]
    dtor_1: std::ptr::null(),
};

#[repr(C)]
struct MockCdm {
    vt: &'static CdmVtable,
    host: *mut HostRaw,
    id: u32,
    pending_init: bool,
    pending_sid: Vec<u8>,
    pending_pid: u32,
    last_sid: Vec<u8>,
    has_key: bool,
    renewal_fired: bool,
}

const TIMER_INIT: usize = 1;
const TIMER_CREATE: usize = 2;
const TIMER_RENEWAL: usize = 3;

#[no_mangle]
pub unsafe extern "C" fn InitializeCdmModule_4() {
    INIT_COUNT.fetch_add(1, Ordering::SeqCst);
}

#[no_mangle]
pub unsafe extern "C" fn DeinitializeCdmModule() {
    DEINIT_COUNT.fetch_add(1, Ordering::SeqCst);
}

#[no_mangle]
pub unsafe extern "C" fn GetCdmVersion() -> *const c_char {
    b"4.10.mock.0\0".as_ptr().cast()
}

#[no_mangle]
pub unsafe extern "C" fn mock_get_init_count() -> u32 {
    INIT_COUNT.load(Ordering::SeqCst)
}

#[no_mangle]
pub unsafe extern "C" fn mock_get_deinit_count() -> u32 {
    DEINIT_COUNT.load(Ordering::SeqCst)
}

#[no_mangle]
pub unsafe extern "C" fn mock_get_close_call_count() -> u32 {
    CLOSE_CALL_COUNT.load(Ordering::SeqCst)
}

#[no_mangle]
pub unsafe extern "C" fn mock_set_supported_version(v: u32) {
    SUPPORTED_VERSION.store(v, Ordering::SeqCst);
}

#[no_mangle]
pub unsafe extern "C" fn mock_set_init_succeeds(ok: u32) {
    INIT_SUCCEEDS.store(ok, Ordering::SeqCst);
}

#[no_mangle]
pub unsafe extern "C" fn CreateCdmInstance(
    version: c_int,
    key_system: *const c_char,
    key_system_size: u32,
    get_host: unsafe extern "C" fn(c_int, *mut c_void) -> *mut c_void,
    user_data: *mut c_void,
) -> *mut c_void {
    if version != SUPPORTED_VERSION.load(Ordering::SeqCst) as c_int {
        return std::ptr::null_mut();
    }
    let ks = slice::from_raw_parts(key_system.cast::<u8>(), key_system_size as usize);
    if ks != b"com.widevine.alpha" {
        return std::ptr::null_mut();
    }
    let host = get_host(version, user_data).cast::<HostRaw>();
    if host.is_null() {
        return std::ptr::null_mut();
    }
    let id = INSTANCE_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    Box::into_raw(Box::new(MockCdm {
        vt: &MOCK_VTABLE,
        host,
        id,
        pending_init: false,
        pending_sid: Vec::new(),
        pending_pid: 0,
        last_sid: Vec::new(),
        has_key: false,
        renewal_fired: false,
    }))
    .cast()
}

unsafe extern "C" fn mock_initialize(this: *mut MockCdm, _d: bool, _p: bool, _hw: bool) {
    let this = &mut *this;
    this.pending_init = true;
    let hvt = &*(*this.host).vt;
    (hvt.set_timer)(this.host.cast(), 0, TIMER_INIT as *mut c_void);
}

unsafe extern "C" fn mock_set_server_cert(
    this: *mut MockCdm,
    pid: u32,
    data: *const u8,
    len: u32,
) {
    let this = &mut *this;
    let hvt = &*(*this.host).vt;
    let cert = if data.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(data, len as usize)
    };
    if cert == b"bad-cert" {
        let msg = b"invalid certificate";
        (hvt.on_reject_promise)(
            this.host.cast(),
            pid,
            2, // kExceptionInvalidStateError
            77,
            msg.as_ptr().cast(),
            msg.len() as u32,
        );
    } else {
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    }
}

unsafe extern "C" fn mock_create_session(
    this: *mut MockCdm,
    pid: u32,
    _session_type: u32,
    _init_type: u32,
    init_data: *const u8,
    init_len: u32,
) {
    let this = &mut *this;
    let hvt = &*(*this.host).vt;
    let data = if init_data.is_null() || init_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(init_data, init_len as usize)
    };
    let sid = format!("sess-{}-{}", this.id, pid).into_bytes();
    if data == b"stale-test" {
        // Send a stale rejection for a wrong promise_id first; host must ignore it.
        let msg = b"stale";
        (hvt.on_reject_promise)(
            this.host.cast(),
            pid + 999,
            1,
            1,
            msg.as_ptr().cast(),
            msg.len() as u32,
        );
    }
    this.pending_sid = sid.clone();
    this.pending_pid = pid;
    this.last_sid = sid;
    if data == b"empty-sid" {
        // Schedule a due timer that must NOT be drained once empty session ID arrives.
        (hvt.set_timer)(this.host.cast(), 0, TIMER_RENEWAL as *mut c_void);
        (hvt.on_resolve_new_session_promise)(this.host.cast(), pid, std::ptr::null(), 0);
        return;
    }
    if data == b"wrong-outcome" {
        (hvt.on_resolve_promise)(this.host.cast(), pid);
        return;
    }
    if data == b"indiv" {
        let msg = b"cert-req";
        (hvt.on_resolve_new_session_promise)(
            this.host.cast(),
            pid,
            this.pending_sid.as_ptr().cast(),
            this.pending_sid.len() as u32,
        );
        (hvt.on_session_message)(
            this.host.cast(),
            this.pending_sid.as_ptr().cast(),
            this.pending_sid.len() as u32,
            3, // kIndividualizationRequest
            msg.as_ptr().cast(),
            msg.len() as u32,
        );
        return;
    }
    // Defer session resolution via 0ms timer.
    (hvt.set_timer)(this.host.cast(), 0, TIMER_CREATE as *mut c_void);
}

unsafe extern "C" fn mock_update_session(
    this: *mut MockCdm,
    pid: u32,
    sid: *const c_char,
    sid_len: u32,
    lic: *const u8,
    lic_len: u32,
) {
    let this = &mut *this;
    let hvt = &*(*this.host).vt;
    let license = if lic.is_null() || lic_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(lic, lic_len as usize)
    };
    let kid = b"0123456789abcdef";
    if license == b"usable" {
        this.has_key = true;
        let info = KeyInformation {
            key_id: kid.as_ptr(),
            key_id_size: kid.len() as u32,
            status: 0, // kUsable
            system_code: 0,
        };
        (hvt.on_session_keys_change)(this.host.cast(), sid, sid_len, true, &info, 1);
        (hvt.on_expiration_change)(this.host.cast(), sid, sid_len, 1_900_000_000.0);
        // Schedule a future renewal timer (30ms).
        (hvt.set_timer)(this.host.cast(), 30, TIMER_RENEWAL as *mut c_void);
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    } else if license == b"expired" {
        let info = KeyInformation {
            key_id: kid.as_ptr(),
            key_id_size: kid.len() as u32,
            status: 2, // kExpired
            system_code: 403,
        };
        (hvt.on_session_keys_change)(this.host.cast(), sid, sid_len, false, &info, 1);
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    } else if license == b"renewal-no-keys" {
        (hvt.on_expiration_change)(this.host.cast(), sid, sid_len, 1_950_000_000.0);
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    } else if license == b"close-during-update" {
        (hvt.on_session_closed)(this.host.cast(), sid, sid_len);
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    } else {
        (hvt.on_resolve_promise)(this.host.cast(), pid);
    }
}

unsafe extern "C" fn mock_close_session(
    this: *mut MockCdm,
    pid: u32,
    sid: *const c_char,
    sid_len: u32,
) {
    CLOSE_CALL_COUNT.fetch_add(1, Ordering::SeqCst);
    let this = &mut *this;
    let hvt = &*(*this.host).vt;
    (hvt.on_resolve_promise)(this.host.cast(), pid);
    (hvt.on_session_closed)(this.host.cast(), sid, sid_len);
}

unsafe extern "C" fn mock_timer_expired(this: *mut MockCdm, ctx: *mut c_void) {
    let this = &mut *this;
    let hvt = &*(*this.host).vt;
    match ctx as usize {
        TIMER_INIT if this.pending_init => {
            this.pending_init = false;
            (hvt.on_initialized)(this.host.cast(), INIT_SUCCEEDS.load(Ordering::SeqCst) != 0);
        }
        TIMER_CREATE => {
            let sid = &this.pending_sid;
            (hvt.on_resolve_new_session_promise)(
                this.host.cast(),
                this.pending_pid,
                sid.as_ptr().cast(),
                sid.len() as u32,
            );
            let chal = b"ChromeCDM-challenge";
            (hvt.on_session_message)(
                this.host.cast(),
                sid.as_ptr().cast(),
                sid.len() as u32,
                0, // kLicenseRequest
                chal.as_ptr().cast(),
                chal.len() as u32,
            );
        }
        TIMER_RENEWAL => {
            this.renewal_fired = true;
            let sid = &this.last_sid;
            let msg = b"renewal-payload";
            (hvt.on_session_message)(
                this.host.cast(),
                sid.as_ptr().cast(),
                sid.len() as u32,
                1, // kLicenseRenewal
                msg.as_ptr().cast(),
                msg.len() as u32,
            );
        }
        _ => {}
    }
}

unsafe extern "C" fn mock_decrypt(
    this: *mut MockCdm,
    input: *const InputBuffer2,
    block: *mut c_void,
) -> u32 {
    let this = &mut *this;
    if !this.has_key {
        return 2; // kNoKey
    }
    let input = &*input;
    let src = slice::from_raw_parts(input.data, input.data_size as usize);
    let hvt = &*(*this.host).vt;
    let buf = (hvt.allocate)(this.host.cast(), input.data_size).cast::<BufferRaw>();
    if buf.is_null() {
        return 4; // kDecryptError
    }
    let bvt = &*(*buf).vt;
    if src == b"fail-with-buf" {
        let blk = block.cast::<BlockRaw>();
        let blk_vt = &*(*blk).vt;
        (blk_vt.set_decrypted_buffer)(block, buf.cast());
        return 4; // kDecryptError
    }
    let dst = slice::from_raw_parts_mut((bvt.data)(buf.cast()), input.data_size as usize);

    // Copy clear/cipher XOR 0x5A respecting subsamples so we verify SubsampleEntry layout!
    if input.num_subsamples == 0 || input.subsamples.is_null() {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = s ^ 0x5a;
        }
    } else {
        let subs = slice::from_raw_parts(input.subsamples, input.num_subsamples as usize);
        let mut off = 0usize;
        for sub in subs {
            let clr = sub.clear_bytes as usize;
            let cip = sub.cipher_bytes as usize;
            dst[off..off + clr].copy_from_slice(&src[off..off + clr]);
            off += clr;
            for i in 0..cip {
                dst[off + i] = src[off + i] ^ 0x5a;
            }
            off += cip;
        }
    }
    // Verify cbcs pattern passed intact when scheme == 2
    if input.encryption_scheme == 2
        && (input.pattern.crypt_byte_block != 1 || input.pattern.skip_byte_block != 9)
    {
        (bvt.destroy)(buf.cast());
        return 4;
    }

    (bvt.set_size)(buf.cast(), input.data_size);
    let blk = block.cast::<BlockRaw>();
    let blk_vt = &*(*blk).vt;
    (blk_vt.set_decrypted_buffer)(block, buf.cast());
    0
}

unsafe extern "C" fn mock_destroy(this: *mut MockCdm) {
    if !this.is_null() {
        drop(Box::from_raw(this));
    }
}
"#;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_mock_cdm() -> (TempDir, PathBuf) {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cdm_host_mock_{}_{}_{}",
        std::process::id(),
        id,
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let rs_path = dir.join("mock_cdm.rs");
    std::fs::write(&rs_path, MOCK_CDM_SRC).unwrap();

    #[cfg(target_os = "macos")]
    let lib_name = "libmock_cdm.dylib";
    #[cfg(target_os = "windows")]
    let lib_name = "mock_cdm.dll";
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let lib_name = "libmock_cdm.so";

    let lib_path = dir.join(lib_name);
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(rustc)
        .args(["--edition=2021", "--crate-type=cdylib", "-O"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&lib_path)
        .output()
        .expect("invoke rustc to compile mock CDM");
    assert!(
        out.status.success(),
        "rustc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (TempDir(dir), lib_path)
}

#[test]
fn mock_cdm_full_lifecycle_multi_instance_timers_and_zero_copy() {
    let (_dir, lib_path) = build_mock_cdm();

    // Open two concurrent instances sharing the same module.
    let host1 = CdmHost::open(&lib_path).unwrap();
    let host2 = CdmHost::open(&lib_path).unwrap();
    assert_eq!(host1.abi_version(), 12);
    assert_eq!(host1.cdm_version(), Some("4.10.mock.0"));
    assert_eq!(host2.abi_version(), 12);

    // Server certificate accept & reject.
    assert!(host1.set_server_certificate(b"good-cert").is_ok());
    let err = host1.set_server_certificate(b"bad-cert").unwrap_err();
    assert!(matches!(
        err,
        Error::Rejected {
            exception: Exception::InvalidStateError,
            system_code: 77,
            ref message,
        } if message == "invalid certificate"
    ));

    // Individualization request returns proper error and closes session cleanly.
    let err = host1
        .create_session(InitDataType::Cenc, b"indiv")
        .err()
        .unwrap();
    assert!(matches!(err, Error::IndividualizationRequired));

    // Create session with stale rejection injected; host must match by promise_id.
    let mut sess = host1
        .create_session(InitDataType::Cenc, b"stale-test")
        .unwrap();
    assert_eq!(sess.challenge(), b"ChromeCDM-challenge");

    // Decrypt before key load yields NoKey; decrypt_into must reclaim caller buffer
    // and clear stale bytes so no old plaintext remains.
    let mut scratch = b"stale-data".to_vec();
    scratch.reserve(54);
    let scratch_ptr = scratch.as_ptr();
    let scratch_cap = scratch.capacity();
    let err = host1
        .decrypt_into(
            b"abc",
            &[0; 16],
            &[0; 16],
            EncryptionScheme::Cenc,
            &[],
            &mut scratch,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Decrypt(DecryptStatus::NoKey)));
    assert!(scratch.is_empty());
    assert_eq!(scratch.as_ptr(), scratch_ptr);
    assert!(scratch.capacity() >= scratch_cap);

    // Non-usable key status surfaces status, system_code, and key metadata.
    let err = sess.update(b"expired").unwrap_err();
    match err {
        Error::KeyNotUsable {
            status,
            system_code,
            keys,
        } => {
            assert_eq!(status, KeyStatus::Expired);
            assert_eq!(system_code, 403);
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].key_id, b"0123456789abcdef");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Subsequent update with no key change reports NoKeyChange (not stale Expired).
    assert!(matches!(sess.update(b"noop"), Err(Error::NoKeyChange)));

    // Usable license loads key, records expiration, schedules future renewal timer.
    sess.update(b"usable").unwrap();
    assert_eq!(sess.keys().len(), 1);
    assert_eq!(sess.keys()[0].status, KeyStatus::Usable);
    assert!(sess.expiration().is_some());

    // Renewal without re-emitting OnSessionKeysChange succeeds and updates expiration.
    sess.update(b"renewal-no-keys").unwrap();
    assert_eq!(
        sess.expiration(),
        Some(UNIX_EPOCH + Duration::from_secs(1_950_000_000))
    );

    // Future timer (30ms) must NOT have fired synchronously during update().
    assert!(host1.next_timer_deadline().is_some());
    assert!(sess.take_messages().is_empty());

    // After the deadline passes, poll_timers() delivers the renewal message.
    std::thread::sleep(Duration::from_millis(45));
    host1.poll_timers();
    let msgs = sess.take_messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].kind, SessionMessageType::LicenseRenewal);
    assert_eq!(msgs[0].data, b"renewal-payload");

    // Decrypt with subsamples (CENC).
    let sample = [0x01, 0x02, 0xaa, 0xbb, 0x03, 0xcc];
    let subs = [
        SubsampleEntry {
            clear_bytes: 2,
            cipher_bytes: 2,
        },
        SubsampleEntry {
            clear_bytes: 1,
            cipher_bytes: 1,
        },
    ];
    let clear = host1
        .decrypt(&sample, &[0; 16], &[0; 16], EncryptionScheme::Cenc, &subs)
        .unwrap();
    assert_eq!(
        clear,
        vec![0x01, 0x02, 0xaa ^ 0x5a, 0xbb ^ 0x5a, 0x03, 0xcc ^ 0x5a]
    );

    // decrypt_into reuses caller allocation (zero alloc in steady state) + CBCS pattern.
    let mut out = Vec::with_capacity(64);
    let initial_ptr = out.as_ptr();
    host1
        .decrypt_into(
            &sample,
            &[0; 16],
            &[0; 16],
            EncryptionScheme::Cbcs {
                crypt_byte_block: 1,
                skip_byte_block: 9,
            },
            &subs,
            &mut out,
        )
        .unwrap();
    assert_eq!(out.as_ptr(), initial_ptr);
    assert_eq!(out, clear);

    // Error after Allocate + SetDecryptedBuffer still clears `out` and preserves allocation.
    let err_ptr = out.as_ptr();
    let err = host1
        .decrypt_into(
            b"fail-with-buf",
            &[0; 16],
            &[0; 16],
            EncryptionScheme::Cenc,
            &[],
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Decrypt(DecryptStatus::DecryptError)));
    assert!(out.is_empty());
    assert_eq!(out.as_ptr(), err_ptr);

    // Close the session cleanly.
    sess.close().unwrap();

    // Verify independent host2 still works when host1 drops!
    drop(host1);
    let sess2 = host2.create_session(InitDataType::Cenc, b"ok").unwrap();
    sess2.close().unwrap();
    drop(host2);
}

#[test]
fn mock_cdm_probes_v11_v10_and_refcounts_init_deinit() {
    let (_dir, lib_path) = build_mock_cdm();

    let lib = unsafe { libloading::Library::new(&lib_path) }.unwrap();
    let set_ver: libloading::Symbol<unsafe extern "C" fn(u32)> =
        unsafe { lib.get(b"mock_set_supported_version\0") }.unwrap();
    let get_init: libloading::Symbol<unsafe extern "C" fn() -> u32> =
        unsafe { lib.get(b"mock_get_init_count\0") }.unwrap();
    let get_deinit: libloading::Symbol<unsafe extern "C" fn() -> u32> =
        unsafe { lib.get(b"mock_get_deinit_count\0") }.unwrap();

    unsafe { set_ver(11) };
    let h11 = CdmHost::open(&lib_path).unwrap();
    assert_eq!(h11.abi_version(), 11);
    drop(h11);
    assert_eq!(unsafe { get_init() }, 1);
    assert_eq!(unsafe { get_deinit() }, 1);

    unsafe { set_ver(10) };
    let h1 = CdmHost::open(&lib_path).unwrap();
    assert_eq!(h1.abi_version(), 10);
    assert_eq!(unsafe { get_init() }, 2);
    assert_eq!(unsafe { get_deinit() }, 1);

    let h2 = CdmHost::open(&lib_path).unwrap();
    assert_eq!(h2.abi_version(), 10);
    // Shared refcounted module: init MUST stay 2.
    assert_eq!(unsafe { get_init() }, 2);
    assert_eq!(unsafe { get_deinit() }, 1);

    let mut s = h1.create_session(InitDataType::Cenc, b"v10").unwrap();
    s.update(b"usable").unwrap();
    let out = h1
        .decrypt(b"hi", &[0; 16], &[0; 16], EncryptionScheme::Cenc, &[])
        .unwrap();
    assert_eq!(out, vec![b'h' ^ 0x5a, b'i' ^ 0x5a]);
    drop(s);

    drop(h1);
    assert_eq!(unsafe { get_deinit() }, 1);
    drop(h2);
    // Only after the last host drops does DeinitializeCdmModule run.
    assert_eq!(unsafe { get_deinit() }, 2);

    drop(lib);
}

#[test]
fn mock_cdm_edge_cases_and_error_paths() {
    let (_dir, lib_path) = build_mock_cdm();
    let lib = unsafe { libloading::Library::new(&lib_path) }.unwrap();
    let set_ver: libloading::Symbol<unsafe extern "C" fn(u32)> =
        unsafe { lib.get(b"mock_set_supported_version\0") }.unwrap();
    let set_init_ok: libloading::Symbol<unsafe extern "C" fn(u32)> =
        unsafe { lib.get(b"mock_set_init_succeeds\0") }.unwrap();
    let get_close_calls: libloading::Symbol<unsafe extern "C" fn() -> u32> =
        unsafe { lib.get(b"mock_get_close_call_count\0") }.unwrap();

    // Unsupported ABI version.
    unsafe { set_ver(99) };
    assert!(matches!(
        CdmHost::open(&lib_path),
        Err(Error::UnsupportedAbi(_))
    ));

    // Failed Initialize.
    unsafe {
        set_ver(12);
        set_init_ok(0);
    }
    assert!(matches!(
        CdmHost::open(&lib_path),
        Err(Error::Initialize(_))
    ));

    // Restore init success for session error cases.
    unsafe { set_init_ok(1) };
    let host = CdmHost::open(&lib_path).unwrap();

    // Empty session ID returns NoSessionId without draining unrelated due timers.
    assert!(matches!(
        host.create_session(InitDataType::Cenc, b"empty-sid"),
        Err(Error::NoSessionId)
    ));
    assert!(host.next_timer_deadline().is_some());

    // Unexpected promise resolution variant returns UnexpectedOutcome (not Timeout).
    assert!(matches!(
        host.create_session(InitDataType::Cenc, b"wrong-outcome"),
        Err(Error::UnexpectedOutcome("CreateSessionAndGenerateRequest"))
    ));

    // CDM-initiated OnSessionClosed during update surfaces SessionClosed, and
    // subsequent close() succeeds without calling CloseSession on the CDM again.
    let mut sess = host.create_session(InitDataType::Cenc, b"ok").unwrap();
    let closes_before = unsafe { get_close_calls() };
    assert!(matches!(
        sess.update(b"close-during-update"),
        Err(Error::SessionClosed)
    ));
    assert!(sess.is_closed());
    assert!(matches!(sess.update(b"usable"), Err(Error::SessionClosed)));
    sess.close().unwrap();
    assert_eq!(unsafe { get_close_calls() }, closes_before);

    drop(host);
    drop(lib);
}

#[test]
fn mock_cdm_concurrent_open_and_drop_serializes_init_and_deinit() {
    let (_dir, lib_path) = build_mock_cdm();
    let lib = unsafe { libloading::Library::new(&lib_path) }.unwrap();
    let get_init: libloading::Symbol<unsafe extern "C" fn() -> u32> =
        unsafe { lib.get(b"mock_get_init_count\0") }.unwrap();
    let get_deinit: libloading::Symbol<unsafe extern "C" fn() -> u32> =
        unsafe { lib.get(b"mock_get_deinit_count\0") }.unwrap();

    let handles: Vec<_> = (0..6)
        .map(|_| {
            let p = lib_path.clone();
            std::thread::spawn(move || {
                for _ in 0..20 {
                    let host = CdmHost::open(&p).unwrap();
                    let sess = host.create_session(InitDataType::Cenc, b"ok").unwrap();
                    sess.close().unwrap();
                    drop(host);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let inits = unsafe { get_init() };
    let deinits = unsafe { get_deinit() };
    assert!(inits >= 1);
    assert_eq!(inits, deinits);
    drop(lib);
}
