//! Pure-Rust implementation of `cdm::Buffer`, `cdm::DecryptedBlock`, and
//! `cdm::Host_{10,11,12}`, plus promise tracking and deadline-ordered timer heap.

use std::cell::RefCell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::ffi::{c_char, c_void};
use std::slice;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::abi::{
    unreachable_dtor, BufferVtable, DecryptedBlockVtable, Host10Methods, Host10Vtable,
    Host11PlusVtable, KeyInformation,
};
use crate::error::{Error, Exception, KeyInfo, KeyStatus, SessionMessage, SessionMessageType};

// ---------------------------------------------------------------------------
// RustBuffer (`cdm::Buffer`)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct RustBuffer {
    vtable: &'static BufferVtable,
    data: Vec<u8>,
    size: usize,
}

static BUFFER_VTABLE: BufferVtable = BufferVtable {
    destroy: buffer_destroy,
    capacity: buffer_capacity,
    data: buffer_data,
    set_size: buffer_set_size,
    size: buffer_size,
    dtor_0: unreachable_dtor,
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unreachable_dtor,
};

impl RustBuffer {
    fn try_new(mut data: Vec<u8>, capacity: usize) -> Option<Box<Self>> {
        if data.len() < capacity {
            data.try_reserve_exact(capacity - data.len()).ok()?;
            data.resize(capacity, 0);
        }
        Some(Box::new(Self {
            vtable: &BUFFER_VTABLE,
            data,
            size: 0,
        }))
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        self.data.truncate(self.size.min(self.data.len()));
        self.data
    }
}

unsafe extern "C" fn buffer_destroy(this: *mut c_void) {
    if !this.is_null() {
        drop(Box::from_raw(this.cast::<RustBuffer>()));
    }
}

unsafe extern "C" fn buffer_capacity(this: *const c_void) -> u32 {
    let this = &*this.cast::<RustBuffer>();
    u32::try_from(this.data.len()).unwrap_or(u32::MAX)
}

unsafe extern "C" fn buffer_data(this: *mut c_void) -> *mut u8 {
    let this = &mut *this.cast::<RustBuffer>();
    this.data.as_mut_ptr()
}

unsafe extern "C" fn buffer_set_size(this: *mut c_void, size: u32) {
    let this = &mut *this.cast::<RustBuffer>();
    this.size = (size as usize).min(this.data.len());
}

unsafe extern "C" fn buffer_size(this: *const c_void) -> u32 {
    let this = &*this.cast::<RustBuffer>();
    u32::try_from(this.size).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------------------
// RustDecryptedBlock (`cdm::DecryptedBlock`)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct RustDecryptedBlock {
    vtable: &'static DecryptedBlockVtable,
    buffer: *mut c_void,
    timestamp: i64,
}

static DECRYPTED_BLOCK_VTABLE: DecryptedBlockVtable = DecryptedBlockVtable {
    set_decrypted_buffer: block_set_decrypted_buffer,
    decrypted_buffer: block_decrypted_buffer,
    set_timestamp: block_set_timestamp,
    timestamp: block_timestamp,
    dtor_0: unreachable_dtor,
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unreachable_dtor,
};

impl RustDecryptedBlock {
    pub fn new() -> Self {
        Self {
            vtable: &DECRYPTED_BLOCK_VTABLE,
            buffer: std::ptr::null_mut(),
            timestamp: 0,
        }
    }

    pub fn take_buffer(&mut self) -> Option<Box<RustBuffer>> {
        if self.buffer.is_null() {
            return None;
        }
        let ptr = self.buffer.cast::<RustBuffer>();
        self.buffer = std::ptr::null_mut();
        Some(unsafe { Box::from_raw(ptr) })
    }
}

impl Drop for RustDecryptedBlock {
    fn drop(&mut self) {
        // Reclaim any buffer left attached by a CDM returning non-kSuccess.
        drop(self.take_buffer());
    }
}

unsafe extern "C" fn block_set_decrypted_buffer(this: *mut c_void, buffer: *mut c_void) {
    let this = &mut *this.cast::<RustDecryptedBlock>();
    this.buffer = buffer;
}

unsafe extern "C" fn block_decrypted_buffer(this: *mut c_void) -> *mut c_void {
    let this = &*this.cast::<RustDecryptedBlock>();
    this.buffer
}

unsafe extern "C" fn block_set_timestamp(this: *mut c_void, timestamp: i64) {
    let this = &mut *this.cast::<RustDecryptedBlock>();
    this.timestamp = timestamp;
}

unsafe extern "C" fn block_timestamp(this: *const c_void) -> i64 {
    let this = &*this.cast::<RustDecryptedBlock>();
    this.timestamp
}

// ---------------------------------------------------------------------------
// Host state, promise tracking, session state, timer heap
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum PromiseOutcome {
    Resolved,
    NewSession(Vec<u8>),
    #[allow(dead_code)]
    KeyStatus(KeyStatus),
    Rejected {
        exception: Exception,
        system_code: u32,
        message: String,
    },
}

impl PromiseOutcome {
    pub fn into_rejection_error(self) -> Option<Error> {
        match self {
            Self::Rejected {
                exception,
                system_code,
                message,
            } => Some(Error::Rejected {
                exception,
                system_code,
                message,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct SessionState {
    pub messages: VecDeque<SessionMessage>,
    pub keys: Vec<KeyInfo>,
    pub keys_changed: bool,
    pub has_usable_key: bool,
    pub expiration: Option<SystemTime>,
    pub closed: bool,
}

#[derive(Debug)]
struct TimerEntry {
    deadline: Instant,
    seq: u64,
    ctx: *mut c_void,
}

impl Eq for TimerEntry {}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}

impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
pub struct HostState {
    pub initialized: bool,
    pub init_ok: bool,
    next_promise_id: u32,
    pub promises: HashMap<u32, PromiseOutcome>,
    pub sessions: HashMap<Vec<u8>, SessionState>,
    timers: BinaryHeap<Reverse<TimerEntry>>,
    next_timer_seq: u64,
    /// Single-slot reusable buffer swapped in during `decrypt_into`.
    pub spare_buf: Option<Vec<u8>>,
}

impl HostState {
    pub fn alloc_promise(&mut self) -> u32 {
        let id = self.next_promise_id.max(1);
        self.next_promise_id = id.wrapping_add(1).max(1);
        id
    }

    pub fn push_timer(&mut self, delay_ms: i64, ctx: *mut c_void) {
        let now = Instant::now();
        let deadline = if delay_ms <= 0 {
            now
        } else {
            // Drop timers that overflow `Instant` (e.g. i64::MAX "never") instead
            // of firing them immediately.
            let Some(d) = now.checked_add(Duration::from_millis(delay_ms as u64)) else {
                return;
            };
            d
        };
        let seq = self.next_timer_seq;
        self.next_timer_seq = self.next_timer_seq.wrapping_add(1);
        self.timers.push(Reverse(TimerEntry { deadline, seq, ctx }));
    }

    pub fn pop_due_timer(&mut self, now: Instant) -> Option<*mut c_void> {
        let due = self.timers.peek().is_some_and(|e| e.0.deadline <= now);
        if due {
            self.timers.pop().map(|e| e.0.ctx)
        } else {
            None
        }
    }

    pub fn next_timer_deadline(&self) -> Option<Instant> {
        self.timers.peek().map(|e| e.0.deadline)
    }

    pub fn take_promise(&mut self, promise_id: u32) -> Option<PromiseOutcome> {
        self.promises.remove(&promise_id)
    }
}

// ---------------------------------------------------------------------------
// HostObject (`cdm::Host_10`, `cdm::Host_11`, `cdm::Host_12`)
//
// `vtable` must be at offset 0 so the CDM can invoke methods through `*mut HostObject`.
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct HostObject {
    vtable: *const c_void,
    pub abi_version: i32,
    pub state: RefCell<HostState>,
}

const HOST_10_METHODS: Host10Methods = Host10Methods {
    allocate: host_allocate,
    set_timer: host_set_timer,
    get_current_wall_time: host_get_current_wall_time,
    on_initialized: host_on_initialized,
    on_resolve_key_status_promise: host_on_resolve_key_status_promise,
    on_resolve_new_session_promise: host_on_resolve_new_session_promise,
    on_resolve_promise: host_on_resolve_promise,
    on_reject_promise: host_on_reject_promise,
    on_session_message: host_on_session_message,
    on_session_keys_change: host_on_session_keys_change,
    on_expiration_change: host_on_expiration_change,
    on_session_closed: host_on_session_closed,
    send_platform_challenge: host_send_platform_challenge,
    enable_output_protection: host_enable_output_protection,
    query_output_protection_status: host_query_output_protection_status,
    on_deferred_initialization_done: host_on_deferred_initialization_done,
    create_file_io: host_create_file_io,
    request_storage_id: host_request_storage_id,
};

static HOST_10_VTABLE: Host10Vtable = Host10Vtable {
    base: HOST_10_METHODS,
    dtor_0: unreachable_dtor,
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unreachable_dtor,
};

static HOST_11_PLUS_VTABLE: Host11PlusVtable = Host11PlusVtable {
    base: HOST_10_METHODS,
    report_metrics: host_report_metrics,
    dtor_0: unreachable_dtor,
    #[cfg(not(target_env = "msvc"))]
    dtor_1: unreachable_dtor,
};

fn vtable_for_abi(abi_version: i32) -> *const c_void {
    if abi_version >= 11 {
        (&HOST_11_PLUS_VTABLE as *const Host11PlusVtable).cast::<c_void>()
    } else {
        (&HOST_10_VTABLE as *const Host10Vtable).cast::<c_void>()
    }
}

impl HostObject {
    pub fn new(abi_version: i32) -> Box<Self> {
        Box::new(Self {
            vtable: vtable_for_abi(abi_version),
            abi_version,
            state: RefCell::new(HostState::default()),
        })
    }

    pub fn set_abi_version(&mut self, abi_version: i32) {
        self.abi_version = abi_version;
        self.vtable = vtable_for_abi(abi_version);
    }
}

/// Convert a `(ptr, len)` C byte buffer into a byte slice, treating null/0 as empty.
unsafe fn raw_bytes<'a>(ptr: *const u8, len: u32) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len as usize)
    }
}

/// Convert a `(ptr, len)` C char buffer into a byte slice, treating null/0 as empty.
unsafe fn raw_chars<'a>(ptr: *const c_char, len: u32) -> &'a [u8] {
    raw_bytes(ptr.cast::<u8>(), len)
}

fn expiry_from_wall_time(secs: f64) -> Option<SystemTime> {
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::try_from_secs_f64(secs).ok()?)
}

unsafe fn host_ref<'a>(this: *mut c_void) -> &'a HostObject {
    &*this.cast::<HostObject>()
}

unsafe extern "C" fn host_allocate(this: *mut c_void, capacity: u32) -> *mut c_void {
    let host = host_ref(this);
    let cap = capacity as usize;
    let recycled = if cap == 0 {
        Vec::new()
    } else {
        host.state.borrow_mut().spare_buf.take().unwrap_or_default()
    };
    match RustBuffer::try_new(recycled, cap) {
        Some(buf) => Box::into_raw(buf).cast::<c_void>(),
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn host_set_timer(this: *mut c_void, delay_ms: i64, context: *mut c_void) {
    let host = host_ref(this);
    host.state.borrow_mut().push_timer(delay_ms, context);
}

unsafe extern "C" fn host_get_current_wall_time(_this: *mut c_void) -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

unsafe extern "C" fn host_on_initialized(this: *mut c_void, success: bool) {
    let host = host_ref(this);
    let mut state = host.state.borrow_mut();
    state.initialized = true;
    state.init_ok = success;
}

unsafe extern "C" fn host_on_resolve_key_status_promise(
    this: *mut c_void,
    promise_id: u32,
    key_status: u32,
) {
    let host = host_ref(this);
    host.state.borrow_mut().promises.insert(
        promise_id,
        PromiseOutcome::KeyStatus(KeyStatus::from_raw(key_status)),
    );
}

unsafe extern "C" fn host_on_resolve_new_session_promise(
    this: *mut c_void,
    promise_id: u32,
    session_id: *const c_char,
    session_id_size: u32,
) {
    let host = host_ref(this);
    let sid = raw_chars(session_id, session_id_size).to_vec();
    let mut state = host.state.borrow_mut();
    if !sid.is_empty() {
        state.sessions.entry(sid.clone()).or_default();
    }
    state
        .promises
        .insert(promise_id, PromiseOutcome::NewSession(sid));
}

unsafe extern "C" fn host_on_resolve_promise(this: *mut c_void, promise_id: u32) {
    let host = host_ref(this);
    host.state
        .borrow_mut()
        .promises
        .insert(promise_id, PromiseOutcome::Resolved);
}

unsafe extern "C" fn host_on_reject_promise(
    this: *mut c_void,
    promise_id: u32,
    exception: u32,
    system_code: u32,
    error_message: *const c_char,
    error_message_size: u32,
) {
    let host = host_ref(this);
    let message =
        String::from_utf8_lossy(raw_chars(error_message, error_message_size)).into_owned();
    host.state.borrow_mut().promises.insert(
        promise_id,
        PromiseOutcome::Rejected {
            exception: Exception::from_raw(exception),
            system_code,
            message,
        },
    );
}

unsafe extern "C" fn host_on_session_message(
    this: *mut c_void,
    session_id: *const c_char,
    session_id_size: u32,
    message_type: u32,
    message: *const c_char,
    message_size: u32,
) {
    let host = host_ref(this);
    let sid = raw_chars(session_id, session_id_size).to_vec();
    let data = raw_chars(message, message_size).to_vec();
    let kind = SessionMessageType::from_raw(message_type);
    let mut state = host.state.borrow_mut();
    state
        .sessions
        .entry(sid)
        .or_default()
        .messages
        .push_back(SessionMessage { kind, data });
}

unsafe extern "C" fn host_on_session_keys_change(
    this: *mut c_void,
    session_id: *const c_char,
    session_id_size: u32,
    _has_additional_usable_key: bool,
    keys_info: *const KeyInformation,
    keys_info_count: u32,
) {
    let host = host_ref(this);
    let sid = raw_chars(session_id, session_id_size).to_vec();
    let mut parsed = Vec::new();
    let mut any_usable = false;
    if !keys_info.is_null() && keys_info_count > 0 {
        let slice = slice::from_raw_parts(keys_info, keys_info_count as usize);
        parsed.reserve(slice.len());
        for k in slice {
            let status = KeyStatus::from_raw(k.status);
            if status == KeyStatus::Usable {
                any_usable = true;
            }
            parsed.push(KeyInfo {
                key_id: raw_bytes(k.key_id, k.key_id_size).to_vec(),
                status,
                system_code: k.system_code,
            });
        }
    }
    let mut state = host.state.borrow_mut();
    let sess = state.sessions.entry(sid).or_default();
    sess.keys = parsed;
    sess.keys_changed = true;
    sess.has_usable_key = any_usable;
}

unsafe extern "C" fn host_on_expiration_change(
    this: *mut c_void,
    session_id: *const c_char,
    session_id_size: u32,
    new_expiry_time: f64,
) {
    let host = host_ref(this);
    let sid = raw_chars(session_id, session_id_size);
    let expiry = expiry_from_wall_time(new_expiry_time);
    if let Some(sess) = host.state.borrow_mut().sessions.get_mut(sid) {
        sess.expiration = expiry;
    }
}

unsafe extern "C" fn host_on_session_closed(
    this: *mut c_void,
    session_id: *const c_char,
    session_id_size: u32,
) {
    let host = host_ref(this);
    let sid = raw_chars(session_id, session_id_size);
    if let Some(sess) = host.state.borrow_mut().sessions.get_mut(sid) {
        sess.closed = true;
    }
}

unsafe extern "C" fn host_send_platform_challenge(
    _this: *mut c_void,
    _service_id: *const c_char,
    _service_id_size: u32,
    _challenge: *const c_char,
    _challenge_size: u32,
) {
}

unsafe extern "C" fn host_enable_output_protection(
    _this: *mut c_void,
    _desired_protection_mask: u32,
) {
}

unsafe extern "C" fn host_query_output_protection_status(_this: *mut c_void) {}

unsafe extern "C" fn host_on_deferred_initialization_done(
    _this: *mut c_void,
    _stream_type: u32,
    _decoder_status: u32,
) {
}

unsafe extern "C" fn host_create_file_io(_this: *mut c_void, _client: *mut c_void) -> *mut c_void {
    std::ptr::null_mut()
}

unsafe extern "C" fn host_request_storage_id(_this: *mut c_void, _version: u32) {}

unsafe extern "C" fn host_report_metrics(_this: *mut c_void, _metric_name: u32, _value: u64) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_timer_never_fires_overflowing_delay_immediately() {
        let mut state = HostState::default();
        let before = Instant::now();
        state.push_timer(i64::MAX, std::ptr::null_mut());
        assert!(state.pop_due_timer(before).is_none());
        if let Some(deadline) = state.next_timer_deadline() {
            assert!(deadline > before);
        }
    }

    #[test]
    fn keys_change_handles_null_pointer_with_large_count() {
        let host = HostObject::new(12);
        let sid = b"s1";
        unsafe {
            host_on_session_keys_change(
                (&*host as *const HostObject).cast_mut().cast(),
                sid.as_ptr().cast(),
                sid.len() as u32,
                false,
                std::ptr::null(),
                u32::MAX,
            );
        }
        let st = host.state.borrow();
        let sess = st.sessions.get(sid.as_slice()).unwrap();
        assert!(sess.keys.is_empty());
        assert!(!sess.has_usable_key);
    }

    #[test]
    fn late_expiration_and_closed_do_not_create_ghost_sessions() {
        let host = HostObject::new(12);
        let sid = b"gone";
        let ptr = (&*host as *const HostObject).cast_mut().cast();
        unsafe {
            host_on_expiration_change(ptr, sid.as_ptr().cast(), sid.len() as u32, 1_900_000_000.0);
            host_on_session_closed(ptr, sid.as_ptr().cast(), sid.len() as u32);
        }
        assert!(host.state.borrow().sessions.is_empty());
    }

    #[test]
    fn decrypted_block_drop_reclaims_attached_buffer() {
        let buf = RustBuffer::try_new(Vec::new(), 32).unwrap();
        let mut blk = RustDecryptedBlock::new();
        unsafe {
            block_set_decrypted_buffer(
                (&mut blk as *mut RustDecryptedBlock).cast(),
                Box::into_raw(buf).cast(),
            );
        }
        drop(blk);
    }
}
