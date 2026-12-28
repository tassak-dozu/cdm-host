//! Pure-Rust cross-platform host for the system Widevine CDM.
//!
//! Drives a system Widevine CDM (`libwidevinecdm.so`, `libwidevinecdm.dylib`,
//! or `widevinecdm.dll`) directly through its official
//! `cdm::ContentDecryptionModule` vtable interface (probing ABI `v12 -> v11 -> v10`)
//! using `libloading` and `#[repr(C)]` vtables — **no C/C++ compiler required**.
//!
//! Two ways to get a [`CdmHost`]:
//! * [`CdmHost::open`] — you supply the path to the CDM library.
//! * [`CdmHost::install_or_open`] — ensure a CDM exists under a directory you
//!   choose (copying one from an installed Chromium-family app, or — with the
//!   `download` feature — fetching a SHA-512-verified `.crx3` from Google's CDN
//!   via Mozilla's GMP manifest), then open it.

use std::marker::PhantomData;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

mod abi;
mod error;
mod host;
mod loader;
mod pssh;
mod session;
pub mod vendor;

pub use abi::SubsampleEntry;
pub use error::{
    DecryptStatus, Error, Exception, KeyInfo, KeyStatus, Result, SessionMessage, SessionMessageType,
};
pub use pssh::{build_pssh, build_pssh_multi, unwrap_service_certificate, WIDEVINE_SYSTEM_ID};
pub use session::CdmSession;

use abi::{
    CdmInstance, InputBuffer2, Pattern, ENCRYPTION_SCHEME_CBCS, ENCRYPTION_SCHEME_CENC,
    INIT_DATA_TYPE_CENC, INIT_DATA_TYPE_KEY_IDS, INIT_DATA_TYPE_WEBM, SESSION_TYPE_TEMPORARY,
    STATUS_SUCCESS,
};
use host::{HostObject, HostState, PromiseOutcome, RustDecryptedBlock};
use loader::LoadedModule;

/// Safety cap for draining due timers while awaiting a single CDM operation.
const MAX_TIMER_STEPS: usize = 500;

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
            Self::Cenc => INIT_DATA_TYPE_CENC,
            Self::KeyIds => INIT_DATA_TYPE_KEY_IDS,
            Self::WebM => INIT_DATA_TYPE_WEBM,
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
    fn to_raw(self) -> (u32, Pattern) {
        match self {
            Self::Cenc => (ENCRYPTION_SCHEME_CENC, Pattern::default()),
            Self::Cbcs {
                crypt_byte_block,
                skip_byte_block,
            } => (
                ENCRYPTION_SCHEME_CBCS,
                Pattern {
                    crypt_byte_block,
                    skip_byte_block,
                },
            ),
        }
    }
}

pub(crate) fn len_u32(len: usize, label: &'static str) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::InvalidInput(label))
}

fn slice_ptr_or_null<T>(slice: &[T]) -> *const T {
    if slice.is_empty() {
        std::ptr::null()
    } else {
        slice.as_ptr()
    }
}

// ---------------------------------------------------------------------------
// Internal CDM instance wrapper (field drop order guarantees safe teardown:
// `cdm` destroys first, then `host`, then refcounted `module`).
// ---------------------------------------------------------------------------

pub(crate) struct CdmInner {
    pub(crate) cdm: CdmInstance,
    abi_version: u32,
    pub(crate) host: Box<HostObject>,
    module: Arc<LoadedModule>,
}

impl CdmInner {
    pub(crate) fn alloc_promise(&self) -> u32 {
        self.host.state.borrow_mut().alloc_promise()
    }

    fn drain_due_timers(&self, max_steps: usize, mut should_stop: impl FnMut() -> bool) {
        for _ in 0..max_steps {
            if should_stop() {
                break;
            }
            let now = Instant::now();
            let Some(ctx) = self.host.state.borrow_mut().pop_due_timer(now) else {
                break;
            };
            self.cdm.timer_expired(ctx);
        }
    }

    /// Drain due timers until `promise_id` is rejected or `is_done(state, outcome)`
    /// returns `true`. Always returns the settled outcome for `promise_id`, if any.
    pub(crate) fn await_promise(
        &self,
        promise_id: u32,
        mut is_done: impl FnMut(&HostState, Option<&PromiseOutcome>) -> bool,
    ) -> Option<PromiseOutcome> {
        let mut outcome: Option<PromiseOutcome> = None;
        self.drain_due_timers(MAX_TIMER_STEPS, || {
            let mut st = self.host.state.borrow_mut();
            if outcome.is_none() {
                outcome = st.take_promise(promise_id);
            }
            matches!(outcome, Some(PromiseOutcome::Rejected { .. }))
                || is_done(&st, outcome.as_ref())
        });
        if outcome.is_none() {
            outcome = self.host.state.borrow_mut().take_promise(promise_id);
        }
        outcome
    }

    pub(crate) fn close_raw_session(&self, sid: &[u8]) -> Result<()> {
        if let Some(sess) = self.host.state.borrow_mut().sessions.get_mut(sid) {
            sess.closed = false;
        }
        let pid = self.alloc_promise();
        self.cdm
            .close_session(pid, sid)
            .map_err(Error::InvalidInput)?;

        let outcome =
            self.await_promise(pid, |st, _| st.sessions.get(sid).is_some_and(|s| s.closed));
        let closed = self
            .host
            .state
            .borrow_mut()
            .sessions
            .remove(sid)
            .is_some_and(|s| s.closed);

        if let Some(err) = outcome.and_then(PromiseOutcome::into_rejection_error) {
            return Err(err);
        }
        if closed {
            Ok(())
        } else {
            Err(Error::SessionCloseTimeout)
        }
    }

    fn decrypt_into_inner(
        &self,
        data: &[u8],
        key_id: &[u8],
        iv: &[u8],
        scheme: EncryptionScheme,
        subsamples: &[SubsampleEntry],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let data_size = len_u32(data.len(), "data")?;
        let key_id_size = len_u32(key_id.len(), "key_id")?;
        let iv_size = len_u32(iv.len(), "iv")?;
        let num_subs = len_u32(subsamples.len(), "subsamples")?;
        let (scheme_raw, pattern) = scheme.to_raw();

        let input = InputBuffer2 {
            data: slice_ptr_or_null(data),
            data_size,
            encryption_scheme: scheme_raw,
            key_id: slice_ptr_or_null(key_id),
            key_id_size,
            _pad0: 0,
            iv: slice_ptr_or_null(iv),
            iv_size,
            _pad1: 0,
            subsamples: slice_ptr_or_null(subsamples),
            num_subsamples: num_subs,
            _pad2: 0,
            pattern,
            timestamp: 0,
        };

        // Lend `out` to `Host::Allocate` so steady-state calls do zero allocations
        // and zero extra copies.
        if out.capacity() > 0 {
            self.host.state.borrow_mut().spare_buf = Some(std::mem::take(out));
        }

        let mut block = RustDecryptedBlock::new();
        let status = self
            .cdm
            .decrypt(&input, (&mut block as *mut RustDecryptedBlock).cast());

        // Reclaim the spare buffer if the CDM did not consume it.
        if let Some(unused) = self.host.state.borrow_mut().spare_buf.take() {
            *out = unused;
        }

        if status != STATUS_SUCCESS {
            return Err(Error::Decrypt(DecryptStatus::from_raw(status)));
        }
        let Some(buf) = block.take_buffer() else {
            return Err(Error::NoDecryptedBuffer);
        };
        *out = buf.into_vec();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Public API: CdmHost
// ---------------------------------------------------------------------------

/// A handle to a Widevine CDM instance.
///
/// Multiple `CdmHost` instances opened against the same library share a single
/// refcounted `LoadedModule` (`InitializeCdmModule_4` runs once; `DeinitializeCdmModule`
/// runs when the last instance drops), while each `CdmHost` owns its own isolated
/// CDM instance and `Host` state.
///
/// Chromium's CDM contract binds an instance to the thread that created it, so
/// `CdmHost` is `!Send + !Sync`.
pub struct CdmHost {
    inner: Rc<CdmInner>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl CdmHost {
    /// Load and initialize a CDM instance from `path`. Probes ABI `v12 -> v11 -> v10`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let module = LoadedModule::open(path)?;
        let mut host = HostObject::new(12);
        let (cdm, abi_version) = module.create_instance(&mut host)?;
        let inner = Rc::new(CdmInner {
            cdm,
            abi_version: abi_version as u32,
            host,
            module,
        });

        inner.cdm.initialize(false, false, false);
        inner.drain_due_timers(MAX_TIMER_STEPS, || inner.host.state.borrow().initialized);

        let (initialized, init_ok) = {
            let st = inner.host.state.borrow();
            (st.initialized, st.init_ok)
        };
        if !initialized {
            return Err(Error::Timeout("Initialize"));
        }
        if init_ok {
            Ok(Self {
                inner,
                _not_send_sync: PhantomData,
            })
        } else {
            Err(Error::Initialize(path.to_path_buf()))
        }
    }

    /// Ensure a CDM exists under `dir`, then [`open`](Self::open) it.
    pub fn install_or_open(dir: impl AsRef<Path>) -> Result<Self> {
        let path = vendor::ensure(dir.as_ref())?;
        Self::open(path)
    }

    /// The negotiated `ContentDecryptionModule` ABI version (`12`, `11`, or `10`).
    pub fn abi_version(&self) -> u32 {
        self.inner.abi_version
    }

    /// The CDM version string returned by `GetCdmVersion()`, if exported.
    pub fn cdm_version(&self) -> Option<&str> {
        self.inner.module.cdm_version.as_deref()
    }

    /// Fire any CDM timers whose deadline has already elapsed.
    ///
    /// Useful for long-running playback loops that want to let the CDM emit
    /// scheduled renewal or expiration updates between tracks.
    pub fn poll_timers(&self) {
        self.inner.drain_due_timers(MAX_TIMER_STEPS, || false);
    }

    /// The earliest pending CDM timer deadline, if any.
    pub fn next_timer_deadline(&self) -> Option<Instant> {
        self.inner.host.state.borrow().next_timer_deadline()
    }

    /// Pass a server certificate to the CDM for Widevine privacy mode.
    ///
    /// If the license server returned a `SignedMessage` (`type == 5`), unwrap
    /// it with [`unwrap_service_certificate`] first.
    pub fn set_server_certificate(&self, cert: &[u8]) -> Result<()> {
        let pid = self.inner.alloc_promise();
        self.inner
            .cdm
            .set_server_certificate(pid, cert)
            .map_err(Error::InvalidInput)?;

        match self.inner.await_promise(pid, |_, out| out.is_some()) {
            Some(PromiseOutcome::Resolved) => Ok(()),
            Some(other) => Err(other
                .into_rejection_error()
                .unwrap_or(Error::Timeout("SetServerCertificate"))),
            None => Err(Error::Timeout("SetServerCertificate")),
        }
    }

    /// Open a temporary session and generate its initial license request.
    ///
    /// Returns [`Error::IndividualizationRequired`] if the CDM emits
    /// `kIndividualizationRequest` because it lacks a device certificate.
    pub fn create_session(
        &self,
        init_data_type: InitDataType,
        init_data: &[u8],
    ) -> Result<CdmSession> {
        let pid = self.inner.alloc_promise();
        self.inner
            .cdm
            .create_session(
                pid,
                SESSION_TYPE_TEMPORARY,
                init_data_type.to_raw(),
                init_data,
            )
            .map_err(Error::InvalidInput)?;

        let outcome = self.inner.await_promise(pid, |st, out| match out {
            Some(PromiseOutcome::NewSession(sid)) => {
                st.sessions.get(sid).is_some_and(|s| !s.messages.is_empty())
            }
            _ => false,
        });

        let id_bytes = match outcome {
            Some(PromiseOutcome::NewSession(sid)) if !sid.is_empty() => sid,
            Some(PromiseOutcome::NewSession(_)) => return Err(Error::NoSessionId),
            Some(other) => {
                return Err(other
                    .into_rejection_error()
                    .unwrap_or(Error::Timeout("CreateSessionAndGenerateRequest")));
            }
            None => return Err(Error::Timeout("CreateSessionAndGenerateRequest")),
        };

        let msg = self
            .inner
            .host
            .state
            .borrow_mut()
            .sessions
            .get_mut(&id_bytes)
            .and_then(|s| s.messages.pop_front());

        let Some(msg) = msg else {
            let _ = self.inner.close_raw_session(&id_bytes);
            return Err(Error::NoChallenge);
        };

        if msg.kind != SessionMessageType::LicenseRequest {
            let _ = self.inner.close_raw_session(&id_bytes);
            return if msg.kind == SessionMessageType::IndividualizationRequest {
                Err(Error::IndividualizationRequired)
            } else {
                Err(Error::UnexpectedMessageType(msg.kind))
            };
        }

        Ok(CdmSession::new(Rc::clone(&self.inner), id_bytes, msg.data))
    }

    /// Decrypt one CENC or CBCS buffer using keys loaded in any open session.
    ///
    /// Moves the decrypted `Vec<u8>` directly out of the CDM host buffer with
    /// zero extra copies. For zero-allocation reuse across frames, see
    /// [`decrypt_into`](Self::decrypt_into).
    pub fn decrypt(
        &self,
        data: &[u8],
        key_id: &[u8],
        iv: &[u8],
        scheme: EncryptionScheme,
        subsamples: &[SubsampleEntry],
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.inner
            .decrypt_into_inner(data, key_id, iv, scheme, subsamples, &mut out)?;
        Ok(out)
    }

    /// Decrypt one CENC or CBCS buffer into `out`, reusing its heap allocation
    /// when large enough (zero allocations and zero extra copies in steady state).
    pub fn decrypt_into(
        &self,
        data: &[u8],
        key_id: &[u8],
        iv: &[u8],
        scheme: EncryptionScheme,
        subsamples: &[SubsampleEntry],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        self.inner
            .decrypt_into_inner(data, key_id, iv, scheme, subsamples, out)
    }
}

#[cfg(test)]
mod tests {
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
}
