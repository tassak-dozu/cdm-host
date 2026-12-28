//! Owned temporary CDM session handle.

use std::marker::PhantomData;
use std::rc::Rc;
use std::time::SystemTime;

use crate::error::{Error, KeyInfo, KeyStatus, Result, SessionMessage};
use crate::host::PromiseOutcome;
use crate::CdmInner;

/// An open temporary CDM session owning a license challenge and its loaded keys.
///
/// Multiple `CdmSession` values may stay alive simultaneously so the CDM holds
/// keys for overlapping tracks. Dropping a `CdmSession` calls `CloseSession` on
/// the CDM; `Rc<CdmInner>` guarantees the CDM stays alive until its last session
/// closes cleanly.
pub struct CdmSession {
    inner: Rc<CdmInner>,
    id_bytes: Vec<u8>,
    id_str: String,
    challenge: Vec<u8>,
    closed: bool,
    _not_send_sync: PhantomData<*mut ()>,
}

impl CdmSession {
    pub(crate) fn new(inner: Rc<CdmInner>, id_bytes: Vec<u8>, challenge: Vec<u8>) -> Self {
        let id_str = String::from_utf8_lossy(&id_bytes).into_owned();
        Self {
            inner,
            id_bytes,
            id_str,
            challenge,
            closed: false,
            _not_send_sync: PhantomData,
        }
    }

    /// The CDM-assigned session ID (lossy UTF-8 view).
    pub fn id(&self) -> &str {
        &self.id_str
    }

    /// The raw CDM-assigned session ID bytes.
    pub fn id_bytes(&self) -> &[u8] {
        &self.id_bytes
    }

    /// The initial license challenge bytes to send to the license server.
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Whether this session has been closed (either locally or by the CDM).
    pub fn is_closed(&self) -> bool {
        self.closed
            || self
                .inner
                .host
                .state
                .borrow()
                .sessions
                .get(&self.id_bytes)
                .is_none_or(|s| s.closed)
    }

    /// Snapshot of key metadata last reported for this session.
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.inner
            .host
            .state
            .borrow()
            .sessions
            .get(&self.id_bytes)
            .map(|s| s.keys.clone())
            .unwrap_or_default()
    }

    /// Last session expiration wall time reported by `OnExpirationChange`.
    pub fn expiration(&self) -> Option<SystemTime> {
        self.inner
            .host
            .state
            .borrow()
            .sessions
            .get(&self.id_bytes)
            .and_then(|s| s.expiration)
    }

    /// Drain any subsequent messages emitted by the CDM (e.g., `LicenseRenewal`).
    pub fn take_messages(&mut self) -> Vec<SessionMessage> {
        self.inner
            .host
            .state
            .borrow_mut()
            .sessions
            .get_mut(&self.id_bytes)
            .map(|s| s.messages.drain(..).collect())
            .unwrap_or_default()
    }

    /// Feed a license response into this session. Succeeds once at least one
    /// key in the session becomes usable.
    pub fn update(&mut self, license: &[u8]) -> Result<()> {
        if self.closed {
            return Err(Error::SessionClosed);
        }

        let had_usable_key = {
            let mut st = self.inner.host.state.borrow_mut();
            let Some(sess) = st.sessions.get_mut(&self.id_bytes) else {
                self.closed = true;
                return Err(Error::SessionClosed);
            };
            if sess.closed {
                self.closed = true;
                return Err(Error::SessionClosed);
            }
            sess.keys_changed = false;
            sess.has_usable_key
        };

        let pid = self.inner.alloc_promise();
        self.inner
            .cdm
            .update_session(pid, &self.id_bytes, license)?;

        let outcome = self.inner.await_promise(pid, |st, out| {
            let Some(sess) = st.sessions.get(&self.id_bytes) else {
                return true;
            };
            if sess.closed || (sess.keys_changed && sess.has_usable_key) {
                return true;
            }
            // For renewals on an already-usable session, stop once the promise
            // resolves rather than waiting for a redundant key-change callback.
            had_usable_key && matches!(out, Some(PromiseOutcome::Resolved))
        });
        let session_closed = self
            .inner
            .host
            .state
            .borrow()
            .sessions
            .get(&self.id_bytes)
            .is_none_or(|s| s.closed);
        if session_closed {
            self.closed = true;
        }
        let is_resolved = matches!(outcome, Some(PromiseOutcome::Resolved));
        if let Some(err) = outcome.and_then(PromiseOutcome::into_rejection_error) {
            return Err(err);
        }

        let st = self.inner.host.state.borrow();
        let Some(sess) = st.sessions.get(&self.id_bytes) else {
            return Err(Error::SessionClosed);
        };
        if sess.closed {
            return Err(Error::SessionClosed);
        }
        if sess.keys_changed {
            if sess.has_usable_key {
                return Ok(());
            }
            if let Some(first_bad) = sess.keys.iter().find(|k| k.status != KeyStatus::Usable) {
                return Err(Error::KeyNotUsable {
                    status: first_bad.status,
                    system_code: first_bad.system_code,
                    keys: sess.keys.clone(),
                });
            }
            return Err(Error::NoKeyChange);
        }
        if had_usable_key && is_resolved {
            return Ok(());
        }
        Err(Error::NoKeyChange)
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
        self.inner.close_raw_session(&self.id_bytes)
    }
}

impl Drop for CdmSession {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}
