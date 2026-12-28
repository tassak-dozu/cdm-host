//! Error, status, and exception types for `cdm-host`.

use std::fmt;
use std::path::PathBuf;

/// `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong opening, sourcing, or driving the CDM.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("could not load CDM library at {}", path.display())]
    Load {
        path: PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("{} is missing required symbol `{symbol}`", path.display())]
    MissingSymbol {
        path: PathBuf,
        symbol: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("{} supports none of ContentDecryptionModule_12, _11, or _10", .0.display())]
    UnsupportedAbi(PathBuf),
    #[error("the CDM at {} failed to initialize", .0.display())]
    Initialize(PathBuf),
    #[error("the CDM session is closed")]
    SessionClosed,
    #[error(
        "the CDM rejected the request (exception={exception}, system_code={system_code}{})",
        format_msg(message)
    )]
    Rejected {
        exception: Exception,
        system_code: u32,
        message: String,
    },
    #[error("the CDM produced no session id")]
    NoSessionId,
    #[error("the CDM produced no license challenge")]
    NoChallenge,
    #[error(
        "the CDM has no device certificate yet (returned kIndividualizationRequest); \
         provision it in a browser or use a provisioned CDM"
    )]
    IndividualizationRequired,
    #[error("the CDM returned unexpected message type {0}")]
    UnexpectedMessageType(SessionMessageType),
    #[error("the license did not change any keys")]
    NoKeyChange,
    #[error("the license left no key usable (status={status}, system_code={system_code})")]
    KeyNotUsable {
        status: KeyStatus,
        system_code: u32,
        keys: Vec<KeyInfo>,
    },
    #[error("the CDM did not confirm session close")]
    SessionCloseTimeout,
    #[error("the CDM did not resolve {0} before timers drained")]
    Timeout(&'static str),
    #[error("CDM decrypt failed: {0}")]
    Decrypt(DecryptStatus),
    #[error("the CDM returned no decrypted buffer")]
    NoDecryptedBuffer,
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("{context}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "no Widevine CDM found on the system — install Chrome/Brave/Chromium, point at a \
         CDM with $WIDEVINE_CDM, or enable the `download` feature"
    )]
    NoCdmFound,
    #[cfg(feature = "download")]
    #[error("{context}")]
    Download {
        context: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[cfg(feature = "download")]
    #[error("unexpected CDM package contents: {0}")]
    Package(String),
}

fn format_msg(msg: &str) -> String {
    if msg.is_empty() {
        String::new()
    } else {
        format!(", message={msg}")
    }
}

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }
}

/// W3C EME / `cdm::Exception` used by `OnRejectPromise`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exception {
    TypeError,
    NotSupportedError,
    InvalidStateError,
    QuotaExceededError,
    Unknown(u32),
}

impl Exception {
    pub(crate) fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::TypeError,
            1 => Self::NotSupportedError,
            2 => Self::InvalidStateError,
            3 => Self::QuotaExceededError,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for Exception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypeError => f.write_str("TypeError"),
            Self::NotSupportedError => f.write_str("NotSupportedError"),
            Self::InvalidStateError => f.write_str("InvalidStateError"),
            Self::QuotaExceededError => f.write_str("QuotaExceededError"),
            Self::Unknown(code) => write!(f, "Unknown({code})"),
        }
    }
}

/// A non-success `cdm::Status` from `ContentDecryptionModule::Decrypt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecryptStatus {
    NeedMoreData,
    NoKey,
    InitializationError,
    DecryptError,
    DecodeError,
    DeferredInitialization,
    Unknown(u32),
}

impl DecryptStatus {
    pub(crate) fn from_raw(status: u32) -> Self {
        match status {
            1 => Self::NeedMoreData,
            2 => Self::NoKey,
            3 => Self::InitializationError,
            4 => Self::DecryptError,
            5 => Self::DecodeError,
            6 => Self::DeferredInitialization,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for DecryptStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedMoreData => f.write_str("need more data"),
            Self::NoKey => f.write_str("no key"),
            Self::InitializationError => f.write_str("initialization error"),
            Self::DecryptError => f.write_str("decrypt error"),
            Self::DecodeError => f.write_str("decode error"),
            Self::DeferredInitialization => f.write_str("deferred initialization"),
            Self::Unknown(code) => write!(f, "unknown status ({code})"),
        }
    }
}

/// A `cdm::KeyStatus` / `cdm::KeyStatus_2` reported by the CDM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyStatus {
    Usable,
    InternalError,
    Expired,
    OutputRestricted,
    OutputDownscaled,
    StatusPending,
    Released,
    UsableInFuture,
    Unknown(u32),
}

impl KeyStatus {
    pub(crate) fn from_raw(status: u32) -> Self {
        match status {
            0 => Self::Usable,
            1 => Self::InternalError,
            2 => Self::Expired,
            3 => Self::OutputRestricted,
            4 => Self::OutputDownscaled,
            5 => Self::StatusPending,
            6 => Self::Released,
            7 => Self::UsableInFuture,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for KeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usable => f.write_str("usable"),
            Self::InternalError => f.write_str("internal error"),
            Self::Expired => f.write_str("expired"),
            Self::OutputRestricted => f.write_str("output restricted"),
            Self::OutputDownscaled => f.write_str("output downscaled"),
            Self::StatusPending => f.write_str("status pending"),
            Self::Released => f.write_str("released"),
            Self::UsableInFuture => f.write_str("usable in future"),
            Self::Unknown(code) => write!(f, "unknown({code})"),
        }
    }
}

/// Key metadata reported by `Host::OnSessionKeysChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub key_id: Vec<u8>,
    pub status: KeyStatus,
    pub system_code: u32,
}

/// `cdm::MessageType` emitted by `Host::OnSessionMessage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionMessageType {
    LicenseRequest,
    LicenseRenewal,
    LicenseRelease,
    IndividualizationRequest,
    Unknown(u32),
}

impl SessionMessageType {
    pub(crate) fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::LicenseRequest,
            1 => Self::LicenseRenewal,
            2 => Self::LicenseRelease,
            3 => Self::IndividualizationRequest,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for SessionMessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LicenseRequest => f.write_str("license-request"),
            Self::LicenseRenewal => f.write_str("license-renewal"),
            Self::LicenseRelease => f.write_str("license-release"),
            Self::IndividualizationRequest => f.write_str("individualization-request"),
            Self::Unknown(code) => write!(f, "unknown({code})"),
        }
    }
}

/// A message emitted by the CDM for a session (e.g., initial challenge or renewal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMessage {
    pub kind: SessionMessageType,
    pub data: Vec<u8>,
}

#[cfg(test)]
mod tests {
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
}
