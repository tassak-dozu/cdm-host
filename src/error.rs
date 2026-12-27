//! The crate's error type and mapping from the C shim's return codes.

use std::fmt;
use std::os::raw::c_int;
use std::path::PathBuf;

/// `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong opening, sourcing, or driving the CDM.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("CDM path is not valid UTF-8: {}", .0.display())]
    NonUtf8Path(PathBuf),
    #[error("CDM path contains a NUL byte: {}", .0.display())]
    NulInPath(PathBuf),
    #[error("could not load the CDM library at {}", .0.display())]
    Load(PathBuf),
    #[error("{} does not export the CDM entry points", .0.display())]
    MissingSymbols(PathBuf),
    #[error("the CDM supports none of ContentDecryptionModule_12, _11, or _10")]
    UnsupportedAbi,
    #[error("the CDM failed to initialize")]
    Initialize,
    #[error("no CDM is open")]
    NotOpen,
    #[error("out of memory in CDM shim")]
    OutOfMemory,
    #[error("unsupported init_data_type")]
    InvalidInitDataType,
    #[error("the CDM rejected the request (exception={exception}, system_code={system_code}{})", format_msg(.message))]
    Rejected {
        exception: u32,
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
    UnexpectedMessageType(u32),
    #[error("the license did not change any keys")]
    NoKeyChange,
    #[error("the license left no key usable (last status: {0})")]
    KeyNotUsable(KeyStatus),
    #[error("the CDM did not confirm session close")]
    SessionCloseTimeout,
    #[error("CDM decrypt failed: {0}")]
    Decrypt(DecryptStatus),
    #[error("the CDM returned no decrypted buffer")]
    NoDecryptedBuffer,
    #[error("{call} returned unknown code {code}")]
    Unknown { call: &'static str, code: c_int },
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

    pub(crate) fn from_open(code: c_int, path: PathBuf) -> Self {
        match code {
            1 => Error::Load(path),
            2 => Error::MissingSymbols(path),
            3 => Error::UnsupportedAbi,
            4 => Error::Initialize,
            code => Error::Unknown {
                call: "ch_open",
                code,
            },
        }
    }

    pub(crate) fn from_set_cert(code: c_int, rejected: Error) -> Self {
        match code {
            10 => Error::NotOpen,
            61 => rejected,
            62 => Error::Initialize,
            code => Error::Unknown {
                call: "ch_set_server_certificate",
                code,
            },
        }
    }

    pub(crate) fn from_create_session(code: c_int, rejected: Error) -> Self {
        match code {
            10 => Error::NotOpen,
            11 => rejected,
            12 => Error::NoChallenge,
            13 => Error::OutOfMemory,
            14 => Error::NoSessionId,
            15 => Error::InvalidInitDataType,
            code => Error::Unknown {
                call: "ch_create_session",
                code,
            },
        }
    }

    pub(crate) fn from_update(code: c_int, rejected: Error) -> Self {
        match code {
            20 => Error::NotOpen,
            21 => rejected,
            22 => Error::NoKeyChange,
            code => match code.checked_sub(50).and_then(KeyStatus::from_raw) {
                Some(status) => Error::KeyNotUsable(status),
                None => Error::Unknown {
                    call: "ch_update_session",
                    code,
                },
            },
        }
    }

    pub(crate) fn from_close_session(code: c_int, rejected: Error) -> Self {
        match code {
            40 => Error::NotOpen,
            41 => rejected,
            42 => Error::SessionCloseTimeout,
            code => Error::Unknown {
                call: "ch_close_session",
                code,
            },
        }
    }

    pub(crate) fn from_decrypt(code: c_int) -> Self {
        match code {
            30 => Error::NotOpen,
            40 => Error::NoDecryptedBuffer,
            41 => Error::OutOfMemory,
            code => match code.checked_sub(31).and_then(DecryptStatus::from_raw) {
                Some(status) => Error::Decrypt(status),
                None => Error::Unknown {
                    call: "ch_decrypt",
                    code,
                },
            },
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
}

impl DecryptStatus {
    fn from_raw(status: c_int) -> Option<Self> {
        Some(match status {
            1 => Self::NeedMoreData,
            2 => Self::NoKey,
            3 => Self::InitializationError,
            4 => Self::DecryptError,
            5 => Self::DecodeError,
            6 => Self::DeferredInitialization,
            _ => return None,
        })
    }
}

impl fmt::Display for DecryptStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NeedMoreData => "need more data",
            Self::NoKey => "no key",
            Self::InitializationError => "initialization error",
            Self::DecryptError => "decrypt error",
            Self::DecodeError => "decode error",
            Self::DeferredInitialization => "deferred initialization",
        })
    }
}

/// A non-usable `cdm::KeyStatus` / `cdm::KeyStatus_2` reported by the CDM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyStatus {
    InternalError,
    Expired,
    OutputRestricted,
    OutputDownscaled,
    StatusPending,
    Released,
    UsableInFuture,
}

impl KeyStatus {
    fn from_raw(status: c_int) -> Option<Self> {
        Some(match status {
            1 => Self::InternalError,
            2 => Self::Expired,
            3 => Self::OutputRestricted,
            4 => Self::OutputDownscaled,
            5 => Self::StatusPending,
            6 => Self::Released,
            7 => Self::UsableInFuture,
            _ => return None,
        })
    }
}

impl fmt::Display for KeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InternalError => "internal error",
            Self::Expired => "expired",
            Self::OutputRestricted => "output restricted",
            Self::OutputDownscaled => "output downscaled",
            Self::StatusPending => "status pending",
            Self::Released => "released",
            Self::UsableInFuture => "usable in future",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_codes_map_to_status() {
        assert!(matches!(
            Error::from_decrypt(33),
            Error::Decrypt(DecryptStatus::NoKey)
        ));
        assert!(matches!(Error::from_decrypt(30), Error::NotOpen));
        assert!(matches!(Error::from_decrypt(40), Error::NoDecryptedBuffer));
        assert!(matches!(Error::from_decrypt(41), Error::OutOfMemory));
    }

    #[test]
    fn update_codes_map_to_key_status() {
        let dummy = Error::Rejected {
            exception: 2,
            system_code: 17,
            message: "bad".into(),
        };
        assert!(matches!(
            Error::from_update(53, dummy),
            Error::KeyNotUsable(KeyStatus::OutputRestricted)
        ));
        assert!(matches!(
            Error::from_update(
                57,
                Error::Rejected {
                    exception: 0,
                    system_code: 0,
                    message: String::new()
                }
            ),
            Error::KeyNotUsable(KeyStatus::UsableInFuture)
        ));
    }

    #[test]
    fn open_code_three_maps_to_unsupported_abi() {
        assert!(matches!(
            Error::from_open(3, PathBuf::from("x.so")),
            Error::UnsupportedAbi
        ));
    }

    #[test]
    fn rejected_error_formats_details() {
        let err = Error::Rejected {
            exception: 2,
            system_code: 17,
            message: "invalid cert".into(),
        };
        let text = err.to_string();
        assert!(text.contains("exception=2"));
        assert!(text.contains("system_code=17"));
        assert!(text.contains("invalid cert"));
    }
}
