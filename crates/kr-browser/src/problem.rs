//! What went wrong, in the terms of the person in front of the screen.

use kr_proto::diagnostics::{Error, ErrorCode};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Problem {
    #[default]
    None,
    FolderMissing,
    /// No permission, or the drive is full.
    FolderDenied,
    KeyMistyped,
    /// A key of other data, or one that was replaced.
    KeyWrong,
    /// Another device removed this one.
    Removed,
    Damaged,
    /// Written by a newer version of Krypton.
    TooNew,
    /// Some files haven't arrived in the folder yet.
    FilesMissing,
    Failed,
}

/// The first problem of a run, and the error behind it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Trouble {
    pub problem: Problem,
    pub code: Option<ErrorCode>,
    /// Trying again won't help.
    pub is_final: bool,
}

impl Trouble {
    pub(crate) fn add(&mut self, other: Self) {
        if self.problem == Problem::None {
            *self = Self {
                code: self.code.or(other.code),
                ..other
            };
        }
    }

    fn new(problem: Problem, code: ErrorCode) -> Self {
        Self {
            problem,
            code: Some(code),
            is_final: false,
        }
    }

    /// The folder didn't do what it was asked for.
    pub(crate) fn store(error: &Error) -> Self {
        let problem = match error.code {
            ErrorCode::StorePermission | ErrorCode::QuotaExceeded => Problem::FolderDenied,
            // Another program still uses the file. That passes.
            ErrorCode::StoreBusy => Problem::None,
            _ => Problem::Failed,
        };
        Self::new(problem, error.code)
    }

    /// The recovery key didn't lead into the vault.
    pub(crate) fn entry(error: &Error) -> Self {
        let problem = match error.code {
            ErrorCode::AuthDenied | ErrorCode::AuthRevoked => Problem::KeyWrong,
            _ => return Self::from(*error),
        };
        Self::new(problem, error.code)
    }

    /// The client gave up for good.
    pub(crate) fn stopped(error: Error) -> Self {
        Self {
            is_final: true,
            ..Self::from(error)
        }
    }
}

impl From<Error> for Trouble {
    fn from(error: Error) -> Self {
        let problem = match error.code {
            ErrorCode::AuthRevoked => Problem::Removed,
            ErrorCode::ProtoUnsupported => Problem::TooNew,
            ErrorCode::EngineChainGap => Problem::FilesMissing,
            ErrorCode::ProtoSize
            | ErrorCode::ProtoFraming
            | ErrorCode::ProtoScope
            | ErrorCode::ProtoBadSignature
            | ErrorCode::ProtoAuthentication
            | ErrorCode::ProtoBody
            | ErrorCode::AuthDenied
            | ErrorCode::EngineChainConflict
            | ErrorCode::EngineInvalidOp
            | ErrorCode::EngineDependency
            | ErrorCode::FeatureConflict => Problem::Damaged,
            _ => Problem::Failed,
        };
        Self::new(problem, error.code)
    }
}

impl From<Problem> for Trouble {
    fn from(problem: Problem) -> Self {
        Self {
            problem,
            ..Self::default()
        }
    }
}
