use std::io;

use kr_proto::diagnostics::{Context, Error, ErrorCode};

pub(crate) enum FsError {
    Io(io::Error),
    UnsafePath,
}

impl From<io::Error> for FsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl FsError {
    pub(crate) fn is_missing(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::NotFound)
    }

    pub(crate) fn in_context(self, context: Context) -> Error {
        let code = match self {
            Self::UnsafePath => ErrorCode::StoreUnsafe,
            Self::Io(error) => match error.kind() {
                io::ErrorKind::AlreadyExists => ErrorCode::StorePrecondition,
                io::ErrorKind::InvalidInput
                | io::ErrorKind::Unsupported
                | io::ErrorKind::CrossesDevices => ErrorCode::StoreUnsupported,
                io::ErrorKind::PermissionDenied => ErrorCode::StorePermission,
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => {
                    ErrorCode::QuotaExceeded
                }
                io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ResourceBusy
                | io::ErrorKind::NotFound => ErrorCode::StoreBusy,
                _ => ErrorCode::StoreIo,
            },
        };
        context.error(code)
    }
}
