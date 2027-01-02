//! What an opened envelope hands to a record's reader.

use zeroize::Zeroizing;

use crate::diagnostics::ErrorCode;
use crate::envelope::ObjectKind;

/// Plaintext whose signature and seal were both verified. Only an envelope can
/// make one, so a reader that takes it never sees unauthenticated bytes. They
/// can be keys, so nothing is left of them in memory.
pub struct AuthenticatedBody {
    kind: ObjectKind,
    bytes: Zeroizing<Vec<u8>>,
}

impl AuthenticatedBody {
    pub(crate) fn new(kind: ObjectKind, bytes: Vec<u8>) -> Self {
        let bytes = Zeroizing::new(bytes);
        Self { kind, bytes }
    }

    /// The record's bytes, if it is the kind of record the reader expects.
    pub fn record(&self, kind: ObjectKind) -> Result<&[u8], ErrorCode> {
        if self.kind == kind {
            Ok(&self.bytes)
        } else {
            Err(ErrorCode::ProtoScope)
        }
    }
}
