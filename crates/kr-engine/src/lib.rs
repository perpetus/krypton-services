//! Deterministic log and retention decisions over records authenticated by the host.

pub mod audit;
pub mod frontier;
pub mod gc;
pub mod log;
pub mod membership;
pub mod snapshot;
pub mod wire;

pub use kr_proto::diagnostics;
pub use kr_proto::{CollectionId, DeviceId, Digest, EntityId};

use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OpId {
    pub device: DeviceId,
    pub sequence: NonZeroU64,
    pub index: u32,
}

/// A total order that extends causality for well-formed writes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Stamp {
    pub lamport: NonZeroU64,
    pub op: OpId,
}
