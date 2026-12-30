//! Framing, typed layout keys, and the authenticated codec boundary.

pub mod codec;
pub mod diagnostics;
pub mod envelope;
pub mod layout;
pub mod scope;
pub mod wire;

pub type Digest = [u8; 32];
pub type DeviceId = [u8; 32];
pub type CollectionId = [u8; 16];
pub type EntityId = [u8; 16];
