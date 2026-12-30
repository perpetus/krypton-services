//! Folder-backed objects on a host-controlled mount. Qualify each location
//! separately before advertising filesystem capabilities to a client.

mod diagnostics;
mod paths;
mod staging;
mod store;

#[cfg(not(windows))]
#[path = "other.rs"]
mod platform;
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Windows path inspection and publication require Win32 calls"
)]
#[path = "windows.rs"]
mod platform;

pub use store::{FolderMode, FolderStore, KeyFingerprint};

#[cfg(test)]
mod tests;
