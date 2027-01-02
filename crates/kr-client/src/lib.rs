//! A device's side of a vault: its own log, everyone else's, and the keys to
//! read them. The client decides what to store and fetch, and its host does it.

mod author;
mod change;
mod client;
mod entry;
mod io;
mod journal;
mod peers;
mod proposal;
mod replica;
mod restart;
mod sizes;
mod snapshots;
mod trace;
mod unlock;
mod vault;

pub use change::{Candidate, Change};
pub use client::{Client, Notice};
pub use entry::Entry;
pub use io::{Changes, Plan, PutMode, Received, Request, RequestId, Stored};
pub use journal::{Batch, Journal};
pub use replica::Policies;
pub use vault::{Anchor, Epochs, Identity, Locator};
