//! Merge policies for settings and ordered collections.
//!
//! Operations arrive in causal order: a device applies a segment only after
//! everything its author had seen. So an edit of an unknown entity can only
//! mean that the entity was deleted.

pub mod collection;
pub mod lww_map;
pub mod ordered_tree;
mod stamps;
