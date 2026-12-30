//! What the user's changes mean for the vault.

use kr_engine::log::Op;
use kr_engine::{CollectionId, EntityId};
use kr_features::lww_map::{Change, LwwMap};
use kr_features::ordered_tree::Position;

use crate::catalog::{Item, MAX_VALUE, POSITION};
use crate::order;

pub(crate) struct Edit {
    collection: CollectionId,
    pub ops: Vec<Op>,
    /// The vault has values that this browser hasn't taken over.
    pub is_behind: bool,
}

impl Edit {
    pub fn new(collection: CollectionId) -> Self {
        Self {
            collection,
            ops: Vec::new(),
            is_behind: false,
        }
    }

    fn push(&mut self, entity: EntityId, change: &Change) {
        let (kind, payload) = change.encode();
        self.ops.push(Op {
            collection: self.collection,
            entity,
            kind,
            payload,
        });
    }

    pub fn set(&mut self, entity: EntityId, field: u32, value: &[u8]) {
        if value.len() <= MAX_VALUE {
            let value = value.to_vec();
            self.push(entity, &Change::Set { field, value });
        }
    }

    pub fn place(&mut self, entity: EntityId, position: &Position) {
        self.set(entity, POSITION, &order::encode(position));
    }

    pub fn delete(&mut self, entity: EntityId) {
        self.push(entity, &Change::Delete);
    }

    /// Adds what the vault doesn't have of an item.
    pub fn complete(&mut self, entity: EntityId, item: &Item, merged: &LwwMap) {
        if !merged.contains(&entity) {
            self.push(entity, &Change::Create);
        }
        for (&field, value) in &item.fields {
            match merged.field(&entity, field) {
                Some(known) => self.is_behind |= known != value,
                None => self.set(entity, field, value),
            }
        }
    }

    /// Finds what the user changed. `updated` are the vault's values if a field
    /// can also be new because the browser was updated. A value that another
    /// device has for it counts, and this browser's default doesn't.
    pub fn compare(
        &mut self,
        entity: EntityId,
        before: &Item,
        after: &Item,
        updated: Option<&LwwMap>,
    ) {
        let is_known = |field| updated.is_some_and(|merged| merged.field(&entity, field).is_some());
        for (&field, value) in &after.fields {
            match before.fields.get(&field) {
                Some(known) if known == value => (),
                None if is_known(field) => self.is_behind = true,
                _ => self.set(entity, field, value),
            }
        }
        for &field in before.fields.keys() {
            if !after.fields.contains_key(&field) {
                self.push(entity, &Change::Clear { field });
            }
        }
    }
}
