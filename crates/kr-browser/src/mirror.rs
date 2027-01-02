//! What the browser had of one kind when it was last in line with the vault.
//! Where the browser differs from it, the user has changed something. Where the
//! vault does, another device has.

use std::collections::{BTreeMap, BTreeSet};

use kr_engine::EntityId;
use kr_features::lww_map::LwwMap;
use kr_features::ordered_tree::Position;
use kr_proto::diagnostics::{Entropy, ErrorCode};
use kr_proto::wire::{Fields, Writer, once, push, required};

use crate::catalog::{Item, Kind, MAX_VALUE, POSITION};
use crate::edit::Edit;
use crate::{order, same};

const MAX_ENTRIES: usize = 1 << 16;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Mirror {
    pub kind: Kind,
    /// In the browser's order.
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    entity: EntityId,
    position: Option<Position>,
    item: Item,
}

impl Mirror {
    /// Puts the browser's items together with what the vault already has. Where
    /// both know an item, the vault's values will win. Nothing gets lost.
    pub fn join(
        kind: Kind,
        items: Vec<Item>,
        merged: &LwwMap,
        entropy: &mut dyn Entropy,
    ) -> Result<(Self, Edit), ErrorCode> {
        let known = same::find(kind, &items, merged);
        let mut last = merged
            .entities()
            .filter_map(|entity| position(merged, entity))
            .max();
        let mut edit = Edit::new(kind.collection());
        let mut entries = Vec::new();
        for (item, known) in items.into_iter().zip(known) {
            let entity = match known {
                Some(entity) => entity,
                None => new_entity(entropy)?,
            };
            edit.complete(entity, &item, merged);
            let mut position = position(merged, &entity);
            if position.is_none()
                && kind.can_grow()
                && let Ok(next) = Position::between(last.as_ref(), None)
            {
                edit.place(entity, &next);
                last = Some(next.clone());
                position = Some(next);
            }
            entries.push(Entry {
                entity,
                position,
                item,
            });
        }
        let mut mirror = Self { kind, entries };
        // Another device can have put something where nothing fits behind it.
        if kind.can_grow() && mirror.entries.iter().any(|entry| entry.position.is_none()) {
            mirror.place(&mut edit)?;
        }
        Ok((mirror, edit))
    }

    /// Takes over what the browser has now, and says what the user changed.
    pub fn follow(
        &mut self,
        items: Vec<Item>,
        merged: &LwwMap,
        entropy: &mut dyn Entropy,
    ) -> Result<Edit, ErrorCode> {
        let mut edit = Edit::new(self.kind.collection());
        let updated = (self.kind == Kind::Settings).then_some(merged);
        let mut order = self.entities();
        let mut known: BTreeMap<u64, Entry> = std::mem::take(&mut self.entries)
            .into_iter()
            .map(|entry| (entry.item.id, entry))
            .collect();
        for item in items {
            let entry = if let Some(entry) = known.remove(&item.id) {
                edit.compare(entry.entity, &entry.item, &item, updated);
                Entry { item, ..entry }
            } else {
                let entity = match self.kind.shared(item.id) {
                    Some(entity) => entity,
                    None => new_entity(entropy)?,
                };
                edit.complete(entity, &item, merged);
                Entry {
                    entity,
                    position: None,
                    item,
                }
            };
            self.entries.push(entry);
        }
        for entry in known.into_values() {
            if self.kind.shared_id(&entry.entity).is_some() {
                self.entries.push(entry);
            } else {
                order.retain(|entity| *entity != entry.entity);
                edit.delete(entry.entity);
            }
        }
        if self.kind.can_grow() && self.entities() != order {
            self.place(&mut edit)?;
        }
        Ok(edit)
    }

    /// What the browser should show now. The vault has to know all of the user's
    /// changes already.
    pub fn target(&self, merged: &LwwMap, mut next_id: u64) -> Result<(Self, Edit), ErrorCode> {
        let kind = self.kind;
        let mut edit = Edit::new(kind.collection());
        let mut target = Self {
            kind,
            entries: Vec::new(),
        };
        let mut added: BTreeSet<EntityId> = merged
            .entities()
            .filter(|_| kind.can_grow())
            .copied()
            .collect();
        let mut is_incomplete = false;
        for entry in &self.entries {
            added.remove(&entry.entity);
            if merged.contains(&entry.entity) {
                target.entries.push(entry.updated(kind, merged));
            } else if kind.shared_id(&entry.entity).is_some() {
                target.entries.push(entry.clone());
            } else if !merged.was_deleted(&entry.entity) {
                // The vault never got it, or lost it with a removed device's log.
                edit.complete(entry.entity, &entry.item, merged);
                target.entries.push(Entry {
                    position: None,
                    ..entry.clone()
                });
                is_incomplete = true;
            }
        }
        let highest = self.entries.iter().map(|entry| entry.item.id).max();
        next_id = next_id.max(highest.unwrap_or(0).saturating_add(1));
        for entity in added {
            let id = kind.shared_id(&entity).unwrap_or(next_id);
            next_id = next_id.max(id.saturating_add(1));
            let entry = Entry {
                entity,
                position: None,
                item: Item {
                    id,
                    fields: BTreeMap::new(),
                },
            };
            target.entries.push(entry.updated(kind, merged));
        }
        if kind.can_grow() {
            let order = |entry: &Entry| (entry.position.is_none(), entry.position.clone());
            target
                .entries
                .sort_by_cached_key(|entry| (order(entry), entry.entity));
        }
        if is_incomplete {
            target.place(&mut edit)?;
        }
        Ok((target, edit))
    }

    /// The browser has taken over this target, and now has these items. Maybe it
    /// knows better than the vault what it can show. If it kept something that is
    /// gone from the vault, that stays the same thing. It isn't new.
    pub fn adopt(self, items: Vec<Item>, previous: Option<&Self>) -> Self {
        let mut known: BTreeMap<u64, Entry> = self
            .entries
            .into_iter()
            .map(|entry| (entry.item.id, entry))
            .collect();
        let kept = previous.map_or(&[][..], |previous| &previous.entries);
        let entries = items
            .into_iter()
            .filter_map(|item| {
                let entry = known.remove(&item.id).or_else(|| {
                    let mut kept = kept.iter();
                    kept.find(|entry| entry.item.id == item.id).cloned()
                })?;
                Some(Entry { item, ..entry })
            })
            .collect();
        Self {
            kind: self.kind,
            entries,
        }
    }

    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.entries.iter().map(|entry| &entry.item)
    }

    pub fn entities(&self) -> Vec<EntityId> {
        self.entries.iter().map(|entry| entry.entity).collect()
    }

    /// Makes the positions fit the order of the entries.
    fn place(&mut self, edit: &mut Edit) -> Result<(), ErrorCode> {
        let mut positions: Vec<_> = self
            .entries
            .iter()
            .map(|entry| entry.position.clone())
            .collect();
        let changed = order::place(&mut positions)?;
        for (entry, position) in self.entries.iter_mut().zip(positions) {
            entry.position = position;
        }
        for index in changed {
            let entry = &self.entries[index];
            if let Some(position) = &entry.position {
                edit.place(entry.entity, position);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut record = Writer::new();
        for entry in &self.entries {
            record.message(1, |message| {
                message.uint(1, entry.item.id);
                message.present(2, &entry.entity);
                if let Some(position) = &entry.position {
                    message.present(3, &order::encode(position));
                }
                for (field, value) in &entry.item.fields {
                    message.message(4, |message| {
                        message.uint(1, u64::from(*field));
                        message.bytes(2, value);
                    });
                }
            });
        }
        record.finish()
    }

    pub fn decode(kind: Kind, record: &[u8]) -> Result<Self, ErrorCode> {
        let mut entries = Vec::new();
        for field in Fields::new(record) {
            let field = field?;
            if field.number == 1 {
                push(&mut entries, read_entry(field.bytes()?)?, MAX_ENTRIES)?;
            }
        }
        Ok(Self { kind, entries })
    }
}

impl Entry {
    /// The same item with the vault's values.
    fn updated(&self, kind: Kind, merged: &LwwMap) -> Self {
        let mut item = Item {
            id: self.item.id,
            fields: BTreeMap::new(),
        };
        let values = merged.fields(&self.entity);
        for (field, value) in values.filter(|(field, _)| kind.knows(*field, &self.item)) {
            item.fields.insert(field, value.to_vec());
        }
        for (&field, value) in &self.item.fields {
            // Every device has a value for each setting.
            if kind == Kind::Settings {
                item.fields.entry(field).or_insert_with(|| value.clone());
            } else if value.len() > MAX_VALUE {
                item.fields.insert(field, value.clone());
            }
        }
        Self {
            entity: self.entity,
            position: position(merged, &self.entity),
            item,
        }
    }
}

fn position(merged: &LwwMap, entity: &EntityId) -> Option<Position> {
    order::decode(merged.field(entity, POSITION)?)
}

fn new_entity(entropy: &mut dyn Entropy) -> Result<EntityId, ErrorCode> {
    let mut entity = [0; 16];
    // The lower half would be enough to name a shared entity.
    if entropy.fill(&mut entity) && entity[..8] != [0; 8] {
        Ok(entity)
    } else {
        Err(ErrorCode::CryptoUnavailable)
    }
}

fn read_entry(message: &[u8]) -> Result<Entry, ErrorCode> {
    let (mut entity, mut position) = (None, None);
    let mut item = Item::default();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => item.id = field.uint()?,
            2 => once(&mut entity, field.array()?)?,
            3 => once(&mut position, order::decode(field.bytes()?))?,
            4 => {
                let (mut number, mut value) = (0, Vec::new());
                for part in Fields::new(field.bytes()?) {
                    let part = part?;
                    match part.number {
                        1 => number = part.uint32()?,
                        2 => value = part.bytes()?.to_vec(),
                        _ => (),
                    }
                }
                item.fields.insert(number, value);
            }
            _ => (),
        }
    }
    Ok(Entry {
        entity: required(entity)?,
        position: position.flatten(),
        item,
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use kr_engine::{OpId, Stamp};
    use kr_features::lww_map::Change;

    use super::*;

    struct Counter(u8);

    impl Entropy for Counter {
        fn fill(&mut self, output: &mut [u8]) -> bool {
            self.0 += 1;
            output.fill(self.0);
            true
        }
    }

    fn space(id: u64, name: &str) -> Item {
        let fields = BTreeMap::from([(2, name.as_bytes().to_vec())]);
        Item { id, fields }
    }

    /// Any device can put something at the very end. The others still find a
    /// place for what they have.
    #[test]
    fn a_list_with_a_full_end_can_be_joined() {
        let mut merged = LwwMap::default();
        let last = Position::from_digits(vec![u16::MAX; 64]).unwrap();
        let entity = [0x42; 16];
        let mut set = |sequence, change| {
            let sequence = NonZeroU64::new(sequence).unwrap();
            let op = OpId {
                device: [1; 32],
                sequence,
                index: 0,
            };
            let lamport = sequence;
            merged.apply(entity, Stamp { lamport, op }, change);
        };
        set(1, Change::Create);
        let mut fields = [(POSITION, order::encode(&last)), (2, b"Last".to_vec())].into_iter();
        while let Some((field, value)) = fields.next() {
            set(3 - fields.len() as u64, Change::Set { field, value });
        }

        let items = vec![space(1, "Home"), space(2, "Mine"), space(3, "Last")];
        let (mirror, edit) = Mirror::join(Kind::Spaces, items, &merged, &mut Counter(9)).unwrap();
        let positions: Vec<_> = mirror
            .entries
            .iter()
            .map(|it| it.position.clone())
            .collect();
        assert!(positions.iter().all(Option::is_some) && positions.is_sorted_by(|a, b| a < b));
        assert_eq!(mirror.entries[2].entity, entity);
        assert!(!edit.ops.is_empty());
    }
}
