//! `lww-map/1`: entities whose fields each keep the last write.

use std::collections::{BTreeMap, BTreeSet};

use kr_engine::log::Op;
use kr_engine::{EntityId, Stamp};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Fields, Writer, once, required};

use crate::stamps::{AuthorNumbers, Authors, StampReader};

const CREATE: u32 = 1;
const SET: u32 = 2;
const CLEAR: u32 = 3;
const DELETE: u32 = 4;
const ID_SIZE: usize = size_of::<EntityId>();

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    /// Creating an entity that exists changes nothing, so devices can share
    /// well-known entities.
    Create,
    Set {
        field: u32,
        value: Vec<u8>,
    },
    Clear {
        field: u32,
    },
    /// Wins over every edit, and the ID can't be used again.
    Delete,
}

impl Change {
    /// An operation's kind and payload.
    pub fn encode(&self) -> (u32, Vec<u8>) {
        let mut payload = Writer::new();
        let kind = match self {
            Self::Create => CREATE,
            Self::Set { field, value } => {
                payload.uint(1, u64::from(*field));
                payload.bytes(2, value);
                SET
            }
            Self::Clear { field } => {
                payload.uint(1, u64::from(*field));
                CLEAR
            }
            Self::Delete => DELETE,
        };
        (kind, payload.finish())
    }

    pub fn decode(op: &Op) -> Result<Self, ErrorCode> {
        let (mut number, mut value) = (None, None);
        for field in Fields::new(&op.payload) {
            let field = field?;
            match field.number {
                1 => once(&mut number, field.uint32()?)?,
                2 => once(&mut value, field.bytes()?)?,
                _ => (),
            }
        }
        let field = number.unwrap_or(0);
        Ok(match op.kind {
            CREATE => Self::Create,
            SET => Self::Set {
                field,
                value: value.unwrap_or_default().to_vec(),
            },
            CLEAR => Self::Clear { field },
            DELETE => Self::Delete,
            _ => return Err(ErrorCode::ProtoUnsupported),
        })
    }
}

/// A field's last write. A cleared field keeps its stamp and has no value.
type Register = (Stamp, Option<Vec<u8>>);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LwwMap {
    entities: BTreeMap<EntityId, BTreeMap<u32, Register>>,
    deleted: BTreeSet<EntityId>,
}

impl LwwMap {
    /// Returns whether the entity looks different now.
    pub fn apply(&mut self, id: EntityId, stamp: Stamp, change: Change) -> bool {
        let (field, value) = match change {
            Change::Create => {
                let new = !self.deleted.contains(&id) && !self.entities.contains_key(&id);
                if new {
                    self.entities.insert(id, BTreeMap::new());
                }
                return new;
            }
            Change::Delete => {
                self.deleted.insert(id);
                return self.entities.remove(&id).is_some();
            }
            Change::Set { field, value } => (field, Some(value)),
            Change::Clear { field } => (field, None),
        };
        let Some(registers) = self.entities.get_mut(&id) else {
            return false;
        };
        let current = registers.get(&field);
        if current.is_some_and(|(winner, _)| *winner >= stamp) {
            return false;
        }
        let changed = current.and_then(|(_, value)| value.as_ref()) != value.as_ref();
        registers.insert(field, (stamp, value));
        changed
    }

    pub(crate) fn shows(&self, id: &EntityId, change: &Change) -> bool {
        match change {
            Change::Create => self.contains(id),
            Change::Set { field, value } => self.field(id, *field) == Some(value),
            Change::Clear { field } => self.contains(id) && self.field(id, *field).is_none(),
            Change::Delete => !self.contains(id),
        }
    }

    pub fn entities(&self) -> impl Iterator<Item = &EntityId> {
        self.entities.keys()
    }

    pub fn contains(&self, id: &EntityId) -> bool {
        self.entities.contains_key(id)
    }

    /// Whether the entity existed and is gone for good.
    pub fn was_deleted(&self, id: &EntityId) -> bool {
        self.deleted.contains(id)
    }

    pub fn field(&self, id: &EntityId, field: u32) -> Option<&[u8]> {
        self.entities.get(id)?.get(&field)?.1.as_deref()
    }

    /// The fields that have a value.
    pub fn fields(&self, id: &EntityId) -> impl Iterator<Item = (u32, &[u8])> {
        self.entities
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|(field, (_, value))| Some((*field, value.as_deref()?)))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut state = Writer::new();
        let stamps = self.entities.values().flat_map(BTreeMap::values);
        let authors = AuthorNumbers::write(stamps.map(|(stamp, _)| *stamp), &mut state);
        for (id, registers) in &self.entities {
            state.message(2, |entity| {
                entity.present(1, id);
                for (field, (stamp, value)) in registers {
                    entity.message(2, |register| {
                        register.uint(1, u64::from(*field));
                        authors.write_stamp(2, stamp, register);
                        if let Some(value) = value {
                            register.present(6, value);
                        }
                    });
                }
            });
        }
        state.bytes(
            3,
            &self.deleted.iter().copied().flatten().collect::<Vec<_>>(),
        );
        state.finish()
    }

    pub fn decode(state: &[u8]) -> Result<Self, ErrorCode> {
        let authors = Authors::read(state)?;
        let mut map = Self::default();
        let mut deleted = None;
        for field in Fields::new(state) {
            let field = field?;
            match field.number {
                2 => {
                    let (id, registers) = read_entity(field.bytes()?, &authors)?;
                    if map.entities.insert(id, registers).is_some() {
                        return Err(ErrorCode::ProtoBody);
                    }
                }
                3 => once(&mut deleted, field.bytes()?)?,
                _ => (),
            }
        }
        let (ids, rest) = deleted.unwrap_or_default().as_chunks::<ID_SIZE>();
        map.deleted = ids.iter().copied().collect();
        if !rest.is_empty() || map.entities.keys().any(|id| map.deleted.contains(id)) {
            return Err(ErrorCode::ProtoBody);
        }
        Ok(map)
    }
}

fn read_entity(
    message: &[u8],
    authors: &Authors,
) -> Result<(EntityId, BTreeMap<u32, Register>), ErrorCode> {
    let mut id = None;
    let mut registers = BTreeMap::new();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut id, field.array()?)?,
            2 => {
                let (number, register) = read_register(field.bytes()?, authors)?;
                if registers.insert(number, register).is_some() {
                    return Err(ErrorCode::ProtoBody);
                }
            }
            _ => (),
        }
    }
    Ok((required(id)?, registers))
}

fn read_register(message: &[u8], authors: &Authors) -> Result<(u32, Register), ErrorCode> {
    let (mut number, mut value) = (None, None);
    let mut stamp = StampReader::default();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut number, field.uint32()?)?,
            part @ 2..=5 => stamp.read(part as usize - 2, field)?,
            6 => once(&mut value, field.bytes()?)?,
            _ => (),
        }
    }
    Ok((
        number.unwrap_or(0),
        (stamp.finish(authors)?, value.map(<[u8]>::to_vec)),
    ))
}
