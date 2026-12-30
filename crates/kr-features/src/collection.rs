//! One collection under its merge policy.

use std::collections::BTreeSet;

use kr_engine::log::Op;
use kr_engine::{EntityId, Stamp};
use kr_proto::diagnostics::ErrorCode;

use crate::lww_map::{self, LwwMap};
use crate::ordered_tree::{self, Operation, OrderedTree};

/// A collection keeps its policy for good. Changing it is a migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Policy {
    LwwMap = 1,
    OrderedTree = 2,
}

pub const POLICY_VERSION: u32 = 1;

#[derive(Clone, Debug)]
pub enum Collection {
    LwwMap(LwwMap),
    OrderedTree(OrderedTree),
}

impl Policy {
    /// Whether this version understands an operation.
    pub fn check(self, op: &Op) -> Result<(), ErrorCode> {
        match self {
            Self::LwwMap => lww_map::Change::decode(op).map(drop),
            Self::OrderedTree => ordered_tree::Change::decode(op).map(drop),
        }
    }

    /// Whether `newer` makes `older` pointless, if one device wrote both and
    /// nobody has seen `older` yet. Moves in a tree depend on each other, so
    /// only maps can say so.
    pub fn supersedes(self, newer: &Op, older: &Op) -> bool {
        use lww_map::Change::{Clear, Delete, Set};
        if self != Self::LwwMap
            || (newer.collection, newer.entity) != (older.collection, older.entity)
        {
            return false;
        }
        match (
            lww_map::Change::decode(newer),
            lww_map::Change::decode(older),
        ) {
            (Ok(Delete), Ok(Set { .. } | Clear { .. })) => true,
            (
                Ok(Set { field, .. } | Clear { field }),
                Ok(Set { field: old, .. } | Clear { field: old }),
            ) => field == old,
            _ => false,
        }
    }
}

impl Collection {
    pub fn new(policy: Policy) -> Self {
        match policy {
            Policy::LwwMap => Self::LwwMap(LwwMap::default()),
            Policy::OrderedTree => Self::OrderedTree(OrderedTree::default()),
        }
    }

    pub fn policy(&self) -> Policy {
        match self {
            Self::LwwMap(_) => Policy::LwwMap,
            Self::OrderedTree(_) => Policy::OrderedTree,
        }
    }

    /// Returns the entities that look different now. Nothing changes on an error.
    pub fn apply<'a>(
        &mut self,
        operations: impl IntoIterator<Item = (Stamp, &'a Op)>,
    ) -> Result<BTreeSet<EntityId>, ErrorCode> {
        let operations = operations.into_iter();
        match self {
            Self::LwwMap(map) => {
                let changes: Vec<_> = operations
                    .map(|(stamp, op)| Ok((op.entity, stamp, lww_map::Change::decode(op)?)))
                    .collect::<Result<_, ErrorCode>>()?;
                Ok(changes
                    .into_iter()
                    .filter_map(|(id, stamp, change)| map.apply(id, stamp, change).then_some(id))
                    .collect())
            }
            Self::OrderedTree(tree) => {
                let operations: Vec<_> = operations
                    .map(|(stamp, op)| {
                        Ok(Operation {
                            id: op.entity,
                            stamp,
                            change: ordered_tree::Change::decode(op)?,
                        })
                    })
                    .collect::<Result<_, ErrorCode>>()?;
                tree.apply(operations)
            }
        }
    }

    /// Whether the data looks the way the operation wanted it. It doesn't if a
    /// newer edit or the rules of the policy got in its way.
    pub fn shows(&self, op: &Op) -> bool {
        match self {
            Self::LwwMap(map) => {
                lww_map::Change::decode(op).is_ok_and(|change| map.shows(&op.entity, &change))
            }
            Self::OrderedTree(tree) => {
                ordered_tree::Change::decode(op).is_ok_and(|change| tree.shows(&op.entity, &change))
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::LwwMap(map) => map.encode(),
            Self::OrderedTree(tree) => tree.encode(),
        }
    }

    pub fn decode(policy: Policy, state: &[u8]) -> Result<Self, ErrorCode> {
        Ok(match policy {
            Policy::LwwMap => Self::LwwMap(LwwMap::decode(state)?),
            Policy::OrderedTree => Self::OrderedTree(OrderedTree::decode(state)?),
        })
    }
}
