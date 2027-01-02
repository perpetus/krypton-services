//! `ordered-tree/1`: a tree of ordered nodes that several devices can rearrange.

use std::collections::{BTreeMap, BTreeSet};

use kr_engine::log::Op;
use kr_engine::{EntityId, Stamp};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Fields, Writer, once, push, required};

use crate::stamps::{AuthorNumbers, Authors, StampReader};

pub const MAX_POSITION_DIGITS: usize = 64;
const OPEN_END_STEP: u16 = 256;
const MAX_HISTORY: usize = 1 << 20;
const CREATE: u32 = 1;
const MOVE: u32 = 2;
const DELETE: u32 = 3;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Position(Vec<u16>);

impl Position {
    pub fn from_digits(digits: Vec<u16>) -> Result<Self, ErrorCode> {
        if digits.len() > MAX_POSITION_DIGITS || digits.last().is_none_or(|digit| *digit == 0) {
            return Err(ErrorCode::FeaturePosition);
        }
        Ok(Self(digits))
    }

    pub fn digits(&self) -> &[u16] {
        &self.0
    }

    pub fn between(lower: Option<&Self>, upper: Option<&Self>) -> Result<Self, ErrorCode> {
        if lower.zip(upper).is_some_and(|(left, right)| left >= right) {
            return Err(ErrorCode::FeaturePosition);
        }
        let mut digits = Vec::new();
        let prepend = lower.is_none() && upper.is_some();
        let append = upper.is_none() && lower.is_some();
        let mut upper = upper;
        for index in 0..MAX_POSITION_DIGITS {
            let left = lower
                .and_then(|value| value.0.get(index))
                .copied()
                .unwrap_or(0);
            let right = upper
                .and_then(|value| value.0.get(index))
                .copied()
                .unwrap_or(u16::MAX);
            if right - left > 1 {
                let gap = right - left;
                let digit = if prepend {
                    right - OPEN_END_STEP.min(gap - 1)
                } else if append {
                    left + OPEN_END_STEP.min(gap - 1)
                } else {
                    left + gap / 2
                };
                digits.push(digit);
                return Ok(Self(digits));
            }
            digits.push(left);
            if left < right {
                upper = None;
            }
        }
        Err(ErrorCode::FeaturePositionExhausted)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    Create {
        parent: Option<EntityId>,
        position: Position,
    },
    Move {
        parent: Option<EntityId>,
        position: Position,
    },
    Delete,
}

impl Change {
    /// An operation's kind and payload.
    pub fn encode(&self) -> (u32, Vec<u8>) {
        let mut payload = Writer::new();
        let kind = match self {
            Self::Create { parent, position } => {
                write_location(*parent, position, &mut payload);
                CREATE
            }
            Self::Move { parent, position } => {
                write_location(*parent, position, &mut payload);
                MOVE
            }
            Self::Delete => DELETE,
        };
        (kind, payload.finish())
    }

    pub fn decode(op: &Op) -> Result<Self, ErrorCode> {
        Self::read(op.kind, &op.payload)
    }

    fn read(kind: u32, payload: &[u8]) -> Result<Self, ErrorCode> {
        Ok(match kind {
            CREATE => {
                let (parent, position) = read_location(payload)?;
                Self::Create { parent, position }
            }
            MOVE => {
                let (parent, position) = read_location(payload)?;
                Self::Move { parent, position }
            }
            DELETE => Self::Delete,
            _ => return Err(ErrorCode::ProtoUnsupported),
        })
    }
}

fn write_location(parent: Option<EntityId>, position: &Position, payload: &mut Writer) {
    if let Some(parent) = &parent {
        payload.present(1, parent);
    }
    payload.packed(2, position.0.iter().map(|digit| u64::from(*digit)));
}

fn read_location(payload: &[u8]) -> Result<(Option<EntityId>, Position), ErrorCode> {
    let mut parent = None;
    let mut digits = Vec::new();
    for field in Fields::new(payload) {
        let field = field?;
        match field.number {
            1 => once(&mut parent, field.array()?)?,
            2 => field.numbers(&mut digits, MAX_POSITION_DIGITS)?,
            _ => (),
        }
    }
    let digits: Result<_, _> = digits.into_iter().map(u16::try_from).collect();
    let position = Position::from_digits(digits.map_err(|_| ErrorCode::ProtoBody)?)
        .map_err(|_| ErrorCode::ProtoBody)?;
    Ok((parent, position))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub id: EntityId,
    pub stamp: Stamp,
    pub change: Change,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Parent {
    Root,
    Node(EntityId),
    Recovered,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Placement {
    parent: Parent,
    position: Position,
    stamp: Stamp,
}

#[derive(Clone, Debug)]
enum Node {
    Live(Placement),
    Deleted,
}

impl Node {
    /// Where the node is. `None` once it was deleted.
    fn placement(&self) -> Option<&Placement> {
        match self {
            Self::Live(placement) => Some(placement),
            Self::Deleted => None,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ChildOrder {
    position: Position,
    stamp: Stamp,
    id: EntityId,
}

impl ChildOrder {
    fn new(id: EntityId, placement: &Placement) -> Self {
        Self {
            position: placement.position.clone(),
            stamp: placement.stamp,
            id,
        }
    }
}

#[derive(Clone, Debug)]
struct LoggedOp {
    operation: Operation,
    previous: Option<Node>,
}

#[derive(Clone, Debug, Default)]
pub struct OrderedTree {
    nodes: BTreeMap<EntityId, Node>,
    child_index: BTreeMap<Parent, BTreeSet<ChildOrder>>,
    orphan_parents: BTreeSet<EntityId>,
    history: Vec<LoggedOp>,
}

impl OrderedTree {
    /// Applies operations in any order and returns the nodes that are somewhere
    /// else now, that appeared or that went away. Nothing changes on an error.
    pub fn apply(
        &mut self,
        operations: impl IntoIterator<Item = Operation>,
    ) -> Result<BTreeSet<EntityId>, ErrorCode> {
        let mut pending = BTreeMap::<Stamp, Operation>::new();
        for operation in operations {
            let stamp = operation.stamp;
            let current = self
                .history
                .binary_search_by_key(&stamp, |entry| entry.operation.stamp)
                .ok()
                .map(|index| &self.history[index].operation)
                .or_else(|| pending.get(&stamp));
            if let Some(current) = current {
                if current != &operation {
                    return Err(ErrorCode::FeatureConflict);
                }
            } else {
                if pending.len() == MAX_HISTORY - self.history.len() {
                    return Err(ErrorCode::QuotaExceeded);
                }
                pending.insert(stamp, operation);
            }
        }
        let Some((&first, _)) = pending.first_key_value() else {
            return Ok(BTreeSet::new());
        };
        let before = self.placements(first, pending.values().map(|operation| operation.id));
        self.apply_ordered(first, pending.into_values());
        Ok(self.changed(&before))
    }

    /// Where each node is that the replay from `first` can touch.
    fn placements(
        &self,
        first: Stamp,
        pending: impl Iterator<Item = EntityId>,
    ) -> BTreeMap<EntityId, Option<Placement>> {
        let index = self
            .history
            .partition_point(|entry| entry.operation.stamp < first);
        self.history[index..]
            .iter()
            .map(|entry| entry.operation.id)
            .chain(pending)
            .map(|id| (id, self.placement(&id).cloned()))
            .collect()
    }

    fn changed(&self, before: &BTreeMap<EntityId, Option<Placement>>) -> BTreeSet<EntityId> {
        let mut changed = BTreeSet::new();
        for (id, old) in before {
            let new = self.placement(id);
            if old.as_ref() != new {
                changed.insert(*id);
            }
            // Children of a node that went away show up in the recovered branch.
            if old.is_some() != new.is_some() {
                let children = self.child_index.get(&Parent::Node(*id));
                changed.extend(children.into_iter().flatten().map(|child| child.id));
            }
        }
        changed
    }

    fn placement(&self, id: &EntityId) -> Option<&Placement> {
        self.nodes.get(id)?.placement()
    }

    fn apply_ordered(&mut self, first: Stamp, pending: impl Iterator<Item = Operation>) {
        let index = self
            .history
            .partition_point(|entry| entry.operation.stamp < first);
        // Undo the affected suffix, insert the move in total order, then redo it.
        let suffix = self.history.split_off(index);
        for entry in suffix.iter().rev() {
            self.set_node(entry.operation.id, entry.previous.clone());
        }
        let mut old = suffix.into_iter().map(|entry| entry.operation).peekable();
        for operation in pending {
            while old
                .peek()
                .is_some_and(|entry| entry.stamp < operation.stamp)
            {
                self.replay(old.next().expect("peeked operation"));
            }
            self.replay(operation);
        }
        for operation in old {
            self.replay(operation);
        }
    }

    fn replay(&mut self, operation: Operation) {
        let previous = self.nodes.get(&operation.id).cloned();
        if let Some(next) = self.replacement(&operation, previous.as_ref()) {
            self.set_node(operation.id, Some(next));
        }
        self.history.push(LoggedOp {
            operation,
            previous,
        });
    }

    fn replacement(&self, op: &Operation, previous: Option<&Node>) -> Option<Node> {
        let (parent, position) = match &op.change {
            Change::Create { parent, position } if previous.is_none() => (*parent, position),
            Change::Move { parent, position } if matches!(previous, Some(Node::Live(_))) => {
                (*parent, position)
            }
            Change::Delete => return Some(Node::Deleted),
            _ => return None,
        };
        let parent = if self.would_cycle(op.id, parent) {
            if previous.is_some() {
                return None;
            }
            Parent::Recovered
        } else {
            parent.map_or(Parent::Root, Parent::Node)
        };
        Some(Node::Live(Placement {
            parent,
            position: position.clone(),
            stamp: op.stamp,
        }))
    }

    fn would_cycle(&self, id: EntityId, mut parent: Option<EntityId>) -> bool {
        while let Some(next) = parent {
            if next == id {
                return true;
            }
            parent = match self.placement(&next).map(|placement| placement.parent) {
                Some(Parent::Node(parent)) => Some(parent),
                _ => None,
            };
        }
        false
    }

    pub fn parent(&self, id: &EntityId) -> Option<Parent> {
        Some(match self.placement(id)?.parent {
            Parent::Node(parent) if !self.is_live(&parent) => Parent::Recovered,
            parent => parent,
        })
    }

    pub(crate) fn shows(&self, id: &EntityId, change: &Change) -> bool {
        match change {
            Change::Create { parent, position } | Change::Move { parent, position } => {
                self.parent(id) == Some(parent.map_or(Parent::Root, Parent::Node))
                    && self.position(id) == Some(position)
            }
            Change::Delete => !self.is_live(id),
        }
    }

    pub fn position(&self, id: &EntityId) -> Option<&Position> {
        Some(&self.placement(id)?.position)
    }

    pub fn children(&self, parent: Parent) -> Vec<EntityId> {
        let children = |parent| self.child_index.get(&parent).into_iter().flatten();
        match parent {
            Parent::Node(id) if !self.is_live(&id) => Vec::new(),
            Parent::Recovered => {
                let mut recovered: Vec<_> = children(parent)
                    .chain(
                        self.orphan_parents
                            .iter()
                            .flat_map(|&id| children(Parent::Node(id))),
                    )
                    .collect();
                recovered.sort_unstable();
                recovered.into_iter().map(|child| child.id).collect()
            }
            _ => children(parent).map(|child| child.id).collect(),
        }
    }

    fn is_live(&self, id: &EntityId) -> bool {
        self.placement(id).is_some()
    }

    fn set_node(&mut self, id: EntityId, node: Option<Node>) {
        if let Some(Node::Live(old)) = self.nodes.remove(&id) {
            let children = self
                .child_index
                .get_mut(&old.parent)
                .expect("live node is indexed");
            children.remove(&ChildOrder::new(id, &old));
            if children.is_empty() {
                self.child_index.remove(&old.parent);
            }
            self.refresh_orphan_parent(old.parent);
        }
        if let Some(node) = node {
            if let Node::Live(placement) = &node {
                self.child_index
                    .entry(placement.parent)
                    .or_default()
                    .insert(ChildOrder::new(id, placement));
                self.refresh_orphan_parent(placement.parent);
            }
            self.nodes.insert(id, node);
        }
        self.refresh_orphan_parent(Parent::Node(id));
    }

    fn refresh_orphan_parent(&mut self, parent: Parent) {
        if let Parent::Node(id) = parent {
            if !self.is_live(&id) && self.child_index.contains_key(&parent) {
                self.orphan_parents.insert(id);
            } else {
                self.orphan_parents.remove(&id);
            }
        }
    }

    /// The state is the whole history. A move that was made at the same time can
    /// still arrive and belong in the middle of it (ADR-18).
    pub fn encode(&self) -> Vec<u8> {
        let mut state = Writer::new();
        let operations = || self.history.iter().map(|entry| &entry.operation);
        let authors = AuthorNumbers::write(operations().map(|entry| entry.stamp), &mut state);
        for operation in operations() {
            let (kind, payload) = operation.change.encode();
            state.message(2, |change| {
                change.present(1, &operation.id);
                authors.write_stamp(2, &operation.stamp, change);
                change.uint(6, u64::from(kind));
                change.bytes(7, &payload);
            });
        }
        state.finish()
    }

    pub fn decode(state: &[u8]) -> Result<Self, ErrorCode> {
        let authors = Authors::read(state)?;
        let mut history = Vec::new();
        for field in Fields::new(state) {
            let field = field?;
            if field.number == 2 {
                let operation = read_operation(field.bytes()?, &authors)?;
                push(&mut history, operation, MAX_HISTORY)?;
            }
        }
        if !history.is_sorted_by(|a: &Operation, b| a.stamp < b.stamp) {
            return Err(ErrorCode::ProtoBody);
        }
        let mut tree = Self::default();
        for operation in history {
            tree.replay(operation);
        }
        Ok(tree)
    }
}

fn read_operation(message: &[u8], authors: &Authors) -> Result<Operation, ErrorCode> {
    let (mut id, mut kind, mut payload) = (None, None, None);
    let mut stamp = StampReader::default();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut id, field.array()?)?,
            part @ 2..=5 => stamp.read(part as usize - 2, field)?,
            6 => once(&mut kind, field.uint32()?)?,
            7 => once(&mut payload, field.bytes()?)?,
            _ => (),
        }
    }
    Ok(Operation {
        id: required(id)?,
        stamp: stamp.finish(authors)?,
        change: Change::read(required(kind)?, payload.unwrap_or_default())?,
    })
}
