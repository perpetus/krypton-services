//! What the browser itself keeps: bookmark-like fields in one collection and a
//! tree in the other. It shows an edit at once, before it is synced.

use std::collections::{BTreeMap, BTreeSet};

use kr_client::{Changes, Policies};
use kr_engine::log::Op;
use kr_engine::{CollectionId, EntityId};
use kr_features::collection::{Collection, Policy};
use kr_features::ordered_tree::{Parent, Position};
use kr_features::{lww_map, ordered_tree};

use crate::random::Random;

pub const MAP: CollectionId = [1; 16];
pub const TREE: CollectionId = [2; 16];

/// Every device writes this field too.
pub const SHARED_FIELD: u32 = 99;

pub fn policies() -> Policies {
    Policies::from([(MAP, Policy::LwwMap), (TREE, Policy::OrderedTree)])
}

type Fields = BTreeMap<u32, Vec<u8>>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Browser {
    pub map: BTreeMap<EntityId, Fields>,
    pub tree: BTreeMap<EntityId, (Parent, Position)>,
}

impl Browser {
    /// What the merged data says about everything.
    pub fn of(map: &Collection, tree: &Collection) -> Self {
        let mut browser = Self::default();
        browser.follow(map, &Changes::All, |_| false);
        browser.follow(tree, &Changes::All, |_| false);
        browser
    }

    /// Takes over the merged data and returns the entities that it skipped.
    pub fn follow(
        &mut self,
        collection: &Collection,
        changes: &Changes,
        is_pending: impl Fn(&EntityId) -> bool,
    ) -> BTreeSet<EntityId> {
        let entities: BTreeSet<EntityId> = match (changes, collection) {
            (Changes::Some(entities), _) => entities.clone(),
            (Changes::All, Collection::LwwMap(map)) => {
                map.entities().chain(self.map.keys()).copied().collect()
            }
            (Changes::All, Collection::OrderedTree(tree)) => {
                let known = self.tree.keys().copied();
                known.chain(nodes(tree)).collect()
            }
        };
        let (skipped, entities): (BTreeSet<_>, BTreeSet<_>) =
            entities.into_iter().partition(is_pending);
        for id in entities {
            match collection {
                Collection::LwwMap(map) => {
                    let fields = map
                        .fields(&id)
                        .map(|(field, value)| (field, value.to_vec()));
                    let fields = map.contains(&id).then(|| fields.collect());
                    replace(&mut self.map, id, fields);
                }
                Collection::OrderedTree(tree) => {
                    let place = tree.parent(&id).zip(tree.position(&id).cloned());
                    replace(&mut self.tree, id, place);
                }
            }
        }
        skipped
    }

    pub fn create(&mut self, random: &mut Random) -> Op {
        let id = random.bytes();
        self.map.insert(id, Fields::new());
        op(MAP, id, lww_map::Change::Create.encode())
    }

    pub fn write(&mut self, id: EntityId, field: u32, value: &[u8]) -> Op {
        let value = value.to_vec();
        let fields = self.map.get_mut(&id).unwrap();
        fields.insert(field, value.clone());
        op(MAP, id, lww_map::Change::Set { field, value }.encode())
    }

    /// Makes a random edit. `me` is the field that nobody else writes.
    pub fn edit(&mut self, me: u32, random: &mut Random) -> Op {
        if random.one_in(3) {
            self.edit_tree(random)
        } else {
            self.edit_map(me, random)
        }
    }

    fn edit_map(&mut self, me: u32, random: &mut Random) -> Op {
        let known: Vec<_> = self.map.keys().copied().collect();
        let field = if random.one_in(3) { SHARED_FIELD } else { me };
        let (id, change) = match (random.below(10), random.pick(&known)) {
            (0, Some(id)) => (id, lww_map::Change::Delete),
            (1, Some(id)) => (id, lww_map::Change::Clear { field }),
            (2..8, Some(id)) => {
                let value = random.bytes::<8>()[..1 + random.below(8)].to_vec();
                (id, lww_map::Change::Set { field, value })
            }
            _ => (random.bytes(), lww_map::Change::Create),
        };
        match &change {
            lww_map::Change::Create => _ = self.map.insert(id, Fields::new()),
            lww_map::Change::Delete => _ = self.map.remove(&id),
            lww_map::Change::Set { field, value } => {
                self.map
                    .entry(id)
                    .or_default()
                    .insert(*field, value.clone());
            }
            lww_map::Change::Clear { field } => {
                self.map.entry(id).or_default().remove(field);
            }
        }
        op(MAP, id, change.encode())
    }

    fn edit_tree(&mut self, random: &mut Random) -> Op {
        let known: Vec<_> = self.tree.keys().copied().collect();
        let node = random.pick(&known);
        let parent = random.pick(&known).filter(|parent| {
            !random.one_in(3) && node.is_none_or(|node| !self.is_inside(*parent, node))
        });
        let place = parent.map_or(Parent::Root, Parent::Node);
        let last = self
            .tree
            .values()
            .filter(|(parent, _)| *parent == place)
            .map(|(_, position)| position)
            .max();
        let position = Position::between(last, None).unwrap();
        let (id, change) = match (random.below(6), node) {
            (0, Some(id)) => (id, ordered_tree::Change::Delete),
            (1..4, Some(id)) => (id, ordered_tree::Change::Move { parent, position }),
            _ => {
                let change = ordered_tree::Change::Create { parent, position };
                (random.bytes(), change)
            }
        };
        match &change {
            ordered_tree::Change::Delete => _ = self.tree.remove(&id),
            ordered_tree::Change::Create { position, .. }
            | ordered_tree::Change::Move { position, .. } => {
                self.tree.insert(id, (place, position.clone()));
            }
        }
        op(TREE, id, change.encode())
    }

    fn is_inside(&self, mut node: EntityId, outer: EntityId) -> bool {
        // A half-updated browser can show a loop for a moment.
        for _ in 0..=self.tree.len() {
            if node == outer {
                return true;
            }
            match self.tree.get(&node) {
                Some((Parent::Node(parent), _)) => node = *parent,
                _ => return false,
            }
        }
        true
    }
}

pub fn op(collection: CollectionId, entity: EntityId, (kind, payload): (u32, Vec<u8>)) -> Op {
    Op {
        collection,
        entity,
        kind,
        payload,
    }
}

fn nodes(tree: &ordered_tree::OrderedTree) -> Vec<EntityId> {
    let mut found = Vec::new();
    let mut parents = vec![Parent::Root, Parent::Recovered];
    while let Some(parent) = parents.pop() {
        let children = tree.children(parent);
        parents.extend(children.iter().map(|id| Parent::Node(*id)));
        found.extend(children);
    }
    found
}

fn replace<T>(entries: &mut BTreeMap<EntityId, T>, id: EntityId, entry: Option<T>) {
    match entry {
        Some(entry) => _ = entries.insert(id, entry),
        None => _ = entries.remove(&id),
    }
}
