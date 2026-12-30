//! Several devices edit at once and hear of each other's edits late and in
//! different orders. They must end up with the same state.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_engine::log::Op;
use kr_engine::{EntityId, OpId, Stamp};
use kr_features::collection::{Collection, Policy};
use kr_features::ordered_tree::{Parent, Position};
use kr_features::{lww_map, ordered_tree};

const DEVICES: usize = 4;
const STEPS: usize = 400;
const RUNS: u64 = 100;

/// xorshift64*, so that a failing seed can be run again.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())])
    }

    fn id(&mut self) -> EntityId {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&self.next().to_be_bytes());
        id[8..].copy_from_slice(&self.next().to_be_bytes());
        id
    }
}

struct Entry {
    stamp: Stamp,
    /// How much of every log its author had applied.
    seen: [usize; DEVICES],
    op: Op,
}

struct Device {
    state: Collection,
    applied: [usize; DEVICES],
    lamport: u64,
}

fn simulate(
    policy: Policy,
    seed: u64,
    edit: impl Fn(&Collection, &mut Random) -> (EntityId, u32, Vec<u8>),
) {
    let mut random = Random(seed * 2 + 1);
    let mut logs: [Vec<Entry>; DEVICES] = Default::default();
    let mut devices: Vec<_> = (0..DEVICES)
        .map(|_| Device {
            state: Collection::new(policy),
            applied: [0; DEVICES],
            lamport: 0,
        })
        .collect();

    for step in 0.. {
        let me = random.below(DEVICES);
        if step < STEPS && random.below(3) == 0 {
            let device = &mut devices[me];
            let (entity, kind, payload) = edit(&device.state, &mut random);
            device.lamport += 1;
            let entry = Entry {
                stamp: Stamp {
                    lamport: NonZeroU64::new(device.lamport).unwrap(),
                    op: OpId {
                        device: [me as u8; 32],
                        sequence: NonZeroU64::new(logs[me].len() as u64 + 1).unwrap(),
                        index: 0,
                    },
                },
                seen: device.applied,
                op: Op {
                    collection: [1; 16],
                    entity,
                    kind,
                    payload,
                },
            };
            logs[me].push(entry);
            deliver(device, me, &logs[me][device.applied[me]..], seed);
        } else {
            let from = random.below(DEVICES);
            let device = &mut devices[me];
            let start = device.applied[from];
            let ready = |entry: &&Entry| {
                (0..DEVICES)
                    .all(|other| other == from || device.applied[other] >= entry.seen[other])
            };
            let batch = logs[from][start..]
                .iter()
                .take(1 + random.below(6))
                .take_while(ready)
                .count();
            deliver(device, from, &logs[from][start..start + batch], seed);
        }
        let done = |device: &Device| (0..DEVICES).all(|log| device.applied[log] == logs[log].len());
        if step >= STEPS && devices.iter().all(done) {
            break;
        }
    }

    let first = devices[0].state.encode();
    for device in &devices {
        assert_eq!(device.state.encode(), first, "seed {seed}");
    }
    let restored = Collection::decode(policy, &first).unwrap();
    assert_eq!(restored.encode(), first, "seed {seed}");
    assert_eq!(view(&restored), view(&devices[0].state), "seed {seed}");
}

/// Applies a run of one device's entries and checks that no change goes unreported.
fn deliver(device: &mut Device, from: usize, entries: &[Entry], seed: u64) {
    let before = view(&device.state);
    let operations = entries.iter().map(|entry| (entry.stamp, &entry.op));
    let changed = device.state.apply(operations).unwrap();
    let after = view(&device.state);
    let ids: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    for id in ids {
        if before.get(&id) != after.get(&id) {
            assert!(changed.contains(&id), "seed {seed}: unreported change");
        }
    }
    device.applied[from] += entries.len();
    let last = entries.last().map_or(0, |entry| entry.stamp.lamport.get());
    device.lamport = device.lamport.max(last);
}

/// What a user sees of each entity.
fn view(state: &Collection) -> BTreeMap<EntityId, String> {
    match state {
        Collection::LwwMap(map) => map
            .entities()
            .map(|id| (*id, format!("{:?}", map.fields(id).collect::<Vec<_>>())))
            .collect(),
        Collection::OrderedTree(tree) => {
            let mut nodes = BTreeMap::new();
            let mut pending = vec![Parent::Root, Parent::Recovered];
            while let Some(parent) = pending.pop() {
                for id in tree.children(parent) {
                    assert_eq!(tree.parent(&id), Some(parent));
                    let place = format!("{parent:?} {:?}", tree.position(&id));
                    // A node seen twice would mean a cycle or two places.
                    assert!(nodes.insert(id, place).is_none());
                    pending.push(Parent::Node(id));
                }
            }
            nodes
        }
    }
}

fn edit_map(state: &Collection, random: &mut Random) -> (EntityId, u32, Vec<u8>) {
    let Collection::LwwMap(map) = state else {
        unreachable!()
    };
    let entities: Vec<_> = map.entities().copied().collect();
    let field = random.below(3) as u32;
    let known = random.pick(&entities);
    let (id, change) = match (random.below(8), known) {
        // Every device creates the same few well-known entities.
        (0, _) => ([random.below(3) as u8; 16], lww_map::Change::Create),
        (1, Some(id)) => (id, lww_map::Change::Delete),
        (2, Some(id)) => (id, lww_map::Change::Clear { field }),
        (3..8, Some(id)) => (
            id,
            lww_map::Change::Set {
                field,
                value: vec![random.next() as u8; random.below(4)],
            },
        ),
        _ => (random.id(), lww_map::Change::Create),
    };
    let (kind, payload) = change.encode();
    (id, kind, payload)
}

fn edit_tree(state: &Collection, random: &mut Random) -> (EntityId, u32, Vec<u8>) {
    let Collection::OrderedTree(tree) = state else {
        unreachable!()
    };
    let nodes: Vec<_> = view(state).into_keys().collect();
    let parent = random.pick(&nodes).filter(|_| random.below(4) != 0);
    let siblings = tree.children(parent.map_or(Parent::Root, Parent::Node));
    let slot = random.below(siblings.len() + 1);
    let position = |index: usize| siblings.get(index).and_then(|id| tree.position(id));
    let lower = slot.checked_sub(1).and_then(position);
    // Two devices can pick the same position, which leaves no room in between.
    let position = Position::between(lower, position(slot))
        .or_else(|_| Position::between(lower, None))
        .unwrap();
    let (id, change) = match (random.below(6), random.pick(&nodes)) {
        (0, Some(id)) => (id, ordered_tree::Change::Delete),
        (1..4, Some(id)) => (id, ordered_tree::Change::Move { parent, position }),
        _ => (
            random.id(),
            ordered_tree::Change::Create { parent, position },
        ),
    };
    let (kind, payload) = change.encode();
    (id, kind, payload)
}

#[test]
fn maps_converge() {
    (0..RUNS).for_each(|seed| simulate(Policy::LwwMap, seed, edit_map));
}

#[test]
fn trees_converge() {
    (0..RUNS).for_each(|seed| simulate(Policy::OrderedTree, seed, edit_tree));
}
