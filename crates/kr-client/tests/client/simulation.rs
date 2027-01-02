//! Random edits, crashes, lost answers and changes of the members. In the end
//! all devices must show the same, and nothing that a device wrote may be lost.

use std::collections::{BTreeMap, BTreeSet};

use kr_client::{Candidate, Change, Notice};
use kr_crypto::secret::Secret;
use kr_engine::audit::Role;
use kr_engine::{DeviceId, EntityId};
use kr_features::collection::Collection;
use kr_features::lww_map;
use kr_proto::diagnostics::ErrorCode;

use crate::browser::{MAP, SHARED_FIELD, TREE};
use crate::device::{Device, Keys, USER, settle};
use crate::random::Random;
use crate::store::Store;

const STEPS: usize = 2000;
const SEEDS_PER_TEST: u64 = 6;

/// What each device did last to its own field of an entity.
type Written = BTreeMap<(DeviceId, EntityId), Option<Vec<u8>>>;

struct World {
    seed: u64,
    random: Random,
    store: Store,
    devices: Vec<Device>,
    removed: Vec<Device>,
    /// Every device gets a field of its own.
    fields: BTreeMap<DeviceId, u32>,
    secrets: Vec<Secret>,
    /// Devices that were asked in, until they can join.
    invited: Vec<Keys>,
    created: BTreeMap<EntityId, DeviceId>,
    deleted: BTreeSet<EntityId>,
    written: Written,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut random = Random::new(seed);
        let first = Device::create(&mut random);
        let mut world = Self {
            seed,
            random,
            store: Store::default(),
            devices: Vec::new(),
            removed: Vec::new(),
            fields: BTreeMap::new(),
            secrets: Vec::new(),
            invited: Vec::new(),
            created: BTreeMap::new(),
            deleted: BTreeSet::new(),
            written: Written::new(),
        };
        world.add(first);
        world
    }

    fn add(&mut self, device: Device) {
        self.fields
            .insert(device.id(), self.fields.len() as u32 + 1);
        self.devices.push(device);
    }

    fn step(&mut self) {
        let index = self.random.below(self.devices.len());
        let device = &mut self.devices[index];
        match self.random.below(100) {
            0..30 => self.edit(index),
            30..38 => device.publish(),
            38..48 => device.sync(),
            48..50 => device.crash(&mut self.store),
            50..54 => self.change_members(index),
            _ => {
                for _ in 0..4 {
                    if !device.waiting.is_empty() {
                        let next = self.random.below(device.waiting.len());
                        let arrives = !self.random.one_in(25);
                        device.answer(next, &mut self.store, arrives);
                    }
                }
            }
        }
        self.join_invited();
        self.part();
    }

    fn edit(&mut self, index: usize) {
        let device = &mut self.devices[index];
        let id = device.id();
        let op = device.edit(self.fields[&id], &mut self.random);
        if op.collection == TREE {
            match op.kind {
                1 => _ = self.created.insert(op.entity, id),
                3 => _ = self.deleted.insert(op.entity),
                _ => (),
            }
            return;
        }
        match lww_map::Change::decode(&op).unwrap() {
            lww_map::Change::Create => _ = self.created.insert(op.entity, id),
            lww_map::Change::Delete => _ = self.deleted.insert(op.entity),
            lww_map::Change::Set { field, value } if field != SHARED_FIELD => {
                self.written.insert((id, op.entity), Some(value));
            }
            lww_map::Change::Clear { field } if field != SHARED_FIELD => {
                self.written.insert((id, op.entity), None);
            }
            _ => (),
        }
    }

    fn change_members(&mut self, index: usize) {
        let count = self.devices.len();
        let other = self.devices[self.random.below(count)].id();
        let device = &mut self.devices[index];
        // Only one change at a time. The user has to wait for it.
        match self.random.below(10) {
            0..4 if count + self.invited.len() < 5 => {
                let keys = Keys::generate(&mut self.random);
                let (profile, identity) = keys.identity();
                let candidate = Candidate::of(&profile, &identity, USER);
                let change = Change::AddDevice(candidate, Role::Owner);
                if device.client.change(change).is_ok() {
                    self.invited.push(keys);
                }
            }
            4 | 8 if count > 2 && other != device.id() => {
                _ = device.client.change(Change::Remove(other));
            }
            5 => _ = device.client.change(Change::Rotate),
            6 if self.secrets.len() < 2 => {
                let secret = Secret::from_bytes(self.random.bytes());
                if device.client.add_unlock(secret.clone()).is_ok() {
                    self.secrets.push(secret);
                }
            }
            7 if count < 6 => {
                // It may not be part of the vault yet, or not any more.
                let secret = (!self.secrets.is_empty())
                    .then(|| self.secrets[self.random.below(self.secrets.len())].clone());
                if let Some(secret) = secret
                    && let Ok(device) = Device::unlock(&secret, &mut self.store, &mut self.random)
                {
                    self.add(device);
                }
                return;
            }
            _ => (),
        }
        self.devices[index].poll();
    }

    /// Whoever was asked in joins as soon as a member knows that it may.
    fn join_invited(&mut self) {
        let mut waiting = Vec::new();
        for keys in std::mem::take(&mut self.invited) {
            let knows = |device: &&Device| {
                let members = &device.client.members().unwrap().members;
                members.contains_key(&keys.device)
            };
            match self.devices.iter().find(knows) {
                Some(friend) => {
                    let device = Device::invited(friend, keys, &mut self.store, &mut self.random);
                    self.add(device);
                }
                None => waiting.push(keys),
            }
        }
        // A change that a crash swallowed is never made.
        self.invited = waiting;
        self.invited.truncate(3);
    }

    /// Devices that were removed notice it and stop.
    fn part(&mut self) {
        let mut index = 0;
        while index < self.devices.len() {
            let mut was_removed = false;
            for notice in std::mem::take(&mut self.devices[index].notices) {
                match notice {
                    Notice::Stopped(error) => {
                        assert_eq!(error.code, ErrorCode::AuthRevoked, "seed {}", self.seed);
                        was_removed = true;
                    }
                    Notice::Unreadable(_, error) | Notice::BadEpoch(error) => {
                        panic!("seed {}: {error:?}", self.seed)
                    }
                    Notice::ChangeFailed(error) => {
                        // For example, the device to remove is already gone.
                        let expected = [ErrorCode::ProtoBody, ErrorCode::AuthDenied];
                        assert!(expected.contains(&error.code), "seed {}", self.seed);
                    }
                    Notice::Members | Notice::Changed | Notice::Recovered(_) => (),
                }
            }
            if was_removed {
                self.removed.push(self.devices.remove(index));
            } else {
                index += 1;
            }
        }
    }

    fn finish(mut self) -> Reached {
        for _ in 0..2 {
            for index in (0..self.devices.len()).rev() {
                self.devices[index].sync_fully(&mut self.store);
            }
            self.part();
        }
        settle(&mut self.devices, &mut self.store);
        self.part();
        self.check_nothing_lost();
        for device in &self.devices {
            assert!(
                device.client.is_current(),
                "seed {}: a device waits for nothing",
                self.seed
            );
        }

        // A new device gets the same from what is stored.
        let device = self.devices[0].let_in(Role::Owner, &mut self.store, &mut self.random);
        self.add(device);
        settle(&mut self.devices, &mut self.store);
        Reached {
            removed: self.removed.len(),
            unlocks: self.store.keys_with("/u/").len(),
            restarts: self.devices.iter().map(|device| device.restarts).sum(),
        }
    }

    /// Of a removed device, only what others had read before counts.
    fn check_nothing_lost(&self) {
        let stayed: BTreeSet<_> = self.devices.iter().map(Device::id).collect();
        let browser = &self.devices[0].browser;
        for (entity, author) in &self.created {
            let exists = browser.map.contains_key(entity) || browser.tree.contains_key(entity);
            if stayed.contains(author) && !self.deleted.contains(entity) {
                assert!(exists, "seed {}: an entity was lost", self.seed);
            }
        }
        for ((author, entity), value) in &self.written {
            if let Some(fields) = browser.map.get(entity)
                && stayed.contains(author)
                && !self.deleted.contains(entity)
            {
                let field = self.fields[author];
                assert_eq!(fields.get(&field), value.as_ref(), "seed {}", self.seed);
            }
        }
    }
}

/// What a world went through. A simulation that never gets into trouble proves
/// nothing.
struct Reached {
    removed: usize,
    unlocks: usize,
    restarts: usize,
}

fn simulate(part: u64) {
    let seeds = part * SEEDS_PER_TEST..(part + 1) * SEEDS_PER_TEST;
    let reached: Vec<_> = seeds
        .map(|seed| {
            let mut world = World::new(seed);
            for _ in 0..STEPS {
                world.step();
            }
            world.finish()
        })
        .collect();
    let most = |count: fn(&Reached) -> usize| reached.iter().map(count).max();
    assert!(most(|world| world.removed) >= Some(3));
    assert!(most(|world| world.unlocks) >= Some(1));
    assert!(most(|world| world.restarts) >= Some(5));
}

/// Several tests, so that they run at the same time.
macro_rules! simulations {
    ($($name:ident: $part:literal),*) => {
        $(#[test]
        fn $name() {
            simulate($part);
        })*
    };
}

simulations!(
    devices_converge_1: 0,
    devices_converge_2: 1,
    devices_converge_3: 2,
    devices_converge_4: 3,
    devices_converge_5: 4,
    devices_converge_6: 5,
    devices_converge_7: 6,
    devices_converge_8: 7,
    devices_converge_9: 8,
    devices_converge_10: 9,
    devices_converge_11: 10,
    devices_converge_12: 11,
    devices_converge_13: 12,
    devices_converge_14: 13,
    devices_converge_15: 14,
    devices_converge_16: 15
);

#[test]
fn merged_data_has_the_expected_policies() {
    let device = Device::create(&mut Random::new(1));
    let map = device.client.collection(&MAP).unwrap();
    let tree = device.client.collection(&TREE).unwrap();
    assert!(matches!(map, Collection::LwwMap(_)));
    assert!(matches!(tree, Collection::OrderedTree(_)));
}
