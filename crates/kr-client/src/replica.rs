//! The merged data: how far this device has read every log, and what each
//! collection looks like there.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::ops::Range;

use kr_engine::frontier::VersionVector;
use kr_engine::log::{Log, Op, Segment, SnapshotRef, StagedApply};
use kr_engine::{CollectionId, DeviceId, Digest, EntityId, Stamp};
use kr_features::collection::{Collection, Policy};
use kr_proto::diagnostics::{Error, ErrorCode};

use crate::io::{Changes, Plan};
use crate::journal::{self, Batch, Cursor, Journal};
use crate::sizes::SegmentSizes;
use crate::trace::Trace;

/// The collections that this device syncs.
pub type Policies = BTreeMap<CollectionId, Policy>;

/// Below this, replaying the operations is cheaper than writing the state.
const MIN_DELTAS: usize = 64 * 1024;

pub(crate) struct Replica {
    pub log: Log,
    collections: BTreeMap<CollectionId, Stored>,
    /// Where the logs stood before this device started to read them again, and
    /// where the snapshots it started from stand. Until it is there again, its
    /// data is older than what the host has.
    floor: VersionVector,
    /// What the host still has to bring in line.
    plan: Plan,
    /// What it is doing right now.
    applying: Option<Plan>,
    /// This device's own snapshots.
    announced: BTreeMap<CollectionId, SnapshotRef>,
    /// Snapshots that this device has read and that can't be used.
    refused: BTreeSet<Digest>,
    pub sizes: SegmentSizes,
    /// A collection is missing here that the log has already passed, or this
    /// device has read a log that doesn't count.
    pub incomplete: bool,
    changed: bool,
}

struct Stored {
    collection: Collection,
    /// What the journal holds: the state, and the operations since.
    state_size: usize,
    deltas: Range<u64>,
    deltas_size: usize,
}

impl Replica {
    /// A collection without a readable state only means that this device has to
    /// read the logs again.
    pub fn restore(
        policies: &Policies,
        journal: &Journal,
        batch: &mut Batch,
    ) -> Result<Self, ErrorCode> {
        let cursor = match journal.get(journal::CURSOR) {
            Some(record) => Cursor::decode(record)?,
            None => Cursor::default(),
        };
        let plan = match journal.get(journal::UNAPPLIED) {
            Some(record) => journal::decode_plan(record)?,
            None => Plan::new(),
        };
        let mut replica = Self {
            log: Log::restore(cursor.applied, cursor.cuts),
            collections: BTreeMap::new(),
            floor: cursor.floor,
            plan,
            applying: None,
            announced: cursor.announced,
            refused: BTreeSet::new(),
            sizes: cursor.sizes,
            incomplete: false,
            changed: false,
        };
        replica
            .plan
            .retain(|collection, _| policies.contains_key(collection));
        for (&id, &policy) in policies {
            let stored = Stored::restore(&id, policy, journal).unwrap_or_else(|| {
                replica.incomplete |= replica.log.frontier().device_count() > 0;
                let mut stored = Stored::empty(Collection::new(policy));
                let prefix = journal::deltas(&id);
                let unread = journal::numbered(journal, &prefix).last();
                stored.deltas.end = unread.map_or(0, |(number, _)| number + 1);
                stored.checkpoint(&id, batch);
                stored
            });
            replica.collections.insert(id, stored);
        }
        Ok(replica)
    }

    pub fn policy(&self, collection: &CollectionId) -> Option<Policy> {
        Some(self.get(collection)?.policy())
    }

    /// Whether this version understands every operation that matters here.
    pub fn check(&self, segment: &Segment) -> Result<(), ErrorCode> {
        segment
            .ops
            .iter()
            .filter_map(|op| Some((self.policy(&op.collection)?, op)))
            .try_for_each(|(policy, op)| policy.check(op))
    }

    pub fn get(&self, collection: &CollectionId) -> Option<&Collection> {
        Some(&self.collections.get(collection)?.collection)
    }

    /// About how large a snapshot of it is.
    pub fn size(&self, collection: &CollectionId) -> u64 {
        let stored = self.collections.get(collection);
        stored.map_or(0, |it| (it.state_size + it.deltas_size) as u64)
    }

    pub fn announced(&self) -> &BTreeMap<CollectionId, SnapshotRef> {
        &self.announced
    }

    pub fn ids(&self) -> impl Iterator<Item = CollectionId> + '_ {
        self.collections.keys().copied()
    }

    /// Whether the data is at least as new as what the host has.
    pub fn is_settled(&self) -> bool {
        !self.incomplete && self.log.frontier().version().covers(&self.floor)
    }

    /// Applies a segment. If the host made these edits, it already shows them,
    /// unless they came out differently.
    pub fn commit(
        &mut self,
        stage: StagedApply,
        from_host: bool,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<(), Error> {
        let mut operations = BTreeMap::<CollectionId, Vec<(Stamp, &Op)>>::new();
        for (stamp, op) in stage.operations_to_apply() {
            operations
                .entry(op.collection)
                .or_default()
                .push((stamp, op));
        }
        for (id, operations) in operations {
            let Some(stored) = self.collections.get_mut(&id) else {
                continue;
            };
            let mut changed = stored
                .collection
                .apply(operations.iter().copied())
                .map_err(|code| trace.error(code))?;
            for (_, op) in operations.iter().filter(|_| from_host) {
                if stored.collection.shows(op) {
                    changed.remove(&op.entity);
                } else {
                    changed.insert(op.entity);
                }
            }
            stored.append(&id, journal::encode_delta(operations), batch);
            if !changed.is_empty() {
                add(&mut self.plan, id, Changes::Some(changed));
            }
        }
        let step = self.log.commit(stage, trace.context)?;
        trace.take(step);
        self.log.drop_passed_cuts();
        self.changed = true;
        Ok(())
    }

    /// Starts over from `log` with the given states. The host gets everything
    /// again once the data has caught up.
    pub fn restart(
        &mut self,
        log: Log,
        mut states: BTreeMap<CollectionId, Collection>,
        batch: &mut Batch,
    ) {
        let cuts = log.snapshot_cuts().clone();
        for (&device, &sequence) in self.log.frontier().version().iter() {
            self.floor.set_max(device, sequence);
        }
        for (device, point) in cuts.values().flat_map(|cut| cut.points()) {
            self.floor.set_max(device, point.sequence);
        }
        for (id, stored) in &mut self.collections {
            stored.collection = states
                .remove(id)
                .unwrap_or_else(|| Collection::new(stored.collection.policy()));
            stored.checkpoint(id, batch);
            self.plan.insert(*id, Changes::All);
        }
        self.log = log;
        self.incomplete = false;
        self.changed = true;
    }

    /// The host has to compare everything again.
    pub fn show_all(&mut self) {
        let ids: Vec<_> = self.ids().collect();
        self.plan
            .extend(ids.into_iter().map(|id| (id, Changes::All)));
        self.changed = true;
    }

    /// What the host should bring in line now, unless it is still busy. What the
    /// user has changed since has to wait until that edit is merged too.
    pub fn take_plan(
        &mut self,
        is_pending: impl Fn(&CollectionId, &EntityId) -> bool,
    ) -> Option<Plan> {
        if self.applying.is_some() {
            return None;
        }
        let mut plan = Plan::new();
        for (id, changes) in std::mem::take(&mut self.plan) {
            let Changes::Some(entities) = changes else {
                plan.insert(id, Changes::All);
                continue;
            };
            let (later, now): (BTreeSet<_>, BTreeSet<_>) = entities
                .into_iter()
                .partition(|entity| is_pending(&id, entity));
            for (plan, entities) in [(&mut plan, now), (&mut self.plan, later)] {
                if !entities.is_empty() {
                    plan.insert(id, Changes::Some(entities));
                }
            }
        }
        if !plan.is_empty() {
            self.applying = Some(plan.clone());
        }
        self.applying.clone()
    }

    pub fn applied(&mut self, skipped: Plan) {
        self.applying = None;
        for (collection, changes) in skipped {
            add(&mut self.plan, collection, changes);
        }
        self.changed = true;
    }

    pub fn announce(&mut self, collection: CollectionId, snapshot: SnapshotRef) {
        if !self.is_refused(&snapshot) {
            self.announced.insert(collection, snapshot);
            self.changed = true;
        }
    }

    /// Never tries this snapshot again, and doesn't name it to others.
    pub fn refuse(&mut self, digest: Digest) {
        self.announced
            .retain(|_, snapshot| snapshot.digest != digest);
        self.refused.insert(digest);
        self.changed = true;
    }

    pub fn is_refused(&self, snapshot: &SnapshotRef) -> bool {
        self.refused.contains(&snapshot.digest)
    }

    /// The host has seen a device's log up to here.
    pub fn raise_floor(&mut self, device: DeviceId, sequence: NonZeroU64) {
        self.floor.set_max(device, sequence);
        self.changed = true;
    }

    /// What a removed device wrote after its cutoff never counts again.
    pub fn cap_floor(&mut self, device: &DeviceId, cutoff: Option<NonZeroU64>) {
        self.floor.cap(device, cutoff);
        self.changed = true;
    }

    pub fn floor(&self) -> &VersionVector {
        &self.floor
    }

    /// Writes how far this device is, if that changed.
    pub fn save(&mut self, batch: &mut Batch) {
        if !std::mem::take(&mut self.changed) {
            return;
        }
        let cursor = Cursor {
            applied: self.log.frontier().clone(),
            cuts: self.log.snapshot_cuts().as_ref().clone(),
            floor: self.floor.clone(),
            announced: self.announced.clone(),
            sizes: self.sizes,
        };
        batch.put(journal::CURSOR, cursor.encode());
        // Until the host confirms, a restart has to repeat what it was doing.
        let mut unapplied = self.plan.clone();
        for (collection, changes) in self.applying.iter().flatten() {
            add(&mut unapplied, *collection, changes.clone());
        }
        batch.put(journal::UNAPPLIED, journal::encode_plan(&unapplied));
    }
}

fn add(plan: &mut Plan, collection: CollectionId, changes: Changes) {
    match plan.get_mut(&collection) {
        Some(known) => known.merge(changes),
        None => _ = plan.insert(collection, changes),
    }
}

impl Stored {
    fn empty(collection: Collection) -> Self {
        Self {
            collection,
            state_size: 0,
            deltas: 0..0,
            deltas_size: 0,
        }
    }

    fn restore(id: &CollectionId, policy: Policy, journal: &Journal) -> Option<Self> {
        let state = journal.get(&journal::state(id))?;
        let mut stored = Self::empty(Collection::decode(policy, state).ok()?);
        stored.state_size = state.len();
        for (number, record) in journal::numbered(journal, &journal::deltas(id)) {
            stored.deltas.end = number + 1;
            stored.deltas_size += record.len();
            let operations = journal::decode_delta(record).ok()?;
            let operations = operations.iter().map(|(stamp, op)| (*stamp, op));
            stored.collection.apply(operations).ok()?;
        }
        Some(stored)
    }

    /// Adds operations to the journal, or writes the state once that is due.
    fn append(&mut self, id: &CollectionId, delta: Vec<u8>, batch: &mut Batch) {
        self.deltas_size += delta.len();
        if self.deltas_size > MIN_DELTAS.max(self.state_size / 2) {
            self.checkpoint(id, batch);
        } else {
            batch.put(journal::delta(id, self.deltas.end), delta);
            self.deltas.end += 1;
        }
    }

    fn checkpoint(&mut self, id: &CollectionId, batch: &mut Batch) {
        let state = self.collection.encode();
        self.state_size = state.len();
        batch.put(journal::state(id), state);
        for number in self.deltas.clone() {
            batch.delete(journal::delta(id, number));
        }
        self.deltas = 0..0;
        self.deltas_size = 0;
    }
}
