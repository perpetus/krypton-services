//! Starting over from snapshots: when a device joins, when it was away for
//! long, and when it has to drop what no longer counts.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::frontier::LogPoint;
use kr_engine::log::{DeviceHead, SnapshotRef};
use kr_engine::snapshot::{self, Snapshot, matches_cutoffs, within_cutoffs};
use kr_engine::wire::snapshot::decode;
use kr_engine::{CollectionId, DeviceId};
use kr_features::collection::{Collection, POLICY_VERSION};
use kr_proto::diagnostics::{Error, ErrorCode};

use crate::io::{Io, Purpose};
use crate::journal::Batch;
use crate::peers::open_segment;
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::VaultState;

/// Reading a snapshot is worth it from this many missing segments on.
const FAR_BEHIND: u64 = 64;
/// How many segments are looked at at a time.
const CHECKS: usize = 16;
/// A snapshot that lacks more than this isn't worth reading so much again.
const MAX_LACKING: usize = 1024;

pub(crate) struct Restart {
    /// The snapshots to try for each collection, the best one last.
    candidates: BTreeMap<CollectionId, Vec<SnapshotRef>>,
    chosen: BTreeMap<CollectionId, (Snapshot, Collection)>,
    /// The best ones that lack something this device already has.
    partial: BTreeMap<CollectionId, (Snapshot, Collection)>,
    /// Segments to look at before the snapshots count. `None` until it is known
    /// which.
    checks: Option<BTreeMap<(DeviceId, NonZeroU64), Check>>,
    /// The data is better off as it is.
    is_worse: bool,
    /// The data here can't stay as it is, even if there is no snapshot.
    forced: bool,
    lost: Lost,
    /// How many segments the best snapshot covers.
    best: u64,
    /// If nothing else is wrong, a snapshot has to cover this many.
    enough: u64,
}

/// Why a segment has to be looked at.
#[derive(Clone, Copy)]
enum Check {
    /// It would have to be read again.
    Again,
    /// A snapshot says that it ends there. If the segment is gone, it is enough
    /// that its own device says that there is so much.
    End { point: LogPoint, is_stated: bool },
}

/// The first segment of each log that can't be read, and why. It is damaged or
/// not stored any more.
pub(crate) type Lost = BTreeMap<DeviceId, (NonZeroU64, Error)>;

impl Restart {
    /// Whether to start over, once every head was read.
    pub fn plan<P: Profile>(vault: &VaultState<P>, replica: &Replica, lost: Lost) -> Option<Self> {
        let applied = replica.log.frontier();
        let mut cuts = replica.log.snapshot_cuts().values();
        let forced = replica.incomplete
            || !within_cutoffs(applied, &vault.chain)
            || !cuts.all(|cut| matches_cutoffs(cut, &vault.chain));
        let known = || {
            let heads = replica.log.heads().map(|head| &head.snapshots);
            heads.chain([replica.announced()])
        };
        let candidates: BTreeMap<_, Vec<_>> = replica
            .ids()
            .map(|id| {
                let mut references: Vec<_> = known()
                    .filter_map(|snapshots| snapshots.get(&id).copied())
                    .filter(|reference| !replica.is_refused(reference))
                    .collect();
                references.sort_by_key(|reference| reference.segments);
                (id, references)
            })
            .collect();
        let enough = applied.segments().saturating_add(FAR_BEHIND);
        let is_far_behind = !candidates.is_empty()
            && candidates.values().all(|references| {
                references
                    .last()
                    .is_some_and(|best| best.segments.get() >= enough)
            });
        let best = candidates.values().filter_map(|references| {
            let best = references.last()?;
            Some(best.segments.get())
        });
        let best = best.max().unwrap_or(0);
        (forced || !lost.is_empty() || is_far_behind).then_some(Self {
            candidates,
            chosen: BTreeMap::new(),
            partial: BTreeMap::new(),
            checks: None,
            is_worse: false,
            forced,
            lost,
            best,
            enough,
        })
    }

    pub fn request<P: Profile>(&self, vault: &VaultState<P>, io: &mut Io) {
        for (&collection, references) in &self.candidates {
            let purpose = Purpose::Snapshot(collection);
            if let Some(best) = references.last()
                && !self.chosen.contains_key(&collection)
                && !io.waits_for(purpose)
            {
                io.get(vault.locator.keys().snapshot(best.id), purpose);
            }
        }
        let checks = self.checks.iter().flat_map(BTreeMap::keys);
        for &(device, sequence) in checks.take(CHECKS) {
            let purpose = Purpose::Check(device, sequence);
            if !io.waits_for(purpose) {
                let route = vault.names().device(&device);
                io.get(vault.locator.keys().segment(route, sequence), purpose);
            }
        }
    }

    /// Takes a snapshot, or gives up on it if it is missing or no good.
    pub fn snapshot<P: Profile>(
        &mut self,
        collection: CollectionId,
        envelope: Option<&[u8]>,
        vault: &VaultState<P>,
        replica: &mut Replica,
        trace: &mut Trace,
    ) {
        let Some(reference) = self
            .candidates
            .get_mut(&collection)
            .and_then(|references| references.pop())
        else {
            return;
        };
        let opened = envelope
            .ok_or_else(|| trace.error(ErrorCode::EngineChainGap))
            .and_then(|envelope| open(collection, &reference, envelope, vault, replica, trace));
        match opened {
            // An older one may still do.
            Ok((snapshot, _)) if !self.forced && !self.helps(&snapshot) => (),
            Ok(opened) => {
                let cut = opened.0.frontier.version();
                if self.forced || cut.covers(&replica.log.frontier().version()) {
                    self.chosen.insert(collection, opened);
                } else {
                    self.partial.entry(collection).or_insert(opened);
                }
            }
            Err(error) => {
                trace.failed(&error);
                // The others can still be on their way.
                if error.code == ErrorCode::EngineSnapshotCut {
                    replica.refuse(reference.digest);
                }
            }
        }
    }

    /// Once the snapshots are read, finds out what they lack, and what shows that
    /// they end where they say. Whoever wrote one could have made that up, and
    /// then the rest of a log wouldn't fit any more.
    pub fn compare<P: Profile>(
        &mut self,
        vault: &VaultState<P>,
        replica: &Replica,
        published: Option<&DeviceHead>,
    ) {
        if self.checks.is_some() || !self.is_read() {
            return;
        }
        for (collection, opened) in std::mem::take(&mut self.partial) {
            self.chosen.entry(collection).or_insert(opened);
        }
        let applied = replica.log.frontier();
        let frontiers = || self.chosen.values().map(|(snapshot, _)| &snapshot.frontier);
        let mut checks = BTreeMap::new();
        let is_complete = self.chosen.len() == self.candidates.len();
        // Whatever becomes of a forced one, the data can't stay.
        if !self.forced && is_complete {
            for frontier in frontiers() {
                for (device, point) in applied.points() {
                    let lacking = frontier.sequence(&device)..=point.sequence.get();
                    let lacking = lacking.skip(1).take(MAX_LACKING + 1);
                    let lacking = lacking.filter_map(NonZeroU64::new);
                    checks.extend(lacking.map(|sequence| ((device, sequence), Check::Again)));
                }
            }
        }
        if checks.len() > MAX_LACKING {
            checks.clear();
            self.is_worse = true;
        } else if self.forced || is_complete {
            let heads = replica.log.heads().chain(published);
            let tips: BTreeMap<_, _> = heads.map(|head| (head.device, head.tip)).collect();
            let is_known = |device: &DeviceId, point| {
                // Of a removed device, they hold just what counts.
                vault.chain.removed(device).is_some()
                    || applied.point(device) == Some(point)
                    || tips.get(device) == Some(&Some(point))
            };
            for (device, point) in frontiers().flat_map(|frontier| frontier.points()) {
                if !is_known(&device, point) {
                    let key = (device, point.sequence);
                    let tip = tips.get(&device).copied().flatten();
                    let is_stated = !matches!(checks.get(&key), Some(Check::Again))
                        && [tip, applied.point(&device)]
                            .iter()
                            .flatten()
                            .any(|known| known.sequence >= point.sequence);
                    checks.insert(key, Check::End { point, is_stated });
                }
            }
        }
        self.checks = Some(checks);
    }

    pub fn checked<P: Profile>(
        &mut self,
        segment: (DeviceId, NonZeroU64),
        envelope: Option<&[u8]>,
        vault: &VaultState<P>,
        replica: &mut Replica,
        trace: &Trace,
    ) {
        let Some(checks) = &mut self.checks else {
            return;
        };
        let Some(check) = checks.remove(&segment) else {
            return;
        };
        let opened = envelope
            .and_then(|envelope| open_segment(segment, envelope, vault, replica, trace).ok());
        let is_fine = match (check, opened) {
            (Check::Again, opened) => opened.is_some(),
            (Check::End { point, .. }, Some(segment)) => segment.point() == Some(point),
            (Check::End { is_stated, .. }, None) => is_stated,
        };
        if is_fine {
            return;
        }
        if let Check::End { point, .. } = check {
            self.chosen.retain(|_, (snapshot, _)| {
                let ends_there = snapshot.frontier.point(&segment.0) == Some(point);
                if ends_there {
                    replica.refuse(snapshot.digest);
                }
                !ends_there
            });
        }
        if !self.forced {
            checks.clear();
            self.is_worse = true;
        }
    }

    /// Whether it leads past a segment that can't be read. If there is none, it
    /// has to be worth it.
    fn helps(&self, snapshot: &Snapshot) -> bool {
        if self.lost.is_empty() {
            return snapshot.frontier.segments() >= self.enough;
        }
        let mut lost = self.lost.iter();
        lost.any(|(device, (sequence, _))| snapshot.frontier.sequence(device) >= sequence.get())
    }

    pub fn is_ready(&self) -> bool {
        self.checks.as_ref().is_some_and(BTreeMap::is_empty)
    }

    fn is_read(&self) -> bool {
        self.candidates
            .iter()
            .all(|(id, references)| references.is_empty() || self.chosen.contains_key(id))
    }

    /// Restarts the replica. If the snapshots don't make up for what is lost, it
    /// hands that back, and how many segments the best one covers.
    pub fn finish<P: Profile>(
        self,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<(), (Lost, u64)> {
        let is_complete = self.candidates.len() == self.chosen.len();
        let is_covered = |(device, (sequence, _)): (&_, &(NonZeroU64, _))| {
            let mut cuts = self.chosen.values().map(|(snapshot, _)| &snapshot.frontier);
            cuts.all(|cut| cut.sequence(device) >= sequence.get())
        };
        // Past one of them, the others may still have a snapshot of their own.
        let makes_up = self.lost.is_empty() || self.lost.iter().any(is_covered);
        if !self.forced && (self.is_worse || !is_complete || !makes_up) {
            return Err((self.lost, self.best));
        }
        let enabled = replica.ids().collect();
        let context = trace.context;
        let start = |snapshots: Vec<&Snapshot>| {
            snapshot::bootstrap(&replica.log, &vault.chain, &enabled, snapshots, context)
        };
        let snapshots = self.chosen.values().map(|(snapshot, _)| snapshot);
        let (step, states) = match start(snapshots.collect()) {
            Ok(step) => (
                step,
                self.chosen
                    .into_iter()
                    .map(|(id, (_, state))| (id, state))
                    .collect(),
            ),
            // The snapshots contradict what this device knows. The logs decide.
            Err(error) => {
                trace.failed(&error);
                match start(Vec::new()) {
                    Ok(step) if self.forced => (step, BTreeMap::new()),
                    _ => return Err((self.lost, self.best)),
                }
            }
        };
        let log = trace.take(step);
        replica.restart(log, states, batch);
        Ok(())
    }
}

fn open<P: Profile>(
    collection: CollectionId,
    reference: &SnapshotRef,
    envelope: &[u8],
    vault: &VaultState<P>,
    replica: &Replica,
    trace: &Trace,
) -> Result<(Snapshot, Collection), Error> {
    let key = vault.locator.keys().snapshot(reference.id);
    let (scope, record) = vault.open_pinned(
        (&key, &collection),
        &reference.digest,
        envelope,
        trace.context,
    )?;
    decode(&record, &scope, reference.id, reference.digest)
        .and_then(|record| {
            let policy = replica
                .policy(&collection)
                .filter(|policy| {
                    (record.policy, record.policy_version) == (*policy as u32, POLICY_VERSION)
                })
                .ok_or(ErrorCode::ProtoUnsupported)?;
            let snapshot = record.snapshot;
            let writers: BTreeSet<_> = vault.chain.writers().map(|(device, _)| device).collect();
            let is_theirs = snapshot
                .frontier
                .points()
                .all(|(device, _)| writers.contains(&device));
            if snapshot.collection != collection
                || snapshot.frontier.segments() != reference.segments.get()
                || !is_theirs
                || !matches_cutoffs(&snapshot.frontier, &vault.chain)
            {
                return Err(ErrorCode::EngineSnapshotCut);
            }
            Ok((snapshot, Collection::decode(policy, &record.state)?))
        })
        .map_err(|code| trace.error(code))
}
