//! Starting over from snapshots: when a device joins, when it was away for
//! long, and when it has to drop what no longer counts.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::log::SnapshotRef;
use kr_engine::snapshot::{self, Snapshot, within_cutoffs};
use kr_engine::wire::snapshot::decode;
use kr_engine::{CollectionId, DeviceId};
use kr_features::collection::{Collection, POLICY_VERSION};
use kr_proto::diagnostics::{Error, ErrorCode};

use crate::io::{Io, Purpose};
use crate::journal::Batch;
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::VaultState;

/// Reading a snapshot is worth it from this many missing segments on.
const FAR_BEHIND: u64 = 64;

pub(crate) struct Restart {
    /// The snapshots to try for each collection, the best one last.
    candidates: BTreeMap<CollectionId, Vec<SnapshotRef>>,
    chosen: BTreeMap<CollectionId, (Snapshot, Collection)>,
    /// The data here can't stay as it is, even if there is no snapshot.
    forced: bool,
    lost: Option<Lost>,
}

/// A segment that isn't stored any more.
pub(crate) type Lost = (DeviceId, NonZeroU64);

impl Restart {
    /// Whether to start over, once every head was read.
    pub fn plan<P: Profile>(
        vault: &VaultState<P>,
        replica: &Replica,
        lost: Option<Lost>,
    ) -> Option<Self> {
        let applied = replica.log.frontier();
        let cuts = replica.log.snapshot_cuts().values();
        let forced = replica.incomplete
            || !cuts
                .chain([applied])
                .all(|cut| within_cutoffs(cut, &vault.chain));
        let known = || {
            let heads = replica.log.heads().map(|head| &head.snapshots);
            heads.chain([replica.announced()])
        };
        let candidates: BTreeMap<_, Vec<_>> = replica
            .ids()
            .map(|id| {
                let mut references: Vec<_> = known()
                    .filter_map(|snapshots| snapshots.get(&id).copied())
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
        (forced || lost.is_some() || is_far_behind).then_some(Self {
            candidates,
            chosen: BTreeMap::new(),
            forced,
            lost,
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
    }

    /// Takes a snapshot, or gives up on it if it is missing or no good.
    pub fn snapshot<P: Profile>(
        &mut self,
        collection: CollectionId,
        envelope: Option<&[u8]>,
        vault: &VaultState<P>,
        replica: &Replica,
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
            Ok(opened) => _ = self.chosen.insert(collection, opened),
            Err(error) => trace.failed(&error),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.candidates
            .iter()
            .all(|(id, references)| references.is_empty() || self.chosen.contains_key(id))
    }

    /// Restarts the replica. Hands back the lost segment if the snapshots don't
    /// make up for it.
    pub fn finish<P: Profile>(
        self,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<(), Option<Lost>> {
        let is_complete = self.candidates.len() == self.chosen.len();
        let makes_up = self.lost.is_none_or(|(device, sequence)| {
            let mut cuts = self.chosen.values().map(|(snapshot, _)| &snapshot.frontier);
            cuts.all(|cut| cut.sequence(&device) >= sequence.get())
        });
        if !self.forced && !(is_complete && makes_up) {
            return Err(self.lost);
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
                    _ => return Err(self.lost),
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
            if snapshot.collection != collection
                || snapshot.frontier.segments() != reference.segments.get()
                || !within_cutoffs(&snapshot.frontier, &vault.chain)
            {
                return Err(ErrorCode::EngineSnapshotCut);
            }
            Ok((snapshot, Collection::decode(policy, &record.state)?))
        })
        .map_err(|code| trace.error(code))
}
