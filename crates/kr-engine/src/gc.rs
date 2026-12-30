//! Retention predicates take verified inventory and a host-supplied clock.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use crate::audit::Role;
use crate::diagnostics::{ComponentId, Context, Coordinate, EventFields, EventName, Step};
use crate::snapshot::Snapshot;
use crate::{CollectionId, DeviceId, Digest};

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub segment_grace_seconds: u64,
    pub chunk_grace_seconds: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            segment_grace_seconds: 7 * 86_400,
            chunk_grace_seconds: 30 * 86_400,
        }
    }
}

fn elapsed(now: u64, start: u64, grace: u64) -> bool {
    now.checked_sub(start).is_some_and(|age| age >= grace)
}

pub struct SegmentRecord<'a> {
    pub author: DeviceId,
    pub sequence: NonZeroU64,
    pub collections: &'a BTreeSet<CollectionId>,
    pub retained_for_history: bool,
    pub revoked_at_epoch: Option<NonZeroU64>,
}

pub struct SnapshotEvidence<'a> {
    /// The caller supplies authenticated snapshots from the same verified history,
    /// and none from before the last removal. Those can hold what no longer counts,
    /// and then nobody could start from them.
    pub snapshot: &'a Snapshot,
    pub first_verified_at: u64,
    pub reannounced_by: &'a BTreeSet<DeviceId>,
}

pub struct SegmentAuthority<'a> {
    /// Current participating membership, including temporarily offline devices.
    /// Roles come from verified membership and determine GC eligibility.
    pub active_members: &'a BTreeMap<DeviceId, Role>,
    pub actor: DeviceId,
    /// True only for an owner, admin or authorized coordinator.
    pub may_collect_other_devices: bool,
}

impl SegmentAuthority<'_> {
    fn is_syncing_writer(&self, device: &DeviceId) -> bool {
        self.active_members
            .get(device)
            .is_some_and(|role| role.can_write())
    }

    fn has_one_syncing_writer(&self) -> bool {
        self.active_members
            .values()
            .filter(|role| role.can_write())
            .take(2)
            .count()
            == 1
    }
}

impl Policy {
    pub fn collect_segments<'a>(
        self,
        now: u64,
        authority: SegmentAuthority<'_>,
        inventory: impl IntoIterator<Item = SegmentRecord<'a>>,
        snapshots: &[SnapshotEvidence<'_>],
        context: Context,
    ) -> Step<Vec<SegmentRecord<'a>>> {
        let solo = authority.has_one_syncing_writer();
        let candidates: Vec<_> = inventory
            .into_iter()
            .filter(|segment| self.may_collect_segment(now, &authority, solo, segment, snapshots))
            .collect();
        let fields = EventFields {
            count: Some(candidates.len() as u64),
            ..EventFields::default()
        };
        Step::new(
            candidates,
            context.in_component(ComponentId::Engine),
            EventName::GcEvaluated,
            fields,
        )
    }

    fn may_collect_segment(
        self,
        now: u64,
        authority: &SegmentAuthority<'_>,
        solo: bool,
        segment: &SegmentRecord<'_>,
        snapshots: &[SnapshotEvidence<'_>],
    ) -> bool {
        let own = segment.author == authority.actor;
        if segment.retained_for_history
            || segment.collections.is_empty()
            || (own && !authority.is_syncing_writer(&authority.actor))
            || (!own && !authority.may_collect_other_devices)
        {
            return false;
        }
        segment.collections.iter().all(|collection| {
            let covering = snapshots.iter().filter(|evidence| {
                evidence.snapshot.collection == *collection
                    && evidence.snapshot.frontier.sequence(&segment.author)
                        >= segment.sequence.get()
            });
            let aged = || {
                covering.clone().filter(|evidence| {
                    elapsed(now, evidence.first_verified_at, self.segment_grace_seconds)
                })
            };
            if own {
                return aged().any(|evidence| {
                    solo || evidence.reannounced_by.iter().any(|member| {
                        *member != evidence.snapshot.author && authority.is_syncing_writer(member)
                    })
                });
            }
            if let Some(revoked) = segment.revoked_at_epoch
                && covering
                    .clone()
                    .any(|evidence| evidence.snapshot.epoch >= revoked)
            {
                return true;
            }
            let mut aged = aged();
            aged.next()
                .is_some_and(|first| aged.any(|next| next.snapshot.id != first.snapshot.id))
        })
    }

    pub fn collect_chunks(
        self,
        now: u64,
        plan: &ChunkPlan,
        inventory: Option<&BTreeSet<Digest>>,
        context: Context,
    ) -> Step<BTreeSet<Digest>> {
        let collected: BTreeSet<_> = match inventory {
            Some(live) if elapsed(now, plan.first_verified_at, self.chunk_grace_seconds) => {
                plan.candidates.difference(live).copied().collect()
            }
            _ => BTreeSet::new(),
        };
        let fields = EventFields {
            count: Some(collected.len() as u64),
            ..EventFields::default()
        };
        Step::new(
            collected,
            plan.context(context),
            EventName::ChunkGcEvaluated,
            fields,
        )
    }
}

/// A host publishes and claims this plan via T1, or as the owner on T0. It
/// supplies complete verified live inventories both before and after the grace.
pub struct ChunkPlan {
    pub number: NonZeroU64,
    pub first_verified_at: u64,
    candidates: BTreeSet<Digest>,
}

impl ChunkPlan {
    pub fn new(
        number: NonZeroU64,
        first_verified_at: u64,
        known: &BTreeSet<Digest>,
        live: &BTreeSet<Digest>,
        context: Context,
    ) -> Step<Self> {
        let plan = Self {
            number,
            first_verified_at,
            candidates: known.difference(live).copied().collect(),
        };
        let fields = EventFields {
            count: Some(plan.candidates.len() as u64),
            ..EventFields::default()
        };
        let context = plan.context(context);
        Step::new(plan, context, EventName::ChunkPlanCreated, fields)
    }

    fn context(&self, context: Context) -> Context {
        context
            .in_component(ComponentId::Engine)
            .at(Coordinate::Sequence(self.number))
    }

    pub fn candidates(&self) -> &BTreeSet<Digest> {
        &self.candidates
    }

    /// The host keeps and republishes these referenced bytes under the same key.
    pub fn reupload(&self, locally_referenced: &BTreeSet<Digest>) -> BTreeSet<Digest> {
        self.candidates
            .intersection(locally_referenced)
            .copied()
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeleteResult {
    Deleted,
    AlreadyMissing,
    RetentionLocked,
    RetryableFailure,
}

impl DeleteResult {
    pub fn is_final(self) -> bool {
        self != Self::RetryableFailure
    }
}
