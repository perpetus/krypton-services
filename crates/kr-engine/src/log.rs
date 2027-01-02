use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use crate::diagnostics::{
    ComponentId, Context, Coordinate, Error, ErrorCode, EventFields, EventName, Step,
};
use crate::frontier::{Frontier, LogPoint, VersionVector};
use crate::membership::MembershipChain;
use crate::{CollectionId, DeviceId, Digest, EntityId, OpId, Stamp};

pub const MAX_OPS_PER_SEGMENT: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Op {
    pub collection: CollectionId,
    pub entity: EntityId,
    pub kind: u32,
    pub payload: Vec<u8>,
}

/// Operations written together. Its author, place in the log and dependencies
/// hold for all of them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    pub device: DeviceId,
    pub sequence: NonZeroU64,
    pub epoch: NonZeroU64,
    pub previous: Option<Digest>,
    /// Digest of the original immutable envelope, supplied by the verifier.
    pub digest: Digest,
    /// The first operation's Lamport value. The others count up from it.
    pub lamport: NonZeroU64,
    /// What the author had applied from other devices, as far as it grew since
    /// its previous segment. Readers check an author's segments in order, so
    /// together they establish the whole context.
    pub deps: VersionVector,
    pub ops: Vec<Op>,
}

impl Segment {
    /// Every operation with its place in the total order.
    pub fn operations(&self) -> impl Iterator<Item = (Stamp, &Op)> {
        self.ops
            .iter()
            .enumerate()
            .filter_map(|(index, op)| Some((self.stamp(index)?, op)))
    }

    /// Where the author's log stands after this segment. `None` if it is empty
    /// or its Lamport values run out.
    pub fn point(&self) -> Option<LogPoint> {
        let last = self.stamp(self.ops.len().checked_sub(1)?)?;
        Some(LogPoint {
            sequence: self.sequence,
            digest: self.digest,
            lamport: last.lamport,
        })
    }

    fn stamp(&self, index: usize) -> Option<Stamp> {
        Some(Stamp {
            lamport: self.lamport.checked_add(index as u64)?,
            op: OpId {
                device: self.device,
                sequence: self.sequence,
                index: index as u32,
            },
        })
    }
}

/// An announced snapshot. The digest is of its exact sealed envelope (ADR-17).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotRef {
    pub id: Digest,
    pub digest: Digest,
    /// How many segments its cut covers. Readers take the one with the most, and
    /// writers use it to decide when the next snapshot is worth its cost.
    pub segments: NonZeroU64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceHead {
    pub device: DeviceId,
    pub epoch: NonZeroU64,
    pub tip: Option<LogPoint>,
    pub applied: VersionVector,
    pub snapshots: BTreeMap<CollectionId, SnapshotRef>,
    /// Where this device is stuck in the logs of others.
    pub gaps: BTreeMap<DeviceId, Gap>,
}

/// A segment that a device can't read. Without a snapshot that covers it, it
/// can't go on in that log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gap {
    pub sequence: NonZeroU64,
    /// Snapshots of up to this many segments didn't help.
    pub tried: u64,
}

/// The host supplies authorized records. It persists a stage before applying
/// its operations, and commits the checkpoint only after the apply succeeds.
pub struct Log {
    applied: Frontier,
    snapshot_cuts: Arc<BTreeMap<CollectionId, Frontier>>,
    heads: BTreeMap<DeviceId, DeviceHead>,
}

impl Log {
    pub fn new(applied: Frontier) -> Self {
        Self::restore(applied, BTreeMap::new())
    }

    /// Restore the shared prefix and per-collection cuts from one durable checkpoint.
    pub fn restore(applied: Frontier, snapshot_cuts: BTreeMap<CollectionId, Frontier>) -> Self {
        Self {
            applied,
            snapshot_cuts: Arc::new(snapshot_cuts),
            heads: BTreeMap::new(),
        }
    }

    /// The same log read from another point on.
    pub(crate) fn restarted(
        &self,
        applied: Frontier,
        snapshot_cuts: BTreeMap<CollectionId, Frontier>,
    ) -> Self {
        Self {
            heads: self.heads.clone(),
            ..Self::restore(applied, snapshot_cuts)
        }
    }

    pub fn frontier(&self) -> &Frontier {
        &self.applied
    }

    pub fn snapshot_cuts(&self) -> &Arc<BTreeMap<CollectionId, Frontier>> {
        &self.snapshot_cuts
    }

    pub fn observe_head(
        &mut self,
        head: DeviceHead,
        context: Context,
    ) -> Result<Step<bool>, Error> {
        let context = context
            .in_component(ComponentId::Engine)
            .at(Coordinate::Epoch(head.epoch));
        let next = head.tip.map_or(0, |point| point.sequence.get());
        let observed = |accepted| {
            Step::new(
                accepted,
                context,
                EventName::HeadObserved,
                EventFields {
                    count: Some(u64::from(accepted)),
                    sequences: Some((next, next)),
                    ..EventFields::default()
                },
            )
        };
        if head.applied.sequence(&head.device) != next {
            return Err(context.error(ErrorCode::EngineChainConflict));
        }
        if let (Some(applied), Some(tip)) = (self.applied.point(&head.device), head.tip) {
            validate_points(applied, tip, context)?;
        }
        if let Some(tip) = head.tip {
            self.validate_snapshot_points(head.device, tip, context)?;
        }
        if let Some(old) = self.heads.get(&head.device) {
            let previous = old.tip.map_or(0, |point| point.sequence.get());
            if next == previous && old.tip != head.tip {
                return Err(context.error(ErrorCode::EngineChainConflict));
            }
            if next < previous || head.epoch < old.epoch || !head.applied.covers(&old.applied) {
                return Ok(observed(false));
            }
            if let (Some(old_tip), Some(tip)) = (old.tip, head.tip)
                && next > previous
                && tip.lamport <= old_tip.lamport
            {
                return Err(context.error(ErrorCode::EngineChainConflict));
            }
            if old == &head {
                return Ok(observed(false));
            }
        }
        self.heads.insert(head.device, head);
        Ok(observed(true))
    }

    /// The writer must be authorized by the verified membership log.
    pub fn stage(
        &self,
        segment: Segment,
        membership: &MembershipChain,
        context: Context,
    ) -> Result<Step<StagedApply>, Error> {
        let context = context
            .in_component(ComponentId::Engine)
            .at(Coordinate::Sequence(segment.sequence));
        membership
            .authorize(
                &segment.device,
                segment.epoch,
                segment.sequence,
                &segment.digest,
            )
            .map_err(|code| context.error(code))?;
        let previous = self.applied.point(&segment.device);
        if self.applied.sequence(&segment.device).checked_add(1) != Some(segment.sequence.get()) {
            return Err(context.error(ErrorCode::EngineChainGap));
        }
        if previous.map(|point| point.digest) != segment.previous {
            return Err(context.error(ErrorCode::EngineChainConflict));
        }
        let point = segment
            .point()
            .filter(|_| {
                segment.ops.len() <= MAX_OPS_PER_SEGMENT
                    && previous.is_none_or(|last| last.lamport < segment.lamport)
            })
            .ok_or_else(|| context.error(ErrorCode::EngineInvalidOp))?;
        for (device, dep) in required_from(&segment, membership) {
            let known = self
                .applied
                .point(&device)
                .filter(|known| known.sequence >= dep)
                .ok_or_else(|| context.error(ErrorCode::EngineDependency))?;
            if known.sequence == dep && known.lamport >= segment.lamport {
                return Err(context.error(ErrorCode::EngineInvalidOp));
            }
        }
        self.validate_snapshot_points(segment.device, point, context)?;
        if let Some(tip) = self.heads.get(&segment.device).and_then(|head| head.tip)
            && tip.sequence == segment.sequence
            && tip != point
        {
            return Err(context.error(ErrorCode::EngineChainConflict));
        }
        let fields = EventFields {
            count: Some(segment.ops.len() as u64),
            digest: Some(segment.digest),
            ..EventFields::default()
        };
        Ok(Step::new(
            StagedApply {
                base: self.applied.clone(),
                snapshot_cuts: self.snapshot_cuts.clone(),
                segment,
                point,
            },
            context,
            EventName::SegmentStaged,
            fields,
        ))
    }

    /// What has to be applied before `segment`, and isn't yet.
    pub fn waits_for(
        &self,
        segment: &Segment,
        membership: &MembershipChain,
    ) -> Option<(DeviceId, NonZeroU64)> {
        required_from(segment, membership)
            .find(|(device, dep)| self.applied.sequence(device) < dep.get())
    }

    pub fn commit(&mut self, stage: StagedApply, context: Context) -> Result<Step<()>, Error> {
        let context = context
            .in_component(ComponentId::Engine)
            .at(Coordinate::Sequence(stage.point.sequence));
        if self.applied != stage.base || !Arc::ptr_eq(&self.snapshot_cuts, &stage.snapshot_cuts) {
            return Err(context.error(ErrorCode::EngineStaleStage));
        }
        if let Some(tip) = self
            .heads
            .get(&stage.segment.device)
            .and_then(|head| head.tip)
            && tip.sequence == stage.point.sequence
            && tip != stage.point
        {
            return Err(context.error(ErrorCode::EngineChainConflict));
        }
        self.applied.advance(stage.segment.device, stage.point);
        Ok(Step::new(
            (),
            context,
            EventName::SegmentCommitted,
            EventFields {
                count: Some(stage.segment.ops.len() as u64),
                digest: Some(stage.point.digest),
                ..EventFields::default()
            },
        ))
    }

    /// Forgets the cuts that the shared prefix has caught up with.
    pub fn drop_passed_cuts(&mut self) {
        if self
            .snapshot_cuts
            .values()
            .any(|cut| self.applied.covers(cut))
        {
            let applied = &self.applied;
            Arc::make_mut(&mut self.snapshot_cuts).retain(|_, cut| !applied.covers(cut));
        }
    }

    pub fn head(&self, device: &DeviceId) -> Option<&DeviceHead> {
        self.heads.get(device)
    }

    /// A removed device's head doesn't count any more.
    pub fn forget_head(&mut self, device: &DeviceId) {
        self.heads.remove(device);
    }

    pub fn heads(&self) -> impl Iterator<Item = &DeviceHead> {
        self.heads.values()
    }

    pub(crate) fn validate_cut(&self, cut: &Frontier, context: Context) -> Result<(), Error> {
        for (device, head) in &self.heads {
            if let (Some(tip), Some(point)) = (head.tip, cut.point(device)) {
                validate_points(tip, point, context)?;
            }
        }
        Ok(())
    }

    fn validate_snapshot_points(
        &self,
        device: DeviceId,
        point: LogPoint,
        context: Context,
    ) -> Result<(), Error> {
        for cut in self.snapshot_cuts.values() {
            if let Some(expected) = cut.point(&device) {
                validate_points(expected, point, context)?;
            }
        }
        Ok(())
    }
}

/// An author can have seen more of a removed device than what counts.
fn required_from(
    segment: &Segment,
    membership: &MembershipChain,
) -> impl Iterator<Item = (DeviceId, NonZeroU64)> {
    segment
        .deps
        .iter()
        .filter_map(|(device, &dep)| match membership.removed(device) {
            Some(cutoff) => Some((*device, dep.min(cutoff?.0))),
            None => Some((*device, dep)),
        })
}

/// The sequence, Lamport clock, and digest must agree within one log.
pub fn validate_points(a: LogPoint, b: LogPoint, context: Context) -> Result<(), Error> {
    if a.sequence.cmp(&b.sequence) != a.lamport.cmp(&b.lamport)
        || (a.sequence == b.sequence && a.digest != b.digest)
    {
        return Err(context.error(ErrorCode::EngineChainConflict));
    }
    Ok(())
}

pub struct StagedApply {
    base: Frontier,
    snapshot_cuts: Arc<BTreeMap<CollectionId, Frontier>>,
    segment: Segment,
    point: LogPoint,
}

impl StagedApply {
    /// Full authenticated segment for journal and chain bookkeeping.
    pub fn segment(&self) -> &Segment {
        &self.segment
    }

    /// Apply only operations that are newer than their collection's snapshot.
    /// The host additionally filters out collections it has not enabled.
    pub fn operations_to_apply(&self) -> impl Iterator<Item = (Stamp, &Op)> {
        self.segment.operations().filter(|(_, op)| {
            self.snapshot_cuts
                .get(&op.collection)
                .is_none_or(|cut| cut.sequence(&self.segment.device) < self.segment.sequence.get())
        })
    }
}
