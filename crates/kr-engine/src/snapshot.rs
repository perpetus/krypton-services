use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use crate::diagnostics::{ComponentId, Context, Error, ErrorCode, EventFields, EventName, Step};
use crate::frontier::{Frontier, LogPoint};
use crate::log::{Log, validate_points};
use crate::membership::MembershipChain;
use crate::{CollectionId, DeviceId, Digest};

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub id: Digest,
    /// Digest of the exact sealed envelope.
    pub digest: Digest,
    pub author: DeviceId,
    pub collection: CollectionId,
    pub epoch: NonZeroU64,
    pub frontier: Frontier,
    pub chunks: BTreeSet<Digest>,
}

/// Starts a log over from authenticated snapshots, at most one per collection.
///
/// The shared cursor skips only what every enabled collection's snapshot covers.
/// A collection without one starts empty, so then the whole log is read again.
/// Segments that the device had already applied, its own included, are applied
/// again where a cut doesn't cover them.
pub fn bootstrap<'a>(
    log: &Log,
    membership: &MembershipChain,
    enabled: &BTreeSet<CollectionId>,
    snapshots: impl IntoIterator<Item = &'a Snapshot>,
    context: Context,
) -> Result<Step<Log>, Error> {
    let context = context.in_component(ComponentId::Engine);
    let mut cuts = BTreeMap::new();
    for snapshot in snapshots {
        if !enabled.contains(&snapshot.collection)
            || cuts
                .insert(snapshot.collection, snapshot.frontier.clone())
                .is_some()
        {
            return Err(context.error(ErrorCode::EngineSnapshotCut));
        }
        log.validate_cut(&snapshot.frontier, context)?;
        if !matches_cutoffs(&snapshot.frontier, membership) {
            return Err(context.error(ErrorCode::EngineSnapshotCut));
        }
    }
    let here = log
        .frontier()
        .points()
        .filter(|(device, _)| membership.removed(device).is_none());
    agree(
        cuts.values().flat_map(Frontier::points).chain(here),
        context,
    )?;

    let empty = Frontier::default();
    let mut starts = enabled.iter().map(|id| cuts.get(id).unwrap_or(&empty));
    let mut shared = starts.next().unwrap_or(&empty).clone();
    for start in starts {
        shared.intersect(start);
    }
    let fields = EventFields {
        count: Some(cuts.len() as u64),
        frontier_devices: Some(shared.device_count() as u64),
        ..EventFields::default()
    };
    Ok(Step::new(
        log.restarted(shared, cuts),
        context,
        EventName::SnapshotCommitted,
        fields,
    ))
}

/// Whether a snapshot counts (ADR-19). If its author hadn't heard of a removal,
/// it can hold what the removed device wrote after its cutoff. And if it holds
/// less, nothing shows that it is part of the log that leads to the cutoff.
pub fn matches_cutoffs(cut: &Frontier, membership: &MembershipChain) -> bool {
    cut.points()
        .all(|(device, point)| match membership.removed(&device) {
            None => true,
            Some(cutoff) => cutoff == Some((point.sequence, point.digest)),
        })
}

/// Whether what a device has read can still lead to the cutoffs.
pub fn within_cutoffs(cut: &Frontier, membership: &MembershipChain) -> bool {
    cut.points()
        .all(|(device, point)| match membership.removed(&device) {
            None => true,
            Some(None) => false,
            Some(Some((last, digest))) => {
                point.sequence < last || (point.sequence == last && point.digest == digest)
            }
        })
}

/// Two frontiers that disagree about a device's log are evidence of a fork.
fn agree(
    points: impl Iterator<Item = (DeviceId, LogPoint)>,
    context: Context,
) -> Result<(), Error> {
    let mut logs = BTreeMap::<DeviceId, BTreeMap<NonZeroU64, LogPoint>>::new();
    for (device, point) in points {
        let chain = logs.entry(device).or_default();
        let lower = chain.range(..=point.sequence).next_back();
        let upper = chain.range(point.sequence..).next();
        for (_, known) in lower.into_iter().chain(upper) {
            validate_points(*known, point, context)?;
        }
        chain.insert(point.sequence, point);
    }
    Ok(())
}
