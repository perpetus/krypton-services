//! Writing snapshots, so that others can join and old segments can go.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::log::{Gap, SnapshotRef};
use kr_engine::snapshot::{Snapshot, matches_cutoffs};
use kr_engine::wire::snapshot::{SnapshotRecord, encode};
use kr_engine::{CollectionId, DeviceId};
use kr_features::collection::POLICY_VERSION;
use kr_proto::diagnostics::{Entropy, Error, ErrorCode};
use kr_proto::envelope::ObjectKind;

use crate::io::{Io, Purpose, PutMode};
use crate::journal::{self, Batch, Journal};
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::VaultState;

/// A snapshot is due once the segments since the last one have this many bytes
/// together, and half as many as the snapshot itself. So the cost of snapshots
/// goes with what the user changes, not with how much data there is.
const MIN_LOG: u64 = 64 * 1024;
/// Each device waits this part of it longer than the one before it, so that
/// usually only one of them writes.
const STAGGER: u64 = 8;
/// This many times it helps a device that is stuck at once. After that, new
/// snapshots also have to be worth it by this many segments.
const HELP: usize = 3;
const HELP_INTERVAL: u64 = 64;

#[derive(Default)]
pub(crate) struct Snapshots {
    /// Sealed, but not stored yet.
    pending: BTreeMap<CollectionId, (SnapshotRef, Vec<u8>)>,
    /// These are due however short the log is.
    fresh: BTreeSet<CollectionId>,
    too_large: BTreeSet<CollectionId>,
    /// Segments that others can't read, and that got new snapshots for it. Once
    /// has to do until this device starts again.
    helped: BTreeSet<(DeviceId, NonZeroU64)>,
}

impl Snapshots {
    pub fn restore(journal: &Journal) -> Result<Self, ErrorCode> {
        let pending = journal::under(journal, journal::SNAPSHOTS)
            .map(|(_, record)| {
                let (collection, reference, envelope) = journal::read_snapshot(record)?;
                Ok((collection, (reference, envelope.to_vec())))
            })
            .collect::<Result<_, ErrorCode>>()?;
        Ok(Self {
            pending,
            ..Self::default()
        })
    }

    /// Replaces them all, so that nobody needs the old key for the data any more.
    pub fn refresh(&mut self, replica: &Replica) {
        self.fresh = replica.ids().collect();
    }

    pub fn is_idle(&self) -> bool {
        self.pending.is_empty()
    }

    /// Seals the snapshots that are due.
    pub fn write<P: Profile>(
        &mut self,
        vault: &VaultState<P>,
        replica: &Replica,
        entropy: &mut dyn Entropy,
        batch: &mut Batch,
        trace: &Trace,
    ) -> Result<(), Error> {
        let frontier = replica.log.frontier();
        let applied = frontier.segments();
        // While a removed device's log isn't read to its end, nobody could use it.
        if applied == 0 || !matches_cutoffs(frontier, &vault.chain) {
            return Ok(());
        }
        let members = &vault.record(trace.context)?.members;
        let me = &vault.identity.device;
        let rank = members
            .iter()
            .filter(|(device, member)| *device < me && member.role.can_write())
            .count() as u64;
        let stuck = self.stuck(replica);
        let spare = if self.helped.len() < HELP {
            0
        } else {
            HELP_INTERVAL
        };
        for collection in replica.ids() {
            // Below its cut, a collection is further than the log.
            if self.pending.contains_key(&collection)
                || self.too_large.contains(&collection)
                || replica.log.snapshot_cuts().contains_key(&collection)
            {
                continue;
            }
            let latest = replica
                .log
                .heads()
                .map(|head| &head.snapshots)
                .chain([replica.announced()])
                .filter_map(|snapshots| snapshots.get(&collection))
                .filter(|snapshot| !replica.is_refused(snapshot))
                .map(|snapshot| snapshot.segments.get())
                // This device has read everything, so there is no more than that.
                .filter(|segments| *segments <= applied)
                .max()
                .unwrap_or(0);
            let helps = |gap: &Gap| latest <= gap.tried && applied >= latest.saturating_add(spare);
            for (device, gap) in stuck.iter().filter(|(_, gap)| helps(gap)) {
                self.helped.insert((*device, gap.sequence));
                self.fresh.insert(collection);
            }
            let limit = MIN_LOG.max(replica.size(&collection) / 2);
            let limit = limit.saturating_add((limit / STAGGER).saturating_mul(rank));
            let is_due = replica.sizes.estimate(applied - latest) >= limit;
            if !is_due && !self.fresh.contains(&collection) {
                continue;
            }
            self.fresh.remove(&collection);
            if let Some((reference, envelope)) = seal(collection, vault, replica, entropy, trace)? {
                batch.put(
                    journal::snapshot(&collection),
                    journal::encode_snapshot(&collection, &reference, &envelope),
                );
                self.pending.insert(collection, (reference, envelope));
            } else {
                self.too_large.insert(collection);
            }
        }
        Ok(())
    }

    /// Where another device is stuck in a log that this one has read further. No
    /// snapshot of up to `tried` segments helped it.
    fn stuck(&self, replica: &Replica) -> Vec<(DeviceId, Gap)> {
        let applied = replica.log.frontier();
        let gaps = replica.log.heads().flat_map(|head| &head.gaps);
        gaps.filter(|(device, gap)| applied.sequence(device) >= gap.sequence.get())
            .filter(|(device, gap)| !self.helped.contains(&(**device, gap.sequence)))
            .map(|(device, gap)| (*device, *gap))
            .collect()
    }

    pub fn request<P: Profile>(&self, vault: &VaultState<P>, io: &mut Io) {
        for (&collection, (reference, envelope)) in &self.pending {
            let purpose = Purpose::PutSnapshot(collection);
            if !io.waits_for(purpose) {
                let key = vault.locator.keys().snapshot(reference.id);
                io.put(key, envelope.clone(), PutMode::Immutable, purpose);
            }
        }
    }

    /// Something else has that name. The snapshot is written again under another.
    pub fn conflict(&mut self, collection: CollectionId, batch: &mut Batch) {
        self.pending.remove(&collection);
        batch.delete(journal::snapshot(&collection));
        self.fresh.insert(collection);
    }

    /// The snapshot is stored, so this device's next head can name it.
    pub fn stored(&mut self, collection: CollectionId, replica: &mut Replica, batch: &mut Batch) {
        if let Some((reference, _)) = self.pending.remove(&collection) {
            batch.delete(journal::snapshot(&collection));
            replica.announce(collection, reference);
        }
    }
}

/// `None` if there is nothing to write, or if it doesn't fit in one object.
fn seal<P: Profile>(
    id: CollectionId,
    vault: &VaultState<P>,
    replica: &Replica,
    entropy: &mut dyn Entropy,
    trace: &Trace,
) -> Result<Option<(SnapshotRef, Vec<u8>)>, Error> {
    let context = trace.context;
    let frontier = replica.log.frontier();
    let Some((collection, segments)) = replica.get(&id).zip(NonZeroU64::new(frontier.segments()))
    else {
        return Ok(None);
    };
    let name = vault.names().snapshot(entropy, context)?;
    let epoch = vault.record(context)?.epoch;
    let record = SnapshotRecord {
        snapshot: Snapshot {
            id: name,
            digest: [0; 32],
            author: vault.identity.device,
            collection: id,
            epoch,
            frontier: frontier.clone(),
            chunks: BTreeSet::new(),
        },
        policy: collection.policy() as u32,
        policy_version: POLICY_VERSION,
        state: collection.encode(),
    };
    let record = encode(&vault.locator.vault.scope(epoch), &record);
    if record.len() + P::SEAL_OVERHEAD > ObjectKind::Snapshot.max_body() {
        return Ok(None);
    }
    let key = vault.locator.keys().snapshot(name);
    let sealed = vault.seal((&key, &id), &record, context)?;
    let reference = SnapshotRef {
        id: name,
        digest: sealed.digest,
        segments,
    };
    Ok(Some((reference, sealed.envelope)))
}
