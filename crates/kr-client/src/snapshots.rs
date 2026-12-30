//! Writing snapshots, so that others can join and old segments can go.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::CollectionId;
use kr_engine::log::SnapshotRef;
use kr_engine::snapshot::Snapshot;
use kr_engine::wire::snapshot::{SnapshotRecord, encode};
use kr_features::collection::POLICY_VERSION;
use kr_proto::diagnostics::{Entropy, Error, ErrorCode};
use kr_proto::envelope::ObjectKind;

use crate::io::{Io, Purpose, PutMode};
use crate::journal::{self, Batch, Journal};
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::VaultState;

/// A snapshot is due after this many segments.
const INTERVAL: u64 = 256;
/// Each device waits this much longer than the one before it, so that usually
/// only one of them writes.
const STAGGER: u64 = 32;

#[derive(Default)]
pub(crate) struct Snapshots {
    /// Sealed, but not stored yet.
    pending: BTreeMap<CollectionId, (SnapshotRef, Vec<u8>)>,
    /// These are due however short the log is.
    fresh: BTreeSet<CollectionId>,
    too_large: BTreeSet<CollectionId>,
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
        let applied = replica.log.frontier().segments();
        if applied == 0 {
            return Ok(());
        }
        let members = &vault.record(trace.context)?.members;
        let me = &vault.identity.device;
        let rank = members
            .iter()
            .filter(|(device, member)| *device < me && member.role.can_write())
            .count() as u64;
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
                .filter_map(|snapshots| Some(snapshots.get(&collection)?.segments.get()))
                .max()
                .unwrap_or(0);
            let is_due = applied >= latest.saturating_add(INTERVAL + STAGGER * rank);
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

    pub fn request<P: Profile>(&self, vault: &VaultState<P>, io: &mut Io) {
        for (&collection, (reference, envelope)) in &self.pending {
            let purpose = Purpose::PutSnapshot(collection);
            if !io.waits_for(purpose) {
                let key = vault.locator.keys().snapshot(reference.id);
                io.put(key, envelope.clone(), PutMode::Immutable, purpose);
            }
        }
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
