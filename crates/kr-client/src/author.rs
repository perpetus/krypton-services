//! This device's own log. Edits wait here until they are sealed, and sealed
//! segments until they are stored.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::frontier::VersionVector;
use kr_engine::log::{MAX_OPS_PER_SEGMENT, Op, Segment};
use kr_engine::wire::segment;
use kr_engine::{CollectionId, EntityId};
use kr_features::collection::Policy;
use kr_proto::diagnostics::{Error, ErrorCode};

use crate::journal::{self, Batch, Journal};
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::{VAULT_WIDE, VaultState};

/// Leaves room in the envelope for the dependencies of a large vault.
const MAX_SEGMENT: usize = 768 * 1024;
/// More than an operation ever adds to its payload.
const OP_OVERHEAD: usize = 64;

#[derive(Default)]
pub(crate) struct Author {
    drafts: BTreeMap<u64, Op>,
    /// The drafts of each entity.
    entities: BTreeMap<(CollectionId, EntityId), Vec<u64>>,
    last_draft: u64,
    /// Sealed segments, until they are stored.
    outbox: BTreeMap<NonZeroU64, Vec<u8>>,
    /// What the last segment depends on. After a start it is empty, so the next
    /// segment states everything again.
    declared: VersionVector,
}

impl Author {
    pub fn restore(journal: &Journal) -> Result<Self, ErrorCode> {
        let mut author = Self::default();
        for (number, record) in journal::numbered(journal, journal::DRAFTS) {
            let op = journal::decode_draft(record)?;
            let entity = (op.collection, op.entity);
            author.entities.entry(entity).or_default().push(number);
            author.drafts.insert(number, op);
            author.last_draft = number;
        }
        author.outbox = journal::numbered(journal, journal::OUTBOX)
            .filter_map(|(sequence, envelope)| Some((NonZeroU64::new(sequence)?, envelope.into())))
            .collect();
        Ok(author)
    }

    /// Keeps an edit, instead of the ones that it makes pointless.
    pub fn add(&mut self, op: Op, policy: Policy, batch: &mut Batch) {
        let entity = self.entities.entry((op.collection, op.entity)).or_default();
        entity.retain(|number| {
            let old = self.drafts.get(number);
            let keep = old.is_some_and(|old| !policy.supersedes(&op, old));
            if !keep {
                self.drafts.remove(number);
                batch.delete(journal::draft(*number));
            }
            keep
        });
        self.last_draft += 1;
        entity.push(self.last_draft);
        batch.put(journal::draft(self.last_draft), journal::encode_draft(&op));
        self.drafts.insert(self.last_draft, op);
    }

    pub fn has_drafts(&self) -> bool {
        !self.drafts.is_empty()
    }

    pub fn is_pending(&self, collection: &CollectionId, entity: &EntityId) -> bool {
        self.entities.contains_key(&(*collection, *entity))
    }

    /// Seals all drafts and applies them, so that they come before anything
    /// that this device reads later.
    pub fn seal<P: Profile>(
        &mut self,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<(), Error> {
        while self.has_drafts() {
            let mut size = 0;
            let (numbers, ops): (Vec<_>, Vec<_>) = self
                .drafts
                .iter()
                .take(MAX_OPS_PER_SEGMENT)
                .take_while(|(_, op)| {
                    size += op.payload.len() + OP_OVERHEAD;
                    size <= MAX_SEGMENT
                })
                .map(|(number, op)| (*number, op.clone()))
                .unzip();
            self.seal_segment(ops, vault, replica, batch, trace)?;
            for number in numbers {
                batch.delete(journal::draft(number));
                self.drafts.remove(&number);
            }
        }
        self.entities.clear();
        Ok(())
    }

    fn seal_segment<P: Profile>(
        &mut self,
        ops: Vec<Op>,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<(), Error> {
        let context = trace.context;
        let me = vault.identity.device;
        let applied = replica.log.frontier();
        let last = applied.point(&me);
        let next = |value: u64| {
            value
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .ok_or_else(|| context.error(ErrorCode::EngineInvalidOp))
        };
        let sequence = next(applied.sequence(&me))?;
        let epoch = vault.record(context)?.epoch;
        let mut version = applied.version();
        version.remove(&me);
        let mut segment = Segment {
            device: me,
            sequence,
            epoch,
            previous: last.map(|point| point.digest),
            digest: [0; 32],
            lamport: next(applied.lamport())?,
            deps: version.since(&self.declared),
            ops,
        };
        let scope = vault.locator.vault.scope(epoch);
        let key = vault
            .locator
            .keys()
            .segment(vault.names().device(&me), sequence);
        let record = segment::encode(&scope, &segment);
        let sealed = vault.seal((&key, &VAULT_WIDE), &record, context)?;
        segment.digest = sealed.digest;
        let stage = replica.log.stage(segment, &vault.chain, context)?;
        let stage = trace.take(stage);
        replica.commit(stage, true, batch, trace)?;
        replica.sizes.add(&sealed.envelope);
        batch.put(journal::outbox(sequence), sealed.envelope.clone());
        self.outbox.insert(sequence, sealed.envelope);
        self.declared = version;
        Ok(())
    }

    pub fn outbox(&self) -> &BTreeMap<NonZeroU64, Vec<u8>> {
        &self.outbox
    }

    pub fn stored(&mut self, sequence: NonZeroU64, batch: &mut Batch) {
        self.outbox.remove(&sequence);
        batch.delete(journal::outbox(sequence));
    }
}
