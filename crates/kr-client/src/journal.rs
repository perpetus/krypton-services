//! What a device keeps on its own disk, as a map from short keys to records.
//! The host stores each batch in one transaction and gives all of it back when
//! the client opens.
//!
//! No key is stored here in the clear: the epochs are the sealed objects
//! themselves, and only this device's own private key opens them.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_engine::audit::TenantId;
use kr_engine::frontier::{Frontier, VersionVector};
use kr_engine::log::{Op, SnapshotRef};
use kr_engine::membership::Vault;
use kr_engine::wire::{FrontierReader, read_version, write_frontier, write_versions};
use kr_engine::{CollectionId, DeviceId, OpId, Stamp};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::layout::Route;
use kr_proto::scope::Scope;
use kr_proto::wire::{Fields, Writer, once, push, required};

use crate::io::{Changes, Plan};
use crate::sizes::SegmentSizes;
use crate::vault::Locator;

pub const LOCATOR: &str = "locator";
pub const CURSOR: &str = "cursor";
pub const UNAPPLIED: &str = "unapplied";

const MAX_LIST: usize = 1 << 20;

/// All of it, as the host gives it back.
pub type Journal = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Batch {
    pub puts: BTreeMap<String, Vec<u8>>,
    pub deletes: BTreeSet<String>,
}

impl Batch {
    pub fn put(&mut self, key: impl Into<String>, value: Vec<u8>) {
        let key = key.into();
        self.deletes.remove(&key);
        self.puts.insert(key, value);
    }

    pub fn delete(&mut self, key: impl Into<String>) {
        let key = key.into();
        self.puts.remove(&key);
        self.deletes.insert(key);
    }

    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }
}

pub const EPOCHS: &str = "epoch/";
pub const OUTBOX: &str = "outbox/";
pub const DRAFTS: &str = "draft/";
pub const SNAPSHOTS: &str = "snapshot/";
pub const FORGET: &str = "forget/";

pub fn epoch(epoch: NonZeroU64) -> String {
    format!("{EPOCHS}{epoch:020}")
}

/// A sealed segment that isn't stored yet.
pub fn outbox(sequence: NonZeroU64) -> String {
    format!("{OUTBOX}{sequence:020}")
}

pub fn draft(number: u64) -> String {
    format!("{DRAFTS}{number:020}")
}

pub fn state(collection: &CollectionId) -> String {
    format!("state/{}", hex(collection))
}

pub fn deltas(collection: &CollectionId) -> String {
    format!("delta/{}/", hex(collection))
}

pub fn delta(collection: &CollectionId, number: u64) -> String {
    format!("{}{number:020}", deltas(collection))
}

pub fn snapshot(collection: &CollectionId) -> String {
    format!("{SNAPSHOTS}{}", hex(collection))
}

/// A way to unlock that was removed, until its object is deleted.
pub fn forget(route: &Route) -> String {
    format!("{FORGET}{}", hex(route))
}

/// The records under one kind of key, in order, with the rest of their keys.
pub fn under<'a>(
    journal: &'a Journal,
    prefix: &'a str,
) -> impl Iterator<Item = (&'a str, &'a [u8])> {
    journal
        .range(prefix.to_owned()..)
        .map_while(move |(key, record)| Some((key.strip_prefix(prefix)?, record.as_slice())))
}

/// The same for keys that end in a number.
pub fn numbered<'a>(
    journal: &'a Journal,
    prefix: &'a str,
) -> impl Iterator<Item = (u64, &'a [u8])> {
    under(journal, prefix).filter_map(|(number, record)| Some((number.parse().ok()?, record)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// How far this device has read every log.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cursor {
    pub applied: Frontier,
    pub cuts: BTreeMap<CollectionId, Frontier>,
    /// Where the logs stood before this device started to read them again.
    pub floor: VersionVector,
    /// This device's own snapshots.
    pub announced: BTreeMap<CollectionId, SnapshotRef>,
    pub sizes: SegmentSizes,
}

impl Cursor {
    pub fn encode(&self) -> Vec<u8> {
        let mut record = Writer::new();
        write_frontier(1, &self.applied, &mut record);
        for (collection, cut) in &self.cuts {
            record.message(2, |entry| {
                entry.present(1, collection);
                write_frontier(2, cut, entry);
            });
        }
        write_versions(3, &self.floor, &mut record);
        for (collection, reference) in &self.announced {
            record.message(4, |entry| {
                entry.present(1, collection);
                write_reference(reference, entry);
            });
        }
        record.uint(5, self.sizes.count);
        record.uint(6, self.sizes.bytes);
        record.finish()
    }

    pub fn decode(record: &[u8]) -> Result<Self, ErrorCode> {
        let mut applied = FrontierReader::default();
        let mut cursor = Self::default();
        for field in Fields::new(record) {
            let field = field?;
            match field.number {
                1 => applied.push(field.bytes()?)?,
                2 => {
                    let (collection, cut) = read_cut(field.bytes()?)?;
                    cursor.cuts.insert(collection, cut);
                }
                3 => read_version(field.bytes()?, &mut cursor.floor)?,
                4 => {
                    let (collection, reference) = read_reference(field.bytes()?)?;
                    cursor.announced.insert(collection, reference);
                }
                5 => cursor.sizes.count = field.uint()?,
                6 => cursor.sizes.bytes = field.uint()?,
                _ => (),
            }
        }
        cursor.applied = applied.finish()?;
        Ok(cursor)
    }
}

fn read_cut(message: &[u8]) -> Result<(CollectionId, Frontier), ErrorCode> {
    let mut collection = None;
    let mut cut = FrontierReader::default();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut collection, field.array()?)?,
            2 => cut.push(field.bytes()?)?,
            _ => (),
        }
    }
    Ok((required(collection)?, cut.finish()?))
}

fn write_reference(reference: &SnapshotRef, entry: &mut Writer) {
    entry.present(2, &reference.id);
    entry.present(3, &reference.digest);
    entry.uint(4, reference.segments.get());
}

fn read_reference(message: &[u8]) -> Result<(CollectionId, SnapshotRef), ErrorCode> {
    let (collection, reference, _) = read_snapshot(message)?;
    Ok((collection, reference))
}

/// A sealed snapshot that isn't stored yet.
pub fn encode_snapshot(
    collection: &CollectionId,
    reference: &SnapshotRef,
    envelope: &[u8],
) -> Vec<u8> {
    let mut record = Writer::new();
    record.present(1, collection);
    write_reference(reference, &mut record);
    record.present(5, envelope);
    record.finish()
}

pub fn read_snapshot(record: &[u8]) -> Result<(CollectionId, SnapshotRef, &[u8]), ErrorCode> {
    let (mut collection, mut id, mut digest) = (None, None, None);
    let (mut segments, mut envelope) = (None, None);
    for field in Fields::new(record) {
        let field = field?;
        match field.number {
            1 => once(&mut collection, field.array()?)?,
            2 => once(&mut id, field.array()?)?,
            3 => once(&mut digest, field.array()?)?,
            4 => once(&mut segments, field.uint()?)?,
            5 => once(&mut envelope, field.bytes()?)?,
            _ => (),
        }
    }
    let reference = SnapshotRef {
        id: required(id)?,
        digest: required(digest)?,
        segments: required(segments.and_then(NonZeroU64::new))?,
    };
    Ok((
        required(collection)?,
        reference,
        envelope.unwrap_or_default(),
    ))
}

/// One segment's operations on one collection.
pub fn encode_delta<'a>(operations: impl IntoIterator<Item = (Stamp, &'a Op)>) -> Vec<u8> {
    let mut record = Writer::new();
    for (stamp, op) in operations {
        record.message(1, |entry| {
            entry.present(1, &stamp.op.device);
            entry.uint(2, stamp.op.sequence.get());
            entry.uint(3, u64::from(stamp.op.index));
            entry.uint(4, stamp.lamport.get());
            write_op(op, entry);
        });
    }
    record.finish()
}

pub fn decode_delta(record: &[u8]) -> Result<Vec<(Stamp, Op)>, ErrorCode> {
    let mut operations = Vec::new();
    for field in Fields::new(record) {
        let field = field?;
        if field.number == 1 {
            push(&mut operations, read_operation(field.bytes()?)?, MAX_LIST)?;
        }
    }
    Ok(operations)
}

pub fn encode_draft(op: &Op) -> Vec<u8> {
    let mut record = Writer::new();
    write_op(op, &mut record);
    record.finish()
}

pub fn decode_draft(record: &[u8]) -> Result<Op, ErrorCode> {
    Ok(read_parts(record)?.1)
}

fn write_op(op: &Op, entry: &mut Writer) {
    entry.present(5, &op.collection);
    entry.present(6, &op.entity);
    entry.uint(7, u64::from(op.kind));
    entry.bytes(8, &op.payload);
}

fn read_operation(message: &[u8]) -> Result<(Stamp, Op), ErrorCode> {
    let ((device, [sequence, index, lamport]), op) = read_parts(message)?;
    let stamp = Stamp {
        lamport: required(NonZeroU64::new(lamport))?,
        op: OpId {
            device: required(device)?,
            sequence: required(NonZeroU64::new(sequence))?,
            index: u32::try_from(index).map_err(|_| ErrorCode::ProtoBody)?,
        },
    };
    Ok((stamp, op))
}

type StampParts = (Option<DeviceId>, [u64; 3]);

fn read_parts(message: &[u8]) -> Result<(StampParts, Op), ErrorCode> {
    let (mut device, mut numbers) = (None, [0; 3]);
    let (mut collection, mut entity, mut kind, mut payload) = (None, None, None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut device, field.array()?)?,
            part @ 2..=4 => numbers[part as usize - 2] = field.uint()?,
            5 => once(&mut collection, field.array()?)?,
            6 => once(&mut entity, field.array()?)?,
            7 => once(&mut kind, field.uint32()?)?,
            8 => once(&mut payload, field.bytes()?)?,
            _ => (),
        }
    }
    let op = Op {
        collection: required(collection)?,
        entity: required(entity)?,
        kind: required(kind)?,
        payload: payload.unwrap_or_default().to_vec(),
    };
    Ok(((device, numbers), op))
}

pub fn encode_plan(plan: &Plan) -> Vec<u8> {
    let mut record = Writer::new();
    for (collection, changes) in plan {
        record.message(1, |entry| {
            entry.present(1, collection);
            match changes {
                Changes::All => entry.uint(2, 1),
                Changes::Some(entities) => {
                    entities.iter().for_each(|entity| entry.present(3, entity));
                }
            }
        });
    }
    record.finish()
}

pub fn decode_plan(record: &[u8]) -> Result<Plan, ErrorCode> {
    let mut plan = Plan::new();
    for field in Fields::new(record) {
        let field = field?;
        if field.number != 1 {
            continue;
        }
        let (mut collection, mut all) = (None, false);
        let mut entities = BTreeSet::new();
        for part in Fields::new(field.bytes()?) {
            let part = part?;
            match part.number {
                1 => once(&mut collection, part.array()?)?,
                2 => all = part.uint()? != 0,
                3 => _ = entities.insert(part.array()?),
                _ => (),
            }
        }
        let changes = if all {
            Changes::All
        } else {
            Changes::Some(entities)
        };
        plan.insert(required(collection)?, changes);
    }
    Ok(plan)
}

/// Also what a new device needs, together with the vault's current epoch.
pub fn encode_locator(locator: &Locator) -> Vec<u8> {
    let mut record = Writer::new();
    locator.vault.scope(NonZeroU64::MIN).write(1, &mut record);
    record.present(2, &locator.tenant_route);
    record.present(3, &locator.vault_route);
    record.finish()
}

pub fn decode_locator(record: &[u8]) -> Result<Locator, ErrorCode> {
    let (mut scope, mut tenant, mut vault) = (None, None, None);
    for field in Fields::new(record) {
        let field = field?;
        match field.number {
            1 => once(&mut scope, Scope::read(field.bytes()?)?)?,
            2 => once(&mut tenant, field.array()?)?,
            3 => once(&mut vault, field.array()?)?,
            _ => (),
        }
    }
    let scope = required(scope)?;
    Ok(Locator {
        vault: Vault {
            tenant_id: TenantId(scope.tenant_id),
            vault_id: scope.vault_id,
            flags: scope.flags,
            profile: scope.profile,
        },
        tenant_route: required(tenant)?,
        vault_route: required(vault)?,
    })
}
