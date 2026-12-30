//! `spec/wire/snapshot.proto`

use std::collections::BTreeSet;

use kr_proto::Digest;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::scope::{self, Scope};
use kr_proto::wire::{Fields, Writer, once, required};

use super::{FrontierReader, write_frontier};
use crate::snapshot::Snapshot;

const MAX_CHUNKS: usize = 65_536;

/// A snapshot with its collection's state, still in the merge policy's encoding.
#[derive(Clone, Debug)]
pub struct SnapshotRecord {
    pub snapshot: Snapshot,
    pub policy: u32,
    pub policy_version: u32,
    pub state: Vec<u8>,
}

pub fn encode(scope: &Scope, record: &SnapshotRecord) -> Vec<u8> {
    let snapshot = &record.snapshot;
    let mut message = Writer::new();
    scope.write(1, &mut message);
    message.present(2, &snapshot.author);
    message.present(3, &snapshot.collection);
    write_frontier(4, &snapshot.frontier, &mut message);
    message.uint(5, u64::from(record.policy));
    message.uint(6, u64::from(record.policy_version));
    message.present(7, &record.state);
    for chunk in &snapshot.chunks {
        message.present(8, chunk);
    }
    message.finish()
}

/// `id` names the object, and `digest` is of its exact envelope.
pub fn decode(
    message: &[u8],
    expected: &Scope,
    id: Digest,
    digest: Digest,
) -> Result<SnapshotRecord, ErrorCode> {
    let (mut scope, mut author, mut collection) = (None, None, None);
    let (mut policy, mut policy_version, mut state) = (None, None, None);
    let mut frontier = FrontierReader::default();
    let mut chunks = BTreeSet::new();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut scope, scope::expect(field.bytes()?, expected)?)?,
            2 => once(&mut author, field.array()?)?,
            3 => once(&mut collection, field.array()?)?,
            4 => frontier.push(field.bytes()?)?,
            5 => once(&mut policy, field.uint32()?)?,
            6 => once(&mut policy_version, field.uint32()?)?,
            7 => once(&mut state, field.bytes()?)?,
            8 => {
                if chunks.len() == MAX_CHUNKS || !chunks.insert(field.array()?) {
                    return Err(ErrorCode::ProtoBody);
                }
            }
            _ => (),
        }
    }
    required(scope)?;
    Ok(SnapshotRecord {
        snapshot: Snapshot {
            id,
            digest,
            author: required(author)?,
            collection: required(collection)?,
            epoch: expected.epoch,
            frontier: frontier.finish()?,
            chunks,
        },
        policy: required(policy)?,
        policy_version: required(policy_version)?,
        state: required(state)?.to_vec(),
    })
}
