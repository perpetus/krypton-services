//! `spec/wire/segment.proto`

use kr_proto::Digest;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::scope::{self, Scope};
use kr_proto::wire::{Fields, Writer, once, push, required};

use super::{positive, read_version, write_versions};
use crate::frontier::VersionVector;
use crate::log::{MAX_OPS_PER_SEGMENT, Op, Segment};

/// Larger content goes into a chunk.
pub const MAX_PAYLOAD: usize = 32 * 1024;

pub fn encode(scope: &Scope, segment: &Segment) -> Vec<u8> {
    let mut record = Writer::new();
    scope.write(1, &mut record);
    record.present(2, &segment.device);
    record.uint(3, segment.sequence.get());
    if let Some(previous) = &segment.previous {
        record.present(4, previous);
    }
    record.uint(5, segment.lamport.get());
    write_versions(6, &segment.deps, &mut record);
    for op in &segment.ops {
        record.message(7, |operation| {
            operation.present(1, &op.collection);
            operation.present(2, &op.entity);
            operation.uint(3, u64::from(op.kind));
            operation.bytes(4, &op.payload);
        });
    }
    record.finish()
}

/// `digest` is of the exact envelope that held this record.
pub fn decode(record: &[u8], expected: &Scope, digest: Digest) -> Result<Segment, ErrorCode> {
    let (mut scope, mut device, mut sequence) = (None, None, None);
    let (mut previous, mut lamport) = (None, None);
    let mut deps = VersionVector::default();
    let mut ops = Vec::new();
    for field in Fields::new(record) {
        let field = field?;
        match field.number {
            1 => once(&mut scope, scope::expect(field.bytes()?, expected)?)?,
            2 => once(&mut device, field.array()?)?,
            3 => once(&mut sequence, positive(field.uint()?)?)?,
            4 => once(&mut previous, field.array()?)?,
            5 => once(&mut lamport, positive(field.uint()?)?)?,
            6 => read_version(field.bytes()?, &mut deps)?,
            7 => push(&mut ops, operation(field.bytes()?)?, MAX_OPS_PER_SEGMENT)?,
            _ => (),
        }
    }
    required(scope)?;
    let segment = Segment {
        device: required(device)?,
        sequence: required(sequence)?,
        epoch: expected.epoch,
        previous,
        digest,
        lamport: required(lamport)?,
        deps,
        ops,
    };
    // The first segment has no predecessor, and an author depends on itself anyway.
    if segment.previous.is_none() != (segment.sequence.get() == 1)
        || segment.deps.sequence(&segment.device) != 0
        || segment.point().is_none()
    {
        return Err(ErrorCode::ProtoBody);
    }
    Ok(segment)
}

fn operation(message: &[u8]) -> Result<Op, ErrorCode> {
    let (mut collection, mut entity, mut kind) = (None, None, None);
    let mut payload = None;
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut collection, field.array()?)?,
            2 => once(&mut entity, field.array()?)?,
            3 => once(&mut kind, field.uint32()?)?,
            4 => once(&mut payload, field.bytes()?)?,
            _ => (),
        }
    }
    let payload = payload.unwrap_or_default();
    if payload.len() > MAX_PAYLOAD {
        return Err(ErrorCode::ProtoBody);
    }
    Ok(Op {
        collection: required(collection)?,
        entity: required(entity)?,
        kind: required(kind)?,
        payload: payload.to_vec(),
    })
}
