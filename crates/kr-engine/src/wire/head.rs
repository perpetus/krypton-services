//! `spec/wire/device-head.proto`

use std::collections::BTreeMap;

use kr_proto::CollectionId;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::scope::{self, Scope};
use kr_proto::wire::{Fields, Writer, once, required};

use super::{positive, read_point, read_version, write_point, write_versions};
use crate::frontier::VersionVector;
use crate::log::{DeviceHead, SnapshotRef};

const MAX_SNAPSHOTS: usize = 256;

pub fn encode(scope: &Scope, head: &DeviceHead) -> Vec<u8> {
    let mut record = Writer::new();
    scope.write(1, &mut record);
    record.present(2, &head.device);
    if let Some(tip) = &head.tip {
        write_point(3, &head.device, tip, &mut record);
    }
    write_versions(4, &head.applied, &mut record);
    for (collection, snapshot) in &head.snapshots {
        record.message(5, |entry| {
            entry.present(1, collection);
            entry.present(2, &snapshot.id);
            entry.present(3, &snapshot.digest);
            entry.uint(4, snapshot.segments.get());
        });
    }
    record.finish()
}

pub fn decode(record: &[u8], expected: &Scope) -> Result<DeviceHead, ErrorCode> {
    let (mut scope, mut device, mut tip) = (None, None, None);
    let mut applied = VersionVector::default();
    let mut snapshots = BTreeMap::new();
    for field in Fields::new(record) {
        let field = field?;
        match field.number {
            1 => once(&mut scope, scope::expect(field.bytes()?, expected)?)?,
            2 => once(&mut device, field.array()?)?,
            3 => once(&mut tip, read_point(field.bytes()?)?)?,
            4 => read_version(field.bytes()?, &mut applied)?,
            5 => {
                let (collection, snapshot) = snapshot(field.bytes()?)?;
                if snapshots.len() == MAX_SNAPSHOTS
                    || snapshots.insert(collection, snapshot).is_some()
                {
                    return Err(ErrorCode::ProtoBody);
                }
            }
            _ => (),
        }
    }
    required(scope)?;
    let device = required(device)?;
    if tip.is_some_and(|(author, _)| author != device) {
        return Err(ErrorCode::ProtoBody);
    }
    Ok(DeviceHead {
        device,
        epoch: expected.epoch,
        tip: tip.map(|(_, point)| point),
        applied,
        snapshots,
    })
}

fn snapshot(message: &[u8]) -> Result<(CollectionId, SnapshotRef), ErrorCode> {
    let (mut collection, mut id, mut digest, mut segments) = (None, None, None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut collection, field.array()?)?,
            2 => once(&mut id, field.array()?)?,
            3 => once(&mut digest, field.array()?)?,
            4 => once(&mut segments, positive(field.uint()?)?)?,
            _ => (),
        }
    }
    Ok((
        required(collection)?,
        SnapshotRef {
            id: required(id)?,
            digest: required(digest)?,
            segments: required(segments)?,
        },
    ))
}
