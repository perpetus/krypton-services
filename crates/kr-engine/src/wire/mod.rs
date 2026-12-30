//! Readers and writers for the engine's records. `spec/wire/` is normative.
//! Each returns `ErrorCode::ProtoBody` for a malformed record.

pub mod head;
pub mod membership;
pub mod segment;
pub mod snapshot;

use std::num::NonZeroU64;

use kr_proto::DeviceId;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Fields, Writer, once, push, required};

use crate::frontier::{Frontier, LogPoint, VersionVector};

/// Devices in one version vector, frontier or membership record.
pub const MAX_DEVICES: usize = 4096;

fn positive(value: u64) -> Result<NonZeroU64, ErrorCode> {
    NonZeroU64::new(value).ok_or(ErrorCode::ProtoBody)
}

pub fn write_versions(field: u32, versions: &VersionVector, record: &mut Writer) {
    for (device, sequence) in versions.iter() {
        record.message(field, |entry| {
            entry.present(1, device);
            entry.uint(2, sequence.get());
        });
    }
}

/// Adds one element of a version vector field.
pub fn read_version(message: &[u8], versions: &mut VersionVector) -> Result<(), ErrorCode> {
    let (mut device, mut sequence) = (None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut device, field.array()?)?,
            2 => once(&mut sequence, positive(field.uint()?)?)?,
            _ => (),
        }
    }
    let device: DeviceId = required(device)?;
    if versions.sequence(&device) != 0 || versions.device_count() == MAX_DEVICES {
        return Err(ErrorCode::ProtoBody);
    }
    versions.set_max(device, required(sequence)?);
    Ok(())
}

/// A log position with the device it belongs to.
pub fn write_point(field: u32, device: &DeviceId, point: &LogPoint, record: &mut Writer) {
    record.message(field, |entry| {
        entry.present(1, device);
        entry.uint(2, point.sequence.get());
        entry.present(3, &point.digest);
        entry.uint(4, point.lamport.get());
    });
}

pub fn read_point(message: &[u8]) -> Result<(DeviceId, LogPoint), ErrorCode> {
    let (mut device, mut sequence, mut digest, mut lamport) = (None, None, None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut device, field.array()?)?,
            2 => once(&mut sequence, positive(field.uint()?)?)?,
            3 => once(&mut digest, field.array()?)?,
            4 => once(&mut lamport, positive(field.uint()?)?)?,
            _ => (),
        }
    }
    Ok((
        required(device)?,
        LogPoint {
            sequence: required(sequence)?,
            digest: required(digest)?,
            lamport: required(lamport)?,
        },
    ))
}

/// Writes a frontier as one repeated field.
pub fn write_frontier(field: u32, frontier: &Frontier, record: &mut Writer) {
    for (device, point) in frontier.points() {
        write_point(field, &device, &point, record);
    }
}

/// Collects the elements of a frontier field.
#[derive(Default)]
pub struct FrontierReader(Vec<(DeviceId, LogPoint)>);

impl FrontierReader {
    pub fn push(&mut self, element: &[u8]) -> Result<(), ErrorCode> {
        push(&mut self.0, read_point(element)?, MAX_DEVICES)
    }

    pub fn finish(self) -> Result<Frontier, ErrorCode> {
        Frontier::from_points(self.0).ok_or(ErrorCode::ProtoBody)
    }
}
