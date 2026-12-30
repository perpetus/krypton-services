use std::collections::BTreeMap;
use std::num::NonZeroU64;

use crate::{DeviceId, Digest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogPoint {
    pub sequence: NonZeroU64,
    pub digest: Digest,
    pub lamport: NonZeroU64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VersionVector(BTreeMap<DeviceId, NonZeroU64>);

impl VersionVector {
    pub fn set_max(&mut self, device: DeviceId, sequence: NonZeroU64) {
        let entry = self.0.entry(device).or_insert(sequence);
        *entry = (*entry).max(sequence);
    }

    pub fn sequence(&self, device: &DeviceId) -> u64 {
        self.0.get(device).map_or(0, |sequence| sequence.get())
    }

    /// The entries that are ahead of `earlier`.
    pub fn since(&self, earlier: &Self) -> Self {
        Self(
            self.iter()
                .filter(|(device, sequence)| sequence.get() > earlier.sequence(device))
                .map(|(&device, &sequence)| (device, sequence))
                .collect(),
        )
    }

    /// Lowers one entry to at most `last`.
    pub fn cap(&mut self, device: &DeviceId, last: Option<NonZeroU64>) {
        match (self.0.get_mut(device), last) {
            (Some(sequence), Some(last)) => *sequence = last.min(*sequence),
            _ => self.remove(device),
        }
    }

    pub fn remove(&mut self, device: &DeviceId) {
        self.0.remove(device);
    }

    pub fn device_count(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&DeviceId, &NonZeroU64)> {
        self.0.iter()
    }

    pub fn covers(&self, other: &Self) -> bool {
        other
            .iter()
            .all(|(device, seq)| self.sequence(device) >= seq.get())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Frontier(BTreeMap<DeviceId, LogPoint>);

impl Frontier {
    pub fn device_count(&self) -> usize {
        self.0.len()
    }

    pub fn points(&self) -> impl Iterator<Item = (DeviceId, LogPoint)> + '_ {
        self.0.iter().map(|(&device, &point)| (device, point))
    }

    pub(crate) fn intersect(&mut self, other: &Self) {
        self.0.retain(|device, point| {
            let Some(other) = other.point(device) else {
                return false;
            };
            if other.sequence < point.sequence {
                *point = other;
            }
            true
        });
    }

    /// Used to restore durable state or construct an authenticated snapshot cut.
    /// Duplicate device identifiers are invalid in either representation.
    pub fn from_points(points: impl IntoIterator<Item = (DeviceId, LogPoint)>) -> Option<Self> {
        let mut result = Self::default();
        for (device, point) in points {
            if result.0.insert(device, point).is_some() {
                return None;
            }
        }
        Some(result)
    }

    /// How many segments the frontier covers, over all devices.
    pub fn segments(&self) -> u64 {
        self.0
            .values()
            .fold(0, |sum, point| sum.saturating_add(point.sequence.get()))
    }

    /// The highest Lamport value in the frontier, or zero.
    pub fn lamport(&self) -> u64 {
        self.0
            .values()
            .map(|point| point.lamport.get())
            .max()
            .unwrap_or(0)
    }

    pub fn point(&self, device: &DeviceId) -> Option<LogPoint> {
        self.0.get(device).copied()
    }

    pub fn sequence(&self, device: &DeviceId) -> u64 {
        self.point(device).map_or(0, |point| point.sequence.get())
    }

    pub fn version(&self) -> VersionVector {
        VersionVector(
            self.0
                .iter()
                .map(|(id, point)| (*id, point.sequence))
                .collect(),
        )
    }

    pub fn covers(&self, other: &Self) -> bool {
        other.0.iter().all(|(id, required)| {
            self.point(id).is_some_and(|point| {
                if point.sequence == required.sequence {
                    point == *required
                } else {
                    point.sequence > required.sequence && point.lamport > required.lamport
                }
            })
        })
    }

    pub(crate) fn advance(&mut self, device: DeviceId, point: LogPoint) {
        self.0.insert(device, point);
    }
}
