//! How large segments are, to tell when a snapshot is worth its cost.

/// As long as this device hasn't seen a segment.
const TYPICAL: u64 = 512;

/// The segments that this device has read or written.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SegmentSizes {
    pub count: u64,
    pub bytes: u64,
}

impl SegmentSizes {
    pub fn add(&mut self, envelope: &[u8]) {
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(envelope.len() as u64);
    }

    /// About how many bytes that many segments have together.
    pub fn estimate(&self, segments: u64) -> u64 {
        let average = self.bytes.checked_div(self.count).unwrap_or(TYPICAL);
        segments.saturating_mul(average)
    }
}
