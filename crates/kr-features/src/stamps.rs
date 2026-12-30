//! Stamps inside a collection's state. Device IDs are long and repeat, so each
//! is written once and stamps refer to it by number.

use std::collections::BTreeMap;

use kr_engine::{DeviceId, OpId, Stamp};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Field, Fields, Writer, once, push, required};

const AUTHORS: u32 = 1;
const MAX_AUTHORS: usize = 65_536;

pub struct AuthorNumbers(BTreeMap<DeviceId, u64>);

impl AuthorNumbers {
    /// Writes the authors of all `stamps` and numbers them.
    pub fn write(stamps: impl Iterator<Item = Stamp>, state: &mut Writer) -> Self {
        let mut authors: BTreeMap<DeviceId, u64> =
            stamps.map(|stamp| (stamp.op.device, 0)).collect();
        for (number, (device, slot)) in authors.iter_mut().enumerate() {
            *slot = number as u64;
            state.present(AUTHORS, device);
        }
        Self(authors)
    }

    /// Uses the four fields from `first` on.
    pub fn write_stamp(&self, first: u32, stamp: &Stamp, message: &mut Writer) {
        message.uint(first, stamp.lamport.get());
        message.uint(
            first + 1,
            self.0.get(&stamp.op.device).copied().unwrap_or(0),
        );
        message.uint(first + 2, stamp.op.sequence.get());
        message.uint(first + 3, u64::from(stamp.op.index));
    }
}

pub struct Authors(Vec<DeviceId>);

impl Authors {
    pub fn read(state: &[u8]) -> Result<Self, ErrorCode> {
        let mut authors = Vec::new();
        for field in Fields::new(state) {
            let field = field?;
            if field.number == AUTHORS {
                push(&mut authors, field.array()?, MAX_AUTHORS)?;
            }
        }
        Ok(Self(authors))
    }
}

/// Collects the four fields of a stamp.
#[derive(Default)]
pub struct StampReader([Option<u64>; 4]);

impl StampReader {
    pub fn read(&mut self, part: usize, field: Field<'_>) -> Result<(), ErrorCode> {
        let slot = self.0.get_mut(part).ok_or(ErrorCode::ProtoBody)?;
        once(slot, field.uint()?)
    }

    pub fn finish(self, authors: &Authors) -> Result<Stamp, ErrorCode> {
        let [lamport, author, sequence, index] = self.0;
        let device = usize::try_from(author.unwrap_or(0))
            .ok()
            .and_then(|number| authors.0.get(number));
        Ok(Stamp {
            lamport: required(lamport.and_then(std::num::NonZeroU64::new))?,
            op: OpId {
                device: *required(device)?,
                sequence: required(sequence.and_then(std::num::NonZeroU64::new))?,
                index: u32::try_from(index.unwrap_or(0)).map_err(|_| ErrorCode::ProtoBody)?,
            },
        })
    }
}
