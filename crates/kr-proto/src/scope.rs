//! The vault and epoch that an object belongs to. Its envelope binds the scope,
//! and every record repeats it.

use std::num::NonZeroU64;

use crate::diagnostics::ErrorCode;
use crate::envelope::{ProfileId, VaultFlags};
use crate::wire::{Fields, Writer, once, required};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: [u8; 32],
    pub vault_id: [u8; 32],
    pub flags: VaultFlags,
    pub profile: ProfileId,
    pub epoch: NonZeroU64,
}

impl Scope {
    pub fn write(&self, field: u32, record: &mut Writer) {
        record.message(field, |scope| {
            scope.present(1, &self.tenant_id);
            scope.present(2, &self.vault_id);
            scope.uint(3, self.flags as u64);
            scope.uint(4, self.epoch.get());
            scope.uint(5, self.profile as u64);
        });
    }

    /// The fixed-size form that signatures and associated data bind.
    pub fn bind(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.tenant_id);
        bytes.extend_from_slice(&self.vault_id);
        bytes.push(self.flags as u8);
        bytes.extend_from_slice(&self.epoch.get().to_be_bytes());
    }

    pub fn read(message: &[u8]) -> Result<Self, ErrorCode> {
        let (mut tenant, mut vault, mut flags) = (None, None, None);
        let (mut epoch, mut profile) = (None, None);
        for field in Fields::new(message) {
            let field = field?;
            match field.number {
                1 => once(&mut tenant, field.array()?)?,
                2 => once(&mut vault, field.array()?)?,
                3 => once(&mut flags, field.uint()?)?,
                4 => once(&mut epoch, field.uint()?)?,
                5 => once(&mut profile, field.uint()?)?,
                _ => (),
            }
        }
        let small = |value: Option<u64>| {
            u8::try_from(required(value)?).map_err(|_| ErrorCode::ProtoUnsupported)
        };
        Ok(Self {
            tenant_id: required(tenant)?,
            vault_id: required(vault)?,
            flags: VaultFlags::from_wire(small(flags)?)?,
            profile: ProfileId::from_wire(small(profile)?)?,
            epoch: required(epoch.and_then(NonZeroU64::new))?,
        })
    }
}

/// Reads a record's scope and checks it against the one its envelope proved.
pub fn expect(message: &[u8], expected: &Scope) -> Result<(), ErrorCode> {
    if Scope::read(message)? == *expected {
        Ok(())
    } else {
        Err(ErrorCode::ProtoScope)
    }
}
