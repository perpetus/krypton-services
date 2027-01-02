//! `spec/wire/membership.proto`

use std::collections::BTreeMap;

use kr_crypto::secret::Secret;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::scope::{self, Scope};
use kr_proto::wire::{Fields, Writer, once, required};
use kr_proto::{DeviceId, Digest};

use super::{MAX_DEVICES, positive};
use crate::audit::{PrincipalId, Role, TenantId};
use crate::membership::{Cutoff, Member, Reason, Record, Vault};

const MAX_PUBLIC_KEY: usize = 1249;
/// What a member, a cutoff and all the rest take at most.
const MEMBER_SIZE: usize = 2 * MAX_PUBLIC_KEY + 160;
const CUTOFF_SIZE: usize = 96;
const REST_SIZE: usize = 512;

/// A membership record with the keys that its members get from it.
#[derive(Clone)]
pub struct MembershipRecord {
    pub record: Record,
    /// Derives the names of the vault's objects. It is the same in every epoch.
    pub routing_key: Secret,
    /// Opens the epoch before this one, and through it all of history.
    pub previous_epoch_key: Option<Secret>,
}

pub fn encode(content: &MembershipRecord) -> Vec<u8> {
    let record = &content.record;
    // Growing would leave copies of the keys behind.
    let size = record.members.len() * MEMBER_SIZE + record.cutoffs.len() * CUTOFF_SIZE + REST_SIZE;
    let mut message = Writer::with_capacity(size);
    record.vault.scope(record.epoch).write(1, &mut message);
    message.present(2, &record.signed_by);
    if let Some(previous) = &record.previous {
        message.present(3, previous);
    }
    for (device, member) in &record.members {
        message.message(4, |entry| write_member(device, member, entry));
    }
    if let Some(policy) = &record.policy_digest {
        message.present(5, policy);
    }
    message.uint(7, record.reason as u64);
    if let Some(key) = &content.previous_epoch_key {
        message.present(8, key.expose());
    }
    message.present(9, content.routing_key.expose());
    for (device, cutoff) in &record.cutoffs {
        message.message(10, |entry| {
            entry.present(1, device);
            if let Some((sequence, digest)) = cutoff {
                entry.uint(2, sequence.get());
                entry.present(3, digest);
            }
        });
    }
    message.finish()
}

/// `digest` is of the exact envelope that held this record.
pub fn decode(
    message: &[u8],
    expected: &Scope,
    digest: Digest,
) -> Result<MembershipRecord, ErrorCode> {
    let (mut scope, mut signed_by, mut previous) = (None, None, None);
    let (mut policy_digest, mut reason) = (None, None);
    let (mut previous_epoch_key, mut routing_key) = (None, None);
    let mut members = BTreeMap::new();
    let mut cutoffs = BTreeMap::new();
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut scope, scope::expect(field.bytes()?, expected)?)?,
            2 => once(&mut signed_by, field.array()?)?,
            3 => once(&mut previous, field.array()?)?,
            4 => insert(&mut members, read_member(field.bytes()?)?)?,
            5 => once(&mut policy_digest, field.array()?)?,
            7 => once(&mut reason, read_reason(field.uint()?)?)?,
            8 => once(&mut previous_epoch_key, Secret::from_bytes(field.array()?))?,
            9 => once(&mut routing_key, Secret::from_bytes(field.array()?))?,
            10 => insert(&mut cutoffs, read_cutoff(field.bytes()?)?)?,
            _ => (),
        }
    }
    required(scope)?;
    let first = expected.epoch.get() == 1;
    if first != previous.is_none() || first != previous_epoch_key.is_none() {
        return Err(ErrorCode::ProtoBody);
    }
    Ok(MembershipRecord {
        record: Record {
            vault: Vault {
                tenant_id: TenantId(expected.tenant_id),
                vault_id: expected.vault_id,
                flags: expected.flags,
                profile: expected.profile,
            },
            epoch: expected.epoch,
            signed_by: required(signed_by)?,
            previous,
            digest,
            members,
            policy_digest,
            reason: required(reason)?,
            cutoffs,
        },
        routing_key: required(routing_key)?,
        previous_epoch_key,
    })
}

fn insert<V>(
    map: &mut BTreeMap<DeviceId, V>,
    (device, value): (DeviceId, V),
) -> Result<(), ErrorCode> {
    if map.len() == MAX_DEVICES || map.insert(device, value).is_some() {
        return Err(ErrorCode::ProtoBody);
    }
    Ok(())
}

fn write_member(device: &DeviceId, member: &Member, entry: &mut Writer) {
    entry.present(1, device);
    entry.present(2, &member.principal.0);
    entry.uint(3, member.role as u64);
    entry.present(4, &member.signing_public_key);
    entry.present(5, &member.kem_public_key);
    if let Some(added_by) = &member.added_by {
        entry.present(6, added_by);
    }
    if let Some(unlock) = &member.unlock {
        entry.present(7, unlock);
    }
}

fn read_member(message: &[u8]) -> Result<(DeviceId, Member), ErrorCode> {
    let (mut device, mut principal, mut role) = (None, None, None);
    let (mut signing, mut kem, mut added_by, mut unlock) = (None, None, None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut device, field.array()?)?,
            2 => once(&mut principal, PrincipalId(field.array()?))?,
            3 => once(&mut role, Role::from_wire(field.uint()?)?)?,
            4 => once(&mut signing, field.bytes()?)?,
            5 => once(&mut kem, field.bytes()?)?,
            6 => once(&mut added_by, field.array()?)?,
            7 => once(&mut unlock, field.array()?)?,
            _ => (),
        }
    }
    let key = |value: Option<&[u8]>| {
        value
            .filter(|key| key.len() <= MAX_PUBLIC_KEY)
            .map(<[u8]>::to_vec)
            .ok_or(ErrorCode::ProtoBody)
    };
    Ok((
        required(device)?,
        Member {
            principal: required(principal)?,
            role: required(role)?,
            signing_public_key: key(signing)?,
            kem_public_key: key(kem)?,
            added_by,
            unlock,
        },
    ))
}

fn read_reason(value: u64) -> Result<Reason, ErrorCode> {
    Ok(match value {
        1 => Reason::Create,
        2 => Reason::Add,
        3 => Reason::Remove,
        4 => Reason::Rotate,
        5 => Reason::RoleChange,
        6 => Reason::Recover,
        _ => return Err(ErrorCode::ProtoUnsupported),
    })
}

fn read_cutoff(message: &[u8]) -> Result<(DeviceId, Cutoff), ErrorCode> {
    let (mut device, mut sequence, mut digest) = (None, None, None);
    for field in Fields::new(message) {
        let field = field?;
        match field.number {
            1 => once(&mut device, field.array()?)?,
            2 => once(&mut sequence, positive(field.uint()?)?)?,
            3 => once(&mut digest, field.array()?)?,
            _ => (),
        }
    }
    let cutoff = match (sequence, digest) {
        (None, None) => None,
        (Some(sequence), Some(digest)) => Some((sequence, digest)),
        _ => return Err(ErrorCode::ProtoBody),
    };
    Ok((required(device)?, cutoff))
}
