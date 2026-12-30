use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_engine::audit::{PrincipalId, Role, TenantId};
use kr_engine::frontier::{Frontier, LogPoint, VersionVector};
use kr_engine::membership::{Member, MembershipChain, Reason, Record, Vault};
use kr_engine::{DeviceId, Digest};
use kr_proto::diagnostics::{Component, ComponentId, Context, ErrorCode, TraceContext};
use kr_proto::envelope::{ProfileId, VaultFlags};

pub const VAULT: Vault = Vault {
    tenant_id: TenantId([0x33; 32]),
    vault_id: [0x44; 32],
    flags: VaultFlags::PersonalNoEscrow,
    profile: ProfileId::Fips1,
};
pub const OWNER: u8 = 1;

pub fn context() -> Context {
    Context::new(
        TraceContext::UNAVAILABLE,
        Component::s1(ComponentId::Engine),
    )
}

pub fn number(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

pub fn device(name: u8) -> DeviceId {
    [name; 32]
}

pub fn point(sequence: u64, digest: u8, lamport: u64) -> LogPoint {
    LogPoint {
        sequence: number(sequence),
        digest: [digest; 32],
        lamport: number(lamport),
    }
}

pub fn frontier<const N: usize>(points: [(u8, LogPoint); N]) -> Frontier {
    let points = points.map(|(name, point)| (device(name), point));
    Frontier::from_points(points).unwrap()
}

pub fn versions<const N: usize>(entries: [(u8, u64); N]) -> VersionVector {
    let mut versions = VersionVector::default();
    for (name, sequence) in entries {
        versions.set_max(device(name), number(sequence));
    }
    versions
}

pub fn member(name: u8, role: Role, added_by: Option<u8>) -> Member {
    Member {
        principal: PrincipalId([0x77; 32]),
        role,
        signing_public_key: vec![name; 65],
        kem_public_key: vec![name; 1249],
        added_by: added_by.map(device),
        unlock: (role == Role::UserRecovery).then_some([name; 16]),
    }
}

/// A vault as everybody sees it, and the ways to change it.
pub struct Members {
    pub chain: MembershipChain,
}

impl Members {
    pub fn new() -> Self {
        let mut chain = MembershipChain::new(VAULT, device(OWNER), false);
        let record = Record {
            vault: VAULT,
            epoch: NonZeroU64::MIN,
            signed_by: device(OWNER),
            previous: None,
            digest: [1; 32],
            members: BTreeMap::from([(device(OWNER), member(OWNER, Role::Owner, None))]),
            policy_digest: None,
            reason: Reason::Create,
            cutoffs: BTreeMap::new(),
        };
        let stage = chain.stage(record, false, context()).unwrap();
        chain.commit(stage.value, context()).unwrap();
        Self { chain }
    }

    /// The next record, before anything is changed in it.
    pub fn next(&self, signed_by: u8, reason: Reason) -> Record {
        let latest = self.chain.latest().unwrap();
        let epoch = latest.epoch.checked_add(1).unwrap();
        let mut digest: Digest = [0; 32];
        digest[24..].copy_from_slice(&epoch.get().to_be_bytes());
        Record {
            epoch,
            signed_by: device(signed_by),
            previous: Some(latest.digest),
            digest,
            reason,
            cutoffs: BTreeMap::new(),
            ..latest.clone()
        }
    }

    pub fn judge(&self, record: Record, rotated: bool) -> Result<(), ErrorCode> {
        let stage = self.chain.stage(record, rotated, context());
        stage.map(|_| ()).map_err(|error| error.code)
    }

    pub fn accept(&mut self, record: Record, rotated: bool) {
        let stage = self.chain.stage(record, rotated, context()).unwrap();
        self.chain.commit(stage.value, context()).unwrap();
    }

    pub fn adding(&self, signed_by: u8, new: u8, role: Role) -> Record {
        let mut record = self.next(signed_by, Reason::Add);
        let new_member = member(new, role, Some(signed_by));
        record.members.insert(device(new), new_member);
        record
    }

    pub fn add(&mut self, new: u8, role: Role) {
        self.accept(self.adding(OWNER, new, role), false);
    }

    pub fn removing(&self, signed_by: u8, old: u8, last: Option<LogPoint>) -> Record {
        let mut record = self.next(signed_by, Reason::Remove);
        record.members.remove(&device(old));
        let last = last.map(|point| (point.sequence, point.digest));
        record.cutoffs.insert(device(old), last);
        record
    }

    pub fn remove(&mut self, old: u8, last: Option<LogPoint>) {
        self.accept(self.removing(OWNER, old, last), true);
    }
}
