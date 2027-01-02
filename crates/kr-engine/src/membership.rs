use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_proto::envelope::{ProfileId, VaultFlags};
use kr_proto::layout::Route;
use kr_proto::scope::Scope;

use crate::audit::{Action, MembershipLink, PrincipalId, Role, TenantId};
use crate::diagnostics::{
    ComponentId, Context, Coordinate, Error, ErrorCode, EventFields, EventName, Step,
};
use crate::wire::MAX_DEVICES;
use crate::{DeviceId, Digest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vault {
    pub tenant_id: TenantId,
    pub vault_id: [u8; 32],
    pub flags: VaultFlags,
    pub profile: ProfileId,
}

impl Vault {
    pub fn scope(&self, epoch: NonZeroU64) -> Scope {
        Scope {
            tenant_id: self.tenant_id.0,
            vault_id: self.vault_id,
            flags: self.flags,
            profile: self.profile,
            epoch,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    pub principal: PrincipalId,
    pub role: Role,
    pub signing_public_key: Vec<u8>,
    pub kem_public_key: Vec<u8>,
    pub added_by: Option<DeviceId>,
    /// For a way to unlock the vault: where its sealed keys are stored, so that
    /// whoever removes it can delete them.
    pub unlock: Option<Route>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Reason {
    Create = 1,
    Add = 2,
    Remove = 3,
    Rotate = 4,
    RoleChange = 5,
    Recover = 6,
}

impl Reason {
    pub fn audit_action(self) -> Action {
        match self {
            Self::Create => Action::VaultCreate,
            Self::Add => Action::DeviceAdd,
            Self::Remove => Action::DeviceRevoke,
            Self::Rotate => Action::KeyRotate,
            Self::RoleChange => Action::RoleChange,
            Self::Recover => Action::RecoveryUse,
        }
    }
}

/// The last segment of a removed writer that still counts (ADR-19). `None`
/// means that nothing it wrote was applied before the removal.
pub type Cutoff = Option<(NonZeroU64, Digest)>;

/// The caller verifies the exact record, its signer and its key wraps first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub vault: Vault,
    pub epoch: NonZeroU64,
    pub signed_by: DeviceId,
    pub previous: Option<Digest>,
    pub digest: Digest,
    pub members: BTreeMap<DeviceId, Member>,
    pub policy_digest: Option<Digest>,
    pub reason: Reason,
    /// One entry for every device this record removes.
    pub cutoffs: BTreeMap<DeviceId, Cutoff>,
}

pub struct MembershipChain {
    vault: Vault,
    genesis_owner: DeviceId,
    single_writer: bool,
    latest: Option<Record>,
    devices: BTreeMap<DeviceId, DeviceHistory>,
}

/// Everything needed to judge what a device wrote, long after it left. A device
/// keeps its keys for life, and its ID is never used again.
struct DeviceHistory {
    signing_public_key: Vec<u8>,
    /// The role from each epoch on. `None` once the device was removed.
    roles: BTreeMap<NonZeroU64, Option<Role>>,
    cutoff: Cutoff,
}

pub struct StagedMembership {
    record: Record,
    key_rotated: bool,
}

pub struct MembershipCommit {
    pub link: MembershipLink,
    pub prompt_key_rotation: bool,
}

impl StagedMembership {
    pub fn record(&self) -> &Record {
        &self.record
    }
}

impl MembershipChain {
    pub fn new(vault: Vault, genesis_owner: DeviceId, single_writer: bool) -> Self {
        Self {
            vault,
            genesis_owner,
            single_writer,
            latest: None,
            devices: BTreeMap::new(),
        }
    }

    pub fn latest(&self) -> Option<&Record> {
        self.latest.as_ref()
    }

    /// The signing key of a device that could write in `epoch`.
    pub fn writer_key(&self, device: &DeviceId, epoch: NonZeroU64) -> Option<&[u8]> {
        let history = self.devices.get(device)?;
        let (_, role) = history.roles.range(..=epoch).next_back()?;
        role.filter(|role| role.can_write())
            .map(|_| history.signing_public_key.as_slice())
    }

    /// Whether a device's segment may count. The caller has checked its
    /// signature with `writer_key`. For a removed device it applies a segment
    /// only once the whole range up to the cutoff has proved itself.
    pub fn authorize(
        &self,
        device: &DeviceId,
        epoch: NonZeroU64,
        sequence: NonZeroU64,
        digest: &Digest,
    ) -> Result<(), ErrorCode> {
        self.writer_key(device, epoch)
            .ok_or(ErrorCode::AuthDenied)?;
        match self.removed(device) {
            None => Ok(()),
            Some(Some((last, expected)))
                if sequence < last || (sequence == last && *digest == expected) =>
            {
                Ok(())
            }
            Some(_) => Err(ErrorCode::AuthRevoked),
        }
    }

    /// A removed device's cutoff. `None` for a current or unknown device.
    pub fn removed(&self, device: &DeviceId) -> Option<Cutoff> {
        let history = self.devices.get(device)?;
        let (_, role) = history.roles.last_key_value()?;
        role.is_none().then_some(history.cutoff)
    }

    /// Every device that could ever write, with the cutoff of those that left.
    pub fn writers(&self) -> impl Iterator<Item = (DeviceId, Option<Cutoff>)> {
        self.devices
            .iter()
            .filter(|(_, history)| {
                let mut roles = history.roles.values().flatten();
                roles.any(|role| role.can_write())
            })
            .map(|(device, _)| (*device, self.removed(device)))
    }

    /// The caller compares the epoch keys. Recovery only wraps the existing one
    /// for a device that proved possession of fresh keys.
    pub fn stage(
        &self,
        record: Record,
        key_rotated: bool,
        context: Context,
    ) -> Result<Step<StagedMembership>, Error> {
        let context = membership_context(context, &record);
        self.validate(&record, key_rotated, context)?;
        let fields = membership_fields(&record);
        Ok(Step::new(
            StagedMembership {
                record,
                key_rotated,
            },
            context,
            EventName::MembershipStaged,
            fields,
        ))
    }

    pub fn commit(
        &mut self,
        stage: StagedMembership,
        context: Context,
    ) -> Result<Step<MembershipCommit>, Error> {
        let record = stage.record;
        let context = membership_context(context, &record);
        if record.vault != self.vault || !self.follows(&record) {
            return Err(context.error(ErrorCode::EngineStaleStage));
        }
        self.validate(&record, stage.key_rotated, context)?;
        let fields = membership_fields(&record);
        let link = MembershipLink {
            epoch: record.epoch,
            record_digest: record.digest,
        };
        let outcome = MembershipCommit {
            link,
            prompt_key_rotation: record.reason == Reason::Recover,
        };
        self.remember(&record);
        self.latest = Some(record);
        Ok(Step::new(
            outcome,
            context,
            EventName::MembershipCommitted,
            fields,
        ))
    }

    fn remember(&mut self, record: &Record) {
        for (device, member) in &record.members {
            let history = self
                .devices
                .entry(*device)
                .or_insert_with(|| DeviceHistory {
                    signing_public_key: member.signing_public_key.clone(),
                    roles: BTreeMap::new(),
                    cutoff: None,
                });
            let last = history.roles.last_key_value().map(|(_, role)| *role);
            if last != Some(Some(member.role)) {
                history.roles.insert(record.epoch, Some(member.role));
            }
        }
        for (device, cutoff) in &record.cutoffs {
            if let Some(history) = self.devices.get_mut(device) {
                history.roles.insert(record.epoch, None);
                history.cutoff = *cutoff;
            }
        }
    }

    fn follows(&self, record: &Record) -> bool {
        let previous = self.latest.as_ref();
        let epoch = previous.map_or(Some(NonZeroU64::MIN), |old| old.epoch.checked_add(1));
        epoch == Some(record.epoch) && previous.map(|old| old.digest) == record.previous
    }

    fn validate(&self, record: &Record, key_rotated: bool, context: Context) -> Result<(), Error> {
        if record.vault != self.vault || !self.follows(record) {
            return Err(context.error(ErrorCode::EngineChainConflict));
        }
        let key_sizes = match self.vault.profile {
            ProfileId::Modern1 => (32, 32),
            ProfileId::Fips1 => (65, 1249),
        };
        if record.members.len() > MAX_DEVICES
            || !record
                .members
                .values()
                .any(|member| member.role == Role::Owner)
            || record.members.values().any(|member| {
                (member.signing_public_key.len(), member.kem_public_key.len()) != key_sizes
                    || (self.vault.flags == VaultFlags::PersonalNoEscrow
                        && matches!(member.role, Role::EscrowRecovery | Role::TenantAuthority))
                    || (member.unlock.is_some() && member.role != Role::UserRecovery)
            })
        {
            return Err(context.error(ErrorCode::ProtoBody));
        }
        let owner_remains = record
            .members
            .get(&self.genesis_owner)
            .is_some_and(|member| member.role == Role::Owner);
        if self.single_writer && (record.signed_by != self.genesis_owner || !owner_remains) {
            return Err(context.error(ErrorCode::AuthDenied));
        }
        let Some(previous) = &self.latest else {
            return if record.reason == Reason::Create
                && record.signed_by == self.genesis_owner
                && owner_remains
                && record.cutoffs.is_empty()
            {
                Ok(())
            } else {
                Err(context.error(ErrorCode::AuthDenied))
            };
        };
        let signer = previous
            .members
            .get(&record.signed_by)
            .ok_or_else(|| context.error(ErrorCode::AuthDenied))?;
        if record.reason == Reason::Recover {
            return self.validate_recovery(record, previous, signer, key_rotated, context);
        }
        let authorized = match signer.role {
            Role::Owner | Role::Admin => record.reason != Reason::Create,
            Role::TenantAuthority => matches!(record.reason, Reason::Remove | Reason::Rotate),
            _ => false,
        };
        if !authorized {
            return Err(context.error(ErrorCode::AuthDenied));
        }

        let mut added = false;
        let mut removed = false;
        let mut roles_changed = false;
        for (id, old) in &previous.members {
            if let Some(new) = record.members.get(id) {
                if old.principal != new.principal
                    || old.signing_public_key != new.signing_public_key
                    || old.kem_public_key != new.kem_public_key
                    || old.added_by != new.added_by
                    || old.unlock != new.unlock
                {
                    return Err(context.error(ErrorCode::ProtoBody));
                }
                if old.role != new.role {
                    roles_changed = true;
                    // Its log would go on under an older epoch. Only a removal
                    // says where a log ends (ADR-19).
                    if old.role.can_write() && !new.role.can_write() {
                        return Err(context.error(ErrorCode::ProtoBody));
                    }
                    if signer.role != Role::Owner && (privileged(old.role) || privileged(new.role))
                    {
                        return Err(context.error(ErrorCode::AuthDenied));
                    }
                }
            } else {
                removed = true;
                if !may_remove(signer.role, old.role) {
                    return Err(context.error(ErrorCode::AuthDenied));
                }
            }
        }
        for (id, new) in &record.members {
            if !previous.members.contains_key(id) {
                added = true;
                if self.devices.contains_key(id)
                    || new.added_by != Some(record.signed_by)
                    || (signer.role != Role::Owner && privileged(new.role))
                {
                    return Err(context.error(ErrorCode::AuthDenied));
                }
            }
        }
        let consistent = match record.reason {
            Reason::Create | Reason::Recover => false,
            Reason::Add => added && !removed && !roles_changed,
            Reason::Remove => removed && !added && !roles_changed && key_rotated,
            Reason::Rotate => !added && !removed && !roles_changed && key_rotated,
            Reason::RoleChange => roles_changed && !added && !removed,
        };
        let cutoffs_match = previous
            .members
            .keys()
            .filter(|device| !record.members.contains_key(*device))
            .eq(record.cutoffs.keys());
        if !consistent || !cutoffs_match || record.policy_digest != previous.policy_digest {
            return Err(context.error(ErrorCode::ProtoBody));
        }
        Ok(())
    }

    fn validate_recovery(
        &self,
        record: &Record,
        previous: &Record,
        signer: &Member,
        key_rotated: bool,
        context: Context,
    ) -> Result<(), Error> {
        let denied = || context.error(ErrorCode::AuthDenied);
        if signer.role != Role::UserRecovery
            || key_rotated
            || record.policy_digest != previous.policy_digest
            || record.members.len() != previous.members.len() + 1
            || !record.cutoffs.is_empty()
        {
            return Err(denied());
        }
        if !previous
            .members
            .iter()
            .all(|(device, member)| record.members.get(device) == Some(member))
        {
            return Err(denied());
        }
        let (device, owner) = record
            .members
            .iter()
            .find(|(device, _)| !previous.members.contains_key(*device))
            .ok_or_else(denied)?;
        if self.devices.contains_key(device)
            || owner.role != Role::Owner
            || owner.principal != signer.principal
            || owner.added_by != Some(record.signed_by)
            || previous.members.values().any(|member| {
                member.signing_public_key == owner.signing_public_key
                    || member.kem_public_key == owner.kem_public_key
            })
        {
            return Err(denied());
        }
        Ok(())
    }
}

/// Whether this role may remove a member of the given role.
pub fn may_remove(signer: Role, member: Role) -> bool {
    match signer {
        Role::Owner | Role::TenantAuthority => true,
        Role::Admin => !privileged(member),
        _ => false,
    }
}

fn privileged(role: Role) -> bool {
    matches!(
        role,
        Role::Owner
            | Role::Admin
            | Role::UserRecovery
            | Role::EscrowRecovery
            | Role::TenantAuthority
    )
}

fn membership_context(context: Context, record: &Record) -> Context {
    context
        .in_component(ComponentId::Engine)
        .at(Coordinate::Epoch(record.epoch))
}

fn membership_fields(record: &Record) -> EventFields {
    EventFields {
        count: Some(record.members.len() as u64),
        digest: Some(record.digest),
        ..EventFields::default()
    }
}
