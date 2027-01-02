//! Changes to who belongs to a vault. Each one seals a new epoch.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::epoch::{self, Epoch};
use kr_crypto::names::Names;
use kr_crypto::object::SealedObject;
use kr_crypto::profile::{MemberKeys, Profile};
use kr_crypto::secret::{Secret, SecretBytes};
use kr_engine::DeviceId;
use kr_engine::audit::{PrincipalId, Role};
use kr_engine::frontier::Frontier;
use kr_engine::membership::{Member, Reason, Record, Vault};
use kr_engine::wire::membership::{self, MembershipRecord};
use kr_proto::diagnostics::{Context, Entropy, Error, ErrorCode};
use kr_proto::layout::Route;

use crate::trace::Trace;
use crate::vault::{Identity, Locator, OpenedEpoch, VAULT_WIDE, VaultState};

/// Someone who is about to join, with the public halves of their keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub device: DeviceId,
    pub principal: PrincipalId,
    pub signing_public_key: Vec<u8>,
    pub kem_public_key: Vec<u8>,
}

impl Candidate {
    pub fn of<P: MemberKeys>(profile: &P, identity: &Identity<P>, principal: PrincipalId) -> Self {
        Self {
            device: identity.device,
            principal,
            signing_public_key: profile.signing_public_key(&identity.signing),
            kem_public_key: profile.kem_public_key(&identity.kem),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    AddDevice(Candidate, Role),
    /// A way to unlock, and where its sealed keys are stored.
    AddUnlock(Candidate, Route),
    /// Locks a device or a way to unlock out of everything written from now on.
    Remove(DeviceId),
    /// Replaces the vault's key, for example because it may have leaked.
    Rotate,
    /// Whoever writes can't lose that right. It has to be removed instead, so that
    /// its log ends where everyone can see it.
    SetRole(DeviceId, Role),
    /// A way to unlock lets in a device of the same principal.
    Recover(Candidate),
}

impl Change {
    fn reason(&self) -> Reason {
        match self {
            Self::AddDevice(..) | Self::AddUnlock(..) => Reason::Add,
            Self::Remove(_) => Reason::Remove,
            Self::Rotate => Reason::Rotate,
            Self::SetRole(..) => Reason::RoleChange,
            Self::Recover(_) => Reason::Recover,
        }
    }

    /// Whoever leaves knows the old key, and so may whoever caused a rotation.
    pub(crate) fn replaces_key(&self) -> bool {
        matches!(self, Self::Remove(_) | Self::Rotate)
    }
}

/// Starts a vault that this member owns. The first epoch counts already, and
/// the envelope still has to be stored.
pub(crate) fn create<P: MemberKeys>(
    profile: P,
    identity: Identity<P>,
    vault: Vault,
    principal: PrincipalId,
    entropy: &mut dyn Entropy,
    trace: &mut Trace,
) -> Result<(VaultState<P>, SealedObject), Error> {
    let context = trace.context;
    let routing_key = Secret::random(entropy, context)?;
    let key = Secret::random(entropy, context)?;
    let owner = Candidate::of(&profile, &identity, principal);
    let names = Names::new(&profile, &routing_key);
    let locator = Locator {
        vault,
        tenant_route: names.tenant(vault.flags, &vault.tenant_id.0),
        vault_route: names.vault(&vault.vault_id),
    };
    let device = identity.device;
    let mut state = VaultState::new(profile, identity, locator, device, routing_key.clone());
    let mut content = MembershipRecord {
        record: Record {
            vault,
            epoch: NonZeroU64::MIN,
            signed_by: device,
            previous: None,
            digest: [0; 32],
            members: BTreeMap::from([(device, member(&owner, Role::Owner, None, None))]),
            policy_digest: None,
            reason: Reason::Create,
            cutoffs: BTreeMap::new(),
        },
        routing_key,
        previous_epoch_key: None,
    };
    let sealed = seal(&state, &content, &key, context)?;
    content.record.digest = sealed.digest;
    let routes = BTreeSet::from([state.names().device(&device)]);
    let epoch = OpenedEpoch {
        content,
        key,
        routes,
    };
    let _ = state.admit(epoch, trace)?;
    Ok((state, sealed))
}

impl<P: Profile> VaultState<P> {
    /// Seals the next epoch. It counts once it is stored and accepted, and a
    /// change that the members wouldn't accept fails here. `applied` decides how
    /// much of a removed device's log still counts.
    pub fn propose(
        &self,
        change: &Change,
        applied: &Frontier,
        entropy: &mut dyn Entropy,
        context: Context,
    ) -> Result<SealedObject, Error> {
        let latest = self.record(context)?;
        let current = self
            .epoch_key()
            .ok_or_else(|| context.error(ErrorCode::EngineChainGap))?;
        let key = if change.replaces_key() {
            Secret::random(entropy, context)?
        } else {
            current.clone()
        };
        let mut record = Record {
            epoch: self
                .next_epoch()
                .ok_or_else(|| context.error(ErrorCode::EngineChainConflict))?,
            signed_by: self.identity.device,
            previous: Some(latest.digest),
            reason: change.reason(),
            cutoffs: BTreeMap::new(),
            ..latest.clone()
        };
        let me = Some(self.identity.device);
        match change {
            Change::AddDevice(new, role) => {
                record
                    .members
                    .insert(new.device, member(new, *role, me, None));
            }
            Change::AddUnlock(new, route) => {
                let member = member(new, Role::UserRecovery, me, Some(*route));
                record.members.insert(new.device, member);
            }
            Change::Recover(new) => {
                let member = member(new, Role::Owner, me, None);
                record.members.insert(new.device, member);
            }
            Change::Remove(device) => {
                record.members.remove(device);
                let last = applied
                    .point(device)
                    .map(|point| (point.sequence, point.digest));
                record.cutoffs.insert(*device, last);
            }
            Change::SetRole(device, role) => {
                if let Some(member) = record.members.get_mut(device) {
                    member.role = *role;
                }
            }
            Change::Rotate => (),
        }
        let content = MembershipRecord {
            record,
            routing_key: self.routing_key.clone(),
            previous_epoch_key: Some(current.clone()),
        };
        let sealed = seal(self, &content, &key, context)?;
        let record = Record {
            digest: sealed.digest,
            ..content.record
        };
        self.chain
            .stage(record, !key.same_as(current), context)
            .map(|_| sealed)
    }
}

fn member(
    new: &Candidate,
    role: Role,
    added_by: Option<DeviceId>,
    unlock: Option<Route>,
) -> Member {
    Member {
        principal: new.principal,
        role,
        signing_public_key: new.signing_public_key.clone(),
        kem_public_key: new.kem_public_key.clone(),
        added_by,
        unlock,
    }
}

fn seal<P: Profile>(
    state: &VaultState<P>,
    content: &MembershipRecord,
    key: &Secret,
    context: Context,
) -> Result<SealedObject, Error> {
    let record = &content.record;
    let path = state.locator.keys().membership(record.epoch);
    let names = state.names();
    let profile = &state.profile;
    let vault_key = profile.collection_key(key, &record.vault.vault_id, &VAULT_WIDE, context)?;
    // It holds keys.
    let encoded = SecretBytes::new(membership::encode(content));
    epoch::seal(
        profile,
        &state.object(record.epoch, &path),
        &Epoch {
            key,
            vault_key: &vault_key,
            members: record
                .members
                .iter()
                .map(|(device, member)| (names.device(device), member.kem_public_key.as_slice()))
                .collect(),
            record: encoded.expose(),
        },
        &state.identity.signing,
        context,
    )
}
