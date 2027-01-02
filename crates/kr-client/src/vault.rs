//! The vault as one member knows it: who belongs to it, and the keys of every
//! epoch.
//!
//! The data exists once. Each epoch's key is wrapped for every member, and each
//! epoch holds the key of the one before, so any member's private key opens all
//! of it.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::epoch::SealedEpoch;
use kr_crypto::names::Names;
use kr_crypto::object::{self, SealedObject};
use kr_crypto::profile::{MemberKeys, Profile};
use kr_crypto::secret::Secret;
use kr_engine::audit::Role;
use kr_engine::membership::{MembershipChain, Reason, Record, Vault, may_remove};
use kr_engine::wire::membership::{self, MembershipRecord};
use kr_engine::{CollectionId, DeviceId, Digest};
use kr_proto::diagnostics::{Context, Entropy, Error, ErrorCode};
use kr_proto::envelope::{Envelope, ObjectContext, ObjectKind, VerifiedEnvelope};
use kr_proto::layout::{ObjectKey, Route, VaultKeys};
use kr_proto::scope::Scope;

use crate::trace::Trace;

/// The key for objects that belong to no collection.
pub(crate) const VAULT_WIDE: CollectionId = [0; 16];

/// Where a vault is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Locator {
    pub vault: Vault,
    pub tenant_route: Route,
    pub vault_route: Route,
}

impl Locator {
    pub fn keys(&self) -> VaultKeys {
        VaultKeys::new(self.tenant_route, self.vault_route)
    }
}

/// An epoch that a trusted source named: this device's own journal, the device
/// that let this one in, or the object that the user's secret opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub epoch: NonZeroU64,
    pub digest: Digest,
}

/// The sealed epochs, by number.
pub type Epochs = BTreeMap<NonZeroU64, Vec<u8>>;

/// The keys that one member acts with.
pub struct Identity<P: Profile> {
    pub device: DeviceId,
    pub signing: P::SigningKey,
    pub kem: P::KemKey,
}

impl<P: MemberKeys> Identity<P> {
    /// For a new member. A device keeps its identity outside the journal, where
    /// the system protects it, and never uses it again after leaving a vault.
    pub fn generate(
        profile: &P,
        entropy: &mut dyn Entropy,
        context: Context,
    ) -> Result<Self, Error> {
        Ok(Self {
            device: *Secret::random(entropy, context)?.expose(),
            signing: profile.generate_signing_key(context)?,
            kem: profile.generate_kem_key(context)?,
        })
    }
}

pub(crate) struct VaultState<P: Profile> {
    pub profile: P,
    pub identity: Identity<P>,
    pub locator: Locator,
    pub chain: MembershipChain,
    epoch_keys: BTreeMap<NonZeroU64, Secret>,
    pub routing_key: Secret,
}

/// An epoch whose bytes are proved and whose record is read, but not yet judged.
pub(crate) struct OpenedEpoch {
    pub content: MembershipRecord,
    pub key: Secret,
    /// Who the epoch key was wrapped for.
    pub routes: BTreeSet<Route>,
}

impl<P: Profile> VaultState<P> {
    /// Reads the history up to `anchor`, then every later epoch in `epochs`.
    pub fn open(
        profile: P,
        identity: Identity<P>,
        locator: Locator,
        anchor: &Anchor,
        epochs: &Epochs,
        trace: &mut Trace,
    ) -> Result<Self, Error> {
        let history = history(&profile, &identity, &locator, anchor, epochs, trace)?;
        let genesis = history
            .last()
            .map(|epoch| &epoch.content)
            .ok_or_else(|| trace.error(ErrorCode::EngineChainGap))?;
        let owner = genesis.record.signed_by;
        let routing_key = genesis.routing_key.clone();
        let mut state = Self::new(profile, identity, locator, owner, routing_key);
        state.check_names(trace.context)?;
        for epoch in history.into_iter().rev() {
            let record = &epoch.content.record;
            // The first epoch is signed by the owner that it names itself.
            let signer = state
                .chain
                .latest()
                .unwrap_or(record)
                .members
                .get(&record.signed_by)
                .ok_or_else(|| trace.error(ErrorCode::AuthDenied))?;
            let path = locator.keys().membership(record.epoch);
            let context = state.object(record.epoch, &path);
            let bytes = epochs.get(&record.epoch).map_or(&[][..], Vec::as_slice);
            object::verify(
                &state.profile,
                &context,
                &signer.signing_public_key,
                bytes,
                trace.context,
            )?;
            let _ = state.admit(epoch, trace)?;
        }
        while let Some(bytes) = state.next_epoch().and_then(|next| epochs.get(&next)) {
            let _ = state.accept(bytes, trace)?;
        }
        Ok(state)
    }

    pub fn new(
        profile: P,
        identity: Identity<P>,
        locator: Locator,
        genesis_owner: DeviceId,
        routing_key: Secret,
    ) -> Self {
        Self {
            profile,
            identity,
            locator,
            chain: MembershipChain::new(locator.vault, genesis_owner, false),
            epoch_keys: BTreeMap::new(),
            routing_key,
        }
    }

    /// Judges the epoch after the latest one. `AuthRevoked` means that it leaves
    /// this member out.
    pub fn accept(
        &mut self,
        envelope: &[u8],
        trace: &mut Trace,
    ) -> Result<Option<DeviceId>, Error> {
        let profile = &self.profile;
        let next = self
            .next_epoch()
            .ok_or_else(|| trace.error(ErrorCode::EngineChainGap))?;
        let path = self.locator.keys().membership(next);
        let context = self.object(next, &path);
        let inspected = Envelope::inspect(envelope, trace.context).map_err(|error| {
            if error.code == ErrorCode::ProtoUnsupported {
                error
            } else {
                trace.error(ErrorCode::ProtoBadSignature)
            }
        })?;
        let previous = self.record(trace.context)?;
        let (signer, role, verified) = previous
            .members
            .iter()
            .filter(|(_, member)| may_change_members(member.role))
            .find_map(|(device, member)| {
                let key = &member.signing_public_key;
                let verified =
                    object::verify_inspected(profile, &context, key, &inspected, trace.context);
                Some((*device, member.role, verified.ok()?))
            })
            .ok_or_else(|| trace.error(ErrorCode::ProtoBadSignature))?;
        let sealed = SealedEpoch::new(profile, context.scope, verified, trace.context)?;
        let names = self.names();
        let route = names.device(&self.identity.device);
        let routes: BTreeSet<_> = sealed.routes().collect();
        if !routes.contains(&route) {
            let mut remains_owner = false;
            let mut retained = 0;
            for (device, member) in &previous.members {
                if routes.contains(&names.device(device)) {
                    retained += 1;
                    remains_owner |= member.role == Role::Owner;
                } else if !may_remove(role, member.role) {
                    return Err(trace.error(ErrorCode::AuthDenied));
                }
            }
            if !remains_owner || retained != routes.len() {
                return Err(trace.error(ErrorCode::AuthDenied));
            }
            return Err(trace.error(ErrorCode::AuthRevoked));
        }
        let key = sealed
            .epoch_key(profile, &self.identity.kem, Some(route))
            .ok_or_else(|| trace.error(ErrorCode::ProtoAuthentication))?;
        let digest = profile.digest(envelope);
        let epoch = open_epoch(profile, &context, &sealed, key, digest, trace.context)?;
        if epoch.content.record.signed_by != signer {
            return Err(trace.error(ErrorCode::AuthDenied));
        }
        self.admit(epoch, trace)
    }

    pub fn anchor(&self) -> Option<Anchor> {
        self.chain.latest().map(|record| Anchor {
            epoch: record.epoch,
            digest: record.digest,
        })
    }

    pub fn record(&self, context: Context) -> Result<&Record, Error> {
        self.chain
            .latest()
            .ok_or_else(|| context.error(ErrorCode::EngineChainGap))
    }

    pub fn epoch(&self) -> Option<NonZeroU64> {
        self.chain.latest().map(|record| record.epoch)
    }

    pub fn next_epoch(&self) -> Option<NonZeroU64> {
        match self.epoch() {
            None => Some(NonZeroU64::MIN),
            Some(epoch) => epoch.checked_add(1),
        }
    }

    pub fn epoch_key(&self) -> Option<&Secret> {
        self.epoch_keys.get(&self.epoch()?)
    }

    pub fn names(&self) -> Names<'_, P> {
        Names::new(&self.profile, &self.routing_key)
    }

    /// Whether an object needs an epoch that this device doesn't have yet. Only
    /// a hint, because nothing about the object is verified.
    pub fn is_behind(&self, envelope: &[u8], context: Context) -> bool {
        Envelope::inspect(envelope, context)
            .is_ok_and(|envelope| Some(envelope.header().epoch()) > self.epoch())
    }

    /// Seals a record of this device under the latest epoch.
    pub fn seal(
        &self,
        (key, collection): (&ObjectKey, &CollectionId),
        record: &[u8],
        context: Context,
    ) -> Result<SealedObject, Error> {
        let epoch = self.record(context)?.epoch;
        object::seal(
            &self.profile,
            &self.object(epoch, key),
            &self.collection_key(epoch, collection, context)?,
            &self.identity.signing,
            record,
            context,
        )
    }

    /// Opens a log object that `author` signed in the epoch it states.
    pub fn open_signed(
        &self,
        author: &DeviceId,
        key: &ObjectKey,
        envelope: &[u8],
        context: Context,
    ) -> Result<(Scope, Vec<u8>), Error> {
        let epoch = Envelope::inspect(envelope, context)?.header().epoch();
        let signer = self
            .chain
            .writer_key(author, epoch)
            .ok_or_else(|| context.error(ErrorCode::AuthDenied))?;
        let object = self.object(epoch, key);
        let verified = object::verify(&self.profile, &object, signer, envelope, context)?;
        self.open_verified(&object, &VAULT_WIDE, &verified, context)
    }

    /// Opens a collection's object by the digest that a verified record states.
    pub fn open_pinned(
        &self,
        (key, collection): (&ObjectKey, &CollectionId),
        digest: &Digest,
        envelope: &[u8],
        context: Context,
    ) -> Result<(Scope, Vec<u8>), Error> {
        let epoch = Envelope::inspect(envelope, context)?.header().epoch();
        let object = self.object(epoch, key);
        let verified = object::pinned(&self.profile, &object, digest, envelope, context)?;
        self.open_verified(&object, collection, &verified, context)
    }

    fn open_verified(
        &self,
        object: &ObjectContext<'_>,
        collection: &CollectionId,
        verified: &VerifiedEnvelope<'_>,
        context: Context,
    ) -> Result<(Scope, Vec<u8>), Error> {
        let key = self.collection_key(object.scope.epoch, collection, context)?;
        let body = object::open(&self.profile, object, &key, verified, context)?;
        let record = body
            .record(verified.header().kind())
            .map_err(|code| context.error(code))?;
        Ok((object.scope, record.to_vec()))
    }

    fn collection_key(
        &self,
        epoch: NonZeroU64,
        collection: &CollectionId,
        context: Context,
    ) -> Result<Secret, Error> {
        let key = self
            .epoch_keys
            .get(&epoch)
            .ok_or_else(|| context.error(ErrorCode::EngineChainGap))?;
        self.profile
            .collection_key(key, &self.locator.vault.vault_id, collection, context)
    }

    pub fn object<'a>(&self, epoch: NonZeroU64, key: &'a ObjectKey) -> ObjectContext<'a> {
        ObjectContext {
            scope: self.locator.vault.scope(epoch),
            key,
        }
    }

    /// The names that the routing key gives must lead back to this vault.
    fn check_names(&self, context: Context) -> Result<(), Error> {
        let vault = &self.locator.vault;
        let named = self
            .names()
            .vault_keys(vault.flags, &vault.tenant_id.0, &vault.vault_id);
        if named.vault_head() == self.locator.keys().vault_head() {
            Ok(())
        } else {
            Err(context.error(ErrorCode::ProtoScope))
        }
    }

    /// Judges a record whose signature is verified, and keeps its key.
    pub fn admit(
        &mut self,
        epoch: OpenedEpoch,
        trace: &mut Trace,
    ) -> Result<Option<DeviceId>, Error> {
        let OpenedEpoch {
            content,
            key,
            routes,
        } = epoch;
        let current = self.epoch_key();
        let names = self.names();
        let members = &content.record.members;
        let consistent = content.routing_key.same_as(&self.routing_key)
            && match (current, &content.previous_epoch_key) {
                (None, None) => true,
                (Some(current), Some(previous)) => current.same_as(previous),
                _ => false,
            }
            && members.len() == routes.len()
            && members
                .keys()
                .all(|device| routes.contains(&names.device(device)));
        if !consistent {
            return Err(trace.error(ErrorCode::ProtoBody));
        }
        let previous = self.chain.latest();
        let mut added = members
            .iter()
            .filter(|(device, _)| previous.is_none_or(|old| !old.members.contains_key(*device)));
        if added.clone().any(|(_, member)| {
            !self.profile.valid_signing_key(&member.signing_public_key)
                || !self.profile.valid_kem_key(&member.kem_public_key)
        }) {
            return Err(trace.error(ErrorCode::CryptoKey));
        }
        let recovered = (content.record.reason == Reason::Recover)
            .then(|| added.next().map(|(device, _)| *device))
            .flatten();
        let rotated = current.is_some_and(|current| !current.same_as(&key));
        let number = content.record.epoch;
        let stage = self.chain.stage(content.record, rotated, trace.context)?;
        let stage = trace.take(stage);
        let commit = self.chain.commit(stage, trace.context)?;
        trace.take(commit);
        self.epoch_keys.insert(number, key);
        Ok(recovered)
    }
}

pub(crate) fn may_change_members(role: Role) -> bool {
    matches!(
        role,
        Role::Owner | Role::Admin | Role::TenantAuthority | Role::UserRecovery
    )
}

/// Walks back from the anchor. Each record names the digest of the one before.
fn history<P: Profile>(
    profile: &P,
    identity: &Identity<P>,
    locator: &Locator,
    anchor: &Anchor,
    epochs: &Epochs,
    trace: &Trace,
) -> Result<Vec<OpenedEpoch>, Error> {
    let mut history = Vec::new();
    let mut next = Some((anchor.epoch, anchor.digest, None));
    while let Some((number, digest, key)) = next {
        let context = trace.context;
        let bytes = epochs
            .get(&number)
            .ok_or_else(|| context.error(ErrorCode::EngineChainGap))?;
        let path = locator.keys().membership(number);
        let object = ObjectContext {
            scope: locator.vault.scope(number),
            key: &path,
        };
        let verified = object::pinned(profile, &object, &digest, bytes, context)?;
        let sealed = SealedEpoch::new(profile, object.scope, verified, context)?;
        let key = key
            .or_else(|| sealed.epoch_key(profile, &identity.kem, None))
            .ok_or_else(|| context.error(ErrorCode::AuthRevoked))?;
        let opened = open_epoch(profile, &object, &sealed, key, digest, context)?;
        let content = &opened.content;
        next = NonZeroU64::new(number.get() - 1)
            .zip(content.record.previous)
            .map(|(number, digest)| (number, digest, content.previous_epoch_key.clone()));
        history.push(opened);
    }
    Ok(history)
}

fn open_epoch<P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    sealed: &SealedEpoch<'_>,
    key: Secret,
    digest: Digest,
    context: Context,
) -> Result<OpenedEpoch, Error> {
    let body = sealed.open(profile, object, &key, context)?;
    let content = body
        .record(ObjectKind::Membership)
        .and_then(|record| membership::decode(record, &object.scope, digest))
        .map_err(|code| context.error(code))?;
    Ok(OpenedEpoch {
        content,
        key,
        routes: sealed.routes().collect(),
    })
}
