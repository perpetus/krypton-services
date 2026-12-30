//! A change to the vault's members on its way into the vault. It isn't kept in
//! the journal: until it is stored, the user hasn't been told that it is done.

use kr_crypto::object::SealedObject;
use kr_crypto::profile::MemberKeys;
use kr_engine::Digest;
use kr_engine::frontier::Frontier;
use kr_proto::diagnostics::{Entropy, Error, ErrorCode};
use kr_proto::layout::{ObjectKey, Route};

use crate::change::Change;
use crate::io::{Io, Purpose, PutMode};
use crate::trace::Trace;
use crate::unlock::NewUnlock;
use crate::vault::{Anchor, VaultState};

pub(crate) struct Proposal<P: MemberKeys> {
    change: Change,
    unlock: Option<NewUnlock<P>>,
    sealed: Option<Sealed>,
    /// Somebody else changed the vault first, and that change isn't read yet.
    contested: bool,
}

struct Sealed {
    epoch: SealedObject,
    /// The object of a new way to unlock. It has to be stored before the epoch,
    /// or nobody could use what the epoch adds.
    object: Option<(ObjectKey, Vec<u8>)>,
}

impl<P: MemberKeys> Proposal<P> {
    pub fn new(change: Change) -> Self {
        Self {
            change,
            unlock: None,
            sealed: None,
            contested: false,
        }
    }

    pub fn unlock(profile: &P, unlock: NewUnlock<P>) -> Self {
        let change = unlock.change(profile);
        Self {
            unlock: Some(unlock),
            ..Self::new(change)
        }
    }

    /// The object that has to go if this change replaces keys or fails.
    pub fn route(&self, vault: &VaultState<P>) -> Option<Route> {
        match &self.change {
            Change::AddUnlock(_, route) => Some(*route),
            Change::Remove(device) => vault.chain.latest()?.members.get(device)?.unlock,
            _ => None,
        }
    }

    pub fn replaces_key(&self) -> bool {
        self.change.replaces_key()
    }

    pub fn is_sealed(&self) -> bool {
        self.sealed.is_some()
    }

    pub fn seal(
        &mut self,
        vault: &VaultState<P>,
        applied: &Frontier,
        entropy: &mut dyn Entropy,
        trace: &Trace,
    ) -> Result<(), Error> {
        let epoch = vault.propose(&self.change, applied, entropy, trace.context)?;
        let anchor = Anchor {
            epoch: vault
                .next_epoch()
                .ok_or_else(|| trace.error(ErrorCode::EngineChainConflict))?,
            digest: epoch.digest,
        };
        let object = self
            .unlock
            .as_ref()
            .map(|unlock| unlock.seal(&vault.profile, &vault.locator, &anchor, trace))
            .transpose()?;
        self.sealed = Some(Sealed { epoch, object });
        Ok(())
    }

    pub fn request(&self, vault: &VaultState<P>, io: &mut Io) {
        let Some((sealed, epoch)) = self.sealed.as_ref().zip(vault.next_epoch()) else {
            return;
        };
        // One at a time, even if the vault has moved on since. Otherwise an older
        // object could arrive last and stay.
        let is_busy = |purpose: &_| matches!(purpose, Purpose::PutUnlock(_) | Purpose::PutEpoch(_));
        if io.count(is_busy) != 0 {
            return;
        }
        if let Some((key, object)) = &sealed.object {
            let object = object.clone();
            io.put(
                key.clone(),
                object,
                PutMode::Replace,
                Purpose::PutUnlock(epoch),
            );
        } else {
            let key = vault.locator.keys().membership(epoch);
            let envelope = sealed.epoch.envelope.clone();
            io.put(key, envelope, PutMode::Immutable, Purpose::PutEpoch(epoch));
        }
    }

    pub fn object_stored(&mut self) {
        if let Some(sealed) = &mut self.sealed {
            sealed.object = None;
        }
    }

    pub fn envelope(&self) -> Option<Vec<u8>> {
        Some(self.sealed.as_ref()?.epoch.envelope.clone())
    }

    /// Whether this is the epoch that it wanted to add.
    pub fn is(&self, digest: &Digest) -> bool {
        self.sealed
            .as_ref()
            .is_some_and(|sealed| sealed.epoch.digest == *digest)
    }

    pub fn contest(&mut self) {
        self.sealed = None;
        self.contested = true;
    }

    pub fn is_contested(&self) -> bool {
        self.contested
    }

    /// Starts again from the epoch that somebody else added.
    pub fn rebase(&mut self) {
        self.sealed = None;
        self.contested = false;
    }
}
