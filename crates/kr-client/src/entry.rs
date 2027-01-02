//! How a device gets into a vault that exists: invited by another device, or
//! with a passkey or a recovery key. The host runs it like a client.

use std::num::NonZeroU64;

use kr_crypto::object::SealedObject;
use kr_crypto::profile::MemberKeys;
use kr_crypto::secret::Secret;
use kr_crypto::unlock as object;
use kr_engine::frontier::Frontier;
use kr_proto::diagnostics::{Context, Entropy, Error, ErrorCode};

use crate::change::{Candidate, Change};
use crate::client::Client;
use crate::io::{Io, Purpose, PutMode, Received, Request, RequestId, Stored};
use crate::journal::Journal;
use crate::replica::Policies;
use crate::trace::Trace;
use crate::unlock;
use crate::vault::{Anchor, Epochs, Identity, Locator, VaultState};

/// How many epochs are read at a time.
const WINDOW: usize = 16;

pub struct Entry<P: MemberKeys + Clone> {
    profile: P,
    stage: Stage<P>,
    epochs: Epochs,
    io: Io,
    trace: Trace,
    entropy: Box<dyn Entropy + Send>,
}

/// The device that a passkey or a recovery key lets in.
type Newcomer<P> = (Identity<P>, Candidate);

enum Stage<P: MemberKeys> {
    /// Looks for what the user's secret opens.
    Unlock(Secret, Identity<P>),
    /// Reads the epochs up to the one that a trusted source named.
    History {
        locator: Locator,
        anchor: Anchor,
        member: Identity<P>,
        newcomer: Option<Newcomer<P>>,
    },
    /// Reads the ones after it.
    Latest(VaultState<P>, Option<Newcomer<P>>),
    /// Adds the newcomer.
    Recover(VaultState<P>, Newcomer<P>, SealedObject),
    Done(VaultState<P>),
    Failed,
}

impl<P: MemberKeys + Clone> Entry<P> {
    /// Another device has added this one, and passed on its invitation.
    pub fn invited(
        (profile, identity): (P, Identity<P>),
        (locator, anchor): (Locator, Anchor),
        entropy: Box<dyn Entropy + Send>,
        context: Context,
    ) -> Self {
        let stage = Stage::History {
            locator,
            anchor,
            member: identity,
            newcomer: None,
        };
        Self::start(profile, stage, entropy, context)
    }

    /// The user has nothing but a passkey or a recovery key. The device becomes
    /// a new owner of the vault.
    pub fn unlock(
        (profile, identity): (P, Identity<P>),
        secret: Secret,
        entropy: Box<dyn Entropy + Send>,
        context: Context,
    ) -> Self {
        Self::start(profile, Stage::Unlock(secret, identity), entropy, context)
    }

    fn start(
        profile: P,
        stage: Stage<P>,
        entropy: Box<dyn Entropy + Send>,
        context: Context,
    ) -> Self {
        let mut entry = Self {
            profile,
            stage,
            epochs: Epochs::new(),
            io: Io::default(),
            trace: Trace::new(context),
            entropy,
        };
        entry.request();
        entry
    }

    pub fn poll(&mut self) -> Option<Request> {
        self.io.poll()
    }

    /// Asks again for what failed.
    pub fn retry(&mut self) {
        self.request();
    }

    pub fn is_done(&self) -> bool {
        matches!(self.stage, Stage::Done(_))
    }

    /// The client starts with an empty journal and reads the data itself.
    pub fn finish(self, policies: &Policies) -> Result<Client<P>, Error> {
        match self.stage {
            Stage::Done(vault) => Client::start(
                vault,
                &self.epochs,
                &Journal::new(),
                policies,
                self.entropy,
                self.trace,
            ),
            _ => Err(self.trace.error(ErrorCode::EngineStaleStage)),
        }
    }

    /// Answers a `Get`. An error is final: the secret or the invitation doesn't
    /// lead into a vault.
    pub fn received(&mut self, id: RequestId, answer: Received) -> Result<(), Error> {
        let Some(purpose) = self.io.finish(id) else {
            return Ok(());
        };
        let envelope = match answer {
            Received::Bytes(envelope) => Some(envelope),
            Received::Missing => None,
            Received::Failed => return Ok(()),
        };
        let stage = std::mem::replace(&mut self.stage, Stage::Failed);
        self.stage = match (stage, purpose) {
            (Stage::Unlock(secret, identity), Purpose::Unlock) => {
                self.open_unlock(&secret, identity, envelope)?
            }
            (stage @ Stage::History { .. }, Purpose::Epoch(epoch)) => {
                let envelope = envelope.ok_or_else(|| self.error(ErrorCode::EngineChainGap))?;
                self.epochs.insert(epoch, envelope);
                self.open_history(stage)?
            }
            (Stage::Latest(vault, newcomer), Purpose::Epoch(epoch)) => {
                self.read_latest(vault, newcomer, epoch, envelope)?
            }
            (stage, _) => stage,
        };
        self.request();
        Ok(())
    }

    /// Answers a `Put`.
    pub fn stored(&mut self, id: RequestId, answer: Stored) -> Result<(), Error> {
        if self.io.finish(id).is_none() || answer == Stored::Failed {
            return Ok(());
        }
        let stage = std::mem::replace(&mut self.stage, Stage::Failed);
        self.stage = match stage {
            Stage::Recover(vault, newcomer, sealed) if answer == Stored::Done => {
                self.let_in(vault, newcomer, sealed)?
            }
            // Somebody else changed the vault first.
            Stage::Recover(vault, newcomer, _) => Stage::Latest(vault, Some(newcomer)),
            stage => stage,
        };
        self.request();
        Ok(())
    }

    fn error(&self, code: ErrorCode) -> Error {
        self.trace.error(code)
    }

    fn open_unlock(
        &mut self,
        secret: &Secret,
        identity: Identity<P>,
        object: Option<Vec<u8>>,
    ) -> Result<Stage<P>, Error> {
        let object = object.ok_or_else(|| self.error(ErrorCode::AuthDenied))?;
        let unlocked = unlock::open(&self.profile, secret, &object, &self.trace)?;
        let candidate = Candidate::of(&self.profile, &identity, unlocked.principal);
        Ok(Stage::History {
            locator: unlocked.locator,
            anchor: unlocked.anchor,
            member: unlocked.identity,
            newcomer: Some((identity, candidate)),
        })
    }

    fn open_history(&mut self, stage: Stage<P>) -> Result<Stage<P>, Error> {
        match stage {
            Stage::History {
                locator,
                anchor,
                member,
                newcomer,
            } if self.epochs.len() as u64 == anchor.epoch.get() => {
                let profile = self.profile.clone();
                let vault = VaultState::open(
                    profile,
                    member,
                    locator,
                    &anchor,
                    &self.epochs,
                    &mut self.trace,
                )?;
                Ok(Stage::Latest(vault, newcomer))
            }
            stage => Ok(stage),
        }
    }

    fn read_latest(
        &mut self,
        mut vault: VaultState<P>,
        newcomer: Option<Newcomer<P>>,
        epoch: NonZeroU64,
        envelope: Option<Vec<u8>>,
    ) -> Result<Stage<P>, Error> {
        if let Some(envelope) = envelope {
            match vault.accept(&envelope, &mut self.trace) {
                Ok(_) => {
                    self.epochs.insert(epoch, envelope);
                    return Ok(Stage::Latest(vault, newcomer));
                }
                Err(error) if newcomer.is_none() && error.code == ErrorCode::ProtoBadSignature => {
                    self.trace.failed(&error);
                }
                Err(error) => return Err(error),
            }
        }
        let Some((identity, candidate)) = newcomer else {
            return Ok(Stage::Done(vault));
        };
        let sealed = vault.propose(
            &Change::Recover(candidate.clone()),
            &Frontier::default(),
            &mut *self.entropy,
            self.trace.context,
        )?;
        Ok(Stage::Recover(vault, (identity, candidate), sealed))
    }

    fn let_in(
        &mut self,
        vault: VaultState<P>,
        (identity, _): Newcomer<P>,
        sealed: SealedObject,
    ) -> Result<Stage<P>, Error> {
        let epoch = vault
            .next_epoch()
            .ok_or_else(|| self.error(ErrorCode::EngineChainConflict))?;
        self.epochs.insert(epoch, sealed.envelope);
        let anchor = Anchor {
            epoch,
            digest: sealed.digest,
        };
        let vault = VaultState::open(
            self.profile.clone(),
            identity,
            vault.locator,
            &anchor,
            &self.epochs,
            &mut self.trace,
        )?;
        Ok(Stage::Done(vault))
    }

    fn request(&mut self) {
        match &self.stage {
            Stage::Unlock(secret, _) => {
                if !self.io.waits_for(Purpose::Unlock) {
                    self.io
                        .get(object::key(&self.profile, secret), Purpose::Unlock);
                }
            }
            Stage::History {
                locator, anchor, ..
            } => {
                let missing = (1..=anchor.epoch.get())
                    .filter_map(NonZeroU64::new)
                    .filter(|epoch| !self.epochs.contains_key(epoch))
                    .take(WINDOW);
                for epoch in missing {
                    if !self.io.waits_for(Purpose::Epoch(epoch)) {
                        let key = locator.keys().membership(epoch);
                        self.io.get(key, Purpose::Epoch(epoch));
                    }
                }
            }
            Stage::Latest(vault, _) => {
                if let Some(epoch) = vault.next_epoch()
                    && !self.io.waits_for(Purpose::Epoch(epoch))
                {
                    let key = vault.locator.keys().membership(epoch);
                    self.io.get(key, Purpose::Epoch(epoch));
                }
            }
            Stage::Recover(vault, _, sealed) => {
                if let Some(epoch) = vault.next_epoch()
                    && !self.io.waits_for(Purpose::PutEpoch(epoch))
                {
                    let key = vault.locator.keys().membership(epoch);
                    let envelope = sealed.envelope.clone();
                    let purpose = Purpose::PutEpoch(epoch);
                    self.io.put(key, envelope, PutMode::Immutable, purpose);
                }
            }
            Stage::Done(_) | Stage::Failed => (),
        }
    }
}
