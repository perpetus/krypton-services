//! One device of a vault. The host calls it when the user edits something, when
//! it is time to sync and when a request is answered. After each call it does
//! what `poll` asks for, until that has nothing left.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_crypto::profile::MemberKeys;
use kr_crypto::secret::Secret;
use kr_engine::audit::PrincipalId;
use kr_engine::log::{DeviceHead, Gap, Op, validate_points};
use kr_engine::membership::{Record, Vault};
use kr_engine::wire::segment::MAX_PAYLOAD;
use kr_engine::{CollectionId, DeviceId, EntityId};
use kr_features::collection::Collection;
use kr_proto::diagnostics::{Context, Entropy, Error, ErrorCode, Event};
use kr_proto::layout::{Route, unlock as unlock_key};

use crate::author::Author;
use crate::change::{self, Change};
use crate::io::{Io, Plan, Purpose, PutMode, Received, Request, RequestId, Stored};
use crate::journal::{self, Journal};
use crate::peers::{Peers, open_head, seal_head};
use crate::proposal::Proposal;
use crate::replica::{Policies, Replica};
use crate::restart::{Lost, Restart};
use crate::snapshots::Snapshots;
use crate::trace::Trace;
use crate::unlock::NewUnlock;
use crate::vault::{Anchor, Epochs, Identity, Locator, VaultState};

/// How many segments go out at a time.
const MAX_UPLOADS: usize = 16;
/// Others are told how far this device has read after this many segments, if it
/// has nothing else to tell them.
const ACKNOWLEDGE: u64 = 64;

/// What the host should know, besides the data.
#[derive(Debug)]
pub enum Notice {
    /// The vault has other members or another key now.
    Members,
    /// The change that this device asked for is part of the vault.
    Changed,
    ChangeFailed(Error),
    /// A device got in with a passkey or a recovery key. If that wasn't the
    /// user, the vault needs a new key, so it is worth asking.
    Recovered(DeviceId),
    /// One device's log can't be read any further.
    Unreadable(DeviceId, Error),
    /// Somebody stored an epoch that isn't valid.
    BadEpoch(Error),
    /// Nothing syncs until the client is opened again. After `AuthRevoked` or
    /// `EngineChainConflict` this device has to join as a new one.
    Stopped(Error),
}

pub struct Client<P: MemberKeys> {
    vault: VaultState<P>,
    replica: Replica,
    author: Author,
    peers: Peers,
    snapshots: Snapshots,
    restart: Option<Restart>,
    lost: Lost,
    /// Whoever wrote this knows an epoch that this device hasn't found yet. It is
    /// the first such segment, or none if it was the head.
    ahead: BTreeMap<DeviceId, Option<NonZeroU64>>,
    proposal: Option<Proposal<P>>,
    /// Objects of ways to unlock that aren't part of the vault any more.
    forget: BTreeSet<Route>,
    /// The first epoch, until it is known to be stored.
    genesis: Option<Vec<u8>>,
    /// This device's head as others see it, and the one on its way.
    published: Option<DeviceHead>,
    sending: Option<DeviceHead>,

    io: Io,
    trace: Trace,
    entropy: Box<dyn Entropy + Send>,
    notices: Vec<Notice>,

    /// Cleared when a request fails. Then nothing is asked for until the host
    /// syncs again.
    connected: bool,
    /// Drafts should go out.
    publishing: bool,
    /// The next epoch may exist.
    probing: bool,
    /// The heads aren't all read yet.
    reading: bool,
    /// The latest epoch was read in this session.
    current: bool,
    stopped: bool,
}

impl<P: MemberKeys> Client<P> {
    /// Starts a vault with this device as its owner.
    pub fn create(
        (profile, identity): (P, Identity<P>),
        (vault, principal): (Vault, PrincipalId),
        policies: &Policies,
        mut entropy: Box<dyn Entropy + Send>,
        context: Context,
    ) -> Result<Self, Error> {
        let mut trace = Trace::new(context);
        let (vault, sealed) = change::create(
            profile,
            identity,
            vault,
            principal,
            &mut *entropy,
            &mut trace,
        )?;
        let epochs = Epochs::from([(NonZeroU64::MIN, sealed.envelope)]);
        Self::start(vault, &epochs, &Journal::new(), policies, entropy, trace)
    }

    /// Opens what the journal holds. If that fails, the device has to join again.
    pub fn open(
        (profile, identity): (P, Identity<P>),
        journal: &Journal,
        policies: &Policies,
        entropy: Box<dyn Entropy + Send>,
        context: Context,
    ) -> Result<Self, Error> {
        let mut trace = Trace::new(context);
        let missing = trace.error(ErrorCode::EngineChainGap);
        let locator = journal.get(journal::LOCATOR).ok_or(missing)?;
        let locator = journal::decode_locator(locator).map_err(|code| trace.error(code))?;
        let epochs: Epochs = journal::numbered(journal, journal::EPOCHS)
            .filter_map(|(epoch, envelope)| Some((NonZeroU64::new(epoch)?, envelope.into())))
            .collect();
        let (&epoch, envelope) = epochs.last_key_value().ok_or(missing)?;
        let digest = profile.digest(envelope);
        let anchor = Anchor { epoch, digest };
        let vault = VaultState::open(profile, identity, locator, &anchor, &epochs, &mut trace)?;
        Self::start(vault, &epochs, journal, policies, entropy, trace)
    }

    pub(crate) fn start(
        vault: VaultState<P>,
        epochs: &Epochs,
        journal: &Journal,
        policies: &Policies,
        entropy: Box<dyn Entropy + Send>,
        trace: Trace,
    ) -> Result<Self, Error> {
        let mut io = Io::default();
        let damaged = |code| trace.error(code);
        if !journal.contains_key(journal::LOCATOR) {
            io.batch
                .put(journal::LOCATOR, journal::encode_locator(&vault.locator));
            for (epoch, envelope) in epochs {
                io.batch.put(journal::epoch(*epoch), envelope.clone());
            }
        }
        let mut replica = Replica::restore(policies, journal, &mut io.batch).map_err(damaged)?;
        let mut peers = Peers::default();
        peers.refresh(&vault, &mut replica);
        let record = vault.record(trace.context)?;
        let is_new = record.epoch == NonZeroU64::MIN && record.signed_by == vault.identity.device;
        let genesis = epochs.get(&NonZeroU64::MIN).filter(|_| is_new).cloned();
        let mut client = Self {
            replica,
            author: Author::restore(journal).map_err(damaged)?,
            peers,
            snapshots: Snapshots::restore(journal).map_err(damaged)?,
            restart: None,
            lost: Lost::new(),
            ahead: BTreeMap::new(),
            proposal: None,
            forget: journal::under(journal, journal::FORGET)
                .filter_map(|(_, route)| route.try_into().ok())
                .collect(),
            genesis,
            published: None,
            sending: None,
            vault,
            io,
            trace,
            entropy,
            notices: Vec::new(),
            connected: false,
            publishing: false,
            probing: true,
            reading: true,
            current: false,
            stopped: false,
        };
        client.save();
        Ok(client)
    }

    /// What the host should do next. It may do several things at once, but
    /// nothing else before a `Save` is done.
    pub fn poll(&mut self) -> Option<Request> {
        self.io.poll()
    }

    pub fn saved(&mut self) {
        self.io.saved();
    }

    /// Keeps the user's edits. They go out with the next `publish`.
    pub fn edit(&mut self, ops: Vec<Op>) -> Result<(), Error> {
        let invalid = |code| self.trace.error(code);
        let policies = ops
            .iter()
            .map(|op| {
                let policy = self
                    .replica
                    .policy(&op.collection)
                    .filter(|_| op.payload.len() <= MAX_PAYLOAD)
                    .ok_or(ErrorCode::EngineInvalidOp)?;
                policy.check(op).map(|()| policy)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        for (op, policy) in ops.into_iter().zip(policies) {
            self.author.add(op, policy, &mut self.io.batch);
        }
        self.io.save();
        Ok(())
    }

    /// The host lost its own data or went back to an older copy. It gets all of
    /// the merged data again.
    pub fn show_all(&mut self) {
        self.replica.show_all();
        self.drive();
    }

    /// Whether the user's last edit of an entity isn't part of the merged data
    /// yet.
    pub fn is_pending(&self, collection: &CollectionId, entity: &EntityId) -> bool {
        self.author.is_pending(collection, entity)
    }

    /// Sends this device's edits. The first time, it also reads the others'.
    pub fn publish(&mut self) {
        self.connected = true;
        self.publishing = true;
        self.drive();
    }

    /// Sends this device's edits and reads what the others wrote.
    pub fn sync(&mut self) {
        self.peers.pull(&self.vault.identity.device);
        self.probing = true;
        self.reading = true;
        self.publish();
    }

    /// Changes the members, as soon as this device is up to date. One change at
    /// a time.
    pub fn change(&mut self, change: Change) -> Result<(), Error> {
        self.propose(Proposal::new(change))
    }

    /// Adds a way to unlock the vault with a secret that only the user has.
    pub fn add_unlock(&mut self, secret: Secret) -> Result<(), Error> {
        let me = &self.vault.identity.device;
        let record = self.vault.record(self.trace.context)?;
        let principal = record
            .members
            .get(me)
            .map(|member| member.principal)
            .ok_or_else(|| self.trace.error(ErrorCode::AuthDenied))?;
        let profile = &self.vault.profile;
        let unlock = NewUnlock::new(profile, secret, principal, &mut *self.entropy, &self.trace)?;
        self.propose(Proposal::unlock(profile, unlock))
    }

    fn propose(&mut self, proposal: Proposal<P>) -> Result<(), Error> {
        if self.proposal.is_some() || self.stopped {
            return Err(self.trace.error(ErrorCode::EngineStaleStage));
        }
        self.proposal = Some(proposal);
        self.sync();
        Ok(())
    }

    pub fn collection(&self, id: &CollectionId) -> Option<&Collection> {
        self.replica.get(id)
    }

    pub fn members(&self) -> Option<&Record> {
        self.vault.chain.latest()
    }

    /// What a new device needs to find the vault and to trust it.
    pub fn invitation(&self) -> Option<(Locator, Anchor)> {
        Some((self.vault.locator, self.vault.anchor()?))
    }

    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    /// For the host's log. The client never writes one.
    pub fn take_events(&mut self) -> Vec<Event> {
        self.trace.drain()
    }

    /// Whether everything that was asked for is done.
    pub fn is_idle(&self) -> bool {
        self.io.is_idle()
    }

    /// Whether the merged data is at least as new as what the host shows. Before
    /// that, the host has nothing to take over.
    pub fn is_ready(&self) -> bool {
        !self.stopped && !self.reading && self.restart.is_none() && self.replica.is_settled()
    }

    /// Whether this device has merged everything that the store is known to hold,
    /// and stored everything that it wrote.
    pub fn is_current(&self) -> bool {
        self.connected
            && self.is_ready()
            && self.is_idle()
            && !self.author.has_drafts()
            && self.author.outbox().is_empty()
            && self.peers.is_caught_up(&self.replica)
    }

    /// Answers a `Get`.
    pub fn received(&mut self, id: RequestId, answer: Received) {
        let Some(purpose) = self.io.finish(id) else {
            return;
        };
        let envelope = match answer {
            Received::Bytes(envelope) => Some(envelope),
            Received::Missing => None,
            Received::Failed => {
                self.connected = false;
                return self.drive();
            }
        };
        let outcome = match purpose {
            Purpose::Head(device) if device == self.vault.identity.device => {
                self.receive_own_head(envelope)
            }
            Purpose::Head(device) => self.receive_head(device, envelope),
            Purpose::Segment(device, sequence) => self.receive_segment(device, sequence, envelope),
            Purpose::Epoch(epoch) if Some(epoch) == self.vault.next_epoch() => {
                self.receive_epoch(envelope)
            }
            Purpose::Snapshot(collection) => {
                if let Some(restart) = &mut self.restart {
                    restart.snapshot(
                        collection,
                        envelope.as_deref(),
                        &self.vault,
                        &mut self.replica,
                        &mut self.trace,
                    );
                }
                Ok(())
            }
            Purpose::Check(device, sequence) => {
                if let Some(restart) = &mut self.restart {
                    restart.checked(
                        (device, sequence),
                        envelope.as_deref(),
                        &self.vault,
                        &mut self.replica,
                        &self.trace,
                    );
                }
                Ok(())
            }
            _ => Ok(()),
        };
        self.go_on(outcome);
    }

    /// Answers a `Put` or a `Delete`.
    pub fn stored(&mut self, id: RequestId, answer: Stored) {
        let Some(purpose) = self.io.finish(id) else {
            return;
        };
        let outcome = match (purpose, answer) {
            (Purpose::PutSegment(sequence), Stored::Done) => {
                self.author.stored(sequence, &mut self.io.batch);
                Ok(())
            }
            // Another device writes under this one's name.
            (Purpose::PutSegment(_), Stored::Conflict) => {
                Err(self.trace.error(ErrorCode::EngineChainConflict))
            }
            (Purpose::PutHead, Stored::Done) => {
                self.published = self.sending.take();
                Ok(())
            }
            (Purpose::PutSnapshot(collection), Stored::Done) => {
                self.snapshots
                    .stored(collection, &mut self.replica, &mut self.io.batch);
                Ok(())
            }
            (Purpose::PutSnapshot(collection), Stored::Conflict) => {
                self.snapshots.conflict(collection, &mut self.io.batch);
                Ok(())
            }
            (Purpose::PutUnlock(epoch), Stored::Done) => {
                if Some(epoch) == self.vault.next_epoch() {
                    self.proposal.iter_mut().for_each(Proposal::object_stored);
                }
                Ok(())
            }
            (Purpose::PutEpoch(epoch), answer) => self.epoch_stored(epoch, answer),
            (Purpose::DeleteUnlock(route), Stored::Done) => {
                self.forget.remove(&route);
                self.io.batch.delete(journal::forget(&route));
                Ok(())
            }
            (purpose, _) => {
                if purpose == Purpose::PutHead {
                    self.sending = None;
                }
                self.connected = false;
                Ok(())
            }
        };
        self.go_on(outcome);
    }

    /// Answers an `Apply`, with the entities that were pending.
    pub fn applied(&mut self, skipped: Plan) {
        self.replica.applied(skipped);
        self.drive();
    }

    fn receive_own_head(&mut self, envelope: Option<Vec<u8>>) -> Result<(), Error> {
        let me = self.vault.identity.device;
        let Some(envelope) = envelope else {
            self.peers.answered(&me);
            return Ok(());
        };
        if self.is_ahead(&me, &envelope, None) {
            return Ok(());
        }
        let head = match open_head(&me, &envelope, &self.vault, &self.trace) {
            Ok(head) => head,
            // As good as none. The next one replaces it.
            Err(error) => {
                self.trace.failed(&error);
                self.peers.answered(&me);
                return Ok(());
            }
        };
        let mine = self.replica.log.frontier().point(&me);
        if let Some((tip, mine)) = head.tip.zip(mine) {
            validate_points(mine, tip, self.trace.context)?;
        }
        // An older copy of the journal doesn't know all that the host has seen.
        for (&device, &sequence) in head.applied.iter() {
            self.replica.raise_floor(device, sequence);
        }
        for (&collection, &snapshot) in &head.snapshots {
            let known = self.replica.announced().get(&collection);
            if known.is_none_or(|known| known.segments < snapshot.segments) {
                self.replica.announce(collection, snapshot);
            }
        }
        self.genesis = None;
        self.peers.told(&head.gaps);
        self.published = Some(head);
        self.peers.answered(&me);
        self.peers.refresh(&self.vault, &mut self.replica);
        Ok(())
    }

    fn receive_head(&mut self, device: DeviceId, envelope: Option<Vec<u8>>) -> Result<(), Error> {
        let Some(envelope) = envelope else {
            self.peers.answered(&device);
            return Ok(());
        };
        if self.is_ahead(&device, &envelope, None) {
            return Ok(());
        }
        self.peers
            .head(
                device,
                &envelope,
                &self.vault,
                &mut self.replica,
                &mut self.trace,
            )
            .or_else(|error| self.give_up(device, error))
    }

    fn receive_segment(
        &mut self,
        device: DeviceId,
        sequence: NonZeroU64,
        envelope: Option<Vec<u8>>,
    ) -> Result<(), Error> {
        let Some(envelope) = envelope else {
            self.lose(
                device,
                sequence,
                self.trace.error(ErrorCode::EngineChainGap),
            );
            return Ok(());
        };
        if self.is_ahead(&device, &envelope, Some(sequence)) {
            return Ok(());
        }
        let outcome = self.peers.segment(
            (device, sequence),
            &envelope,
            &self.vault,
            &mut self.replica,
            &self.trace,
        );
        if let Err(error) = outcome {
            self.lose(device, sequence, error);
        }
        Ok(())
    }

    /// Only a snapshot can make up for this segment.
    fn lose(&mut self, device: DeviceId, sequence: NonZeroU64, error: Error) {
        self.peers.hold(&device);
        let lost = self.lost.entry(device).or_insert((sequence, error));
        if sequence < lost.0 {
            *lost = (sequence, error);
        }
        self.reading = true;
    }

    /// Whether the author knows an epoch that this device has to read first.
    fn is_ahead(
        &mut self,
        device: &DeviceId,
        envelope: &[u8],
        sequence: Option<NonZeroU64>,
    ) -> bool {
        let is_ahead = self.vault.is_behind(envelope, self.trace.context);
        if is_ahead {
            self.peers.hold(device);
            self.probing = true;
            let first = self.ahead.entry(*device).or_insert(sequence);
            *first = (*first).min(sequence);
        }
        is_ahead
    }

    /// There is no such epoch, or its file isn't there yet.
    fn give_up_ahead(&mut self) -> Result<(), Error> {
        let missing = self.trace.error(ErrorCode::EngineChainGap);
        for (device, sequence) in std::mem::take(&mut self.ahead) {
            match sequence {
                Some(sequence) => self.lose(device, sequence, missing),
                // Its own head is as good as none.
                None if device == self.vault.identity.device => self.peers.answered(&device),
                None => self.give_up(device, missing)?,
            }
        }
        Ok(())
    }

    fn receive_epoch(&mut self, envelope: Option<Vec<u8>>) -> Result<(), Error> {
        if let Some(envelope) = envelope {
            return self.accept(envelope);
        }
        self.probing = false;
        self.current = true;
        if self.proposal.as_ref().is_some_and(Proposal::is_contested) {
            self.connected = false;
        }
        self.give_up_ahead()
    }

    fn epoch_stored(&mut self, epoch: NonZeroU64, answer: Stored) -> Result<(), Error> {
        let is_first = epoch == NonZeroU64::MIN;
        match answer {
            Stored::Failed => self.connected = false,
            Stored::Done if is_first => self.genesis = None,
            Stored::Conflict if is_first => {
                return Err(self.trace.error(ErrorCode::EngineChainConflict));
            }
            // The answer comes late: this epoch was already read.
            _ if Some(epoch) != self.vault.next_epoch() => (),
            Stored::Done => {
                if let Some(envelope) = self.proposal.as_ref().and_then(Proposal::envelope) {
                    return self.accept(envelope);
                }
            }
            Stored::Conflict => {
                self.proposal.iter_mut().for_each(Proposal::contest);
                self.probing = true;
            }
        }
        Ok(())
    }

    fn accept(&mut self, envelope: Vec<u8>) -> Result<(), Error> {
        let recovered = match self.vault.accept(&envelope, &mut self.trace) {
            Ok(recovered) => recovered,
            Err(error) if error.code == ErrorCode::AuthRevoked => return Err(error),
            Err(error) => {
                self.trace.failed(&error);
                self.notices.push(Notice::BadEpoch(error));
                self.probing = false;
                if self.proposal.take().is_some() {
                    self.notices.push(Notice::ChangeFailed(error));
                }
                // What no member signed is only in the way. But if a member did,
                // the vault may have a new key, and nothing goes out under the
                // old one.
                if error.code != ErrorCode::ProtoBadSignature {
                    self.connected = false;
                }
                return Ok(());
            }
        };
        let record = self.vault.record(self.trace.context)?;
        self.io.batch.put(journal::epoch(record.epoch), envelope);
        self.notices.push(Notice::Members);
        self.notices.extend(recovered.map(Notice::Recovered));
        let digest = record.digest;
        if let Some(mut proposal) = self.proposal.take() {
            if proposal.is(&digest) {
                self.notices.push(Notice::Changed);
                if proposal.replaces_key() {
                    self.snapshots.refresh(&self.replica);
                }
            } else {
                proposal.rebase();
                self.proposal = Some(proposal);
            }
        }
        self.reading = true;
        self.ahead.clear();
        self.peers.refresh(&self.vault, &mut self.replica);
        Ok(())
    }

    /// Goes on without one device's log. Without its own, it can't.
    fn give_up(&mut self, device: DeviceId, error: Error) -> Result<(), Error> {
        if device == self.vault.identity.device {
            return Err(error);
        }
        self.peers.hold(&device);
        self.trace.failed(&error);
        self.notices.push(Notice::Unreadable(device, error));
        Ok(())
    }

    fn go_on(&mut self, outcome: Result<(), Error>) {
        match outcome {
            Ok(()) => self.drive(),
            Err(error) => self.stop(error),
        }
    }

    /// Does all that is possible now, then asks for what comes next.
    fn drive(&mut self) {
        if self.stopped {
            return;
        }
        if let Err(error) = self.advance() {
            return self.stop(error);
        }
        self.save();
        if let Err(error) = self.request() {
            self.stop(error);
        }
    }

    /// The journal still holds the state before this call.
    fn stop(&mut self, error: Error) {
        self.io.stop();
        self.stopped = true;
        self.trace.failed(&error);
        self.notices.push(Notice::Stopped(error));
    }

    fn save(&mut self) {
        self.replica.save(&mut self.io.batch);
        self.io.save();
    }

    fn can_write(&self) -> bool {
        let me = &self.vault.identity.device;
        self.vault
            .epoch()
            .is_some_and(|epoch| self.vault.chain.writer_key(me, epoch).is_some())
    }

    fn advance(&mut self) -> Result<(), Error> {
        self.start_over()?;
        while self.seal_and_merge()? {}
        // What this device had read of a log can turn out not to count.
        if self.replica.incomplete && !self.reading && self.restart.is_none() {
            self.reading = true;
            self.start_over()?;
            while self.seal_and_merge()? {}
        }
        if self.connected && self.is_ready() && self.genesis.is_none() {
            self.write_snapshots()?;
            self.seal_proposal();
        }
        self.keep_unlocks()
    }

    fn start_over(&mut self) -> Result<(), Error> {
        if self.reading
            && self.restart.is_none()
            && !self.probing
            && self.peers.is_up_to_date()
            && self.author.outbox().is_empty()
            && self.io.count(|asked| matches!(asked, Purpose::Segment(..))) == 0
        {
            self.reading = false;
            let lost = std::mem::take(&mut self.lost);
            self.restart = Restart::plan(&self.vault, &self.replica, lost);
        }
        if let Some(restart) = &mut self.restart {
            restart.compare(&self.vault, &self.replica, self.published.as_ref());
        }
        let Some(restart) = self.restart.take_if(|restart| restart.is_ready()) else {
            return Ok(());
        };
        let outcome = restart.finish(
            &self.vault,
            &mut self.replica,
            &mut self.io.batch,
            &mut self.trace,
        );
        match outcome {
            Ok(()) => {
                self.peers.restarted(&self.vault, &mut self.replica);
            }
            Err((lost, tried)) => {
                for (device, (sequence, error)) in lost {
                    // No snapshot helps against a newer version of the format.
                    if error.code != ErrorCode::ProtoUnsupported {
                        self.peers.missed(&device, Gap { sequence, tried });
                    }
                    self.give_up(device, error)?;
                }
            }
        }
        // Another sync can have begun meanwhile, and be done with the heads.
        if self.reading {
            return self.start_over();
        }
        Ok(())
    }

    /// Edits are sealed before anything else is applied. Otherwise they would
    /// look newer than changes that the user hadn't seen.
    fn seal_and_merge(&mut self) -> Result<bool, Error> {
        if self.reading || self.restart.is_some() {
            return Ok(false);
        }
        if self.is_ready() {
            let is_due = self.publishing || self.peers.has_waiting();
            if is_due && self.author.has_drafts() && self.can_write() {
                self.author.seal(
                    &self.vault,
                    &mut self.replica,
                    &mut self.io.batch,
                    &mut self.trace,
                )?;
            }
            self.publishing = false;
        }
        let before = self.replica.log.frontier().segments();
        let troubles = self.peers.merge(
            &self.vault,
            &mut self.replica,
            &mut self.io.batch,
            &mut self.trace,
        );
        for trouble in troubles {
            self.give_up(trouble.device, trouble.error)?;
        }
        Ok(self.replica.log.frontier().segments() != before)
    }

    fn write_snapshots(&mut self) -> Result<(), Error> {
        if self.can_write()
            && self.author.outbox().is_empty()
            && self.peers.is_at_rest(&self.replica)
        {
            self.snapshots.write(
                &self.vault,
                &self.replica,
                &mut *self.entropy,
                &mut self.io.batch,
                &self.trace,
            )?;
        }
        Ok(())
    }

    fn seal_proposal(&mut self) {
        let Some(proposal) = &mut self.proposal else {
            return;
        };
        if proposal.is_sealed() || self.probing {
            return;
        }
        // Whatever becomes of this change, the object can't be left behind.
        if let Some(route) = proposal.route(&self.vault) {
            self.forget.insert(route);
            self.io.batch.put(journal::forget(&route), route.to_vec());
        }
        let applied = self.replica.log.frontier();
        let sealed = proposal.seal(&self.vault, applied, &mut *self.entropy, &self.trace);
        if let Err(error) = sealed {
            self.trace.failed(&error);
            self.notices.push(Notice::ChangeFailed(error));
            self.proposal = None;
        }
    }

    /// The object of a way to unlock stays as long as the vault has that member.
    fn keep_unlocks(&mut self) -> Result<(), Error> {
        if !self.current || self.probing || self.forget.is_empty() || self.proposal.is_some() {
            return Ok(());
        }
        let members = &self.vault.record(self.trace.context)?.members;
        for route in members.values().filter_map(|member| member.unlock) {
            if self.forget.remove(&route) {
                self.io.batch.delete(journal::forget(&route));
            }
        }
        Ok(())
    }

    fn request(&mut self) -> Result<(), Error> {
        if self.connected {
            self.request_objects();
            self.send_objects();
            self.send_head()?;
        }
        if self.is_ready() {
            let is_pending = |id: &_, entity: &_| self.author.is_pending(id, entity);
            let plan = self.replica.take_plan(is_pending);
            plan.into_iter().for_each(|plan| self.io.apply(plan));
        }
        Ok(())
    }

    fn request_objects(&mut self) {
        if let Some(epoch) = self.vault.next_epoch().filter(|_| self.probing) {
            let purpose = Purpose::Epoch(epoch);
            if !self.io.waits_for(purpose) {
                let key = self.vault.locator.keys().membership(epoch);
                self.io.get(key, purpose);
            }
        }
        let heads_only = self.reading || self.restart.is_some();
        self.peers
            .request(heads_only, &self.vault, &self.replica, &mut self.io);
        if let Some(restart) = &self.restart {
            restart.request(&self.vault, &mut self.io);
        }
    }

    fn send_objects(&mut self) {
        let me = self.vault.identity.device;
        let keys = self.vault.locator.keys();
        if let Some(envelope) = &self.genesis
            && !self.peers.asks(&me)
            && !self.io.waits_for(Purpose::PutEpoch(NonZeroU64::MIN))
        {
            let key = keys.membership(NonZeroU64::MIN);
            let envelope = envelope.clone();
            let purpose = Purpose::PutEpoch(NonZeroU64::MIN);
            self.io.put(key, envelope, PutMode::Immutable, purpose);
        }
        if self.current && !self.probing {
            let route = self.vault.names().device(&me);
            for (&sequence, envelope) in self.author.outbox().iter().take(MAX_UPLOADS) {
                let purpose = Purpose::PutSegment(sequence);
                if !self.io.waits_for(purpose) {
                    let key = keys.segment(route, sequence);
                    self.io
                        .put(key, envelope.clone(), PutMode::Immutable, purpose);
                }
            }
            self.snapshots.request(&self.vault, &mut self.io);
        }
        if let Some(proposal) = &self.proposal {
            proposal.request(&self.vault, &mut self.io);
        } else if self.current && !self.probing {
            for &route in &self.forget {
                let purpose = Purpose::DeleteUnlock(route);
                if !self.io.waits_for(purpose) {
                    self.io.delete(unlock_key(route), purpose);
                }
            }
        }
    }

    /// Everything that a head names has to be stored before the head.
    fn send_head(&mut self) -> Result<(), Error> {
        if !self.is_ready()
            || !self.can_write()
            || self.genesis.is_some()
            || self.sending.is_some()
            || !self.author.outbox().is_empty()
            || !self.snapshots.is_idle()
        {
            return Ok(());
        }
        let me = self.vault.identity.device;
        let applied = self.replica.log.frontier();
        let head = DeviceHead {
            device: me,
            epoch: self.vault.record(self.trace.context)?.epoch,
            tip: applied.point(&me),
            applied: applied.version(),
            snapshots: self.replica.announced().clone(),
            gaps: self.peers.gaps(&self.replica),
        };
        let is_news = self.published.as_ref().is_none_or(|published| {
            let told = published
                .applied
                .iter()
                .fold(0_u64, |sum, (_, last)| sum.saturating_add(last.get()));
            head.tip != published.tip
                || head.snapshots != published.snapshots
                || head.gaps != published.gaps
                || applied.segments() >= told.saturating_add(ACKNOWLEDGE)
        });
        if is_news {
            let (key, envelope) = seal_head(&head, &self.vault, &self.trace)?;
            self.io
                .put(key, envelope, PutMode::Replace, Purpose::PutHead);
            self.sending = Some(head);
        }
        Ok(())
    }
}
