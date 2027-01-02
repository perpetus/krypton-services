//! Reading the logs of the vault's devices. This device's own log is one of
//! them, because it can have to read that again too.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_engine::DeviceId;
use kr_engine::frontier::LogPoint;
use kr_engine::log::{DeviceHead, Gap, Segment};
use kr_engine::membership::Cutoff;
use kr_engine::wire::{head, segment};
use kr_proto::diagnostics::{Error, ErrorCode};
use kr_proto::layout::ObjectKey;

use crate::io::{Io, Purpose};
use crate::journal::Batch;
use crate::replica::Replica;
use crate::trace::Trace;
use crate::vault::{VAULT_WIDE, VaultState};

/// How many segments of one device are on their way or wait at a time.
const WINDOW: u64 = 16;
/// A segment can also just be late. Others hear of it after this many syncs.
const PATIENCE: u32 = 4;
/// Where files are often late, it takes up to this many. Each time costs the
/// others new snapshots.
const MAX_PATIENCE: u32 = 128;

pub(crate) struct Peers {
    peers: BTreeMap<DeviceId, Peer>,
    /// How many syncs the next gap has to last. Doubles with each that is told.
    patience: u32,
}

impl Default for Peers {
    fn default() -> Self {
        Self {
            peers: BTreeMap::new(),
            patience: PATIENCE,
        }
    }
}

#[derive(Default)]
struct Peer {
    /// Its head should be read.
    ask: bool,
    /// The last segment that is known to exist.
    target: u64,
    /// Segments that are read and still wait for something.
    waiting: BTreeMap<u64, Segment>,
    /// Set once the device was removed.
    cutoff: Option<Cutoff>,
    /// The removed device's log is complete up to its cutoff.
    proved: bool,
    /// Nothing more is asked about it for now.
    held: bool,
    /// Where this device can't go on.
    gap: Option<OpenGap>,
}

#[derive(Clone, Copy)]
struct OpenGap {
    gap: Gap,
    /// For how many syncs it couldn't go on.
    syncs: u32,
    /// The others hear of it.
    told: bool,
}

/// Whether a removed device's log leads to its cutoff.
enum Proof {
    Done,
    /// Some of it isn't read yet.
    Missing,
    /// It does, but not from what this device has applied. It got to see another
    /// log than whoever removed the device.
    Forked,
}

/// Why nothing more can be read from one device.
pub(crate) struct Trouble {
    pub device: DeviceId,
    pub error: Error,
}

impl Peers {
    /// Takes over who may write, and what still counts of those who left.
    pub fn refresh<P: Profile>(&mut self, vault: &VaultState<P>, replica: &mut Replica) {
        for (device, cutoff) in vault.chain.writers() {
            let peer = self.peers.entry(device).or_insert_with(|| Peer {
                ask: true,
                ..Peer::default()
            });
            peer.held = false;
            if let Some(cutoff) = cutoff {
                let last = cutoff.map(|(last, _)| last);
                peer.ask = false;
                peer.cutoff = Some(cutoff);
                peer.target = last.map_or(0, NonZeroU64::get);
                peer.waiting.retain(|sequence, _| *sequence <= peer.target);
                replica.log.forget_head(&device);
                replica.cap_floor(&device, last);
            }
        }
        for (&device, &sequence) in replica.floor().iter() {
            self.want(device, sequence);
        }
    }

    /// Reads all heads again.
    pub fn pull(&mut self, me: &DeviceId) {
        for (device, peer) in &mut self.peers {
            peer.held = false;
            peer.ask |= peer.cutoff.is_none() && device != me;
        }
    }

    /// The logs are read again from another point on.
    pub fn restarted<P: Profile>(&mut self, vault: &VaultState<P>, replica: &mut Replica) {
        for peer in self.peers.values_mut() {
            peer.proved = false;
        }
        self.refresh(vault, replica);
    }

    /// Whether this device's head still has to be read.
    pub fn asks(&self, device: &DeviceId) -> bool {
        self.peers.get(device).is_some_and(|peer| peer.ask)
    }

    pub fn answered(&mut self, device: &DeviceId) {
        if let Some(peer) = self.peers.get_mut(device) {
            peer.ask = false;
        }
    }

    /// Whether every head that can be read now has been read.
    pub fn is_up_to_date(&self) -> bool {
        !self.peers.values().any(|peer| peer.ask && !peer.held)
    }

    pub fn has_waiting(&self) -> bool {
        self.peers.values().any(|peer| !peer.waiting.is_empty())
    }

    /// Whether everything that is known to exist is applied.
    pub fn is_caught_up(&self, replica: &Replica) -> bool {
        let applied = replica.log.frontier();
        self.peers
            .iter()
            .all(|(device, peer)| applied.sequence(device) >= peer.target)
    }

    /// Whether nothing that is still on its way could change the data. The rest
    /// is behind a gap.
    pub fn is_at_rest(&self, replica: &Replica) -> bool {
        let applied = replica.log.frontier();
        self.peers.iter().all(|(device, peer)| {
            let Some(next) = applied.sequence(device).checked_add(1) else {
                return true;
            };
            let is_stuck = peer.held && peer.gap_at(next).is_some();
            next > peer.target || is_stuck || peer.waiting.contains_key(&next)
        })
    }

    /// Neither the segment nor a snapshot could be read in this sync.
    pub fn missed(&mut self, device: &DeviceId, gap: Gap) {
        let Some(peer) = self.peers.get_mut(device) else {
            return;
        };
        let before = peer.gap.filter(|old| old.gap.sequence == gap.sequence);
        let (syncs, told) =
            before.map_or((1, false), |old| (old.syncs.saturating_add(1), old.told));
        let tells = !told && syncs >= self.patience;
        peer.gap = Some(OpenGap {
            gap,
            syncs,
            told: told || tells,
        });
        if tells {
            self.patience = MAX_PATIENCE.min(self.patience * 2);
        }
    }

    /// Takes over what this device told the others before.
    pub fn told(&mut self, gaps: &BTreeMap<DeviceId, Gap>) {
        for (device, gap) in gaps {
            if let Some(peer) = self.peers.get_mut(device) {
                peer.gap.get_or_insert(OpenGap {
                    gap: *gap,
                    syncs: PATIENCE,
                    told: true,
                });
            }
        }
    }

    /// What this device needs a snapshot for.
    pub fn gaps(&self, replica: &Replica) -> BTreeMap<DeviceId, Gap> {
        let applied = replica.log.frontier();
        let gaps = self.peers.iter().filter_map(|(device, peer)| {
            let open = peer.gap_at(applied.sequence(device).checked_add(1)?)?;
            open.told.then_some((*device, open.gap))
        });
        gaps.collect()
    }

    /// Nothing more is asked about it until the next pull or epoch.
    pub fn hold(&mut self, device: &DeviceId) {
        if let Some(peer) = self.peers.get_mut(device) {
            peer.held = true;
        }
    }

    /// A segment exists. `false` if the device can't have a log at all.
    pub fn want(&mut self, device: DeviceId, sequence: NonZeroU64) -> bool {
        let Some(peer) = self.peers.get_mut(&device) else {
            return false;
        };
        if peer.cutoff.is_none() {
            peer.target = peer.target.max(sequence.get());
        }
        true
    }

    /// Takes in another device's head.
    pub fn head<P: Profile>(
        &mut self,
        device: DeviceId,
        envelope: &[u8],
        vault: &VaultState<P>,
        replica: &mut Replica,
        trace: &mut Trace,
    ) -> Result<(), Error> {
        let head = open_head(&device, envelope, vault, trace)?;
        if vault.chain.removed(&device).is_some() {
            return Ok(());
        }
        let tip = head.tip;
        let step = replica.log.observe_head(head, trace.context)?;
        trace.take(step);
        self.answered(&device);
        if let Some(tip) = tip {
            self.want(device, tip.sequence);
        }
        Ok(())
    }

    pub fn segment<P: Profile>(
        &mut self,
        (device, sequence): (DeviceId, NonZeroU64),
        envelope: &[u8],
        vault: &VaultState<P>,
        replica: &mut Replica,
        trace: &Trace,
    ) -> Result<(), Error> {
        let segment = open_segment((device, sequence), envelope, vault, replica, trace)?;
        replica.sizes.add(envelope);
        if let Some(peer) = self.peers.get_mut(&device)
            && sequence.get() <= peer.target
        {
            peer.waiting.insert(sequence.get(), segment);
        }
        Ok(())
    }

    /// Applies what is complete, in any order that the dependencies allow.
    pub fn merge<P: Profile>(
        &mut self,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Vec<Trouble> {
        let devices: Vec<_> = self.peers.keys().copied().collect();
        let mut troubles = Vec::new();
        let mut progress = true;
        while progress {
            progress = false;
            for &device in &devices {
                loop {
                    match self.merge_next(device, vault, replica, batch, trace) {
                        Ok(true) => progress = true,
                        Ok(false) => break,
                        Err(error) => {
                            if let Some(peer) = self.peers.get_mut(&device) {
                                peer.held = true;
                                peer.waiting.clear();
                            }
                            troubles.push(Trouble { device, error });
                            break;
                        }
                    }
                }
            }
        }
        troubles
    }

    fn merge_next<P: Profile>(
        &mut self,
        device: DeviceId,
        vault: &VaultState<P>,
        replica: &mut Replica,
        batch: &mut Batch,
        trace: &mut Trace,
    ) -> Result<bool, Error> {
        let Some(peer) = self.peers.get_mut(&device) else {
            return Ok(false);
        };
        let applied = replica.log.frontier().point(&device);
        let last = applied.map_or(0, |point| point.sequence.get());
        // After starting over from a snapshot, older ones are left.
        peer.waiting.retain(|waiting, _| *waiting > last);
        let Some(sequence) = last.checked_add(1) else {
            return Ok(false);
        };
        match peer.prove(sequence, applied, trace)? {
            Proof::Done => (),
            Proof::Missing => return Ok(false),
            Proof::Forked => {
                replica.incomplete = true;
                return Ok(false);
            }
        }
        let Some(segment) = peer.waiting.remove(&sequence) else {
            return Ok(false);
        };
        if let Some((other, dep)) = replica.log.waits_for(&segment, &vault.chain) {
            peer.waiting.insert(sequence, segment);
            if other == vault.identity.device {
                replica.raise_floor(other, dep);
            }
            return if self.want(other, dep) {
                Ok(false)
            } else {
                Err(trace.error(ErrorCode::EngineDependency))
            };
        }
        let stage = replica.log.stage(segment, &vault.chain, trace.context)?;
        let stage = trace.take(stage);
        // Its own log too: this can be an older copy of the device.
        replica.commit(stage, false, batch, trace)?;
        Ok(true)
    }

    pub fn request<P: Profile>(
        &self,
        heads_only: bool,
        vault: &VaultState<P>,
        replica: &Replica,
        io: &mut Io,
    ) {
        let keys = vault.locator.keys();
        let applied = replica.log.frontier();
        for (&device, peer) in self.peers.iter().filter(|(_, peer)| !peer.held) {
            let route = vault.names().device(&device);
            let head = Purpose::Head(device);
            if peer.ask && !io.waits_for(head) {
                io.get(keys.device_head(route), head);
            }
            if heads_only {
                continue;
            }
            let Some(first) = applied.sequence(&device).checked_add(1) else {
                continue;
            };
            // A removed device's log has to be complete before any of it counts.
            let last = match peer.cutoff {
                Some(_) => peer.target,
                None => peer.target.min(first.saturating_add(WINDOW - 1)),
            };
            let mut asked = io
                .count(|purpose| matches!(purpose, Purpose::Segment(other, _) if *other == device))
                as u64;
            for sequence in (first..=last).filter_map(NonZeroU64::new) {
                let purpose = Purpose::Segment(device, sequence);
                if asked >= WINDOW {
                    break;
                }
                if !peer.waiting.contains_key(&sequence.get()) && !io.waits_for(purpose) {
                    io.get(keys.segment(route, sequence), purpose);
                    asked += 1;
                }
            }
        }
    }
}

impl Peer {
    /// The gap, unless a snapshot has led past it.
    fn gap_at(&self, next: u64) -> Option<OpenGap> {
        self.gap.filter(|open| open.gap.sequence.get() >= next)
    }

    /// Whoever was removed could have changed its log since. Only the one that
    /// leads to the cutoff counts. `next` comes after what is `applied`.
    fn prove(
        &mut self,
        next: u64,
        applied: Option<LogPoint>,
        trace: &Trace,
    ) -> Result<Proof, Error> {
        let Some(Some((last, digest))) = self.cutoff else {
            return Ok(Proof::Done);
        };
        let mut rest = next..=last.get();
        if self.proved || rest.is_empty() {
            return Ok(Proof::Done);
        }
        if rest.any(|sequence| !self.waiting.contains_key(&sequence)) {
            return Ok(Proof::Missing);
        }
        let mut expected = Some(digest);
        for segment in self.waiting.range(next..=last.get()).rev() {
            let (_, segment) = segment;
            if expected != Some(segment.digest) {
                return Err(trace.error(ErrorCode::EngineChainConflict));
            }
            expected = segment.previous;
        }
        if expected == applied.map(|point| point.digest) {
            self.proved = true;
            Ok(Proof::Done)
        } else if applied.is_some() {
            Ok(Proof::Forked)
        } else {
            Err(trace.error(ErrorCode::EngineChainConflict))
        }
    }
}

pub(crate) fn open_segment<P: Profile>(
    (device, sequence): (DeviceId, NonZeroU64),
    envelope: &[u8],
    vault: &VaultState<P>,
    replica: &Replica,
    trace: &Trace,
) -> Result<Segment, Error> {
    let route = vault.names().device(&device);
    let key = vault.locator.keys().segment(route, sequence);
    let (scope, record) = vault.open_signed(&device, &key, envelope, trace.context)?;
    let segment = segment::decode(&record, &scope, vault.profile.digest(envelope))
        .and_then(|segment| replica.check(&segment).map(|()| segment))
        .map_err(|code| trace.error(code))?;
    if (segment.device, segment.sequence) != (device, sequence) {
        return Err(trace.error(ErrorCode::ProtoBody));
    }
    Ok(segment)
}

pub(crate) fn open_head<P: Profile>(
    device: &DeviceId,
    envelope: &[u8],
    vault: &VaultState<P>,
    trace: &Trace,
) -> Result<DeviceHead, Error> {
    let key = vault
        .locator
        .keys()
        .device_head(vault.names().device(device));
    let (scope, record) = vault.open_signed(device, &key, envelope, trace.context)?;
    head::decode(&record, &scope)
        .ok()
        .filter(|head| head.device == *device)
        .ok_or_else(|| trace.error(ErrorCode::ProtoBody))
}

/// Seals this device's head.
pub(crate) fn seal_head<P: Profile>(
    head: &DeviceHead,
    vault: &VaultState<P>,
    trace: &Trace,
) -> Result<(ObjectKey, Vec<u8>), Error> {
    let key = vault
        .locator
        .keys()
        .device_head(vault.names().device(&head.device));
    let record = head::encode(&vault.locator.vault.scope(head.epoch), head);
    let sealed = vault.seal((&key, &VAULT_WIDE), &record, trace.context)?;
    Ok((key, sealed.envelope))
}
