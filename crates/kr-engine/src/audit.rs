use std::num::NonZeroU64;

use kr_crypto::profile::Profile;
use kr_proto::diagnostics::{
    ComponentId, Context, Entropy, Error, ErrorCode, Fingerprint, TraceId, Version,
};
use kr_proto::envelope::SIGNATURE_SIZE;

use crate::Digest;

const DAY_MS: u64 = 86_400_000;
const MAX_UUID_TIME: u64 = (1 << 48) - 1;
const UUID_RANDOM_MASK: u128 = (1 << 74) - 1;

pub trait Clock {
    fn utc_millis(&self) -> u64;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TimeSource {
    Client = 1,
    Server = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    Owner = 1,
    Admin = 2,
    Device = 3,
    Editor = 4,
    Commenter = 5,
    Reader = 6,
    TenantAuthority = 8,
    UserRecovery = 9,
    EscrowRecovery = 10,
}

impl Role {
    /// Whether this member syncs its own changes. Only writers count when
    /// segments are collected.
    pub fn can_write(self) -> bool {
        matches!(
            self,
            Self::Owner | Self::Admin | Self::Device | Self::Editor
        )
    }

    pub fn from_wire(value: u64) -> Result<Self, ErrorCode> {
        Ok(match value {
            1 => Self::Owner,
            2 => Self::Admin,
            3 => Self::Device,
            4 => Self::Editor,
            5 => Self::Commenter,
            6 => Self::Reader,
            8 => Self::TenantAuthority,
            9 => Self::UserRecovery,
            10 => Self::EscrowRecovery,
            _ => return Err(ErrorCode::ProtoUnsupported),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TenantId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrincipalId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub principal: Option<PrincipalId>,
    pub device: Option<Fingerprint>,
    pub role: Option<Role>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Vault(Fingerprint),
    Device(Fingerprint),
    Share(Fingerprint),
    Storage(Fingerprint),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    VaultCreate,
    DeviceAdd,
    DeviceRevoke,
    RoleChange,
    KeyRotate,
    PairingAttempt,
    RecoveryUse,
    PolicyChange,
    PolicyRefused,
    Export,
    StorageChange,
    AdminGc,
    RevocationGc,
    IntegrityQuarantine,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultCreate => "membership.vault.create",
            Self::DeviceAdd => "membership.device.add",
            Self::DeviceRevoke => "membership.device.revoke",
            Self::RoleChange => "membership.role.change",
            Self::KeyRotate => "membership.key.rotate",
            Self::PairingAttempt => "pairing.attempt",
            Self::RecoveryUse => "membership.recovery.use",
            Self::PolicyChange => "policy.change",
            Self::PolicyRefused => "policy.refused",
            Self::Export => "local.export",
            Self::StorageChange => "local.storage.change",
            Self::AdminGc => "gc.admin.collect",
            Self::RevocationGc => "gc.revocation.collect",
            Self::IntegrityQuarantine => "integrity.quarantine",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Outcome {
    Success = 1,
    Denied = 2,
    Failed = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipLink {
    pub epoch: NonZeroU64,
    pub record_digest: Digest,
}

/// Typed data supplied by one security-relevant emission point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditDraft {
    pub actor: Actor,
    pub target: Target,
    pub action: Action,
    pub outcome: Outcome,
    pub reason_code: Option<ErrorCode>,
    pub client_version: Version,
    pub ip_asn: Option<u32>,
    pub membership: Option<MembershipLink>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventId([u8; 16]);

impl EventId {
    pub fn from_wire(bytes: [u8; 16], context: Context) -> Result<Self, Error> {
        if bytes[6] >> 4 != 7 || bytes[8] >> 6 != 2 {
            return Err(context
                .in_component(ComponentId::Engine)
                .error(ErrorCode::AuditHead));
        }
        Ok(Self(bytes))
    }

    pub fn bytes(self) -> [u8; 16] {
        self.0
    }

    fn parts(self) -> (u64, u128) {
        let bytes = self.0;
        let time = u64::from_be_bytes([
            0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        ]);
        let a = u16::from_be_bytes([bytes[6] & 15, bytes[7]]);
        let b = u64::from_be_bytes([
            bytes[8] & 63,
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15],
        ]);
        (time, (u128::from(a) << 62) | u128::from(b))
    }

    fn next(
        previous: Option<Self>,
        now: u64,
        entropy: &mut impl Entropy,
        ctx: Context,
    ) -> Result<Self, Error> {
        let mut bytes = [0; 16];
        let (time, random) = match previous.map(Self::parts) {
            Some((time, random)) if time >= now => (
                time,
                random
                    .checked_add(1)
                    .filter(|n| *n <= UUID_RANDOM_MASK)
                    .ok_or_else(|| ctx.error(ErrorCode::AuditLimit))?,
            ),
            _ => {
                if !entropy.fill(&mut bytes) {
                    return Err(ctx.error(ErrorCode::TraceEntropy));
                }
                (now, u128::from_be_bytes(bytes) & UUID_RANDOM_MASK)
            }
        };
        bytes[..6].copy_from_slice(&time.to_be_bytes()[2..]);
        bytes[6..8].copy_from_slice(&(((random >> 62) as u16) | 0x7000).to_be_bytes());
        bytes[8..].copy_from_slice(&((random as u64 & ((1 << 62) - 1)) | (2 << 62)).to_be_bytes());
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub schema_version: u8,
    pub event_id: EventId,
    pub prev_event_hash: Digest,
    pub time: u64,
    pub time_source: TimeSource,
    pub tenant_id: TenantId,
    pub producer: Fingerprint,
    pub trace_id: TraceId,
    pub sequence: NonZeroU64,
    pub fields: AuditDraft,
}

impl AuditEvent {
    pub fn exact_bytes(&self) -> Vec<u8> {
        let mut bytes = b"Krypton audit event v1\0".to_vec();
        bytes.push(self.schema_version);
        bytes.extend(self.event_id.0);
        bytes.extend(self.prev_event_hash);
        bytes.extend(self.time.to_be_bytes());
        bytes.push(self.time_source as u8);
        bytes.extend(self.tenant_id.0);
        bytes.extend(self.producer.0);
        bytes.extend(self.sequence.get().to_be_bytes());
        optional(&mut bytes, self.fields.actor.principal.map(|id| id.0));
        optional(&mut bytes, self.fields.actor.device.map(|id| id.0));
        bytes.push(self.fields.actor.role.map_or(0, |role| role as u8));
        let (tag, target) = match self.fields.target {
            Target::Vault(id) => (1, id),
            Target::Device(id) => (2, id),
            Target::Share(id) => (3, id),
            Target::Storage(id) => (4, id),
        };
        bytes.push(tag);
        bytes.extend(target.0);
        label(&mut bytes, self.fields.action.as_str());
        bytes.push(self.fields.outcome as u8);
        label(
            &mut bytes,
            self.fields.reason_code.map_or("", ErrorCode::as_str),
        );
        bytes.extend(self.trace_id.0);
        let Version(a, b, c, d) = self.fields.client_version;
        for part in [a, b, c, d] {
            bytes.extend(part.to_be_bytes());
        }
        optional(&mut bytes, self.fields.ip_asn.map(u32::to_be_bytes));
        optional(
            &mut bytes,
            self.fields
                .membership
                .map(|link| link.epoch.get().to_be_bytes()),
        );
        if let Some(link) = self.fields.membership {
            bytes.extend(link.record_digest);
        }
        bytes
    }
}

fn optional<const N: usize>(output: &mut Vec<u8>, value: Option<[u8; N]>) {
    output.push(u8::from(value.is_some()));
    if let Some(value) = value {
        output.extend(value);
    }
}

fn label(output: &mut Vec<u8>, value: &'static str) {
    output.push(value.len() as u8);
    output.extend(value.as_bytes());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointHead {
    pub tenant_id: TenantId,
    pub producer: Fingerprint,
    pub sequence: NonZeroU64,
    pub event_id: EventId,
    pub event_hash: Digest,
    pub time: u64,
}

impl CheckpointHead {
    pub fn signing_input(&self) -> Vec<u8> {
        let mut bytes = b"Krypton audit checkpoint v1\0".to_vec();
        bytes.extend(self.tenant_id.0);
        bytes.extend(self.producer.0);
        bytes.extend(self.sequence.get().to_be_bytes());
        bytes.extend(self.event_id.0);
        bytes.extend(self.event_hash);
        bytes.extend(self.time.to_be_bytes());
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub head: CheckpointHead,
    pub signature: [u8; SIGNATURE_SIZE],
}

impl Checkpoint {
    pub fn verify(
        &self,
        exact_input: &[u8],
        key: &[u8],
        profile: &impl Profile,
        context: Context,
    ) -> Result<(), Error> {
        if exact_input != self.head.signing_input() {
            return Err(context
                .in_component(ComponentId::Engine)
                .error(ErrorCode::AuditHead));
        }
        if profile.verify(key, &[exact_input], &self.signature) {
            Ok(())
        } else {
            Err(context
                .in_component(ComponentId::Engine)
                .error(ErrorCode::ProtoBadSignature))
        }
    }
}

/// The sink compares the expected predecessor and persists the append and its
/// checkpoint together. Identical retries are idempotent after an ambiguous I/O failure.
pub trait AuditSink {
    fn append(
        &mut self,
        record: &AuditEvent,
        digest: Digest,
        checkpoint: Option<&Checkpoint>,
        context: Context,
    ) -> Result<(), Error>;

    fn checkpoint(&mut self, checkpoint: &Checkpoint, context: Context) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChainState {
    pub latest: Option<CheckpointHead>,
    pub last_signed: Option<CheckpointHead>,
    pub unsigned_since: Option<u64>,
}

pub struct AuditChain {
    tenant_id: TenantId,
    producer: Fingerprint,
    time_source: TimeSource,
    state: ChainState,
}

pub struct PreparedAudit {
    base: ChainState,
    record: AuditEvent,
    head: CheckpointHead,
    checkpoint: Option<Checkpoint>,
}

pub struct AuditKeys<'a, C: Profile> {
    pub crypto: &'a C,
    pub signing_key: &'a C::SigningKey,
}

impl<C: Profile> AuditKeys<'_, C> {
    fn sign(&self, head: CheckpointHead, context: Context) -> Result<Checkpoint, Error> {
        let signature = self
            .crypto
            .sign(self.signing_key, &[&head.signing_input()], context)?;
        Ok(Checkpoint { head, signature })
    }
}

pub struct AuditSources<'a, C: Profile, E: Entropy> {
    pub clock: &'a dyn Clock,
    pub entropy: &'a mut E,
    pub keys: AuditKeys<'a, C>,
}

impl AuditChain {
    pub fn restore(
        tenant_id: TenantId,
        producer: Fingerprint,
        time_source: TimeSource,
        state: ChainState,
        context: Context,
    ) -> Result<Self, Error> {
        let context = context.in_component(ComponentId::Engine);
        let matches_producer =
            |head: CheckpointHead| head.tenant_id == tenant_id && head.producer == producer;
        if state.latest.is_some_and(|head| !matches_producer(head))
            || state.last_signed.is_some_and(|signed| {
                !matches_producer(signed)
                    || state.latest.is_none_or(|head| {
                        signed.sequence > head.sequence
                            || (signed.sequence == head.sequence
                                && (signed.event_hash != head.event_hash
                                    || signed.event_id != head.event_id))
                    })
            })
            || state.unsigned_since.is_some()
                != (state.latest.is_some()
                    && state.latest.map(|head| head.sequence)
                        != state.last_signed.map(|head| head.sequence))
        {
            return Err(context.error(ErrorCode::AuditHead));
        }
        Ok(Self {
            tenant_id,
            producer,
            time_source,
            state,
        })
    }

    pub fn state(&self) -> ChainState {
        self.state
    }

    pub fn prepare<C: Profile, E: Entropy>(
        &self,
        draft: AuditDraft,
        sources: &mut AuditSources<'_, C, E>,
        context: Context,
    ) -> Result<PreparedAudit, Error> {
        let context = context.in_component(ComponentId::Engine);
        let time = sources.clock.utc_millis();
        if time > MAX_UUID_TIME {
            return Err(context.error(ErrorCode::AuditClock));
        }
        let membership_action = matches!(
            draft.action,
            Action::VaultCreate
                | Action::DeviceAdd
                | Action::DeviceRevoke
                | Action::RoleChange
                | Action::KeyRotate
                | Action::RecoveryUse
        );
        if (draft.outcome == Outcome::Success) == draft.reason_code.is_some()
            || !context.trace.is_valid()
            || (self.time_source == TimeSource::Client && draft.ip_asn.is_some())
            || (draft.membership.is_some()
                && (!membership_action || draft.outcome != Outcome::Success))
            || (membership_action
                && draft.outcome == Outcome::Success
                && draft.membership.is_none())
            || (draft.action == Action::RecoveryUse
                && draft.outcome == Outcome::Success
                && (draft.actor.role != Some(Role::UserRecovery)
                    || !matches!(draft.target, Target::Device(_))))
        {
            return Err(context.error(ErrorCode::AuditRecord));
        }
        let previous = self.state.latest;
        let sequence = previous
            .map_or(Some(NonZeroU64::MIN), |head| head.sequence.checked_add(1))
            .ok_or_else(|| context.error(ErrorCode::AuditLimit))?;
        let event_id = EventId::next(
            previous.map(|head| head.event_id),
            time,
            sources.entropy,
            context,
        )?;
        let record = AuditEvent {
            schema_version: 1,
            event_id,
            prev_event_hash: previous.map_or([0; 32], |head| head.event_hash),
            time,
            time_source: self.time_source,
            tenant_id: self.tenant_id,
            producer: self.producer,
            trace_id: context.trace.trace_id,
            sequence,
            fields: draft,
        };
        let head = CheckpointHead {
            tenant_id: self.tenant_id,
            producer: self.producer,
            sequence,
            event_id,
            event_hash: sources.keys.crypto.digest(&record.exact_bytes()),
            time,
        };
        let checkpoint = if self.due(head, time) {
            Some(sources.keys.sign(head, context)?)
        } else {
            None
        };
        Ok(PreparedAudit {
            base: self.state,
            record,
            head,
            checkpoint,
        })
    }

    pub fn commit(
        &mut self,
        prepared: &PreparedAudit,
        sink: &mut impl AuditSink,
        context: Context,
    ) -> Result<(), Error> {
        let context = context.in_component(ComponentId::Engine);
        if self.state != prepared.base
            || self.producer != prepared.head.producer
            || self.tenant_id != prepared.head.tenant_id
        {
            return Err(context.error(ErrorCode::AuditHead));
        }
        sink.append(
            &prepared.record,
            prepared.head.event_hash,
            prepared.checkpoint.as_ref(),
            context,
        )?;
        self.state.latest = Some(prepared.head);
        if let Some(checkpoint) = prepared.checkpoint {
            self.state.last_signed = Some(checkpoint.head);
            self.state.unsigned_since = None;
        } else if self.state.unsigned_since.is_none() {
            self.state.unsigned_since = Some(prepared.record.time);
        }
        Ok(())
    }

    pub fn checkpoint_if_due<C: Profile>(
        &mut self,
        clock: &dyn Clock,
        keys: &AuditKeys<'_, C>,
        sink: &mut impl AuditSink,
        context: Context,
    ) -> Result<bool, Error> {
        let context = context.in_component(ComponentId::Engine);
        let now = clock.utc_millis();
        if now > MAX_UUID_TIME {
            return Err(context.error(ErrorCode::AuditClock));
        }
        let Some(mut head) = self.state.latest.filter(|head| self.due(*head, now)) else {
            return Ok(false);
        };
        head.time = now;
        let checkpoint = keys.sign(head, context)?;
        sink.checkpoint(&checkpoint, context)?;
        self.state.last_signed = Some(head);
        self.state.unsigned_since = None;
        Ok(true)
    }

    fn due(&self, head: CheckpointHead, now: u64) -> bool {
        if let Some(signed) = self.state.last_signed {
            let count = head.sequence.get() - signed.sequence.get();
            return count >= 256 || (count > 0 && now.saturating_sub(signed.time) >= DAY_MS);
        }
        let first_time = self.state.unsigned_since.unwrap_or(head.time);
        head.sequence.get() >= 256 || now.saturating_sub(first_time) >= DAY_MS
    }
}
