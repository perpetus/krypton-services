//! Shared, content-free observability contracts for core crates and hosts.
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorClass {
    Transient,
    Conflict,
    Integrity,
    Auth,
    Quota,
    Policy,
    Unsupported,
    Bug,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    ProtoSize,
    ProtoFraming,
    ProtoUnsupported,
    ProtoScope,
    ProtoBadSignature,
    ProtoAuthentication,
    ProtoBody,
    CryptoKey,
    CryptoInput,
    CryptoUnavailable,
    TraceEntropy,
    TraceParent,
    EngineChainGap,
    EngineChainConflict,
    EngineInvalidOp,
    EngineDependency,
    EngineStaleStage,
    EngineSnapshotCut,
    AuthDenied,
    AuthRevoked,
    PolicyDenied,
    QuotaExceeded,
    FeaturePosition,
    FeaturePositionExhausted,
    FeatureConflict,
    StorePrecondition,
    StoreSize,
    StoreUnsafe,
    StoreUnsupported,
    StorePermission,
    StoreBusy,
    StoreIo,
    AuditClock,
    AuditRecord,
    AuditHead,
    AuditLimit,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtoSize => "proto.size",
            Self::ProtoFraming => "proto.framing",
            Self::ProtoUnsupported => "proto.unsupported",
            Self::ProtoScope => "proto.scope",
            Self::ProtoBadSignature => "proto.bad_signature",
            Self::ProtoAuthentication => "proto.authentication",
            Self::ProtoBody => "proto.body",
            Self::CryptoKey => "crypto.key",
            Self::CryptoInput => "crypto.input",
            Self::CryptoUnavailable => "crypto.unavailable",
            Self::TraceEntropy => "trace.entropy",
            Self::TraceParent => "trace.parent",
            Self::EngineChainGap => "engine.chain_gap",
            Self::EngineChainConflict => "engine.chain_conflict",
            Self::EngineInvalidOp => "engine.invalid_op",
            Self::EngineDependency => "engine.missing_dependency",
            Self::EngineStaleStage => "engine.stale_stage",
            Self::EngineSnapshotCut => "engine.snapshot_cut",
            Self::AuthDenied => "auth.denied",
            Self::AuthRevoked => "auth.revoked",
            Self::PolicyDenied => "policy.denied",
            Self::QuotaExceeded => "quota.exceeded",
            Self::FeaturePosition => "feature.position",
            Self::FeaturePositionExhausted => "feature.position_exhausted",
            Self::FeatureConflict => "feature.conflict",
            Self::StorePrecondition => "store.precondition_failed",
            Self::StoreSize => "store.size",
            Self::StoreUnsafe => "store.unsafe_path",
            Self::StoreUnsupported => "store.unsupported",
            Self::StorePermission => "store.permission",
            Self::StoreBusy => "store.busy",
            Self::StoreIo => "store.io",
            Self::AuditClock => "audit.clock",
            Self::AuditRecord => "audit.record",
            Self::AuditHead => "audit.head",
            Self::AuditLimit => "audit.limit",
        }
    }

    pub const fn class(self) -> ErrorClass {
        match self {
            Self::TraceEntropy
            | Self::EngineChainGap
            | Self::EngineDependency
            | Self::StoreBusy
            | Self::StoreIo => ErrorClass::Transient,
            Self::EngineStaleStage
            | Self::EngineSnapshotCut
            | Self::FeaturePositionExhausted
            | Self::StorePrecondition => ErrorClass::Conflict,
            Self::ProtoSize
            | Self::ProtoFraming
            | Self::ProtoScope
            | Self::ProtoBadSignature
            | Self::ProtoAuthentication
            | Self::ProtoBody
            | Self::TraceParent
            | Self::EngineChainConflict
            | Self::EngineInvalidOp
            | Self::FeaturePosition
            | Self::FeatureConflict
            | Self::StoreSize
            | Self::AuditHead => ErrorClass::Integrity,
            Self::CryptoKey | Self::AuthDenied | Self::AuthRevoked | Self::StorePermission => {
                ErrorClass::Auth
            }
            Self::QuotaExceeded => ErrorClass::Quota,
            Self::PolicyDenied | Self::StoreUnsafe => ErrorClass::Policy,
            Self::ProtoUnsupported | Self::CryptoUnavailable | Self::StoreUnsupported => {
                ErrorClass::Unsupported
            }
            Self::CryptoInput | Self::AuditClock | Self::AuditRecord | Self::AuditLimit => {
                ErrorClass::Bug
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentId {
    Proto,
    Crypto,
    Engine,
    Features,
    Client,
    StoreFolder,
    Host,
}
impl ComponentId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proto => "kr-proto",
            Self::Crypto => "kr-crypto",
            Self::Engine => "kr-engine",
            Self::Features => "kr-features",
            Self::Client => "kr-client",
            Self::StoreFolder => "store-folder",
            Self::Host => "host",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version(pub u16, pub u16, pub u16, pub u16);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Component {
    pub id: ComponentId,
    pub version: Version,
}
impl Component {
    pub const fn s1(id: ComponentId) -> Self {
        Self {
            id,
            version: Version(0, 1, 0, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Fingerprint(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coordinate {
    Sequence(NonZeroU64),
    Epoch(NonZeroU64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub trace: TraceContext,
    pub component: Component,
    pub object: Option<Fingerprint>,
    pub device: Option<Fingerprint>,
    pub coordinate: Option<Coordinate>,
    pub attempt: NonZeroU32,
}

impl Context {
    pub fn new(trace: TraceContext, component: Component) -> Self {
        Self {
            trace,
            component,
            object: None,
            device: None,
            coordinate: None,
            attempt: NonZeroU32::MIN,
        }
    }
    pub fn at(self, coordinate: Coordinate) -> Self {
        Self {
            coordinate: Some(coordinate),
            ..self
        }
    }
    pub fn in_component(self, id: ComponentId) -> Self {
        Self {
            component: Component::s1(id),
            ..self
        }
    }
    pub fn error(self, code: ErrorCode) -> Error {
        Error {
            code,
            context: self,
            causes: [None; 4],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    pub code: ErrorCode,
    pub context: Context,
    causes: [Option<ErrorCode>; 4],
}

impl Error {
    pub fn class(&self) -> ErrorClass {
        self.code.class()
    }
    pub fn caused_by(mut self, code: ErrorCode) -> Self {
        if let Some(slot) = self.causes.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(code);
        }
        self
    }

    pub fn causes(&self) -> impl Iterator<Item = ErrorCode> + '_ {
        self.causes.iter().flatten().copied()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
        writer.write_str(self.code.as_str())
    }
}
impl std::error::Error for Error {}

pub trait Entropy {
    /// Fill every output byte with independently generated entropy on success.
    fn fill(&mut self, output: &mut [u8]) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanId(pub [u8; 8]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceContext {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub flags: u8,
}

impl TraceContext {
    pub const UNAVAILABLE: Self = Self {
        trace_id: TraceId([0; 16]),
        span_id: SpanId([0; 8]),
        flags: 0,
    };

    pub fn root(entropy: &mut impl Entropy, sampled: bool) -> Result<Self, Error> {
        let mut trace = [0; 16];
        if !entropy.fill(&mut trace) || trace == [0; 16] {
            return Err(Self::UNAVAILABLE.host().error(ErrorCode::TraceEntropy));
        }
        Self {
            trace_id: TraceId(trace),
            flags: u8::from(sampled),
            ..Self::UNAVAILABLE
        }
        .child(entropy)
    }

    pub fn child(self, entropy: &mut impl Entropy) -> Result<Self, Error> {
        let mut span = [0; 8];
        if !entropy.fill(&mut span) || span == [0; 8] || self.trace_id.0 == [0; 16] {
            return Err(self.host().error(ErrorCode::TraceEntropy));
        }
        Ok(Self {
            span_id: SpanId(span),
            ..self
        })
    }

    pub fn is_valid(self) -> bool {
        self.trace_id.0 != [0; 16] && self.span_id.0 != [0; 8]
    }

    pub fn parse_traceparent(value: &str) -> Result<Self, Error> {
        let value = value.as_bytes();
        let error = Self::UNAVAILABLE.host().error(ErrorCode::TraceParent);
        if value.len() != 55 || &value[..3] != b"00-" || value[35] != b'-' || value[52] != b'-' {
            return Err(error);
        }
        let trace = Self {
            trace_id: TraceId(hex(&value[3..35]).ok_or(error)?),
            span_id: SpanId(hex(&value[36..52]).ok_or(error)?),
            flags: hex::<1>(&value[53..]).ok_or(error)?[0],
        };
        if !trace.is_valid() {
            return Err(error);
        }
        Ok(trace)
    }

    pub fn traceparent(self) -> Option<impl fmt::Display> {
        self.is_valid().then_some(TraceParent(self))
    }

    fn host(self) -> Context {
        Context::new(self, Component::s1(ComponentId::Host))
    }
}

struct TraceParent(TraceContext);
impl fmt::Display for TraceParent {
    fn fmt(&self, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
        writer.write_str("00-")?;
        for byte in self.0.trace_id.0 {
            write!(writer, "{byte:02x}")?;
        }
        writer.write_str("-")?;
        for byte in self.0.span_id.0 {
            write!(writer, "{byte:02x}")?;
        }
        write!(writer, "-{:02x}", self.0.flags)
    }
}

fn hex<const N: usize>(input: &[u8]) -> Option<[u8; N]> {
    fn digit(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            _ => None,
        }
    }
    let mut output = [0; N];
    let (pairs, remainder) = input.as_chunks::<2>();
    if pairs.len() != N || !remainder.is_empty() {
        return None;
    }
    for (out, pair) in output.iter_mut().zip(pairs) {
        *out = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(output)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventName {
    HeadObserved,
    SegmentStaged,
    SegmentCommitted,
    MembershipStaged,
    MembershipCommitted,
    SnapshotCommitted,
    GcEvaluated,
    ChunkPlanCreated,
    ChunkGcEvaluated,
    StoreRead,
    StoreWrite,
    StoreDelete,
    OperationFailed,
}

impl EventName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeadObserved => "engine.head.observed",
            Self::SegmentStaged => "engine.segment.staged",
            Self::SegmentCommitted => "engine.segment.committed",
            Self::MembershipStaged => "engine.membership.staged",
            Self::MembershipCommitted => "engine.membership.committed",
            Self::SnapshotCommitted => "engine.snapshot.committed",
            Self::GcEvaluated => "engine.gc.evaluated",
            Self::ChunkPlanCreated => "engine.chunk_plan.created",
            Self::ChunkGcEvaluated => "engine.chunk_gc.evaluated",
            Self::StoreRead => "store.object.read",
            Self::StoreWrite => "store.object.written",
            Self::StoreDelete => "store.object.deleted",
            Self::OperationFailed => "operation.failed",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventFields {
    pub count: Option<u64>,
    pub bytes: Option<u64>,
    pub sequences: Option<(u64, u64)>,
    pub frontier_devices: Option<u64>,
    /// Digest of authenticated sealed bytes or a scoped redaction digest.
    pub digest: Option<crate::Digest>,
    pub code: Option<ErrorCode>,
    pub causes: [Option<ErrorCode>; 4],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    pub level: Level,
    pub name: EventName,
    pub context: Context,
    pub fields: EventFields,
}

impl From<&Error> for Event {
    fn from(error: &Error) -> Self {
        Self {
            level: match error.class() {
                ErrorClass::Integrity | ErrorClass::Bug => Level::Error,
                _ => Level::Warning,
            },
            name: EventName::OperationFailed,
            context: error.context,
            fields: EventFields {
                code: Some(error.code),
                causes: error.causes,
                ..EventFields::default()
            },
        }
    }
}

pub struct Step<T> {
    pub value: T,
    pub event: Event,
}

impl<T> Step<T> {
    pub fn new(value: T, context: Context, name: EventName, fields: EventFields) -> Self {
        Self {
            value,
            event: Event {
                level: Level::Info,
                name,
                context,
                fields,
            },
        }
    }
}

pub trait EventSink {
    fn record(&mut self, event: &Event);
}
