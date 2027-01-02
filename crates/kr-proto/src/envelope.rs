use std::num::NonZeroU64;

use crate::diagnostics::{ComponentId, Context, Error, ErrorCode};
use crate::layout::{KeyKind, ObjectKey};
use crate::scope::Scope;

const MAGIC: &[u8; 4] = b"KRSO";
const SIGNATURE_DOMAIN: &[u8] = b"Krypton sync signature v1\0";
const AEAD_DOMAIN: &[u8] = b"Krypton sync AEAD v1\0";
pub const HEADER_SIZE: usize = 24;
pub const SIGNATURE_SIZE: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ObjectKind {
    Segment = 1,
    DeviceHead = 2,
    Snapshot = 3,
    Membership = 4,
}

impl ObjectKind {
    const fn major(self) -> u8 {
        match self {
            Self::Membership => 2,
            _ => 1,
        }
    }

    pub const fn max_body(self) -> usize {
        match self {
            Self::Segment => 1024 * 1024,
            Self::DeviceHead => 64 * 1024,
            Self::Snapshot => 16 * 1024 * 1024,
            Self::Membership => 16 * 1024 * 1024,
        }
    }

    /// The largest envelope of this kind, for bounding a download.
    pub const fn max_envelope(self) -> usize {
        HEADER_SIZE + self.max_body() + SIGNATURE_SIZE
    }

    /// The kind of object stored under a key, if it uses this envelope.
    pub const fn at(key: KeyKind) -> Option<Self> {
        match key {
            KeyKind::Segment => Some(Self::Segment),
            KeyKind::DeviceHead => Some(Self::DeviceHead),
            KeyKind::Snapshot => Some(Self::Snapshot),
            KeyKind::Membership => Some(Self::Membership),
            _ => None,
        }
    }

    const fn from_wire(value: u8) -> Result<Self, ErrorCode> {
        Ok(match value {
            1 => Self::Segment,
            2 => Self::DeviceHead,
            3 => Self::Snapshot,
            4 => Self::Membership,
            _ => return Err(ErrorCode::ProtoUnsupported),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProfileId {
    Modern1 = 1,
    Fips1 = 2,
}

impl ProfileId {
    pub(crate) const fn from_wire(value: u8) -> Result<Self, ErrorCode> {
        match value {
            1 => Ok(Self::Modern1),
            2 => Ok(Self::Fips1),
            _ => Err(ErrorCode::ProtoUnsupported),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VaultFlags {
    PersonalNoEscrow = 1,
    ManagedTenant = 2,
}

impl VaultFlags {
    pub(crate) const fn from_wire(value: u8) -> Result<Self, ErrorCode> {
        match value {
            1 => Ok(Self::PersonalNoEscrow),
            2 => Ok(Self::ManagedTenant),
            _ => Err(ErrorCode::ProtoUnsupported),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    kind: ObjectKind,
    profile: ProfileId,
    epoch: NonZeroU64,
    body_size: u32,
}

impl Header {
    /// The header for a sealed body stored at `key`.
    pub fn new(
        object: &ObjectContext<'_>,
        body_size: usize,
        context: Context,
    ) -> Result<Self, Error> {
        ObjectKind::at(object.key.kind())
            .ok_or(ErrorCode::ProtoScope)
            .and_then(|kind| {
                Self::bounded(kind, object.scope.profile, object.scope.epoch, body_size)
            })
            .map_err(|code| context.in_component(ComponentId::Proto).error(code))
    }

    fn bounded(
        kind: ObjectKind,
        profile: ProfileId,
        epoch: NonZeroU64,
        body_size: usize,
    ) -> Result<Self, ErrorCode> {
        if body_size == 0 || body_size > kind.max_body() {
            return Err(ErrorCode::ProtoSize);
        }
        Ok(Self {
            kind,
            profile,
            epoch,
            body_size: body_size as u32,
        })
    }

    pub fn kind(self) -> ObjectKind {
        self.kind
    }

    pub fn profile(self) -> ProfileId {
        self.profile
    }

    /// The membership epoch whose key sealed the body. Until the signature is
    /// verified it only says which epoch's members and key to try.
    pub fn epoch(self) -> NonZeroU64 {
        self.epoch
    }

    pub fn encode(self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0; HEADER_SIZE];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = self.kind.major();
        bytes[6] = self.kind as u8;
        bytes[7] = self.profile as u8;
        bytes[8] = 1; // Protobuf within the authenticated body.
        bytes[12..16].copy_from_slice(&self.body_size.to_be_bytes());
        bytes[16..].copy_from_slice(&self.epoch.get().to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8; HEADER_SIZE]) -> Result<Self, ErrorCode> {
        if &bytes[..4] != MAGIC {
            return Err(ErrorCode::ProtoFraming);
        }
        let kind = ObjectKind::from_wire(bytes[6])?;
        if bytes[4] != kind.major() || bytes[5] != 0 || bytes[8] != 1 || bytes[9..12] != [0; 3] {
            return Err(ErrorCode::ProtoUnsupported);
        }
        let number = |range: std::ops::Range<usize>| {
            bytes[range]
                .iter()
                .fold(0, |value, &byte| value << 8 | u64::from(byte))
        };
        Self::bounded(
            kind,
            ProfileId::from_wire(bytes[7])?,
            NonZeroU64::new(number(16..24)).ok_or(ErrorCode::ProtoFraming)?,
            number(12..16) as usize,
        )
    }
}

/// Expected scope comes from trusted vault state and the exact requested key.
pub struct ObjectContext<'a> {
    pub scope: Scope,
    pub key: &'a ObjectKey,
}

impl ObjectContext<'_> {
    fn binding(
        &self,
        domain: &[u8],
        header: Header,
        exact_header: &[u8],
        diagnostics: Context,
    ) -> Result<Vec<u8>, Error> {
        let diagnostics = diagnostics.in_component(ComponentId::Proto);
        let scope = &self.scope;
        if header.profile != scope.profile
            || header.epoch != scope.epoch
            || ObjectKind::at(self.key.kind()) != Some(header.kind)
        {
            return Err(diagnostics.error(ErrorCode::ProtoScope));
        }
        let key = self.key.as_str().as_bytes();
        let key_size =
            u16::try_from(key.len()).map_err(|_| diagnostics.error(ErrorCode::ProtoSize))?;
        let mut bytes = Vec::with_capacity(domain.len() + 76 + key.len() + HEADER_SIZE);
        bytes.extend_from_slice(domain);
        scope.bind(&mut bytes);
        bytes.push(header.kind as u8);
        bytes.extend_from_slice(&key_size.to_be_bytes());
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(exact_header);
        Ok(bytes)
    }

    pub fn associated_data(&self, header: Header, diagnostics: Context) -> Result<Vec<u8>, Error> {
        self.binding(AEAD_DOMAIN, header, &header.encode(), diagnostics)
    }

    pub fn signing_prefix(&self, header: Header, diagnostics: Context) -> Result<Vec<u8>, Error> {
        self.binding(SIGNATURE_DOMAIN, header, &header.encode(), diagnostics)
    }
}

pub trait SignatureVerifier {
    /// Verify the exact concatenation of `input` without coalescing it. Use the
    /// authorized signing key and the unchanged profile signature algorithm.
    fn verify(&self, profile: ProfileId, input: &[&[u8]], signature: &[u8; SIGNATURE_SIZE])
    -> bool;
}

pub trait BodyOpener {
    /// Authenticate the full input before returning any plaintext.
    fn open(&self, profile: ProfileId, associated_data: &[u8], sealed: &[u8]) -> Option<Vec<u8>>;
}

/// An untrusted envelope. Only its fixed framing can be inspected.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    header: Header,
    wire: &'a [u8],
}

impl<'a> Envelope<'a> {
    pub fn inspect(wire: &'a [u8], context: Context) -> Result<Self, Error> {
        let context = context.in_component(ComponentId::Proto);
        let prefix = wire
            .first_chunk::<HEADER_SIZE>()
            .ok_or_else(|| context.error(ErrorCode::ProtoSize))?;
        let header = Header::decode(prefix).map_err(|code| context.error(code))?;
        if wire.len() != HEADER_SIZE + header.body_size as usize + SIGNATURE_SIZE {
            return Err(context.error(ErrorCode::ProtoSize));
        }
        Ok(Self { header, wire })
    }

    pub fn header(&self) -> Header {
        self.header
    }

    /// Accepts the bytes without their signature, for a caller that has matched
    /// their digest with one that a verified record states.
    pub fn pinned(
        self,
        context: &ObjectContext<'_>,
        diagnostics: Context,
    ) -> Result<VerifiedEnvelope<'a>, Error> {
        Ok(VerifiedEnvelope {
            header: self.header,
            wire: self.wire,
            associated_data: context.binding(
                AEAD_DOMAIN,
                self.header,
                &self.wire[..HEADER_SIZE],
                diagnostics,
            )?,
        })
    }

    pub fn verify(
        &self,
        context: &ObjectContext<'_>,
        verifier: &impl SignatureVerifier,
        diagnostics: Context,
    ) -> Result<VerifiedEnvelope<'a>, Error> {
        let diagnostics = diagnostics.in_component(ComponentId::Proto);
        let end = self.wire.len() - SIGNATURE_SIZE;
        let sealed = &self.wire[HEADER_SIZE..end];
        let proof = self.wire[end..]
            .try_into()
            .map_err(|_| diagnostics.error(ErrorCode::ProtoFraming))?;
        let exact_header = &self.wire[..HEADER_SIZE];
        let prefix = context.binding(SIGNATURE_DOMAIN, self.header, exact_header, diagnostics)?;
        if !verifier.verify(self.header.profile, &[&prefix, sealed], proof) {
            return Err(diagnostics.error(ErrorCode::ProtoBadSignature));
        }
        self.pinned(context, diagnostics)
    }
}

pub struct VerifiedEnvelope<'a> {
    header: Header,
    wire: &'a [u8],
    associated_data: Vec<u8>,
}

impl<'a> VerifiedEnvelope<'a> {
    pub fn header(&self) -> Header {
        self.header
    }

    pub fn wire_bytes(&self) -> &'a [u8] {
        self.wire
    }

    pub fn sealed_body(&self) -> &'a [u8] {
        &self.wire[HEADER_SIZE..self.wire.len() - SIGNATURE_SIZE]
    }

    pub fn associated_data(&self) -> &[u8] {
        &self.associated_data
    }

    pub fn open(
        &self,
        opener: &impl BodyOpener,
        context: Context,
    ) -> Result<crate::codec::AuthenticatedBody, Error> {
        self.open_part(self.sealed_body(), opener, context)
    }

    /// Opens a record that shares the body with other parts. The signature
    /// already covers all of them.
    pub fn open_part(
        &self,
        sealed: &[u8],
        opener: &impl BodyOpener,
        context: Context,
    ) -> Result<crate::codec::AuthenticatedBody, Error> {
        let context = context.in_component(ComponentId::Proto);
        let bytes = opener
            .open(self.header.profile, &self.associated_data, sealed)
            .ok_or_else(|| context.error(ErrorCode::ProtoAuthentication))?;
        if bytes.is_empty() || bytes.len() > self.header.kind.max_body() {
            return Err(context.error(ErrorCode::ProtoSize));
        }
        Ok(crate::codec::AuthenticatedBody::new(
            self.header.kind,
            bytes,
        ))
    }
}
