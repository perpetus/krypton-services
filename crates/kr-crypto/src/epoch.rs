//! The body of a membership object: the epoch key wrapped for every member,
//! then the record sealed under that key. One write publishes the whole epoch.
//!
//! `count: u16 ‖ count × (device route ‖ wrapped key) ‖ sealed record`

use std::collections::BTreeMap;

use kr_proto::codec::AuthenticatedBody;
use kr_proto::diagnostics::{ComponentId, Context, Error, ErrorCode};
use kr_proto::envelope::{Header, ObjectContext, ObjectKind, VerifiedEnvelope};
use kr_proto::layout::Route;
use kr_proto::scope::Scope;

use crate::object::{Opener, SealedObject, finish, object_key};
use crate::profile::Profile;
use crate::secret::Secret;

const WRAP_DOMAIN: &[u8] = b"Krypton sync key wrap v1\0";
const COUNT_SIZE: usize = 2;
const ROUTE_SIZE: usize = 16;

/// What a new epoch is made of.
pub struct Epoch<'a> {
    pub key: &'a Secret,
    /// The vault-wide key derived from `key`.
    pub vault_key: &'a Secret,
    /// Each member's device route and KEM public key.
    pub members: BTreeMap<Route, &'a [u8]>,
    pub record: &'a [u8],
}

pub fn seal<P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    epoch: &Epoch<'_>,
    signer: &P::SigningKey,
    context: Context,
) -> Result<SealedObject, Error> {
    let Epoch {
        members, record, ..
    } = epoch;
    let count = u16::try_from(members.len()).map_err(|_| context.error(ErrorCode::CryptoInput))?;
    let wraps = COUNT_SIZE + members.len() * (ROUTE_SIZE + P::WRAPPED_SIZE);
    let header = Header::new(object, wraps + record.len() + P::SEAL_OVERHEAD, context)?;
    let mut body = Vec::with_capacity(wraps + record.len() + P::SEAL_OVERHEAD);
    body.extend_from_slice(&count.to_be_bytes());
    for (route, public_key) in members {
        body.extend_from_slice(route);
        body.extend(profile.wrap(
            public_key,
            &wrap_context(&object.scope, route),
            epoch.key,
            context,
        )?);
    }
    let key = object_key(
        profile,
        epoch.vault_key,
        ObjectKind::Membership,
        object,
        context,
    )?;
    let associated_data = object.associated_data(header, context)?;
    body.extend(profile.seal(&key, &associated_data, record, context)?);
    finish(profile, object, header, signer, &body, context)
}

/// A verified membership object, before its record is opened.
pub struct SealedEpoch<'a> {
    scope: Scope,
    verified: VerifiedEnvelope<'a>,
    wraps: &'a [u8],
    wrap_size: usize,
    record: &'a [u8],
}

impl<'a> SealedEpoch<'a> {
    pub fn new<P: Profile>(
        _: &P,
        scope: Scope,
        verified: VerifiedEnvelope<'a>,
        context: Context,
    ) -> Result<Self, Error> {
        let entry = ROUTE_SIZE + P::WRAPPED_SIZE;
        let split = || {
            let (count, rest) = verified.sealed_body().split_first_chunk::<COUNT_SIZE>()?;
            rest.split_at_checked(usize::from(u16::from_be_bytes(*count)) * entry)
        };
        let (wraps, record) = split()
            .filter(|_| verified.header().kind() == ObjectKind::Membership)
            .ok_or_else(|| proto(context, ErrorCode::ProtoBody))?;
        let sealed = Self {
            scope,
            verified,
            wraps,
            wrap_size: P::WRAPPED_SIZE,
            record,
        };
        // Ascending order also means that no device appears twice.
        if sealed.routes().is_sorted_by(|a, b| a < b) {
            Ok(sealed)
        } else {
            Err(proto(context, ErrorCode::ProtoBody))
        }
    }

    /// The devices that can read this epoch.
    pub fn routes(&self) -> impl Iterator<Item = Route> {
        self.entries().map(|(route, _)| route)
    }

    /// The epoch key, if it was wrapped for this member. A device that joins
    /// doesn't know its route yet, so it leaves it out and tries every wrap.
    pub fn epoch_key<P: Profile>(
        &self,
        profile: &P,
        member: &P::KemKey,
        route: Option<Route>,
    ) -> Option<Secret> {
        self.entries()
            .filter(|(entry, _)| route.is_none_or(|route| route == *entry))
            .find_map(|(entry, wrapped)| {
                profile.unwrap(member, &wrap_context(&self.scope, &entry), wrapped)
            })
    }

    pub fn open<P: Profile>(
        &self,
        profile: &P,
        object: &ObjectContext<'_>,
        vault_key: &Secret,
        context: Context,
    ) -> Result<AuthenticatedBody, Error> {
        let key = object_key(profile, vault_key, ObjectKind::Membership, object, context)?;
        self.verified
            .open_part(self.record, &Opener { profile, key }, context)
    }

    fn entries(&self) -> impl Iterator<Item = (Route, &'a [u8])> {
        self.wraps
            .chunks_exact(ROUTE_SIZE + self.wrap_size)
            .filter_map(|entry| {
                let (route, wrapped) = entry.split_first_chunk::<ROUTE_SIZE>()?;
                Some((*route, wrapped))
            })
    }
}

fn wrap_context(scope: &Scope, route: &Route) -> Vec<u8> {
    let mut bytes = WRAP_DOMAIN.to_vec();
    scope.bind(&mut bytes);
    bytes.extend_from_slice(route);
    bytes
}

fn proto(context: Context, code: ErrorCode) -> Error {
    context.in_component(ComponentId::Proto).error(code)
}
