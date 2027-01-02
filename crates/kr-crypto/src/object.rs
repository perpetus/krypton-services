//! Turns records into stored objects and back. Every object is sealed under its
//! own key, then signed by its author.

use kr_proto::Digest;
use kr_proto::codec::AuthenticatedBody;
use kr_proto::diagnostics::{ComponentId, Context, Error, ErrorCode};
use kr_proto::envelope::{
    BodyOpener, Envelope, Header, ObjectContext, ObjectKind, ProfileId, SIGNATURE_SIZE,
    SignatureVerifier, VerifiedEnvelope,
};

use crate::profile::Profile;
use crate::secret::Secret;

/// The exact bytes to store, and their digest. Never seal the same record again
/// for a retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedObject {
    pub envelope: Vec<u8>,
    pub digest: Digest,
}

/// Seals a record under the collection's key.
pub fn seal<P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    collection: &Secret,
    signer: &P::SigningKey,
    record: &[u8],
    context: Context,
) -> Result<SealedObject, Error> {
    let header = Header::new(object, record.len() + P::SEAL_OVERHEAD, context)?;
    let key = object_key(profile, collection, header.kind(), object, context)?;
    let associated_data = object.associated_data(header, context)?;
    let sealed = profile.seal(&key, &associated_data, record, context)?;
    finish(profile, object, header, signer, &sealed, context)
}

pub(crate) fn finish<P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    header: Header,
    signer: &P::SigningKey,
    sealed: &[u8],
    context: Context,
) -> Result<SealedObject, Error> {
    let header_bytes = header.encode();
    if Header::new(object, sealed.len(), context)? != header {
        return Err(context.error(ErrorCode::CryptoInput));
    }
    let prefix = object.signing_prefix(header, context)?;
    let signature = profile.sign(signer, &[&prefix, sealed], context)?;
    let envelope = [&header_bytes[..], sealed, &signature].concat();
    Ok(SealedObject {
        digest: profile.digest(&envelope),
        envelope,
    })
}

/// Checks that `signer` wrote these bytes for this key and epoch.
pub fn verify<'a, P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    signer_public_key: &[u8],
    envelope: &'a [u8],
    context: Context,
) -> Result<VerifiedEnvelope<'a>, Error> {
    let envelope = Envelope::inspect(envelope, context)?;
    verify_inspected(profile, object, signer_public_key, &envelope, context)
}

pub fn verify_inspected<'a, P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    signer_public_key: &[u8],
    envelope: &Envelope<'a>,
    context: Context,
) -> Result<VerifiedEnvelope<'a>, Error> {
    envelope.verify(
        object,
        &Verifier {
            profile,
            public_key: signer_public_key,
        },
        context,
    )
}

/// Accepts bytes because a verified record states their digest, which proves
/// more than their own signature would.
pub fn pinned<'a, P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    digest: &Digest,
    envelope: &'a [u8],
    context: Context,
) -> Result<VerifiedEnvelope<'a>, Error> {
    let inspected = Envelope::inspect(envelope, context)?;
    if profile.digest(envelope) != *digest {
        return Err(context
            .in_component(ComponentId::Crypto)
            .error(ErrorCode::ProtoAuthentication));
    }
    inspected.pinned(object, context)
}

/// Opens a verified record with its collection's key.
pub fn open<P: Profile>(
    profile: &P,
    object: &ObjectContext<'_>,
    collection: &Secret,
    verified: &VerifiedEnvelope<'_>,
    context: Context,
) -> Result<AuthenticatedBody, Error> {
    let kind = verified.header().kind();
    let key = object_key(profile, collection, kind, object, context)?;
    verified.open(&Opener { profile, key }, context)
}

pub(crate) fn object_key<P: Profile>(
    profile: &P,
    collection: &Secret,
    kind: ObjectKind,
    object: &ObjectContext<'_>,
    context: Context,
) -> Result<Secret, Error> {
    profile.object_key(collection, kind, object.key.as_str().as_bytes(), context)
}

struct Verifier<'a, P> {
    profile: &'a P,
    public_key: &'a [u8],
}

impl<P: Profile> SignatureVerifier for Verifier<'_, P> {
    fn verify(
        &self,
        profile: ProfileId,
        input: &[&[u8]],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> bool {
        profile == P::ID && self.profile.verify(self.public_key, input, signature)
    }
}

pub(crate) struct Opener<'a, P> {
    pub(crate) profile: &'a P,
    pub(crate) key: Secret,
}

impl<P: Profile> BodyOpener for Opener<'_, P> {
    fn open(&self, profile: ProfileId, associated_data: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        (profile == P::ID)
            .then(|| self.profile.open(&self.key, associated_data, sealed))
            .flatten()
    }
}
