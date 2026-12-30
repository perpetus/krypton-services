//! Ways to unlock a vault without one of its devices.
//!
//! A passkey or a recovery key is a member with keys of its own, so it works
//! after every rotation and can be removed like a device. Its private keys are
//! stored too, sealed under the secret that only the user has. `kr_crypto`
//! seals the object, and `spec/wire/unlock.md` is normative.

use std::num::NonZeroU64;

use kr_crypto::profile::MemberKeys;
use kr_crypto::secret::{Secret, SecretBytes};
use kr_crypto::unlock;
use kr_engine::audit::PrincipalId;
use kr_proto::diagnostics::{Entropy, Error, ErrorCode};
use kr_proto::layout::ObjectKey;
use kr_proto::wire::{Fields, Writer, once, required};

use crate::change::{Candidate, Change};
use crate::journal::{decode_locator, encode_locator};
use crate::trace::Trace;
use crate::vault::{Anchor, Identity, Locator};

/// A way to unlock that is about to be added.
pub(crate) struct NewUnlock<P: MemberKeys> {
    secret: Secret,
    identity: Identity<P>,
    principal: PrincipalId,
}

/// What the user's secret opens.
pub(crate) struct Unlocked<P: MemberKeys> {
    pub locator: Locator,
    /// The epoch that added this way to unlock.
    pub anchor: Anchor,
    pub identity: Identity<P>,
    pub principal: PrincipalId,
}

impl<P: MemberKeys> NewUnlock<P> {
    pub fn new(
        profile: &P,
        secret: Secret,
        principal: PrincipalId,
        entropy: &mut dyn Entropy,
        trace: &Trace,
    ) -> Result<Self, Error> {
        Ok(Self {
            secret,
            identity: Identity::generate(profile, entropy, trace.context)?,
            principal,
        })
    }

    pub fn change(&self, profile: &P) -> Change {
        let candidate = Candidate::of(profile, &self.identity, self.principal);
        Change::AddUnlock(candidate, unlock::route(profile, &self.secret))
    }

    /// Seals the object for the epoch that adds this way to unlock.
    pub fn seal(
        &self,
        profile: &P,
        locator: &Locator,
        anchor: &Anchor,
        trace: &Trace,
    ) -> Result<(ObjectKey, Vec<u8>), Error> {
        let context = trace.context;
        let keys = profile
            .private_signing_key(&self.identity.signing, context)?
            .zip(profile.private_kem_key(&self.identity.kem, context)?);
        let (signing, kem) = keys.ok_or_else(|| trace.error(ErrorCode::CryptoKey))?;
        let mut record = Writer::with_capacity(unlock::MAX_SIZE);
        record.present(1, &encode_locator(locator));
        record.uint(2, anchor.epoch.get());
        record.present(3, &anchor.digest);
        record.present(4, &self.identity.device);
        record.present(5, &self.principal.0);
        record.present(6, signing.expose());
        record.present(7, kem.expose());
        let record = SecretBytes::new(record.finish());
        let object = unlock::seal(profile, &self.secret, &record, context)?;
        Ok((unlock::key(profile, &self.secret), object))
    }
}

pub(crate) fn open<P: MemberKeys>(
    profile: &P,
    secret: &Secret,
    object: &[u8],
    trace: &Trace,
) -> Result<Unlocked<P>, Error> {
    let record = unlock::open(profile, secret, object, trace.context)?;
    let parts = Parts::read(record.expose()).map_err(|code| trace.error(code))?;
    Ok(Unlocked {
        locator: parts.locator,
        anchor: parts.anchor,
        identity: Identity {
            device: parts.device,
            signing: profile.restore_signing_key(parts.signing, trace.context)?,
            kem: profile.restore_kem_key(parts.kem, trace.context)?,
        },
        principal: parts.principal,
    })
}

struct Parts<'a> {
    locator: Locator,
    anchor: Anchor,
    device: [u8; 32],
    principal: PrincipalId,
    signing: &'a [u8],
    kem: &'a [u8],
}

impl<'a> Parts<'a> {
    fn read(record: &'a [u8]) -> Result<Self, ErrorCode> {
        let (mut locator, mut epoch, mut digest) = (None, None, None);
        let (mut device, mut principal) = (None, None);
        let (mut signing, mut kem) = (None, None);
        for field in Fields::new(record) {
            let field = field?;
            match field.number {
                1 => once(&mut locator, decode_locator(field.bytes()?)?)?,
                2 => once(&mut epoch, field.uint()?)?,
                3 => once(&mut digest, field.array()?)?,
                4 => once(&mut device, field.array()?)?,
                5 => once(&mut principal, field.array()?)?,
                6 => once(&mut signing, field.bytes()?)?,
                7 => once(&mut kem, field.bytes()?)?,
                _ => (),
            }
        }
        Ok(Self {
            locator: required(locator)?,
            anchor: Anchor {
                epoch: required(epoch.and_then(NonZeroU64::new))?,
                digest: required(digest)?,
            },
            device: required(device)?,
            principal: PrincipalId(required(principal)?),
            signing: required(signing)?,
            kem: required(kem)?,
        })
    }
}
