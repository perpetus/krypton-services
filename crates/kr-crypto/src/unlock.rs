//! A way to unlock a vault: a recovery member's private keys, sealed under one
//! secret that the user holds, such as a passkey's or a recovery key's.
//!
//! The secret opens nothing else. The vault wraps every new epoch key for that
//! member's public key, so a rotation needs no user secret, and removing one
//! way in leaves the others alone. `spec/wire/unlock.md` is normative.

use kr_proto::diagnostics::{ComponentId, Context, Error, ErrorCode};
use kr_proto::layout::{ObjectKey, Route, unlock};

use crate::profile::Profile;
use crate::secret::{Secret, SecretBytes};

const DOMAIN: &[u8] = b"Krypton sync unlock v1\0";
const MAGIC: [u8; 6] = *b"KRUL\x01\x00";
const HEADER_SIZE: usize = 8;

/// The largest object of this kind, for bounding a download.
pub const MAX_SIZE: usize = 16 * 1024;

/// Where this secret's object is stored.
pub fn key<P: Profile>(profile: &P, secret: &Secret) -> ObjectKey {
    unlock(route(profile, secret))
}

/// The part of that name which the vault keeps, to delete the object later.
pub fn route<P: Profile>(profile: &P, secret: &Secret) -> Route {
    let name = profile.keyed_id(secret, b"unlock route", &[]);
    let mut route = Route::default();
    route.copy_from_slice(&name[..16]);
    route
}

pub fn seal<P: Profile>(
    profile: &P,
    secret: &Secret,
    record: &SecretBytes,
    context: Context,
) -> Result<Vec<u8>, Error> {
    let record = record.expose();
    if HEADER_SIZE + record.len() + P::SEAL_OVERHEAD > MAX_SIZE {
        return Err(context
            .in_component(ComponentId::Crypto)
            .error(ErrorCode::CryptoInput));
    }
    let header = header::<P>();
    let sealed = profile.seal(
        &sealing_key(profile, secret),
        &associated_data(&header, &key(profile, secret)),
        record,
        context,
    )?;
    Ok([&header[..], &sealed].concat())
}

pub fn open<P: Profile>(
    profile: &P,
    secret: &Secret,
    object: &[u8],
    context: Context,
) -> Result<SecretBytes, Error> {
    let context = context.in_component(ComponentId::Crypto);
    let (header, sealed) = object
        .split_first_chunk::<HEADER_SIZE>()
        .filter(|_| object.len() <= MAX_SIZE)
        .ok_or_else(|| context.error(ErrorCode::ProtoSize))?;
    if *header != self::header::<P>() {
        return Err(context.error(ErrorCode::ProtoUnsupported));
    }
    let associated_data = associated_data(header, &key(profile, secret));
    profile
        .open(&sealing_key(profile, secret), &associated_data, sealed)
        .map(SecretBytes::new)
        .ok_or_else(|| context.error(ErrorCode::ProtoAuthentication))
}

fn header<P: Profile>() -> [u8; HEADER_SIZE] {
    let mut header = [0; HEADER_SIZE];
    header[..6].copy_from_slice(&MAGIC);
    header[6] = P::ID as u8;
    header
}

fn sealing_key<P: Profile>(profile: &P, secret: &Secret) -> Secret {
    Secret::from_bytes(profile.keyed_id(secret, b"unlock key", &[]))
}

fn associated_data(header: &[u8], key: &ObjectKey) -> Vec<u8> {
    [DOMAIN, header, key.as_str().as_bytes()].concat()
}
