//! What a session keeps in the journal, next to the client's own records.

use kr_client::Identity;
use kr_crypto::fips1::Fips1;
use kr_crypto::profile::MemberKeys;
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use kr_proto::wire::{Fields, Writer, once, required};
use zeroize::Zeroizing;

/// This device's private keys. The host protects this record with the system's
/// key store before it writes it anywhere.
pub const PRIVATE_KEYS: &str = "browser/keys";

pub(crate) const SHOWN: &str = "browser/shown";
pub(crate) const OFFER: &str = "browser/offer";
pub(crate) const ACCESS: &str = "browser/access";
/// Exists once everything has worked for the first time.
pub(crate) const SET_UP: &str = "browser/ready";

/// More than the keys of any profile, so that no part of them stays behind in
/// memory that the writer outgrew.
const KEYS_CAPACITY: usize = 8 * 1024;

pub(crate) fn encode_keys(
    identity: &Identity<Fips1>,
    context: Context,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let missing = || context.error(ErrorCode::CryptoKey);
    let signing = Fips1.private_signing_key(&identity.signing, context)?;
    let kem = Fips1.private_kem_key(&identity.kem, context)?;
    let mut record = Writer::with_capacity(KEYS_CAPACITY);
    record.present(1, &identity.device);
    record.present(2, signing.ok_or_else(missing)?.expose());
    record.present(3, kem.ok_or_else(missing)?.expose());
    Ok(Zeroizing::new(record.finish()))
}

pub(crate) fn decode_keys(record: &[u8], context: Context) -> Result<Identity<Fips1>, Error> {
    let damaged = |code| context.error(code);
    let (mut device, mut signing, mut kem) = (None, None, None);
    for field in Fields::new(record) {
        let field = field.map_err(damaged)?;
        let read = match field.number {
            1 => field.array().and_then(|value| once(&mut device, value)),
            2 => field.bytes().and_then(|value| once(&mut signing, value)),
            3 => field.bytes().and_then(|value| once(&mut kem, value)),
            _ => Ok(()),
        };
        read.map_err(damaged)?;
    }
    let signing = required(signing).map_err(damaged)?;
    let kem = required(kem).map_err(damaged)?;
    Ok(Identity {
        device: required(device).map_err(damaged)?,
        signing: Fips1.restore_signing_key(signing, context)?,
        kem: Fips1.restore_kem_key(kem, context)?,
    })
}
