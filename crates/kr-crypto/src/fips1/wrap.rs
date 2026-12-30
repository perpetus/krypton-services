use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use zeroize::{Zeroize, Zeroizing};

use super::crypto_error;
use super::kem::{ENCAPSULATION_SIZE, KemKey, decapsulate, encapsulate};
use super::schedule::schedule;
use super::seal::{AAD_MAX, TAG_SIZE};
use crate::secret::{SECRET_SIZE, Secret};

const KEM_ID: u16 = 0x0050;
const AEAD_ID: u16 = 0x0002;
const INFO: &[u8] = b"Krypton sync kr-fips-1 key wrap\0";
pub(super) const WRAPPED_SIZE: usize = ENCAPSULATION_SIZE + SECRET_SIZE + TAG_SIZE;

pub(super) fn wrap(
    recipient_public_key: &[u8],
    associated_data: &[u8],
    secret: &Secret,
    context: Context,
) -> Result<Vec<u8>, Error> {
    let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
    if associated_data.len() as u64 > AAD_MAX {
        return Err(crypto_error(context, ErrorCode::CryptoInput));
    }
    let (encapsulated, shared) = encapsulate(recipient_public_key, context)?;
    let schedule = schedule::<32>(KEM_ID, AEAD_ID, INFO, &shared).map_err(|_| unavailable())?;
    drop(shared);
    let key = UnboundKey::new(&AES_256_GCM, &*schedule.key).map_err(|_| unavailable())?;
    let mut body = Zeroizing::new(*secret.expose());
    let nonce = Nonce::assume_unique_for_key(schedule.nonce);
    let tag = LessSafeKey::new(key)
        .seal_in_place_separate_tag(nonce, Aad::from(associated_data), &mut *body)
        .map_err(|_| unavailable())?;
    let mut wrapped = Vec::with_capacity(WRAPPED_SIZE);
    wrapped.extend_from_slice(&encapsulated);
    wrapped.extend_from_slice(&*body);
    wrapped.extend_from_slice(tag.as_ref());
    Ok(wrapped)
}

pub(super) fn unwrap(recipient: &KemKey, associated_data: &[u8], wrapped: &[u8]) -> Option<Secret> {
    if associated_data.len() as u64 > AAD_MAX {
        return None;
    }
    let wrapped: &[u8; WRAPPED_SIZE] = wrapped.try_into().ok()?;
    let (encapsulation, ciphertext) = wrapped.split_first_chunk::<ENCAPSULATION_SIZE>()?;
    let shared = decapsulate(recipient, encapsulation)?;
    let schedule = schedule::<32>(KEM_ID, AEAD_ID, INFO, &shared).ok()?;
    drop(shared);
    let key = UnboundKey::new(&AES_256_GCM, &*schedule.key).ok()?;
    let mut body = Zeroizing::new(<[u8; SECRET_SIZE + TAG_SIZE]>::try_from(ciphertext).ok()?);
    let nonce = Nonce::assume_unique_for_key(schedule.nonce);
    let plaintext = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::from(associated_data), &mut *body)
        .ok()?;
    let mut secret = Zeroizing::new(<[u8; SECRET_SIZE]>::try_from(&*plaintext).ok()?);
    plaintext.zeroize();
    let output = Secret::from_bytes(*secret);
    secret.zeroize();
    Some(output)
}
