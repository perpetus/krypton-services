use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use zeroize::Zeroize;

use super::crypto_error;
use crate::secret::Secret;

pub(super) const NONCE_SIZE: usize = 12;
pub(super) const TAG_SIZE: usize = 16;

// NIST SP 800-38D §5.2.1.1 limits for whole byte inputs.
pub(super) const AAD_MAX: u64 = (1 << 61) - 1;
const PLAINTEXT_MAX: u64 = (1 << 36) - 32;

pub(super) fn seal(
    key: &Secret,
    associated_data: &[u8],
    plaintext: &[u8],
    context: Context,
) -> Result<Vec<u8>, Error> {
    let bad_input = || crypto_error(context, ErrorCode::CryptoInput);
    let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
    if associated_data.len() as u64 > AAD_MAX || plaintext.len() as u64 > PLAINTEXT_MAX {
        return Err(bad_input());
    }
    let prefix_and_body = NONCE_SIZE
        .checked_add(plaintext.len())
        .ok_or_else(bad_input)?;
    let size = prefix_and_body
        .checked_add(TAG_SIZE)
        .ok_or_else(bad_input)?;
    let key = RandomizedNonceKey::new(&AES_256_GCM, key.expose()).map_err(|_| unavailable())?;
    let mut sealed = Vec::new();
    sealed.try_reserve_exact(size).map_err(|_| unavailable())?;
    sealed.extend_from_slice(&[0; NONCE_SIZE]);
    sealed.extend_from_slice(plaintext);
    let (prefix, body) = sealed
        .split_first_chunk_mut::<NONCE_SIZE>()
        .ok_or_else(bad_input)?;
    let (nonce, tag) = match key.seal_in_place_separate_tag(Aad::from(associated_data), body) {
        Ok(result) => result,
        Err(_) => {
            sealed.zeroize();
            return Err(unavailable());
        }
    };
    *prefix = *nonce.as_ref();
    sealed.extend_from_slice(tag.as_ref());
    Ok(sealed)
}

pub(super) fn open(key: &Secret, associated_data: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, body) = sealed.split_first_chunk::<NONCE_SIZE>()?;
    let plaintext_len = body.len().checked_sub(TAG_SIZE)?;
    if associated_data.len() as u64 > AAD_MAX || plaintext_len as u64 > PLAINTEXT_MAX {
        return None;
    }
    let key = RandomizedNonceKey::new(&AES_256_GCM, key.expose()).ok()?;
    let mut opened = Vec::new();
    opened.try_reserve_exact(body.len()).ok()?;
    opened.extend_from_slice(body);
    if key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(associated_data),
            &mut opened,
        )
        .is_err()
    {
        opened.zeroize();
        return None;
    }
    opened.truncate(plaintext_len);
    Some(opened)
}
