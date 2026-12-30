use kr_proto::diagnostics::{Context, Error, ErrorCode};
use kr_proto::envelope::SIGNATURE_SIZE;

use super::crypto_error;
use super::derive::sha256;
use super::keys::{SCALAR_SIZE, SigningKey, SigningMaterial, verifying_key};

// P-256 group order from NIST SP 800-186 §3.2.1.3, and its floor divided by two.
const ORDER: [u8; SCALAR_SIZE] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const HALF_ORDER: [u8; SCALAR_SIZE] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

pub(super) fn sign(
    key: &SigningKey,
    input: &[&[u8]],
    context: Context,
) -> Result<[u8; SIGNATURE_SIZE], Error> {
    let digest = sha256(input);
    let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
    match &key.material {
        SigningMaterial::Software(key) => {
            let signature = key.sign_digest(&digest).map_err(|_| unavailable())?;
            normalize(signature.as_ref().try_into().map_err(|_| unavailable())?)
                .ok_or_else(unavailable)
        }
        SigningMaterial::Host(host, public_key) => {
            let bytes = digest.as_ref().try_into().map_err(|_| unavailable())?;
            let signature = host
                .sign_digest(bytes)
                .and_then(normalize)
                .ok_or_else(unavailable)?;
            public_key
                .verify_digest_sig(&digest, &signature)
                .map_err(|_| unavailable())?;
            Ok(signature)
        }
    }
}

pub(super) fn verify(public_key: &[u8], input: &[&[u8]], signature: &[u8; SIGNATURE_SIZE]) -> bool {
    let Some((_, s)) = signature.split_last_chunk::<SCALAR_SIZE>() else {
        return false;
    };
    if s > &HALF_ORDER {
        return false;
    }
    verifying_key(public_key)
        .is_some_and(|key| key.verify_digest_sig(&sha256(input), signature).is_ok())
}

fn normalize(mut signature: [u8; SIGNATURE_SIZE]) -> Option<[u8; SIGNATURE_SIZE]> {
    let (_, s) = signature.split_last_chunk_mut::<SCALAR_SIZE>()?;
    if *s == [0; SCALAR_SIZE] || *s >= ORDER {
        return None;
    }
    if *s > HALF_ORDER {
        let mut borrow = false;
        for (value, order) in s.iter_mut().rev().zip(ORDER.into_iter().rev()) {
            let (difference, next_borrow) = order.borrowing_sub(*value, borrow);
            *value = difference;
            borrow = next_borrow;
        }
    }
    Some(signature)
}
