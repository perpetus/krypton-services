use aws_lc_rs::agreement::{self, ECDH_P256};
use aws_lc_rs::digest;
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};
use aws_lc_rs::kem::{self, ML_KEM_768};
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use zeroize::Zeroizing;

use super::crypto_error;
use super::keys::{SCALAR_SIZE, SIGNING_PUBLIC_KEY_SIZE, uncompressed};
use crate::secret::SecretBytes;

const PQ_PUBLIC_SIZE: usize = 1184;
const PQ_PRIVATE_SIZE: usize = 2400;
const PQ_POLYNOMIALS_SIZE: usize = 1152;
const PQ_CIPHERTEXT_SIZE: usize = 1088;
const SHARED_SIZE: usize = 32;
const LABEL: &[u8] = b"MLKEM768-P256";
pub const KEM_PUBLIC_KEY_SIZE: usize = PQ_PUBLIC_SIZE + SIGNING_PUBLIC_KEY_SIZE;
pub(super) const ENCAPSULATION_SIZE: usize = PQ_CIPHERTEXT_SIZE + SIGNING_PUBLIC_KEY_SIZE;
const PRIVATE_SIZE: usize = PQ_PRIVATE_SIZE + SCALAR_SIZE;

type Encapsulation = [u8; ENCAPSULATION_SIZE];
type SharedSecret = Zeroizing<[u8; SHARED_SIZE]>;

/// An opaque key for receiving MLKEM768-P256 wraps.
pub struct KemKey {
    pq: kem::DecapsulationKey,
    classical: agreement::PrivateKey,
    public_key: [u8; KEM_PUBLIC_KEY_SIZE],
}

impl KemKey {
    pub(super) fn generate(context: Context) -> Result<Self, Error> {
        let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
        let pq = kem::DecapsulationKey::generate(&ML_KEM_768).map_err(|_| unavailable())?;
        let public = pq
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| unavailable())?;
        let classical = agreement::PrivateKey::generate(&ECDH_P256).map_err(|_| unavailable())?;
        Self::with_parts(pq, classical, public.as_ref(), context)
    }

    pub(super) fn from_private(private: &[u8], context: Context) -> Result<Self, Error> {
        let invalid = || crypto_error(context, ErrorCode::CryptoKey);
        let private: &[u8; PRIVATE_SIZE] = private.try_into().map_err(|_| invalid())?;
        let (pq, classical) = private
            .split_first_chunk::<PQ_PRIVATE_SIZE>()
            .ok_or_else(invalid)?;
        let embedded = pq.get(PQ_POLYNOMIALS_SIZE..).ok_or_else(invalid)?;
        let (public, trailer) = embedded
            .split_first_chunk::<PQ_PUBLIC_SIZE>()
            .ok_or_else(invalid)?;
        let hash = trailer.first_chunk::<SHARED_SIZE>().ok_or_else(invalid)?;
        if !valid_pq_encoding(public) || digest::digest(&digest::SHA3_256, public).as_ref() != hash
        {
            return Err(invalid());
        }
        let pq = kem::DecapsulationKey::new(&ML_KEM_768, pq).map_err(|_| invalid())?;
        let classical = agreement::PrivateKey::from_private_key(&ECDH_P256, classical)
            .map_err(|_| invalid())?;
        let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
        let encapsulation =
            kem::EncapsulationKey::new(&ML_KEM_768, public).map_err(|_| unavailable())?;
        let (ciphertext, expected) = encapsulation.encapsulate().map_err(|_| unavailable())?;
        let actual = pq.decapsulate(ciphertext).map_err(|_| invalid())?;
        aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_ref(), actual.as_ref())
            .map_err(|_| invalid())?;
        Self::with_parts(pq, classical, public, context)
    }

    fn with_parts(
        pq: kem::DecapsulationKey,
        classical: agreement::PrivateKey,
        public: &[u8],
        context: Context,
    ) -> Result<Self, Error> {
        let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
        let point = classical.compute_public_key().map_err(|_| unavailable())?;
        let public_key = join::<PQ_PUBLIC_SIZE, KEM_PUBLIC_KEY_SIZE>(public, point.as_ref())
            .ok_or_else(unavailable)?;
        Ok(Self {
            pq,
            classical,
            public_key,
        })
    }

    pub(super) fn private(&self, context: Context) -> Result<SecretBytes, Error> {
        let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
        let pq = self.pq.key_bytes().map_err(|_| unavailable())?;
        let scalar: EcPrivateKeyBin<'_> =
            self.classical.as_be_bytes().map_err(|_| unavailable())?;
        let mut bytes = Vec::with_capacity(PRIVATE_SIZE);
        bytes.extend_from_slice(pq.as_ref());
        bytes.extend_from_slice(scalar.as_ref());
        Ok(SecretBytes::new(bytes))
    }

    pub(super) fn public_key(&self) -> &[u8; KEM_PUBLIC_KEY_SIZE] {
        &self.public_key
    }
}

fn join<const PREFIX: usize, const TOTAL: usize>(
    prefix: &[u8],
    tail: &[u8],
) -> Option<[u8; TOTAL]> {
    let mut bytes = [0; TOTAL];
    let (head, rest) = bytes.split_first_chunk_mut::<PREFIX>()?;
    *head = *<&[u8; PREFIX]>::try_from(prefix).ok()?;
    if rest.len() != tail.len() {
        return None;
    }
    rest.copy_from_slice(tail);
    Some(bytes)
}

fn valid_pq_encoding(public: &[u8; PQ_PUBLIC_SIZE]) -> bool {
    // FIPS 203 §7.2 canonical encoding check. The first 1152 bytes are pairs
    // of 12-bit coefficients; the last 32 bytes are the seed. AWS-LC checks
    // again inside encapsulation, where it reports invalid encoding and RNG
    // failures through the same error.
    let Some(polynomials) = public.first_chunk::<PQ_POLYNOMIALS_SIZE>() else {
        return false;
    };
    polynomials.as_chunks::<3>().0.iter().all(|&[a, b, c]| {
        let first = u16::from(a) | (u16::from(b & 0x0f) << 8);
        let second = u16::from(b >> 4) | (u16::from(c) << 4);
        first < 3329 && second < 3329
    })
}

pub(super) fn parse_public(public: &[u8]) -> Option<(&[u8], &[u8], agreement::ParsedPublicKey)> {
    if public.len() != KEM_PUBLIC_KEY_SIZE {
        return None;
    }
    let (pq, point) = public.split_first_chunk::<PQ_PUBLIC_SIZE>()?;
    if !valid_pq_encoding(pq) || !uncompressed(point) {
        return None;
    }
    let peer =
        agreement::ParsedPublicKey::try_from(agreement::UnparsedPublicKey::new(&ECDH_P256, point))
            .ok()?;
    Some((pq, point, peer))
}

pub(super) fn encapsulate(
    public: &[u8],
    context: Context,
) -> Result<(Encapsulation, SharedSecret), Error> {
    let unavailable = || crypto_error(context, ErrorCode::CryptoUnavailable);
    let (pq, point, peer) =
        parse_public(public).ok_or_else(|| crypto_error(context, ErrorCode::CryptoKey))?;
    let pq = kem::EncapsulationKey::new(&ML_KEM_768, pq).map_err(|_| unavailable())?;
    let (ciphertext, ss_pq) = pq.encapsulate().map_err(|_| unavailable())?;
    let ephemeral = agreement::PrivateKey::generate(&ECDH_P256).map_err(|_| unavailable())?;
    let ct_t = ephemeral.compute_public_key().map_err(|_| unavailable())?;
    let encapsulation =
        join::<PQ_CIPHERTEXT_SIZE, ENCAPSULATION_SIZE>(ciphertext.as_ref(), ct_t.as_ref())
            .ok_or_else(unavailable)?;
    let secret = agreement::agree(&ephemeral, peer, unavailable(), |ss_t| {
        Ok(combine(ss_pq.as_ref(), ss_t, ct_t.as_ref(), point))
    })?;
    Ok((encapsulation, secret))
}

pub(super) fn decapsulate(
    recipient: &KemKey,
    encapsulation: &Encapsulation,
) -> Option<SharedSecret> {
    let (ct_pq, ct_t) = encapsulation.split_first_chunk::<PQ_CIPHERTEXT_SIZE>()?;
    if !uncompressed(ct_t) {
        return None;
    }
    let point = recipient.public_key.get(PQ_PUBLIC_SIZE..)?;
    let ephemeral =
        agreement::ParsedPublicKey::try_from(agreement::UnparsedPublicKey::new(&ECDH_P256, ct_t))
            .ok()?;
    let ss_pq = recipient
        .pq
        .decapsulate(kem::Ciphertext::from(ct_pq.as_slice()))
        .ok()?;
    agreement::agree(&recipient.classical, ephemeral, (), |ss_t| {
        Ok(combine(ss_pq.as_ref(), ss_t, ct_t, point))
    })
    .ok()
}

fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], recipient_t: &[u8]) -> SharedSecret {
    let mut hash = digest::Context::new(&digest::SHA3_256);
    for part in [ss_pq, ss_t, ct_t, recipient_t, LABEL] {
        hash.update(part);
    }
    let mut secret = Zeroizing::new([0; SHARED_SIZE]);
    secret.copy_from_slice(hash.finish().as_ref());
    secret
}
