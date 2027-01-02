//! The kr-fips-1 crypto profile specified in spec/profiles/kr-fips-1.md.

mod derive;
mod kem;
mod keys;
#[cfg(test)]
mod reference;
mod schedule;
mod seal;
mod sign;
mod wrap;

use kr_proto::diagnostics::{ComponentId, Context, Entropy, Error, ErrorCode};
use kr_proto::envelope::{ObjectKind, ProfileId, SIGNATURE_SIZE};
use kr_proto::scope::Scope;
use kr_proto::{CollectionId, Digest};
use zeroize::Zeroize;

use crate::profile::{MemberKeys, Profile};
use crate::secret::{Secret, SecretBytes};

pub use kem::{KEM_PUBLIC_KEY_SIZE, KemKey};
pub use keys::{HostSigner, SIGNING_PUBLIC_KEY_SIZE, SigningKey};

/// The v1 P-256, ML-KEM-768, HKDF-SHA-256 and AES-256-GCM profile.
#[derive(Clone, Copy, Default)]
pub struct Fips1;

/// The system randomness source used by AWS-LC.
#[derive(Clone, Copy, Default)]
pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&mut self, output: &mut [u8]) -> bool {
        if aws_lc_rs::rand::fill(output).is_ok() {
            true
        } else {
            output.zeroize();
            false
        }
    }
}

fn crypto_error(context: Context, code: ErrorCode) -> Error {
    context.in_component(ComponentId::Crypto).error(code)
}

impl Profile for Fips1 {
    type SigningKey = SigningKey;
    type KemKey = KemKey;

    const ID: ProfileId = ProfileId::Fips1;
    const SEAL_OVERHEAD: usize = seal::NONCE_SIZE + seal::TAG_SIZE;
    const WRAPPED_SIZE: usize = wrap::WRAPPED_SIZE;

    fn digest(&self, bytes: &[u8]) -> Digest {
        derive::digest(&[bytes])
    }

    fn keyed_id(&self, key: &Secret, domain: &[u8], input: &[u8]) -> Digest {
        derive::keyed_id(key, domain, input)
    }

    fn epoch_commitment(
        &self,
        key: &Secret,
        scope: &Scope,
        context: Context,
    ) -> Result<Digest, Error> {
        derive::epoch_commitment(key, scope)
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))
    }

    fn valid_signing_key(&self, public_key: &[u8]) -> bool {
        keys::verifying_key(public_key).is_some()
    }

    fn valid_kem_key(&self, public_key: &[u8]) -> bool {
        kem::parse_public(public_key).is_some()
    }

    fn collection_key(
        &self,
        epoch: &Secret,
        vault_id: &[u8; 32],
        collection: &CollectionId,
        context: Context,
    ) -> Result<Secret, Error> {
        derive::collection_key(epoch, vault_id, collection)
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))
    }

    fn object_key(
        &self,
        collection: &Secret,
        kind: ObjectKind,
        object_id: &[u8],
        context: Context,
    ) -> Result<Secret, Error> {
        derive::object_key(collection, kind, object_id)
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))
    }

    fn sign(
        &self,
        key: &SigningKey,
        input: &[&[u8]],
        context: Context,
    ) -> Result<[u8; SIGNATURE_SIZE], Error> {
        sign::sign(key, input, context)
    }

    fn verify(&self, public_key: &[u8], input: &[&[u8]], signature: &[u8; SIGNATURE_SIZE]) -> bool {
        sign::verify(public_key, input, signature)
    }

    fn seal(
        &self,
        key: &Secret,
        associated_data: &[u8],
        plaintext: &[u8],
        context: Context,
    ) -> Result<Vec<u8>, Error> {
        seal::seal(key, associated_data, plaintext, context)
    }

    fn open(&self, key: &Secret, associated_data: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        seal::open(key, associated_data, sealed)
    }

    fn wrap(
        &self,
        recipient_public_key: &[u8],
        associated_data: &[u8],
        secret: &Secret,
        context: Context,
    ) -> Result<Vec<u8>, Error> {
        wrap::wrap(recipient_public_key, associated_data, secret, context)
    }

    fn unwrap(&self, recipient: &KemKey, associated_data: &[u8], wrapped: &[u8]) -> Option<Secret> {
        wrap::unwrap(recipient, associated_data, wrapped)
    }
}

impl MemberKeys for Fips1 {
    fn generate_signing_key(&self, context: Context) -> Result<SigningKey, Error> {
        SigningKey::generate(context)
    }

    fn generate_kem_key(&self, context: Context) -> Result<KemKey, Error> {
        KemKey::generate(context)
    }

    fn signing_public_key(&self, key: &SigningKey) -> Vec<u8> {
        key.public_key().to_vec()
    }

    fn kem_public_key(&self, key: &KemKey) -> Vec<u8> {
        key.public_key().to_vec()
    }

    fn private_signing_key(
        &self,
        key: &SigningKey,
        context: Context,
    ) -> Result<Option<SecretBytes>, Error> {
        key.private(context)
    }

    fn private_kem_key(
        &self,
        key: &KemKey,
        context: Context,
    ) -> Result<Option<SecretBytes>, Error> {
        key.private(context).map(Some)
    }

    fn restore_signing_key(&self, private: &[u8], context: Context) -> Result<SigningKey, Error> {
        SigningKey::from_private(private, context)
    }

    fn restore_kem_key(&self, private: &[u8], context: Context) -> Result<KemKey, Error> {
        KemKey::from_private(private, context)
    }
}
