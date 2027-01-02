//! What a crypto profile provides. `spec/profiles/` fixes every construction.
//! A profile draws its nonces and ephemeral keys from its own library's random
//! source.

use kr_proto::diagnostics::{Context, Error};
use kr_proto::envelope::{ObjectKind, ProfileId, SIGNATURE_SIZE};
use kr_proto::scope::Scope;
use kr_proto::{CollectionId, Digest};

use crate::secret::{Secret, SecretBytes};

pub trait Profile {
    /// A private key may live in a security chip, so it is only a handle here.
    type SigningKey;
    type KemKey;

    const ID: ProfileId;
    /// How many bytes sealing adds to a body.
    const SEAL_OVERHEAD: usize;
    /// The size of every wrapped secret.
    const WRAPPED_SIZE: usize;

    fn digest(&self, bytes: &[u8]) -> Digest;

    /// An opaque name for `input` that only holders of `key` can compute.
    fn keyed_id(&self, key: &Secret, domain: &[u8], input: &[u8]) -> Digest;

    fn epoch_commitment(
        &self,
        key: &Secret,
        scope: &Scope,
        context: Context,
    ) -> Result<Digest, Error>;

    fn valid_signing_key(&self, public_key: &[u8]) -> bool;

    fn valid_kem_key(&self, public_key: &[u8]) -> bool;

    fn collection_key(
        &self,
        epoch: &Secret,
        vault_id: &[u8; 32],
        collection: &CollectionId,
        context: Context,
    ) -> Result<Secret, Error>;

    fn object_key(
        &self,
        collection: &Secret,
        kind: ObjectKind,
        object_id: &[u8],
        context: Context,
    ) -> Result<Secret, Error>;

    /// Signs the concatenation of `input`, without joining it in memory.
    fn sign(
        &self,
        key: &Self::SigningKey,
        input: &[&[u8]],
        context: Context,
    ) -> Result<[u8; SIGNATURE_SIZE], Error>;

    /// A signature has one valid form. A verifier rejects every other.
    fn verify(&self, public_key: &[u8], input: &[&[u8]], signature: &[u8; SIGNATURE_SIZE]) -> bool;

    /// Seals once. Persist the result and retry with those same bytes.
    fn seal(
        &self,
        key: &Secret,
        associated_data: &[u8],
        plaintext: &[u8],
        context: Context,
    ) -> Result<Vec<u8>, Error>;

    fn open(&self, key: &Secret, associated_data: &[u8], sealed: &[u8]) -> Option<Vec<u8>>;

    /// Encrypts `secret` so that only the holder of the matching key reads it.
    fn wrap(
        &self,
        recipient_public_key: &[u8],
        associated_data: &[u8],
        secret: &Secret,
        context: Context,
    ) -> Result<Vec<u8>, Error>;

    fn unwrap(
        &self,
        recipient: &Self::KemKey,
        associated_data: &[u8],
        wrapped: &[u8],
    ) -> Option<Secret>;
}

/// How a profile makes, stores and restores the key pairs of a vault's members.
pub trait MemberKeys: Profile {
    fn generate_signing_key(&self, context: Context) -> Result<Self::SigningKey, Error>;

    fn generate_kem_key(&self, context: Context) -> Result<Self::KemKey, Error>;

    fn signing_public_key(&self, key: &Self::SigningKey) -> Vec<u8>;

    fn kem_public_key(&self, key: &Self::KemKey) -> Vec<u8>;

    /// `None` if the key can't leave the security chip that holds it.
    fn private_signing_key(
        &self,
        key: &Self::SigningKey,
        context: Context,
    ) -> Result<Option<SecretBytes>, Error>;

    fn private_kem_key(
        &self,
        key: &Self::KemKey,
        context: Context,
    ) -> Result<Option<SecretBytes>, Error>;

    fn restore_signing_key(
        &self,
        private: &[u8],
        context: Context,
    ) -> Result<Self::SigningKey, Error>;

    fn restore_kem_key(&self, private: &[u8], context: Context) -> Result<Self::KemKey, Error>;
}
