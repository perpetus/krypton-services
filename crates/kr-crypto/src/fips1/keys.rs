use aws_lc_rs::agreement;
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    ParsedPublicKey, UnparsedPublicKey,
};
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use kr_proto::envelope::SIGNATURE_SIZE;

use super::crypto_error;
use crate::secret::SecretBytes;

pub const SIGNING_PUBLIC_KEY_SIZE: usize = 65;
pub(super) const SCALAR_SIZE: usize = 32;

/// A host-held P-256 key. Sign the digest directly and return r || s.
pub trait HostSigner: Send + Sync {
    fn sign_digest(&self, digest: &[u8; 32]) -> Option<[u8; SIGNATURE_SIZE]>;
}

pub(super) enum SigningMaterial {
    Software(EcdsaKeyPair),
    Host(Box<dyn HostSigner>, ParsedPublicKey),
}

/// An opaque software or host-held signing key.
pub struct SigningKey {
    pub(super) material: SigningMaterial,
    public_key: [u8; SIGNING_PUBLIC_KEY_SIZE],
}

impl SigningKey {
    pub(super) fn generate(context: Context) -> Result<Self, Error> {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))?;
        Self::from_software(key, context)
    }

    pub(super) fn from_private(private: &[u8], context: Context) -> Result<Self, Error> {
        let invalid = || crypto_error(context, ErrorCode::CryptoKey);
        let private: &[u8; SCALAR_SIZE] = private.try_into().map_err(|_| invalid())?;
        let key = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, private)
            .map_err(|_| invalid())?;
        let public = key
            .compute_public_key()
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))?;
        let signing = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            private,
            public.as_ref(),
        )
        .map_err(|_| invalid())?;
        Self::from_software(signing, context)
    }

    fn from_software(key: EcdsaKeyPair, context: Context) -> Result<Self, Error> {
        let public_key = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))?;
        Ok(Self {
            material: SigningMaterial::Software(key),
            public_key,
        })
    }

    pub(super) fn private(&self, context: Context) -> Result<Option<SecretBytes>, Error> {
        let SigningMaterial::Software(key) = &self.material else {
            return Ok(None);
        };
        let bytes: EcPrivateKeyBin<'_> = key
            .private_key()
            .as_be_bytes()
            .map_err(|_| crypto_error(context, ErrorCode::CryptoUnavailable))?;
        Ok(Some(SecretBytes::new(bytes.as_ref().to_vec())))
    }

    /// Binds a host handle to an uncompressed P-256 public key.
    pub fn from_host(
        public_key: &[u8],
        signer: Box<dyn HostSigner>,
        context: Context,
    ) -> Result<Self, Error> {
        let invalid = || crypto_error(context, ErrorCode::CryptoKey);
        let verifying = verifying_key(public_key).ok_or_else(invalid)?;
        let public_key = public_key.try_into().map_err(|_| invalid())?;
        Ok(Self {
            material: SigningMaterial::Host(signer, verifying),
            public_key,
        })
    }

    pub(super) fn public_key(&self) -> &[u8; SIGNING_PUBLIC_KEY_SIZE] {
        &self.public_key
    }
}

pub(super) fn uncompressed(bytes: &[u8]) -> bool {
    bytes.len() == SIGNING_PUBLIC_KEY_SIZE && bytes.first() == Some(&0x04)
}

pub(super) fn verifying_key(bytes: &[u8]) -> Option<ParsedPublicKey> {
    if !uncompressed(bytes) {
        return None;
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, bytes)
        .parse()
        .ok()
}
