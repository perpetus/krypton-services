//! A 256-bit symmetric secret: a vault's root secret, an epoch key or a key
//! derived from either.

use kr_proto::diagnostics::{ComponentId, Context, Entropy, Error, ErrorCode};
use zeroize::Zeroizing;

pub const SECRET_SIZE: usize = 32;

/// Cleared from memory when dropped. It has no `Debug`, so it can't reach a log.
#[derive(Clone)]
pub struct Secret(Zeroizing<[u8; SECRET_SIZE]>);

impl Secret {
    pub fn random(entropy: &mut dyn Entropy, context: Context) -> Result<Self, Error> {
        let mut secret = Self::from_bytes([0; SECRET_SIZE]);
        if entropy.fill(&mut *secret.0) && *secret.0 != [0; SECRET_SIZE] {
            Ok(secret)
        } else {
            Err(context
                .in_component(ComponentId::Crypto)
                .error(ErrorCode::CryptoUnavailable))
        }
    }

    pub fn from_bytes(bytes: [u8; SECRET_SIZE]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// For sealing into another object or handing to the host's key store.
    pub fn expose(&self) -> &[u8; SECRET_SIZE] {
        &self.0
    }

    /// Takes the same time whatever the difference is.
    pub fn same_as(&self, other: &Self) -> bool {
        let difference = self
            .0
            .iter()
            .zip(other.0.iter())
            .fold(0, |difference, (a, b)| difference | (a ^ b));
        std::hint::black_box(difference) == 0
    }
}

/// A private key of any size, on its way to or from sealed storage. Cleared
/// from memory when dropped, and it has no `Debug` either.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
