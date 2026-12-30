//! The object that a passkey or a recovery key opens.

use kr_crypto::fips1::Fips1;
use kr_crypto::secret::{Secret, SecretBytes};
use kr_crypto::unlock::{MAX_SIZE, key, open, route, seal};
use kr_proto::diagnostics::{Component, ComponentId, Context, ErrorCode, TraceContext};

fn context() -> Context {
    Context::new(
        TraceContext::UNAVAILABLE,
        Component::s1(ComponentId::Crypto),
    )
}

fn secret(byte: u8) -> Secret {
    Secret::from_bytes([byte; 32])
}

fn code(secret: &Secret, object: &[u8]) -> ErrorCode {
    open(&Fips1, secret, object, context()).err().unwrap().code
}

#[test]
fn only_its_own_secret_opens_it() {
    let record = SecretBytes::new(b"private keys".to_vec());
    let object = seal(&Fips1, &secret(1), &record, context()).unwrap();
    let opened = open(&Fips1, &secret(1), &object, context()).unwrap();
    assert_eq!(opened.expose(), record.expose());
    assert_eq!(code(&secret(2), &object), ErrorCode::ProtoAuthentication);
}

#[test]
fn every_changed_or_missing_byte_is_noticed() {
    let record = SecretBytes::new(b"private keys".to_vec());
    let object = seal(&Fips1, &secret(1), &record, context()).unwrap();
    for index in 0..object.len() {
        let mut changed = object.clone();
        changed[index] ^= 1;
        let expected = match index {
            0..8 => ErrorCode::ProtoUnsupported,
            _ => ErrorCode::ProtoAuthentication,
        };
        assert_eq!(code(&secret(1), &changed), expected);
        assert!(open(&Fips1, &secret(1), &object[..index], context()).is_err());
    }
}

#[test]
fn its_size_is_bounded() {
    let overhead = seal(&Fips1, &secret(1), &SecretBytes::new(vec![0]), context());
    let overhead = overhead.unwrap().len() - 1;
    let largest = SecretBytes::new(vec![0; MAX_SIZE - overhead]);
    let object = seal(&Fips1, &secret(1), &largest, context()).unwrap();
    assert_eq!(object.len(), MAX_SIZE);
    assert!(open(&Fips1, &secret(1), &object, context()).is_ok());
    let larger = SecretBytes::new(vec![0; MAX_SIZE - overhead + 1]);
    assert!(seal(&Fips1, &secret(1), &larger, context()).is_err());
    assert_eq!(
        code(&secret(1), &vec![0; MAX_SIZE + 1]),
        ErrorCode::ProtoSize
    );
}

/// The name is public. It must not tell anything about the key.
#[test]
fn the_name_is_not_the_key() {
    let path = key(&Fips1, &secret(1));
    assert!(path.as_str().starts_with("k1/u/"));
    assert_eq!(path.as_str().len(), "k1/u/".len() + 32);
    assert_ne!(route(&Fips1, &secret(1)), route(&Fips1, &secret(2)));
    assert_ne!(route(&Fips1, &secret(1)), [1; 16]);
}
