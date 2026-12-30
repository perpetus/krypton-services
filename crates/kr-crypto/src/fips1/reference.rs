use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use kr_proto::diagnostics::{Component, ComponentId, Context, TraceContext};

use super::derive::{extract_expand, mac};
use super::kem::{KemKey, decapsulate};
use super::schedule::schedule;
use super::{Fips1, HostSigner, SigningKey};
use crate::profile::{MemberKeys, Profile};
use crate::secret::Secret;

fn context() -> Context {
    Context::new(
        TraceContext::UNAVAILABLE,
        Component::s1(ComponentId::Crypto),
    )
}

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|part| u8::from_str_radix(std::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn rfc_4231_hmac_sha256() {
    // RFC 4231 §4.2, test case 1 (HMAC-SHA-256).
    assert_eq!(
        mac(&[0x0b; 20], &[b"Hi ", b"There"]).as_slice(),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    );
}

#[test]
fn rfc_5869_hkdf_sha256() {
    // RFC 5869 Appendix A.1, test case 1.
    let input = [0x0b; 22];
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let mut output = [0; 42];
    extract_expand(&input, &salt, &[&info], &mut output).unwrap();
    assert_eq!(
        output.as_slice(),
        hex(concat!(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865"
        ))
    );
}

#[test]
fn nist_aes256gcm() {
    // NIST CAVP CAVS 14.0 gcmEncryptExtIV256.rsp, Count 0 for each
    // (IVlen, PTlen, AADlen, Taglen) = (96, 0, 0, 128) and (96, 128, 160, 128).
    // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
    for (key, nonce, plaintext, aad, ciphertext_and_tag) in [
        (
            "b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4",
            "516c33929df5a3284ff463d7",
            "",
            "",
            "bdc1ac884d332457a1d2664f168c76f0",
        ),
        (
            "83688deb4af8007f9b713b47cfa6c73e35ea7a3aa4ecdb414dded03bf7a0fd3a",
            "0b459724904e010a46901cf3",
            "33d893a2114ce06fc15d55e454cf90c3",
            "794a14ccd178c8ebfd1379dc704c5e208f9d8424",
            "cc66bee423e3fcd4c0865715e95866960fb291bd3dba94a1dfd8b286cfb97ac5",
        ),
    ] {
        let key = Secret::from_bytes(hex(key).try_into().unwrap());
        let aad = hex(aad);
        let plaintext = hex(plaintext);
        let mut sealed = hex(nonce);
        sealed.extend(hex(ciphertext_and_tag));
        assert_eq!(Fips1.open(&key, &aad, &sealed).unwrap(), plaintext);

        // Exercise encryption with the published nonce through AWS-LC's
        // explicit-nonce API. The production object sealer chooses it itself.
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.expose()).unwrap());
        let mut encrypted = plaintext;
        let nonce = Nonce::try_assume_unique_for_key(&hex(nonce)).unwrap();
        aead.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut encrypted)
            .unwrap();
        assert_eq!(encrypted, hex(ciphertext_and_tag));
    }
}

#[test]
fn prehashed_host_signature_is_normalised_and_verified() {
    struct HostProof([u8; 32], [u8; 64]);

    impl HostSigner for HostProof {
        fn sign_digest(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
            assert_eq!(*digest, self.0);
            Some(self.1)
        }
    }

    // RFC 6979 Appendix A.2.5, SHA-256 and the message "sample".
    // The pre-migration implementation can verify this signature after low-S normalization.
    let public = hex(concat!(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    ));
    let high: [u8; 64] = hex(concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ))
    .try_into()
    .unwrap();
    let host = SigningKey::from_host(
        &public,
        Box::new(HostProof(Fips1.digest(b"sample"), high)),
        context(),
    )
    .unwrap();
    assert!(
        Fips1
            .private_signing_key(&host, context())
            .unwrap()
            .is_none()
    );
    assert!(!Fips1.verify(&public, &[b"sample"], &high));
    let normalized = Fips1
        .sign(&host, &[b"sam", b"", b"ple"], context())
        .unwrap();
    assert_ne!(normalized, high);
    assert!(Fips1.verify(&public, &[b"sample"], &normalized));
}

fn fixture(file: &str, key: &str) -> Vec<u8> {
    let (_, value) = file
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .find(|(name, _)| *name == key)
        .unwrap();
    hex(value)
}

#[test]
fn concrete_hybrid_kem_draft_b1() {
    let vectors = include_str!("../../tests/fixtures/concrete-hybrid-kems-04-b1.txt");
    let private = fixture(vectors, "expanded_private_key");
    let public = fixture(vectors, "encapsulation_key");
    let ciphertext = fixture(vectors, "ciphertext");
    let shared = fixture(vectors, "shared_secret");
    let recipient = KemKey::from_private(&private, context()).unwrap();
    assert_eq!(recipient.public_key().as_slice(), public);
    let actual = decapsulate(&recipient, ciphertext.as_slice().try_into().unwrap()).unwrap();
    assert_eq!(actual.as_slice(), shared);
}

#[test]
fn hpke_pq_draft_a4_schedule() {
    let vectors = include_str!("../../tests/fixtures/hpke-schedule.txt");
    let read = |field| fixture(vectors, &format!("hybrid_{field}"));
    let scheduled = schedule::<16>(
        0x0050,
        0x0001,
        &read("info"),
        &read("shared_secret").try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(scheduled.key.as_slice(), read("key"));
    assert_eq!(scheduled.nonce.as_slice(), read("base_nonce"));
}

#[test]
fn rfc_9180_p256_aes256gcm_schedule() {
    let vectors = include_str!("../../tests/fixtures/hpke-schedule.txt");
    let read = |field| fixture(vectors, &format!("p256_{field}"));
    let scheduled = schedule::<32>(
        0x0010,
        0x0002,
        &read("info"),
        &read("shared_secret").try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(scheduled.key.as_slice(), read("key"));
    assert_eq!(scheduled.nonce.as_slice(), read("base_nonce"));
}
