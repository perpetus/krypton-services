use std::num::NonZeroU64;

use aws_lc_rs::digest::{SHA3_256, digest};
use kr_crypto::fips1::{
    Fips1, HostSigner, KEM_PUBLIC_KEY_SIZE, SIGNING_PUBLIC_KEY_SIZE, SigningKey, SystemEntropy,
};
use kr_crypto::object;
use kr_crypto::profile::{MemberKeys, Profile};
use kr_crypto::secret::Secret;
use kr_proto::diagnostics::{Component, ComponentId, Context, Entropy, ErrorCode, TraceContext};
use kr_proto::envelope::{HEADER_SIZE, ObjectContext, ObjectKind, SIGNATURE_SIZE, VaultFlags};
use kr_proto::layout::{PERSONAL_TENANT_ROUTE, VaultKeys};
use kr_proto::scope::Scope;

fn context() -> Context {
    Context::new(
        TraceContext::UNAVAILABLE,
        Component::s1(ComponentId::Crypto),
    )
}

struct HostResponse(Option<[u8; SIGNATURE_SIZE]>);

impl HostSigner for HostResponse {
    fn sign_digest(&self, _: &[u8; 32]) -> Option<[u8; SIGNATURE_SIZE]> {
        self.0
    }
}

#[test]
fn rejects_invalid_public_key_forms() {
    let signer = Fips1.generate_signing_key(context()).unwrap();
    let public = Fips1.signing_public_key(&signer);
    let recipient = Fips1.generate_kem_key(context()).unwrap();
    let kem = Fips1.kem_public_key(&recipient);
    let secret = Secret::from_bytes([3; 32]);
    let signature = Fips1.sign(&signer, &[b"message"], context()).unwrap();
    let mut compressed = public[..33].to_vec();
    compressed[0] = 2 | (public[64] & 1);
    let mut off_curve = [0; SIGNING_PUBLIC_KEY_SIZE];
    off_curve[0] = 4;
    let mut longer = public.clone();
    longer.push(0);
    let mut hybrid = public.clone();
    hybrid[0] = 6 | (public[64] & 1);

    for malformed in [
        &[][..],
        &[0],
        &off_curve,
        &compressed,
        &public[..64],
        &longer,
        &hybrid,
    ] {
        assert!(!Fips1.verify(malformed, &[b"message"], &signature));
        let error = SigningKey::from_host(malformed, Box::new(HostResponse(None)), context())
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::CryptoKey);
        let mut hybrid_key = kem[..1184].to_vec();
        hybrid_key.extend_from_slice(malformed);
        let error = Fips1
            .wrap(&hybrid_key, b"aad", &secret, context())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::CryptoKey);
    }

    let mut malformed = kem.clone();
    malformed[..3].fill(0xff);
    assert_eq!(
        Fips1
            .wrap(&malformed, b"aad", &secret, context())
            .unwrap_err()
            .code,
        ErrorCode::CryptoKey
    );
    for size in 0..KEM_PUBLIC_KEY_SIZE {
        assert_eq!(
            Fips1
                .wrap(&kem[..size], b"aad", &secret, context())
                .unwrap_err()
                .code,
            ErrorCode::CryptoKey
        );
    }
}

#[test]
fn member_private_keys_round_trip_and_reject_inconsistent_input() {
    let signer = Fips1.generate_signing_key(context()).unwrap();
    let recipient = Fips1.generate_kem_key(context()).unwrap();
    let scalar = Fips1
        .private_signing_key(&signer, context())
        .unwrap()
        .unwrap();
    let private = Fips1
        .private_kem_key(&recipient, context())
        .unwrap()
        .unwrap();
    assert_eq!(scalar.expose().len(), 32);
    assert_eq!(private.expose().len(), 2432);

    let restored_signer = Fips1
        .restore_signing_key(scalar.expose(), context())
        .unwrap();
    let restored_recipient = Fips1.restore_kem_key(private.expose(), context()).unwrap();
    assert_eq!(
        Fips1.signing_public_key(&signer),
        Fips1.signing_public_key(&restored_signer)
    );
    assert_eq!(
        Fips1.kem_public_key(&recipient),
        Fips1.kem_public_key(&restored_recipient)
    );

    for invalid in [&[][..], &[0; 31], &[0; 33], &[0; 32], &[0xff; 32]] {
        assert_eq!(
            Fips1
                .restore_signing_key(invalid, context())
                .err()
                .unwrap()
                .code,
            ErrorCode::CryptoKey
        );
    }
    for size in 0..2432 {
        assert_eq!(
            Fips1
                .restore_kem_key(&private.expose()[..size], context())
                .err()
                .unwrap()
                .code,
            ErrorCode::CryptoKey
        );
    }
    assert_eq!(
        Fips1
            .restore_kem_key(&[0; 2433], context())
            .err()
            .unwrap()
            .code,
        ErrorCode::CryptoKey
    );

    for byte in [1152, 2336] {
        let mut invalid = private.expose().to_vec();
        invalid[byte] ^= 1;
        assert_eq!(
            Fips1
                .restore_kem_key(&invalid, context())
                .err()
                .unwrap()
                .code,
            ErrorCode::CryptoKey
        );
    }
    let other = Fips1.generate_kem_key(context()).unwrap();
    let mut inconsistent = private.expose().to_vec();
    inconsistent[1152..2336].copy_from_slice(&Fips1.kem_public_key(&other)[..1184]);
    let hash = digest(&SHA3_256, &inconsistent[1152..2336]);
    inconsistent[2336..2368].copy_from_slice(hash.as_ref());
    assert_eq!(
        Fips1
            .restore_kem_key(&inconsistent, context())
            .err()
            .unwrap()
            .code,
        ErrorCode::CryptoKey
    );
}

#[test]
fn rejects_malformed_or_unverifiable_signatures_from_host() {
    let signer = Fips1.generate_signing_key(context()).unwrap();
    let public = Fips1.signing_public_key(&signer);
    let other = Fips1.generate_signing_key(context()).unwrap();
    let wrong_key = Fips1.sign(&other, &[b"message"], context()).unwrap();
    let wrong_message = Fips1
        .sign(&signer, &[b"different message"], context())
        .unwrap();
    for response in [
        None,
        Some([0; 64]),
        Some([0xff; 64]),
        Some(wrong_key),
        Some(wrong_message),
    ] {
        let host =
            SigningKey::from_host(&public, Box::new(HostResponse(response)), context()).unwrap();
        let error = Fips1.sign(&host, &[b"message"], context()).unwrap_err();
        assert_eq!(error.code, ErrorCode::CryptoUnavailable);
        assert_eq!(error.context.component.id, ComponentId::Crypto);
    }
    assert!(!Fips1.verify(&public, &[b"message"], &[0; SIGNATURE_SIZE]));
}

#[test]
fn rejects_sealed_body_tampering_and_short_bodies() {
    let key = Secret::from_bytes([6; 32]);
    let sealed = Fips1.seal(&key, b"aad", b"record", context()).unwrap();
    assert!(Fips1.open(&key, b"changed aad", &sealed).is_none());
    for byte in [0, 12, sealed.len() - 1] {
        let mut modified = sealed.clone();
        modified[byte] ^= 1;
        assert!(Fips1.open(&key, b"aad", &modified).is_none());
    }
    for size in 0..Fips1::SEAL_OVERHEAD {
        assert!(Fips1.open(&key, b"aad", &sealed[..size]).is_none());
    }
}

#[test]
fn rejects_bad_wraps_and_wrong_member() {
    let recipient = Fips1.generate_kem_key(context()).unwrap();
    let public = Fips1.kem_public_key(&recipient);
    let other = Fips1.generate_kem_key(context()).unwrap();
    let secret = Secret::from_bytes([9; 32]);
    let wrap = Fips1.wrap(&public, b"aad", &secret, context()).unwrap();
    assert_eq!(wrap.len(), Fips1::WRAPPED_SIZE);
    assert!(
        Fips1
            .unwrap(&recipient, b"aad", &wrap)
            .unwrap()
            .same_as(&secret)
    );
    assert!(Fips1.unwrap(&other, b"aad", &wrap).is_none());
    assert!(Fips1.unwrap(&recipient, b"changed aad", &wrap).is_none());
    let mut extended = wrap.clone();
    extended.push(0);
    assert!(Fips1.unwrap(&recipient, b"aad", &extended).is_none());
    for size in 0..Fips1::WRAPPED_SIZE {
        assert!(Fips1.unwrap(&recipient, b"aad", &wrap[..size]).is_none());
    }
    for byte in [0, 1088 + 1, 1153, wrap.len() - 1] {
        let mut modified = wrap.clone();
        modified[byte] ^= 1;
        assert!(Fips1.unwrap(&recipient, b"aad", &modified).is_none());
    }
    let mut bad_point = wrap.clone();
    bad_point[1088..1153].fill(0);
    bad_point[1088] = 4;
    assert!(Fips1.unwrap(&recipient, b"aad", &bad_point).is_none());
    // Substitute another valid ephemeral point as well as the invalid point.
    // A valid point still changes the hybrid shared secret and fails the tag.
    let alternate = Fips1.wrap(&public, b"aad", &secret, context()).unwrap();
    bad_point[1088..1153].copy_from_slice(&alternate[1088..1153]);
    assert!(Fips1.unwrap(&recipient, b"aad", &bad_point).is_none());
}

#[test]
fn system_entropy_and_randomized_operations_use_fresh_values() {
    let random = &mut SystemEntropy;
    let mut first = [0; 32];
    let mut second = [0; 32];
    assert!(random.fill(&mut first) && random.fill(&mut second));
    assert_ne!(first, second);
    let key = Secret::from_bytes([7; 32]);
    let signer = Fips1.generate_signing_key(context()).unwrap();
    let public = Fips1.signing_public_key(&signer);
    let one = Fips1.sign(&signer, &[b"test"], context()).unwrap();
    let two = Fips1.sign(&signer, &[b"test"], context()).unwrap();
    assert_ne!(one, two);
    assert!(Fips1.verify(&public, &[b"test"], &one));
    assert!(Fips1.verify(&public, &[b"test"], &two));
    let one = Fips1.seal(&key, b"aad", b"test", context()).unwrap();
    let two = Fips1.seal(&key, b"aad", b"test", context()).unwrap();
    assert_ne!(&one[..12], &two[..12]);
    assert_eq!(Fips1.open(&key, b"aad", &one).unwrap(), b"test");
    assert_eq!(Fips1.open(&key, b"aad", &two).unwrap(), b"test");
}
#[test]
fn rejects_changed_envelope_bindings_and_other_collection_keys() {
    let diagnostics = context();
    let scope = Scope {
        tenant_id: [11; 32],
        vault_id: [12; 32],
        flags: VaultFlags::PersonalNoEscrow,
        profile: Fips1::ID,
        epoch: NonZeroU64::MIN,
    };
    let keys = VaultKeys::new(PERSONAL_TENANT_ROUTE, [13; 16]);
    let key = keys.device_head([14; 16]);
    let other_key = keys.device_head([15; 16]);
    let object = ObjectContext { scope, key: &key };
    let different_path = ObjectContext {
        scope,
        key: &other_key,
    };
    let different_epoch = ObjectContext {
        scope: Scope {
            epoch: NonZeroU64::new(2).unwrap(),
            ..scope
        },
        key: &key,
    };
    let different_vault = ObjectContext {
        scope: Scope {
            vault_id: [16; 32],
            ..scope
        },
        key: &key,
    };
    let seed = Secret::from_bytes([17; 32]);
    let signer = Fips1.generate_signing_key(diagnostics).unwrap();
    let public = Fips1.signing_public_key(&signer);
    let collection = Fips1
        .collection_key(&seed, &scope.vault_id, &[18; 16], diagnostics)
        .unwrap();
    let other_collection = Fips1
        .collection_key(&seed, &scope.vault_id, &[19; 16], diagnostics)
        .unwrap();
    let other_vault_key = Fips1
        .collection_key(
            &seed,
            &different_vault.scope.vault_id,
            &[18; 16],
            diagnostics,
        )
        .unwrap();
    let sealed = object::seal(&Fips1, &object, &collection, &signer, b"head", diagnostics).unwrap();
    let verify_error = |object: &ObjectContext<'_>, envelope: &[u8]| {
        object::verify(&Fips1, object, &public, envelope, diagnostics)
            .err()
            .map(|error| error.code)
    };
    let verified = object::verify(&Fips1, &object, &public, &sealed.envelope, diagnostics).unwrap();
    assert_eq!(
        object::open(&Fips1, &object, &collection, &verified, diagnostics)
            .unwrap()
            .record(ObjectKind::DeviceHead)
            .unwrap(),
        b"head"
    );
    for (context, code) in [
        (&different_path, ErrorCode::ProtoBadSignature),
        (&different_epoch, ErrorCode::ProtoScope),
        (&different_vault, ErrorCode::ProtoBadSignature),
    ] {
        assert_eq!(verify_error(context, &sealed.envelope), Some(code));
    }
    assert_eq!(
        verify_error(&object, &sealed.envelope[..HEADER_SIZE - 1]),
        Some(ErrorCode::ProtoSize)
    );
    assert_eq!(
        verify_error(&object, &sealed.envelope[..sealed.envelope.len() - 1]),
        Some(ErrorCode::ProtoSize)
    );
    let mut changed_epoch = sealed.envelope.clone();
    changed_epoch[23] = 2;
    assert_eq!(
        verify_error(&different_epoch, &changed_epoch),
        Some(ErrorCode::ProtoBadSignature)
    );
    let mut changed_header = sealed.envelope.clone();
    changed_header[5] ^= 1;
    assert_eq!(
        verify_error(&object, &changed_header),
        Some(ErrorCode::ProtoUnsupported)
    );
    for byte in [
        HEADER_SIZE,
        HEADER_SIZE + 12,
        sealed.envelope.len() - SIGNATURE_SIZE - 1,
    ] {
        let mut modified = sealed.envelope.clone();
        modified[byte] ^= 1;
        assert_eq!(
            verify_error(&object, &modified),
            Some(ErrorCode::ProtoBadSignature)
        );
    }
    for (context, key) in [
        (&object, &other_collection),
        (&object, &other_vault_key),
        (&different_path, &collection),
    ] {
        let error = object::open(&Fips1, context, key, &verified, diagnostics)
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::ProtoAuthentication);
    }
}
