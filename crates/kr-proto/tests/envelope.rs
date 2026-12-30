//! What is checked before anybody reads an object's content.

use std::num::NonZeroU64;

use kr_proto::diagnostics::{Component, ComponentId, Context, Error, ErrorCode, TraceContext};
use kr_proto::envelope::{
    BodyOpener, Envelope, HEADER_SIZE, Header, ObjectContext, ObjectKind, ProfileId,
    SIGNATURE_SIZE, SignatureVerifier, VaultFlags,
};
use kr_proto::layout::{ObjectKey, VaultKeys};
use kr_proto::scope::Scope;

const FIRST: NonZeroU64 = NonZeroU64::MIN;
const BODY: &[u8] = b"sealed body";

fn context() -> Context {
    Context::new(TraceContext::UNAVAILABLE, Component::s1(ComponentId::Proto))
}

fn scope() -> Scope {
    Scope {
        tenant_id: [1; 32],
        vault_id: [2; 32],
        flags: VaultFlags::PersonalNoEscrow,
        profile: ProfileId::Fips1,
        epoch: NonZeroU64::new(0x0102_0304_0506_0708).unwrap(),
    }
}

fn keys() -> VaultKeys {
    VaultKeys::new([0; 16], [3; 16])
}

/// A stand-in for a signature: it only shows what exactly was signed.
fn sum(input: &[&[u8]]) -> [u8; SIGNATURE_SIZE] {
    let mut sums = [1_u64; SIGNATURE_SIZE / 8];
    for (index, &byte) in input.iter().copied().flatten().enumerate() {
        for (row, sum) in sums.iter_mut().enumerate() {
            *sum = (*sum ^ u64::from(byte))
                .wrapping_mul(0x100_0000_01b3)
                .rotate_left((row + index) as u32 % 63);
        }
    }
    let mut signature = [0; SIGNATURE_SIZE];
    let (parts, _) = signature.as_chunks_mut::<8>();
    for (part, sum) in parts.iter_mut().zip(sums) {
        *part = sum.to_be_bytes();
    }
    signature
}

struct Sum;

impl SignatureVerifier for Sum {
    fn verify(&self, _: ProfileId, input: &[&[u8]], signature: &[u8; SIGNATURE_SIZE]) -> bool {
        sum(input) == *signature
    }
}

impl BodyOpener for Sum {
    fn open(&self, _: ProfileId, _: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

fn write(object: &ObjectContext<'_>) -> Vec<u8> {
    let header = Header::new(object, BODY.len(), context()).unwrap();
    let prefix = object.signing_prefix(header, context()).unwrap();
    [&header.encode()[..], BODY, &sum(&[&prefix, BODY])].concat()
}

fn read(wire: &[u8], object: &ObjectContext<'_>) -> Result<Vec<u8>, ErrorCode> {
    let code = |error: Error| error.code;
    let envelope = Envelope::inspect(wire, context()).map_err(code)?;
    let verified = envelope.verify(object, &Sum, context()).map_err(code)?;
    verified.open(&Sum, context()).map_err(code)?;
    Ok(verified.sealed_body().to_vec())
}

fn code<T>(result: Result<T, ErrorCode>) -> ErrorCode {
    result.err().unwrap()
}

#[test]
fn the_header_is_as_the_specification_says() {
    let key = keys().segment([4; 16], FIRST);
    let object = ObjectContext {
        scope: scope(),
        key: &key,
    };
    let wire = write(&object);
    let expected = [
        b'K', b'R', b'S', b'O', 1, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 11, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    assert_eq!(wire[..HEADER_SIZE], expected);
    assert_eq!(read(&wire, &object), Ok(BODY.to_vec()));
}

#[test]
fn every_changed_or_missing_byte_is_noticed() {
    let key = keys().segment([4; 16], FIRST);
    let object = ObjectContext {
        scope: scope(),
        key: &key,
    };
    let wire = write(&object);
    for index in 0..wire.len() {
        for bit in 0..8 {
            let mut changed = wire.clone();
            changed[index] ^= 1 << bit;
            assert!(read(&changed, &object).is_err(), "byte {index}, bit {bit}");
        }
        assert_eq!(code(read(&wire[..index], &object)), ErrorCode::ProtoSize);
    }
    let longer = [&wire[..], &[0]].concat();
    assert_eq!(code(read(&longer, &object)), ErrorCode::ProtoSize);
}

#[test]
fn an_object_counts_only_where_it_belongs() {
    let key = keys().segment([4; 16], FIRST);
    let here = |scope, key| ObjectContext { scope, key };
    let wire = write(&here(scope(), &key));

    let elsewhere: [ObjectKey; 4] = [
        keys().segment([4; 16], FIRST.saturating_add(1)),
        keys().segment([5; 16], FIRST),
        VaultKeys::new([0; 16], [4; 16]).segment([4; 16], FIRST),
        VaultKeys::new([1; 16], [3; 16]).segment([4; 16], FIRST),
    ];
    for key in &elsewhere {
        let error = code(read(&wire, &here(scope(), key)));
        assert_eq!(error, ErrorCode::ProtoBadSignature);
    }
    let head = keys().device_head([4; 16]);
    assert_eq!(
        code(read(&wire, &here(scope(), &head))),
        ErrorCode::ProtoScope
    );

    let other = |change: fn(&mut Scope)| {
        let mut scope = scope();
        change(&mut scope);
        code(read(&wire, &here(scope, &key)))
    };
    assert_eq!(other(|s| s.tenant_id[0] ^= 1), ErrorCode::ProtoBadSignature);
    assert_eq!(other(|s| s.vault_id[31] ^= 1), ErrorCode::ProtoBadSignature);
    assert_eq!(
        other(|s| s.flags = VaultFlags::ManagedTenant),
        ErrorCode::ProtoBadSignature
    );
    assert_eq!(
        other(|s| s.profile = ProfileId::Modern1),
        ErrorCode::ProtoScope
    );
    assert_eq!(other(|s| s.epoch = FIRST), ErrorCode::ProtoScope);
}

#[test]
fn sizes_are_bounded_before_anything_is_allocated() {
    for (key, kind) in [
        (keys().segment([4; 16], FIRST), ObjectKind::Segment),
        (keys().device_head([4; 16]), ObjectKind::DeviceHead),
        (keys().snapshot([4; 32]), ObjectKind::Snapshot),
        (keys().membership(FIRST), ObjectKind::Membership),
    ] {
        let object = ObjectContext {
            scope: scope(),
            key: &key,
        };
        let size = |size| Header::new(&object, size, context()).map_err(|error| error.code);
        assert_eq!(size(kind.max_body()).unwrap().kind(), kind);
        assert_eq!(code(size(0)), ErrorCode::ProtoSize);
        assert_eq!(code(size(kind.max_body() + 1)), ErrorCode::ProtoSize);

        let mut header = size(kind.max_body()).unwrap().encode();
        header[12..16].copy_from_slice(&[255; 4]);
        assert_eq!(code(read(&header, &object)), ErrorCode::ProtoSize);
    }
    let pointer = keys().vault_head();
    let object = ObjectContext {
        scope: scope(),
        key: &pointer,
    };
    assert!(Header::new(&object, 1, context()).is_err());
}
