use std::collections::BTreeMap;
use std::num::NonZeroU64;

use kr_crypto::fips1::Fips1;
use kr_crypto::names::Names;
use kr_crypto::object;
use kr_crypto::profile::{MemberKeys, Profile};
use kr_crypto::secret::Secret;
use kr_proto::diagnostics::{Component, ComponentId, Context, Entropy, TraceContext};
use kr_proto::envelope::{ObjectContext, ObjectKind, VaultFlags};
use kr_proto::scope::Scope;
use kr_proto::wire::Writer;

const VECTORS: &str = include_str!("../../../spec/vectors/kr-fips-1.txt");
const AUTHOR: [u8; 32] = [0x55; 32];
const COLLECTION: [u8; 16] = [0x66; 16];

struct FixedEntropy([u8; 32]);

impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> bool {
        let Ok(output) = <&mut [u8; 32]>::try_from(output) else {
            return false;
        };
        *output = self.0;
        true
    }
}

fn vectors() -> BTreeMap<&'static str, Vec<u8>> {
    let mut items = BTreeMap::new();
    for line in VECTORS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (name, value) = line.split_once(" = ").unwrap();
        let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty(), "{name}");
        let bytes = pairs
            .iter()
            .map(|part| u8::from_str_radix(std::str::from_utf8(part).unwrap(), 16).unwrap())
            .collect();
        assert!(items.insert(name, bytes).is_none(), "{name}");
    }
    items
}

fn payload(scope: &Scope, kind: ObjectKind) -> Vec<u8> {
    let mut record = Writer::new();
    scope.write(1, &mut record);
    record.present(2, &AUTHOR);
    // Synthetic Protobuf record bodies for the crypto envelope fixtures.
    match kind {
        ObjectKind::Segment => {
            record.uint(3, 1);
            record.message(5, |operation| {
                operation.message(1, |stamp| {
                    stamp.uint(1, 1);
                    stamp.message(2, |id| {
                        id.present(1, &AUTHOR);
                        id.uint(2, 1);
                    });
                });
                operation.present(2, &COLLECTION);
                operation.present(3, &[0x67; 16]);
                operation.uint(4, 1);
            });
        }
        ObjectKind::DeviceHead => {}
        ObjectKind::Snapshot => {
            record.present(3, &COLLECTION);
            record.uint(5, 1);
            record.uint(6, 1);
            record.present(7, &[]);
        }
        _ => unreachable!("only the three record fixtures reach this function"),
    }
    record.finish()
}

#[test]
fn reproduces_or_verifies_every_profile_vector() {
    let diagnostics = Context::new(
        TraceContext::UNAVAILABLE,
        Component::s1(ComponentId::Crypto),
    );
    let epoch_key = Secret::from_bytes([0x22; 32]);
    let routing_key = Secret::from_bytes([0x23; 32]);
    let scope = Scope {
        tenant_id: [0x33; 32],
        vault_id: [0x44; 32],
        flags: VaultFlags::ManagedTenant,
        profile: Fips1::ID,
        epoch: NonZeroU64::new(7).unwrap(),
    };
    let names = Names::new(&Fips1, &routing_key);
    let keys = names.vault_keys(scope.flags, &scope.tenant_id, &scope.vault_id);
    let device = names.device(&AUTHOR);
    let snapshot = names
        .snapshot(&mut FixedEntropy([0x77; 32]), diagnostics)
        .unwrap();
    let segment = keys.segment(device, NonZeroU64::MIN);
    let collection = Fips1
        .collection_key(&epoch_key, &scope.vault_id, &COLLECTION, diagnostics)
        .unwrap();
    let key = Fips1
        .object_key(
            &collection,
            ObjectKind::Segment,
            segment.as_str().as_bytes(),
            diagnostics,
        )
        .unwrap();
    let message = b"vector message";
    let aad = b"vector aad";
    let mut expected = vectors();
    let mut take = |name: &str| expected.remove(name).unwrap_or_else(|| panic!("{name}"));

    assert_eq!(take("digest"), Fips1.digest(message));
    assert_eq!(
        take("keyed_name"),
        Fips1.keyed_id(&routing_key, b"vector domain", message)
    );
    assert_eq!(take("device_route"), device);
    assert_eq!(take("snapshot_id"), snapshot);
    assert_eq!(take("chunk_id"), names.chunk(message));
    assert_eq!(take("collection_key"), collection.expose());
    assert_eq!(take("segment_object_key"), key.expose());
    let commitment = Fips1.epoch_commitment(&epoch_key, &scope, diagnostics);
    assert_eq!(take("epoch_commitment"), commitment.unwrap());
    let old_signer = take("signing_public_key");
    let signature = take("signature").try_into().unwrap();
    assert!(Fips1.verify(&old_signer, &[b"vector ", b"message"], &signature));
    assert_eq!(
        Fips1.open(&key, aad, &take("sealed_body")).unwrap(),
        message
    );

    let recipient = Fips1
        .restore_kem_key(&take("kem_private_key"), diagnostics)
        .unwrap();
    assert_eq!(Fips1.kem_public_key(&recipient), take("kem_public_key"));
    assert!(
        Fips1
            .unwrap(&recipient, aad, &take("wrapped_epoch_key"))
            .unwrap()
            .same_as(&epoch_key)
    );

    let signer = Fips1.generate_signing_key(diagnostics).unwrap();
    let public = Fips1.signing_public_key(&signer);
    for (name, kind, key) in [
        ("segment", ObjectKind::Segment, segment),
        (
            "device_head",
            ObjectKind::DeviceHead,
            keys.device_head(device),
        ),
        ("snapshot", ObjectKind::Snapshot, keys.snapshot(snapshot)),
    ] {
        let context = ObjectContext { scope, key: &key };
        let record = payload(&scope, kind);
        assert_eq!(take(&format!("{name}_path")), key.as_str().as_bytes());
        assert_eq!(take(&format!("{name}_plaintext")), record);
        let old_envelope = take(&format!("{name}_envelope"));
        let verified =
            object::verify(&Fips1, &context, &old_signer, &old_envelope, diagnostics).unwrap();
        let opened = object::open(&Fips1, &context, &collection, &verified, diagnostics).unwrap();
        assert_eq!(opened.record(kind).unwrap(), record);

        let new =
            object::seal(&Fips1, &context, &collection, &signer, &record, diagnostics).unwrap();
        let verified =
            object::verify(&Fips1, &context, &public, &new.envelope, diagnostics).unwrap();
        let opened = object::open(&Fips1, &context, &collection, &verified, diagnostics).unwrap();
        assert_eq!(opened.record(kind).unwrap(), record);
        assert_eq!(new.digest, Fips1.digest(&new.envelope));
    }
    assert!(expected.is_empty());
}
