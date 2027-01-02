//! The bytes of every record. `spec/vectors/records.txt` holds samples, so that
//! no change to them goes unnoticed.

use std::collections::{BTreeMap, BTreeSet};

use kr_crypto::secret::Secret;
use kr_engine::audit::{Role, TenantId};
use kr_engine::frontier::VersionVector;
use kr_engine::log::{DeviceHead, Gap, Op, Segment, SnapshotRef};
use kr_engine::membership::{Reason, Record};
use kr_engine::snapshot::Snapshot;
use kr_engine::wire::membership::MembershipRecord;
use kr_engine::wire::snapshot::SnapshotRecord;
use kr_engine::wire::{head, membership, segment, snapshot};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::envelope::{ProfileId, VaultFlags};
use kr_proto::scope::Scope;

use crate::samples::{VAULT, device, frontier, member, number, point, versions};

const VECTORS: &str = include_str!("../../../../spec/vectors/records.txt");
const DIGEST: [u8; 32] = [0xdd; 32];

fn scope() -> Scope {
    VAULT.scope(number(7))
}

fn sample_segment() -> Segment {
    let op = |kind, payload: &[u8]| Op {
        collection: [0x66; 16],
        entity: [0x67; 16],
        kind,
        payload: payload.to_vec(),
    };
    Segment {
        device: device(1),
        sequence: number(300),
        epoch: number(7),
        previous: Some([0x22; 32]),
        digest: DIGEST,
        lamport: number(70_000),
        deps: versions([(2, 5), (3, 128)]),
        ops: vec![op(2, b"payload"), op(3, b"")],
    }
}

fn first_segment() -> Segment {
    Segment {
        sequence: number(1),
        previous: None,
        deps: VersionVector::default(),
        ..sample_segment()
    }
}

fn sample_head() -> DeviceHead {
    let reference = SnapshotRef {
        id: [0x10; 32],
        digest: [0x11; 32],
        segments: number(428),
    };
    let gap = Gap {
        sequence: number(129),
        tried: 428,
    };
    DeviceHead {
        device: device(1),
        epoch: number(7),
        tip: Some(point(300, 0x22, 70_001)),
        applied: versions([(1, 300), (2, 128)]),
        snapshots: BTreeMap::from([([0x66; 16], reference)]),
        gaps: BTreeMap::from([(device(2), gap)]),
    }
}

fn sample_snapshot() -> SnapshotRecord {
    SnapshotRecord {
        snapshot: Snapshot {
            id: [0x10; 32],
            digest: DIGEST,
            author: device(1),
            collection: [0x66; 16],
            epoch: number(7),
            frontier: frontier([(1, point(300, 0x22, 70_001)), (2, point(128, 0x23, 9))]),
            chunks: BTreeSet::from([[0x12; 32]]),
        },
        policy: 1,
        policy_version: 1,
        state: b"state".to_vec(),
    }
}

fn sample_membership() -> MembershipRecord {
    let recovery = member(3, Role::UserRecovery, Some(1));
    MembershipRecord {
        record: Record {
            vault: VAULT,
            epoch: number(7),
            signed_by: device(1),
            previous: Some([0x22; 32]),
            digest: DIGEST,
            members: BTreeMap::from([
                (device(1), member(1, Role::Owner, None)),
                (device(3), recovery),
            ]),
            policy_digest: Some([0x24; 32]),
            reason: Reason::Remove,
            cutoffs: BTreeMap::from([
                (device(4), Some((number(128), [0x25; 32]))),
                (device(5), None),
            ]),
        },
        routing_key: Secret::from_bytes([0x26; 32]),
        previous_epoch_key: Some(Secret::from_bytes([0x27; 32])),
    }
}

fn first_membership() -> MembershipRecord {
    MembershipRecord {
        record: Record {
            epoch: number(1),
            previous: None,
            policy_digest: None,
            reason: Reason::Create,
            cutoffs: BTreeMap::new(),
            members: BTreeMap::from([(device(1), member(1, Role::Owner, None))]),
            ..sample_membership().record
        },
        previous_epoch_key: None,
        ..sample_membership()
    }
}

/// Reads a record and writes it again.
type Reader = fn(&[u8], &Scope) -> Result<Vec<u8>, ErrorCode>;

fn samples() -> Vec<(&'static str, Scope, Vec<u8>, Reader)> {
    let read_segment: Reader = |bytes, scope| {
        let record = segment::decode(bytes, scope, DIGEST)?;
        Ok(segment::encode(scope, &record))
    };
    let read_head: Reader = |bytes, scope| Ok(head::encode(scope, &head::decode(bytes, scope)?));
    let read_snapshot: Reader = |bytes, scope| {
        let record = snapshot::decode(bytes, scope, [0x10; 32], DIGEST)?;
        Ok(snapshot::encode(scope, &record))
    };
    let read_membership: Reader = |bytes, scope| {
        Ok(membership::encode(&membership::decode(
            bytes, scope, DIGEST,
        )?))
    };
    let (scope, first) = (scope(), VAULT.scope(number(1)));
    vec![
        (
            "segment",
            scope,
            segment::encode(&scope, &sample_segment()),
            read_segment,
        ),
        (
            "first_segment",
            scope,
            segment::encode(&scope, &first_segment()),
            read_segment,
        ),
        (
            "device_head",
            scope,
            head::encode(&scope, &sample_head()),
            read_head,
        ),
        (
            "snapshot",
            scope,
            snapshot::encode(&scope, &sample_snapshot()),
            read_snapshot,
        ),
        (
            "membership",
            scope,
            membership::encode(&sample_membership()),
            read_membership,
        ),
        (
            "first_membership",
            first,
            membership::encode(&first_membership()),
            read_membership,
        ),
    ]
}

#[test]
fn records_have_the_specified_bytes() {
    let vectors: BTreeMap<_, _> = VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(" = "))
        .collect();
    assert_eq!(vectors.len(), samples().len());
    for (name, _, bytes, _) in samples() {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(vectors.get(name), Some(&hex.as_str()), "{name} = {hex}");
    }
}

#[test]
fn records_come_back_as_they_were() {
    for (name, scope, bytes, read) in samples() {
        assert_eq!(read(&bytes, &scope), Ok(bytes), "{name}");
    }
    let bytes = segment::encode(&scope(), &sample_segment());
    let read = segment::decode(&bytes, &scope(), DIGEST);
    assert_eq!(read, Ok(sample_segment()));
    let bytes = head::encode(&scope(), &sample_head());
    assert_eq!(head::decode(&bytes, &scope()), Ok(sample_head()));
    let bytes = membership::encode(&sample_membership());
    let read = membership::decode(&bytes, &scope(), DIGEST).unwrap();
    assert_eq!(read.record, sample_membership().record);
}

/// A newer version may add fields. An older one skips them.
#[test]
fn unknown_fields_are_skipped() {
    for (name, scope, bytes, read) in samples() {
        let newer = [&bytes[..], &[0xfa, 0x07, 3, 1, 2, 3], &[0xf0, 0x07, 9]].concat();
        assert_eq!(read(&newer, &scope), Ok(bytes), "{name}");
    }
}

#[test]
fn a_record_counts_only_in_its_own_scope() {
    let changes: [fn(&mut Scope); 5] = [
        |scope| scope.tenant_id = TenantId([0; 32]).0,
        |scope| scope.vault_id[0] ^= 1,
        |scope| scope.flags = VaultFlags::ManagedTenant,
        |scope| scope.profile = ProfileId::Modern1,
        |scope| scope.epoch = number(8),
    ];
    for (name, scope, bytes, read) in samples() {
        for change in changes {
            let mut other = scope;
            change(&mut other);
            assert_eq!(read(&bytes, &other), Err(ErrorCode::ProtoScope), "{name}");
        }
    }
}

/// The envelope is authentic when a record is read, but its author can still be
/// up to no good.
#[test]
fn damaged_records_are_read_without_a_panic() {
    for (name, scope, bytes, read) in samples() {
        for index in 0..bytes.len() {
            _ = read(&bytes[..index], &scope);
            for change in [1, 2, 4, 0x80, 0xff] {
                let mut changed = bytes.clone();
                changed[index] ^= change;
                _ = read(&changed, &scope);
            }
        }
        // The scope comes first, and may come only once.
        let size = bytes[1] as usize + 2;
        let twice = [&bytes[..], &bytes[..size]].concat();
        assert_eq!(read(&twice, &scope), Err(ErrorCode::ProtoBody), "{name}");
        assert!(read(&bytes[size..], &scope).is_err(), "{name}");
        assert!(read(&[], &scope).is_err(), "{name}");
    }
}

#[test]
fn a_segment_says_where_it_belongs() {
    let read = |segment: &Segment| {
        let bytes = segment::encode(&scope(), segment);
        segment::decode(&bytes, &scope(), DIGEST).map(|_| ())
    };
    assert_eq!(read(&sample_segment()), Ok(()));
    let changes: [fn(&mut Segment); 5] = [
        |segment| segment.previous = None,
        |segment| segment.sequence = number(1),
        |segment| segment.deps = versions([(1, 2)]),
        |segment| segment.ops.clear(),
        |segment| segment.lamport = number(u64::MAX),
    ];
    for change in changes {
        let mut changed = sample_segment();
        change(&mut changed);
        assert_eq!(read(&changed), Err(ErrorCode::ProtoBody));
    }
}
