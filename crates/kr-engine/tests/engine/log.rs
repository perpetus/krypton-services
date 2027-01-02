//! In what order segments count, and what a snapshot replaces.

use std::collections::BTreeSet;

use kr_engine::audit::Role;
use kr_engine::frontier::{Frontier, LogPoint, VersionVector};
use kr_engine::log::{DeviceHead, Log, Op, Segment};
use kr_engine::snapshot::{Snapshot, bootstrap};
use kr_engine::{CollectionId, DeviceId};
use kr_proto::diagnostics::ErrorCode::{
    self, AuthDenied, EngineChainConflict, EngineChainGap, EngineDependency, EngineInvalidOp,
    EngineSnapshotCut, EngineStaleStage,
};

use crate::samples::{Members, context, device, frontier, number, point, versions};

const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;
const BOOKMARKS: CollectionId = [1; 16];
const TABS: CollectionId = [2; 16];

fn vault() -> Members {
    let mut vault = Members::new();
    vault.add(B, Role::Editor);
    vault.add(C, Role::Editor);
    vault
}

/// The digest of a segment is its sequence, so that a chain is easy to write.
fn segment(author: u8, sequence: u64, lamport: u64, deps: VersionVector) -> Segment {
    let op = |collection| Op {
        collection,
        entity: [9; 16],
        kind: 1,
        payload: Vec::new(),
    };
    Segment {
        device: device(author),
        sequence: number(sequence),
        epoch: number(3),
        previous: (sequence > 1).then(|| [sequence as u8 - 1; 32]),
        digest: [sequence as u8; 32],
        lamport: number(lamport),
        deps,
        ops: vec![op(BOOKMARKS), op(TABS)],
    }
}

fn judge(log: &Log, segment: Segment, vault: &Members) -> Result<(), ErrorCode> {
    let stage = log.stage(segment, &vault.chain, context());
    stage.map(|_| ()).map_err(|error| error.code)
}

fn apply(log: &mut Log, segment: Segment, vault: &Members) {
    let stage = log.stage(segment, &vault.chain, context()).unwrap();
    log.commit(stage.value, context()).unwrap();
}

fn head(author: u8, tip: Option<LogPoint>, applied: VersionVector) -> DeviceHead {
    DeviceHead {
        device: device(author),
        epoch: number(3),
        tip,
        applied,
        snapshots: Default::default(),
        gaps: Default::default(),
    }
}

fn observe(log: &mut Log, head: DeviceHead) -> Result<bool, ErrorCode> {
    let step = log.observe_head(head, context());
    step.map(|step| step.value).map_err(|error| error.code)
}

#[test]
fn a_head_must_advance_lamport_past_the_restored_frontier() {
    let mut log = Log::new(frontier([(A, point(2, 2, 10))]));
    let head = head(A, Some(point(3, 3, 10)), versions([(A, 3)]));
    assert_eq!(observe(&mut log, head), Err(EngineChainConflict));
}

#[test]
fn a_log_is_read_without_gaps_or_forks() {
    let vault = vault();
    let mut log = Log::new(Frontier::default());
    let none = VersionVector::default;
    assert_eq!(
        judge(&log, segment(A, 2, 5, none()), &vault),
        Err(EngineChainGap)
    );
    apply(&mut log, segment(A, 1, 1, none()), &vault);
    // Two operations, so the last one has the value 2.
    assert_eq!(log.frontier().lamport(), 2);

    assert_eq!(
        judge(&log, segment(A, 1, 1, none()), &vault),
        Err(EngineChainGap)
    );
    let mut fork = segment(A, 2, 3, none());
    fork.previous = Some([0xee; 32]);
    assert_eq!(judge(&log, fork, &vault), Err(EngineChainConflict));
    assert_eq!(
        judge(&log, segment(A, 2, 2, none()), &vault),
        Err(EngineInvalidOp)
    );
    let mut empty = segment(A, 2, 3, none());
    empty.ops.clear();
    assert_eq!(judge(&log, empty, &vault), Err(EngineInvalidOp));
    assert_eq!(
        judge(&log, segment(A, 2, u64::MAX, none()), &vault),
        Err(EngineInvalidOp)
    );
    assert_eq!(
        judge(&log, segment(9, 1, 1, none()), &vault),
        Err(AuthDenied)
    );
    assert_eq!(judge(&log, segment(A, 2, 3, none()), &vault), Ok(()));
}

#[test]
fn a_segment_waits_for_what_its_author_had_read() {
    let vault = vault();
    let mut log = Log::new(Frontier::default());
    let answer = segment(B, 1, 3, versions([(A, 1)]));
    assert_eq!(
        log.waits_for(&answer, &vault.chain),
        Some((device(A), number(1)))
    );
    assert_eq!(judge(&log, answer.clone(), &vault), Err(EngineDependency));
    apply(&mut log, segment(A, 1, 1, versions([])), &vault);
    assert_eq!(log.waits_for(&answer, &vault.chain), None);
    // Whoever has read a value counts on from there.
    let mut too_low = answer.clone();
    too_low.lamport = number(2);
    assert_eq!(judge(&log, too_low, &vault), Err(EngineInvalidOp));
    apply(&mut log, answer, &vault);
}

#[test]
fn nobody_waits_for_what_a_removed_device_wrote_too_late() {
    let mut vault = vault();
    let mut log = Log::new(Frontier::default());
    apply(&mut log, segment(A, 1, 1, versions([])), &vault);
    let answer = segment(B, 1, 9, versions([(A, 1), (C, 4)]));
    assert_eq!(
        log.waits_for(&answer, &vault.chain),
        Some((device(C), number(4)))
    );
    vault.remove(C, None);
    assert_eq!(judge(&log, answer, &vault), Ok(()));
}

#[test]
fn a_stage_counts_only_for_the_log_it_was_made_for() {
    let vault = vault();
    let mut log = Log::new(Frontier::default());
    let stage = |log: &Log, author| {
        let segment = segment(author, 1, 1, versions([]));
        log.stage(segment, &vault.chain, context()).unwrap().value
    };
    let (first, second) = (stage(&log, A), stage(&log, B));
    log.commit(first, context()).unwrap();
    let error = log.commit(second, context()).err().unwrap();
    assert_eq!(error.code, EngineStaleStage);
}

#[test]
fn an_older_head_changes_nothing_and_a_fork_is_noticed() {
    let mut log = Log::new(frontier([(A, point(2, 2, 4))]));
    let at = |sequence, digest, lamport| {
        let tip = Some(point(sequence, digest, lamport));
        head(A, tip, versions([(A, sequence)]))
    };
    assert_eq!(observe(&mut log, at(5, 5, 10)), Ok(true));
    assert_eq!(observe(&mut log, at(4, 4, 8)), Ok(false));
    assert_eq!(observe(&mut log, at(5, 5, 10)), Ok(false));
    assert_eq!(observe(&mut log, at(5, 6, 10)), Err(EngineChainConflict));
    assert_eq!(observe(&mut log, at(6, 6, 10)), Err(EngineChainConflict));
    assert_eq!(observe(&mut log, at(6, 6, 12)), Ok(true));

    let mut log = Log::new(frontier([(A, point(2, 2, 4))]));
    assert_eq!(observe(&mut log, at(2, 3, 4)), Err(EngineChainConflict));
    // A head has to know its own log.
    let odd = head(A, Some(point(3, 3, 6)), versions([(A, 2)]));
    assert_eq!(observe(&mut log, odd), Err(EngineChainConflict));
}

fn snapshot(collection: CollectionId, frontier: Frontier) -> Snapshot {
    Snapshot {
        id: [1; 32],
        digest: [2; 32],
        author: device(A),
        collection,
        epoch: number(3),
        frontier,
        chunks: BTreeSet::new(),
    }
}

fn start(log: &Log, vault: &Members, snapshots: &[Snapshot]) -> Result<Log, ErrorCode> {
    let enabled = BTreeSet::from([BOOKMARKS, TABS]);
    let step = bootstrap(log, &vault.chain, &enabled, snapshots, context());
    step.map(|step| step.value).map_err(|error| error.code)
}

#[test]
fn snapshots_skip_only_what_all_of_them_cover() {
    let vault = vault();
    let log = Log::new(Frontier::default());
    let newer = snapshot(
        BOOKMARKS,
        frontier([(A, point(3, 3, 6)), (B, point(1, 1, 9))]),
    );
    let older = snapshot(TABS, frontier([(A, point(1, 1, 2))]));
    let mut log = start(&log, &vault, &[newer, older]).unwrap();
    assert_eq!(*log.frontier(), frontier([(A, point(1, 1, 2))]));

    // The second segment is new for only one of the collections.
    let stage = |log: &Log, sequence, lamport| {
        let segment = segment(A, sequence, lamport, versions([]));
        log.stage(segment, &vault.chain, context()).unwrap().value
    };
    let second = stage(&log, 2, 3);
    let applied: Vec<_> = second
        .operations_to_apply()
        .map(|(_, op)| op.collection)
        .collect();
    assert_eq!(applied, [TABS]);
    log.commit(second, context()).unwrap();
    let third = stage(&log, 3, 5);
    log.commit(third, context()).unwrap();
    apply(&mut log, segment(B, 1, 8, versions([])), &vault);
    log.drop_passed_cuts();
    assert!(log.snapshot_cuts().is_empty());
    let fourth = stage(&log, 4, 9);
    assert_eq!(fourth.operations_to_apply().count(), 2);

    // Without a snapshot, a collection needs the whole log.
    let only = snapshot(BOOKMARKS, frontier([(A, point(3, 3, 6))]));
    let log = start(&Log::new(Frontier::default()), &vault, &[only]).unwrap();
    assert_eq!(*log.frontier(), Frontier::default());
}

#[test]
fn snapshots_that_contradict_a_log_are_refused() {
    let mut vault = vault();
    let here = Log::new(frontier([(A, point(3, 3, 6))]));
    let both = |points: Frontier| [BOOKMARKS, TABS].map(|id| snapshot(id, points.clone()));
    let judge =
        |log: &Log, vault: &Members, points: Frontier| start(log, vault, &both(points)).map(|_| ());
    assert_eq!(
        judge(&here, &vault, frontier([(A, point(5, 5, 10))])),
        Ok(())
    );
    for forked in [
        point(3, 4, 6),
        point(3, 3, 7),
        point(5, 5, 6),
        point(2, 2, 6),
    ] {
        let outcome = judge(&here, &vault, frontier([(A, forked)]));
        assert_eq!(outcome, Err(EngineChainConflict));
    }

    let unknown = snapshot([7; 16], frontier([(A, point(1, 1, 2))]));
    assert_eq!(
        start(&here, &vault, &[unknown]).err(),
        Some(EngineSnapshotCut)
    );
    let twice = snapshot(TABS, frontier([(A, point(1, 1, 2))]));
    let twice = [twice.clone(), twice];
    assert_eq!(start(&here, &vault, &twice).err(), Some(EngineSnapshotCut));

    // What a removed device wrote after its end counts in no snapshot. And if one
    // ends before that, nothing shows that it holds the same log.
    vault.remove(C, Some(point(2, 2, 4)));
    let with = |last: LogPoint| frontier([(A, point(5, 5, 10)), (C, last)]);
    assert_eq!(judge(&here, &vault, with(point(2, 2, 4))), Ok(()));
    for other in [point(1, 1, 2), point(2, 9, 4), point(3, 3, 6)] {
        assert_eq!(judge(&here, &vault, with(other)), Err(EngineSnapshotCut));
    }
}

#[test]
fn what_an_author_had_read_is_stated_once() {
    let earlier = versions([(A, 3), (B, 5)]);
    let later = versions([(A, 4), (B, 5), (C, 1)]);
    assert_eq!(later.since(&earlier), versions([(A, 4), (C, 1)]));
    assert!(later.covers(&earlier) && !earlier.covers(&later));
    let mut capped = later;
    let ids: [DeviceId; 3] = [device(A), device(B), device(C)];
    capped.cap(&ids[0], Some(number(9)));
    capped.cap(&ids[1], Some(number(2)));
    capped.cap(&ids[2], None);
    assert_eq!(capped, versions([(A, 4), (B, 2)]));
}
