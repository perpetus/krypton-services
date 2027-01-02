//! Damaged stores, old copies and lost devices.

use kr_client::{Change, Client, Notice, Request};
use kr_engine::audit::Role;
use kr_proto::diagnostics::ErrorCode;

use crate::browser::{Browser, policies};
use crate::device::{context, settle, vault};
use crate::random::Random;
use crate::store::Store;

/// Where the lowest byte of the epoch is in an envelope.
const EPOCH: usize = 23;

fn is_unreadable(notice: &Notice) -> bool {
    matches!(notice, Notice::Unreadable(..))
}

/// The newest object of this kind.
fn newest(store: &Store, before: &crate::store::Objects, part: &str) -> String {
    let mut new = store.keys_with(part);
    new.retain(|key| !before.contains_key(key));
    new.pop().unwrap()
}

#[test]
fn snapshots_replace_old_segments() {
    let (mut store, mut random) = (Store::default(), Random::new(11));
    let mut devices = vault(3, &mut store, &mut random);
    let mut away = devices.pop().unwrap();
    let kept = away.bookmark(&mut random);
    for _ in 0..5 {
        devices[0].bookmark(&mut random);
        devices[0].sync_fully(&mut store);
        settle(&mut devices, &mut store);
    }
    // Changing the key makes the first device write snapshots of all it has.
    devices[0].change(Change::Rotate, &mut store);
    for key in store.keys_with("/s/") {
        store.objects.remove(&key);
    }
    devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);

    let new = devices[0].let_in(Role::Owner, &mut store, &mut random);
    devices.push(new);
    away.sync_fully(&mut store);
    assert!(away.restarts > 0);
    devices.push(away);
    settle(&mut devices, &mut store);
    assert!(devices.iter().all(|device| device.has(&kept)));
}

#[test]
fn a_damaged_snapshot_is_made_up_for_by_the_logs() {
    let (mut store, mut random) = (Store::default(), Random::new(12));
    let mut devices = vault(2, &mut store, &mut random);
    devices[0].change(Change::Rotate, &mut store);
    let snapshots = store.keys_with("/n/");
    store.objects.remove(&snapshots[0]);
    store.objects.get_mut(&snapshots[1]).unwrap()[100] ^= 1;
    let new = devices[1].let_in(Role::Owner, &mut store, &mut random);
    devices.push(new);
    settle(&mut devices, &mut store);
}

/// Until the logs have caught up with the newer one, the data isn't from any
/// point in time.
#[test]
fn snapshots_of_different_ages_are_not_shown_together() {
    for missing in [0, 1] {
        let (mut store, mut random) = (Store::default(), Random::new(22));
        let mut devices = vault(2, &mut store, &mut random);
        // Long enough that a new device doesn't read all of it.
        for _ in 0..70 {
            devices[0].bookmark(&mut random);
            devices[0].sync_fully(&mut store);
        }
        devices[0].change(Change::Rotate, &mut store);
        settle(&mut devices, &mut store);
        let before = store.objects.clone();
        let late = devices[1].bookmark(&mut random);
        devices[1].change(Change::Rotate, &mut store);
        let mut newer = store.keys_with("/n/");
        newer.retain(|key| !before.contains_key(key));
        assert_eq!(newer.len(), 2);
        store.objects.remove(&newer[missing]);

        let mut new = devices[1].admit(Role::Owner, &mut store, &mut random);
        let is_segment = |request: &Request| matches!(request, Request::Get { key, .. } if key.as_str().contains("/s/"));
        new.sync();
        // It looks at a few of them to see whether the snapshots fit the logs.
        while new.restarts == 0 {
            new.answer(0, &mut store, true);
        }
        new.settle_except(&mut store, is_segment);
        assert!(new.restarts == 1 && !new.waiting.is_empty() && !new.has(&late));
        new.settle(&mut store);
        assert!(new.has(&late));
        devices.push(new);
        settle(&mut devices, &mut store);
    }
}

#[test]
fn one_damaged_log_does_not_stop_the_others() {
    let (mut store, mut random) = (Store::default(), Random::new(13));
    let mut devices = vault(3, &mut store, &mut random);
    let before = store.objects.clone();
    let damaged = devices[1].bookmark(&mut random);
    devices[1].sync_fully(&mut store);
    let key = newest(&store, &before, "/s/");
    let healthy = devices[2].bookmark(&mut random);
    devices[2].sync_fully(&mut store);

    let good = store.objects[&key].clone();
    let last = good.len() - 1;
    let mut flipped = good.clone();
    flipped[last] ^= 1;
    let other = store.objects[&store.keys_with("/s/")[0]].clone();
    let too_large = vec![0; 2 << 20];
    let short = good[..last].to_vec();
    // Changed, cut short, replaced by another segment, too large, or gone.
    let ways = [
        Some(flipped),
        Some(short),
        Some(other),
        Some(too_large),
        None,
    ];
    for bad in ways {
        match bad {
            Some(bad) => store.objects.insert(key.clone(), bad),
            None => store.objects.remove(&key),
        };
        devices[0].sync_fully(&mut store);
        assert!(devices[0].took(is_unreadable));
        assert!(!devices[0].has(&damaged) && devices[0].has(&healthy));
    }
    // What it writes meanwhile still gets out.
    let mine = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);
    devices[2].sync_fully(&mut store);
    assert!(devices[2].has(&mine));

    store.objects.insert(key, good);
    devices[0].notices.clear();
    settle(&mut devices, &mut store);
    assert!(devices[0].has(&damaged) && !devices[0].took(is_unreadable));
}

#[test]
fn a_damaged_head_does_not_stop_the_others() {
    let (mut store, mut random) = (Store::default(), Random::new(14));
    let mut devices = vault(2, &mut store, &mut random);
    let before = store.objects.clone();
    let late = devices[1].bookmark(&mut random);
    devices[1].sync_fully(&mut store);
    let is_new =
        |(key, bytes): &(&String, &Vec<u8>)| before.get(*key).is_some_and(|old| old != *bytes);
    let key = store.objects.iter().find(is_new).unwrap().0.clone();
    let good = store.objects.insert(key.clone(), vec![0; 300]).unwrap();
    let mine = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);
    assert!(devices[0].took(is_unreadable));
    devices[1].sync_fully(&mut store);
    assert!(devices[1].has(&mine) && !devices[0].has(&late));
    store.objects.insert(key, good);
    settle(&mut devices, &mut store);
    assert!(devices[0].has(&late));
}

/// Whoever is stuck asks for a snapshot, and anyone who has read on writes one.
#[test]
fn a_segment_that_nobody_can_read_any_more_is_made_up_for() {
    for is_gone in [false, true] {
        let (mut store, mut random) = (Store::default(), Random::new(23));
        let mut devices = vault(3, &mut store, &mut random);
        let before = store.objects.clone();
        let damaged = devices[1].bookmark(&mut random);
        devices[1].sync_fully(&mut store);
        let later = devices[1].bookmark(&mut random);
        devices[1].sync_fully(&mut store);
        devices[2].sync_fully(&mut store);
        let mut keys = store.keys_with("/s/");
        keys.retain(|key| !before.contains_key(key));
        if is_gone {
            store.objects.remove(&keys[0]);
        } else {
            store.objects.get_mut(&keys[0]).unwrap()[200] ^= 1;
        }
        // The author is away. The third device helps just as well.
        for _ in 0..6 {
            devices[0].sync_fully(&mut store);
            devices[2].sync_fully(&mut store);
        }
        assert!(devices[0].has(&damaged) && devices[0].has(&later));
        let snapshots = store.keys_with("/n/").len();
        settle(&mut devices, &mut store);
        for _ in 0..6 {
            settle(&mut devices, &mut store);
        }
        assert_eq!(store.keys_with("/n/").len(), snapshots);
        assert!(!devices[0].client.is_idle() || devices[0].client.is_current());
    }
}

/// Snapshots are written for as much new data as makes them worth it, however
/// many edits that is.
#[test]
fn a_snapshot_waits_until_the_log_is_large_enough() {
    for (value, limit) in [(16, 64 * 1024), (12_000, 64 * 1024)] {
        let (mut store, mut random) = (Store::default(), Random::new(30));
        let mut devices = vault(2, &mut store, &mut random);
        let snapshots = store.keys_with("/n/").len();
        let entry = devices[0].bookmark(&mut random);
        for _ in 0..200 {
            if store.keys_with("/n/").len() > snapshots {
                break;
            }
            devices[0].write(entry, 1, &vec![random.pick(&[1, 2, 3]).unwrap(); value]);
            for device in &mut devices {
                device.sync_fully(&mut store);
                // What it saw before a restart counts too.
                device.reopen();
            }
        }
        let segments = store.keys_with("/s/");
        let log: usize = segments.iter().map(|key| store.objects[key].len()).sum();
        assert!((limit..limit * 5 / 4).contains(&log), "{log} for {value}");
        settle(&mut devices, &mut store);
        // Only one of the two wrote them.
        let written = store.keys_with("/n/").len() - snapshots;
        assert_eq!(written, policies().len());
    }
}

/// A segment that is only late costs nobody a snapshot.
#[test]
fn a_late_segment_is_waited_for() {
    let (mut store, mut random) = (Store::default(), Random::new(24));
    let mut devices = vault(2, &mut store, &mut random);
    let before = store.objects.clone();
    let late = devices[1].bookmark(&mut random);
    devices[1].sync_fully(&mut store);
    let key = newest(&store, &before, "/s/");
    let good = store.objects.remove(&key).unwrap();
    let snapshots = store.keys_with("/n/").len();
    for _ in 0..3 {
        devices[0].sync_fully(&mut store);
        devices[1].sync_fully(&mut store);
    }
    assert!(devices[0].took(is_unreadable) && !devices[0].client.is_current());
    store.objects.insert(key, good);
    settle(&mut devices, &mut store);
    assert!(devices[0].has(&late));
    assert_eq!(store.keys_with("/n/").len(), snapshots);
}

/// On a drive that is always late, a device soon stops asking for snapshots.
#[test]
fn a_slow_drive_costs_ever_fewer_snapshots() {
    let (mut store, mut random) = (Store::default(), Random::new(29));
    let mut devices = vault(2, &mut store, &mut random);
    let snapshots = store.keys_with("/n/").len();
    for _ in 0..20 {
        let before = store.objects.clone();
        let late = devices[1].bookmark(&mut random);
        devices[1].sync_fully(&mut store);
        let key = newest(&store, &before, "/s/");
        let good = store.objects.remove(&key).unwrap();
        for _ in 0..6 {
            devices[0].sync_fully(&mut store);
            devices[1].sync_fully(&mut store);
        }
        store.objects.insert(key, good);
        settle(&mut devices, &mut store);
        assert!(devices[0].has(&late));
    }
    let helped = (store.keys_with("/n/").len() - snapshots) / policies().len();
    assert_eq!(helped, 1);
}

/// A third device has read what the two of them can't read any more.
#[test]
fn devices_that_are_stuck_at_each_other_get_help() {
    let (mut store, mut random) = (Store::default(), Random::new(25));
    let mut devices = vault(3, &mut store, &mut random);
    let before = store.objects.clone();
    let mut new = Vec::new();
    for device in &mut devices[..2] {
        for _ in 0..3 {
            new.push(device.bookmark(&mut random));
            device.publish();
            device.settle(&mut store);
        }
    }
    devices[2].sync_fully(&mut store);
    for key in store.keys_with("/s/") {
        if !before.contains_key(&key) {
            store.objects.insert(key, vec![3; 700]);
        }
    }
    for _ in 0..8 {
        for device in &mut devices {
            device.sync_fully(&mut store);
            assert_eq!(device.stopped(), None);
        }
    }
    settle(&mut devices, &mut store);
    assert!(new.iter().all(|id| devices.iter().all(|it| it.has(id))));
}

/// A snapshot isn't worth it if this device would have to read something of its
/// own again that is damaged too. It keeps what it has.
#[test]
fn a_device_never_gives_up_what_it_could_not_read_again() {
    let (mut store, mut random) = (Store::default(), Random::new(28));
    let mut devices = vault(2, &mut store, &mut random);
    let before = store.objects.clone();
    let mut new = Vec::new();
    for device in &mut devices {
        new.push(device.bookmark(&mut random));
        device.publish();
        device.settle(&mut store);
    }
    for key in store.keys_with("/s/") {
        if !before.contains_key(&key) {
            store.objects.insert(key, vec![3; 700]);
        }
    }
    for _ in 0..8 {
        for (device, mine) in devices.iter_mut().zip(&new) {
            device.sync_fully(&mut store);
            assert_eq!((device.stopped(), device.restarts), (None, 0));
            assert!(device.has(mine));
        }
    }
    // They still hear of each other's later edits, as far as those don't build
    // on what is lost, and go on by themselves.
    devices[0].reopen();
    assert!(devices[0].has(&new[0]));
}

#[test]
fn a_device_replaces_its_own_damaged_head() {
    let (mut store, mut random) = (Store::default(), Random::new(26));
    let mut devices = vault(2, &mut store, &mut random);
    let before = store.objects.clone();
    let first = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);
    let is_new =
        |(key, bytes): &(&String, &Vec<u8>)| before.get(*key).is_some_and(|old| old != *bytes);
    let key = store.objects.iter().find(is_new).unwrap().0.clone();
    let good = store.objects[&key].clone();
    let mut later_epoch = good.clone();
    later_epoch[EPOCH] ^= 1;
    for bad in [Vec::new(), good[..90].to_vec(), vec![0; 300], later_epoch] {
        store.objects.insert(key.clone(), bad.clone());
        devices[0].reopen();
        devices[0].sync_fully(&mut store);
        assert_eq!(devices[0].stopped(), None);
        assert!(store.objects[&key] != bad);
        settle(&mut devices, &mut store);
        assert!(devices[1].has(&first));
    }
}

/// A device can't tell what an epoch says that it doesn't find. But it doesn't
/// call itself up to date either.
#[test]
fn a_missing_epoch_is_noticed() {
    let (mut store, mut random) = (Store::default(), Random::new(27));
    let mut devices = vault(3, &mut store, &mut random);
    let before = store.objects.clone();
    devices[0].change(Change::Rotate, &mut store);
    let key = newest(&store, &before, "/m/");
    let good = store.objects.remove(&key).unwrap();
    let new = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);
    devices[1].sync_fully(&mut store);
    assert!(devices[1].took(is_unreadable) && !devices[1].has(&new));
    store.objects.insert(key, good);
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&new));
}

#[test]
fn garbage_in_place_of_the_next_epoch_blocks_only_changes() {
    let (mut store, mut random) = (Store::default(), Random::new(15));
    let mut devices = vault(2, &mut store, &mut random);
    let last = store.keys_with("/m/").pop().unwrap();
    let (prefix, number) = last.rsplit_once('/').unwrap();
    let next = format!(
        "{prefix}/{:0>1$}",
        number.parse::<u64>().unwrap() + 1,
        number.len()
    );
    store.objects.insert(next.clone(), vec![1; 5000]);

    let new = devices[0].bookmark(&mut random);
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&new));
    assert!(devices[1].took(|notice| matches!(notice, Notice::BadEpoch(_))));
    devices[0].client.change(Change::Rotate).unwrap();
    devices[0].poll();
    devices[0].settle(&mut store);
    assert!(devices[0].took(|notice| matches!(notice, Notice::ChangeFailed(_))));

    store.objects.remove(&next);
    devices[0].change(Change::Rotate, &mut store);
    settle(&mut devices, &mut store);
}

#[test]
fn a_cloned_device_stops_before_it_does_harm() {
    let (mut store, mut random) = (Store::default(), Random::new(16));
    let mut devices = vault(2, &mut store, &mut random);
    let mut twin = devices[0].twin(&mut random);

    // Taking turns, both go on from what the other one wrote.
    let first = twin.bookmark(&mut random);
    twin.sync_fully(&mut store);
    devices[0].reopen();
    devices[0].sync_fully(&mut store);
    assert!(devices[0].has(&first));

    // At the same time, only one can be this device.
    twin.reopen();
    twin.sync_fully(&mut store);
    let second = devices[0].bookmark(&mut random);
    devices[0].publish();
    devices[0].settle(&mut store);
    let third = twin.bookmark(&mut random);
    twin.publish();
    twin.settle(&mut store);
    assert_eq!(twin.stopped(), Some(ErrorCode::EngineChainConflict));
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&second) && !devices[1].has(&third));
}

#[test]
fn an_old_copy_of_the_journal_catches_up() {
    let (mut store, mut random) = (Store::default(), Random::new(17));
    let mut devices = vault(2, &mut store, &mut random);
    let journal = devices[0].journal.clone();
    let browser = devices[0].browser.clone();
    let mut mine = Vec::new();
    for _ in 0..20 {
        mine.push(devices[0].bookmark(&mut random));
        devices[0].sync_fully(&mut store);
    }
    // The user restores an older backup of the profile.
    devices[0].journal = journal;
    devices[0].browser = browser;
    devices[0].reopen();
    mine.push(devices[0].bookmark(&mut random));
    settle(&mut devices, &mut store);
    assert!(
        mine.iter()
            .all(|id| devices.iter().all(|device| device.has(id)))
    );
}

#[test]
fn a_browser_that_lost_its_data_gets_it_back() {
    let (mut store, mut random) = (Store::default(), Random::new(21));
    let mut devices = vault(2, &mut store, &mut random);
    let before = devices[0].browser.clone();
    devices[0].browser = Browser::default();
    devices[0].client.show_all();
    settle(&mut devices, &mut store);
    assert_eq!(devices[0].browser, before);
}

#[test]
fn a_damaged_journal_is_noticed() {
    let (mut store, mut random) = (Store::default(), Random::new(18));
    let mut devices = vault(2, &mut store, &mut random);
    let draft = devices[0].bookmark(&mut random);

    // The data itself can be read again.
    let states: Vec<_> = devices[0].journal.keys().cloned().collect();
    for key in states.iter().filter(|key| key.starts_with("state/")) {
        devices[0].journal.insert(key.clone(), vec![7; 9]);
    }
    devices[0].reopen();
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&draft));

    // How far it had read can't.
    devices[0].journal.insert("cursor".to_owned(), vec![7; 9]);
    let entropy = Box::new(random.clone());
    let keys = devices[0].keys.identity();
    let opened = Client::open(keys, &devices[0].journal, &policies(), entropy, context());
    assert!(opened.is_err());
}

#[test]
fn nothing_leaves_before_it_is_saved() {
    let (mut store, mut random) = (Store::default(), Random::new(19));
    let mut device = vault(1, &mut store, &mut random).remove(0);
    let op = device.browser.create(&mut random);
    device.client.edit(vec![op]).unwrap();
    device.client.publish();
    for _ in 0..2 {
        assert!(matches!(device.client.poll(), Some(Request::Save(_))));
        assert!(device.client.poll().is_none());
        device.client.saved();
    }
    assert!(matches!(device.client.poll(), Some(Request::Put { .. })));
}

#[test]
fn a_change_the_host_did_not_apply_is_repeated() {
    let (mut store, mut random) = (Store::default(), Random::new(20));
    let mut devices = vault(2, &mut store, &mut random);
    let new = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut store);
    devices[1].sync();
    devices[1].settle_except(&mut store, |request| matches!(request, Request::Apply(_)));
    assert!(!devices[1].waiting.is_empty() && !devices[1].has(&new));
    devices[1].reopen();
    devices[1].sync_fully(&mut store);
    assert!(devices[1].has(&new));
    devices[1].assert_consistent();
}
