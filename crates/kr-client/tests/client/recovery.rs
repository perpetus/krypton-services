//! Damaged stores, old copies and lost devices.

use kr_client::{Change, Client, Notice, Request};
use kr_engine::audit::Role;
use kr_proto::diagnostics::ErrorCode;

use crate::browser::{Browser, policies};
use crate::device::{context, settle, vault};
use crate::random::Random;
use crate::store::Store;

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
