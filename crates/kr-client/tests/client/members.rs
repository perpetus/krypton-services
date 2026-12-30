//! Who gets in, who is kept out and what a rotation changes.

use kr_client::{Candidate, Change, Entry, Notice, Request};
use kr_crypto::fips1::Fips1;
use kr_crypto::secret::Secret;
use kr_engine::DeviceId;
use kr_engine::audit::Role;
use kr_proto::diagnostics::ErrorCode;

use crate::device::{Device, Keys, USER, context, settle, vault};
use crate::random::Random;
use crate::store::Store;

/// The member that stands for the way to unlock that was added last.
fn ways_to_unlock(device: &Device) -> Vec<DeviceId> {
    let members = &device.client.members().unwrap().members;
    let ways = members.iter().filter(|(_, member)| member.unlock.is_some());
    ways.map(|(id, _)| *id).collect()
}

fn unlock_error(secret: &Secret, store: &mut Store, random: &mut Random) -> ErrorCode {
    Device::unlock(secret, store, random).err().unwrap().code
}

#[test]
fn a_removed_device_is_kept_out() {
    let (mut store, mut random) = (Store::default(), Random::new(1));
    let mut devices = vault(3, &mut store, &mut random);
    let mut removed = devices.pop().unwrap();
    let before = removed.bookmark(&mut random);
    removed.sync_fully(&mut store);
    devices[0].sync_fully(&mut store);
    devices[0].change(Change::Remove(removed.id()), &mut store);

    let after = removed.bookmark(&mut random);
    removed.sync_fully(&mut store);
    assert_eq!(removed.stopped(), Some(ErrorCode::AuthRevoked));
    settle(&mut devices, &mut store);
    assert!(devices.iter().all(|device| device.has(&before)));
    assert!(devices.iter().all(|device| !device.has(&after)));

    // Not even an invitation to the latest epoch helps.
    let invitation = devices[0].client.invitation().unwrap();
    let entry = Entry::invited(
        removed.keys.identity(),
        invitation,
        Box::new(random.clone()),
        context(),
    );
    let denied = Device::enter(entry, Keys::generate(&mut random), &mut store, &mut random);
    assert_eq!(denied.err().unwrap().code, ErrorCode::AuthRevoked);
}

#[test]
fn what_the_remover_had_not_read_counts_nowhere() {
    let (mut store, mut random) = (Store::default(), Random::new(2));
    let mut devices = vault(3, &mut store, &mut random);
    let mut removed = devices.pop().unwrap();
    let before = store.objects.clone();
    let late = removed.bookmark(&mut random);
    removed.sync_fully(&mut store);
    devices[1].sync_fully(&mut store);
    assert!(devices[1].has(&late));

    let on_its_way = store.delay(before);
    devices[0].change(Change::Remove(removed.id()), &mut store);
    store.objects.extend(on_its_way);

    settle(&mut devices, &mut store);
    assert!(devices.iter().all(|device| !device.has(&late)));
}

#[test]
fn two_owners_change_the_members_at_once() {
    let (mut store, mut random) = (Store::default(), Random::new(3));
    let mut devices = vault(2, &mut store, &mut random);
    let epoch = devices[0].client.members().unwrap().epoch.get();
    let keys = Keys::generate(&mut random);
    let candidate = Candidate::of(&Fips1, &keys.identity().1, USER);
    let change = Change::AddDevice(candidate, Role::Owner);
    devices[0].client.change(change).unwrap();
    devices[1].client.change(Change::Rotate).unwrap();
    while devices.iter().any(|device| !device.waiting.is_empty()) {
        for device in &mut devices {
            if !device.waiting.is_empty() {
                device.answer(0, &mut store, true);
            }
            device.poll();
        }
    }
    settle(&mut devices, &mut store);
    for device in &mut devices {
        assert!(device.took(|notice| matches!(notice, Notice::Changed)));
        let members = device.client.members().unwrap();
        assert_eq!(members.epoch.get(), epoch + 2);
        assert!(members.members.contains_key(&keys.device));
    }
}

#[test]
fn a_reader_reads_and_nothing_else() {
    let (mut store, mut random) = (Store::default(), Random::new(4));
    let mut devices = vault(1, &mut store, &mut random);
    let reader = devices[0].let_in(Role::Reader, &mut store, &mut random);
    devices.push(reader);
    let mine = devices[0].bookmark(&mut random);
    let theirs = devices[1].bookmark(&mut random);
    for index in [0, 1, 0] {
        devices[index].sync_fully(&mut store);
    }
    assert!(devices[1].has(&mine) && devices[1].has(&theirs));
    assert!(!devices[0].has(&theirs));

    // It keeps what it can't send, and still comes to rest when others change
    // the same.
    devices[1].write(mine, 1, b"theirs");
    devices[0].write(mine, 1, b"mine");
    devices[0].sync_fully(&mut store);
    devices[1].sync_fully(&mut store);
    assert_eq!(devices[1].browser.map[&mine][&1], b"theirs");
    assert_eq!(devices[0].browser.map[&mine][&1], b"mine");

    devices[1].client.change(Change::Rotate).unwrap();
    devices[1].poll();
    devices[1].settle(&mut store);
    assert!(devices[1].took(|notice| {
        matches!(notice, Notice::ChangeFailed(error) if error.code == ErrorCode::AuthDenied)
    }));

    // Once it may write, what it kept goes out.
    let reader = devices[1].id();
    devices[0].change(Change::SetRole(reader, Role::Editor), &mut store);
    settle(&mut devices, &mut store);
    assert!(devices[0].has(&theirs));

    // But it can't lose that right again without leaving.
    let change = Change::SetRole(reader, Role::Reader);
    devices[0].client.change(change).unwrap();
    devices[0].poll();
    devices[0].settle(&mut store);
    assert!(devices[0].took(|notice| {
        matches!(notice, Notice::ChangeFailed(error) if error.code == ErrorCode::ProtoBody)
    }));
}

#[test]
fn a_secret_opens_the_vault_after_every_device_is_lost() {
    let (mut store, mut random) = (Store::default(), Random::new(5));
    let mut devices = vault(2, &mut store, &mut random);
    let secret = Secret::from_bytes(random.bytes());
    devices[0].add_unlock(&secret, &mut store);
    // It works after later changes too.
    devices[0].change(Change::Rotate, &mut store);
    settle(&mut devices, &mut store);
    let lost: Vec<_> = devices.iter().map(Device::id).collect();

    let mut found = Device::unlock(&secret, &mut store, &mut random).unwrap();
    found.sync_fully(&mut store);
    found.assert_consistent();
    assert_eq!(found.browser, devices[0].browser);
    for device in lost {
        found.change(Change::Remove(device), &mut store);
    }

    // The devices that weren't lost after all learn what happened.
    devices[0].sync_fully(&mut store);
    let id = found.id();
    assert!(devices[0].took(|notice| matches!(notice, Notice::Recovered(new) if *new == id)));
    assert_eq!(devices[0].stopped(), Some(ErrorCode::AuthRevoked));
}

#[test]
fn a_removed_secret_opens_nothing() {
    let (mut store, mut random) = (Store::default(), Random::new(6));
    let mut devices = vault(2, &mut store, &mut random);
    let [leaked, kept] = [(); 2].map(|()| Secret::from_bytes(random.bytes()));
    devices[0].add_unlock(&leaked, &mut store);
    let way = ways_to_unlock(&devices[0])[0];
    let copy = store.keys_with("/u/").pop().unwrap();
    let object = store.objects[&copy].clone();
    devices[0].add_unlock(&kept, &mut store);
    assert_eq!(store.keys_with("/u/").len(), 2);

    devices[0].change(Change::Remove(way), &mut store);
    assert_eq!(store.keys_with("/u/").len(), 1);
    let error = unlock_error(&leaked, &mut store, &mut random);
    assert_eq!(error, ErrorCode::AuthDenied);
    // Somebody could have kept a copy of what it opened.
    store.objects.insert(copy, object);
    let error = unlock_error(&leaked, &mut store, &mut random);
    assert_eq!(error, ErrorCode::AuthRevoked);

    let found = Device::unlock(&kept, &mut store, &mut random).unwrap();
    devices.push(found);
    settle(&mut devices, &mut store);
}

#[test]
fn a_secret_that_was_never_added_leaves_nothing_behind() {
    let (mut store, mut random) = (Store::default(), Random::new(7));
    let mut devices = vault(1, &mut store, &mut random);
    let secret = Secret::from_bytes(random.bytes());
    devices[0].client.add_unlock(secret.clone()).unwrap();
    devices[0].poll();
    while store.keys_with("/u/").is_empty() {
        devices[0].answer(0, &mut store, true);
    }
    // The browser dies before the vault knows about it.
    devices[0].reopen();
    let error = unlock_error(&secret, &mut store, &mut random);
    assert_eq!(error, ErrorCode::EngineChainGap);
    devices[0].sync_fully(&mut store);
    assert!(store.keys_with("/u/").is_empty());
}

#[test]
fn a_new_key_replaces_the_snapshots() {
    let (mut store, mut random) = (Store::default(), Random::new(8));
    let mut devices = vault(2, &mut store, &mut random);
    assert!(store.keys_with("/n/").is_empty());
    devices[0].change(Change::Rotate, &mut store);
    assert_eq!(store.keys_with("/n/").len(), 2);
    devices[1].change(Change::Rotate, &mut store);
    assert_eq!(store.keys_with("/n/").len(), 4);
    settle(&mut devices, &mut store);
}

#[test]
fn a_secret_works_even_if_the_vault_changed_meanwhile() {
    let (mut store, mut random) = (Store::default(), Random::new(9));
    let mut devices = vault(2, &mut store, &mut random);
    let secret = Secret::from_bytes(random.bytes());
    let is_object = |request: &Request| matches!(request, Request::Put { key, .. } if key.as_str().starts_with("k1/u/"));
    devices[0].client.add_unlock(secret.clone()).unwrap();
    devices[0].poll();
    devices[0].settle_except(&mut store, is_object);
    devices[1].change(Change::Rotate, &mut store);
    devices[0].sync();
    devices[0].settle_except(&mut store, is_object);
    // Only now does the object for the old epoch arrive. It has to be replaced.
    devices[0].settle(&mut store);
    assert!(devices[0].took(|notice| matches!(notice, Notice::Changed)));
    devices.push(Device::unlock(&secret, &mut store, &mut random).unwrap());
    settle(&mut devices, &mut store);
}

#[test]
fn a_removed_device_cannot_rewrite_its_log() {
    let (mut store, mut random) = (Store::default(), Random::new(10));
    let mut devices = vault(3, &mut store, &mut random);
    let mut removed = devices.pop().unwrap();
    let mut twin = removed.twin(&mut random);
    let mut elsewhere = Store {
        objects: store.objects.clone(),
        ..Store::default()
    };
    let forged = twin.bookmark(&mut random);
    twin.sync_fully(&mut elsewhere);
    let mut forgery = elsewhere.delay(store.objects.clone());
    forgery.retain(|key, _| key.contains("/s/"));
    assert_eq!(forgery.len(), 1);

    let real = removed.bookmark(&mut random);
    removed.sync_fully(&mut store);
    removed.bookmark(&mut random);
    removed.sync_fully(&mut store);
    devices[0].sync_fully(&mut store);
    devices[0].change(Change::Remove(removed.id()), &mut store);
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&real));

    // It still has access to the store and swaps one of its segments.
    // Without the snapshots, a new device has to read all logs.
    store.objects.extend(forgery);
    for key in store.keys_with("/n/") {
        store.objects.remove(&key);
    }
    let mut new = devices[0].let_in(Role::Owner, &mut store, &mut random);
    assert!(new.took(|notice| matches!(notice, Notice::Unreadable(..))));
    assert!(!new.has(&forged));
}
