//! Folders that go away, disks that are full and browsers that die.

use std::fs;

use kr_browser::Kind::{Essentials, Settings, Spaces};
use kr_browser::{Phase, Problem, look};

use crate::profile::{Folder, LOOK, NAME, Profile, fresh, item, settle};

#[test]
fn a_missing_folder_delays_changes() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    for name in ["b", "c"] {
        first.add(Essentials, name);
    }
    first.settle();
    folder.unplug();
    first.add(Essentials, "a");
    first.remove(Essentials, "b");
    first.edit(Essentials, |list| {
        list.items[0].fields.insert(LOOK, b"mine".to_vec());
    });
    first.push();
    assert_eq!(first.seen().problem, Problem::FolderMissing);
    assert_eq!(first.seen().phase, Some(Phase::On));
    first.restart();
    first.session().run();
    assert_eq!(first.seen().problem, Problem::FolderMissing);
    // The vault's older values don't come back in the meantime.
    assert!(first.state.borrow().offers.is_empty());
    folder.plug_in();
    first.session().run();
    assert!(first.seen().is_current);
    let second = Profile::join(&folder, "Second", fresh(), &key);
    assert_eq!(second.names(Essentials), ["c", "a"]);
    assert_eq!(second.value(Essentials, 0, LOOK).unwrap(), "mine");
}

/// The browser never wrote its last changes, but the session had them. They
/// must not look like something that the user took back.
#[test]
fn lost_preferences_come_back() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.flush();
    second.flush();
    first.add(Essentials, "mine");
    first.edit(Settings, |list| {
        list.items[0].fields.insert(10, b"changed".to_vec());
    });
    first.settle();
    second.settle();
    assert_eq!(second.names(Essentials), ["mine"]);
    // Both lose it: the one that made it and the one that got it.
    first.crash();
    second.crash();
    assert!(first.names(Essentials).is_empty());
    let mut profiles = [first, second];
    settle(&mut profiles);
    assert_eq!(profiles[0].names(Essentials), ["mine"]);
    assert_eq!(profiles[0].value(Settings, 0, 10).unwrap(), "changed");
}

/// The browser goes back to where an entry had a title, before somebody cleared
/// that and renamed the entry. The title comes back, and so does the new name.
#[test]
fn lost_preferences_get_all_of_an_entry() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    second.add(Essentials, "a");
    second.edit(Essentials, |list| {
        list.items[0].fields.insert(LOOK, b"title".to_vec());
    });
    second.settle();
    second.flush();
    second.edit(Essentials, |list| {
        list.items[0].fields.remove(&LOOK);
        list.items[0].fields.insert(NAME, b"b".to_vec());
    });
    second.settle();
    first.settle();
    second.crash();
    // It can't be recognized by its name, so it is there a second time.
    let mut profiles = [first, second];
    settle(&mut profiles);
    assert_eq!(profiles[1].names(Essentials), ["b", "a"]);
    // The first Space always is.
    profiles[1].edit(Spaces, |list| {
        list.items[0].fields.insert(LOOK, b"icon".to_vec());
    });
    settle(&mut profiles);
    profiles[1].flush();
    profiles[1].edit(Spaces, |list| {
        list.items[0].fields.remove(&LOOK);
        list.items[0].fields.insert(NAME, b"Start".to_vec());
    });
    settle(&mut profiles);
    profiles[1].crash();
    settle(&mut profiles);
    assert_eq!(profiles[1].names(Spaces), ["Start"]);
    assert_eq!(profiles[1].value(Spaces, 0, LOOK).unwrap(), "icon");
}

/// The browser took an offer over and wrote it, then died before it could say
/// so.
#[test]
fn an_answer_can_get_lost() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.add(Spaces, "a");
    first.add(Spaces, "c");
    first.settle();
    second.session().run();
    let apply = second.state.borrow().offers[0].clone();
    let mut state = second.state.borrow_mut();
    state.browser.lists.get_mut(&Spaces).unwrap().items = apply.lists[&Spaces].clone();
    state.browser.lists.get_mut(&Spaces).unwrap().next_id = 9;
    state.browser.revision = apply.revision;
    state.browser.applied = apply.number;
    drop(state);
    // The user goes on before the browser dies.
    second.edit(Spaces, |list| {
        list.items.push(item(9, &[(NAME, "b")]));
        list.items[1].fields.insert(LOOK, b"mine".to_vec());
    });
    second.remove(Spaces, "c");
    second.restart();
    let mut profiles = [first, second];
    settle(&mut profiles);
    assert_eq!(profiles[0].names(Spaces), ["Home", "a", "b"]);
    assert_eq!(profiles[0].value(Spaces, 1, LOOK).unwrap(), "mine");
}

/// The browser remembers the last offer of an earlier session. The first offer
/// of the next one must not look as if it had been taken over already.
#[test]
fn offers_of_another_session_do_not_count() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    first.add(Essentials, "a");
    first.settle();
    let mut browser = fresh();
    browser.applied = 1;
    let mut second = Profile::try_join(&folder, "Second", browser, &key).unwrap();
    assert_eq!(second.state.borrow().offers.len(), 1);
    second.add(Essentials, "b");
    second.restart();
    let mut profiles = [first, second];
    settle(&mut profiles);
    let mut names = profiles[0].names(Essentials);
    names.sort();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn a_full_disk_ends_the_session() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    first.add(Essentials, "a");
    first.state.borrow_mut().saves_left = Some(0);
    first.push();
    assert_eq!(first.seen().problem, Problem::Failed);
    let saved = first.state.borrow().journal.clone();
    first.add(Essentials, "b");
    first.push();
    first.session().run();
    assert_eq!(first.state.borrow().journal, saved);
    first.state.borrow_mut().saves_left = None;
    first.restart();
    first.settle();
    let second = Profile::join(&folder, "Second", fresh(), &key);
    assert_eq!(second.names(Essentials), ["a", "b"]);
}

/// A cloud drive has brought only a part of the files so far.
#[test]
fn joining_waits_for_every_file() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    for name in ["a", "b"] {
        first.add(Essentials, name);
        first.settle();
    }
    let newest = newest_segment(&folder);
    let hidden = folder.path().join("hidden");
    fs::rename(&newest, &hidden).unwrap();
    let mut browser = fresh();
    let essentials = browser.lists.get_mut(&Essentials).unwrap();
    essentials.items.push(item(1, &[(NAME, "b")]));
    essentials.next_id = 2;
    let mut second = Profile::try_join(&folder, "Second", browser, &key).unwrap();
    assert_eq!(second.seen().phase, Some(Phase::SettingUp));
    assert_eq!(second.seen().problem, Problem::FilesMissing);
    fs::rename(&hidden, &newest).unwrap();
    second.settle();
    // It would be there twice if it had joined too early.
    assert_eq!(second.names(Essentials), ["a", "b"]);
    assert_eq!(second.seen().phase, Some(Phase::On));
}

fn newest_segment(folder: &Folder) -> std::path::PathBuf {
    let mut found = Vec::new();
    let mut open = vec![folder.path().to_owned()];
    while let Some(path) = open.pop() {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else if path.components().any(|part| part.as_os_str() == "s") {
                found.push(path);
            }
        }
    }
    found.sort();
    found.pop().unwrap()
}

#[test]
fn wrong_keys_are_told_apart() {
    let folder = Folder::new();
    let (_, key) = Profile::create(&folder, "First", fresh());
    let other = Folder::new();
    let (_, other_key) = Profile::create(&other, "Other", fresh());
    let problem = |key: &str| {
        let joined = Profile::try_join(&folder, "Second", fresh(), key);
        joined.err().unwrap().problem
    };
    assert_eq!(problem(&other_key), Problem::KeyWrong);
    assert_eq!(problem(&key[1..]), Problem::KeyMistyped);
    fs::remove_dir_all(folder.path()).unwrap();
    assert_eq!(problem(&key), Problem::FolderMissing);
}

#[test]
fn the_data_gets_a_folder_of_its_own() {
    let folder = Folder::new();
    let path = folder.path();
    let place = look(path).unwrap();
    assert!(place.path == path && !place.has_data);
    fs::write(path.join("letter.txt"), "Dear").unwrap();
    let place = look(path).unwrap();
    assert!(place.path == path.join("Krypton Sync") && !place.has_data);
    fs::create_dir_all(place.path.join("k1")).unwrap();
    for start in [path, &place.path] {
        let found = look(start).unwrap();
        assert!(found.path == place.path && found.has_data);
    }
    assert!(look(&path.join("nowhere")).is_err());
}
