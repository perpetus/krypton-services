//! Recovery keys and devices.

use std::collections::BTreeMap;
use std::path::PathBuf;

use kr_browser::Kind::Essentials;
use kr_browser::{Phase, Problem};

use crate::profile::{Folder, Profile, fresh, settle};

#[test]
fn a_new_recovery_key_replaces_the_old_one() {
    let folder = Folder::new();
    let (mut first, old) = Profile::create(&folder, "First", fresh());
    first.session().new_recovery_key();
    let new = first.seen().key.unwrap();
    assert_ne!(new, old);
    // Until the new one is saved, the old one is all that the user has.
    assert!(!first.seen().needs_key);
    drop(Profile::join(&folder, "Second", fresh(), &old));
    first.session().run();
    first.session().key_is_saved();
    assert!(first.seen().key.is_none() && first.seen().is_current);

    let failed = Profile::try_join(&folder, "Third", fresh(), &old)
        .err()
        .unwrap();
    assert_eq!(failed.problem, Problem::KeyWrong);
    drop(Profile::join(&folder, "Third", fresh(), &new));
}

#[test]
fn a_key_that_nobody_saw_is_noticed() {
    let folder = Folder::new();
    let (mut first, old) = Profile::create(&folder, "First", fresh());
    first.session().new_recovery_key();
    first.session().key_is_saved();
    first.session().new_recovery_key();
    first.restart();
    // The last saved key still works.
    assert!(!first.seen().needs_key);
    first.session().run();
    assert_eq!(first.seen().phase, Some(Phase::On));
    let failed = Profile::try_join(&folder, "Second", fresh(), &old).err();
    assert_eq!(failed.unwrap().problem, Problem::KeyWrong);
}

/// The user saves the key on the screen while the next one is being made.
#[test]
fn a_late_answer_does_not_end_a_saved_key() {
    let folder = Folder::new();
    let (mut first, old) = Profile::create(&folder, "First", fresh());
    folder.unplug();
    first.session().new_recovery_key();
    assert!(first.seen().key.is_none());
    first.session().key_is_saved();
    folder.plug_in();
    first.session().run();
    assert!(first.seen().key.is_some());
    drop(Profile::join(&folder, "Second", fresh(), &old));
}

#[test]
fn a_removed_device_stops() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.settle();
    let (id, ..) = first.seen().devices.into_iter().find(|d| !d.2).unwrap();
    first.session().remove_device(&id);
    assert_eq!(first.seen().devices.len(), 1);
    first.add(Essentials, "secret");
    first.settle();

    second.add(Essentials, "too late");
    second.push();
    second.session().run();
    assert_eq!(second.seen().phase, Some(Phase::Stopped));
    assert_eq!(second.seen().problem, Problem::Removed);
    assert_eq!(second.names(Essentials), ["too late"]);
    for _ in 0..2 {
        second.session().run();
        assert_eq!(second.seen().phase, Some(Phase::Stopped));
        second.restart();
        second.session().run();
    }

    // With the key it can come back, as a new device. Nothing is lost.
    let browser = second.state.borrow().browser.clone();
    drop(second);
    let second = Profile::join(&folder, "Second", browser, &key);
    assert_eq!(second.names(Essentials), ["secret", "too late"]);
}

#[test]
fn it_never_removes_itself() {
    let folder = Folder::new();
    let (mut first, _) = Profile::create(&folder, "First", fresh());
    let (id, ..) = first.seen().devices.remove(0);
    first.session().remove_device(&id);
    first.settle();
    assert_eq!(first.seen().devices.len(), 1);
    assert_eq!(first.seen().problem, Problem::None);
}

/// Two devices keep the folder in step through a cloud drive that lags. One of
/// them removes a device whose last change only the other one has read. That
/// change isn't lost, because the other one shows it.
#[test]
fn what_a_removed_device_wrote_stays() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let second = Profile::join(&folder, "Second", fresh(), &key);
    let third = Profile::join(&folder, "Third", fresh(), &key);
    let mut profiles = [second, third];
    first.settle();
    settle(&mut profiles);

    let slow = Folder::new();
    let before = folder.files();
    slow.write(before.clone());
    profiles[0].add(Essentials, "late");
    settle(&mut profiles);
    let [second, mut third] = profiles;

    first.folder = slow.path().to_owned();
    first.restart();
    let mut devices = first.seen().devices.into_iter();
    let (id, ..) = devices.find(|device| device.1 == "Second").unwrap();
    first.session().remove_device(&id);
    first.settle();
    assert_eq!(first.seen().devices.len(), 2);
    drop(second);
    // The drive catches up in both directions.
    let changed = |files: BTreeMap<PathBuf, Vec<u8>>| {
        let files = files.into_iter();
        files
            .filter(|(name, bytes)| before.get(name) != Some(bytes))
            .collect::<Vec<_>>()
    };
    let (theirs, ours) = (changed(slow.files()), changed(folder.files()));
    folder.write(theirs);
    slow.write(ours);
    third.settle();
    assert_eq!(third.names(Essentials), ["late"]);
    first.folder = folder.path().to_owned();
    first.restart();
    let mut profiles = [first, third];
    settle(&mut profiles);
    assert_eq!(profiles[0].names(Essentials), ["late"]);
}
