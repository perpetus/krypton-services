//! Lists that several browsers change.

use kr_browser::Kind::{Essentials, Settings, Spaces};

use crate::profile::{Folder, LOOK, NAME, Profile, fresh, item, settle};

#[test]
fn a_second_browser_gets_everything() {
    let folder = Folder::new();
    let mut browser = fresh();
    let spaces = browser.lists.get_mut(&Spaces).unwrap();
    spaces.items.push(item(5, &[(NAME, "Work"), (LOOK, "red")]));
    spaces.next_id = 6;
    let (first, key) = Profile::create(&folder, "First", browser);

    let mut other = fresh();
    let spaces = other.lists.get_mut(&Spaces).unwrap();
    spaces.items[0] = item(1, &[(NAME, "Uni")]);
    spaces
        .items
        .push(item(2, &[(NAME, "Work"), (LOOK, "blue")]));
    spaces.items.push(item(3, &[(NAME, "Music")]));
    spaces.next_id = 4;
    let settings = other.lists.get_mut(&Settings).unwrap();
    settings.items[0] = item(1, &[(10, "x"), (12, "new")]);
    let second = Profile::join(&folder, "Second", other, &key);

    // The first Space is the same everywhere, and "Work" isn't there twice.
    assert_eq!(second.names(Spaces), ["Home", "Work", "Music"]);
    assert_eq!(second.value(Spaces, 1, LOOK).unwrap(), "red");
    assert_eq!(second.value(Settings, 0, 10).unwrap(), "a");
    // A setting that the first browser doesn't know yet.
    assert_eq!(second.value(Settings, 0, 12).unwrap(), "new");
    assert_eq!(second.value(Settings, 0, 11), None);

    let mut first = first;
    first.settle();
    assert_eq!(first.names(Spaces), ["Home", "Work", "Music"]);
    assert_eq!(first.value(Settings, 0, 12), None);
    let names: Vec<_> = first
        .seen()
        .devices
        .into_iter()
        .map(|d| (d.1, d.2))
        .collect();
    assert_eq!(names, [("First".into(), true), ("Second".into(), false)]);
}

#[test]
fn moves_and_deletes_arrive() {
    let folder = Folder::new();
    let (first, key) = Profile::create(&folder, "First", fresh());
    let second = Profile::join(&folder, "Second", fresh(), &key);
    let mut profiles = [first, second];
    for name in ["a", "b", "c", "d"] {
        profiles[0].add(Essentials, name);
    }
    settle(&mut profiles);
    profiles[1].edit(Essentials, |list| list.items.rotate_right(1));
    profiles[0].remove(Essentials, "b");
    profiles[0].push();
    settle(&mut profiles);
    assert_eq!(profiles[0].names(Essentials), ["d", "a", "c"]);
}

/// The second browser changes something else while the first one's change is on
/// its way into its preferences.
#[test]
fn a_change_during_an_apply_is_kept() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.add(Essentials, "theirs");
    first.settle();
    second.session().run();
    second.add(Essentials, "mine");
    // The offer comes too late, and so does the next one.
    assert!(second.answer());
    // Until the session knows the change, there is no point in asking again.
    second.session().run();
    assert!(second.state.borrow().offers.is_empty());
    second.add(Essentials, "mine too");
    settle(&mut [first, second]);
}

#[test]
fn kinds_can_be_left_out() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut browser = fresh();
    let essentials = browser.lists.remove(&Essentials).unwrap();
    let mut second = Profile::join(&folder, "Second", browser, &key);
    first.add(Essentials, "a");
    first.settle();
    second.settle();

    // Now the user wants them after all.
    let list = second
        .state
        .borrow_mut()
        .browser
        .lists
        .insert(Essentials, essentials);
    assert!(list.is_none());
    second.add(Essentials, "b");
    second.settle();
    assert_eq!(second.names(Essentials), ["a", "b"]);
    second.state.borrow_mut().browser.lists.remove(&Essentials);
    second.settle();
    first.settle();
    assert_eq!(first.names(Essentials), ["a", "b"]);
}

/// The first browser was updated and knows a new setting. The other one is
/// updated later, and its default must not replace the user's choice.
#[test]
fn an_update_does_not_reset_a_new_setting() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    let learn = |value: &'static str| {
        move |list: &mut kr_browser::List| {
            _ = list.items[0].fields.insert(20, value.into());
        }
    };
    first.edit(Settings, learn("chosen"));
    first.settle();
    second.settle();
    second.edit(Settings, learn("default"));
    second.settle();
    assert_eq!(second.value(Settings, 0, 20).unwrap(), "chosen");
    let mut profiles = [first, second];
    settle(&mut profiles);
    assert_eq!(profiles[0].value(Settings, 0, 20).unwrap(), "chosen");
}

/// Both give something a title that had none. The last one counts, also
/// when the other one's is already here but not shown yet.
#[test]
fn the_last_choice_counts() {
    let folder = Folder::new();
    let (first, key) = Profile::create(&folder, "First", fresh());
    let second = Profile::join(&folder, "Second", fresh(), &key);
    let mut profiles = [first, second];
    profiles[0].add(Essentials, "a");
    settle(&mut profiles);
    let look = |look: &'static str| {
        move |list: &mut kr_browser::List| {
            list.items[0].fields.insert(LOOK, look.into());
        }
    };
    profiles[0].edit(Essentials, look("red"));
    profiles[0].settle();
    profiles[1].session().run();
    assert_eq!(profiles[1].state.borrow().offers.len(), 1);
    profiles[1].edit(Essentials, look("blue"));
    settle(&mut profiles);
    assert_eq!(profiles[0].value(Essentials, 0, LOOK).unwrap(), "blue");
}

/// A value that is too long for the others stays where it is, and doesn't keep
/// the rest from syncing.
#[test]
fn long_values_stay_at_home() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    let long = "x".repeat(20_000);
    first.add(Essentials, "a");
    first.edit(Essentials, |list| {
        list.items[0].fields.insert(LOOK, long.clone().into());
    });
    first.settle();
    second.settle();
    assert_eq!(second.value(Essentials, 0, LOOK), None);
    second.add(Essentials, "b");
    second.settle();
    first.settle();
    assert_eq!(first.names(Essentials), ["a", "b"]);
    assert_eq!(first.value(Essentials, 0, LOOK).unwrap(), long);
}

#[test]
fn equal_names_stay_apart() {
    let folder = Folder::new();
    let with = |count: u64| {
        let mut browser = fresh();
        let list = browser.lists.get_mut(&Spaces).unwrap();
        list.items
            .extend((2..2 + count).map(|id| item(id, &[(NAME, "Work")])));
        list.next_id = 9;
        browser
    };
    let (first, key) = Profile::create(&folder, "First", with(2));
    let second = Profile::join(&folder, "Second", with(3), &key);
    let mut profiles = [first, second];
    settle(&mut profiles);
    assert_eq!(profiles[0].names(Spaces), ["Home", "Work", "Work", "Work"]);
}

/// Two devices have been on different pages of the same site when they meet.
#[test]
fn the_same_site_is_not_there_twice() {
    let folder = Folder::new();
    let with = |addresses: &[&str]| {
        let mut browser = fresh();
        let list = browser.lists.get_mut(&Essentials).unwrap();
        list.items = (1..)
            .zip(addresses)
            .map(|(id, url)| item(id, &[(NAME, url)]))
            .collect();
        list.next_id = 9;
        browser
    };
    let first = [
        "https://mail.example/inbox/1",
        "https://docs.example/a",
        "https://docs.example/b",
        "https://chat.example",
        "https://music.example/?list=1",
        "https://b.example/2",
    ];
    let (first, key) = Profile::create(&folder, "First", with(&first));
    let second = [
        "https://mail.example/settings",
        "https://docs.example/c",
        "https://chat.example.org/",
        "https://music.example#now",
        "http://b.example/2",
        "https://b.example/3",
        "https://b.example/2",
    ];
    let second = Profile::join(&folder, "Second", with(&second), &key);
    let mut profiles = [first, second];
    settle(&mut profiles);
    let expected = [
        "https://mail.example/inbox/1",
        "https://docs.example/a",
        "https://docs.example/b",
        "https://chat.example",
        "https://music.example/?list=1",
        "https://b.example/2",
        "https://docs.example/c",
        "https://chat.example.org/",
        "http://b.example/2",
        "https://b.example/3",
    ];
    assert_eq!(profiles[1].names(Essentials), expected);
}

/// A browser always has a Space, so the one that all share can't go.
#[test]
fn the_first_space_stays() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    first.add(Spaces, "Work");
    first.remove(Spaces, "Home");
    first.settle();
    let second = Profile::join(&folder, "Second", fresh(), &key);
    let mut names = second.names(Spaces);
    names.sort();
    assert_eq!(names, ["Home", "Work"]);
}

/// What the browser can't show as it was offered doesn't go back and forth.
#[test]
fn a_browser_may_know_better() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.add(Spaces, "a very long name");
    first.settle();
    second.session().run();
    let mut state = second.state.borrow_mut();
    let items = state.offers[0].lists.get_mut(&Spaces).unwrap();
    items[1].fields.insert(NAME, b"a very".to_vec());
    drop(state);
    second.settle();
    first.settle();
    assert_eq!(first.names(Spaces)[1], "a very long name");
    assert_eq!(second.names(Spaces)[1], "a very");
    first.add(Essentials, "a");
    first.settle();
    second.session().run();
    assert!(!second.state.borrow().offers[0].lists.contains_key(&Spaces));
    second.settle();
    second.restart();
    second.session().run();
    first.settle();
    assert_eq!(first.names(Spaces)[1], "a very long name");
}

/// A browser keeps a Space that has open tabs, although another device deleted
/// it. That is no reason to give it back to everybody.
#[test]
fn what_a_browser_keeps_does_not_come_back() {
    let folder = Folder::new();
    let (mut first, key) = Profile::create(&folder, "First", fresh());
    let mut second = Profile::join(&folder, "Second", fresh(), &key);
    first.add(Spaces, "Busy");
    first.settle();
    second.settle();
    let mut state = second.state.borrow_mut();
    let busy = state.browser.lists[&Spaces].items[1].id;
    state.keeps.push(busy);
    drop(state);
    first.remove(Spaces, "Busy");
    first.settle();
    second.settle();
    assert_eq!(second.names(Spaces), ["Home", "Busy"]);

    second.add(Spaces, "Notes");
    second.edit(Spaces, |list| list.items.swap(1, 2));
    second.settle();
    second.restart();
    second.settle();
    assert_eq!(second.names(Spaces), ["Home", "Notes", "Busy"]);
    first.settle();
    assert_eq!(first.names(Spaces), ["Home", "Notes"]);

    // Later its tabs are closed.
    second.state.borrow_mut().keeps.clear();
    second.remove(Spaces, "Busy");
    settle(&mut [first, second]);
}
