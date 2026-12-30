//! Browsers that do everything at random.

use std::collections::BTreeSet;

use kr_browser::Kind::{self, Essentials, Settings, Spaces};

use crate::profile::{Folder, LOOK, NAME, Profile, fresh, settle};

/// xorshift64*, so that a failing seed can be run again.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as usize % limit
    }
}

/// What the users did, by name.
#[derive(Default)]
struct Diary {
    made: usize,
    kept: BTreeSet<String>,
    deleted: BTreeSet<String>,
}

fn change(profile: &mut Profile, diary: &mut Diary, random: &mut Random) {
    let kind = [Spaces, Essentials][random.below(2)];
    let names = profile.names(kind);
    // The first Space always stays.
    let first = usize::from(kind == Spaces);
    let place = (names.len() > first).then(|| first + random.below(names.len() - first));
    match (random.below(8), place) {
        (0, Some(place)) => {
            profile.remove(kind, &names[place]);
            diary.kept.remove(&names[place]);
            diary.deleted.insert(names[place].clone());
        }
        (1..3, Some(place)) => {
            let to = random.below(names.len());
            profile.edit(kind, |list| {
                let item = list.items.remove(place);
                list.items.insert(to, item);
            });
        }
        (3, Some(place)) => profile.edit(kind, |list| {
            let look = format!("{}", diary.made);
            list.items[place].fields.insert(LOOK, look.into_bytes());
        }),
        (4, _) => profile.edit(Settings, |list| {
            let value = format!("{}", random.below(100));
            list.items[0].fields.insert(10, value.into_bytes());
        }),
        _ => {
            diary.made += 1;
            let name = format!("{}", diary.made);
            profile.add(kind, &name);
            diary.kept.insert(name);
        }
    }
}

fn names(profile: &Profile, kinds: [Kind; 2]) -> BTreeSet<String> {
    let names = kinds.map(|kind| profile.names(kind));
    names.into_iter().flatten().collect()
}

fn world(seed: u64, can_crash: bool) {
    let mut random = Random(seed * 2 + 1);
    let folder = Folder::new();
    let (first, key) = Profile::create(&folder, "0", fresh());
    let mut profiles = vec![first];
    for name in ["1", "2"] {
        profiles.push(Profile::join(&folder, name, fresh(), &key));
    }
    let mut diary = Diary::default();
    let mut is_away = false;
    // After a crash, a browser's changes are safe only once it has met the
    // vault again. Until then, nobody else knows them.
    let mut has_met = [true; 3];
    for _ in 0..100 {
        let index = random.below(profiles.len());
        let profile = &mut profiles[index];
        match random.below(14) {
            0..5 => change(profile, &mut diary, &mut random),
            5..7 => {
                profile.push();
                has_met[index] |= !is_away;
            }
            7..9 => {
                profile.session().run();
                has_met[index] |= !is_away;
            }
            9 => _ = profile.answer(),
            10 => profile.flush(),
            11 => {
                is_away = !is_away;
                if is_away {
                    folder.unplug();
                } else {
                    folder.plug_in();
                }
            }
            12 => {
                // The disk is full in the middle of something.
                profile.state.borrow_mut().saves_left = Some(random.below(4));
                profile.push();
                profile.session().run();
                _ = profile.answer();
                profile.state.borrow_mut().saves_left = Some(random.below(3));
                profile.restart();
                profile.state.borrow_mut().saves_left = None;
                profile.restart();
            }
            _ if can_crash && has_met[index] => {
                profile.push();
                profile.crash();
                has_met[index] = false;
            }
            _ => profile.restart(),
        }
    }
    if is_away {
        folder.plug_in();
    }
    settle(&mut profiles);
    let mut left = names(&profiles[0], [Spaces, Essentials]);
    left.remove("Home");
    if can_crash {
        let lost: Vec<_> = diary.kept.difference(&left).collect();
        assert!(lost.is_empty(), "seed {seed} lost {lost:?}");
    } else {
        assert_eq!(left, diary.kept, "seed {seed}");
        assert!(left.is_disjoint(&diary.deleted));
    }
    assert!(profiles[0].value(Spaces, 0, NAME).is_some());
}

/// Several at a time, because most of the time goes into waiting for the disk.
fn worlds(seeds: std::ops::Range<u64>, can_crash: bool) {
    std::thread::scope(|scope| {
        for seed in seeds {
            let thread = std::thread::Builder::new().name(format!("seed {seed}"));
            thread
                .spawn_scoped(scope, move || world(seed, can_crash))
                .unwrap();
        }
    });
}

#[test]
fn everyone_ends_up_with_the_same() {
    worlds(0..8, false);
}

#[test]
fn a_crash_loses_nothing_that_was_synced() {
    worlds(100..108, true);
}
