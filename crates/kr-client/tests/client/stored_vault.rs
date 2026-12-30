//! A vault as it was stored once. Everything that comes later must still be able
//! to unlock and read it.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;

use kr_client::Change;
use kr_crypto::secret::Secret;
use kr_engine::audit::Role;

use crate::browser::{MAP, TREE};
use crate::device::{Device, settle};
use crate::random::Random;
use crate::store::Store;

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/vault-1.txt"
);
const TITLE: &str = "\
# A whole vault of format 1, profile kr-fips-1, in hex. All keys are samples.
# `secret` is a recovery key. `map` and `tree` are the merged states of the
# collections 01.. (lww-map/1) and 02.. (ordered-tree/1). Every other line is a
# stored object under its key. The vault has had two devices. One was removed.
# Never write this file again. A later format gets a file of its own.
";

#[test]
fn a_vault_of_format_1_can_be_unlocked_and_read() {
    let file = std::fs::read_to_string(FILE).unwrap();
    let mut store = Store::default();
    for line in file.lines().filter(|line| !line.starts_with('#')) {
        let (name, value) = line.split_once(" = ").unwrap();
        let (digits, rest) = value.as_bytes().as_chunks::<2>();
        assert!(rest.is_empty());
        let bytes = digits
            .iter()
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
        store.objects.insert(name.to_owned(), bytes.collect());
    }
    let mut take = |name| store.objects.remove(name).unwrap();
    let (secret, map, tree) = (take("secret"), take("map"), take("tree"));
    let secret = Secret::from_bytes(secret.try_into().unwrap());

    // Snapshots and segments each hold all of it.
    for (missing, from_snapshots) in [("/s/00000000000000000001", true), ("/n/", false)] {
        let mut store = Store {
            objects: store.objects.clone(),
            ..Store::default()
        };
        store.objects.retain(|key, _| !key.contains(missing));
        let mut random = Random::new(41);
        let mut device = Device::unlock(&secret, &mut store, &mut random).unwrap();
        device.sync_fully(&mut store);
        assert_eq!(device.restarts > 0, from_snapshots);
        assert_eq!(device.state(MAP), map);
        assert_eq!(device.state(TREE), tree);
        device.assert_consistent();
    }
}

#[test]
#[ignore = "only for a new format"]
fn write_the_stored_vault() {
    let (mut store, mut random) = (Store::default(), Random::new(40));
    let secret = Secret::from_bytes(random.bytes());
    let mut first = Device::create(&mut random);
    first.sync_fully(&mut store);
    first.add_unlock(&secret, &mut store);
    let mut second = first.let_in(Role::Owner, &mut store, &mut random);
    for _ in 0..12 {
        for (index, device) in [&mut first, &mut second].into_iter().enumerate() {
            for _ in 0..3 {
                device.edit(index as u32, &mut random);
            }
            device.sync_fully(&mut store);
        }
    }
    let id = second.id();
    first.sync_fully(&mut store);
    first.change(Change::Remove(id), &mut store);
    first.edit(0, &mut random);
    settle(std::slice::from_mut(&mut first), &mut store);

    let mut file = TITLE.to_owned();
    let mut line = |name: &str, bytes: &[u8]| {
        write!(file, "{name} = ").unwrap();
        for byte in bytes {
            write!(file, "{byte:02x}").unwrap();
        }
        file.push('\n');
    };
    line("secret", secret.expose());
    line("map", &first.state(MAP));
    line("tree", &first.state(TREE));
    for (key, bytes) in &store.objects {
        line(key, bytes);
    }
    // Fails if there is a file already.
    let mut output = File::create_new(FILE).unwrap();
    output.write_all(file.as_bytes()).unwrap();
}
