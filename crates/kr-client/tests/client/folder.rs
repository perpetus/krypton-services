//! The same devices with a real folder as their store.

use std::path::PathBuf;

use kr_client::{Change, PutMode, Received, Request, Stored};
use kr_crypto::secret::Secret;
use kr_proto::diagnostics::{Error, ErrorCode, Fingerprint};
use kr_proto::layout::ObjectKey;
use store_folder::{FolderStore, KeyFingerprint};

use crate::device::{Device, context, settle, vault};
use crate::random::Random;
use crate::store::{Answer, Serve};

struct NoNames;

impl KeyFingerprint for NoNames {
    fn fingerprint(&self, _: &ObjectKey) -> Fingerprint {
        Fingerprint([0; 16])
    }
}

struct Folder {
    path: PathBuf,
    store: FolderStore<NoNames>,
}

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("{name}-{}", std::process::id());
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::create_dir_all(&path).unwrap();
        let store = FolderStore::open(&path, NoNames, context()).unwrap();
        Self { path, store }
    }

    fn remove(self) {
        drop(self.store);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

impl Serve for Folder {
    fn serve(&mut self, request: Request, arrives: bool) -> Answer {
        let stored = |outcome: Result<(), Error>| match outcome {
            Ok(()) if arrives => Stored::Done,
            Err(error) if error.code == ErrorCode::StorePrecondition => Stored::Conflict,
            _ => Stored::Failed,
        };
        match request {
            Request::Get { id, key, maximum } => {
                let answer = match self.store.get(&key, maximum, context()) {
                    Ok(step) => step.value.map_or(Received::Missing, Received::Bytes),
                    Err(error) if error.code == ErrorCode::StoreSize => Received::Bytes(Vec::new()),
                    Err(_) => Received::Failed,
                };
                Answer::Received(id, answer)
            }
            Request::Put {
                id,
                key,
                bytes,
                mode,
            } => {
                let outcome = match mode {
                    PutMode::Immutable => self.store.put_immutable(&key, &bytes, context()),
                    PutMode::Replace => self.store.replace_pointer(&key, &bytes, context()),
                };
                Answer::Stored(id, stored(outcome.map(|_| ())))
            }
            Request::Delete { id, key } => {
                let outcome = self.store.delete(&key, context());
                Answer::Stored(id, stored(outcome.map(|_| ())))
            }
            Request::Save(_) | Request::Apply(_) => unreachable!("not for the store"),
        }
    }
}

#[test]
fn devices_share_a_folder() {
    let mut random = Random::new(31);
    let mut folder = Folder::new("shared");
    let mut devices = vault(3, &mut folder, &mut random);
    let secrets = [(); 2].map(|()| Secret::from_bytes(random.bytes()));
    for secret in &secrets {
        devices[0].add_unlock(secret, &mut folder);
    }
    let removed = devices.pop().unwrap();
    devices[0].change(Change::Remove(removed.id()), &mut folder);
    devices.push(Device::unlock(&secrets[1], &mut folder, &mut random).unwrap());
    let kept = devices[2].bookmark(&mut random);
    for round in 0..30 {
        let device = &mut devices[round % 3];
        device.edit(round as u32 % 3, &mut random);
        device.sync();
        if round % 7 == 0 {
            device.reopen();
        } else {
            device.settle(&mut folder);
        }
    }
    settle(&mut devices, &mut folder);
    assert!(devices.iter().all(|device| device.has(&kept)));
    drop(devices);
    folder.remove();
}
