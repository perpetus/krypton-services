pub(crate) mod process;
#[cfg(windows)]
mod windows;

use std::fs;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use kr_proto::diagnostics::{Component, ComponentId, Context, Error, ErrorCode, Fingerprint};
use kr_proto::layout::{ObjectKey, VaultKeys, unlock};

use crate::{FolderMode, FolderStore, KeyFingerprint};

const DEVICE: [u8; 16] = [0x42; 16];
const FIRST: NonZeroU64 = NonZeroU64::MIN;

fn context() -> Context {
    use kr_proto::diagnostics::TraceContext;
    Context::new(TraceContext::UNAVAILABLE, Component::s1(ComponentId::Host))
}

fn keys() -> VaultKeys {
    VaultKeys::new([0; 16], [0x23; 16])
}

#[derive(Clone, Copy)]
struct TestFingerprint;

impl KeyFingerprint for TestFingerprint {
    fn fingerprint(&self, _key: &ObjectKey) -> Fingerprint {
        Fingerprint([0x5a; 16])
    }
}

fn open(path: &Path) -> FolderStore<TestFingerprint> {
    FolderStore::open(path, TestFingerprint, context()).unwrap()
}

fn object_file(mount: &Path, key: &ObjectKey) -> PathBuf {
    mount.join(key.as_str()).join(".object")
}

fn code<T>(result: Result<T, Error>) -> ErrorCode {
    match result {
        Ok(_) => panic!("expected a store error"),
        Err(error) => error.code,
    }
}

struct Temp(PathBuf);

impl Temp {
    /// File systems differ, so `KRYPTON_STORE_TESTS` can name another folder.
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap();
        let parent = std::env::var_os("KRYPTON_STORE_TESTS")
            .map_or_else(|| workspace.join("target/store/tmp"), PathBuf::from);
        fs::create_dir_all(&parent).unwrap();
        loop {
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("test-{}-{number}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to create test directory: {error}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn mount(&self) -> PathBuf {
        let path = self.0.join("mount");
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && !thread::panicking()
        {
            panic!("failed to remove test directory: {error}");
        }
    }
}

#[test]
fn all_operations_and_full_keys() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let keys = keys();
    let entries = [
        (keys.membership(FIRST), false),
        (keys.membership_head(), true),
        (keys.device_head(DEVICE), true),
        (keys.segment(DEVICE, FIRST), false),
        (keys.segment_range(DEVICE, FIRST, FIRST).unwrap(), false),
        (keys.vault_head(), false),
        (keys.snapshot([1; 32]), false),
        (keys.chunk([2; 32]), false),
        (keys.gc_plan(FIRST), false),
        (keys.inbox(DEVICE, FIRST), false),
        (unlock([3; 16]), true),
    ];
    for (index, (key, pointer)) in entries.iter().enumerate() {
        let bytes = [index as u8; 32];
        assert_eq!(store.get(key, 32, context()).unwrap().value, None);
        assert!(!store.delete(key, context()).unwrap().value);
        if *pointer {
            store.replace_pointer(key, b"initial", context()).unwrap();
            store.replace_pointer(key, &bytes, context()).unwrap();
        } else {
            store.put_immutable(key, &bytes, context()).unwrap();
        }
        let on_disk = fs::read(object_file(&mount, key)).unwrap();
        assert_eq!(on_disk, bytes);
    }
    for (index, (key, _)) in entries.iter().enumerate() {
        assert_eq!(
            store.get(key, 32, context()).unwrap().value.unwrap(),
            [index as u8; 32]
        );
    }
    // Deleting either entry leaves its sibling and the hierarchy in place.
    assert!(
        store
            .delete(&keys.membership(FIRST), context())
            .unwrap()
            .value
    );
    assert!(
        store
            .delete(&keys.device_head(DEVICE), context())
            .unwrap()
            .value
    );
    assert!(
        store
            .get(&keys.membership_head(), 32, context())
            .unwrap()
            .value
            .is_some()
    );
    assert!(
        store
            .get(&keys.segment(DEVICE, FIRST), 32, context())
            .unwrap()
            .value
            .is_some()
    );
    for (key, _) in &entries {
        store.delete(key, context()).unwrap();
        assert!(!store.delete(key, context()).unwrap().value);
        assert_eq!(store.get(key, 32, context()).unwrap().value, None);
    }
}

#[test]
fn retries_sizes_and_restricted_operations() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let key = keys().chunk([1; 32]);
    store.put_if_absent(&key, b"same", context()).unwrap();
    assert_eq!(
        code(store.put_if_absent(&key, b"same", context())),
        ErrorCode::StorePrecondition
    );
    store.put_immutable(&key, b"same", context()).unwrap();
    for different in [b"less".as_slice(), b"s", b"longer"] {
        assert_eq!(
            code(store.put_immutable(&key, different, context())),
            ErrorCode::StorePrecondition
        );
    }
    assert_eq!(code(store.get(&key, 3, context())), ErrorCode::StoreSize);
    assert_eq!(
        store.get(&key, 4, context()).unwrap().value.unwrap(),
        b"same"
    );
    assert_eq!(
        code(store.replace_pointer(&key, b"other", context())),
        ErrorCode::StoreUnsupported
    );
    assert_eq!(
        code(store.put_immutable(&keys().device_head(DEVICE), b"other", context())),
        ErrorCode::StoreUnsupported
    );
    let empty = keys().chunk([2; 32]);
    store.put_immutable(&empty, b"", context()).unwrap();
    assert_eq!(
        store.get(&empty, 0, context()).unwrap().value,
        Some(Vec::new())
    );

    let single =
        FolderStore::open_with_mode(&mount, TestFingerprint, FolderMode::SingleWriter, context())
            .unwrap();
    let fresh = keys().chunk([3; 32]);
    assert_eq!(
        code(single.put_if_absent(&fresh, b"x", context())),
        ErrorCode::StoreUnsupported
    );
    single.put_immutable(&fresh, b"x", context()).unwrap();
    single.put_immutable(&fresh, b"x", context()).unwrap();
    assert_eq!(
        code(single.put_immutable(&fresh, b"y", context())),
        ErrorCode::StorePrecondition
    );
    assert_eq!(
        single.get(&fresh, 1, context()).unwrap().value.unwrap(),
        b"x"
    );
}

#[test]
fn long_paths() {
    let temp = Temp::new();
    let mount = temp
        .mount()
        .join("a".repeat(90))
        .join("b".repeat(90))
        .join("c".repeat(90));
    fs::create_dir_all(&mount).unwrap();
    assert!(mount.as_os_str().len() > 260);
    let store = open(&mount);
    let key = keys()
        .segment_range(DEVICE, FIRST, NonZeroU64::MAX)
        .unwrap();
    store.put_if_absent(&key, b"long", context()).unwrap();
    assert_eq!(
        store.get(&key, 4, context()).unwrap().value.unwrap(),
        b"long"
    );
    assert!(store.delete(&key, context()).unwrap().value);
}

#[test]
fn two_threads_publish_once() {
    let temp = Temp::new();
    let mount = temp.mount();
    let left = open(&mount);
    let right = open(&mount);
    let key = keys().chunk([0x21; 32]);
    let barrier = Barrier::new(2);
    let bytes = [vec![0xa1; 128 * 1024], vec![0xb2; 128 * 1024]];
    let publish = |store: &FolderStore<TestFingerprint>, data: &[u8]| {
        barrier.wait();
        store
            .put_if_absent(&key, data, context())
            .map_err(|error| error.code)
    };
    let outcomes = thread::scope(|scope| {
        let one = scope.spawn(|| publish(&left, &bytes[0]));
        let two = scope.spawn(|| publish(&right, &bytes[1]));
        [one.join().unwrap(), two.join().unwrap()]
    });
    let winner = match outcomes {
        [Ok(_), Err(ErrorCode::StorePrecondition)] => 0,
        [Err(ErrorCode::StorePrecondition), Ok(_)] => 1,
        _ => panic!("expected one successful publisher and one collision"),
    };
    assert_eq!(
        left.get(&key, bytes[winner].len(), context())
            .unwrap()
            .value
            .unwrap(),
        bytes[winner]
    );
}

#[test]
fn concurrent_reads_see_whole_pointer_versions() {
    let temp = Temp::new();
    let store = open(&temp.mount());
    let key = keys().device_head(DEVICE);
    let old = vec![0x12; 64 * 1024];
    let new = vec![0x3d; 64 * 1024];
    store.replace_pointer(&key, &old, context()).unwrap();
    let barrier = Barrier::new(3);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let read = || {
            barrier.wait();
            let mut reads = 0;
            while !done.load(Ordering::Acquire) || reads == 0 {
                let got = store
                    .get(&key, old.len(), context())
                    .unwrap()
                    .value
                    .unwrap();
                assert!(got == old || got == new);
                reads += 1;
            }
        };
        let first = scope.spawn(read);
        let second = scope.spawn(read);
        barrier.wait();
        let result = (0..64).try_for_each(|i| {
            let version = if i % 2 == 0 { &new } else { &old };
            store.replace_pointer(&key, version, context()).map(|_| ())
        });
        done.store(true, Ordering::Release);
        result.unwrap();
        first.join().unwrap();
        second.join().unwrap();
    });
}

/// Such as a virus scanner, or the program that uploads the folder.
#[test]
fn somebody_who_reads_a_file_blocks_nobody() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let key = keys().device_head(DEVICE);
    let get = || store.get(&key, 8, context()).unwrap().value;
    let reader = || {
        let mut file = fs::File::open(object_file(&mount, &key)).unwrap();
        move || {
            let mut bytes = Vec::new();
            io::Read::read_to_end(&mut file, &mut bytes).unwrap();
            bytes
        }
    };
    store.replace_pointer(&key, b"one", context()).unwrap();
    let mut first = reader();
    store.replace_pointer(&key, b"two", context()).unwrap();
    assert_eq!(get().unwrap(), b"two");
    let mut second = reader();
    assert!(store.delete(&key, context()).unwrap().value);
    assert_eq!(get(), None);
    store.replace_pointer(&key, b"three", context()).unwrap();
    assert_eq!(get().unwrap(), b"three");
    assert_eq!((first(), second()), (b"one".to_vec(), b"two".to_vec()));
}

fn make_old(path: &Path) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_hours(25))
        .unwrap();
}

#[test]
fn sweep_only_old_regular_stages() {
    let temp = Temp::new();
    let mount = temp.mount();
    let stage = mount.join(".stage");
    let key = keys().membership(FIRST);
    {
        let store = open(&mount);
        store.put_immutable(&key, b"record", context()).unwrap();
    }
    let old = stage.join(".stage-1-0");
    let young = stage.join(".stage-1-1");
    let unrelated = stage.join(".stage-01-2");
    let outside_staging = mount.join(key.as_str()).join(".stage-1-3");
    let directory = stage.join(".stage-1-4");
    for file in [&old, &young, &unrelated, &outside_staging] {
        fs::write(file, b"stage bytes").unwrap();
    }
    for file in [&old, &unrelated, &outside_staging] {
        make_old(file);
    }
    fs::create_dir(&directory).unwrap();
    let store = open(&mount);
    assert!(!old.exists());
    for file in [young, unrelated, outside_staging, directory] {
        assert!(file.exists());
    }
    assert_eq!(
        store.get(&key, 6, context()).unwrap().value.unwrap(),
        b"record"
    );
}

#[test]
#[ignore = "run explicitly with --release for the requested single-operation timings"]
fn time_4_kib_operations() {
    let temp = Temp::new();
    let store = open(&temp.mount());
    let key = keys().chunk([0x56; 32]);
    let pointer = keys().device_head(DEVICE);
    let bytes = [0xa2; 4096];
    store
        .replace_pointer(&pointer, &[0x04; 4096], context())
        .unwrap();
    let start = Instant::now();
    store.put_if_absent(&key, &bytes, context()).unwrap();
    let create = start.elapsed();
    let start = Instant::now();
    let read = store.get(&key, bytes.len(), context()).unwrap();
    let read_time = start.elapsed();
    let start = Instant::now();
    store.replace_pointer(&pointer, &bytes, context()).unwrap();
    let replace = start.elapsed();
    assert_eq!(read.value.unwrap(), bytes);
    println!("4 KiB create {create:?}, read {read_time:?}, pointer replace {replace:?}");
}
