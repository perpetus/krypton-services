use std::fs;
use std::os::windows::fs::{OpenOptionsExt, symlink_dir, symlink_file};
use std::path::Path;
use std::process::Command;

use kr_proto::diagnostics::ErrorCode;

use crate::FolderStore;

use super::{DEVICE, Temp, TestFingerprint, code, context, keys, make_old, object_file, open};

fn junction(link: &Path, target: &Path) {
    let result = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "New-Item -ErrorAction Stop -ItemType Junction -Path $env:KRYPTON_TEST_LINK -Target $env:KRYPTON_TEST_TARGET | Out-Null",
        ])
        .env("KRYPTON_TEST_LINK", link)
        .env("KRYPTON_TEST_TARGET", target)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "junction creation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn junctions_are_unsafe_at_the_root_staging_and_protocol_paths() {
    let temp = Temp::new();
    let mount = temp.mount();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(outside.join("subdir")).unwrap();

    let redirect = temp.path().join("redirect");
    junction(&redirect, &outside);
    for path in [redirect.clone(), redirect.join("subdir")] {
        assert_eq!(
            code(FolderStore::open(&path, TestFingerprint, context())),
            ErrorCode::StoreUnsafe
        );
    }

    let stage = mount.join(".stage");
    junction(&stage, &outside);
    assert_eq!(
        code(FolderStore::open(&mount, TestFingerprint, context())),
        ErrorCode::StoreUnsafe
    );
    fs::remove_dir(&stage).unwrap();

    let store = open(&mount);
    let key = keys().chunk([3; 32]);
    let object_dir = mount.join(key.as_str());
    fs::create_dir_all(object_dir.parent().unwrap()).unwrap();
    junction(&object_dir, &outside);
    assert_eq!(code(store.get(&key, 32, context())), ErrorCode::StoreUnsafe);
    assert_eq!(
        code(store.put_if_absent(&key, b"data", context())),
        ErrorCode::StoreUnsafe
    );
    fs::remove_dir(&object_dir).unwrap();

    fs::create_dir(&object_dir).unwrap();
    junction(&object_dir.join(".object"), &outside);
    assert_eq!(code(store.delete(&key, context())), ErrorCode::StoreUnsafe);
    assert!(!outside.join(".object").exists());
}

#[test]
fn symlinks_are_unsafe_when_creation_is_permitted() {
    let temp = Temp::new();
    let mount = temp.mount();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let outside_file = outside.join("original");
    fs::write(&outside_file, b"outside").unwrap();

    let store = open(&mount);
    let key = keys().device_head([3; 16]);
    let object_dir = mount.join(key.as_str());
    fs::create_dir_all(&object_dir).unwrap();
    match symlink_file(&outside_file, object_dir.join(".object")) {
        Ok(()) => (),
        Err(error) if matches!(error.raw_os_error(), Some(5 | 1314)) => {
            eprintln!("skipped symlink checks: creation was refused ({error})");
            return;
        }
        Err(error) => panic!("file symlink creation failed: {error}"),
    }
    assert_eq!(code(store.get(&key, 32, context())), ErrorCode::StoreUnsafe);
    assert_eq!(
        code(store.replace_pointer(&key, b"data", context())),
        ErrorCode::StoreUnsafe
    );
    assert_eq!(code(store.delete(&key, context())), ErrorCode::StoreUnsafe);
    assert_eq!(fs::read(&outside_file).unwrap(), b"outside");

    let dir_link = temp.path().join("dir-link");
    symlink_dir(&outside, &dir_link).unwrap();
    assert_eq!(
        code(FolderStore::open(&dir_link, TestFingerprint, context())),
        ErrorCode::StoreUnsafe
    );
}

#[test]
fn open_store_pins_mount_and_staging_directory_names() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let moved = temp.path().join("moved");
    assert!(fs::rename(&mount, &moved).is_err());
    let stage = mount.join(".stage");
    assert!(fs::rename(&stage, &moved).is_err());
    drop(store);
    fs::rename(stage, &moved).unwrap();
}

#[test]
fn sweep_skips_old_stage_with_an_open_writer() {
    let temp = Temp::new();
    let mount = temp.mount();
    drop(open(&mount));
    let stage = mount.join(".stage").join(".stage-1-0");
    fs::write(&stage, b"active writer").unwrap();
    make_old(&stage);
    let writer = fs::OpenOptions::new().write(true).open(&stage).unwrap();
    drop(open(&mount));
    assert!(stage.exists());
    drop(writer);
    drop(open(&mount));
    assert!(!stage.exists());
}

#[test]
fn a_file_that_somebody_keeps_to_themselves_is_busy() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let key = keys().device_head(DEVICE);
    store.replace_pointer(&key, b"one", context()).unwrap();
    let path = object_file(&mount, &key);
    let share_read = 1;
    let mut options = fs::OpenOptions::new();
    let holder = options
        .read(true)
        .share_mode(share_read)
        .open(path)
        .unwrap();
    let replaced = store.replace_pointer(&key, b"two", context());
    assert_eq!(code(replaced), ErrorCode::StoreBusy);
    assert_eq!(code(store.delete(&key, context())), ErrorCode::StoreBusy);
    let read = store.get(&key, 8, context()).unwrap().value;
    assert_eq!(read.unwrap(), b"one");
    drop(holder);
    store.replace_pointer(&key, b"two", context()).unwrap();
    let read = store.get(&key, 8, context()).unwrap().value;
    assert_eq!(read.unwrap(), b"two");
}
