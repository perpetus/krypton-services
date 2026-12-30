//! The vault's devices under the names that their users know them by. Who
//! belongs to the vault is decided by its members, never by this list.

use std::fmt::Write as _;

use kr_engine::membership::Record;
use kr_engine::{DeviceId, EntityId};
use kr_features::lww_map::LwwMap;

use crate::catalog::{DEVICES, Item};
use crate::edit::Edit;

const NAME: u32 = 2;
const SYSTEM: u32 = 3;
const MAX_NAME: usize = 64;

/// How this device introduces itself.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Me {
    pub name: String,
    /// `windows`, `macos` or `linux`.
    pub system: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: String,
    /// Empty if the device never said its name.
    pub name: String,
    pub is_me: bool,
}

fn entity(device: &DeviceId) -> EntityId {
    let (entity, _) = device.split_first_chunk().unwrap_or((&[0; 16], &[]));
    *entity
}

/// Tells the others this device's name, if they don't know it yet.
pub(crate) fn introduce(device: &DeviceId, me: &Me, merged: &LwwMap) -> Edit {
    let entity = entity(device);
    let mut edit = Edit::new(DEVICES);
    edit.complete(entity, &Item::default(), merged);
    for (field, value) in [(NAME, clean(&me.name)), (SYSTEM, clean(&me.system))] {
        if merged.field(&entity, field).unwrap_or_default() != value.as_bytes() {
            edit.set(entity, field, value.as_bytes());
        }
    }
    edit
}

pub(crate) fn forget(device: &DeviceId, merged: &LwwMap) -> Edit {
    let entity = entity(device);
    let mut edit = Edit::new(DEVICES);
    if merged.contains(&entity) {
        edit.delete(entity);
    }
    edit
}

/// This device first, then the others by name.
pub(crate) fn list(record: &Record, me: &DeviceId, merged: Option<&LwwMap>) -> Vec<Device> {
    let devices = record
        .members
        .iter()
        .filter(|(_, member)| member.unlock.is_none());
    let mut devices: Vec<_> = devices
        .map(|(device, _)| {
            let name = merged.and_then(|merged| merged.field(&entity(device), NAME));
            Device {
                id: hex(device),
                name: clean(&String::from_utf8_lossy(name.unwrap_or_default())),
                is_me: device == me,
            }
        })
        .collect();
    devices.sort_by_cached_key(|device| (!device.is_me, device.name.to_lowercase()));
    devices
}

pub(crate) fn find(record: &Record, id: &str) -> Option<DeviceId> {
    record
        .members
        .keys()
        .find(|device| hex(&device[..]) == id)
        .copied()
}

fn clean(name: &str) -> String {
    let name = name.chars().filter(|letter| !letter.is_control());
    name.take(MAX_NAME).collect::<String>().trim().to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        _ = write!(text, "{byte:02x}");
        text
    })
}
