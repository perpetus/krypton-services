//! Copies what the browser hands over. Nothing borrowed outlives the call.

use std::path::PathBuf;
use std::slice;

use kr_browser::{Browser, Item, Journal, Kind, List, Me, Setup};

use crate::abi::{KsBrowser, KsBytes, KsList, KsRecord, KsSetup};

/// # Safety
/// `data` points to `count` values, or `count` is 0.
unsafe fn many<'a, T>(data: *const T, count: usize) -> &'a [T] {
    if count == 0 || data.is_null() {
        return &[];
    }
    // SAFETY: The caller promises it.
    unsafe { slice::from_raw_parts(data, count) }
}

/// # Safety
/// The bytes are valid for `'a`.
pub unsafe fn bytes<'a>(bytes: KsBytes) -> &'a [u8] {
    // SAFETY: The caller promises it.
    unsafe { many(bytes.data, bytes.size) }
}

/// # Safety
/// The bytes are valid during the call.
pub unsafe fn text(text: KsBytes) -> String {
    // SAFETY: The caller promises it.
    String::from_utf8_lossy(unsafe { bytes(text) }).into_owned()
}

/// # Safety
/// The list and everything that it points to are valid during the call.
unsafe fn list(list: &KsList) -> List {
    // SAFETY: The caller promises it.
    let items = unsafe { many(list.items, list.item_count) };
    let items = items.iter().map(|item| {
        // SAFETY: As above.
        let fields = unsafe { many(item.fields, item.field_count) }.iter();
        // SAFETY: As above.
        let fields = fields.map(|field| (field.number, unsafe { bytes(field.value) }.to_vec()));
        Item {
            id: item.id,
            fields: fields.collect(),
        }
    });
    List {
        items: items.collect(),
        next_id: list.next_id,
    }
}

/// # Safety
/// The browser's data and everything that it points to are valid during the
/// call.
pub unsafe fn browser(browser: &KsBrowser) -> Browser {
    // SAFETY: The caller promises it.
    let lists = unsafe { many(browser.lists, browser.list_count) }.iter();
    let lists = lists.filter_map(|own| {
        let kind = *Kind::ALL.get(own.kind as usize)?;
        // SAFETY: As above.
        Some((kind, unsafe { list(own) }))
    });
    Browser {
        revision: browser.revision,
        applied: browser.applied,
        lists: lists.collect(),
    }
}

/// # Safety
/// The setup and everything that it points to are valid during the call.
pub unsafe fn setup(setup: &KsSetup) -> Setup {
    // SAFETY: The caller promises it, for each of these.
    unsafe {
        Setup {
            folder: PathBuf::from(text(setup.folder)),
            me: Me {
                name: text(setup.device_name),
                system: text(setup.system),
            },
            browser: browser(&setup.browser),
        }
    }
}

/// # Safety
/// The records and everything that they point to are valid during the call.
pub unsafe fn journal(records: *const KsRecord, count: usize) -> Journal {
    // SAFETY: The caller promises it.
    let records = unsafe { many(records, count) }.iter();
    // SAFETY: As above.
    let record = |record: &KsRecord| unsafe { (text(record.key), bytes(record.value).to_vec()) };
    records.map(record).collect()
}
