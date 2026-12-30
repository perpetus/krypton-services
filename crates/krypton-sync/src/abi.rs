//! The C interface of `include/krypton_sync.h`, field by field.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};

pub const VERSION: u32 = 1;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct KsBytes {
    pub data: *const u8,
    pub size: usize,
}

#[repr(C)]
pub struct KsField {
    pub number: u32,
    pub value: KsBytes,
}

#[repr(C)]
pub struct KsItem {
    pub id: u64,
    pub fields: *const KsField,
    pub field_count: usize,
}

#[repr(C)]
pub struct KsList {
    pub kind: u32,
    pub next_id: u64,
    pub items: *const KsItem,
    pub item_count: usize,
}

#[repr(C)]
pub struct KsBrowser {
    pub revision: u64,
    pub applied: u64,
    pub lists: *const KsList,
    pub list_count: usize,
}

#[repr(C)]
pub struct KsApply {
    pub number: u64,
    pub expects: u64,
    pub revision: u64,
    pub lists: *const KsList,
    pub list_count: usize,
}

#[repr(C)]
pub struct KsRecord {
    pub key: KsBytes,
    pub value: KsBytes,
    pub is_secret: bool,
}

#[repr(C)]
pub struct KsDevice {
    pub id: KsBytes,
    pub name: KsBytes,
    pub is_me: bool,
}

#[repr(C)]
pub struct KsReport {
    pub phase: u32,
    pub problem: u32,
    pub code: KsBytes,
    pub is_current: bool,
    pub needs_key: bool,
    pub recovery_key: KsBytes,
    pub devices: *const KsDevice,
    pub device_count: usize,
}

pub type Save =
    unsafe extern "C" fn(*mut c_void, *const KsRecord, usize, *const KsBytes, usize) -> bool;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct KsHost {
    pub context: *mut c_void,
    pub save: Save,
    pub apply: unsafe extern "C" fn(*mut c_void, *const KsApply),
    pub report: unsafe extern "C" fn(*mut c_void, *const KsReport),
    pub should_stop: unsafe extern "C" fn(*mut c_void) -> bool,
}

#[repr(C)]
pub struct KsSetup {
    pub folder: KsBytes,
    pub device_name: KsBytes,
    pub system: KsBytes,
    pub browser: KsBrowser,
}

#[repr(C)]
pub struct KsFailure {
    pub problem: u32,
    pub code: KsBytes,
}

pub type Found = unsafe extern "C" fn(*mut c_void, KsBytes, bool);

/// `S` is the session, which the browser only ever points to.
#[repr(C)]
pub struct KsApi<S> {
    pub size: usize,
    pub version: u32,
    pub look: unsafe extern "C" fn(KsBytes, *mut c_void, Found) -> bool,
    pub create: unsafe extern "C" fn(*const KsHost, *const KsSetup, *mut KsFailure) -> *mut S,
    pub join:
        unsafe extern "C" fn(*const KsHost, *const KsSetup, KsBytes, *mut KsFailure) -> *mut S,
    pub open: unsafe extern "C" fn(
        *const KsHost,
        *const KsSetup,
        *const KsRecord,
        usize,
        *mut KsFailure,
    ) -> *mut S,
    pub close: unsafe extern "C" fn(*mut S),
    pub run: unsafe extern "C" fn(*mut S) -> bool,
    pub update: unsafe extern "C" fn(*mut S, *const KsBrowser) -> bool,
    pub applied: unsafe extern "C" fn(*mut S, u64, *const KsBrowser) -> bool,
    pub new_recovery_key: unsafe extern "C" fn(*mut S) -> bool,
    pub key_is_saved: unsafe extern "C" fn(*mut S) -> bool,
    pub remove_device: unsafe extern "C" fn(*mut S, KsBytes) -> bool,
}

// The numbers have to match `check/layout.c`.
const _: () = {
    assert!(size_of::<KsBytes>() == 16);
    assert!(size_of::<KsField>() == 24);
    assert!(size_of::<KsItem>() == 24);
    assert!(size_of::<KsList>() == 32);
    assert!(size_of::<KsBrowser>() == 32);
    assert!(size_of::<KsApply>() == 40);
    assert!(size_of::<KsRecord>() == 40);
    assert!(size_of::<KsDevice>() == 40);
    assert!(size_of::<KsReport>() == 64);
    assert!(size_of::<KsHost>() == 40);
    assert!(size_of::<KsSetup>() == 80);
    assert!(size_of::<KsFailure>() == 24);
    assert!(size_of::<KsApi<()>>() == 104);
    assert!(offset_of!(KsList, next_id) == 8);
    assert!(offset_of!(KsReport, code) == 8);
    assert!(offset_of!(KsReport, needs_key) == 25);
    assert!(offset_of!(KsReport, recovery_key) == 32);
    assert!(offset_of!(KsReport, devices) == 48);
    assert!(offset_of!(KsHost, should_stop) == 32);
    assert!(offset_of!(KsApi<()>, look) == 16);
    assert!(offset_of!(KsApi<()>, remove_device) == 96);
};
