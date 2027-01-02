//! Hands the session's wishes to the browser.

use kr_browser::{Apply, Batch, Host, Kind, PRIVATE_KEYS, Phase, Problem, Report};

use crate::abi::{KsApply, KsBytes, KsDevice, KsField, KsHost, KsItem, KsList, KsRecord, KsReport};

pub struct Bridge(KsHost);

impl Bridge {
    /// # Safety
    /// The functions can be called with the context for as long as the bridge
    /// exists.
    pub unsafe fn new(host: KsHost) -> Self {
        Self(host)
    }
}

pub fn borrow(bytes: &[u8]) -> KsBytes {
    KsBytes {
        data: bytes.as_ptr(),
        size: bytes.len(),
    }
}

pub fn problem(problem: Problem) -> u32 {
    match problem {
        Problem::None => 0,
        Problem::FolderMissing => 1,
        Problem::FolderDenied => 2,
        Problem::KeyMistyped => 3,
        Problem::KeyWrong => 4,
        Problem::Removed => 5,
        Problem::Damaged => 6,
        Problem::TooNew => 7,
        Problem::Failed => 8,
        Problem::FilesMissing => 9,
    }
}

impl Host for Bridge {
    fn save(&mut self, batch: &Batch) -> bool {
        let puts = batch.puts.iter().map(|(key, value)| KsRecord {
            key: borrow(key.as_bytes()),
            value: borrow(value),
            is_secret: key == PRIVATE_KEYS,
        });
        let puts: Vec<_> = puts.collect();
        let deletes = batch.deletes.iter().map(|key| borrow(key.as_bytes()));
        let deletes: Vec<_> = deletes.collect();
        // SAFETY: `new` promises the function, and the arrays outlive the call.
        unsafe {
            (self.0.save)(
                self.0.context,
                puts.as_ptr(),
                puts.len(),
                deletes.as_ptr(),
                deletes.len(),
            )
        }
    }

    fn apply(&mut self, apply: Apply) {
        // Each level borrows from the one before, so all of them stay around.
        let fields: Vec<Vec<Vec<KsField>>> = apply
            .lists
            .values()
            .map(|items| {
                let items = items.iter().map(|item| {
                    let fields = item.fields.iter().map(|(number, value)| KsField {
                        number: *number,
                        value: borrow(value),
                    });
                    fields.collect()
                });
                items.collect()
            })
            .collect();
        let items: Vec<Vec<KsItem>> = apply
            .lists
            .values()
            .zip(&fields)
            .map(|(items, fields)| {
                let items = items.iter().zip(fields).map(|(item, fields)| KsItem {
                    id: item.id,
                    fields: fields.as_ptr(),
                    field_count: fields.len(),
                });
                items.collect()
            })
            .collect();
        let lists: Vec<KsList> = apply
            .lists
            .keys()
            .zip(&items)
            .map(|(kind, items)| KsList {
                kind: number(*kind),
                next_id: 0,
                items: items.as_ptr(),
                item_count: items.len(),
            })
            .collect();
        let apply = KsApply {
            number: apply.number,
            expects: apply.expects,
            revision: apply.revision,
            lists: lists.as_ptr(),
            list_count: lists.len(),
        };
        // SAFETY: `new` promises the function, and everything outlives the call.
        unsafe { (self.0.apply)(self.0.context, &raw const apply) }
    }

    fn report(&mut self, report: &Report<'_>) {
        let devices = report.devices.iter().map(|device| KsDevice {
            id: borrow(device.id.as_bytes()),
            name: borrow(device.name.as_bytes()),
            is_me: device.is_me,
        });
        let devices: Vec<_> = devices.collect();
        let key = report.recovery_key.map_or("", |key| key.as_str());
        let report = KsReport {
            phase: match report.phase {
                Phase::SettingUp => 0,
                Phase::On => 1,
                Phase::Stopped => 2,
            },
            problem: problem(report.problem),
            code: borrow(report.code.unwrap_or_default().as_bytes()),
            is_current: report.is_current,
            needs_key: report.needs_key,
            recovery_key: borrow(key.as_bytes()),
            devices: devices.as_ptr(),
            device_count: devices.len(),
        };
        // SAFETY: `new` promises the function, and everything outlives the call.
        unsafe { (self.0.report)(self.0.context, &raw const report) }
    }

    fn should_stop(&self) -> bool {
        // SAFETY: `new` promises the function.
        unsafe { (self.0.should_stop)(self.0.context) }
    }
}

/// The inverse of `Kind::ALL[number]`.
fn number(kind: Kind) -> u32 {
    match kind {
        Kind::Settings => 0,
        Kind::Spaces => 1,
        Kind::Essentials => 2,
    }
}
