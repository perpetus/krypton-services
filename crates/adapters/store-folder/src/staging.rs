use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use crate::diagnostics::FsError;
use crate::platform;

static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);
const STALE_AFTER: Duration = Duration::from_hours(24);

pub(crate) fn sweep(folder: &Path) -> io::Result<()> {
    let Some(cutoff) = SystemTime::now().checked_sub(STALE_AFTER) else {
        return Ok(());
    };
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_stage_name) {
            // One that can't go is only litter. It mustn't keep the store shut.
            let _ = platform::remove_old_stage(&entry.path(), cutoff);
        }
    }
    Ok(())
}

fn is_stage_name(name: &str) -> bool {
    let Some((pid, sequence)) = name
        .strip_prefix(".stage-")
        .and_then(|name| name.split_once('-'))
    else {
        return false;
    };
    fn canonical_decimal(value: &str) -> bool {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && (value == "0" || !value.starts_with('0'))
    }
    canonical_decimal(pid)
        && pid.parse::<u32>().is_ok_and(|pid| pid != 0)
        && canonical_decimal(sequence)
        && sequence.parse::<u64>().is_ok()
}

pub(crate) struct Stage {
    path: PathBuf,
    file: Option<File>,
    published: bool,
}

impl Stage {
    pub(crate) fn write(folder: &Path, bytes: &[u8]) -> Result<Self, FsError> {
        loop {
            let sequence = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
            let path = folder.join(format!(".stage-{}-{sequence}", std::process::id()));
            match platform::create_stage(&path) {
                Ok(mut file) => {
                    let result = file.write_all(bytes).and_then(|()| file.sync_all());
                    let stage = Self {
                        path,
                        file: Some(file),
                        published: false,
                    };
                    result?;
                    return Ok(stage);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn published(mut self) {
        self.published = true;
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            platform::drop_stage(&self.path, file, self.published);
        }
    }
}
