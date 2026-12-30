use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::diagnostics::FsError;

pub(crate) type DirectoryPin = ();

pub(crate) fn absolute(path: &Path) -> Result<PathBuf, FsError> {
    Ok(std::path::absolute(path)?)
}

pub(crate) fn pin_directory(path: &Path) -> Result<DirectoryPin, FsError> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(FsError::UnsafePath);
    }
    Ok(())
}

pub(crate) fn check_pins(_pins: &[DirectoryPin]) -> Result<(), FsError> {
    Ok(())
}

fn regular_metadata(path: &Path) -> Result<Option<Metadata>, FsError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(_) => Err(FsError::UnsafePath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn inspect_file(path: &Path) -> Result<bool, FsError> {
    Ok(regular_metadata(path)?.is_some())
}

pub(crate) fn open_read(path: &Path) -> Result<Option<File>, FsError> {
    let Some(before) = regular_metadata(path)? else {
        return Ok(None);
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(FsError::UnsafePath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            // Pointer replacement may also change the inode. Confirm the new
            // handle still identifies the regular entry before reading it.
            let matches_entry = regular_metadata(path)?.is_some_and(|current| {
                current.dev() == opened.dev() && current.ino() == opened.ino()
            });
            if !matches_entry {
                return Err(io::Error::from(io::ErrorKind::ResourceBusy).into());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = before;
    Ok(Some(file))
}

pub(crate) fn delete_file(path: &Path) -> Result<bool, FsError> {
    if !inspect_file(path)? {
        return Ok(false);
    }
    Ok(remove_file(path)?)
}

pub(crate) fn create_stage(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

pub(crate) fn drop_stage(path: &Path, file: File, _published: bool) {
    drop(file);
    let _ = remove_file(path);
}

pub(crate) fn remove_old_stage(path: &Path, cutoff: SystemTime) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Ok(());
    }
    if metadata.modified()? >= cutoff {
        return Ok(());
    }
    remove_file(path)?;
    Ok(())
}

fn remove_file(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn publish(stage: &Path, target: &Path, replace: bool) -> Result<(), FsError> {
    if replace {
        inspect_file(target)?;
        fs::rename(stage, target)?;
    } else if let Err(error) = fs::hard_link(stage, target) {
        if error.kind() == io::ErrorKind::AlreadyExists {
            inspect_file(target)?;
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}
