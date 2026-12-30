use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use std::thread;
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_INFO_BY_HANDLE_CLASS, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK,
    FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx, FileRenameInfoEx,
    GetFileInformationByHandleEx, GetFileType, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MoveFileExW, ReOpenFile, SetFileInformationByHandle,
};
use windows_sys::Win32::System::WindowsProgramming::{
    FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
};

use crate::diagnostics::FsError;

pub(crate) type DirectoryPin = File;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const OPEN_ENTRY: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
const MOVE_RETRIES: u32 = 7;

pub(crate) fn absolute(path: &Path) -> Result<PathBuf, FsError> {
    let path = std::path::absolute(path)?;
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(FsError::UnsafePath);
    };
    // Keep Win32's long-path namespace and reject device namespaces.
    let verbatim_prefix = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            OsString::from(format!(r"\\?\{}:\", char::from(drive)))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            let mut prefix = OsString::from(r"\\?\UNC\");
            prefix.push(server);
            prefix.push(r"\");
            prefix.push(share);
            prefix.push(r"\");
            prefix
        }
        _ => return Err(FsError::UnsafePath),
    };
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(FsError::UnsafePath);
    }
    let mut absolute = PathBuf::from(verbatim_prefix);
    for component in components {
        let Component::Normal(name) = component else {
            return Err(FsError::UnsafePath);
        };
        // A colon in a component can name an alternate data stream.
        if name.encode_wide().any(|unit| unit == u16::from(b':')) {
            return Err(FsError::UnsafePath);
        }
        absolute.push(name);
    }
    Ok(absolute)
}

pub(crate) fn pin_directory(path: &Path) -> Result<DirectoryPin, FsError> {
    // FILE_TRAVERSE participates in sharing checks. Omitting FILE_SHARE_DELETE
    // prevents a conflicting DELETE handle while descendants are used by path.
    let file = open_entry(
        path,
        FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?;
    validate(&file, true)?;
    Ok(file)
}

pub(crate) fn check_pins(pins: &[DirectoryPin]) -> Result<(), FsError> {
    for pin in pins {
        if !accepted_entry(&tag_info(pin)?, true) {
            return Err(FsError::UnsafePath);
        }
    }
    Ok(())
}

pub(crate) fn inspect_file(path: &Path) -> Result<bool, FsError> {
    Ok(open_regular(path, FILE_READ_ATTRIBUTES)?.is_some())
}

pub(crate) fn open_read(path: &Path) -> Result<Option<File>, FsError> {
    let Some((file, info)) = open_regular(path, GENERIC_READ)? else {
        return Ok(None);
    };
    if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(Some(file));
    }
    // Allow normal Cloud Files processing on the already validated object.
    // SAFETY: file owns a live handle and ReOpenFile returns a distinct handle
    // owned by the caller on success.
    let handle = unsafe { ReOpenFile(file.as_raw_handle(), GENERIC_READ, SHARE_ALL, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(file_error(io::Error::last_os_error()).into());
    }
    // SAFETY: ReOpenFile returned a valid handle and this transfers its sole ownership.
    let reopened = unsafe { File::from_raw_handle(handle) };
    validate(&reopened, false)?;
    Ok(Some(reopened))
}

pub(crate) fn delete_file(path: &Path) -> Result<bool, FsError> {
    let Some((file, _)) = open_regular(path, DELETE | FILE_READ_ATTRIBUTES)? else {
        return Ok(false);
    };
    mark_for_deletion(&file)?;
    Ok(true)
}

fn open_regular(
    path: &Path,
    access: u32,
) -> Result<Option<(File, FILE_ATTRIBUTE_TAG_INFO)>, FsError> {
    match open_entry(path, access, SHARE_ALL) {
        Ok(file) => {
            let info = validate(&file, false)?;
            Ok(Some((file, info)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn open_entry(path: &Path, access: u32, share: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(OPEN_ENTRY)
        .open(path)
        .map_err(file_error)
}

fn validate(file: &File, directory: bool) -> Result<FILE_ATTRIBUTE_TAG_INFO, FsError> {
    let info = tag_info(file)?;
    if !accepted_entry(&info, directory) {
        return Err(FsError::UnsafePath);
    }
    // SAFETY: file owns a live handle for the duration of the call.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(FsError::UnsafePath);
    }
    Ok(info)
}

fn tag_info(file: &File) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: file owns a live handle. info is writable and has the layout and
    // size required by FileAttributeTagInfo.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn accepted_entry(info: &FILE_ATTRIBUTE_TAG_INFO, directory: bool) -> bool {
    let is_directory = info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let is_reparse_point = info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    is_directory == directory && (!is_reparse_point || cloud_tag(info.ReparseTag))
}

// The Windows SDK's IO_REPARSE_TAG_CLOUD and IO_REPARSE_TAG_CLOUD_1 through _F.
fn cloud_tag(tag: u32) -> bool {
    matches!(
        tag,
        0x9000_001a
            | 0x9000_101a
            | 0x9000_201a
            | 0x9000_301a
            | 0x9000_401a
            | 0x9000_501a
            | 0x9000_601a
            | 0x9000_701a
            | 0x9000_801a
            | 0x9000_901a
            | 0x9000_a01a
            | 0x9000_b01a
            | 0x9000_c01a
            | 0x9000_d01a
            | 0x9000_e01a
            | 0x9000_f01a
    )
}

pub(crate) fn create_stage(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(crate) fn drop_stage(_path: &Path, file: File, published: bool) {
    if !published {
        let _ = mark_for_deletion(&file);
    }
}

pub(crate) fn remove_old_stage(path: &Path, cutoff: SystemTime) -> io::Result<()> {
    // No FILE_SHARE_WRITE: leave a file alone if another process is writing it.
    let file = match open_entry(path, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ) {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ResourceBusy
            ) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let info = tag_info(&file)?;
    if info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(());
    }
    // SAFETY: file owns a live handle for the duration of the call.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Ok(());
    }
    if file.metadata()?.modified()? >= cutoff {
        return Ok(());
    }
    mark_for_deletion(&file)
}

/// Needs a handle with `DELETE` access. The name is free at once, even while
/// others still read the file.
fn mark_for_deletion(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let size = size_of::<FILE_DISPOSITION_INFO_EX>();
    match set_information(file, FileDispositionInfoEx, &info, size) {
        Err(error) if is_unsupported(&error) => {}
        outcome => return outcome.map_err(file_error),
    }
    // Here the name goes only with the last reader.
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let size = size_of::<FILE_DISPOSITION_INFO>();
    set_information(file, FileDispositionInfo, &info, size).map_err(file_error)
}

/// `info` is what `class` expects, and `size` the part of it that is in use.
fn set_information<T>(
    file: &File,
    class: FILE_INFO_BY_HANDLE_CLASS,
    info: &T,
    size: usize,
) -> io::Result<()> {
    assert!(size <= size_of::<T>());
    // SAFETY: file owns a live handle. The first size bytes of info are
    // readable for the whole call.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            class,
            ptr::from_ref(info).cast(),
            size as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// File systems that don't know a newer request answer with one of these.
fn is_unsupported(error: &io::Error) -> bool {
    let code = error.raw_os_error().map(|code| code as u32);
    matches!(
        code,
        Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    )
}

pub(crate) fn publish(stage: &Path, target: &Path, replace: bool) -> Result<(), FsError> {
    let stage_wide = wide_path(stage)?;
    let target_wide = wide_path(target)?;
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    for attempt in 0..=MOVE_RETRIES {
        let replacing = replace && inspect_file(target)?;
        // SAFETY: both buffers are NUL-terminated Win32 paths and live for this
        // call. No copy fallback or delayed operation is enabled.
        if unsafe { MoveFileExW(stage_wide.as_ptr(), target_wide.as_ptr(), flags) } != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            // A competing publisher can take the name after the check above.
            inspect_file(target)?;
        }
        if !is_in_use(&error, target, replacing)? {
            return Err(file_error(error).into());
        }
        if replacing && replace_in_use(stage, target).is_ok() {
            return Ok(());
        }
        if attempt < MOVE_RETRIES {
            thread::sleep(Duration::from_millis(1 << attempt));
        }
    }
    Err(io::Error::from(io::ErrorKind::ResourceBusy).into())
}

/// Takes the place of a file that others have open. They go on reading the old
/// one. `MoveFileExW` can't do this, and not every file system can.
fn replace_in_use(stage: &Path, target: &Path) -> io::Result<()> {
    // The write-through flag is what MOVEFILE_WRITE_THROUGH stands for.
    let file = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
        .open(stage)?;
    let mut info = Box::new(RenameInfo {
        flags: FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS,
        root: ptr::null_mut(),
        name_size: 0,
        name: [0; MAX_PATH_UNITS],
    });
    let mut units = 0;
    for unit in target.as_os_str().encode_wide() {
        let place = info.name.get_mut(units);
        *place.ok_or(io::ErrorKind::InvalidFilename)? = unit;
        units += 1;
    }
    let name_size = units * size_of::<u16>();
    info.name_size = name_size as u32;
    // The documentation asks for the whole structure plus the name.
    let size = size_of::<FILE_RENAME_INFO>() + name_size;
    set_information(&file, FileRenameInfoEx, &*info, size)
}

/// The longest path that Windows knows.
const MAX_PATH_UNITS: usize = 0x8000;

/// `FILE_RENAME_INFO` with room for the name.
#[repr(C)]
struct RenameInfo {
    flags: u32,
    root: HANDLE,
    name_size: u32,
    name: [u16; MAX_PATH_UNITS],
}

const _: () = {
    assert!(offset_of!(RenameInfo, root) == offset_of!(FILE_RENAME_INFO, RootDirectory));
    assert!(offset_of!(RenameInfo, name_size) == offset_of!(FILE_RENAME_INFO, FileNameLength));
    assert!(offset_of!(RenameInfo, name) == offset_of!(FILE_RENAME_INFO, FileName));
};

/// Whether a refused move only has to wait for somebody else.
fn is_in_use(error: &io::Error, target: &Path, replacing: bool) -> Result<bool, FsError> {
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_SHARING_VIOLATION) => Ok(true),
        Some(ERROR_ACCESS_DENIED) if replacing => {
            // Legacy FileRenameInformation can deny replacement while the
            // target has open handles, even when the readers share DELETE.
            // Exclude targets we cannot open for deletion or that are read-only.
            match open_regular(target, DELETE | FILE_READ_ATTRIBUTES) {
                Ok(Some((file, _))) => Ok(!file.metadata()?.permissions().readonly()),
                Ok(None) => Ok(false),
                Err(FsError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(false)
                }
                Err(FsError::Io(error)) if error.kind() == io::ErrorKind::ResourceBusy => Ok(true),
                Err(error) => Err(error),
            }
        }
        _ => Ok(false),
    }
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    Ok(wide)
}

fn file_error(error: io::Error) -> io::Error {
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_SHARING_VIOLATION | ERROR_DELETE_PENDING) => io::ErrorKind::ResourceBusy.into(),
        _ => error,
    }
}

pub(crate) fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO};
    use super::{accepted_entry, cloud_tag};

    #[test]
    fn accepts_only_documented_cloud_tags() {
        for variant in 0..=15 {
            let tag = 0x9000_001a | (variant << 12);
            assert!(cloud_tag(tag));
            for (attributes, directory) in [(0, false), (FILE_ATTRIBUTE_DIRECTORY, true)] {
                let info = FILE_ATTRIBUTE_TAG_INFO {
                    FileAttributes: attributes | FILE_ATTRIBUTE_REPARSE_POINT,
                    ReparseTag: tag,
                };
                assert!(accepted_entry(&info, directory));
                assert!(!accepted_entry(&info, !directory));
            }
        }
        // Mount point, symlink, legacy placeholder and unrecognized near matches.
        for tag in [
            0xa000_0003,
            0xa000_000c,
            0x8000_0015,
            0x9001_001a,
            0x9000_001b,
            0,
        ] {
            assert!(!cloud_tag(tag));
            let info = FILE_ATTRIBUTE_TAG_INFO {
                FileAttributes: FILE_ATTRIBUTE_REPARSE_POINT,
                ReparseTag: tag,
            };
            assert!(!accepted_entry(&info, false));
        }
    }
}
