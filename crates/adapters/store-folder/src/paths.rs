use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use kr_proto::layout::ObjectKey;

use crate::diagnostics::FsError;
use crate::platform::{self, DirectoryPin};

pub(crate) struct Folder {
    path: PathBuf,
    pins: Vec<DirectoryPin>,
}

impl Folder {
    pub(crate) fn open(root: &Path) -> Result<Self, FsError> {
        let absolute = platform::absolute(root)?;
        let mut path = PathBuf::new();
        let mut pins = Vec::new();
        for component in absolute.components() {
            path.push(component);
            if !matches!(component, Component::Prefix(_)) {
                pins.push(platform::pin_directory(&path)?);
            }
        }
        Ok(Self { path, pins })
    }

    pub(crate) fn staging(&self) -> Result<Self, FsError> {
        let path = self.path.join(".stage");
        let pin = child_directory(&self.path, &path, true)?;
        Ok(Self {
            path,
            pins: vec![pin],
        })
    }

    pub(crate) fn for_key(&self, key: &ObjectKey, create: bool) -> Result<Option<Self>, FsError> {
        self.recheck()?;
        let mut path = self.path.clone();
        let mut pins = Vec::new();
        for fragment in key.as_str().split('/') {
            let next = path.join(OsStr::new(fragment));
            match child_directory(&path, &next, create) {
                Ok(pin) => pins.push(pin),
                Err(error) if !create && error.is_missing() => return Ok(None),
                Err(error) => return Err(error),
            }
            path = next;
        }
        Ok(Some(Self { path, pins }))
    }

    pub(crate) fn recheck(&self) -> Result<(), FsError> {
        platform::check_pins(&self.pins)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn object(&self) -> PathBuf {
        self.path.join(".object")
    }
}

fn child_directory(parent: &Path, path: &Path, create: bool) -> Result<DirectoryPin, FsError> {
    match platform::pin_directory(path) {
        Err(error) if create && error.is_missing() => {
            match fs::create_dir(path) {
                Ok(()) => platform::sync_directory(parent)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error.into()),
            }
            platform::pin_directory(path)
        }
        result => result,
    }
}
