use std::io::Read;
use std::path::Path;

use kr_proto::diagnostics::{
    ComponentId, Context, Error, ErrorCode, EventFields, EventName, Fingerprint, Step,
};
use kr_proto::layout::{KeyKind, ObjectKey};

use crate::diagnostics::FsError;
use crate::paths::Folder;
use crate::platform;
use crate::staging::{self, Stage};

/// Implement with a keyed, deployment-scoped redactor. The store never emits a
/// raw object key as a diagnostic field.
pub trait KeyFingerprint {
    fn fingerprint(&self, key: &ObjectKey) -> Fingerprint;
}

pub struct FolderStore<F> {
    staging: Folder,
    root: Folder,
    fingerprints: F,
    mode: FolderMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderMode {
    /// Publish atomically only if the destination is absent. Qualify the
    /// filesystem before advertising this capability.
    AtomicCreate,
    /// The host serializes all writers of each key, including other processes.
    /// Different devices can own disjoint key prefixes.
    SingleWriter,
}

impl<F: KeyFingerprint> FolderStore<F> {
    pub fn open(root: &Path, fingerprints: F, context: Context) -> Result<Self, Error> {
        Self::open_with_mode(root, fingerprints, FolderMode::AtomicCreate, context)
    }

    pub fn open_with_mode(
        root: &Path,
        fingerprints: F,
        mode: FolderMode,
        context: Context,
    ) -> Result<Self, Error> {
        let context = context.in_component(ComponentId::StoreFolder);
        let root = Folder::open(root).map_err(|error| error.in_context(context))?;
        let staging = root.staging().map_err(|error| error.in_context(context))?;
        staging::sweep(staging.path()).map_err(|error| FsError::from(error).in_context(context))?;
        Ok(Self {
            staging,
            root,
            fingerprints,
            mode,
        })
    }

    pub fn get(
        &self,
        key: &ObjectKey,
        maximum: usize,
        context: Context,
    ) -> Result<Step<Option<Vec<u8>>>, Error> {
        let context = self.context(key, context);
        let value = self.read(key, maximum, context)?;
        let fields = EventFields {
            bytes: value.as_ref().map(|bytes| bytes.len() as u64),
            ..EventFields::default()
        };
        Ok(Step::new(value, context, EventName::StoreRead, fields))
    }

    pub fn put_if_absent(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        context: Context,
    ) -> Result<Step<()>, Error> {
        let context = self.context(key, context);
        if self.mode == FolderMode::SingleWriter {
            return Err(context.error(ErrorCode::StoreUnsupported));
        }
        self.write(key, bytes, WriteMode::Create, context)?;
        Ok(written(bytes, context))
    }

    pub fn put_immutable(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        context: Context,
    ) -> Result<Step<()>, Error> {
        let context = self.context(key, context);
        if is_pointer(key) {
            return Err(context.error(ErrorCode::StoreUnsupported));
        }
        let mode = match self.mode {
            FolderMode::AtomicCreate => WriteMode::Create,
            FolderMode::SingleWriter => WriteMode::SingleWriter,
        };
        match self.write(key, bytes, mode, context) {
            Ok(()) => Ok(written(bytes, context)),
            Err(error) if error.code == ErrorCode::StorePrecondition => {
                match self.read(key, bytes.len(), context) {
                    Ok(Some(existing)) if existing == bytes => Ok(written(bytes, context)),
                    Ok(Some(_)) => Err(error),
                    Ok(None) => Err(context.error(ErrorCode::StoreBusy)),
                    Err(different) if different.code == ErrorCode::StoreSize => {
                        Err(error.caused_by(different.code))
                    }
                    Err(different) => Err(different),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Only an authorized writer of the pointer may call this operation.
    pub fn replace_pointer(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        context: Context,
    ) -> Result<Step<()>, Error> {
        let context = self.context(key, context);
        if !is_pointer(key) {
            return Err(context.error(ErrorCode::StoreUnsupported));
        }
        self.write(key, bytes, WriteMode::ReplacePointer, context)?;
        Ok(written(bytes, context))
    }

    pub fn delete(&self, key: &ObjectKey, context: Context) -> Result<Step<bool>, Error> {
        let context = self.context(key, context);
        let deleted = self
            .delete_object(key)
            .map_err(|error| error.in_context(context))?;
        Ok(Step::new(
            deleted,
            context,
            EventName::StoreDelete,
            EventFields {
                count: Some(u64::from(deleted)),
                ..EventFields::default()
            },
        ))
    }

    fn delete_object(&self, key: &ObjectKey) -> Result<bool, FsError> {
        let Some(directory) = self.root.for_key(key, false)? else {
            return Ok(false);
        };
        let deleted = platform::delete_file(&directory.object())?;
        if deleted {
            platform::sync_directory(directory.path())?;
        }
        Ok(deleted)
    }

    fn context(&self, key: &ObjectKey, context: Context) -> Context {
        Context {
            object: Some(self.fingerprints.fingerprint(key)),
            ..context.in_component(ComponentId::StoreFolder)
        }
    }

    fn read(
        &self,
        key: &ObjectKey,
        maximum: usize,
        context: Context,
    ) -> Result<Option<Vec<u8>>, Error> {
        let map_error = |error: FsError| error.in_context(context);
        let Some(directory) = self.root.for_key(key, false).map_err(map_error)? else {
            return Ok(None);
        };
        let Some(file) = platform::open_read(&directory.object()).map_err(map_error)? else {
            return Ok(None);
        };
        let size = file
            .metadata()
            .map_err(|error| map_error(error.into()))?
            .len();
        if size > maximum as u64 {
            return Err(context.error(ErrorCode::StoreSize));
        }
        let mut bytes = Vec::new();
        file.take((maximum as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| map_error(error.into()))?;
        if bytes.len() > maximum {
            return Err(context.error(ErrorCode::StoreSize));
        }
        Ok(Some(bytes))
    }

    fn write(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        mode: WriteMode,
        context: Context,
    ) -> Result<(), Error> {
        let map_error = |error: FsError| error.in_context(context);
        let directory = self
            .root
            .for_key(key, true)
            .map_err(map_error)?
            .ok_or_else(|| context.error(ErrorCode::StoreIo))?;
        let target = directory.object();
        if platform::inspect_file(&target).map_err(map_error)? && mode != WriteMode::ReplacePointer
        {
            return Err(context.error(ErrorCode::StorePrecondition));
        }
        self.staging.recheck().map_err(map_error)?;
        let stage = Stage::write(self.staging.path(), bytes).map_err(map_error)?;
        #[cfg(test)]
        crate::tests::process::before_publish();
        self.root.recheck().map_err(map_error)?;
        self.staging.recheck().map_err(map_error)?;
        directory.recheck().map_err(map_error)?;
        platform::publish(stage.path(), &target, mode != WriteMode::Create).map_err(map_error)?;
        stage.published();
        platform::sync_directory(directory.path()).map_err(|error| map_error(error.into()))?;
        platform::sync_directory(self.staging.path()).map_err(|error| map_error(error.into()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    Create,
    SingleWriter,
    ReplacePointer,
}

fn is_pointer(key: &ObjectKey) -> bool {
    matches!(
        key.kind(),
        KeyKind::DeviceHead | KeyKind::MembershipHead | KeyKind::Unlock
    )
}

fn written(bytes: &[u8], context: Context) -> Step<()> {
    Step::new(
        (),
        context,
        EventName::StoreWrite,
        EventFields {
            bytes: Some(bytes.len() as u64),
            ..EventFields::default()
        },
    )
}
