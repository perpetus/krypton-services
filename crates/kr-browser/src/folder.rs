//! The vault's objects in the user's folder, while a session works on them. It
//! is closed in between, because an open folder can't be moved or ejected.

use std::path::Path;

use kr_client::{PutMode, Received, Request, RequestId, Stored};
use kr_proto::diagnostics::{Context, Error, ErrorCode, Fingerprint};
use kr_proto::layout::ObjectKey;
use store_folder::{FolderStore, KeyFingerprint};

use crate::problem::{Problem, Trouble};

/// The browser logs error codes only, so no key needs a name.
struct NoNames;

impl KeyFingerprint for NoNames {
    fn fingerprint(&self, _: &ObjectKey) -> Fingerprint {
        Fingerprint([0; 16])
    }
}

pub(crate) struct Folder {
    store: FolderStore<NoNames>,
    context: Context,
    /// What went wrong first.
    pub trouble: Option<Error>,
}

pub(crate) enum Answer {
    Received(RequestId, Received),
    Stored(RequestId, Stored),
}

impl Answer {
    /// For a folder that isn't there.
    pub fn failed(request: &Request) -> Option<Self> {
        match request {
            Request::Get { id, .. } => Some(Self::Received(*id, Received::Failed)),
            Request::Put { id, .. } | Request::Delete { id, .. } => {
                Some(Self::Stored(*id, Stored::Failed))
            }
            Request::Save(_) | Request::Apply(_) => None,
        }
    }
}

impl Folder {
    pub fn open(path: &Path, context: Context) -> Result<Self, Trouble> {
        if !path.is_dir() {
            return Err(Problem::FolderMissing.into());
        }
        let store = FolderStore::open(path, NoNames, context);
        Ok(Self {
            store: store.map_err(|error| Trouble::store(&error))?,
            context,
            trouble: None,
        })
    }

    /// Does what the client asks of its store. `None` for any other request.
    pub fn serve(&mut self, request: Request) -> Option<Answer> {
        let context = self.context;
        Some(match request {
            Request::Get { id, key, maximum } => {
                let answer = match self.store.get(&key, maximum, context) {
                    Ok(step) => step.value.map_or(Received::Missing, Received::Bytes),
                    Err(error) if error.code == ErrorCode::StoreSize => Received::Bytes(Vec::new()),
                    Err(error) => {
                        self.trouble.get_or_insert(error);
                        Received::Failed
                    }
                };
                Answer::Received(id, answer)
            }
            Request::Put {
                id,
                key,
                bytes,
                mode,
            } => {
                let outcome = match mode {
                    PutMode::Immutable => self.store.put_immutable(&key, &bytes, context),
                    PutMode::Replace => self.store.replace_pointer(&key, &bytes, context),
                };
                Answer::Stored(id, self.stored(outcome.map(drop)))
            }
            Request::Delete { id, key } => {
                let outcome = self.store.delete(&key, context);
                Answer::Stored(id, self.stored(outcome.map(drop)))
            }
            Request::Save(_) | Request::Apply(_) => return None,
        })
    }

    fn stored(&mut self, outcome: Result<(), Error>) -> Stored {
        match outcome {
            Ok(()) => Stored::Done,
            Err(error) if error.code == ErrorCode::StorePrecondition => Stored::Conflict,
            Err(error) => {
                self.trouble.get_or_insert(error);
                Stored::Failed
            }
        }
    }
}
