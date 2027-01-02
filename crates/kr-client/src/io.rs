//! What the client asks its host to do. The client does no I/O itself, so it
//! runs the same in the browser, on a server and in a simulated test.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU64;

use kr_crypto::unlock;
use kr_engine::{CollectionId, DeviceId, EntityId};
use kr_proto::envelope::ObjectKind;
use kr_proto::layout::{ObjectKey, Route};

use crate::journal::Batch;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestId(u64);

#[derive(Debug)]
pub enum Request {
    /// Make all of this durable at once, then call `saved`. Nothing else is
    /// asked for in between. If it can't be saved, open the client again.
    Save(Batch),
    /// Answer with `received`. An object larger than `maximum` is damaged: don't
    /// load it, and answer with no bytes at all.
    Get {
        id: RequestId,
        key: ObjectKey,
        maximum: usize,
    },
    /// Answer with `stored`.
    Put {
        id: RequestId,
        key: ObjectKey,
        bytes: Vec<u8>,
        mode: PutMode,
    },
    /// Answer with `stored`. Deleting what isn't there succeeds.
    Delete { id: RequestId, key: ObjectKey },
    /// Bring the browser's own data in line with the collections, make that
    /// durable, then call `applied`. Skip an entity that `is_pending` names,
    /// because the user has changed it since, and pass it to `applied`.
    Apply(Plan),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PutMode {
    /// Never replaces anything. Storing identical bytes again succeeds.
    Immutable,
    Replace,
}

#[derive(Debug)]
pub enum Received {
    Bytes(Vec<u8>),
    Missing,
    /// Offline, refused or timed out. The next `sync` asks again.
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stored {
    Done,
    /// Something else is already stored under this key.
    Conflict,
    Failed,
}

/// The entities to update, by collection.
pub type Plan = BTreeMap<CollectionId, Changes>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Changes {
    /// Compare the whole collection. What the vault once had and doesn't have
    /// any more was deleted. What it never had is new, and goes to `edit`.
    All,
    Some(BTreeSet<EntityId>),
}

impl Changes {
    pub(crate) fn merge(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::Some(mine), Self::Some(other)) => mine.extend(other),
            _ => *self = Self::All,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    Head(DeviceId),
    Segment(DeviceId, NonZeroU64),
    /// The same, but only to see whether it can still be read.
    Check(DeviceId, NonZeroU64),
    Epoch(NonZeroU64),
    Snapshot(CollectionId),
    Unlock,
    PutSegment(NonZeroU64),
    PutHead,
    PutEpoch(NonZeroU64),
    PutSnapshot(CollectionId),
    /// The epoch that adds this way to unlock.
    PutUnlock(NonZeroU64),
    DeleteUnlock(Route),
}

/// The queue between the client and its host.
#[derive(Default)]
pub(crate) struct Io {
    /// Changes to the journal that the next request has to wait for.
    pub batch: Batch,
    queue: VecDeque<Request>,
    in_flight: BTreeMap<RequestId, Purpose>,
    last: u64,
    saving: bool,
}

impl Io {
    pub fn get(&mut self, key: ObjectKey, purpose: Purpose) {
        let maximum = match ObjectKind::at(key.kind()) {
            Some(kind) => kind.max_envelope(),
            None => unlock::MAX_SIZE,
        };
        let id = self.start(purpose);
        self.queue.push_back(Request::Get { id, key, maximum });
    }

    pub fn put(&mut self, key: ObjectKey, bytes: Vec<u8>, mode: PutMode, purpose: Purpose) {
        let id = self.start(purpose);
        self.queue.push_back(Request::Put {
            id,
            key,
            bytes,
            mode,
        });
    }

    pub fn delete(&mut self, key: ObjectKey, purpose: Purpose) {
        let id = self.start(purpose);
        self.queue.push_back(Request::Delete { id, key });
    }

    pub fn apply(&mut self, plan: Plan) {
        self.queue.push_back(Request::Apply(plan));
    }

    pub fn save(&mut self) {
        if !self.batch.is_empty() {
            self.queue
                .push_back(Request::Save(std::mem::take(&mut self.batch)));
        }
    }

    pub fn poll(&mut self) -> Option<Request> {
        if self.saving {
            return None;
        }
        let request = self.queue.pop_front();
        self.saving = matches!(request, Some(Request::Save(_)));
        request
    }

    pub fn saved(&mut self) {
        self.saving = false;
    }

    /// `None` for an answer that nobody waits for any more.
    pub fn finish(&mut self, id: RequestId) -> Option<Purpose> {
        self.in_flight.remove(&id)
    }

    pub fn waits_for(&self, purpose: Purpose) -> bool {
        self.count(|asked| *asked == purpose) != 0
    }

    pub fn count(&self, wanted: impl Fn(&Purpose) -> bool) -> usize {
        self.in_flight
            .values()
            .filter(|asked| wanted(asked))
            .count()
    }

    /// Nothing is asked for any more, but what was to be saved still is.
    pub fn stop(&mut self) {
        self.batch = Batch::default();
        self.in_flight.clear();
        self.queue
            .retain(|request| matches!(request, Request::Save(_)));
    }

    pub fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.in_flight.is_empty() && !self.saving
    }

    fn start(&mut self, purpose: Purpose) -> RequestId {
        self.last += 1;
        let id = RequestId(self.last);
        self.in_flight.insert(id, purpose);
        id
    }
}
