//! A store in memory with the promises that every real one has to keep.

use std::collections::BTreeMap;

use kr_client::{PutMode, Received, Request, RequestId, Stored};

pub type Objects = BTreeMap<String, Vec<u8>>;

#[derive(Default)]
pub struct Store {
    pub objects: Objects,
    pub reads: usize,
    pub writes: usize,
}

pub enum Answer {
    Received(RequestId, Received),
    Stored(RequestId, Stored),
}

pub trait Serve {
    /// Does what a device asked for. If `arrives` is false, it never hears back.
    fn serve(&mut self, request: Request, arrives: bool) -> Answer;
}

impl Serve for Store {
    fn serve(&mut self, request: Request, arrives: bool) -> Answer {
        match request {
            Request::Get { id, key, maximum } => {
                self.reads += 1;
                let object = self.objects.get(key.as_str());
                let answer = match object {
                    _ if !arrives => Received::Failed,
                    Some(object) if object.len() > maximum => Received::Bytes(Vec::new()),
                    Some(object) => Received::Bytes(object.clone()),
                    None => Received::Missing,
                };
                Answer::Received(id, answer)
            }
            Request::Put {
                id,
                key,
                bytes,
                mode,
            } => {
                self.writes += 1;
                let existing = self.objects.get(key.as_str());
                let conflicts =
                    mode == PutMode::Immutable && existing.is_some_and(|old| *old != bytes);
                if !conflicts {
                    self.objects.insert(key.as_str().to_owned(), bytes);
                }
                let answer = match conflicts {
                    _ if !arrives => Stored::Failed,
                    true => Stored::Conflict,
                    false => Stored::Done,
                };
                Answer::Stored(id, answer)
            }
            Request::Delete { id, key } => {
                self.writes += 1;
                self.objects.remove(key.as_str());
                let answer = if arrives {
                    Stored::Done
                } else {
                    Stored::Failed
                };
                Answer::Stored(id, answer)
            }
            Request::Save(_) | Request::Apply(_) => unreachable!("not for the store"),
        }
    }
}

impl Store {
    /// Goes back to `before` and hands out what was stored since. Until that is
    /// put back, it is as if it were still on its way.
    pub fn delay(&mut self, before: Objects) -> Objects {
        let mut late = std::mem::replace(&mut self.objects, before);
        late.retain(|key, bytes| self.objects.get(key) != Some(bytes));
        late
    }

    pub fn keys_with(&self, part: &str) -> Vec<String> {
        let keys = self.objects.keys();
        keys.filter(|key| key.contains(part)).cloned().collect()
    }
}
