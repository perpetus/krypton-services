//! Which of the browser's items the vault already has, when both come together
//! for the first time.

use std::collections::BTreeSet;

use kr_engine::EntityId;
use kr_features::lww_map::LwwMap;

use crate::catalog::{Item, Kind};

/// The vault's entity for each item, if there is one. No entity is used twice.
pub(crate) fn find(kind: Kind, items: &[Item], merged: &LwwMap) -> Vec<Option<EntityId>> {
    let mut found: Vec<_> = items.iter().map(|item| kind.shared(item.id)).collect();
    let Some(field) = kind.name_field() else {
        return found;
    };
    let ours: Vec<Option<&[u8]>> = items
        .iter()
        .map(|item| item.fields.get(&field).map(Vec::as_slice))
        .collect();
    let theirs: Vec<(EntityId, &[u8])> = merged
        .entities()
        .filter(|entity| kind.shared_id(entity).is_none())
        .filter_map(|entity| Some((*entity, merged.field(entity, field)?)))
        .collect();
    let mut used = BTreeSet::new();
    for (found, name) in found.iter_mut().zip(&ours) {
        if found.is_none() {
            let same = theirs.iter().filter(|(_, other)| *name == Some(*other));
            let mut same = same.map(|(entity, _)| *entity);
            *found = same.find(|entity| used.insert(*entity));
        }
    }
    if kind == Kind::Essentials {
        let ours: Vec<_> = ours.iter().map(|name| name.map(site)).collect();
        let theirs: Vec<_> = theirs.iter().map(|(id, name)| (*id, site(name))).collect();
        for (found, own) in found.iter_mut().zip(&ours) {
            if found.is_none() {
                let entity = own.and_then(|own| only(own, &ours, &theirs));
                *found = entity.filter(|entity| used.insert(*entity));
            }
        }
    }
    found
}

/// The same site may be there under different pages. It is taken to be the same
/// Essential only if neither side has it more than once.
fn only(own: &[u8], ours: &[Option<&[u8]>], theirs: &[(EntityId, &[u8])]) -> Option<EntityId> {
    let mut same = theirs.iter().filter(|(_, other)| *other == own);
    let (entity, _) = same.next()?;
    let count = ours.iter().filter(|other| **other == Some(own)).count();
    (count == 1 && same.next().is_none()).then_some(*entity)
}

/// An address without its page.
fn site(address: &[u8]) -> &[u8] {
    let mark = b"://";
    let start = address.windows(mark.len()).position(|part| part == mark);
    let host = start.map_or(0, |start| start + mark.len());
    let end = address[host..]
        .iter()
        .position(|byte| b"/?#".contains(byte));
    &address[..end.map_or(address.len(), |end| host + end)]
}
