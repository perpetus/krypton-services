//! The collections of `spec/catalogs/browser-data.md`.

use std::collections::BTreeMap;

use kr_client::Policies;
use kr_engine::{CollectionId, EntityId};
use kr_features::collection::Policy;

/// Where an entry stands in its list. The browser never sees this field.
pub(crate) const POSITION: u32 = 1;
/// A longer value stays on its device.
pub(crate) const MAX_VALUE: usize = 16 * 1024;

pub(crate) const DEVICES: CollectionId = named(b"devices");

/// What the user can choose to sync.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind {
    Settings,
    Spaces,
    Essentials,
}

/// Something that syncs, with the number that this browser knows it by.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Item {
    pub id: u64,
    pub fields: BTreeMap<u32, Vec<u8>>,
}

/// Everything of one kind, in the browser's order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct List {
    pub items: Vec<Item>,
    /// The number that the browser would give to its next item.
    pub next_id: u64,
}

pub type Lists = BTreeMap<Kind, List>;

impl Kind {
    pub const ALL: [Self; 3] = [Self::Settings, Self::Spaces, Self::Essentials];

    pub(crate) fn collection(self) -> CollectionId {
        match self {
            Self::Settings => named(b"settings"),
            Self::Spaces => named(b"spaces"),
            Self::Essentials => named(b"essentials"),
        }
    }

    /// The entity of an item that every device has: a group of settings, or the
    /// first Space. Nobody can delete one of these.
    pub(crate) fn shared(self, id: u64) -> Option<EntityId> {
        let is_shared = match self {
            Self::Settings => true,
            Self::Spaces => id == 1,
            Self::Essentials => false,
        };
        is_shared.then(|| u128::from(id).to_be_bytes())
    }

    pub(crate) fn shared_id(self, entity: &EntityId) -> Option<u64> {
        let id = u64::try_from(u128::from_be_bytes(*entity)).ok()?;
        self.shared(id).map(|_| id)
    }

    /// Whether other devices can add entries that this browser doesn't have.
    pub(crate) fn can_grow(self) -> bool {
        self != Self::Settings
    }

    /// Whether this version knows what a field of the vault means. Newer ones
    /// stay in the vault untouched.
    pub(crate) fn knows(self, field: u32, item: &Item) -> bool {
        match self {
            Self::Settings => item.fields.contains_key(&field),
            Self::Spaces => (2..=5).contains(&field),
            Self::Essentials => (2..=3).contains(&field),
        }
    }

    /// What two devices recognize the same entry by when one of them joins.
    pub(crate) fn name_field(self) -> Option<u32> {
        match self {
            Self::Settings => None,
            Self::Spaces | Self::Essentials => Some(2),
        }
    }
}

const fn named(name: &[u8]) -> CollectionId {
    let mut id = [0; 16];
    let mut index = 0;
    while index < name.len() {
        id[index] = name[index];
        index += 1;
    }
    id
}

pub(crate) fn policies() -> Policies {
    Kind::ALL
        .map(Kind::collection)
        .into_iter()
        .chain([DEVICES])
        .map(|collection| (collection, Policy::LwwMap))
        .collect()
}
