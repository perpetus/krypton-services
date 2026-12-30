use std::fmt::{self, Write};
use std::num::NonZeroU64;

use crate::Digest;

pub type Route = [u8; 16];
pub const PERSONAL_TENANT_ROUTE: Route = [0; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyKind {
    Membership,
    MembershipHead,
    DeviceHead,
    Segment,
    SegmentRange,
    VaultHead,
    Snapshot,
    Chunk,
    GcPlan,
    Inbox,
    Unlock,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectKey {
    path: String,
    kind: KeyKind,
}

impl ObjectKey {
    pub fn as_str(&self) -> &str {
        &self.path
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a way to unlock is kept. It stands outside the vaults, because whoever
/// looks for it knows nothing but the secret that its route comes from.
pub fn unlock(route: Route) -> ObjectKey {
    ObjectKey {
        path: format!("k1/u/{}", hex(&route)),
        kind: KeyKind::Unlock,
    }
}

#[derive(Clone, Debug)]
pub struct VaultKeys {
    prefix: String,
}

impl VaultKeys {
    pub fn new(tenant: Route, vault: Route) -> Self {
        Self {
            prefix: format!("k1/t/{}/v/{}", hex(&tenant), hex(&vault)),
        }
    }

    fn key(&self, kind: KeyKind, suffix: impl fmt::Display) -> ObjectKey {
        ObjectKey {
            path: format!("{}/{suffix}", self.prefix),
            kind,
        }
    }

    pub fn membership(&self, epoch: NonZeroU64) -> ObjectKey {
        self.key(KeyKind::Membership, format_args!("m/{epoch:020}"))
    }

    pub fn membership_head(&self) -> ObjectKey {
        self.key(KeyKind::MembershipHead, "m/head")
    }

    pub fn device_head(&self, device: Route) -> ObjectKey {
        self.key(KeyKind::DeviceHead, format_args!("d/{}/h", hex(&device)))
    }

    pub fn segment(&self, device: Route, seq: NonZeroU64) -> ObjectKey {
        self.key(
            KeyKind::Segment,
            format_args!("d/{}/s/{seq:020}", hex(&device)),
        )
    }

    pub fn segment_range(
        &self,
        device: Route,
        first: NonZeroU64,
        last: NonZeroU64,
    ) -> Option<ObjectKey> {
        (first <= last).then(|| {
            self.key(
                KeyKind::SegmentRange,
                format_args!("d/{}/r/{first:020}-{last:020}", hex(&device)),
            )
        })
    }

    pub fn vault_head(&self) -> ObjectKey {
        self.key(KeyKind::VaultHead, "vh")
    }

    pub fn snapshot(&self, id: Digest) -> ObjectKey {
        self.key(KeyKind::Snapshot, format_args!("n/{}", hex(&id)))
    }

    pub fn chunk(&self, id: Digest) -> ObjectKey {
        self.key(KeyKind::Chunk, format_args!("c/{}", hex(&id)))
    }

    pub fn gc_plan(&self, number: NonZeroU64) -> ObjectKey {
        self.key(KeyKind::GcPlan, format_args!("g/{number:020}"))
    }

    pub fn inbox(&self, device: Route, seq: NonZeroU64) -> ObjectKey {
        self.key(KeyKind::Inbox, format_args!("i/{}/{seq:020}", hex(&device)))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("writing to a String cannot fail");
    }
    value
}
