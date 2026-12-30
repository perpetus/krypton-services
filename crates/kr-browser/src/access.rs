//! Changes to who can open the vault that the user has asked for. They stay in
//! the journal until they are done, so closing the browser delays them only.

use std::collections::BTreeSet;

use kr_client::{Batch, Change, Client, Journal};
use kr_crypto::fips1::{Fips1, SystemEntropy};
use kr_crypto::secret::Secret;
use kr_engine::DeviceId;
use kr_proto::diagnostics::{Context, Error, ErrorCode};
use kr_proto::wire::{Fields, Writer};

use crate::records::ACCESS;
use crate::recovery_key::RecoveryKey;

#[derive(Default)]
pub(crate) struct Access {
    /// The vault gets a new recovery key.
    is_key_wanted: bool,
    /// The user hasn't said yet that the last one is saved.
    is_key_unsaved: bool,
    /// Recovery keys that end once the new one is saved.
    old_keys: BTreeSet<DeviceId>,
    /// Devices and recovery keys that lose their access.
    retired: BTreeSet<DeviceId>,

    /// The change that is on its way into the vault.
    step: Option<Step>,
    /// The last one failed. It is tried again in the next run.
    is_stuck: bool,
    shown: Option<RecoveryKey>,
}

enum Step {
    AddKey(Secret),
    Remove(DeviceId),
}

impl Access {
    /// A new vault needs its first recovery key.
    pub fn new_vault() -> Self {
        Self {
            is_key_wanted: true,
            ..Self::default()
        }
    }

    pub fn restore(journal: &Journal) -> Result<Self, ErrorCode> {
        let mut access = Self::default();
        let record = journal.get(ACCESS).map_or(&[][..], Vec::as_slice);
        for field in Fields::new(record) {
            let field = field?;
            match field.number {
                1 => access.is_key_wanted = field.uint()? != 0,
                2 => access.is_key_unsaved = field.uint()? != 0,
                3 => _ = access.old_keys.insert(field.array()?),
                4 => _ = access.retired.insert(field.array()?),
                _ => (),
            }
        }
        Ok(access)
    }

    pub fn save(&self, batch: &mut Batch) {
        let mut record = Writer::new();
        record.uint(1, u64::from(self.is_key_wanted));
        record.uint(2, u64::from(self.is_key_unsaved));
        for key in &self.old_keys {
            record.present(3, key);
        }
        for member in &self.retired {
            record.present(4, member);
        }
        batch.put(ACCESS, record.finish());
    }

    /// Whether the vault still waits for a recovery key.
    pub fn is_key_wanted(&self) -> bool {
        self.is_key_wanted
    }

    /// Whether the user can't have any key that works.
    pub fn has_no_key(&self) -> bool {
        self.shown.is_none() && self.is_key_unsaved && self.old_keys.is_empty()
    }

    pub fn shown(&self) -> Option<&RecoveryKey> {
        self.shown.as_ref()
    }

    pub fn want_key(&mut self, client: &Client<Fips1>) {
        self.is_key_wanted = true;
        self.shown = None;
        let members = client.members().into_iter().flat_map(|r| &r.members);
        let keys = members.filter(|(_, member)| member.unlock.is_some());
        self.old_keys.extend(keys.map(|(key, _)| *key));
    }

    /// The user has the key that is shown. Without one, it is a late answer about
    /// a key that is being replaced.
    pub fn key_is_saved(&mut self) {
        if self.shown.take().is_none() {
            return;
        }
        self.is_key_unsaved = false;
        self.retired.append(&mut self.old_keys);
    }

    pub fn retire(&mut self, device: DeviceId) {
        self.retired.insert(device);
    }

    pub fn try_again(&mut self) {
        self.is_stuck = false;
    }

    /// Asks for the next change. `false` if there is none, or one is under way.
    pub fn advance(&mut self, client: &mut Client<Fips1>, context: Context) -> Result<bool, Error> {
        if self.step.is_some() || self.is_stuck {
            return Ok(false);
        }
        if self.is_key_wanted {
            let secret = Secret::random(&mut SystemEntropy, context)?;
            client.add_unlock(secret.clone())?;
            self.step = Some(Step::AddKey(secret));
            return Ok(true);
        }
        let is_member = |device: &DeviceId| {
            let record = client.members();
            record.is_some_and(|record| record.members.contains_key(device))
        };
        self.retired.retain(is_member);
        let Some(&device) = self.retired.first() else {
            return Ok(false);
        };
        client.change(Change::Remove(device))?;
        self.step = Some(Step::Remove(device));
        Ok(true)
    }

    /// The change is part of the vault. Returns who was removed.
    pub fn changed(&mut self) -> Option<DeviceId> {
        match self.step.take()? {
            Step::AddKey(secret) => {
                self.shown = Some(RecoveryKey::new(&secret));
                self.is_key_wanted = false;
                self.is_key_unsaved = true;
                None
            }
            Step::Remove(device) => {
                self.retired.remove(&device);
                Some(device)
            }
        }
    }

    pub fn failed(&mut self) {
        self.step = None;
        self.is_stuck = true;
    }
}
