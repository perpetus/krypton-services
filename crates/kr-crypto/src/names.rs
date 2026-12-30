//! Names of stored objects. They come from the vault's routing key, so a store
//! learns nothing from them, and they stay the same across epochs.

use kr_proto::diagnostics::{ComponentId, Context, Entropy, Error, ErrorCode};
use kr_proto::envelope::VaultFlags;
use kr_proto::layout::{PERSONAL_TENANT_ROUTE, Route, VaultKeys};
use kr_proto::{DeviceId, Digest};

use crate::profile::Profile;
use crate::secret::Secret;

pub struct Names<'a, P> {
    profile: &'a P,
    routing_key: &'a Secret,
}

impl<'a, P: Profile> Names<'a, P> {
    pub fn new(profile: &'a P, routing_key: &'a Secret) -> Self {
        Self {
            profile,
            routing_key,
        }
    }

    pub fn vault_keys(
        &self,
        flags: VaultFlags,
        tenant_id: &[u8; 32],
        vault_id: &[u8; 32],
    ) -> VaultKeys {
        VaultKeys::new(self.tenant(flags, tenant_id), self.vault(vault_id))
    }

    pub fn tenant(&self, flags: VaultFlags, tenant_id: &[u8; 32]) -> Route {
        match flags {
            VaultFlags::PersonalNoEscrow => PERSONAL_TENANT_ROUTE,
            VaultFlags::ManagedTenant => self.route(b"tenant route", tenant_id),
        }
    }

    pub fn vault(&self, vault_id: &[u8; 32]) -> Route {
        self.route(b"vault route", vault_id)
    }

    pub fn device(&self, device: &DeviceId) -> Route {
        self.route(b"device route", device)
    }

    /// Assigned before sealing, so the snapshot can bind its own name (ADR-17).
    pub fn snapshot(&self, entropy: &mut dyn Entropy, context: Context) -> Result<Digest, Error> {
        let mut random = [0; 32];
        if entropy.fill(&mut random) && random != [0; 32] {
            Ok(self.id(b"snapshot", &random))
        } else {
            Err(context
                .in_component(ComponentId::Crypto)
                .error(ErrorCode::CryptoUnavailable))
        }
    }

    /// The same content gets the same name, within this vault only.
    pub fn chunk(&self, plaintext: &[u8]) -> Digest {
        self.id(b"chunk", plaintext)
    }

    fn route(&self, domain: &[u8], id: &[u8; 32]) -> Route {
        let mut route = [0; 16];
        route.copy_from_slice(&self.id(domain, id)[..16]);
        route
    }

    fn id(&self, domain: &[u8], input: &[u8]) -> Digest {
        self.profile.keyed_id(self.routing_key, domain, input)
    }
}
