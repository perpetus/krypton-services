//! A device: the client, the journal on its disk, the browser's data and the
//! requests that are on their way.

use kr_client::{Candidate, Change, Client, Entry, Identity, Journal, Notice, Plan, Request};
use kr_crypto::fips1::Fips1;
use kr_crypto::profile::MemberKeys;
use kr_crypto::secret::{Secret, SecretBytes};
use kr_engine::audit::{PrincipalId, Role, TenantId};
use kr_engine::membership::Vault;
use kr_engine::{CollectionId, DeviceId, EntityId};
use kr_proto::diagnostics::{
    Component, ComponentId, Context, Error, ErrorClass, ErrorCode, EventName, TraceContext,
};
use kr_proto::envelope::{ProfileId, VaultFlags};

use crate::browser::{Browser, MAP, TREE, policies};
use crate::random::Random;
use crate::store::{Answer, Serve};

pub const USER: PrincipalId = PrincipalId([7; 32]);

pub struct Device {
    pub client: Client<Fips1>,
    pub browser: Browser,
    pub journal: Journal,
    /// What it asked the store or its browser for and hasn't got yet.
    pub waiting: Vec<Request>,
    pub notices: Vec<Notice>,
    /// How often it started over from snapshots.
    pub restarts: usize,
    pub keys: Keys,
    random: Random,
}

/// A device's private keys, as its operating system would keep them.
pub struct Keys {
    pub device: DeviceId,
    signing: SecretBytes,
    kem: SecretBytes,
}

pub fn context() -> Context {
    Context::new(TraceContext::UNAVAILABLE, Component::s1(ComponentId::Host))
}

impl Keys {
    pub fn generate(random: &mut Random) -> Self {
        let identity = Identity::generate(&Fips1, random, context()).unwrap();
        let signing = Fips1.private_signing_key(&identity.signing, context());
        let kem = Fips1.private_kem_key(&identity.kem, context());
        Self {
            device: identity.device,
            signing: signing.unwrap().unwrap(),
            kem: kem.unwrap().unwrap(),
        }
    }

    pub fn identity(&self) -> (Fips1, Identity<Fips1>) {
        let signing = Fips1.restore_signing_key(self.signing.expose(), context());
        let kem = Fips1.restore_kem_key(self.kem.expose(), context());
        let identity = Identity {
            device: self.device,
            signing: signing.unwrap(),
            kem: kem.unwrap(),
        };
        (Fips1, identity)
    }
}

impl Device {
    pub fn create(random: &mut Random) -> Self {
        let keys = Keys::generate(random);
        let vault = Vault {
            tenant_id: TenantId([0; 32]),
            vault_id: random.bytes(),
            flags: VaultFlags::PersonalNoEscrow,
            profile: ProfileId::Fips1,
        };
        let entropy = Random::new(random.next() >> 1);
        let client = Client::create(
            keys.identity(),
            (vault, USER),
            &policies(),
            Box::new(entropy),
            context(),
        );
        Self::new(client.unwrap(), keys, random)
    }

    fn new(client: Client<Fips1>, keys: Keys, random: &mut Random) -> Self {
        let mut device = Self {
            client,
            browser: Browser::default(),
            journal: Journal::new(),
            waiting: Vec::new(),
            notices: Vec::new(),
            restarts: 0,
            keys,
            random: Random::new(random.next() >> 1),
        };
        device.poll();
        device
    }

    /// Joins with an invitation or with the user's secret, on a connection that
    /// fails now and then.
    pub fn enter(
        mut entry: Entry<Fips1>,
        keys: Keys,
        store: &mut impl Serve,
        random: &mut Random,
    ) -> Result<Self, Error> {
        while !entry.is_done() {
            let Some(request) = entry.poll() else {
                entry.retry();
                continue;
            };
            match store.serve(request, !random.one_in(8)) {
                Answer::Received(id, answer) => entry.received(id, answer)?,
                Answer::Stored(id, answer) => entry.stored(id, answer)?,
            }
        }
        Ok(Self::new(entry.finish(&policies())?, keys, random))
    }

    pub fn invited(from: &Self, keys: Keys, store: &mut impl Serve, random: &mut Random) -> Self {
        let invitation = from.client.invitation().unwrap();
        let entropy = Box::new(Random::new(random.next() >> 1));
        let entry = Entry::invited(keys.identity(), invitation, entropy, context());
        Self::enter(entry, keys, store, random).unwrap()
    }

    pub fn unlock(
        secret: &Secret,
        store: &mut impl Serve,
        random: &mut Random,
    ) -> Result<Self, Error> {
        let keys = Keys::generate(random);
        let entropy = Box::new(Random::new(random.next() >> 1));
        let entry = Entry::unlock(keys.identity(), secret.clone(), entropy, context());
        Self::enter(entry, keys, store, random)
    }

    /// Lets a new device in and brings it up to date.
    pub fn let_in(&mut self, role: Role, store: &mut impl Serve, random: &mut Random) -> Self {
        let mut device = self.admit(role, store, random);
        device.sync_fully(store);
        device
    }

    /// Lets a new device in that hasn't read any data yet.
    pub fn admit(&mut self, role: Role, store: &mut impl Serve, random: &mut Random) -> Self {
        let keys = Keys::generate(random);
        let candidate = Candidate::of(&Fips1, &keys.identity().1, USER);
        self.change(Change::AddDevice(candidate, role), store);
        Self::invited(self, keys, store, random)
    }

    /// Changes the members and waits until that is done.
    pub fn change(&mut self, change: Change, store: &mut impl Serve) {
        self.client.change(change).unwrap();
        self.poll();
        self.settle(store);
        assert!(self.took(|notice| matches!(notice, Notice::Changed)));
    }

    pub fn add_unlock(&mut self, secret: &Secret, store: &mut impl Serve) {
        self.client.add_unlock(secret.clone()).unwrap();
        self.poll();
        self.settle(store);
        assert!(self.took(|notice| matches!(notice, Notice::Changed)));
    }

    /// Whether there was such a notice. It isn't kept.
    pub fn took(&mut self, wanted: impl Fn(&Notice) -> bool) -> bool {
        let before = self.notices.len();
        self.notices.retain(|notice| !wanted(notice));
        self.notices.len() != before
    }

    /// Why the client gave up.
    pub fn stopped(&self) -> Option<ErrorCode> {
        self.notices.iter().find_map(|notice| match notice {
            Notice::Stopped(error) => Some(error.code),
            _ => None,
        })
    }

    pub fn id(&self) -> DeviceId {
        self.keys.device
    }

    /// Takes what the client wants. Saving is quick and never overtaken.
    pub fn poll(&mut self) {
        while let Some(request) = self.client.poll() {
            if let Request::Save(batch) = request {
                for key in batch.deletes {
                    self.journal.remove(&key);
                }
                self.journal.extend(batch.puts);
                self.client.saved();
            } else {
                self.waiting.push(request);
            }
        }
        self.notices.extend(self.client.take_notices());
        for event in self.client.take_events() {
            // Nothing that happens here is a bug in the client.
            let code = event.fields.code;
            assert!(code.is_none_or(|code| code.class() != ErrorClass::Bug));
            self.restarts += usize::from(event.name == EventName::SnapshotCommitted);
        }
    }

    /// Adds something to the browser.
    pub fn bookmark(&mut self, random: &mut Random) -> EntityId {
        let op = self.browser.create(random);
        let id = op.entity;
        self.client.edit(vec![op]).unwrap();
        self.poll();
        id
    }

    /// Sets a field of an entry that it shows.
    pub fn write(&mut self, id: EntityId, field: u32, value: &[u8]) {
        let op = self.browser.write(id, field, value);
        self.client.edit(vec![op]).unwrap();
        self.poll();
    }

    pub fn has(&self, id: &EntityId) -> bool {
        self.browser.map.contains_key(id)
    }

    /// Makes a random edit in the browser. Nobody else writes the field `me`.
    pub fn edit(&mut self, me: u32, random: &mut Random) -> kr_engine::log::Op {
        let op = self.browser.edit(me, random);
        self.client.edit(vec![op.clone()]).unwrap();
        self.poll();
        op
    }

    pub fn publish(&mut self) {
        self.client.publish();
        self.poll();
    }

    pub fn sync(&mut self) {
        self.client.sync();
        self.poll();
    }

    /// Answers one of the waiting requests.
    pub fn answer(&mut self, index: usize, store: &mut impl Serve, arrives: bool) {
        match self.waiting.swap_remove(index) {
            Request::Apply(plan) => {
                let skipped = self.apply(&plan);
                self.client.applied(skipped);
            }
            request => match store.serve(request, arrives) {
                Answer::Received(id, answer) => self.client.received(id, answer),
                Answer::Stored(id, answer) => self.client.stored(id, answer),
            },
        }
        self.poll();
    }

    fn apply(&mut self, plan: &Plan) -> Plan {
        let mut skipped = Plan::new();
        for (id, changes) in plan {
            let collection = self.client.collection(id).unwrap();
            let is_pending = |entity: &_| self.client.is_pending(id, entity);
            let rest = self.browser.follow(collection, changes, is_pending);
            if !rest.is_empty() {
                skipped.insert(*id, kr_client::Changes::Some(rest));
            }
        }
        skipped
    }

    /// The browser dies. What was on its way may still reach the store.
    pub fn crash(&mut self, store: &mut impl Serve) {
        for request in std::mem::take(&mut self.waiting) {
            if !matches!(request, Request::Apply(_)) && self.random.one_in(2) {
                store.serve(request, false);
            }
        }
        self.reopen();
    }

    /// Starts again from the journal.
    pub fn reopen(&mut self) {
        self.waiting.clear();
        let entropy = Box::new(Random::new(self.random.next() >> 1));
        self.client = Client::open(
            self.keys.identity(),
            &self.journal,
            &policies(),
            entropy,
            context(),
        )
        .unwrap();
        self.poll();
    }

    /// The same device again, as if its disk had been cloned.
    pub fn twin(&self, random: &mut Random) -> Self {
        let keys = Keys {
            device: self.keys.device,
            signing: SecretBytes::new(self.keys.signing.expose().to_vec()),
            kem: SecretBytes::new(self.keys.kem.expose().to_vec()),
        };
        let entropy = Box::new(Random::new(random.next() >> 1));
        let client = Client::open(
            keys.identity(),
            &self.journal,
            &policies(),
            entropy,
            context(),
        );
        let mut twin = Self::new(client.unwrap(), keys, random);
        twin.journal.extend(self.journal.clone());
        twin.browser = self.browser.clone();
        twin
    }

    /// Answers everything until there is nothing left to do.
    pub fn settle(&mut self, store: &mut impl Serve) {
        self.settle_except(store, |_| false);
        assert!(self.client.is_idle());
    }

    /// The same, but some answers have to wait.
    pub fn settle_except(&mut self, store: &mut impl Serve, waits: impl Fn(&Request) -> bool) {
        for _ in 0..100_000 {
            let mut ready: Vec<_> = (0..self.waiting.len()).collect();
            ready.retain(|index| !waits(&self.waiting[*index]));
            match self.random.pick(&ready) {
                Some(index) => self.answer(index, store, true),
                None => return,
            }
        }
        panic!("the device never comes to rest");
    }

    pub fn sync_fully(&mut self, store: &mut impl Serve) {
        self.sync();
        self.settle(store);
    }

    pub fn state(&self, collection: CollectionId) -> Vec<u8> {
        self.client.collection(&collection).unwrap().encode()
    }

    /// The browser shows exactly the merged data.
    pub fn assert_consistent(&self) {
        let map = self.client.collection(&MAP).unwrap();
        let tree = self.client.collection(&TREE).unwrap();
        assert_eq!(self.browser, Browser::of(map, tree));
    }
}

/// A vault with this many devices, all up to date with a few random edits.
pub fn vault(count: usize, store: &mut impl Serve, random: &mut Random) -> Vec<Device> {
    let mut devices = vec![Device::create(random)];
    devices[0].sync_fully(store);
    while devices.len() < count {
        let device = devices[0].let_in(Role::Owner, store, random);
        devices.push(device);
    }
    for round in 0..10 {
        for (index, device) in devices.iter_mut().enumerate() {
            device.edit(index as u32, random);
            if (index + round) % 3 == 0 {
                device.sync_fully(store);
            }
        }
    }
    settle(&mut devices, store);
    devices
}

/// Lets everyone sync until nobody has anything new.
pub fn settle(devices: &mut [Device], store: &mut impl Serve) {
    for _ in 0..3 {
        for device in &mut *devices {
            device.sync_fully(store);
        }
    }
    let (first, others) = devices.split_first().unwrap();
    first.assert_consistent();
    for device in others {
        device.assert_consistent();
        for collection in [MAP, TREE] {
            assert_eq!(first.state(collection), device.state(collection));
        }
    }
}
