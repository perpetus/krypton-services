//! Members that sign what isn't true, and stores that hold it.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use kr_client::{Candidate, Change, Entry, Identity, Locator, Notice, Request};
use kr_crypto::epoch::SealedEpoch;
use kr_crypto::fips1::Fips1;
use kr_crypto::names::Names;
use kr_crypto::object;
use kr_crypto::profile::{MemberKeys, Profile};
use kr_crypto::secret::Secret;
use kr_engine::audit::Role;
use kr_engine::frontier::{Frontier, LogPoint, VersionVector};
use kr_engine::log::{DeviceHead, SnapshotRef};
use kr_engine::membership::{Member, Reason, Record};
use kr_engine::snapshot::Snapshot;
use kr_engine::wire::membership::MembershipRecord;
use kr_engine::wire::snapshot::SnapshotRecord;
use kr_engine::wire::{head, membership, snapshot};
use kr_engine::{CollectionId, DeviceId, Digest};
use kr_features::collection::{Collection, POLICY_VERSION};
use kr_proto::diagnostics::ErrorCode;
use kr_proto::envelope::{Header, ObjectContext, ObjectKind};
use kr_proto::layout::{ObjectKey, Route};
use kr_proto::wire::Fields;

use crate::browser::policies;
use crate::device::{Device, Keys, USER, context, settle, vault};
use crate::random::Random;
use crate::store::{Serve, Store};

const VAULT_WIDE: CollectionId = [0; 16];

/// Knows all that a member knows, and signs whatever it likes.
struct Attacker {
    identity: Identity<Fips1>,
    locator: Locator,
    latest: Record,
    routing_key: Secret,
    epoch_key: Secret,
    /// The key that its epochs claim to have.
    claimed_key: Secret,
}

fn number(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

impl Attacker {
    fn of(device: &Device, store: &Store) -> Self {
        let (locator, anchor) = device.client.invitation().unwrap();
        let (_, identity) = device.keys.identity();
        let key = locator.keys().membership(anchor.epoch);
        let object = ObjectContext {
            scope: locator.vault.scope(anchor.epoch),
            key: &key,
        };
        let envelope = &store.objects[key.as_str()];
        let verified = object::pinned(&Fips1, &object, &anchor.digest, envelope, context());
        let sealed = SealedEpoch::new(&Fips1, object.scope, verified.unwrap(), context()).unwrap();
        let epoch_key = sealed.epoch_key(&Fips1, &identity.kem, None).unwrap();
        let body = sealed.open(&Fips1, &object, &epoch_key, context()).unwrap();
        let record = body.record(ObjectKind::Membership).unwrap();
        let content = membership::decode(record, &object.scope, anchor.digest).unwrap();
        Self {
            identity,
            locator,
            latest: content.record,
            routing_key: content.routing_key,
            claimed_key: epoch_key.clone(),
            epoch_key,
        }
    }

    /// Acts with the keys of a recovery key instead.
    fn with_unlock(self, secret: &Secret, store: &Store) -> Self {
        let key = kr_crypto::unlock::key(&Fips1, secret);
        let opened =
            kr_crypto::unlock::open(&Fips1, secret, &store.objects[key.as_str()], context())
                .unwrap();
        let field = |wanted| {
            let mut fields = Fields::new(opened.expose()).map(Result::unwrap);
            let field = fields.find(|field| field.number == wanted).unwrap();
            field.bytes().unwrap().to_vec()
        };
        let mut members = self.latest.members.iter();
        let member = members.find(|(_, member)| member.unlock.is_some()).unwrap();
        let identity = Identity {
            device: *member.0,
            signing: Fips1.restore_signing_key(&field(6), context()).unwrap(),
            kem: Fips1.restore_kem_key(&field(7), context()).unwrap(),
        };
        Self { identity, ..self }
    }

    fn next(&self) -> NonZeroU64 {
        self.latest.epoch.checked_add(1).unwrap()
    }

    fn next_key(&self) -> ObjectKey {
        self.locator.keys().membership(self.next())
    }

    fn route(&self, device: &DeviceId) -> Route {
        Names::new(&Fips1, &self.routing_key).device(device)
    }

    /// Stores a signed epoch that is wrapped for `routes` and has this rest.
    fn store_epoch(&self, wraps: &BTreeMap<Route, Vec<u8>>, record: &[u8], store: &mut Store) {
        let key = self.next_key();
        let object = ObjectContext {
            scope: self.locator.vault.scope(self.next()),
            key: &key,
        };
        let mut body = (wraps.len() as u16).to_be_bytes().to_vec();
        for (route, wrapped) in wraps {
            body.extend_from_slice(route);
            body.extend_from_slice(wrapped);
        }
        let commitment = Fips1.epoch_commitment(&self.claimed_key, &object.scope, context());
        body.extend_from_slice(&commitment.unwrap());
        let size = body.len() + record.len() + Fips1::SEAL_OVERHEAD;
        let header = Header::new(&object, size, context()).unwrap();
        let sealing = self.object_key(&VAULT_WIDE, ObjectKind::Membership, &key);
        let bound = object.associated_data(header, context()).unwrap();
        body.extend(Fips1.seal(&sealing, &bound, record, context()).unwrap());
        let prefix = object.signing_prefix(header, context()).unwrap();
        let signature = Fips1.sign(&self.identity.signing, &[&prefix, &body], context());
        let envelope = [&header.encode()[..], &body, &signature.unwrap()].concat();
        store.objects.insert(key.as_str().to_owned(), envelope);
    }

    fn object_key(&self, collection: &CollectionId, kind: ObjectKind, key: &ObjectKey) -> Secret {
        let id = &self.locator.vault.vault_id;
        let derived = Fips1.collection_key(&self.epoch_key, id, collection, context());
        let path = key.as_str().as_bytes();
        Fips1
            .object_key(&derived.unwrap(), kind, path, context())
            .unwrap()
    }

    fn wrap(&self, device: &DeviceId, member: &Member) -> Vec<u8> {
        let mut bound = b"Krypton sync key wrap v1\0".to_vec();
        self.locator.vault.scope(self.next()).bind(&mut bound);
        bound.extend_from_slice(&self.route(device));
        let public = &member.kem_public_key;
        // Nothing can be wrapped for a key that isn't one.
        Fips1
            .wrap(public, &bound, &self.epoch_key, context())
            .unwrap_or_else(|_| vec![0xaa; Fips1::WRAPPED_SIZE])
    }

    /// The next epoch with these members, wrapped for all of them.
    fn store_members(
        &self,
        members: BTreeMap<DeviceId, Member>,
        reason: Reason,
        store: &mut Store,
    ) {
        let wraps = members
            .iter()
            .map(|(device, member)| (self.route(device), self.wrap(device, member)))
            .collect();
        let content = MembershipRecord {
            record: Record {
                epoch: self.next(),
                signed_by: self.identity.device,
                previous: Some(self.latest.digest),
                members,
                reason,
                cutoffs: BTreeMap::new(),
                ..self.latest.clone()
            },
            routing_key: self.routing_key.clone(),
            previous_epoch_key: Some(self.epoch_key.clone()),
        };
        self.store_epoch(&wraps, &membership::encode(&content), store);
    }

    fn store_record(
        &self,
        (key, collection): (&ObjectKey, &CollectionId),
        record: &[u8],
        store: &mut Store,
    ) -> Digest {
        let id = &self.locator.vault.vault_id;
        let derived = Fips1.collection_key(&self.epoch_key, id, collection, context());
        let object = ObjectContext {
            scope: self.locator.vault.scope(self.latest.epoch),
            key,
        };
        let sealed = object::seal(
            &Fips1,
            &object,
            &derived.unwrap(),
            &self.identity.signing,
            record,
            context(),
        )
        .unwrap();
        let name = key.as_str().to_owned();
        store.objects.insert(name, sealed.envelope);
        sealed.digest
    }

    /// The snapshots that a device tells the others about.
    fn announced_by(&self, device: &Device, store: &Store) -> Vec<Digest> {
        let key = self.locator.keys().device_head(self.route(&device.id()));
        let object = ObjectContext {
            scope: self.locator.vault.scope(self.latest.epoch),
            key: &key,
        };
        let envelope = &store.objects[key.as_str()];
        let digest = Fips1.digest(envelope);
        let verified = object::pinned(&Fips1, &object, &digest, envelope, context()).unwrap();
        let id = &self.locator.vault.vault_id;
        let sealing = Fips1.collection_key(&self.epoch_key, id, &VAULT_WIDE, context());
        let body = object::open(&Fips1, &object, &sealing.unwrap(), &verified, context());
        let body = body.unwrap();
        let record = body.record(ObjectKind::DeviceHead).unwrap();
        let head = head::decode(record, &object.scope).unwrap();
        head.snapshots.values().map(|it| it.digest).collect()
    }

    fn announce(&self, snapshots: BTreeMap<CollectionId, SnapshotRef>, store: &mut Store) {
        let head = DeviceHead {
            device: self.identity.device,
            epoch: self.latest.epoch,
            tip: None,
            applied: VersionVector::default(),
            snapshots,
            gaps: BTreeMap::new(),
        };
        let scope = self.locator.vault.scope(self.latest.epoch);
        let route = self.route(&self.identity.device);
        let key = self.locator.keys().device_head(route);
        self.store_record((&key, &VAULT_WIDE), &head::encode(&scope, &head), store);
    }

    /// Empty snapshots that claim to hold all of `frontier`.
    fn store_snapshots(&self, frontier: &Frontier, store: &mut Store, random: &mut Random) {
        let scope = self.locator.vault.scope(self.latest.epoch);
        let mut announced = BTreeMap::new();
        for (collection, policy) in policies() {
            let id = random.bytes();
            let record = SnapshotRecord {
                snapshot: Snapshot {
                    id,
                    digest: [0; 32],
                    author: self.identity.device,
                    collection,
                    epoch: self.latest.epoch,
                    frontier: frontier.clone(),
                    chunks: BTreeSet::new(),
                },
                policy: policy as u32,
                policy_version: POLICY_VERSION,
                state: Collection::new(policy).encode(),
            };
            let key = self.locator.keys().snapshot(id);
            let record = snapshot::encode(&scope, &record);
            let reference = SnapshotRef {
                id,
                digest: self.store_record((&key, &collection), &record, store),
                segments: number(frontier.segments()),
            };
            announced.insert(collection, reference);
        }
        self.announce(announced, store);
    }
}

/// How much a device reads to find out that there is nothing new.
fn reads_at_rest(device: &mut Device, store: &mut Store) -> usize {
    device.sync_fully(store);
    let before = store.reads;
    device.sync_fully(store);
    store.reads - before
}

fn is_bad_epoch(code: ErrorCode) -> impl Fn(&Notice) -> bool {
    move |notice| matches!(notice, Notice::BadEpoch(error) if error.code == code)
}

/// Otherwise nobody could wrap a key for this member again, and the vault could
/// never change its members any more.
#[test]
fn members_with_keys_that_are_none_are_not_let_in() {
    for bad_kem in [true, false] {
        let (mut store, mut random) = (Store::default(), Random::new(60));
        let mut owner = Device::create(&mut random);
        owner.sync_fully(&mut store);
        let secret = Secret::from_bytes(random.bytes());
        owner.add_unlock(&secret, &mut store);
        let admin = owner.let_in(Role::Admin, &mut store, &mut random);
        let before = owner.client.members().unwrap().epoch;

        let attacker = Attacker::of(&admin, &store);
        let keys = Keys::generate(&mut random).identity().1;
        let mut bad = Member {
            principal: USER,
            role: Role::Reader,
            signing_public_key: Fips1.signing_public_key(&keys.signing),
            kem_public_key: Fips1.kem_public_key(&keys.kem),
            added_by: Some(admin.id()),
            unlock: None,
        };
        if bad_kem {
            bad.kem_public_key.fill(0);
        } else {
            bad.signing_public_key.fill(0);
        }
        let mut members = attacker.latest.members.clone();
        members.insert(keys.device, bad);
        attacker.store_members(members, Reason::Add, &mut store);

        owner.sync_fully(&mut store);
        assert!(owner.took(is_bad_epoch(ErrorCode::CryptoKey)));
        assert_eq!(owner.client.members().unwrap().epoch, before);
        assert_eq!(owner.stopped(), None);
        // Once it is out of the way, everything works as before.
        store.objects.remove(attacker.next_key().as_str());
        owner.change(Change::Remove(admin.id()), &mut store);
        Device::unlock(&secret, &mut store, &mut random).unwrap();
    }
}

/// A member that isn't in an epoch can't read why. Whoever leaves it out must
/// have been allowed to.
#[test]
fn nobody_is_removed_by_a_member_that_may_not() {
    let (mut store, mut random) = (Store::default(), Random::new(61));
    let mut owner = Device::create(&mut random);
    owner.sync_fully(&mut store);
    let mut second = owner.let_in(Role::Owner, &mut store, &mut random);
    let secret = Secret::from_bytes(random.bytes());
    owner.add_unlock(&secret, &mut store);
    let admin = owner.let_in(Role::Admin, &mut store, &mut random);
    second.sync_fully(&mut store);
    let (id, others) = (owner.id(), [admin.id(), second.id()]);

    let admin = Attacker::of(&admin, &store);
    let recovery = Attacker::of(&owner, &store).with_unlock(&secret, &store);
    for attacker in [admin, recovery] {
        let members = &attacker.latest.members;
        let without = |left_out: &[DeviceId]| {
            let mut left = members.clone();
            left.retain(|device, _| !left_out.contains(device));
            left
        };
        let own = attacker.identity.device;
        let mut only_own = members.clone();
        only_own.retain(|device, _| *device == own);
        // Somebody new doesn't make up for it.
        let mut with_stranger = without(&[id]);
        let stranger = with_stranger[&others[0]].clone();
        with_stranger.insert([9; 32], stranger);
        for left in [
            without(&[id]),
            without(&[id, others[1]]),
            only_own,
            with_stranger,
        ] {
            attacker.store_members(left, Reason::Remove, &mut store);
            owner.sync_fully(&mut store);
            assert!(owner.took(is_bad_epoch(ErrorCode::AuthDenied)));
            assert_eq!(owner.stopped(), None);
        }
        // Wrapped for nobody.
        attacker.store_epoch(&BTreeMap::new(), &[1; 50], &mut store);
        owner.sync_fully(&mut store);
        assert!(owner.took(is_bad_epoch(ErrorCode::ProtoBody)));
        // Wrapped for somebody that no epoch ever named.
        let strangers = BTreeMap::from([([9; 16], vec![0; Fips1::WRAPPED_SIZE])]);
        attacker.store_epoch(&strangers, &[1; 50], &mut store);
        owner.sync_fully(&mut store);
        assert!(owner.took(is_bad_epoch(ErrorCode::AuthDenied)));
        assert_eq!(owner.stopped(), None);
        store.objects.remove(attacker.next_key().as_str());
    }
    // An owner may remove everybody. But not all owners at once, and not while
    // it adds somebody.
    let attacker = Attacker::of(&second, &store);
    let mut no_owner = attacker.latest.members.clone();
    no_owner.retain(|_, member| member.role != Role::Owner);
    let mut replaced = attacker.latest.members.clone();
    let taken = replaced.remove(&id).unwrap();
    replaced.insert([9; 32], taken);
    for left in [no_owner, replaced] {
        attacker.store_members(left, Reason::Remove, &mut store);
        owner.sync_fully(&mut store);
        assert!(owner.took(is_bad_epoch(ErrorCode::AuthDenied)));
        assert_eq!(owner.stopped(), None);
    }
    store.objects.remove(attacker.next_key().as_str());
    let new = owner.bookmark(&mut random);
    owner.sync_fully(&mut store);
    second.sync_fully(&mut store);
    assert!(second.has(&new));
}

/// Some ciphers open the same bytes under two keys. Then two members could read
/// different epochs in one, if it didn't say which key it has.
#[test]
fn an_epoch_opens_only_with_the_key_it_names() {
    let (mut store, mut random) = (Store::default(), Random::new(62));
    let mut owner = Device::create(&mut random);
    owner.sync_fully(&mut store);
    let admin = owner.let_in(Role::Admin, &mut store, &mut random);
    let mut attacker = Attacker::of(&admin, &store);
    let real_key = attacker.claimed_key.clone();
    let mut members = attacker.latest.members.clone();
    let keys = Keys::generate(&mut random).identity().1;
    let new = Member {
        principal: USER,
        role: Role::Reader,
        signing_public_key: Fips1.signing_public_key(&keys.signing),
        kem_public_key: Fips1.kem_public_key(&keys.kem),
        added_by: Some(admin.id()),
        unlock: None,
    };
    members.insert(keys.device, new);

    attacker.claimed_key = Secret::from_bytes(random.bytes());
    attacker.store_members(members.clone(), Reason::Add, &mut store);
    owner.sync_fully(&mut store);
    assert!(owner.took(is_bad_epoch(ErrorCode::ProtoAuthentication)));
    assert_eq!(owner.stopped(), None);

    // Nothing else is wrong with it.
    attacker.claimed_key = real_key;
    attacker.store_members(members, Reason::Add, &mut store);
    owner.sync_fully(&mut store);
    let latest = owner.client.members().unwrap();
    assert_eq!(latest.epoch, attacker.next());
    assert!(latest.members.contains_key(&keys.device));
}

/// A snapshot says how far it goes in every log. A device that believed a wrong
/// end would write on from there, and nobody could follow.
#[test]
fn snapshots_that_end_where_no_log_does_are_not_used() {
    let (mut store, mut random) = (Store::default(), Random::new(63));
    let mut devices = vault(2, &mut store, &mut random);
    let editor = devices[0].let_in(Role::Editor, &mut store, &mut random);
    let mut important = Vec::new();
    for _ in 0..70 {
        important.push(devices[0].bookmark(&mut random));
        devices[0].publish();
        devices[0].settle(&mut store);
    }
    settle(&mut devices, &mut store);
    let attacker = Attacker::of(&editor, &store);
    let owner = devices[0].id();
    let newest = store.keys_with("/s/").len() as u64;
    let point = |sequence, lamport| LogPoint {
        sequence: number(sequence),
        digest: [0x99; 32],
        lamport: number(lamport),
    };
    let ends = [
        // Further than the log goes.
        (owner, point(newest + 100, 100_000)),
        (owner, point(u64::MAX, u64::MAX)),
        // Somewhere in it, and so far back that a new device reads the rest.
        (owner, point(70, 1000)),
        (owner, point(3, 3)),
        // Somebody who never wrote, and never could.
        (attacker.identity.device, point(500, 500)),
        ([5; 32], point(500, 500)),
    ];
    let usual = reads_at_rest(&mut devices[0], &mut store);
    for end in ends {
        let frontier = Frontier::from_points([end]).unwrap();
        attacker.store_snapshots(&frontier, &mut store, &mut random);
        let restarts: Vec<_> = devices.iter().map(|device| device.restarts).collect();
        settle(&mut devices, &mut store);
        for (device, before) in devices.iter().zip(restarts) {
            assert_eq!((device.stopped(), device.restarts), (None, before));
        }
        // It isn't looked at again.
        assert_eq!(reads_at_rest(&mut devices[0], &mut store), usual);
        // One that joins has nothing of its own to compare them with.
        let mut new = devices[1].let_in(Role::Owner, &mut store, &mut random);
        assert!(important.iter().all(|id| new.has(id)));
        // What the owner writes next still fits for everybody.
        let next = devices[0].bookmark(&mut random);
        settle(&mut devices, &mut store);
        new.sync_fully(&mut store);
        assert!(new.has(&next) && new.client.is_current());
        devices[1].change(Change::Remove(new.id()), &mut store);
        settle(&mut devices, &mut store);
    }
}

/// It may still be on its way, so it is looked for again. That is all.
#[test]
fn a_snapshot_that_does_not_exist_costs_little() {
    let (mut store, mut random) = (Store::default(), Random::new(64));
    let mut devices = vault(2, &mut store, &mut random);
    let mut editor = devices[0].let_in(Role::Editor, &mut store, &mut random);
    devices[0].change(Change::Rotate, &mut store);
    settle(&mut devices, &mut store);
    editor.sync_fully(&mut store);
    let attacker = Attacker::of(&editor, &store);
    let before = devices[0].restarts;
    let usual = reads_at_rest(&mut devices[0], &mut store);
    let made_up = policies().into_keys().map(|collection| {
        let reference = SnapshotRef {
            id: [0xaa; 32],
            digest: [0xbb; 32],
            segments: number(u64::MAX),
        };
        (collection, reference)
    });
    attacker.announce(made_up.collect(), &mut store);
    for _ in 0..4 {
        let reads = reads_at_rest(&mut devices[0], &mut store);
        assert!(reads <= usual + 2 * policies().len());
    }
    assert_eq!((devices[0].stopped(), devices[0].restarts), (None, before));
    settle(&mut devices, &mut store);
}

/// The snapshots that a device wrote itself can hold what a device wrote after
/// its removal. Then they are of no use any more, to itself either.
#[test]
fn own_snapshots_that_no_longer_count_are_dropped() {
    let (mut store, mut random) = (Store::default(), Random::new(65));
    let mut devices = vault(2, &mut store, &mut random);
    let mut removed = devices[0].let_in(Role::Owner, &mut store, &mut random);
    settle(&mut devices, &mut store);
    let before = store.objects.clone();
    let mut write = |device: &mut Device, count, store: &mut Store| {
        for _ in 0..count {
            device.bookmark(&mut random);
            device.publish();
            device.settle(store);
        }
    };
    write(&mut removed, 200, &mut store);
    devices[1].sync_fully(&mut store);
    write(&mut devices[1], 125, &mut store);
    devices[1].sync_fully(&mut store);
    let stale = Attacker::of(&devices[1], &store).announced_by(&devices[1], &store);
    assert_eq!(stale.len(), policies().len());

    // The first device removes it before any of that arrives.
    let late = store.delay(before);
    devices[0].change(Change::Remove(removed.id()), &mut store);
    store.objects.extend(late);
    let before = devices[1].restarts;
    devices[1].sync_fully(&mut store);
    assert_eq!(devices[1].restarts, before + 1);
    for _ in 0..4 {
        devices[1].sync_fully(&mut store);
    }
    assert_eq!(devices[1].restarts, before + 1);
    let now = Attacker::of(&devices[1], &store).announced_by(&devices[1], &store);
    assert!(!now.iter().any(|digest| stale.contains(digest)));
    settle(&mut devices, &mut store);
}

/// Two devices can have read different logs of one that was removed since. Only
/// the one that leads to its cutoff counts.
#[test]
fn a_removed_device_that_wrote_two_logs_leaves_only_one() {
    let (mut store, mut random) = (Store::default(), Random::new(66));
    let mut devices = vault(2, &mut store, &mut random);
    let mut first = devices[0].let_in(Role::Owner, &mut store, &mut random);
    settle(&mut devices, &mut store);
    let mut second = first.twin(&mut random);
    let mut other_store = Store {
        objects: store.objects.clone(),
        ..Store::default()
    };

    let dropped = first.bookmark(&mut random);
    first.sync_fully(&mut store);
    devices[0].sync_fully(&mut store);
    assert!(devices[0].has(&dropped));
    let mut kept = Vec::new();
    for _ in 0..2 {
        kept.push(second.bookmark(&mut random));
        second.sync_fully(&mut other_store);
    }
    devices[1].sync_fully(&mut other_store);
    devices[1].change(Change::Remove(second.id()), &mut other_store);

    let mine = devices[0].bookmark(&mut random);
    devices[0].sync_fully(&mut other_store);
    assert!(!devices[0].has(&dropped) && devices[0].client.is_current());
    settle(&mut devices, &mut other_store);
    for device in &devices {
        assert!(!device.has(&dropped) && device.has(&mine));
        assert!(kept.iter().all(|id| device.has(id)));
    }
}

/// The vault may have a new key by then. Nothing goes out under the old one.
#[test]
fn nothing_is_sent_past_an_epoch_of_a_newer_version() {
    let (mut store, mut random) = (Store::default(), Random::new(67));
    let mut devices = vault(2, &mut store, &mut random);
    let attacker = Attacker::of(&devices[0], &store);
    let key = attacker.next_key().as_str().to_owned();
    let latest = attacker.locator.keys().membership(attacker.latest.epoch);
    let mut envelope = store.objects[latest.as_str()].clone();
    // The version, and the epoch.
    envelope[4] += 1;
    envelope[16..24].copy_from_slice(&attacker.next().get().to_be_bytes());
    store.objects.insert(key.clone(), envelope);

    let before = store.keys_with("/s/").len();
    let new = devices[0].bookmark(&mut random);
    for _ in 0..3 {
        devices[0].sync_fully(&mut store);
        assert!(devices[0].took(is_bad_epoch(ErrorCode::ProtoUnsupported)));
    }
    assert_eq!(store.keys_with("/s/").len(), before);
    assert_eq!(devices[0].stopped(), None);
    store.objects.remove(&key);
    settle(&mut devices, &mut store);
    assert!(devices[1].has(&new));
}

/// Whoever is already a member doesn't need the next epoch to join.
#[test]
fn garbage_in_place_of_the_next_epoch_keeps_no_invited_device_out() {
    let (mut store, mut random) = (Store::default(), Random::new(68));
    let mut devices = vault(2, &mut store, &mut random);
    let keys = Keys::generate(&mut random);
    let candidate = Candidate::of(&Fips1, &keys.identity().1, USER);
    devices[0].change(Change::AddDevice(candidate, Role::Owner), &mut store);
    let (locator, anchor) = devices[0].client.invitation().unwrap();
    let next = locator
        .keys()
        .membership(anchor.epoch.checked_add(1).unwrap());
    store
        .objects
        .insert(next.as_str().to_owned(), b"garbage".to_vec());
    let entropy = Box::new(random.clone());
    let entry = Entry::invited(keys.identity(), (locator, anchor), entropy, context());
    let mut new = Device::enter(entry, keys, &mut store, &mut random).unwrap();
    new.sync_fully(&mut store);
    devices.push(new);
    settle(&mut devices, &mut store);
}

/// The store took the epoch, but the browser died before it heard so.
#[test]
fn a_removed_way_to_unlock_leaves_nothing_behind_after_a_crash() {
    let (mut store, mut random) = (Store::default(), Random::new(69));
    let mut owner = vault(1, &mut store, &mut random).remove(0);
    let secret = Secret::from_bytes(random.bytes());
    owner.add_unlock(&secret, &mut store);
    assert_eq!(store.keys_with("/u/").len(), 1);
    let mut members = owner.client.members().unwrap().members.iter();
    let way = *members.find(|(_, it)| it.unlock.is_some()).unwrap().0;

    owner.client.change(Change::Remove(way)).unwrap();
    owner.poll();
    let is_epoch = |request: &Request| matches!(request, Request::Put { key, .. } if key.as_str().contains("/m/"));
    owner.settle_except(&mut store, is_epoch);
    let index = owner.waiting.iter().position(is_epoch).unwrap();
    store.serve(owner.waiting.swap_remove(index), true);
    owner.reopen();
    owner.sync_fully(&mut store);
    assert!(!owner.client.members().unwrap().members.contains_key(&way));
    assert!(store.keys_with("/u/").is_empty());
}

#[test]
fn every_device_that_got_in_with_the_secret_is_named() {
    let (mut store, mut random) = (Store::default(), Random::new(70));
    let mut owner = vault(1, &mut store, &mut random).remove(0);
    let secret = Secret::from_bytes(random.bytes());
    owner.add_unlock(&secret, &mut store);
    for _ in 0..5 {
        let new = Device::unlock(&secret, &mut store, &mut random).unwrap();
        owner.sync_fully(&mut store);
        assert!(owner.took(|it| matches!(it, Notice::Recovered(id) if *id == new.id())));
        assert!(!owner.took(|it| matches!(it, Notice::Recovered(_))));
    }
}

/// It can have been removed meanwhile, and the key may be a new one.
#[test]
fn edits_wait_until_the_latest_epoch_is_known() {
    let (mut store, mut random) = (Store::default(), Random::new(71));
    let mut devices = vault(2, &mut store, &mut random);
    devices[0].bookmark(&mut random);
    devices[0].publish();
    while !devices[0].waiting.is_empty() {
        devices[0].answer(0, &mut store, false);
    }
    devices[0].reopen();
    let removed = devices[0].id();
    devices[1].change(Change::Remove(removed), &mut store);
    let before = store.keys_with("/s/").len();
    devices[0].sync();
    let is_put = |request: &Request| matches!(request, Request::Put { .. });
    assert!(!devices[0].waiting.iter().any(is_put));
    devices[0].settle_except(&mut store, |_| false);
    assert_eq!(devices[0].stopped(), Some(ErrorCode::AuthRevoked));
    assert_eq!(store.keys_with("/s/").len(), before);
}
