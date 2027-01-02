//! One browser profile's sync, for as long as it is on. The browser calls it on
//! a background thread and answers on that thread too.

use std::fs;
use std::io;
use std::path::PathBuf;

use kr_client::{Batch, Client, Entry, Identity, Journal, Notice, Plan, Request};
use kr_crypto::fips1::{Fips1, SystemEntropy};
use kr_crypto::secret::Secret;
use kr_engine::DeviceId;
use kr_engine::audit::{PrincipalId, TenantId};
use kr_engine::log::Op;
use kr_engine::membership::Vault;
use kr_proto::diagnostics::{Component, ComponentId, Context, Error, ErrorCode, TraceContext};
use kr_proto::envelope::{ProfileId, VaultFlags};
use zeroize::{Zeroize, Zeroizing};

use crate::access::Access;
use crate::catalog::{DEVICES, policies};
use crate::devices::{self, Device, Me};
use crate::folder::{Answer, Folder};
use crate::problem::{Problem, Trouble};
use crate::records::{self, PRIVATE_KEYS, SET_UP};
use crate::recovery_key::RecoveryKey;
use crate::shown::{Apply, Browser, Shown, as_map};

/// What a session needs from the browser.
pub trait Host {
    /// Makes a batch durable in one transaction. The record `PRIVATE_KEYS` has
    /// to be encrypted first. After `false` the session does nothing more and
    /// has to be opened again.
    fn save(&mut self, batch: &Batch) -> bool;
    /// Hands over what the browser should show. It answers later, with
    /// `Session::applied`.
    fn apply(&mut self, apply: Apply);
    fn report(&mut self, report: &Report<'_>);
    /// Whether the browser is closing. Asked between two requests.
    fn should_stop(&self) -> bool;
}

/// Where a session starts from.
pub struct Setup {
    /// The folder with the data itself, see `look`.
    pub folder: PathBuf,
    pub me: Me,
    pub browser: Browser,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// The vault has no recovery key yet, or the browser isn't in line with it.
    SettingUp,
    On,
    /// This device can't go on. The user has to turn sync off and on again.
    Stopped,
}

pub struct Report<'a> {
    pub phase: Phase,
    pub problem: Problem,
    /// For the browser's log. It says nothing about the user's data.
    pub code: Option<&'static str>,
    /// Everything that the folder holds and all that the user changed is synced.
    pub is_current: bool,
    /// Until `key_is_saved`.
    pub recovery_key: Option<&'a RecoveryKey>,
    /// Nobody can have saved the vault's only recovery key.
    pub needs_key: bool,
    pub devices: Vec<Device>,
}

pub struct Session<H> {
    host: H,
    path: PathBuf,
    /// Open only while there is something to do. Nobody could move or eject a
    /// folder that is open.
    folder: Option<Folder>,
    context: Context,
    client: Client<Fips1>,
    device: DeviceId,
    me: Me,
    is_introduced: bool,
    shown: Shown,
    access: Access,
    is_set_up: bool,

    /// The browser may lack something that the vault has.
    is_behind: bool,
    /// The client waits to hear that the browser has everything.
    is_awaited: bool,
    /// The last offer covers what the client waits for.
    is_offered: bool,

    /// Our own records changed.
    is_changed: bool,
    trouble: Trouble,
    /// It can't go on until it is opened again.
    is_over: bool,
}

impl<H: Host> Session<H> {
    /// Starts a new vault in the folder.
    pub fn create(host: H, setup: Setup) -> Result<Self, Trouble> {
        let context = context();
        match fs::create_dir(&setup.folder) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Problem::FolderMissing.into());
            }
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(Problem::FolderDenied.into());
            }
            _ => (),
        }
        // Better to fail now than with a vault that is only half there.
        Folder::open(&setup.folder, context)?;
        let identity = Identity::generate(&Fips1, &mut SystemEntropy, context)?;
        let keys = records::encode_keys(&identity, context)?;
        let device = identity.device;
        let vault = Vault {
            tenant_id: TenantId([0; 32]),
            vault_id: *Secret::random(&mut SystemEntropy, context)?.expose(),
            flags: VaultFlags::PersonalNoEscrow,
            profile: ProfileId::Fips1,
        };
        let user = PrincipalId(*Secret::random(&mut SystemEntropy, context)?.expose());
        let client = Client::create(
            (Fips1, identity),
            (vault, user),
            &policies(),
            Box::new(SystemEntropy),
            context,
        )?;
        let access = Access::new_vault();
        Ok(Self::begin(host, setup, (client, device), keys, access))
    }

    /// Joins the vault in the folder with the user's recovery key.
    pub fn join(host: H, setup: Setup, key: &str) -> Result<Self, Trouble> {
        let context = context();
        let secret = RecoveryKey::read(key).map_err(|_| Problem::KeyMistyped)?;
        let mut folder = Folder::open(&setup.folder, context)?;
        let identity = Identity::generate(&Fips1, &mut SystemEntropy, context)?;
        let keys = records::encode_keys(&identity, context)?;
        let device = identity.device;
        let entropy = Box::new(SystemEntropy);
        let mut entry = Entry::unlock((Fips1, identity), secret, entropy, context);
        while !host.should_stop()
            && let Some(request) = entry.poll()
        {
            let outcome = match folder.serve(request) {
                Some(Answer::Received(id, answer)) => entry.received(id, answer),
                Some(Answer::Stored(id, answer)) => entry.stored(id, answer),
                None => Ok(()),
            };
            outcome.map_err(|error| Trouble::entry(&error))?;
        }
        if !entry.is_done() {
            let trouble = folder.trouble.as_ref().map(Trouble::store);
            return Err(trouble.unwrap_or(Problem::Failed.into()));
        }
        drop(folder);
        let client = entry.finish(&policies())?;
        let access = Access::default();
        Ok(Self::begin(host, setup, (client, device), keys, access))
    }

    /// Goes on from the journal.
    pub fn open(host: H, setup: Setup, mut journal: Journal) -> Result<Self, Trouble> {
        let context = context();
        let damaged = |code| Trouble::from(context.error(code));
        let keys = journal
            .remove(PRIVATE_KEYS)
            .map(Zeroizing::new)
            .ok_or_else(|| damaged(ErrorCode::CryptoKey))?;
        let identity = records::decode_keys(&keys, context)?;
        let device = identity.device;
        let client = Client::open(
            (Fips1, identity),
            &journal,
            &policies(),
            Box::new(SystemEntropy),
            context,
        )?;
        let shown = Shown::restore(&journal, setup.browser.clone()).map_err(damaged)?;
        let access = Access::restore(&journal).map_err(damaged)?;
        let mut session = Self::new(host, setup, (client, device), shown, access);
        session.is_set_up = journal.contains_key(SET_UP);
        session.is_behind = true;
        session.pump();
        let browser = session.shown.browser().clone();
        session.take_changes(browser);
        session.work();
        Ok(session)
    }

    fn begin(
        host: H,
        setup: Setup,
        client: (Client<Fips1>, DeviceId),
        mut keys: Zeroizing<Vec<u8>>,
        access: Access,
    ) -> Self {
        let shown = Shown::new(setup.browser.clone());
        let mut session = Self::new(host, setup, client, shown, access);
        let mut batch = Batch::default();
        batch.put(PRIVATE_KEYS, std::mem::take(&mut *keys));
        session.is_changed = true;
        session.save(batch);
        session.run();
        session
    }

    fn new(
        host: H,
        setup: Setup,
        (client, device): (Client<Fips1>, DeviceId),
        shown: Shown,
        access: Access,
    ) -> Self {
        Self {
            host,
            path: setup.folder,
            folder: None,
            context: context(),
            client,
            device,
            me: setup.me,
            is_introduced: false,
            shown,
            access,
            is_set_up: false,
            is_behind: false,
            is_awaited: false,
            is_offered: false,
            is_changed: false,
            trouble: Trouble::default(),
            is_over: false,
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Reads what the others wrote and sends what is waiting.
    pub fn run(&mut self) {
        self.start(true);
    }

    /// The user has changed something, or wants to sync other kinds.
    pub fn update(&mut self, browser: Browser) {
        if self.is_over {
            return;
        }
        self.take_changes(browser);
        // A kind that is new here has to meet the vault as it is now.
        let is_joined = self.shown.is_joined();
        self.start(!is_joined);
    }

    /// The browser's answer to an `Apply`: what it has now, or `None` if it had
    /// another revision than expected.
    pub fn applied(&mut self, number: u64, browser: Option<Browser>) {
        if self.is_over {
            return;
        }
        match self.shown.answered(number, browser) {
            Some(true) => self.finish_plan(),
            Some(false) => {
                self.is_awaited |= std::mem::take(&mut self.is_offered);
                self.is_behind = true;
            }
            None => return,
        }
        self.is_changed = true;
        self.work();
    }

    /// Replaces the recovery key. The old one works until the user has saved the
    /// new one.
    pub fn new_recovery_key(&mut self) {
        self.access.want_key(&self.client);
        self.is_changed = true;
        self.start(true);
    }

    pub fn key_is_saved(&mut self) {
        self.access.key_is_saved();
        self.is_changed = true;
        self.start(true);
    }

    /// Locks another device out of everything written from now on.
    pub fn remove_device(&mut self, id: &str) {
        let members = self.client.members();
        let device = members.and_then(|record| devices::find(record, id));
        if let Some(device) = device.filter(|device| *device != self.device) {
            self.access.retire(device);
            self.is_changed = true;
            self.start(true);
        }
    }

    fn start(&mut self, reads: bool) {
        if self.is_over {
            return self.report();
        }
        self.trouble = Trouble::default();
        self.access.try_again();
        if reads {
            self.client.sync();
        } else {
            self.client.publish();
        }
        self.work();
    }

    /// Does everything that is possible now.
    fn work(&mut self) {
        while !self.is_over && !self.host.should_stop() {
            self.pump();
            self.heed_notices();
            match self.advance() {
                Ok(true) => (),
                Ok(false) => break,
                Err(error) => {
                    self.trouble.add(error.into());
                    break;
                }
            }
        }
        if let Some(error) = self.folder.take().and_then(|folder| folder.trouble) {
            self.trouble.add(Trouble::store(&error));
        }
        self.report();
    }

    /// Answers what the client asks for, until it has nothing left.
    fn pump(&mut self) {
        // With an edit under way, our records go along with it.
        if self.is_changed && self.client.is_idle() {
            self.save(Batch::default());
        }
        while !self.is_over && !self.host.should_stop() {
            match self.client.poll() {
                None => return,
                Some(Request::Save(batch)) => {
                    self.save(batch);
                    self.client.saved();
                }
                // An offer always covers everything, so what exactly has changed
                // doesn't matter.
                Some(Request::Apply(_)) => {
                    self.is_awaited = true;
                    self.is_behind = true;
                }
                Some(request) => self.serve(request),
            }
        }
    }

    fn save(&mut self, mut batch: Batch) {
        if std::mem::take(&mut self.is_changed) {
            self.shown.save(&mut batch);
            self.access.save(&mut batch);
            if self.is_set_up {
                batch.put(SET_UP, vec![1]);
            }
        }
        let is_saved = self.host.save(&batch);
        if let Some(keys) = batch.puts.get_mut(PRIVATE_KEYS) {
            keys.zeroize();
        }
        if !is_saved {
            self.is_over = true;
            self.trouble.add(Problem::Failed.into());
        }
    }

    fn serve(&mut self, request: Request) {
        if self.folder.is_none() {
            match Folder::open(&self.path, self.context) {
                Ok(folder) => self.folder = Some(folder),
                Err(trouble) => self.trouble.add(trouble),
            }
        }
        let answer = match &mut self.folder {
            Some(folder) => folder.serve(request),
            None => Answer::failed(&request),
        };
        match answer {
            Some(Answer::Received(id, answer)) => self.client.received(id, answer),
            Some(Answer::Stored(id, answer)) => self.client.stored(id, answer),
            None => (),
        }
    }

    fn heed_notices(&mut self) {
        for notice in self.client.take_notices() {
            match notice {
                Notice::Changed => {
                    let removed = self.access.changed();
                    self.is_changed = true;
                    if let Some(device) = removed {
                        let known = self.client.collection(&DEVICES).and_then(as_map);
                        let edit = known.map(|known| devices::forget(&device, known));
                        self.edit(edit.map_or(Vec::new(), |edit| edit.ops));
                        self.client.publish();
                    }
                }
                Notice::ChangeFailed(error) => {
                    self.access.failed();
                    self.trouble.add(error.into());
                }
                Notice::Unreadable(_, error) | Notice::BadEpoch(error) => {
                    self.trouble.add(error.into());
                }
                Notice::Stopped(error) => {
                    self.is_over = true;
                    self.trouble = Trouble::stopped(error);
                }
                Notice::Members | Notice::Recovered(_) => (),
            }
        }
        // The notices say all that matters here.
        drop(self.client.take_events());
    }

    /// Does the next thing. `false` if there is none.
    fn advance(&mut self) -> Result<bool, Error> {
        if self.is_over {
            return Ok(false);
        }
        let context = self.context;
        let failed = |code| context.error(code);
        if self.client.is_current() && !self.shown.is_joined() {
            let ops = self.shown.join(&self.client).map_err(failed)?;
            self.is_behind = true;
            self.is_changed = true;
            self.edit(ops);
            self.client.publish();
            return Ok(true);
        }
        if self.client.is_ready() && !self.is_introduced {
            self.is_introduced = true;
            let known = self.client.collection(&DEVICES).and_then(as_map);
            let edit = known.map(|known| devices::introduce(&self.device, &self.me, known));
            self.edit(edit.map_or(Vec::new(), |edit| edit.ops));
            self.client.publish();
            return Ok(true);
        }
        if self.access.advance(&mut self.client, context)? {
            return Ok(true);
        }
        if self.is_behind && self.client.is_ready() && self.shown.can_offer() {
            self.offer().map_err(failed)?;
            return Ok(true);
        }
        if !self.is_set_up && self.shown.is_joined() && !self.access.is_key_wanted() {
            self.is_set_up = true;
            self.is_changed = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Hands the browser what it doesn't show yet.
    fn offer(&mut self) -> Result<(), ErrorCode> {
        self.is_behind = false;
        let (apply, ops) = self.shown.offer(&self.client)?;
        self.is_offered = std::mem::take(&mut self.is_awaited);
        self.is_changed = true;
        self.edit(ops);
        // It has to be in the journal before the browser acts on it.
        self.pump();
        match apply {
            Some(apply) if !self.is_over => self.host.apply(apply),
            Some(_) => (),
            None => self.finish_plan(),
        }
        self.client.publish();
        Ok(())
    }

    fn finish_plan(&mut self) {
        if std::mem::take(&mut self.is_offered) {
            self.client.applied(Plan::new());
        }
    }

    /// What the user changed goes into the journal together with what the
    /// browser shows. So nothing else may be waiting to be saved here.
    fn take_changes(&mut self, browser: Browser) {
        self.is_changed = true;
        match self.shown.follow(browser, &self.client) {
            Ok((ops, is_behind)) => {
                self.is_behind |= is_behind;
                self.edit(ops);
            }
            Err(code) => self.trouble.add(self.context.error(code).into()),
        }
    }

    fn edit(&mut self, ops: Vec<Op>) {
        if !ops.is_empty()
            && let Err(error) = self.client.edit(ops)
        {
            self.trouble.add(error.into());
        }
    }

    fn report(&mut self) {
        let names = self.client.collection(&DEVICES).and_then(as_map);
        let members = self.client.members();
        let devices = members.map(|record| devices::list(record, &self.device, names));
        let is_fine = !self.is_over && self.trouble.problem == Problem::None;
        let report = Report {
            phase: match (self.trouble.is_final, self.is_set_up) {
                (true, _) => Phase::Stopped,
                (false, true) => Phase::On,
                (false, false) => Phase::SettingUp,
            },
            problem: self.trouble.problem,
            code: self.trouble.code.map(ErrorCode::as_str),
            is_current: is_fine
                && !self.is_behind
                && self.shown.is_settled()
                && self.client.is_current(),
            recovery_key: self.access.shown(),
            needs_key: self.access.has_no_key(),
            devices: devices.unwrap_or_default(),
        };
        self.host.report(&report);
    }
}

fn context() -> Context {
    let trace = TraceContext::root(&mut SystemEntropy, false);
    let trace = trace.unwrap_or(TraceContext::UNAVAILABLE);
    Context::new(trace, Component::s1(ComponentId::Host))
}
