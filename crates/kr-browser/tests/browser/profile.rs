//! A browser profile: its preferences, its journal and its session.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use kr_browser::{
    Apply, Batch, Browser, Host, Item, Journal, Kind, List, Me, Phase, Problem, Report, Session,
    Setup, Trouble,
};

pub const NAME: u32 = 2;
/// The picture of a Space, or the title of an Essential.
pub const LOOK: u32 = 3;

/// A folder that goes away with the test.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("browser-{}-{number}", std::process::id());
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Where the folder is while it is unplugged.
    fn away(&self) -> PathBuf {
        self.0.with_extension("away")
    }

    pub fn unplug(&self) {
        std::fs::rename(&self.0, self.away()).unwrap();
    }

    pub fn plug_in(&self) {
        std::fs::rename(self.away(), &self.0).unwrap();
    }

    pub fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut open = vec![self.0.clone()];
        while let Some(path) = open.pop() {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else {
                    let name = path.strip_prefix(&self.0).unwrap().to_owned();
                    files.insert(name, std::fs::read(path).unwrap());
                }
            }
        }
        files
    }

    pub fn write(&self, files: impl IntoIterator<Item = (PathBuf, Vec<u8>)>) {
        for (name, bytes) in files {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        _ = std::fs::remove_dir_all(&self.0);
        _ = std::fs::remove_dir_all(self.away());
    }
}

/// What a report said.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub phase: Option<Phase>,
    pub problem: Problem,
    pub is_current: bool,
    pub key: Option<String>,
    pub needs_key: bool,
    /// The names, and whether it is this device.
    pub devices: Vec<(String, String, bool)>,
}

#[derive(Default)]
pub struct State {
    pub browser: Browser,
    pub journal: Journal,
    pub offers: Vec<Apply>,
    pub seen: Seen,
    /// Spaces that this browser can't do without, by their id.
    pub keeps: Vec<u64>,
    /// How many saves still work.
    pub saves_left: Option<usize>,
}

pub struct Shared(Rc<RefCell<State>>);

impl Host for Shared {
    fn save(&mut self, batch: &Batch) -> bool {
        let mut state = self.0.borrow_mut();
        match &mut state.saves_left {
            None => (),
            Some(0) => return false,
            Some(left) => *left -= 1,
        }
        for key in &batch.deletes {
            state.journal.remove(key);
        }
        state.journal.extend(batch.puts.clone());
        true
    }

    fn apply(&mut self, apply: Apply) {
        self.0.borrow_mut().offers.push(apply);
    }

    fn report(&mut self, report: &Report<'_>) {
        let devices = report.devices.iter();
        self.0.borrow_mut().seen = Seen {
            phase: Some(report.phase),
            problem: report.problem,
            is_current: report.is_current,
            key: report.recovery_key.map(|key| key.as_str().to_owned()),
            needs_key: report.needs_key,
            devices: devices
                .map(|device| (device.id.clone(), device.name.clone(), device.is_me))
                .collect(),
        };
    }

    fn should_stop(&self) -> bool {
        false
    }
}

pub struct Profile {
    pub state: Rc<RefCell<State>>,
    pub session: Option<Session<Shared>>,
    pub folder: PathBuf,
    name: String,
    /// The preferences as they are on the disk.
    flushed: Browser,
}

/// A browser as it is after its first start: one group of settings, the first
/// Space and nothing else.
pub fn fresh() -> Browser {
    let list = |items: Vec<Item>| {
        let next_id = items.iter().map(|item| item.id).max().unwrap_or(0) + 1;
        List { items, next_id }
    };
    Browser {
        revision: 1,
        applied: 0,
        lists: BTreeMap::from([
            (Kind::Settings, list(vec![item(1, &[(10, "a"), (11, "b")])])),
            (Kind::Spaces, list(vec![item(1, &[(NAME, "Home")])])),
            (Kind::Essentials, list(Vec::new())),
        ]),
    }
}

pub fn item(id: u64, fields: &[(u32, &str)]) -> Item {
    let fields = fields.iter();
    Item {
        id,
        fields: fields
            .map(|(field, value)| (*field, value.as_bytes().to_vec()))
            .collect(),
    }
}

impl Profile {
    fn new(folder: &Folder, name: &str, browser: Browser) -> Self {
        let state = State {
            browser: browser.clone(),
            ..State::default()
        };
        Self {
            state: Rc::new(RefCell::new(state)),
            session: None,
            folder: folder.path().to_owned(),
            name: name.to_owned(),
            flushed: browser,
        }
    }

    fn setup(&self) -> (Shared, Setup) {
        let setup = Setup {
            folder: self.folder.clone(),
            me: Me {
                name: self.name.clone(),
                system: "windows".to_owned(),
            },
            browser: self.state.borrow().browser.clone(),
        };
        (Shared(Rc::clone(&self.state)), setup)
    }

    /// Turns sync on. Returns the recovery key too.
    pub fn create(folder: &Folder, name: &str, browser: Browser) -> (Self, String) {
        let mut profile = Self::new(folder, name, browser);
        let (host, setup) = profile.setup();
        profile.session = Session::create(host, setup).ok();
        profile.settle();
        let key = profile.seen().key.unwrap();
        profile.session().key_is_saved();
        profile.settle();
        assert!(profile.seen().is_current);
        (profile, key)
    }

    pub fn try_join(
        folder: &Folder,
        name: &str,
        browser: Browser,
        key: &str,
    ) -> Result<Self, Trouble> {
        let mut profile = Self::new(folder, name, browser);
        let (host, setup) = profile.setup();
        profile.session = Some(Session::join(host, setup, key)?);
        Ok(profile)
    }

    pub fn join(folder: &Folder, name: &str, browser: Browser, key: &str) -> Self {
        let mut profile = Self::try_join(folder, name, browser, key).unwrap();
        profile.settle();
        assert_eq!(profile.seen().phase, Some(Phase::On));
        assert!(profile.seen().is_current);
        profile
    }

    pub fn session(&mut self) -> &mut Session<Shared> {
        self.session.as_mut().unwrap()
    }

    pub fn seen(&self) -> Seen {
        self.state.borrow().seen.clone()
    }

    /// The user changes something. The browser doesn't tell the session yet.
    pub fn edit(&mut self, kind: Kind, edit: impl FnOnce(&mut List)) {
        let mut state = self.state.borrow_mut();
        edit(state.browser.lists.get_mut(&kind).unwrap());
        state.browser.revision += 1;
    }

    pub fn add(&mut self, kind: Kind, name: &str) {
        self.edit(kind, |list| {
            list.items.push(item(list.next_id, &[(NAME, name)]));
            list.next_id += 1;
        });
    }

    pub fn remove(&mut self, kind: Kind, name: &str) {
        self.edit(kind, |list| {
            list.items
                .retain(|item| item.fields[&NAME] != name.as_bytes());
        });
    }

    pub fn push(&mut self) {
        let browser = self.state.borrow().browser.clone();
        self.session().update(browser);
    }

    /// Takes over what the session offers, unless the user was faster.
    pub fn answer(&mut self) -> bool {
        let mut state = self.state.borrow_mut();
        if state.offers.is_empty() {
            return false;
        }
        let apply = state.offers.remove(0);
        let keeps = state.keeps.clone();
        let browser = &mut state.browser;
        let answer = (browser.revision == apply.expects).then(|| {
            for (kind, items) in apply.lists {
                let highest = items.iter().map(|item| item.id).max().unwrap_or(0);
                let list = browser.lists.get_mut(&kind).unwrap();
                list.next_id = list.next_id.max(highest + 1);
                let mut kept = std::mem::replace(&mut list.items, items);
                kept.retain(|item| {
                    let is_new = !list.items.iter().any(|other| other.id == item.id);
                    kind == Kind::Spaces && is_new && keeps.contains(&item.id)
                });
                list.items.extend(kept);
            }
            browser.revision = apply.revision;
            browser.applied = apply.number;
            browser.clone()
        });
        drop(state);
        self.session().applied(apply.number, answer);
        true
    }

    /// Tells the session everything and lets it do all that it can.
    pub fn settle(&mut self) {
        self.push();
        self.session().run();
        for _ in 0..100 {
            if !self.answer() {
                self.assert_quiet();
                return;
            }
        }
        panic!("the session never comes to rest");
    }

    /// Nothing more happens if nobody changes anything.
    fn assert_quiet(&mut self) {
        let before = self.state.borrow().journal.clone();
        self.push();
        assert!(self.state.borrow().offers.is_empty());
        assert_eq!(self.state.borrow().journal, before);
    }

    /// The browser writes its preferences to the disk.
    pub fn flush(&mut self) {
        self.flushed = self.state.borrow().browser.clone();
    }

    /// The browser dies, and starts again from what it had written.
    pub fn crash(&mut self) {
        self.session = None;
        let mut state = self.state.borrow_mut();
        state.offers.clear();
        state.browser = self.flushed.clone();
        drop(state);
        self.open();
    }

    pub fn restart(&mut self) {
        self.flush();
        self.crash();
    }

    pub fn open(&mut self) {
        let (host, setup) = self.setup();
        let journal = self.state.borrow().journal.clone();
        self.session = Some(Session::open(host, setup, journal).unwrap());
    }

    pub fn names(&self, kind: Kind) -> Vec<String> {
        let state = self.state.borrow();
        let items = state.browser.lists[&kind].items.iter();
        items
            .map(|item| String::from_utf8(item.fields[&NAME].clone()).unwrap())
            .collect()
    }

    pub fn value(&self, kind: Kind, index: usize, field: u32) -> Option<String> {
        let state = self.state.borrow();
        let value = state.browser.lists[&kind].items[index].fields.get(&field)?;
        Some(String::from_utf8(value.clone()).unwrap())
    }

    /// Everything but the numbers that only this browser uses.
    pub fn view(&self) -> Vec<Vec<BTreeMap<u32, Vec<u8>>>> {
        let state = self.state.borrow();
        let lists = state.browser.lists.values();
        lists
            .map(|list| list.items.iter().map(|item| item.fields.clone()).collect())
            .collect()
    }
}

/// Lets everyone sync until nobody has anything new.
pub fn settle(profiles: &mut [Profile]) {
    for _ in 0..3 {
        for profile in &mut *profiles {
            profile.settle();
        }
    }
    for profile in &*profiles {
        assert!(profile.seen().is_current);
        assert_eq!(profile.view(), profiles[0].view());
    }
}
