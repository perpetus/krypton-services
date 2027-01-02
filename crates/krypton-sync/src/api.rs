//! The functions that the browser calls. No panic gets past them.

use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;

use kr_browser::{Problem, Session, Setup, Trouble};

use crate::abi::{Found, KsApi, KsBrowser, KsBytes, KsFailure, KsHost, KsRecord, KsSetup, VERSION};
use crate::host::{self, Bridge, borrow};
use crate::read;

/// `None` after a panic. Its data may be in any state then.
pub struct KsSession(Option<Session<Bridge>>);

pub static API: KsApi<KsSession> = KsApi {
    size: size_of::<KsApi<KsSession>>(),
    version: VERSION,
    look,
    create,
    join,
    open,
    close,
    run,
    update,
    applied,
    new_recovery_key,
    key_is_saved,
    remove_device,
};

fn guard<T>(work: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(work)).ok()
}

unsafe extern "C" fn look(folder: KsBytes, context: *mut c_void, found: Found) -> bool {
    let looked = guard(|| {
        // SAFETY: The header asks for valid arguments.
        let folder = unsafe { read::text(folder) };
        let place = kr_browser::look(Path::new(&folder)).ok()?;
        let path = place.path.to_str()?.to_owned();
        // SAFETY: As above.
        unsafe { found(context, borrow(path.as_bytes()), place.has_data) };
        Some(())
    });
    looked.flatten().is_some()
}

/// # Safety
/// The pointers are valid, as the header asks, or null.
unsafe fn begin(
    host: *const KsHost,
    setup: *const KsSetup,
    failure: *mut KsFailure,
    begin: impl FnOnce(Bridge, Setup) -> Result<Session<Bridge>, Trouble>,
) -> *mut KsSession {
    // SAFETY: The caller promises it.
    let given = unsafe { host.as_ref().zip(setup.as_ref()) };
    let session = given.and_then(|(host, setup)| {
        guard(|| {
            // SAFETY: As above.
            let (bridge, setup) = unsafe { (Bridge::new(*host), read::setup(setup)) };
            begin(bridge, setup)
        })
    });
    let trouble = match session {
        Some(Ok(session)) => return Box::into_raw(Box::new(KsSession(Some(session)))),
        Some(Err(trouble)) => trouble,
        None => Problem::Failed.into(),
    };
    let code = trouble.code.map_or("", |code| code.as_str());
    let reason = KsFailure {
        problem: host::problem(trouble.problem),
        code: borrow(code.as_bytes()),
    };
    if !failure.is_null() {
        // SAFETY: The caller promises it.
        unsafe { failure.write(reason) };
    }
    ptr::null_mut()
}

unsafe extern "C" fn create(
    host: *const KsHost,
    setup: *const KsSetup,
    failure: *mut KsFailure,
) -> *mut KsSession {
    // SAFETY: The header asks for valid arguments.
    unsafe { begin(host, setup, failure, Session::create) }
}

unsafe extern "C" fn join(
    host: *const KsHost,
    setup: *const KsSetup,
    key: KsBytes,
    failure: *mut KsFailure,
) -> *mut KsSession {
    let join = |host, setup| {
        // SAFETY: The header asks for valid arguments.
        let key = str::from_utf8(unsafe { read::bytes(key) });
        Session::join(host, setup, key.map_err(|_| Problem::KeyMistyped)?)
    };
    // SAFETY: As above.
    unsafe { begin(host, setup, failure, join) }
}

unsafe extern "C" fn open(
    host: *const KsHost,
    setup: *const KsSetup,
    records: *const KsRecord,
    count: usize,
    failure: *mut KsFailure,
) -> *mut KsSession {
    let open = |host, setup| {
        // SAFETY: The header asks for valid arguments.
        let journal = unsafe { read::journal(records, count) };
        Session::open(host, setup, journal)
    };
    // SAFETY: As above.
    unsafe { begin(host, setup, failure, open) }
}

unsafe extern "C" fn close(session: *mut KsSession) {
    if !session.is_null() {
        // SAFETY: It comes from `begin`, and the browser gives it back once.
        let session = unsafe { Box::from_raw(session) };
        guard(|| drop(session));
    }
}

/// # Safety
/// The session is one that `begin` returned and that nobody else uses now.
unsafe fn with(session: *mut KsSession, work: impl FnOnce(&mut Session<Bridge>)) -> bool {
    // SAFETY: The caller promises it.
    let Some(session) = (unsafe { session.as_mut() }) else {
        return false;
    };
    let done = guard(|| session.0.as_mut().map(work));
    if done.is_none() {
        // It holds keys and an open folder. Even dropping it could fail now.
        guard(|| drop(session.0.take()));
    }
    done.flatten().is_some()
}

unsafe extern "C" fn run(session: *mut KsSession) -> bool {
    // SAFETY: The header asks for a valid session.
    unsafe { with(session, Session::run) }
}

unsafe extern "C" fn update(session: *mut KsSession, browser: *const KsBrowser) -> bool {
    // SAFETY: The header asks for valid arguments.
    let Some(browser) = (unsafe { browser.as_ref() }) else {
        return false;
    };
    // SAFETY: As above.
    unsafe { with(session, |session| session.update(read::browser(browser))) }
}

unsafe extern "C" fn applied(
    session: *mut KsSession,
    number: u64,
    browser: *const KsBrowser,
) -> bool {
    let answer = |session: &mut Session<Bridge>| {
        // SAFETY: The header asks for valid arguments.
        let browser = unsafe { browser.as_ref().map(|browser| read::browser(browser)) };
        session.applied(number, browser);
    };
    // SAFETY: As above.
    unsafe { with(session, answer) }
}

unsafe extern "C" fn new_recovery_key(session: *mut KsSession) -> bool {
    // SAFETY: The header asks for a valid session.
    unsafe { with(session, Session::new_recovery_key) }
}

unsafe extern "C" fn key_is_saved(session: *mut KsSession) -> bool {
    // SAFETY: The header asks for a valid session.
    unsafe { with(session, Session::key_is_saved) }
}

unsafe extern "C" fn remove_device(session: *mut KsSession, id: KsBytes) -> bool {
    // SAFETY: The header asks for valid arguments.
    unsafe { with(session, |session| session.remove_device(&read::text(id))) }
}
