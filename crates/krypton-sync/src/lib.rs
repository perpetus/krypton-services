//! The sync module as the browser loads it. `include/krypton_sync.h` describes
//! the interface.

#![expect(
    unsafe_code,
    reason = "the browser hands over plain pointers and functions"
)]

mod abi;
mod api;
mod host;
mod read;

use std::panic;
use std::ptr;
use std::sync::Once;

use abi::{KsApi, VERSION};
use api::{API, KsSession};
use kr_browser::{Apply, Batch, Host, Report, Session};

/// The only function that the module exports.
#[unsafe(no_mangle)]
pub extern "C" fn krypton_sync_get_api(version: u32) -> *const KsApi<KsSession> {
    static QUIET: Once = Once::new();
    // A panic's message goes nowhere. The hook is this module's own.
    QUIET.call_once(|| panic::set_hook(Box::new(|_| ())));
    if version == VERSION {
        &raw const API
    } else {
        ptr::null()
    }
}

/// The browser may use a session on one thread after another.
const _: () = {
    struct NoHost;
    impl Host for NoHost {
        fn save(&mut self, _: &Batch) -> bool {
            false
        }
        fn apply(&mut self, _: Apply) {}
        fn report(&mut self, _: &Report<'_>) {}
        fn should_stop(&self) -> bool {
            true
        }
    }
    const fn can_move<T: Send>() {}
    can_move::<Session<NoHost>>();
};
