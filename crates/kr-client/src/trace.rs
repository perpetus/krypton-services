//! What the engine reports on the way, for the host to record.

use kr_proto::diagnostics::{ComponentId, Context, Error, ErrorCode, Event, Step};

pub(crate) struct Trace {
    pub context: Context,
    events: Vec<Event>,
}

impl Trace {
    pub fn new(context: Context) -> Self {
        Self {
            context: context.in_component(ComponentId::Client),
            events: Vec::new(),
        }
    }

    pub(crate) fn take<T>(&mut self, step: Step<T>) -> T {
        self.events.push(step.event);
        step.value
    }

    pub(crate) fn error(&self, code: ErrorCode) -> Error {
        self.context.error(code)
    }

    pub(crate) fn failed(&mut self, error: &Error) {
        self.events.push(Event::from(error));
    }

    pub(crate) fn drain(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }
}
