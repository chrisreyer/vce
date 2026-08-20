//! The event bus.
//!
//! The event system is a first-class Engine primitive (spec §11): it exists to
//! serve non-OS applications too. Dispatch is synchronous: listeners observe
//! the completed state of a mutation before the mutation's API call returns
//! (spec §12).
//!
//! Reentrancy: dispatch temporarily takes the listener list out of the bus,
//! so listeners may safely re-enter the Engine, subscribe, or unsubscribe
//! during dispatch. A listener subscribed during dispatch does not receive
//! the event currently being dispatched; a listener unsubscribed during
//! dispatch still receives the event currently being dispatched.
//!
//! Listeners must not panic: a panicking listener would be dropped along with
//! every listener after it in the current dispatch round.

use crate::events::event::ObjectEvent;
use crate::events::event_type::EventType;
use crate::events::subscription::SubscriptionId;

pub(crate) struct Listener {
    id: SubscriptionId,
    filter: Option<EventType>,
    callback: Box<dyn FnMut(&ObjectEvent) + Send + Sync>,
}

impl Listener {
    fn matches(&self, event_type: EventType) -> bool {
        self.filter.is_none_or(|filter| filter == event_type)
    }

    /// Invokes the callback if the listener matches the event.
    pub(crate) fn run(&mut self, event: &ObjectEvent) {
        if self.matches(event.event_type) {
            (self.callback)(event);
        }
    }
}

/// Invokes every listener in subscription order.
pub(crate) fn run_listeners(listeners: &mut [Listener], event: &ObjectEvent) {
    for listener in listeners {
        listener.run(event);
    }
}

/// A synchronous event bus with subscriptions, filtering, and dispatch.
///
/// Subscription IDs are sequential starting at 1.
pub struct EventBus {
    next_id: usize,
    listeners: Vec<Listener>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self {
            next_id: 1,
            listeners: Vec::new(),
        }
    }
}

impl EventBus {
    /// Creates an empty event bus.
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribes a listener.
    ///
    /// `filter` restricts the listener to a single [`EventType`]; `None`
    /// subscribes to all events. The returned [`SubscriptionId`] unsubscribes
    /// the listener.
    pub fn subscribe(
        &mut self,
        filter: impl Into<Option<EventType>>,
        callback: impl FnMut(&ObjectEvent) + Send + Sync + 'static,
    ) -> SubscriptionId {
        let id = SubscriptionId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.listeners.push(Listener {
            id,
            filter: filter.into(),
            callback: Box::new(callback),
        });
        id
    }

    /// Removes a subscription. Idempotent: unknown IDs are ignored.
    pub fn unsubscribe(&mut self, id: SubscriptionId) {
        self.listeners.retain(|listener| listener.id != id);
    }

    /// Dispatches an event to all matching listeners, in subscription order.
    ///
    /// See the module documentation for reentrancy semantics.
    pub fn dispatch(&mut self, event: &ObjectEvent) {
        let mut current = std::mem::take(&mut self.listeners);
        run_listeners(&mut current, event);
        self.listeners.extend(current);
    }

    /// Removes every listener from the bus.
    ///
    /// Used by the Engine to dispatch without holding the bus lock. The
    /// listeners must be returned with [`EventBus::reattach_listeners`] after
    /// dispatch; until then, subscriptions added to the bus are appended
    /// after the detached ones.
    pub(crate) fn detach_listeners(&mut self) -> Vec<Listener> {
        std::mem::take(&mut self.listeners)
    }

    /// Returns listeners removed by [`EventBus::detach_listeners`].
    pub(crate) fn reattach_listeners(&mut self, listeners: Vec<Listener>) {
        self.listeners.extend(listeners);
    }

    /// The number of active subscriptions.
    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }
}
