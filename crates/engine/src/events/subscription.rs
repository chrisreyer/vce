//! Subscription handles.

/// The identity of an [`EventBus`](super::event_bus::EventBus) subscription.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SubscriptionId(usize);

impl SubscriptionId {
    pub(crate) fn new(value: usize) -> Self {
        Self(value)
    }

    /// Returns the raw subscription counter value.
    ///
    /// Primarily useful for debugging and tests.
    pub fn get(self) -> usize {
        self.0
    }
}
