//! Event types.

/// The kind of an [`ObjectEvent`](super::event::ObjectEvent).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum EventType {
    /// An object was created.
    ObjectCreated,
    /// An object's content or state was read.
    ObjectRead,
    /// An object's content was written.
    ObjectWritten,
    /// An object was moved or renamed within the tree.
    ObjectMoved,
    /// An object (and its subtree) was copied.
    ObjectCopied,
    /// An object was deleted.
    ObjectDeleted,
    /// An object's metadata changed (extensions, version, declared size,
    /// or timestamps).
    MetadataChanged,
    /// An object's authorization data changed.
    AuthorizationChanged,
    /// An object's permissions changed (e.g., Unix mode bits).
    PermissionsChanged,
    /// An object's group changed.
    GroupChanged,
    /// An object's owner changed.
    OwnerChanged,
    /// An object was attached to the tree (was detached, now has a parent).
    Attached,
    /// An object was detached from the tree (had a parent, now has none).
    Detached,
}
