//! The [`Engine`] facade.
//!
//! The Engine owns the object store, the event bus, the authorization policy,
//! and the clock. Every operation follows the same shape (spec §12):
//!
//! ```text
//! authorize the actor
//!   ↓
//! mutate state atomically (under the store lock)
//!   ↓
//! release the store lock
//!   ↓
//! synchronously dispatch the event chain
//!   ↓
//! return
//! ```
//!
//! Dispatch never holds the store lock, so listeners may re-enter the Engine
//! (for example, to derive state from a mutation) without deadlocking. The
//! store lock is a [`std::sync::Mutex`] even though the Engine is single-user
//! today; this makes the Engine `Send + Sync` so the Shell/runtime layer can
//! run commands concurrently without redesigning the Engine.
//!
//! # Authorization table
//!
//! Each Engine operation checks exactly one operation against the primary
//! target object:
//!
//! | Engine operation                | Checked operation      | Target object          |
//! |---------------------------------|------------------------|------------------------|
//! | `create_file`, `create_directory`, `create_file_with_options`, `create_directory_with_options` | [`Operation::Create`] | the destination directory |
//! | `create_detached_namespace`     | [`Operation::Create`] | the root (pseudo-parent) |
//! | `read`, `lookup`, `metadata`, `list`, `children`, `parent`, `size` | [`Operation::Read`] | the object itself |
//! | `write`                         | [`Operation::Write`]  | the object itself      |
//! | `move_object`                   | [`Operation::Move`] on the object, then [`Operation::Create`] on the destination directory | both |
//! | `detach_object`                 | [`Operation::Move`] | the object itself      |
//! | `attach_object`                 | [`Operation::Move`] on the object, then [`Operation::Create`] on the destination directory | both |
//! | `copy_object`                   | [`Operation::Copy`] on the object, then [`Operation::Create`] on the destination directory | both |
//! | `delete`                        | [`Operation::Delete`] | the object itself      |
//! | `set_owner`                     | [`Operation::ChangeOwner`] | the object itself |
//! | `set_authorization`, `set_permissions`, `set_group`, `update_metadata`, `touch` | [`Operation::ChangeMetadata`] | the object itself |
//!
//! Every request carries the target object's parent context (when it has
//! one), so policies can implement parent-directory semantics (for example
//! Unix write-on-parent rules for move/delete and sticky directories).
//!
//! The default policy is [`PermissivePolicy`]; the OS layer installs a real
//! one.

use std::sync::{Arc, Mutex};

thread_local! {
    /// Whether this thread is currently inside [`Engine::dispatch`] (spec
    /// §12: listeners may re-enter the Engine, so dispatch must be
    /// reentrant).
    static DISPATCHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
use std::time::Duration;

use crate::core::metadata::{Metadata, MetadataPatch, Name};
use crate::core::object::ObjectKind;
use crate::core::object_id::ObjectId;
use crate::core::time::{Clock, VirtualClock};
use crate::core::timestamp::Timestamp;
use crate::error::Error;
use crate::events::event::{EventData, ObjectEvent};
use crate::events::event_bus::EventBus;
use crate::events::event_type::EventType;
use crate::events::subscription::SubscriptionId;
use crate::filesystem::detached_namespace::DetachedNamespace;
use crate::filesystem::path::VirtualPath;
use crate::filesystem::store::ObjectStore;
use crate::security::actor::ActorId;
use crate::security::authorization::{
    AuthorizationData, AuthorizationPolicy, AuthorizationRequest, AuthorizationResult, Operation,
    PermissivePolicy,
};

/// The event payload key carrying the source object of a copy.
const COPY_SOURCE_KEY: &str = "source";

/// Collects the events of one logical mutation.
///
/// Events are collected while the store lock is held and dispatched after it
/// is released, so listeners never run under the store lock.
struct EventChain {
    actor: Option<ActorId>,
    now: Timestamp,
    events: Vec<ObjectEvent>,
}

impl EventChain {
    fn new(actor: Option<ActorId>, now: Timestamp) -> Self {
        Self {
            actor,
            now,
            events: Vec::new(),
        }
    }
}

/// Initial owner and authorization data for a newly created object.
///
/// Creation is a single atomic mutation: the object appears with its owner
/// and authorization data already set, so no intermediate state exists in
/// which the object is owned by nobody.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateOptions {
    /// The owning principal, if any.
    pub owner: Option<ActorId>,
    /// The opaque authorization data.
    pub authorization: AuthorizationData,
}

/// The virtual computing Engine: state, events, authorization, and time.
pub struct Engine {
    store: Arc<Mutex<ObjectStore>>,
    bus: Arc<Mutex<EventBus>>,
    /// Serializes event dispatch. Dispatch runs listeners with the listener
    /// list taken out of the bus, so two concurrent dispatches would hand
    /// one of them an empty list and silently drop its event chain; the
    /// dispatch lock keeps every chain total and ordered. Listeners still
    /// run outside every other lock (they may re-enter the Engine). The
    /// lock is shared by all clones of an Engine (like the store and bus).
    dispatch_lock: Arc<Mutex<()>>,
    policy: Arc<dyn AuthorizationPolicy>,
    clock: Arc<dyn Clock>,
}

impl Clone for Engine {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            bus: Arc::clone(&self.bus),
            dispatch_lock: Arc::clone(&self.dispatch_lock),
            policy: Arc::clone(&self.policy),
            clock: Arc::clone(&self.clock),
        }
    }
}

impl Engine {
    /// Creates an Engine with the given authorization policy and clock.
    pub fn new(policy: Box<dyn AuthorizationPolicy>, clock: Box<dyn Clock>) -> Self {
        Self {
            store: Arc::new(Mutex::new(ObjectStore::new())),
            bus: Arc::new(Mutex::new(EventBus::new())),
            dispatch_lock: Arc::new(Mutex::new(())),
            policy: Arc::from(policy),
            clock: Arc::from(clock),
        }
    }

    /// Creates an Engine with a fresh [`VirtualClock`] and the given policy.
    pub fn with_virtual_clock(policy: Box<dyn AuthorizationPolicy>) -> Self {
        Self::new(policy, Box::new(VirtualClock::new()))
    }

    // ------------------------------------------------------------------
    // Time
    // ------------------------------------------------------------------

    /// Advances the virtual clock by a duration.
    ///
    /// Clocks that do not support manual advancement (such as the host wall
    /// clock) ignore this call.
    pub fn advance_time(&self, duration: Duration) {
        self.clock.advance_by(duration);
    }

    /// Sets the virtual clock to an absolute point in time.
    ///
    /// Used to seed a scenario at a realistic boot date. Clocks that do not
    /// support manual setting ignore this call.
    pub fn set_time(&self, timestamp: Timestamp) {
        self.clock.set(timestamp);
    }

    /// The current virtual time.
    pub fn time(&self) -> Timestamp {
        self.clock.now()
    }

    // ------------------------------------------------------------------
    // Event subscriptions
    // ------------------------------------------------------------------

    /// Subscribes an event listener. See [`EventBus::subscribe`].
    pub fn subscribe(
        &self,
        filter: impl Into<Option<EventType>>,
        callback: impl FnMut(&ObjectEvent) + Send + Sync + 'static,
    ) -> SubscriptionId {
        self.bus
            .lock()
            .expect("event bus lock poisoned")
            .subscribe(filter, callback)
    }

    /// Removes a subscription. See [`EventBus::unsubscribe`].
    pub fn unsubscribe(&self, subscription: SubscriptionId) {
        self.bus
            .lock()
            .expect("event bus lock poisoned")
            .unsubscribe(subscription);
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    /// The filesystem root object.
    pub fn root(&self) -> ObjectId {
        self.store.lock().expect("store lock poisoned").root()
    }

    /// Returns `true` if the object exists.
    pub fn exists(&self, object: ObjectId) -> bool {
        self.store
            .lock()
            .expect("store lock poisoned")
            .get(object)
            .is_some()
    }

    /// The metadata of an object.
    pub fn metadata(&self, actor: Option<ActorId>, object: ObjectId) -> Result<Metadata, Error> {
        self.authorize(actor, Operation::Read, object)?;
        let store = self.store.lock().expect("store lock poisoned");
        Ok(store
            .get(object)
            .ok_or(Error::ObjectNotFound(object))?
            .metadata
            .clone())
    }

    /// The parent of an object, if any.
    pub fn parent(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
    ) -> Result<Option<ObjectId>, Error> {
        self.authorize(actor, Operation::Read, object)?;
        let store = self.store.lock().expect("store lock poisoned");
        Ok(store
            .get(object)
            .ok_or(Error::ObjectNotFound(object))?
            .parent)
    }

    /// The child object IDs of a directory, in ID order.
    pub fn children(
        &self,
        actor: Option<ActorId>,
        directory: ObjectId,
    ) -> Result<Vec<ObjectId>, Error> {
        self.authorize(actor, Operation::Read, directory)?;
        let store = self.store.lock().expect("store lock poisoned");
        let data = store
            .get(directory)
            .ok_or(Error::ObjectNotFound(directory))?;
        if !data.kind.is_directory() {
            return Err(Error::NotADirectory(directory));
        }
        Ok(data.children.iter().copied().collect())
    }

    /// The entries of a directory, sorted by name.
    pub fn list(
        &self,
        actor: Option<ActorId>,
        directory: ObjectId,
    ) -> Result<Vec<(Name, ObjectId)>, Error> {
        self.authorize(actor, Operation::Read, directory)?;
        let store = self.store.lock().expect("store lock poisoned");
        let data = store
            .get(directory)
            .ok_or(Error::ObjectNotFound(directory))?;
        if !data.kind.is_directory() {
            return Err(Error::NotADirectory(directory));
        }
        let mut entries: Vec<(Name, ObjectId)> = data
            .children
            .iter()
            .map(|child| {
                let child_data = store.get(*child).expect("child of a directory exists");
                (child_data.metadata.name().clone(), *child)
            })
            .collect();
        entries.sort();
        Ok(entries)
    }

    /// The effective size of an object (see `ObjectData` in the filesystem
    /// store).
    pub fn size(&self, actor: Option<ActorId>, object: ObjectId) -> Result<u64, Error> {
        self.authorize(actor, Operation::Read, object)?;
        let store = self.store.lock().expect("store lock poisoned");
        Ok(store
            .get(object)
            .ok_or(Error::ObjectNotFound(object))?
            .size())
    }

    /// Checks whether an actor may perform an operation on an object.
    ///
    /// This is the authorization-only form of the guarded helpers: it never
    /// mutates state, so callers can decide whether an operation is allowed
    /// before attempting it (for example, whether a session may execute a
    /// command object).
    pub fn check(
        &self,
        actor: Option<ActorId>,
        operation: Operation,
        object: ObjectId,
    ) -> Result<(), Error> {
        self.authorize(actor, operation, object)
    }

    /// Resolves a path from the filesystem root.
    ///
    /// Only the final object is authorization-checked; the traversal itself
    /// is not.
    pub fn lookup(&self, actor: Option<ActorId>, path: &VirtualPath) -> Result<ObjectId, Error> {
        let store = self.store.lock().expect("store lock poisoned");
        let mut current = store.root();
        for segment in path.segments() {
            let data = store.get(current).ok_or(Error::ObjectNotFound(current))?;
            let next = data
                .children
                .iter()
                .copied()
                .find(|child| {
                    store
                        .get(*child)
                        .is_some_and(|child_data| child_data.metadata.name().as_str() == segment)
                })
                .ok_or_else(|| Error::PathNotFound(path.clone()))?;
            current = next;
        }
        drop(store);
        self.authorize(actor, Operation::Read, current)?;
        Ok(current)
    }

    /// Reads a file's content.
    ///
    /// Returns `None` for metadata-only files. Reading does not modify the
    /// object; in particular it does not update the access timestamp, which
    /// keeps reads free of metadata side effects (and therefore of
    /// `MetadataChanged` events).
    pub fn read(&self, actor: Option<ActorId>, file: ObjectId) -> Result<Option<Vec<u8>>, Error> {
        self.authorize(actor, Operation::Read, file)?;
        let content = {
            let store = self.store.lock().expect("store lock poisoned");
            let data = store.get(file).ok_or(Error::ObjectNotFound(file))?;
            match &data.kind {
                ObjectKind::File { content } => content.clone(),
                ObjectKind::Directory => return Err(Error::NotAFile(file)),
            }
        };
        self.dispatch(ObjectEvent::new(
            EventType::ObjectRead,
            file,
            actor,
            self.now(),
        ));
        Ok(content)
    }

    // ------------------------------------------------------------------
    // Mutations
    // ------------------------------------------------------------------

    /// Creates an empty or content-bearing file in a directory.
    pub fn create_file(
        &self,
        actor: Option<ActorId>,
        parent: ObjectId,
        name: Name,
        content: Option<Vec<u8>>,
    ) -> Result<ObjectId, Error> {
        self.create_file_with_options(actor, parent, name, content, CreateOptions::default())
    }

    /// Creates a directory in a directory.
    pub fn create_directory(
        &self,
        actor: Option<ActorId>,
        parent: ObjectId,
        name: Name,
    ) -> Result<ObjectId, Error> {
        self.create_directory_with_options(actor, parent, name, CreateOptions::default())
    }

    /// Creates a file with initial owner and authorization data.
    ///
    /// The object appears with the given metadata already applied, within the
    /// same atomic mutation as the creation itself. This is how the OS layer
    /// creates objects that are owned and secured from the moment they exist.
    pub fn create_file_with_options(
        &self,
        actor: Option<ActorId>,
        parent: ObjectId,
        name: Name,
        content: Option<Vec<u8>>,
        options: CreateOptions,
    ) -> Result<ObjectId, Error> {
        self.create(actor, parent, name, ObjectKind::File { content }, options)
    }

    /// Creates a directory with initial owner and authorization data.
    pub fn create_directory_with_options(
        &self,
        actor: Option<ActorId>,
        parent: ObjectId,
        name: Name,
        options: CreateOptions,
    ) -> Result<ObjectId, Error> {
        self.create(actor, parent, name, ObjectKind::Directory, options)
    }

    /// Creates a detached namespace outside the filesystem tree (spec §7).
    ///
    /// Authorization checks [`Operation::Create`] against the root object,
    /// which stands in as the pseudo-parent.
    pub fn create_detached_namespace(
        &self,
        actor: Option<ActorId>,
        name: Name,
    ) -> Result<DetachedNamespace, Error> {
        let root = self.root();
        self.authorize(actor, Operation::Create, root)?;
        let now = self.now();
        let id = {
            let mut store = self.store.lock().expect("store lock poisoned");
            store.create_detached(name, now)?
        };
        self.dispatch(ObjectEvent::new(EventType::ObjectCreated, id, actor, now));
        Ok(DetachedNamespace::new(id))
    }

    /// Writes a file's content.
    ///
    /// Replaces any existing content and updates the modified timestamp.
    pub fn write(
        &self,
        actor: Option<ActorId>,
        file: ObjectId,
        content: Vec<u8>,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::Write, file)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(file).ok_or(Error::ObjectNotFound(file))?;
            match &mut data.kind {
                ObjectKind::File { content: target } => *target = Some(content),
                ObjectKind::Directory => return Err(Error::NotAFile(file)),
            }
            data.metadata.set_modified(now);
            ObjectEvent::new(EventType::ObjectWritten, file, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Appends to a file's content (spec §6).
    ///
    /// If the file is metadata-only, it becomes content-bearing. Appending to
    /// a directory is an error.
    pub fn append(
        &self,
        actor: Option<ActorId>,
        file: ObjectId,
        content: Vec<u8>,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::Write, file)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(file).ok_or(Error::ObjectNotFound(file))?;
            match &mut data.kind {
                ObjectKind::File { content: target } => match target {
                    Some(existing) => existing.extend(content),
                    None => *target = Some(content),
                },
                ObjectKind::Directory => return Err(Error::NotAFile(file)),
            }
            data.metadata.set_modified(now);
            ObjectEvent::new(EventType::ObjectWritten, file, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Updates an object's modified and accessed timestamps.
    pub fn touch(&self, actor: Option<ActorId>, object: ObjectId) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeMetadata, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.set_modified(now);
            data.metadata.set_accessed(now);
            ObjectEvent::new(EventType::MetadataChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Moves or renames an object.
    ///
    /// `new_name` renames the object; otherwise the name is kept. Moving an
    /// object into itself or one of its descendants is rejected. The root
    /// cannot be moved. The move is authorized twice: [`Operation::Move`]
    /// against the object (so the policy can enforce parent-directory
    /// rules) and [`Operation::Create`] against the destination directory.
    pub fn move_object(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        destination: ObjectId,
        new_name: Option<Name>,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::Move, object)?;
        self.authorize(actor, Operation::Create, destination)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            if object == store.root() {
                return Err(Error::RootMove);
            }
            let old_parent = store
                .get(object)
                .ok_or(Error::ObjectNotFound(object))?
                .parent;
            store.require_directory(destination)?;
            if object == destination || store.is_ancestor_of(object, destination) {
                return Err(Error::CyclicMove(object));
            }
            let effective_name = match &new_name {
                Some(name) => name.clone(),
                None => store
                    .get(object)
                    .expect("object existence checked above")
                    .metadata
                    .name()
                    .clone(),
            };
            let same_parent_and_name = old_parent == Some(destination) && new_name.is_none();
            let conflict = store.has_child_named(destination, &effective_name)?;
            if conflict && !same_parent_and_name {
                return Err(Error::NameAlreadyExists {
                    name: effective_name,
                    directory: destination,
                });
            }
            let old_parent = store.detach(object)?;
            store.attach(object, destination)?;
            if let Some(name) = new_name {
                store.rename(object, name)?;
            }
            ObjectEvent {
                event_type: EventType::ObjectMoved,
                object,
                source_parent: old_parent,
                destination_parent: Some(destination),
                actor,
                timestamp: now,
                data: EventData::new(),
            }
        };
        self.dispatch(event);
        Ok(())
    }

    /// Detaches an object from its parent, leaving it in the store but
    /// unreachable from the root. The root cannot be detached.
    pub fn detach_object(&self, actor: Option<ActorId>, object: ObjectId) -> Result<(), Error> {
        self.authorize(actor, Operation::Move, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            if object == store.root() {
                return Err(Error::RootDetach);
            }
            let old_parent = store.detach(object)?;
            ObjectEvent {
                event_type: EventType::Detached,
                object,
                source_parent: old_parent,
                destination_parent: None,
                actor,
                timestamp: now,
                data: EventData::new(),
            }
        };
        self.dispatch(event);
        Ok(())
    }

    /// Attaches a detached object as a child of `destination`.
    ///
    /// Authorized as [`Operation::Move`] against the object and
    /// [`Operation::Create`] against the destination directory.
    pub fn attach_object(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        destination: ObjectId,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::Move, object)?;
        self.authorize(actor, Operation::Create, destination)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            store.require_directory(destination)?;
            let name = store
                .get(object)
                .ok_or(Error::ObjectNotFound(object))?
                .metadata
                .name()
                .clone();
            if store.has_child_named(destination, &name)? {
                return Err(Error::NameAlreadyExists {
                    name,
                    directory: destination,
                });
            }
            store.attach(object, destination)?;
            ObjectEvent {
                event_type: EventType::Attached,
                object,
                source_parent: None,
                destination_parent: Some(destination),
                actor,
                timestamp: now,
                data: EventData::new(),
            }
        };
        self.dispatch(event);
        Ok(())
    }

    /// Copies an object and its subtree into a directory.
    ///
    /// The copy receives a fresh identity and faithfully clones the source's
    /// metadata. Copying an object into itself or one of its descendants is
    /// rejected. The root may be copied. Authorized as [`Operation::Copy`]
    /// against the object and [`Operation::Create`] against the destination
    /// directory.
    pub fn copy_object(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        destination: ObjectId,
        name: Name,
    ) -> Result<ObjectId, Error> {
        self.authorize(actor, Operation::Copy, object)?;
        self.authorize(actor, Operation::Create, destination)?;
        let mut chain = EventChain::new(actor, self.now());
        let new_id = {
            let mut store = self.store.lock().expect("store lock poisoned");
            store.require_directory(destination)?;
            if object == destination || store.is_ancestor_of(object, destination) {
                return Err(Error::CyclicCopy(object));
            }
            self.copy_into(&mut store, object, destination, &name, &mut chain)?
        };
        self.dispatch_chain(chain);
        Ok(new_id)
    }

    /// Deletes an object and, for directories, its entire subtree.
    ///
    /// The root cannot be deleted. Events are dispatched deepest-first (a
    /// directory's children are reported deleted before the directory
    /// itself). Each deleted object emits an [`EventType::ObjectDeleted`]
    /// event carrying its former parent.
    pub fn delete(&self, actor: Option<ActorId>, object: ObjectId) -> Result<(), Error> {
        self.authorize(actor, Operation::Delete, object)?;
        let mut chain = EventChain::new(actor, self.now());
        {
            let mut store = self.store.lock().expect("store lock poisoned");
            if object == store.root() {
                return Err(Error::RootDelete);
            }
            self.delete_recursive(&mut store, object, &mut chain)?;
        }
        self.dispatch_chain(chain);
        Ok(())
    }

    /// Sets an object's owner. `None` clears ownership.
    ///
    /// Changing the owner is a distinct operation from other metadata changes
    /// ([`Operation::ChangeOwner`]) so that policies may restrict it further.
    pub fn set_owner(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        owner: Option<ActorId>,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeOwner, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.set_owner(owner);
            ObjectEvent::new(EventType::OwnerChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Sets an object's opaque authorization data.
    pub fn set_authorization(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        authorization: AuthorizationData,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeMetadata, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.set_authorization(authorization);
            ObjectEvent::new(EventType::AuthorizationChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Sets an object's permissions (generic, e.g., Unix mode bits).
    ///
    /// This is a convenience wrapper around [`Self::set_authorization`] that
    /// emits [`EventType::PermissionsChanged`] so observers filtering for
    /// permission changes (spec §11) are notified.
    pub fn set_permissions(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        authorization: AuthorizationData,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeMetadata, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.set_authorization(authorization);
            ObjectEvent::new(EventType::PermissionsChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Sets an object's group (generic).
    ///
    /// Emits [`EventType::GroupChanged`] for observers filtering for group
    /// changes (spec §11).
    pub fn set_group(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        authorization: AuthorizationData,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeMetadata, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.set_authorization(authorization);
            ObjectEvent::new(EventType::GroupChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    /// Atomically sets owner and authorization in one mutation.
    ///
    /// When `owner` is `Some`, [`Operation::ChangeOwner`] is checked; when
    /// `authorization` is `Some`, [`Operation::ChangeMetadata`] is checked.
    /// All changes are applied under one store lock and their events are
    /// dispatched as a single chain before returning.
    ///
    /// The engine does not interpret authorization data, so it cannot choose
    /// the event type; the caller names the semantic ([`EventType::GroupChanged`],
    /// [`EventType::PermissionsChanged`], or [`EventType::AuthorizationChanged`])
    /// and the engine emits exactly that event when authorization data is set.
    pub fn set_owner_and_authorization(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        owner: Option<Option<ActorId>>,
        authorization: Option<AuthorizationData>,
        authorization_event: EventType,
    ) -> Result<(), Error> {
        // Authorize each part.
        if owner.is_some() {
            self.authorize(actor, Operation::ChangeOwner, object)?;
        }
        if authorization.is_some() {
            self.authorize(actor, Operation::ChangeMetadata, object)?;
        }
        let now = self.now();
        let mut chain = EventChain::new(actor, now);
        {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            if let Some(owner) = owner {
                data.metadata.set_owner(owner);
                chain.events.push(ObjectEvent::new(
                    EventType::OwnerChanged,
                    object,
                    actor,
                    now,
                ));
            }
            if let Some(authorization) = authorization {
                data.metadata.set_authorization(authorization);
                chain
                    .events
                    .push(ObjectEvent::new(authorization_event, object, actor, now));
            }
        }
        self.dispatch_chain(chain);
        Ok(())
    }

    /// Applies a metadata patch atomically.
    pub fn update_metadata(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        patch: &MetadataPatch,
    ) -> Result<(), Error> {
        self.authorize(actor, Operation::ChangeMetadata, object)?;
        let now = self.now();
        let event = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let data = store.get_mut(object).ok_or(Error::ObjectNotFound(object))?;
            data.metadata.apply(patch)?;
            ObjectEvent::new(EventType::MetadataChanged, object, actor, now)
        };
        self.dispatch(event);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn dispatch(&self, event: ObjectEvent) {
        // One dispatch at a time per Engine (see `dispatch_lock`): dispatch
        // runs listeners with the listener list taken out of the bus, so
        // two concurrent dispatches would hand one of them an empty list
        // and silently drop its event chain. The guard is reentrant: a
        // listener that mutates Engine state dispatches again on this
        // thread while the outer dispatch already holds the lock (spec
        // §12), and must not wait on itself.
        let reentrant = DISPATCHING.with(|flag| flag.replace(true));
        if !reentrant {
            let _dispatching = self.dispatch_lock.lock().expect("dispatch lock poisoned");
            self.dispatch_inner(event);
            DISPATCHING.with(|flag| flag.set(false));
        } else {
            self.dispatch_inner(event);
        }
    }

    fn dispatch_inner(&self, event: ObjectEvent) {
        let mut listeners = self
            .bus
            .lock()
            .expect("event bus lock poisoned")
            .detach_listeners();
        crate::events::event_bus::run_listeners(&mut listeners, &event);
        self.bus
            .lock()
            .expect("event bus lock poisoned")
            .reattach_listeners(listeners);
    }

    /// Dispatches every event in a chain, in order.
    fn dispatch_chain(&self, chain: EventChain) {
        for event in chain.events {
            self.dispatch(event);
        }
    }

    fn authorize(
        &self,
        actor: Option<ActorId>,
        operation: Operation,
        object: ObjectId,
    ) -> Result<(), Error> {
        let store = self.store.lock().expect("store lock poisoned");
        let data = store.get(object).ok_or(Error::ObjectNotFound(object))?;
        let parent = data
            .parent
            .and_then(|parent_id| store.get(parent_id))
            .map(
                |parent_data| crate::security::authorization::ParentReference {
                    object: parent_data.id,
                    metadata: &parent_data.metadata,
                },
            );
        let request = AuthorizationRequest {
            actor,
            operation,
            object,
            metadata: &data.metadata,
            parent,
        };
        match self.policy.authorize(&request) {
            AuthorizationResult::Allowed => Ok(()),
            AuthorizationResult::Denied { .. } => Err(Error::NotAuthorized {
                object,
                operation,
                actor,
            }),
        }
    }

    fn create(
        &self,
        actor: Option<ActorId>,
        parent: ObjectId,
        name: Name,
        kind: ObjectKind,
        options: CreateOptions,
    ) -> Result<ObjectId, Error> {
        self.authorize(actor, Operation::Create, parent)?;
        let now = self.now();
        let (id, event) = {
            let mut store = self.store.lock().expect("store lock poisoned");
            let id = store.create(parent, name, kind, now)?;
            let data = store.get_mut(id).expect("created object exists");
            data.metadata.set_owner(options.owner);
            data.metadata.set_authorization(options.authorization);
            let event = ObjectEvent {
                source_parent: Some(parent),
                ..ObjectEvent::new(EventType::ObjectCreated, id, actor, now)
            };
            (id, event)
        };
        self.dispatch(event);
        Ok(id)
    }

    fn copy_into(
        &self,
        store: &mut ObjectStore,
        source: ObjectId,
        destination: ObjectId,
        name: &Name,
        chain: &mut EventChain,
    ) -> Result<ObjectId, Error> {
        let new_id = store.clone_into(source, destination, name.clone())?;
        let mut data = EventData::new();
        data.insert(
            COPY_SOURCE_KEY,
            crate::core::metadata::MetadataValue::Unsigned(source.get()),
        );
        chain.events.push(ObjectEvent {
            event_type: EventType::ObjectCopied,
            object: new_id,
            source_parent: Some(destination),
            destination_parent: Some(destination),
            actor: chain.actor,
            timestamp: chain.now,
            data,
        });
        let children: Vec<ObjectId> = store
            .get(source)
            .ok_or(Error::ObjectNotFound(source))?
            .children
            .iter()
            .copied()
            .collect();
        for child in children {
            let child_data = store.get(child).ok_or(Error::ObjectNotFound(child))?;
            let child_name = child_data.metadata.name().clone();
            let child_copy = self.copy_into(store, child, new_id, &child_name, chain)?;
            chain.events.push(ObjectEvent {
                event_type: EventType::ObjectCreated,
                object: child_copy,
                source_parent: Some(new_id),
                destination_parent: Some(new_id),
                actor: chain.actor,
                timestamp: chain.now,
                data: EventData::new(),
            });
        }
        Ok(new_id)
    }

    fn delete_recursive(
        &self,
        store: &mut ObjectStore,
        object: ObjectId,
        chain: &mut EventChain,
    ) -> Result<(), Error> {
        let children: Vec<ObjectId> = store
            .get(object)
            .ok_or(Error::ObjectNotFound(object))?
            .children
            .iter()
            .copied()
            .collect();
        for child in children {
            self.delete_recursive(store, child, chain)?;
        }
        let old_parent = store.detach(object)?;
        store.remove(object)?;
        chain.events.push(ObjectEvent {
            event_type: EventType::ObjectDeleted,
            object,
            source_parent: old_parent,
            destination_parent: None,
            actor: chain.actor,
            timestamp: chain.now,
            data: EventData::new(),
        });
        Ok(())
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::with_virtual_clock(Box::new(PermissivePolicy))
    }
}
