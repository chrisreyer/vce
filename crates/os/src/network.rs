//! Virtual networking state (spec §40).
//!
//! Networking is OS-layer state modeled via Engine detached namespace
//! objects. Each interface is an object in the OS's `network` namespace with
//! its address and netmask stored as metadata extensions, so `ifconfig` and
//! `ip` observe and modify real state rather than scripted responses.

use engine::{ActorId, CreateOptions, Engine, MetadataPatch, MetadataValue, Name, ObjectId};

use crate::OsError;

/// The metadata extension key holding the interface's IP address.
pub const ADDRESS_KEY: &str = "address";

/// The metadata extension key holding the interface's netmask.
pub const NETMASK_KEY: &str = "netmask";

/// The mode of interface objects.
const INTERFACE_MODE: u16 = 0o755;

/// A virtual network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Interface name (for example `lo`, `eth0`).
    pub name: String,
    /// IP address.
    pub address: String,
    /// Netmask.
    pub netmask: String,
}

/// A view over the OS's virtual network state.
///
/// The handle borrows the OS's engine and namespace; the state itself lives
/// in Engine objects, so it is observable through the same authorization and
/// event machinery as everything else.
pub struct NetworkState<'a> {
    engine: &'a Engine,
    namespace: ObjectId,
}

impl<'a> NetworkState<'a> {
    /// Creates a view over the network namespace.
    pub fn new(engine: &'a Engine, namespace: ObjectId) -> Self {
        Self { engine, namespace }
    }

    /// Initializes the default loopback interface, if absent.
    pub fn init_loopback(&self, actor: Option<ActorId>) -> Result<(), OsError> {
        if self.interface(actor, "lo")?.is_none() {
            self.set_interface(actor, "lo", "127.0.0.1", "255.0.0.0")?;
        }
        Ok(())
    }

    /// Returns an interface by name, if it exists.
    pub fn interface(
        &self,
        actor: Option<ActorId>,
        name: &str,
    ) -> Result<Option<Interface>, OsError> {
        for entry in self.engine.list(actor, self.namespace)? {
            if entry.0.as_str() == name {
                return self.read_interface(actor, entry.1).map(Some);
            }
        }
        Ok(None)
    }

    /// All interfaces, sorted by name.
    pub fn interfaces(&self, actor: Option<ActorId>) -> Result<Vec<Interface>, OsError> {
        let mut interfaces = Vec::new();
        for (_, object) in self.engine.list(actor, self.namespace)? {
            interfaces.push(self.read_interface(actor, object)?);
        }
        Ok(interfaces)
    }

    /// Creates or updates an interface's address and netmask.
    ///
    /// The caller is responsible for any privilege policy (real `ifconfig`
    /// configuration requires root).
    pub fn set_interface(
        &self,
        actor: Option<ActorId>,
        name: &str,
        address: &str,
        netmask: &str,
    ) -> Result<ObjectId, OsError> {
        let existing = self
            .engine
            .list(actor, self.namespace)?
            .into_iter()
            .find(|entry| entry.0.as_str() == name)
            .map(|entry| entry.1);
        let object = match existing {
            Some(object) => object,
            None => self.engine.create_directory_with_options(
                actor,
                self.namespace,
                Name::new(name)?,
                CreateOptions {
                    owner: actor,
                    authorization: crate::unix::attrs::UnixAttrs {
                        mode: crate::unix::mode::FileMode::new(INTERFACE_MODE),
                        gid: crate::unix::group::GroupId::ROOT,
                    }
                    .to_authorization(),
                },
            )?,
        };
        let patch = MetadataPatch {
            extensions: [
                (
                    ADDRESS_KEY.to_owned(),
                    Some(MetadataValue::String(address.to_owned())),
                ),
                (
                    NETMASK_KEY.to_owned(),
                    Some(MetadataValue::String(netmask.to_owned())),
                ),
            ]
            .into(),
            ..MetadataPatch::default()
        };
        self.engine.update_metadata(actor, object, &patch)?;
        Ok(object)
    }

    fn read_interface(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
    ) -> Result<Interface, OsError> {
        let metadata = self.engine.metadata(actor, object)?;
        let string = |key: &str| {
            metadata
                .extension(key)
                .and_then(|value| match value {
                    MetadataValue::String(text) => Some(text.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        Ok(Interface {
            name: metadata.name().as_str().to_owned(),
            address: string(ADDRESS_KEY),
            netmask: string(NETMASK_KEY),
        })
    }
}
