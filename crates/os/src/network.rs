//! Virtual networking state.
//!
//! Real network state is kernel state: no file on disk holds it (`ifconfig`
//! reads the kernel, not `/etc`), so there is no place for it in the main
//! filesystem tree. It lives in the OS's detached `network` namespace
//! instead. Each interface is an object in that namespace with its address
//! and netmask stored as metadata extensions, so `ifconfig` and `ip`
//! observe and modify real state rather than scripted responses.

use engine::{ActorId, CreateOptions, Engine, MetadataPatch, MetadataValue, Name, ObjectId};

use crate::OsError;

/// The metadata extension key holding the interface's IP address.
pub const ADDRESS_KEY: &str = "address";

/// The metadata extension key holding the interface's netmask.
pub const NETMASK_KEY: &str = "netmask";

/// The metadata extension key holding the interface's default gateway.
pub const GATEWAY_KEY: &str = "gateway";

/// The metadata extension key holding a listener's port.
pub const LISTENER_PORT_KEY: &str = "port";

/// The metadata extension key holding a listener's protocol (`tcp`/`udp`).
pub const LISTENER_PROTOCOL_KEY: &str = "protocol";

/// The metadata extension key holding a listener's state (`LISTENING`).
pub const LISTENER_STATE_KEY: &str = "state";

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
    /// The default gateway, if configured.
    pub gateway: String,
}

/// A listening socket, as reported by `netstat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// The service name (for example `RpcSs`).
    pub name: String,
    /// The protocol: `tcp` or `udp`.
    pub protocol: String,
    /// The local port.
    pub port: u32,
    /// The bound address (`0.0.0.0` for wildcard binds).
    pub address: String,
    /// The state (for example `LISTENING`).
    pub state: String,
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
            if entry.0.as_str() == name && !self.is_listener(actor, entry.1)? {
                return self.read_interface(actor, entry.1).map(Some);
            }
        }
        Ok(None)
    }

    /// All interfaces, sorted by name.
    pub fn interfaces(&self, actor: Option<ActorId>) -> Result<Vec<Interface>, OsError> {
        let mut interfaces = Vec::new();
        for (_, object) in self.engine.list(actor, self.namespace)? {
            if self.is_listener(actor, object)? {
                continue;
            }
            interfaces.push(self.read_interface(actor, object)?);
        }
        Ok(interfaces)
    }

    /// Whether an object is a listener (it carries a port extension).
    fn is_listener(&self, actor: Option<ActorId>, object: ObjectId) -> Result<bool, OsError> {
        Ok(self
            .engine
            .metadata(actor, object)?
            .extension(LISTENER_PORT_KEY)
            .is_some())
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

    /// Creates or updates an interface's default gateway.
    pub fn set_gateway(
        &self,
        actor: Option<ActorId>,
        name: &str,
        gateway: &str,
    ) -> Result<(), OsError> {
        let object = self
            .engine
            .list(actor, self.namespace)?
            .into_iter()
            .find(|entry| entry.0.as_str() == name)
            .map(|entry| entry.1)
            .ok_or_else(|| OsError::UnknownInterface(name.to_owned()))?;
        let patch = MetadataPatch {
            extensions: [(
                GATEWAY_KEY.to_owned(),
                Some(MetadataValue::String(gateway.to_owned())),
            )]
            .into(),
            ..MetadataPatch::default()
        };
        self.engine.update_metadata(actor, object, &patch)?;
        Ok(())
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
            gateway: string(GATEWAY_KEY),
        })
    }

    /// Creates a listener object (a service bound to a port).
    pub fn set_listener(
        &self,
        actor: Option<ActorId>,
        name: &str,
        protocol: &str,
        address: &str,
        port: u32,
        state: &str,
    ) -> Result<ObjectId, OsError> {
        let object = self.engine.create_directory_with_options(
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
        )?;
        let patch = MetadataPatch {
            extensions: [
                (
                    LISTENER_PROTOCOL_KEY.to_owned(),
                    Some(MetadataValue::String(protocol.to_owned())),
                ),
                (
                    ADDRESS_KEY.to_owned(),
                    Some(MetadataValue::String(address.to_owned())),
                ),
                (
                    LISTENER_PORT_KEY.to_owned(),
                    Some(MetadataValue::Unsigned(u64::from(port))),
                ),
                (
                    LISTENER_STATE_KEY.to_owned(),
                    Some(MetadataValue::String(state.to_owned())),
                ),
            ]
            .into(),
            ..MetadataPatch::default()
        };
        self.engine.update_metadata(actor, object, &patch)?;
        Ok(object)
    }

    /// All listeners, sorted by protocol then port.
    pub fn listeners(&self, actor: Option<ActorId>) -> Result<Vec<Listener>, OsError> {
        let mut listeners = Vec::new();
        for (name, object) in self.engine.list(actor, self.namespace)? {
            let metadata = self.engine.metadata(actor, object)?;
            let unsigned = |key: &str| {
                metadata
                    .extension(key)
                    .and_then(|value| match value {
                        MetadataValue::Unsigned(number) => Some(*number as u32),
                        _ => None,
                    })
                    .unwrap_or(0)
            };
            let string = |key: &str| {
                metadata
                    .extension(key)
                    .and_then(|value| match value {
                        MetadataValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .unwrap_or_default()
            };
            if metadata.extension(LISTENER_PORT_KEY).is_some() {
                listeners.push(Listener {
                    name: name.as_str().to_owned(),
                    protocol: string(LISTENER_PROTOCOL_KEY),
                    port: unsigned(LISTENER_PORT_KEY),
                    address: string(ADDRESS_KEY),
                    state: string(LISTENER_STATE_KEY),
                });
            }
        }
        listeners.sort_by(|left, right| {
            (left.protocol.as_str(), left.port).cmp(&(right.protocol.as_str(), right.port))
        });
        Ok(listeners)
    }
}
