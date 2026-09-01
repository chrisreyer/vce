//! Structured macOS preferences backed by the same plist files as `defaults`.

use engine::{ActorId, Name, VirtualPath};

use crate::OsError;
use crate::macos::plist::{self, PlistDict, PlistValue};
use crate::unix::attrs::UnixAttrs;
use crate::unix::group::GroupId;
use crate::unix::mode::FileMode;
use crate::unix::unix_os::UnixOs;
use crate::unix::user::UserId;

/// A view over one user's macOS preference domains.
pub struct Preferences<'a> {
    os: &'a UnixOs,
    user: UserId,
    home: String,
}

impl<'a> Preferences<'a> {
    /// Creates a view. The user owns ordinary domains below their home.
    pub fn new(os: &'a UnixOs, user: UserId, home: impl Into<String>) -> Self {
        Self {
            os,
            user,
            home: home.into(),
        }
    }

    /// Reads an entire preference domain.
    pub fn domain(
        &self,
        actor: Option<ActorId>,
        domain: &str,
    ) -> Result<Option<PlistDict>, OsError> {
        let path = self.domain_path(domain)?;
        let Ok(object) = self.os.engine().lookup(actor, &path) else {
            return Ok(None);
        };
        let bytes = self.os.engine().read(actor, object)?.unwrap_or_default();
        Ok(plist::parse(&String::from_utf8_lossy(&bytes)))
    }

    /// Reads one key in a preference domain.
    pub fn value(
        &self,
        actor: Option<ActorId>,
        domain: &str,
        key: &str,
    ) -> Result<Option<PlistValue>, OsError> {
        Ok(self
            .domain(actor, domain)?
            .and_then(|domain| domain.get(key).cloned()))
    }

    /// Sets one key and rewrites the domain's actual plist file.
    pub fn set(
        &self,
        actor: Option<ActorId>,
        domain: &str,
        key: &str,
        value: PlistValue,
    ) -> Result<(), OsError> {
        let mut values = self.domain(actor, domain)?.unwrap_or_default();
        values.insert(key.to_owned(), value);
        let path = self.domain_path(domain)?;
        let bytes = plist::render(&values).into_bytes();
        if let Ok(object) = self.os.engine().lookup(actor, &path) {
            self.os.engine().write(actor, object, bytes)?;
            return Ok(());
        }
        let system = domain.starts_with('/');
        let parent_path = path.parent().expect("preference path has parent").clone();
        let group = if system {
            self.os
                .groups()
                .by_name("wheel")
                .map_or(GroupId::ROOT, |group| group.gid())
        } else {
            self.os
                .groups()
                .by_name("staff")
                .map_or(GroupId::new(20), |group| group.gid())
        };
        let options = engine::CreateOptions {
            owner: Some(if system { UserId::ROOT } else { self.user }.actor_id()),
            authorization: UnixAttrs {
                mode: FileMode::FILE_644,
                gid: group,
            }
            .to_authorization(),
        };
        let parent = crate::fs_util::ensure_directory_chain(
            self.os.engine(),
            actor,
            &parent_path,
            &engine::CreateOptions {
                owner: options.owner,
                authorization: UnixAttrs {
                    mode: FileMode::DIR_755,
                    gid: group,
                }
                .to_authorization(),
            },
        )?;
        self.os.engine().create_file_with_options(
            actor,
            parent,
            Name::new(path.name().expect("preference path has name"))?,
            Some(bytes),
            options,
        )?;
        Ok(())
    }

    fn domain_path(&self, domain: &str) -> Result<VirtualPath, OsError> {
        let path = if domain == "NSGlobalDomain" || domain == "-g" {
            format!("{}/Library/Preferences/.GlobalPreferences.plist", self.home)
        } else if domain.starts_with('/') {
            if domain.ends_with(".plist") {
                domain.to_owned()
            } else {
                format!("{domain}.plist")
            }
        } else {
            format!("{}/Library/Preferences/{domain}.plist", self.home)
        };
        Ok(path.parse()?)
    }
}
