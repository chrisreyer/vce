//! Unix permission modes.
//!
//! A [`FileMode`] holds the 9 read/write/execute bits for the owner, group,
//! and other classes, plus the setuid, setgid, and sticky bits. The Engine
//! never sees these; the OS encodes them into the object's opaque
//! authorization data.

/// A Unix permission mode: the rwx bits for owner, group, and other, plus
/// the setuid, setgid, and sticky bits.
///
/// Bits are laid out like the real Unix `st_mode` permission bits:
///
/// ```text
/// 0o4000 setuid   0o0400 owner read   0o0040 group read   0o0004 other read
/// 0o2000 setgid   0o0200 owner write  0o0020 group write  0o0002 other write
/// 0o1000 sticky   0o0100 owner exec   0o0010 group exec   0o0001 other exec
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileMode(u16);

impl FileMode {
    /// The conventional directory mode `rwxr-xr-x` (0755).
    pub const DIR_755: Self = Self(0o755);
    /// The executable file mode `rwxr-xr-x` (0755).
    ///
    /// Numerically identical to [`FileMode::DIR_755`]; the distinct name
    /// keeps call sites honest about whether they are creating a directory
    /// or an executable file.
    pub const FILE_755: Self = Self(0o755);
    /// The conventional file mode `rw-r--r--` (0644).
    pub const FILE_644: Self = Self(0o644);

    /// A world read/writable file — the classic "everyone can tamper with
    /// this" misconfiguration.
    pub const WORLD_READ_WRITE: Self = Self(0o666);
    /// The private file mode `rw-------` (0600), used for `/etc/shadow` and similar.
    pub const FILE_600: Self = Self(0o600);
    /// The private directory mode `rwx------` (0700), used for `/root`.
    pub const DIR_700: Self = Self(0o700);
    /// The procfs directory mode `r-xr-xr-x` (0555).
    pub const DIR_555: Self = Self(0o555);
    /// The sudoers file mode `r--r-----` (0440).
    pub const FILE_440: Self = Self(0o440);
    /// The sticky world-writable directory mode `rwxrwxrwt` (01777), used for `/tmp`.
    pub const DIR_1777: Self = Self(0o1777);

    /// The owner read bit.
    pub const OWNER_READ: u16 = 0o400;
    /// The owner write bit.
    pub const OWNER_WRITE: u16 = 0o200;
    /// The owner execute bit.
    pub const OWNER_EXECUTE: u16 = 0o100;
    /// The group read bit.
    pub const GROUP_READ: u16 = 0o040;
    /// The group write bit.
    pub const GROUP_WRITE: u16 = 0o020;
    /// The group execute bit.
    pub const GROUP_EXECUTE: u16 = 0o010;
    /// The other read bit.
    pub const OTHER_READ: u16 = 0o004;
    /// The other write bit.
    pub const OTHER_WRITE: u16 = 0o002;
    /// The other execute bit.
    pub const OTHER_EXECUTE: u16 = 0o001;
    /// The setuid bit.
    pub const SETUID: u16 = 0o4000;
    /// The setgid bit.
    pub const SETGID: u16 = 0o2000;
    /// The sticky bit.
    pub const STICKY: u16 = 0o1000;

    /// Wraps well-formed mode bits.
    ///
    /// Use this for named constants; parse untrusted input with
    /// [`FileMode::from_octal`] instead. Bits outside the defined set are
    /// masked out.
    pub const fn new(bits: u16) -> Self {
        Self(bits & 0o7777)
    }

    /// Parses an octal mode such as `0o755` or `755`.
    ///
    /// The value must fit in the mode bits; a leading `0o` prefix and any
    /// number of leading zeros are accepted.
    pub fn from_octal(octal: &str) -> Result<Self, crate::OsError> {
        let digits = octal.strip_prefix("0o").unwrap_or(octal);
        let value = u16::from_str_radix(digits, 8)
            .map_err(|_| crate::OsError::InvalidMode(octal.to_owned()))?;
        if value > 0o7777 {
            return Err(crate::OsError::InvalidMode(octal.to_owned()));
        }
        Ok(Self::new(value))
    }

    /// The raw mode bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// The mode as an octal string without leading zeros (for example
    /// `"755"`).
    pub fn to_octal_string(self) -> String {
        format!("{:o}", self.0)
    }

    /// Returns `true` if the mode grants `permission` to `class`.
    pub const fn allows(self, class: AccessClass, permission: Permission) -> bool {
        let bit = 1 << (permission as u8 + class.shift());
        self.0 & bit != 0
    }

    /// Returns `true` if the setuid bit is set.
    pub const fn is_setuid(self) -> bool {
        self.0 & Self::SETUID != 0
    }

    /// Returns `true` if the setgid bit is set.
    pub const fn is_setgid(self) -> bool {
        self.0 & Self::SETGID != 0
    }

    /// Returns `true` if the sticky bit is set.
    pub const fn is_sticky(self) -> bool {
        self.0 & Self::STICKY != 0
    }

    /// The rwx bits for a class, as a 3-bit value.
    pub const fn class_bits(self, class: AccessClass) -> u8 {
        ((self.0 >> class.shift()) & 0o7) as u8
    }

    /// The mode as a symbolic `rwx` string (for example `rwxr-xr-x`).
    ///
    /// The nine permission bits are rendered in owner/group/other order. The
    /// setuid, setgid, and sticky bits replace the corresponding execute
    /// character with `s`/`S`, `s`/`S`, and `t`/`T` as on real Unix.
    pub fn to_symbolic(self) -> String {
        let mut rendered = String::with_capacity(9);
        for class in [AccessClass::Owner, AccessClass::Group, AccessClass::Other] {
            let bits = self.class_bits(class);
            rendered.push(if bits & 0o4 != 0 { 'r' } else { '-' });
            rendered.push(if bits & 0o2 != 0 { 'w' } else { '-' });
            let execute = bits & 0o1 != 0;
            let special = match class {
                AccessClass::Owner => self.is_setuid(),
                AccessClass::Group => self.is_setgid(),
                AccessClass::Other => self.is_sticky(),
            };
            rendered.push(match (execute, special) {
                (true, true) => match class {
                    AccessClass::Other => 't',
                    AccessClass::Owner | AccessClass::Group => 's',
                },
                (true, false) => 'x',
                (false, true) => match class {
                    AccessClass::Other => 'T',
                    AccessClass::Owner | AccessClass::Group => 'S',
                },
                (false, false) => '-',
            });
        }
        rendered
    }
}

/// The three Unix permission classes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AccessClass {
    /// The object's owner.
    Owner,
    /// The object's group.
    Group,
    /// Everyone else.
    Other,
}

impl AccessClass {
    /// The bit offset of this class within a mode.
    const fn shift(self) -> u8 {
        match self {
            AccessClass::Owner => 6,
            AccessClass::Group => 3,
            AccessClass::Other => 0,
        }
    }
}

/// A permission that may be granted to a class.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Permission {
    /// Execute (bit 0 of a class).
    Execute,
    /// Write (bit 1 of a class).
    Write,
    /// Read (bit 2 of a class).
    Read,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_round_trip() {
        assert_eq!(
            FileMode::from_octal("755").unwrap().to_octal_string(),
            "755"
        );
        assert_eq!(FileMode::from_octal("0o755").unwrap().bits(), 0o755);
        assert_eq!(FileMode::from_octal("01777").unwrap().bits(), 0o1777);
        assert!(FileMode::from_octal("888").is_err());
        assert!(FileMode::from_octal("0o17777").is_err());
        assert!(FileMode::from_octal("not-a-mode").is_err());
    }

    #[test]
    fn allows_checks_classes_independently() {
        let mode = FileMode::new(0o750);
        assert!(mode.allows(AccessClass::Owner, Permission::Read));
        assert!(mode.allows(AccessClass::Owner, Permission::Execute));
        assert!(mode.allows(AccessClass::Group, Permission::Read));
        assert!(!mode.allows(AccessClass::Group, Permission::Write));
        assert!(mode.allows(AccessClass::Group, Permission::Execute));
        assert!(!mode.allows(AccessClass::Other, Permission::Read));
        assert_eq!(mode.class_bits(AccessClass::Owner), 0o7);
        assert_eq!(mode.class_bits(AccessClass::Group), 0o5);
        assert_eq!(mode.class_bits(AccessClass::Other), 0);
    }

    #[test]
    fn special_bits_are_preserved_but_outside_permissions() {
        let mode = FileMode::new(0o1777);
        assert!(mode.is_sticky());
        assert!(mode.allows(AccessClass::Other, Permission::Write));
    }

    #[test]
    fn unknown_bits_are_masked() {
        assert_eq!(FileMode::new(0o77777).bits(), 0o7777);
    }
}
