# Embedding VCE

The `vce` crate is the supported boundary for applications built with VCE.
An application should depend on this crate—not on the workspace's `os`,
`shell`, or `engine` implementation crates.

```toml
[dependencies]
vce = "0.1"
```

VCE owns machine mechanics. The embedding application owns its product rules.
For example, a cyber-range may generate a scenario and decide that a firewall
starts disabled; VCE boots the machine, changes the real UFW files, executes
the shell, emits state events, and lets the range inspect the resulting state.

## Boot a machine

```rust
use vce::{Machine, OsKind, Timestamp};

fn main() -> Result<(), vce::MachineError> {
let machine = Machine::builder(OsKind::Linux)
    .username("admin")
    .hostname("training-host")
    .boot_time(Timestamp::from_nanos(1_700_000_000_000_000_000))
    .build()?;
Ok(())
}
```

`Machine` owns the booted OS and keeps it alive across any number of shell
sessions. The builder is deterministic: its defaults are `demo`, `vce`, and
the virtual epoch, and applications can set each value explicitly.

## Configure the OS

Configuration is privileged machine construction. It performs changes through
the same commands and authoritative paths that ordinary sessions use.

```rust
use vce::{FileMode, Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
let machine = Machine::builder(OsKind::Linux).build()?;
let configuration = machine.configuration();

configuration.write_file(
    "/etc/example.conf",
    b"enabled=yes\n",
    FileMode::FILE_644,
)?;

let result = configuration.run("ufw enable")?;
assert!(result.success());

let mut root = configuration.session()?;
root.execute("groupadd operators")?;
root.execute("useradd -m -g operators analyst")?;
Ok(())
}
```

`write_file`, `append_file`, and `set_mode` are Unix configuration operations;
they write actual virtual files with Unix ownership and modes. `run` and
`session` use Bash on Linux, Zsh on macOS, and an Administrator PowerShell on
Windows, so registry, service, firewall, account, and package commands retain
their OS-specific semantics.

The application may randomize or load its own scenario before calling these
operations. VCE does not own scenario generation.

## Open a user session

```rust
use vce::{Machine, OsKind, ShellChoice};

fn main() -> Result<(), vce::MachineError> {
let machine = Machine::builder(OsKind::Linux).build()?;
let mut session = machine.session(Some(ShellChoice::Bash))?;

let first = session.execute("cd /etc")?;
assert!(first.success());

let second = session.execute("pwd")?;
assert_eq!(second.stdout_text(), "/etc\n");
Ok(())
}
```

A `Session` is persistent. Working directory, environment, shell state,
background work, and OS mutations survive between calls. `execute` captures
raw stdout and stderr bytes plus the exit status. `execute_with_input` supplies
stdin to commands such as `sudo -S`, `cat`, or an interactive prompt used in
line-oriented mode.

Use `Machine::login` when the username, password, or shell is selected by the
application. Authentication is real VCE OS authentication and records the
login attempt.

## Inspect state

For common file checks, use the machine facade:

```rust
use vce::{Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
let machine = Machine::builder(OsKind::Linux).build()?;
let config = machine.read_file("/etc/ufw/ufw.conf")?;
assert!(config.is_some());
assert!(machine.path_exists("/var/lib/dpkg/status"));
Ok(())
}
```

`Machine::engine` exposes the generic object API for applications that need
metadata, object identity, detached namespaces, or exact event correlation.
The relevant Engine types are re-exported by `vce`, so an embedding application
still needs only one dependency. Generic Engine writes are deliberately
low-level; use OS commands or `Configuration` when a change has OS semantics.

## Observe changes

Engine mutations dispatch events synchronously. A callback sees committed
state before the mutating command returns.

```rust
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use vce::{EventType, Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
let machine = Machine::builder(OsKind::Linux).build()?;
let writes = Arc::new(AtomicUsize::new(0));
let observed = Arc::clone(&writes);

let subscription = machine.subscribe(EventType::ObjectWritten, move |_event| {
    observed.fetch_add(1, Ordering::Relaxed);
});

machine.configuration().run("ufw enable")?;
assert!(writes.load(Ordering::Relaxed) > 0);
machine.unsubscribe(subscription);
Ok(())
}
```

Callbacks may re-enter the machine's Engine. They should remain short; an
application can hand expensive work to its own executor.

## Virtual time

`Machine::time` reads the deterministic clock and `Machine::advance_time`
moves it forward. File timestamps, process start times, logs, and commands all
observe the same clock.

## API stability

The supported application boundary is the public surface of the `vce` crate.
The layer crates remain independently documented because they implement the
architecture, but external VCE applications should not couple themselves to
their module layout. New application capabilities belong on `Machine`,
`Configuration`, `Session`, or another VCE-owned facade.
