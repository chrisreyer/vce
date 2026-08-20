# Virtual Computing Engine — Final Architecture and Technical Specification

## 1. Purpose

The project is a reusable, stateful engine for constructing virtual environments.

Its first major application is a virtual operating-system environment that should feel, from the user's perspective, like using a real operating system and terminal.

The project does not attempt to emulate physical computer hardware. It does not need to emulate CPUs, disks, real packets, a real host firewall, or the internal implementation of every application.

Instead, it models the **state, interfaces, and observable behavior** required for a virtual environment to behave naturally.

The guiding principle is:

> **The virtual world is stateful, and behavior operates on that state. Nothing observable should be produced by scripted or hardcoded responses when it can instead be derived from actual state and actual command behavior.**

For example:

```text
$ ls
```

must resolve and execute a real `ls` implementation against the virtual filesystem.

Likewise:

```text
$ apt install foo
```

must actually change the virtual environment so that the newly installed state can subsequently be observed by other commands.

The architecture is:

```text
┌────────────────────────────────────────────┐
│                  TERMINAL                  │
│ keyboard / screen / TTY / scrollback      │
└──────────────────────┬─────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────┐
│                    SHELL                   │
│ Bash / Zsh / Fish / PowerShell / cmd ...  │
└──────────────────────┬─────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────┐
│                     OS                    │
│ macOS / Linux / Windows / Ubuntu / etc.   │
└──────────────────────┬─────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────┐
│                   ENGINE                  │
│ generic objects / state / filesystem /    │
│ metadata / permissions / events / I/O     │
└────────────────────────────────────────────┘
```

The Terminal is an interactive environment used by the Shell and interactive programs. It is not a replacement for the Shell, OS, or Engine.

---

# 2. Core Architectural Principles

The following principles are normative and should be treated as architectural guardrails.

## 2.1 The Engine is generic

The Engine provides mechanisms, not operating-system semantics.

It may know about:

```text
Objects
Files
Directories
Paths
Metadata
Principals/actors
Object ownership references
Generic authorization mechanisms
References
Detached objects
Events
Subscriptions
Generic I/O
State mutation
State querying
Serialization
```

It must not know about:

```text
Processes
Networking
Firewalls
Package managers
Services
Linux
macOS
Windows
Bash
Zsh
APT
Homebrew
systemd
launchd
UFW
TCP
UDP
HTTP
```

unless a future design review determines that a concept is genuinely a reusable engine primitive.

The test for a proposed Engine feature is:

> Could this mechanism reasonably be used by an unrelated application that is not an operating system?

If yes, it may belong in the Engine.

If its meaning exists only because the project is modeling an operating system, it belongs above the Engine.

---

## 2.2 The OS gives meaning to generic state

The OS constructs an operating-system environment using Engine primitives.

The OS determines that certain objects mean things such as:

```text
this namespace represents processes
this namespace represents network state
this object represents a package
this file represents an executable
this metadata represents a system service
```

The Engine does not know those meanings.

For example:

```text
Detached Engine object:
    processes/
```

may mean "process-state namespace" to macOS.

To the Engine it is simply:

```text
Directory
```

with children and metadata.

---

## 2.3 Commands perform real behavior

Commands are actual implementations.

They are not output scripts.

A command should observe or mutate state.

Conceptually:

```text
Command:
    State → State
```

or:

```text
Command:
    State → Output
```

or both.

Examples:

```text
ls:
    reads state

mkdir:
    changes state

chmod:
    changes state

ps:
    reads OS-defined process state

kill:
    changes OS-defined runtime/process state

apt install:
    changes package/filesystem/configuration state
```

---

## 2.4 The Shell behaves like a real shell

Shells are not special command routers.

They implement shell semantics such as:

```text
parsing
expansion
aliases
functions
builtins
PATH lookup
command hashing where applicable
history
completion
redirection
pipes
job control
scripts
```

An OS-specific command should become available because the OS/software environment makes it available, not because the shell contains a special case for that command.

---

## 2.5 The Terminal behaves like a real terminal

The Terminal is more than `std::cin` and `std::cout`.

It must model:

```text
keyboard input
screen state
cursor
scrollback
alternate screen
raw/canonical input
terminal output
ANSI/VT-style control sequences
terminal dimensions
resize
```

This is required for applications such as:

```text
man
less
nano
vim
top
interactive installers
```

---

# 3. Layer Relationships

The architectural dependency direction is:

```text
Engine
  ↑
OS
  ↑
Shell
  ↔
Terminal
```

The Shell and interactive applications consume the Terminal's input/output facilities.

The OS owns operating-system behavior.

The Engine provides generic mechanisms.

A lower layer must not acquire accidental knowledge of higher-layer concepts.

---

# 4. Engine

## 4.1 Responsibilities

The Engine provides:

```text
object identity
object lifetime
object relationships
files
directories
filesystem trees
detached namespaces
paths
metadata
generic authorization mechanisms
principal/actor references
references
events
event subscriptions
generic input/output primitives
state mutation/query
optional serialization
```

The Engine is intentionally reusable outside this project.

Potential future applications include:

```text
operating systems
games
simulations
editors
databases
virtual worlds
other stateful systems
```

---

# 5. Engine Object Model

Every Engine object has identity independent of its filesystem path.

Conceptually:

```text
class Object
{
public:
    ObjectId id;
    Metadata metadata;

    virtual ~Object() = default;
};
```

Filesystem objects may use:

```text
class File : public Object
{
    ...
};

class Directory : public Object
{
    ...
};
```

The exact ownership model may use inheritance, composition, traits, or another design.

The critical invariant is:

> Object identity is independent of object location.

Example:

```text
Object ID: 1234
Path: /usr/bin/ls
```

After:

```text
mv /usr/bin/ls /home/rey/ls
```

the object remains:

```text
Object ID: 1234
Path: /home/rey/ls
```

This supports:

```text
events
references
logging
executable bindings
runtime references
serialization
```

---

# 6. Filesystem

The Engine provides a generic filesystem.

Example:

```text
/
├── Users/
├── Applications/
├── System/
├── usr/
├── bin/
└── ...
```

Generic operations include:

```text
create
read
write
append
move
copy
rename
delete
list
resolve
stat/query metadata
change permissions
change owner
change group
```

The Engine must not hardcode OS-specific paths or behaviors.

It must not contain logic such as:

```text
if (path == "/proc")
```

or:

```text
if (path == "/System")
```

Those meanings belong to the OS.

---

# 7. Detached Objects and Internal Namespaces

The Engine supports objects that are not attached to the normal filesystem tree.

Example:

```text
Normal filesystem
/
├── Users
├── Applications
└── ...

Detached state
├── namespace A
├── namespace B
└── namespace C
```

Detached objects:

* have normal Engine identity;
* support metadata;
* can contain child objects;
* can emit events;
* can be manipulated through APIs;
* are not visible through normal filesystem traversal unless exposed.

The Engine does not assign semantics to them.

The OS may use detached namespaces for:

```text
process state
network state
service state
package-manager state
launch/service state
runtime state
```

or anything else it requires.

---

# 8. File Metadata

Files support realistic metadata independently of whether their contents are modeled.

Possible fields:

```text
struct FileMetadata
{
    Name name;
    Extension extension;
    FileKind kind;

    uint64_t size;

    Timestamp created;
    Timestamp modified;
    Timestamp accessed;

    std::optional<ActorId> owner;

    AuthorizationData authorization;

    std::optional<std::string> version;
};
```

The exact field names are subject to implementation.

The key constraint is that these fields are **generic**: `owner` is a reference to an Engine principal/actor, and `authorization` is generic authorization data. The Engine must not bake Unix mode bits, UID/GID numbers, or OS-specific user/group identifiers into its metadata model.

The OS interprets those fields and maps them onto its own security model (see Section 10).

Additional metadata should be extensible.

For example:

```text
kind = Bundle
version = 17.2
creator = Apple
application.identifier = ...
```

The Engine stores that information without needing to understand the semantics.

---

# 9. File Contents

A file does not necessarily require full modeled content.

A file may be:

```text
metadata only
```

or:

```text
metadata + real content
```

or another supported representation.

Example:

```text
/Library/Apple/Library/Bundles/InputAlternatives.bundle
```

may contain realistic:

```text
name
kind
size
version
timestamps
owner
group
permissions
```

without implementing the actual bundle contents.

This is intentional.

Content should be modeled when observable behavior requires it.

A text file used by a shell script normally needs real content.

An opaque system binary may only need metadata and execution behavior.

---

# 10. Generic Authorization and the OS Security Model

This boundary is important.

The Engine provides **generic authorization mechanisms** only.

The Engine may understand:

```text
actor/principal
object ownership reference
operation
authorization result
```

The Engine must not bake Unix mode bits, UID/GID numbers, or Linux user databases into the generic Engine.

The OS owns the actual security model:

```text
users
groups
memberships
credentials
password state
authentication
authorization policy
permission representation
sudo/su behavior
effective identity
```

Linux may represent its model using:

```text
UID/GID
mode bits
ACLs
/etc/passwd
/etc/group
shadow-like state
```

macOS uses its own relevant model.

Windows may use:

```text
SIDs
ACLs
DACLs
ACEs
```

Real Linux does not literally store file permissions inside `/etc/passwd`; identity mappings and filesystem security metadata are separate concepts. The virtual OS should model whichever state is necessary to reproduce the target OS.

The Engine enforces generic authorization only.

The OS defines the security policy and consequences.

For example:

```text
Engine:
    Is this actor allowed to delete this object?

OS:
    What are the users and groups?
    What does this permission representation mean?
    What happens if this particular system object is deleted?
```

## 10.1 Authentication

Login/authentication is OS behavior.

Conceptually:

```text
login("rey", password)
→ OS reads authentication state
→ validates credentials
→ creates an authenticated session/credentials
→ Shell runs using those credentials
```

`sudo` must be a real OS command/behavior:

```text
sudo
→ authenticate user if required
→ check OS sudo policy
→ create/elevate command credentials
→ execute target command with those credentials
```

`sudo` must not be implemented as a shell special case or as an `isRoot` flag.

---

# 11. Engine Event System

The event system is a first-class Engine primitive.

Potential events:

```text
ObjectCreated
ObjectRead
ObjectWritten
ObjectMoved
ObjectCopied
ObjectDeleted
MetadataChanged
PermissionsChanged
OwnerChanged
GroupChanged
Attached
Detached
```

Conceptually:

```text
struct ObjectEvent
{
    EventType type;
    ObjectId object;

    std::optional<ObjectId> sourceParent;
    std::optional<ObjectId> destinationParent;

    ActorId actor;
    Timestamp timestamp;

    EventData data;
};
```

The exact structure is subject to implementation.

The event system supports:

```text
subscription
unsubscription
filtering
dispatch
payloads
ordering
```

---

# 12. Event Dispatch Semantics

Engine state mutations are logically atomic with respect to their event chain.

A state-changing operation conceptually behaves as:

```text
mutate state
    ↓
emit event
    ↓
dispatch synchronous listeners
    ↓
event chain completes
    ↓
mutation returns
```

For example:

```text
engine.write(file, data);
```

semantically guarantees:

```text
file state changed
    ↓
ObjectWritten emitted
    ↓
synchronous subscribers observe the completed state
    ↓
callbacks complete
    ↓
write() returns
```

Therefore a listener can deterministically update derived state before the caller proceeds.

Example:

```text
chmod
  ↓
PermissionsChanged
  ↓
Scoring callback
  ↓
score updated
  ↓
chmod returns
```

A later command cannot observe a partially processed synchronous event chain.

---

# 13. Event Concurrency

The Engine's event system and Shell command concurrency are separate concerns.

The Shell may run multiple command invocations concurrently.

That does not make the Engine event system asynchronous by default.

Events are synchronously dispatched as part of a state mutation.

An event listener may explicitly schedule expensive or long-running work onto another task/thread/coroutine.

Example:

```text
onObjectWritten(event)
{
    executor.submit([event]
    {
        expensive_operation();
    });
}
```

Asynchronous behavior is therefore opt-in for the listener rather than an implicit property of Engine events.

---

# 14. Concurrent Engine Access

Because multiple Shell commands may execute concurrently, the Engine must define how concurrent state access is handled.

The implementation must establish one clear state-access model.

Possible designs include:

```text
single Engine mutation thread
serialized mutation queue
internal synchronization
single-owner state with cross-thread requests
```

The exact implementation is not prescribed.

The required semantic property is:

> A logical Engine mutation and its synchronous event chain must be observed as one consistent operation.

There must not be an observable state in which the underlying mutation is only partially applied.

This is an implementation-level concurrency guarantee, not an Engine-level operating-system scheduler.

---

# 15. OS

The OS turns Engine primitives into a virtual operating environment.

Responsibilities include:

```text
filesystem layout
user database
group database
credentials
authentication
authorization policy
permission representation
default accounts
environment
PATH
startup state
commands
executables
applications
package managers
services
internal namespaces
OS-specific rules
OS-specific event reactions
```

---

# 16. OS Runtime

The OS may require runtime machinery for command execution and long-lived behavior.

This runtime is **not part of the generic Engine**.

The OS runtime may handle:

```text
active command invocations
waiting
resuming
stdin
stdout
stderr
pipes
exit status
interrupt/cancellation
terminal ownership
background work
```

The Shell determines how commands are launched and coordinated.

The implementation may use:

```text
threads
thread pools
futures
promises
coroutines
async executors
```

or a combination.

The architecture does not require one particular concurrency mechanism.

The important rule is:

> Runtime execution machinery is separate from the Engine's state model.

---

# 17. OS-Visible Runtime State

The OS may expose runtime state through ordinary Engine objects.

For example:

```text
detached/processes/
├── 1
├── 42
└── 4812
```

Those entries may contain metadata such as:

```text
pid
user
executable
arguments
start time
state
working directory
parent
```

The OS decides what the metadata means.

The Engine only knows that the objects exist.

Commands such as:

```text
ps
kill
top
pgrep
```

can interpret or modify that state.

---

# 18. OS Inheritance

The OS layer should use inheritance where semantics are genuinely shared.

Example:

```text
OperatingSystem
│
├── UnixOS
│   ├── Linux
│   │   ├── Ubuntu
│   │   ├── Debian
│   │   └── Arch
│   │
│   └── MacOS
│
└── Windows
    ├── Windows10
    └── Windows11
```

Shared behavior belongs in the common parent.

Examples of potentially shared Unix behavior:

```text
ls
cat
cp
mv
rm
mkdir
chmod
chown
ps
kill
which
sudo
su
```

Linux can add:

```text
useradd
usermod
apt
systemctl
ufw
```

macOS can add:

```text
dscl
sysadminctl
launchctl
networksetup
brew
```

Windows can have its own command hierarchy.

OS versions should inherit common behavior and provide only the differences they require.

---

# 19. Composition Within the OS

Inheritance should not represent every subsystem.

OS implementations should compose their state/configuration.

For example:

```text
class UnixOS : public OperatingSystem
{
protected:
    Engine::FileSystem filesystem;
    UserDatabase users;
    Environment environment;
    CommandSet commands;
};
```

Composition is preferred for:

```text
filesystem state
user/group state
environment
command sets
package state
internal state
configuration
```

Inheritance is preferred for:

```text
shared semantics
shared command behavior
OS family behavior
OS version behavior
```

---

# 20. Commands

Commands are genuine implementations.

Conceptually:

```text
class Command
{
public:
    virtual ~Command() = default;

    virtual int execute(
        CommandContext& context,
        const Arguments& arguments
    ) = 0;
};
```

A command may belong to:

```text
shell
OS family
OS
third-party software
application
```

Commands perform actual operations against virtual state.

They must not return scripted results unrelated to state.

---

# 21. Executable Files

An external command is represented by an executable filesystem object.

Example:

```text
/bin/ls
   ↓
executable behavior
   ↓
Unix::Command::LS
```

The executable object may carry or reference the behavior it invokes.

The exact representation does not need to be a literal raw function pointer. It may be a safe reference, callable object, runtime binding, or another implementation.

The essential semantic requirement is:

> When the shell executes the executable file, that file resolves to the command behavior that implements it.

The shell does not need to know the implementation type.

---

# 22. Executable Movement

Executable behavior is not fundamentally identified by its path.

For:

```text
/bin/ls
```

moving it:

```text
mv /bin/ls /home/rey/ls
```

preserves its executable behavior.

Therefore:

```text
/home/rey/ls
```

can still invoke the same `ls` implementation.

Whether it can be invoked simply as:

```text
ls
```

depends on normal shell command-resolution and PATH behavior.

---

# 23. Executable Resolution

Not every executable must use exactly the same resolution mechanism.

The OS may support multiple forms of executable resolution.

Potential order:

```text
filesystem executable with direct behavior binding
        ↓
interpreter/shebang resolution
        ↓
OS/application-specific executable resolution
        ↓
unsupported
```

For example:

```text
/bin/ls
```

may directly bind to:

```text
Unix::Command::LS
```

while:

```text
script.sh
```

may contain:

```text
#!/bin/zsh
```

and therefore resolve through Zsh.

The system must not require a single universal mechanism for every executable type.

---

# 24. Shell

The Shell implements an actual shell language.

Examples:

```text
Bash
Zsh
Fish
PowerShell
cmd
```

Responsibilities:

```text
lexing
parsing
expansion
globbing
aliases
functions
builtins
PATH lookup
command hashing where appropriate
history
completion
redirection
pipes
job control
scripts
```

The project should leverage existing parser/runtime libraries where appropriate rather than assuming that every shell parser must be written from scratch.

The architecture must nevertheless preserve the semantic requirements of the shell being implemented.

---

# 25. Shell Builtins

Builtins can participate in the same conceptual command-resolution model.

Examples:

```text
cd
export
alias
history
jobs
fg
bg
```

A shell may resolve:

```text
alias
function
builtin
external executable
```

according to its actual semantics.

For example:

```text
cd
   ↓
Zsh builtin
```

while:

```text
ls
   ↓
PATH lookup
   ↓
/bin/ls
   ↓
executable behavior
```

---

# 26. Shell and OS Portability

Shell implementations should be reusable across compatible OSes.

For example:

```text
MacOS + Zsh
Linux + Zsh
```

should use the same Zsh implementation wherever semantics are shared.

The OS provides:

```text
filesystem
PATH
environment
users
permissions
available executables
```

The Shell provides:

```text
shell language
builtins
expansion
history
completion
resolution
```

Changing from:

```text
Zsh → Bash
```

changes shell behavior while preserving OS state.

---

# 27. Shell Command Concurrency

Command concurrency is a Shell/runtime concern.

The Shell may execute several command invocations concurrently.

Examples:

```bash
cat file | grep hello
```

```bash
sleep 10 &
```

```bash
nano file.txt
```

```bash
command1 && command2
```

The Shell may implement this using:

```text
futures
promises
coroutines
tasks
threads
executors
```

The exact mechanism is implementation-defined.

The shell must provide the necessary semantics:

```text
launch
wait
pipeline coordination
background execution
exit status
cancellation/interruption
stdin/stdout/stderr routing
```

The Engine does not need to know that these commands are concurrent.

---

# 28. Pipeline Execution

For:

```bash
cat file.txt | grep hello
```

the Shell parses:

```text
Pipeline
├── cat file.txt
└── grep hello
```

It resolves both commands:

```text
cat → /bin/cat → Unix::Command::Cat
grep → /usr/bin/grep → Unix::Command::Grep
```

It creates a runtime pipe:

```text
cat stdout
    ↓
pipe
    ↓
grep stdin
```

Then it launches the two command invocations according to the Shell's concurrency implementation.

`cat` reads the virtual file through the Engine.

The Engine emits:

```text
ObjectRead
```

`cat` writes into the pipe.

`grep` consumes from the pipe and writes matching lines to the Shell's stdout.

The pipeline finishes when both command invocations have completed and their streams are closed.

The Engine only sees the actual state operations, such as the file read.

---

# 29. Exit Status

Commands return an exit status.

The Shell uses exit status for:

```text
&&
||
if
while
until
scripts
pipelines
```

For example:

```bash
command1 && command2
```

means:

```text
run command1
    ↓
wait
    ↓
if exit status == success
    ↓
run command2
```

Exit status is a Shell/runtime concern.

---

# 30. Scripts

Scripts use the same shell implementation as interactive commands.

A script is not a separate simulation mechanism.

For example:

```sh
#!/bin/zsh

mkdir ~/project
cd ~/project
echo "hello" > file.txt
chmod 755 file.txt
```

is interpreted by Zsh.

Commands operate against the same virtual state as interactive commands.

This ensures consistency between:

```text
interactive command
script command
application-launched command
```

---

# 31. Terminal

The Terminal is the interactive I/O layer.

It provides:

```text
keyboard events
terminal output
screen state
cursor
scrollback
alternate screen
raw/canonical input
ANSI/VT-style control sequences
terminal size
resize events
```

It must not be implemented primarily by repeatedly clearing the host console and reprinting the entire shell.

---

# 32. Terminal Screen Model

The Terminal maintains at least:

```text
main screen buffer
alternate screen buffer
cursor state
scrollback
```

Normal shell use occurs on the main buffer.

Interactive applications may request the alternate buffer.

For:

```text
man ls
```

the flow is:

```text
shell prompt on main screen
    ↓
man launches
    ↓
man enters alternate screen
    ↓
man renders
    ↓
user presses q
    ↓
man exits alternate screen
    ↓
main shell screen restored
```

The previous shell display is therefore preserved without manual redraw hacks.

---

# 33. Terminal Input

Interactive programs require structured key events.

Conceptually:

```text
enum class Key
{
    Character,
    Enter,
    Escape,
    Backspace,
    Tab,

    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,

    Home,
    End,
    Delete,
    PageUp,
    PageDown
};
```

and:

```text
struct KeyEvent
{
    Key key;
    char32_t character;

    bool ctrl;
    bool alt;
    bool shift;
};
```

This supports:

```text
q
Arrow keys
Ctrl+C
Ctrl+O
Ctrl+X
Escape
Backspace
```

and similar interactive input.

---

# 34. Terminal Input Modes

The Terminal supports input modes required by interactive applications.

Normal shells may use line-oriented input.

Interactive programs may use raw/immediate input.

Examples:

```text
Shell:
    line input

man:
    immediate q/arrow/etc.

nano:
    immediate character/key events

vim:
    immediate key sequences
```

The Terminal translates host input into virtual terminal events.

---

# 35. Terminal Output

Programs write to virtual terminal output streams.

The Terminal interprets supported control sequences for:

```text
cursor movement
screen clearing
colors
styles
cursor visibility
alternate screen
```

Programs do not directly manipulate the host UI.

---

# 36. Terminal Resize

The Terminal exposes:

```text
rows
columns
```

and emits resize events.

Interactive programs can respond appropriately.

Examples:

```text
man
less
nano
vim
top
```

---

# 37. Applications

Applications are represented by virtual filesystem objects plus behavior.

For example:

```text
/Applications/Firefox.app
```

can have:

```text
filesystem metadata
application metadata
executable behavior
OS-specific runtime state
```

Launching an application invokes its actual virtual behavior.

A graphical application does not need to implement its real GUI unless that is explicitly required by a later feature.

The OS may create runtime state representing the launched application.

For example:

```text
detached/processes/4812
```

may represent its active runtime state.

---

# 38. Processes as OS State, Not Engine Semantics

The OS may represent running program/application state through Engine objects.

For example:

```text
detached/processes/
├── 4812
├── 4813
└── 4814
```

`ps` reads this state.

`kill` modifies or removes it and coordinates with the Shell/OS runtime when an invocation is actively executing.

The distinction is:

```text
Engine:
    generic objects and state

OS:
    interpretation of certain objects as process state

Shell/runtime:
    active command execution
```

The Engine does not need `Process`, `ProcessManager`, or `Scheduler` concepts. They must not be added unless a later design review establishes an actual generic need.

---

# 39. Runtime State Versus Observable State

A running command may have two forms of representation:

```text
runtime:
    actual active command invocation

OS-visible state:
    Engine objects/metadata representing that invocation
```

These need not be the same object.

For example:

```text
Shell runtime task
    ↕
OS process-state object
```

The runtime task exists to actually perform work.

The Engine object exists because the OS wants observable state that commands such as `ps` can inspect.

This separation preserves the Engine architecture while still allowing real command execution.

---

# 40. Networking

Networking is an OS-layer state model.

The OS may represent:

```text
interfaces
addresses
routes
connections
DNS configuration
```

through Engine objects.

Commands can observe or modify that state.

Examples:

```text
ifconfig
ip
route
netstat
networksetup
```

No host-level networking is required unless an explicit feature needs it.

---

# 41. Firewalls

Firewall state also belongs above the Engine.

The OS may represent:

```text
enabled state
rules
ports
protocols
profiles
interfaces
ordering
```

Commands operate on that state.

Examples:

```text
ufw
pfctl
firewall-cmd
```

The Engine contains no `Firewall` concept.

---

# 42. Package Managers

Package managers operate as actual command implementations.

Examples:

```text
apt
brew
dnf
pacman
winget
```

Package installation should model the resulting state rather than requiring the implementation of every real package-distribution format.

A package definition may declaratively specify:

```text
files
paths
permissions
owners
groups
timestamps
metadata
executable bindings
configuration changes
```

The package manager materializes that state.

For example:

```text
apt install curl
    ↓
package definition for curl
    ↓
create the required virtual files
    ↓
apply metadata
    ↓
bind executable behaviors
    ↓
update package state
```

Real `.deb`, `.pkg`, or other archive parsing can be implemented later if desired, but is not a requirement of the core architecture.

---

# 43. Package Manager Internal State

Package managers may maintain detached namespaces containing state such as:

```text
installed packages
versions
source repositories
package records
installation metadata
```

The Engine does not know that these objects represent package management.

The package manager does.

---

# 44. Logging and Auditing

Logging should build on Engine events rather than requiring every command to manually log its actions.

Example:

```text
Engine
  ↓
ObjectRead
  ↓
Audit logger
  ↓
virtual log file
```

Potential consumers include:

```text
audit systems
debuggers
security monitoring
UIs
file watchers
automation
plugins
scoring systems
```

All may independently observe the same Engine event stream.

---

# 45. Example Event Chain

Suppose `nano` saves `file.txt`.

The command does:

```text
engine.write(file, newContents);
```

The Engine performs:

```text
update file contents
    ↓
emit ObjectWritten
    ↓
scoring listener executes
    ↓
audit logger executes
    ↓
UI listener executes
    ↓
event chain completes
    ↓
write() returns
```

If a later command immediately runs:

```text
cat SCORING_REPORT
```

the report already reflects the scoring update.

No polling is required.

No race exists between the mutation and synchronous event observers.

---

# 46. OS Event Reactions

The OS may use the event system to implement system-specific rules.

Example:

```text
critical object deleted
    ↓
Engine ObjectDeleted
    ↓
OS event listener
    ↓
OS determines consequence
    ↓
OS state changes
```

Potential consequences:

```text
service failure
configuration failure
system corruption
warning
feature disabling
boot failure
```

The Engine itself does not know that the object was "critical."

---

# 47. Scope-Control Rules

The project must resist implementing physical mechanisms that are not observable or required.

The rule is:

> **Implement state and behavior when something supported by the virtual environment can observe or depend on it.**

Examples:

```text
Firefox renderer
    not observable by current features
    → do not implement

Firefox installation
    observable
    → model it

Firefox launch state
    observable
    → model it

Firefox webpage rendering
    only implement if a supported feature requires it
```

Similarly:

```text
real firewall packet filtering
real network packets
real SSD block allocation
real CPU scheduling
real GUI implementation of every application
```

should not be implemented merely because real computers perform those operations internally.

---

# 48. Explicit Anti-Patterns

The following patterns are prohibited unless a future architectural review explicitly changes the design.

## Hardcoded command output

Do not make commands return fixed responses for known command strings.

## OS-specific logic in Engine

Do not add macOS/Linux/Windows conditionals to generic Engine code.

## Process/Network/Firewall/Scheduler classes in Engine

Do not add OS-semantic managers to the Engine simply because the OS needs them.

This includes process/process-manager/scheduler abstractions, network managers, and firewall managers.

## Shell-specific OS command tables

Do not make Zsh contain special cases such as:

```text
if macOS:
    sysadminctl

if Linux:
    useradd
```

Command availability must emerge from the OS/filesystem/environment.

## Repeated console clearing

Do not implement full-screen applications by destroying and redrawing the host terminal as the primary architecture.

## Separate script execution engine

Scripts must use the same shell runtime as interactive commands.

## Duplicated OS-family commands

If Linux and macOS genuinely share command semantics, reuse the implementation.

## Premature physical simulation

Do not implement internal hardware mechanisms unless supported behavior actually requires them.

## Default host dependence

Do not depend on the host filesystem, host networking, or host processes by default. The virtual environment must be self-contained state unless an explicit feature requires host interaction.

---

# 49. Language and Implementation

The project is implemented in **Rust**.

Rust's ownership and concurrency guarantees are well suited to the Engine's consistency requirements (see Section 14).

The architecture is language-independent in principle, but Rust is the committed implementation language.

Code must pass **strict `cargo clippy`** (warnings treated as errors) and **`cargo fmt`** before being considered complete.

The architecture should not depend on host-language concurrency primitives beyond the Shell/runtime implementation.

---

# 50. Suggested Code Structure

A possible Rust organization:

```text
src/
├── engine/
│   ├── core/
│   │   ├── object.rs
│   │   ├── object_id.rs
│   │   ├── metadata.rs
│   │   └── timestamp.rs
│   │
│   ├── filesystem/
│   │   ├── file.rs
│   │   ├── directory.rs
│   │   ├── filesystem.rs
│   │   ├── path.rs
│   │   └── detached_namespace.rs
│   │
│   ├── security/
│   │   ├── actor.rs
│   │   ├── ownership.rs
│   │   ├── authorization.rs
│   │   └── credential.rs
│   │
│   ├── events/
│   │   ├── event.rs
│   │   ├── event_bus.rs
│   │   ├── event_type.rs
│   │   └── subscription.rs
│   │
│   └── io/
│       ├── input.rs
│       ├── output.rs
│       └── streams.rs
│
├── os/
│   ├── operating_system.rs
│   ├── security/
│   │   ├── user_database.rs
│   │   ├── group_database.rs
│   │   ├── credentials.rs
│   │   └── authentication.rs
│   ├── runtime/
│   │   ├── command_runtime.rs
│   │   ├── pipe.rs
│   │   ├── execution.rs
│   │   └── ...
│   │
│   ├── unix/
│   │   ├── unix_os.rs
│   │   └── commands/
│   │
│   ├── linux/
│   │   ├── linux.rs
│   │   ├── commands/
│   │   ├── ubuntu/
│   │   ├── debian/
│   │   └── ...
│   │
│   ├── macos/
│   │   ├── macos.rs
│   │   └── commands/
│   │
│   └── windows/
│       ├── windows.rs
│       ├── commands/
│       ├── windows10/
│       └── windows11/
│
├── shell/
│   ├── shell.rs
│   ├── runtime/
│   ├── bash/
│   ├── zsh/
│   └── ...
│
└── terminal/
    ├── terminal.rs
    ├── screen_buffer.rs
    ├── alternate_screen.rs
    ├── cursor.rs
    ├── scrollback.rs
    ├── ansi_parser.rs
    ├── input.rs
    ├── key_event.rs
    └── resize_event.rs
```

The exact file layout may evolve, but these ownership boundaries should remain recognizable.

---

# 51. Implementation Order

## Phase 1 — Engine Core

Implement:

```text
Object identity
Metadata
File
Directory
Normal filesystem tree
Detached namespaces
Paths
Move/copy/delete
Generic authorization mechanisms
Principals/actors
```

## Phase 2 — Engine Events

Implement:

```text
create
read
write
move
copy
delete
metadata changes
permission changes
subscriptions
synchronous dispatch
```

## Phase 3 — OS Foundation

Implement:

```text
OperatingSystem
UnixOS
Linux
MacOS
Windows
OS initialization
filesystem initialization
user database
group database
credentials
authentication
environment
PATH
```

## Phase 4 — Commands and Executables

Implement:

```text
Command
CommandContext
Executable
executable behavior binding
exit status
stdin/stdout/stderr
```

## Phase 5 — Shell Runtime

Implement:

```text
command launching
waiting
exit status
redirection
pipes
background commands
cancellation
```

The underlying concurrency mechanism can then be selected and refined.

## Phase 6 — Terminal

Implement:

```text
screen buffer
cursor
keyboard events
ANSI parser
alternate screen
scrollback
raw/canonical modes
resize
```

Build a small interactive TUI spike early to validate:

```text
alternate screen
raw key input
cursor/screen state
resize
restoration of the shell screen
```

before full `man`/`nano` development.

## Phase 7 — Shell

Implement the first concrete shell with:

```text
PATH
external command resolution
builtins
cd
pwd
echo
export
redirection
pipes
scripts
```

Then extend toward:

```text
Bash
Zsh
Fish
```

using appropriate parsing libraries or implementations where practical.

## Phase 8 — Shared OS Commands

Implement:

```text
ls
cat
cp
mv
rm
mkdir
which
ps
kill
chmod
chown
```

## Phase 9 — Interactive Programs

Implement:

```text
man
less
nano
top
other TUIs
```

using the Terminal layer.

## Phase 10 — OS-Specific Commands

Add:

```text
Linux:
    useradd
    systemctl
    apt
    ufw
    ...

macOS:
    dscl
    sysadminctl
    launchctl
    brew
    ...

Windows:
    relevant Windows commands
    ...
```

## Phase 11 — Package Managers and Applications

Implement:

```text
package state
installation manifests
brew
apt
application installation
application launch
runtime state
```

## Phase 12 — Additional OS Behavior

Add additional stateful features only when supported behavior requires them.

---

# 52. Architectural Success Criteria

The architecture is successful when behavior emerges from state and implementations rather than command-name conditionals.

Given:

```text
/bin/ls
```

exists and is executable:

```text
$ which ls
/bin/ls
```

should be produced by real command resolution.

```text
$ ls
```

should execute the actual `ls` implementation.

After:

```text
rm /bin/ls
```

normal lookup should fail.

After:

```text
mv /bin/ls ~/ls
```

the executable should still invoke the same behavior when addressed by its new path.

After a package manager restores it, normal lookup should work again where PATH permits it.

Changing:

```text
Zsh → Bash
```

should preserve the underlying OS state.

Running:

```text
man ls
```

should temporarily switch terminal screen state without destroying shell scrollback/history.

Running:

```text
nano file.txt
```

should allow real key-by-key interaction and cause file mutations through the Engine.

A file mutation should generate synchronous Engine events.

Listeners should observe those events before the corresponding mutation operation returns.

Multiple shell commands may run concurrently without requiring the Engine to understand command/process semantics.

Scripts should execute through the same shell/runtime as interactive commands.

---

# 53. Final Model

The project should ultimately be understood as four cooperating systems:

```text
ENGINE
    Generic state substrate.

OS
    Defines what that state means and supplies real command behavior.

SHELL
    Defines a command language and coordinates command execution.

TERMINAL
    Defines interactive input/output and screen behavior.
```

The crucial distinction is:

```text
Engine state
    ≠
OS semantics
    ≠
Shell execution
    ≠
Terminal presentation
```

A running command may have:

```text
runtime execution state
```

and an OS may represent that activity using:

```text
ordinary Engine objects and metadata
```

without requiring the Engine itself to know what a process is.

A command executable may have:

```text
filesystem identity
    +
actual command behavior
```

without making the shell aware of the implementation type.

A package manager may have:

```text
declarative installation state
```

without requiring the Engine to understand `.deb`, `.pkg`, or other physical package formats.

The Terminal may maintain:

```text
screen state
scrollback
alternate screen
input state
```

without requiring the Shell to implement rendering.

The Engine Event System provides the common observation mechanism connecting these layers without giving the Engine any knowledge of their higher-level meanings.

The final guiding principle is:

> **Build generic mechanisms once, assign semantics at the appropriate layer, and let real state plus real behavior produce the observable result.**

This architecture should remain the foundation as additional operating systems, shell implementations, programs, package managers, applications, and unrelated Engine-based applications are added.
