# AGENTS.md

## Project

Virtual Computing Engine (VCE) — a reusable, stateful engine for constructing virtual environments. Its first application is a virtual operating system.

**The architecture is defined in `vce_tech_spec.md`. Read it before writing code. It is the single source of truth.**

Four cooperating layers, in dependency order:

```text
Engine   — generic state substrate (this workspace's crates so far)
  ↑
OS       — gives Engine state meaning, owns real command behavior
  ↑
Shell    — command language, execution coordination
  ↔
Terminal — interactive I/O, screen state
```

The Engine provides generic mechanisms only. It must never know about processes, networking, firewalls, package managers, Linux/macOS/Windows, Bash/Zsh, or any OS-specific concept. The test for an Engine feature: *could an unrelated non-OS application use this?* If not, it belongs in the OS layer.

## Commands — must pass before any change is done

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
```

No unsafe code is permitted in the workspace (`unsafe_code = deny`). All public items must be documented (`missing_docs` is warn-level).

## Layout

```text
crates/engine/     the generic Engine: object identity, metadata, filesystem,
                   detached namespaces, generic authorization, events
crates/os/         the OS layer: Unix/Linux/macOS/Windows foundations, users,
                   groups, credentials, authorization policy, environment,
                   boot filesystem layouts
crates/shell/      the Shell layer: bash grammar (brush-parser) + execution
crates/terminal/   the Terminal layer: screen model, ANSI, key events
crates/vce/        the application: a playable virtual machine (`vce`)
```

## Naming

The project as a whole is **VCE** (Virtual Computing Engine). The Engine layer
crate is named `engine`; the layer crates are `os`, `shell`, and `terminal`.
`crates/vce` is the in-repo application (the playable VM); other applications
built on top of VCE live outside the workspace.

## Conventions

- No magic values; name and document constants.
- Follow DRY structurally, not just cosmetically.
- Engine state mutations commit atomically, then synchronously dispatch their event chain (spec §12). Listeners may re-enter the Engine.
- Time is virtual: a `VirtualClock` frozen until explicitly advanced. Determinism is a feature.
- Host identity exemption: the virtual machine's default user name and host name mirror the host machine (`HostIdentity::from_host`). This is cosmetic identity only — the rule against host dependence (spec §48) concerns host state; identity names do not make the virtual environment host-dependent. Deterministic scenarios pass an explicit identity (`Linux::with_identity` etc.).
- This is a long-lived project: public APIs are documented, tested, and changed deliberately.