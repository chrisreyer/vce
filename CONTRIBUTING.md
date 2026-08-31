# Contributing to VCE

VCE accepts changes that expand or repair the observable behavior of its
operating systems without splitting a fact across competing sources of truth.

## Governing invariant

If state has a canonical on-machine location in the real OS, store it there and
make every related command read and write it there. Do not add a detached cache,
registry, or marker for convenience.

Detached engine namespaces are only appropriate when the real fact is not
stored on the machine, including live processes, kernel network state, and
remote package catalogs.

For a new command or feature:

1. Identify the real operating system's authoritative state.
2. Materialize that state in the correct filesystem or registry location.
3. Implement the command as a view or transition over that state.
4. Test convergence through at least two observation paths when possible. For
   example, install with a package manager, inspect the files, launch the
   application, observe it with `ps`, and end it with `kill`.
5. Leave unsupported behavior explicit. Do not make output appear correct when
   the underlying state transition does not exist.

## Verification

All changes must pass the complete local gate:

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps
cargo build --workspace --release
```

Registry publication is deliberately ordered because the public `vce` facade
is built from four namespaced layer crates: `vce-engine`, `vce-terminal`,
`vce-os`, and `vce-shell`. Maintainers publish them through the manual
**Publish crates** workflow. A `vMAJOR.MINOR.PATCH` tag builds all supported
binary archives and creates the matching GitHub release automatically.

Tests should assert authoritative state as well as command output. A green
snapshot of text alone does not establish OS coherence.

## Scope and review

Keep each change centered on one semantic slice. Ground OS-specific behavior in
the real platform's documented paths and contracts, and include those sources
in the pull request. A clean replacement is preferred when an existing design
stores the same fact twice.

By contributing, you agree that your contribution may be licensed under the
project's Apache-2.0 OR MIT terms.
