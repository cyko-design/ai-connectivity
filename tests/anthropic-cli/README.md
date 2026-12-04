# Synthetic CLI subprocess fixture

This locally compiled Rust example is **not Claude Code**. It performs no authentication, network request, inference, tool invocation or child spawning. It uses a private synthetic JSON protocol with exactly one accepted argument, `--synthetic-json-v1`.

Using the existing pinned Rust toolchain and lockfile:

```sh
cargo build --offline --locked --manifest-path src-tauri/Cargo.toml --example synthetic-claude-cli --features anthropic-cli-fixture
cargo test --offline --locked --manifest-path src-tauri/Cargo.toml --features anthropic-cli-fixture anthropic_cli::
```

Build the example before the opt-in tests. Tests read only `src-tauri/target/debug/examples/synthetic-claude-cli`, check its manufactured marker and copy it into a new private test directory. They do not search PATH, query a CLI version, look at vendor directories or inspect any real executable/credential. The normal application has no active adapter constructor or command; default features do not enable these tests, and the example is not bundled in the app.

The adapter accepts only its exact registered executable path and verifies file identity, permissions and SHA-256 before launch and again before writing bounded stdin. Requests are typed, limited and explicitly synthetic; arbitrary argv is not accepted. All prompt text is data, never a shell command. Each child gets an empty environment plus two manufactured fixture variables and a new private working directory. No HOME override, subscription token or API credential is provided.

Tests cover five distinct specialist processes, request attribution, malformed output, extra fields, nonzero exit, bounded stdout/stderr, timeout, cancellation, no-permission and unsupported requests, substituted/tampered/symlinked executables, missing execute permission, shell metacharacters and the five-process admission limit. Owned children are killed when required and waited/reaped; reader threads finish before return and working directories are removed. Native counters verify that starts match reaps and active slots return to zero. Synthetic usage is labeled explicitly, without a dollar charge or invoice.

This is procedural test isolation, not a hostile-process sandbox or a proven atomic executable-pinning mechanism. Path validation/spawn races, malicious descendants, process-tree cancellation and real CLI configuration/permissions remain unverified. The fixture never spawns descendants. No real CLI invocation flags or subscription workflow are approved by this example. See the Batch 23 foundation notes and provider feasibility gates. Batch 24 reviews and locally checkpoints this synthetic implementation; see the foundation notes for validation evidence and remaining gates.
