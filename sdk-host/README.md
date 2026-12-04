# Disabled synthetic Node SDK host

The default Node-only host remains a dependency-injected **synthetic contract**, with no live provider connection. Batch 27 adds an explicit permission-restricted offline test path through the actual pinned Pi SDK. The host module is outside `src/`, has no renderer imports, opens no transport/listener and never starts a subprocess itself. The native bridge described below owns the fixed worker process and development-only desktop IPC. The default factory rejects before inspecting a runtime. Only explicit owner-controlled test construction enables an injected fixture. Actual SDK use is limited to the guarded offline factory and runner below; do not enable browser sign-in or a real provider.

Use an existing Node 22.19+ (22.x) or Node 24.x runtime:

```sh
node --test sdk-host/host.test.mjs
```

The host's separate private package declares Node `>=22.19.0 <23 || >=24.0.0 <25` and pins its SDK dependencies explicitly. The frontend's existing Node 22 manifest/lockfile remain intact. The host now pins Pi coding-agent and Pi AI 1.6.1 in its own package/lockfile. The normal host does not load them; the offline factory dynamically imports them only after its safety checks. No real OAuth endpoint, provider client operation or personal credential store is used.

`createSyntheticHost` binds one of the existing catalog's four `adapter` identities for its lifetime. Tests supply `login(provider, kind, interaction)`, `getAvailable`, `getModel` and `completeSimple` equivalents, inspired by the inspected `ModelRuntime` API. The other three methods are fixture contracts for isolation testing; this does not route official SIWC through Pi or replace existing native SIWC/API-key boundaries. The historical synthetic Claude CLI remains separate.

Authentication accepts only account labels and a synthetic permission boolean, never keys/codes/tokens. The injected login returns an identity/permission receipt with no credential material. Any attempt to open an interactive prompt/notification fails. Session references are random opaque identifiers held only in this host's memory. They are not proof of a provider identity or a subscription grant.

A run validates the selected method, account, issued session and existing provider fixture model, then calls five independently attributed specialist requests. Requests/results are bounded, unknown fields and tool/non-stop outputs fail, and model/runtime errors are sanitised. Results carry `synthetic_fixture`, `liveEnabled: false`, and unknown monetary cost (`null`). There is no fallback, live model discovery, filesystem/configuration discovery or account billing.

Cancellation, timeout, sibling failures and sign-out abort injected calls; generation checks reject late sign-in/results. Tests verify cleanup for cooperative fixtures and prevent duplicate runs. Promise cancellation does not prove termination of a hostile/non-cooperative real SDK, network socket, callback server or subprocess. There is no OS sandbox, durable store, IPC protocol or production worker lifecycle in this batch.

Internal development notes and raw diagnostic reports are intentionally excluded from this source distribution. The instructions here describe the synthetic interfaces, not a supported installation or live-provider workflow. Live SDK/provider activation, secure credentials, signing, runtime validation, dependency licensing and provider permission remain separate gates. Node 24's macOS 13.5 floor does not satisfy the application's macOS 13.0 target; neither SDK nor target-OS compatibility follows from package metadata alone.

Batch 26 verifies this host on existing Node 22.23.5 and Node 24.22.3, without installing a runtime. Recommend evaluating pinned Node 22.23.5 for a future Pi-only host to preserve macOS 13.0: the selected Node 22 release documents a binary floor of macOS 11.0 and Pi 1.6.1 declares Node >=22.19.0. This does not establish that Pi or its dependencies work on macOS 13.0 or Apple Silicon; the reference application itself still requires Node >=24. Batch 27 additionally validates actual SDK orchestration offline; real provider behaviour and macOS 13.0/Apple Silicon execution remain unverified. The earlier Node 24-only requirement is superseded for this synthetic host.

## Actual Pi SDK offline integration — Batch 27

Pinned dependencies are `@earendil-works/pi-coding-agent@1.6.1` and its matching `@earendil-works/pi-ai@1.6.1` interface. `package-lock.json` locks 123 package records. Installation used isolated empty npm configuration/cache with lifecycle scripts, audit and funding calls disabled. For reproduction, use `npm ci --ignore-scripts --no-audit --no-fund` with the same isolated npm configuration; this is an installation command, not authorised provider execution.

Using an existing supported Node executable:

```sh
node --test sdk-host/host.test.mjs
node sdk-host/run-sdk-tests.mjs
```

The second command directly starts the same Node executable in a disposable directory, with a cleared/allowlisted environment, Node permissions allowing file reads only from this host and its private directory, and writes only in that private directory. Child processes, workers, native addons and WASI are not granted. The guard loads before SDK imports and rejects fetch, sockets, HTTP(S), HTTP/2, DNS, datagram and listener entry points. These JavaScript guards are tested defences, not a proven OS network sandbox; arbitrary native code is not authorised. The runner captures bounded output, has a 20-second process timeout and removes its private files on exit. It never invokes a shell, a Pi/Claude CLI, Keychain or a provider endpoint.

`createOfflinePiRuntime` extends `host.mjs`, rather than adding another provider/selector implementation. It defaults to disabled and requires the guarded process. It constructs an actual `ModelRuntime` with `modelsPath: null`, `refreshOnCreate: false`, `allowModelNetwork: false`, `PI_OFFLINE=1`, explicit SDK in-memory credentials and model stores, and a separately named synthetic native provider. No real Anthropic provider is overridden, and its OAuth/inference transport is not invoked. The SDK may evaluate builtin catalog/availability metadata offline within the same guards. Its fake OAuth-shaped credentials are generated only in memory; no token is returned, logged or committed as fixture data.

The actual SDK performs custom-provider registration, synthetic login/storage, catalog lookup, auth resolution, `completeSimple`/stream handling and logout. Only the **custom provider's auth and streamed response generation** are synthetic. The narrow wrapper validates that provider/model before projecting results into the existing Claude subscription fixture contract. Five specialists traverse the actual SDK separately; this verifies offline SDK orchestration, **not Anthropic OAuth, account permission, Claude inference, provider usage or subscription compatibility**.

Host sign-out invalidates the fixture session immediately; the integration test owner must also call the backend's async `dispose()` to exercise SDK logout and remove its in-memory fake credential. Tests assert zero remaining records. Production sign-out/storage/worker teardown is not implemented. No SDK agents, filesystem/bash tools, extensions or MCP servers are started. Installed tool definitions and optional assets are not evidence of enabled tools.

Seven actual-SDK tests pass on existing Intel Node 22.23.5 and 24.22.3 under macOS 15.8.2. Existing 15 contract tests remain separate. No new Node runtime was installed. Actual macOS 13.0 and Apple Silicon execution, native assets, full dependency security/licence review, production transport/protected storage and Anthropic permission remain gates. Historical raw test reports are not included; source availability does not establish a fresh test pass.

## Native private-pipe bridge — Batch 30

`native-worker.mjs` accepts one bounded JSON document on stdin and emits one sanitised result on stdout. It reuses the actual SDK factory and existing host; no network listener or persistent service. Native Rust owns executable/script selection, fixed arguments, permissions/environment, process cancellation/reaping and working-directory cleanup. The worker's test fault field is generated only by native test configuration, never accepted by the renderer command.

```sh
node --test sdk-host/native-worker.test.mjs
```

The same fixed-entry launcher used by the SDK tests runs worker contract cases on existing Node 22/24. The Rust `pi-sdk-fixture` feature adds active native bridge tests; combine it with the prior fixture features for the complete opt-in suite. Tests acquire the Batch 29 socket/process isolation scope. Normal Tauri bootstrap remains default-disabled, with no renderer enable/configure command and no production activation from the feature alone. No live webview round-trip, installed runtime distribution, real OAuth or inference is claimed. Runtime trust, protected storage and production recovery remain unresolved gates.

Batch 31 reviews/checkpoints this native fixture integration. Native completion and acknowledged cancellation now share an atomic job transition; replies must explicitly include `costMicrousd: null`. The normal app still has no enabled runtime configuration, and renderer callers cannot supply one. This source distribution does not include raw validation reports or establish current production/provider/runtime guarantees.

## Development desktop fixtures — Batch 32

The same worker now accepts the four exact catalogue adapters, with no fallback. `claude_pi_sdk` still requires actual Pi SDK diagnostics and an offline synthetic provider; the other three explicitly inject credential-free method contract fixtures into the existing host. Do not interpret the reply's pinned `sdkVersion` as SDK/authentication evidence on those three routes. Result validation binds the selected adapter and all five specialist IDs in Node, native Rust and the frontend. The worker retains bounded private pipes, fixed executable/configuration, offline guard, cleared environment and controlled cleanup.

Normal app launches remain disabled. A source-checkout **Intel debug** build with `pi-sdk-dev-gui` and the exact `--synthetic-analysis` launch argument enables only this synthetic path. Neither a renderer request nor the feature alone enables execution; release and ARM builds ignore this activation route. For a separately authorised local fixture run, build from the source checkout with `cargo build --manifest-path src-tauri/Cargo.toml --features pi-sdk-dev-gui`, then launch the resulting debug executable with `--synthetic-analysis`. This requires a frontend build and the exact reviewed runtime/dependency receipts; missing or invalid receipts must fail closed. No Node/runtime packaging or real provider compatibility is implied.

`sh scripts/build-universal-synthetic.sh` is the source-checkout Universal bundle build entry point. It requires already installed tools and both target libraries. Inspect the newly built executable slices and verify that exact bundle's signature after a separately authorised build. ARM inclusion does not enable the Intel-only fixture or prove ARM/macOS 13.0 runtime compatibility. Raw historical build and desktop reports are intentionally excluded.


## Private native runtime — Batch 36

The development-only native bridge embeds `runtime-manifest.json` and stages a complete verified copy of the pinned Intel Node 22.23.5, five host launch files and all 123 SDK packages. It executes copied paths only. Source dependency additions, substitutions, missing files and symlinks fail closed; source npm bookkeeping/CLI aliases are not copied. Private files are read-only by mode, but their 0700 directories remain owner-writable. Repeated inventory/hash checks do not eliminate same-user path races or authenticate publishers.

From the POC root, `python3 scripts/pin-synthetic-runtime.py --check` reproduces the index using existing cached archive receipts without installation/import or network. An explicit `--write` is maintenance only; it requires unchanged reviewed Node/host receipts and all archive/installed-byte checks, followed by source review/rebuild. It is not a renderer command or an automatic update path.

The runtime manifest records integrity expectations, not authenticated publisher provenance or OS containment. Historical runtime diagnostics are intentionally excluded. No real provider permission, production signing, macOS 13.0 or Apple Silicon runtime support is established by this source distribution.
