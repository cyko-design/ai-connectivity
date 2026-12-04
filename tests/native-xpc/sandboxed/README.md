# Gate A native sandbox feasibility fixture

Default is inert: `python3 tests/native-xpc/sandboxed/run.py`.
The separately approved execution is `python3 tests/native-xpc/sandboxed/run.py --execute-gate-a`.
Use existing installed macOS tools as an ordinary user. No Node/Pi/Rust broker execution,
provider access, Keychain API, personal signing identity, global service or production app change.

The runner compiles Intel/ARM native client, service and child, merges Universal binaries,
then ad-hoc signs them with hardened runtime. Only the XPC service receives an entitlement:
`com.apple.security.app-sandbox=true`. Child and client receive none. Existing `../Common.swift`
supplies the bounded XPC protocol; the separate unsandboxed fixture remains independent.

The revised service sets `NSXPCConnection.setCodeSigningRequirement` on each accepted connection
before resume. Its own signed resources contain the exact identifier and both architecture
CodeDirectory hashes of a separately signed `Peer` executable. A fixed `Client` launcher
executes that peer; signing the enclosing app last does not change the peer's hashes. The
builder verifies that invariant. The service never reads the enclosing app. The peer verifies
the exact nested service code before resuming its connection. Missing/invalid hash policies
fail closed; no identifier-only fallback or caller-supplied identity is accepted. The macOS 13
listener-wide method is unsuitable for `serviceListener`, as the installed SDK explicitly
limits it to anonymous/Mach-service listeners. It is **local fixture authority**, not authenticated publisher
trust or protection against same-user mutation of the test package.

Native `open`, IPv4/IPv6 `connect`, UDP `sendto` and server `bind` probes use only a disposable
outside sentinel and runner-owned loopback endpoints. Unsandboxed client positive controls
must succeed and be observed at the endpoints. Service and native-child failures must be
EPERM/EACCES, not missing files or refused connections. Network observation must remain zero
after the controls. A writable service workspace is a positive container control, not a grant
to arbitrary files. Ambient container/system resources are not claimed inaccessible.

Exact fresh service-container identifiers are collision-checked without enumeration. A service
ownership marker and recorded path identities are required for cleanup; uncertain containers
are retained and reported, with no unrelated deletion or PID signalling. Test processes have
hard lifetimes. The runner stops on its first failed OS case without changing entitlements,
launch policy or signing privileges. No Node or runtime signing/pins are included in Gate A.

`python3 tests/native-xpc/sandboxed/test_driver.py` runs guard tests without OS activation.

## Local reports and validation boundaries

Raw diagnostic JSON reports and internal development notes are intentionally excluded from
this source distribution. A separately authorised `--execute-gate-a` run produces a new
local report containing outcomes, source hashes, executable slices, entitlement inspections
and cleanup status. Historical result files are not supplied and are not prerequisites for
reading this fixture. Source availability does not establish a fresh OS test pass.

The test matrix covers valid peers, wrong service identity, same-identifier/different-code
peers, malformed/unsupported/oversized frames, wrong run identifiers, Boolean versions,
duplicate jobs, interruption before a job and closed sessions. Hash-policy negative controls
must reject invalid policies. Filesystem and network-denial probes must run in both the
service and its unentitled native child, with successful unsandboxed positive controls.
A failed bootstrap or signature preflight blocks later denial claims; zero network
observations without those controls is not evidence of enforced denial.

Both architecture slices and signatures must be inspected on the actual disposable bundle.
Compilation does not verify Apple Silicon or macOS 13.0 execution. No local fixture result
establishes production publisher trust, same-user tamper resistance, protected ownership,
Keychain isolation, mid-job crash recovery or Node/Pi containment. Node/Pi execution is
outside Gate A. Production activation and redistribution remain NO-GO; additional runtime
experiments require separate approval rather than extra entitlements or weaker checks.

Keep newly generated diagnostic reports local and out of any source export. Cleanup must
account for every owned process, socket, app root and container; uncertain ownership must
remain reported rather than authorising deletion. Do not modify security policy to make a
failed case pass.
