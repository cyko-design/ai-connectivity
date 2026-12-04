# Disposable macOS XPC fixture

Test-only; no application endpoint or Keychain transport. Default execution is disabled:

```sh
python3 tests/native-xpc/run.py
```

The explicit opt-in command, requiring separate local execution approval, is:

```sh
python3 tests/native-xpc/run.py --execute-disposable-xpc
```

Requires unprivileged macOS 13+, local Xcode/Swift and the existing pinned Rust toolchain/dependencies. No installation or download is performed. The runner builds an opt-in Rust test bridge with `native-xpc-fixture`, compiles the Swift client/service, and constructs private temporary app/XPC bundles with fresh per-case identifiers. It uses ad-hoc signing only. It does not use `open`, `launchctl`, LaunchAgents, persistent registration, production entitlements, signing credentials, provider requests or Keychain APIs.

Native code requirements match disposable identifiers, not a trusted developer/team/certificate. The private embedded service sets its accepted connection's requirement before resume; the client sets the service requirement. The SDK forbids listener-level requirements on `serviceListener`, so that API is not used. An authority-free probe is completed before the client sends a broker request. The Rust bridge continues to use mocked identity/account grants and RAM Keychain effects; it never claims OS verification in its reply.

Raw diagnostic reports, including `batch20-results.json`, are intentionally excluded from this source distribution. A separately authorised runner execution writes a new local report; do not treat an absent historical report as included evidence or a current pass. Fixture hashes describe compiled binaries before per-case bundle signing. Generic native error 4097 alone cannot attribute rejection to a particular security check. The missing-verification case is a local guard, not an OS verdict. These tests do not establish production signing eligibility or protected recovery/anti-rollback.

Cleanup closes Rust input, revokes synthetic grants, and inspects only PIDs emitted by the owned fixture. It signals a process only after checking its current executable against the registered fixture path; absent/terminal processes are rechecked without unsafe PID assumptions. Permission failure or unverifiable live state fails closed. Each service has a 15-second hard lifetime. Registered temporary bundles, module caches and synthetic files are removed; OS-managed caches/logs are outside this cleanup claim.

Mock-only driver guards can run without XPC activation:

```sh
python3 -m unittest discover -s tests/native-xpc -p test_driver.py -v
```

The fixture is isolated by temporary resources, minimal child environments and ordinary-user execution; it is not a demonstrated hostile-process sandbox. Apple Silicon execution, older macOS runtime coverage, production XPC lifecycle and all real Keychain/provider integration remain unverified. Internal checkpoint notes are intentionally excluded. Reproducing a local result requires a separately authorised execution; no current OS test pass is claimed here.
