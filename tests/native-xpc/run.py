#!/usr/bin/env python3
"""Explicit opt-in disposable macOS fixture. No launchctl, installs, credentials or Keychain APIs."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import signal
import subprocess
import tempfile
import time
import uuid

PROJECT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
TERMINAL_STATES = set()

def command(args, timeout=180):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, timeout=timeout)

def executable_path(pid):
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    buf = ctypes.create_string_buffer(4096)
    length = lib.proc_pidpath(pid, buf, len(buf))
    if length > 0:
        return Path(os.fsdecode(buf.value)).resolve()
    for _ in range(10):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            TERMINAL_STATES.add("no_such_process")
            return None
        # A zombie has no executable; a process can also exit between these two queries.
        # Inspect only the registered fixture PID's status, never argv or an inventory.
        status = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "stat="], capture_output=True, text=True, timeout=2)
        if status.returncode == 0 and status.stdout.strip().startswith("Z"):
            TERMINAL_STATES.add("zombie_pending_os_reap")
            return None
        time.sleep(0.05)
    # Never confuse a denied process query with proof that a fixture has exited.
    raise RuntimeError("cannot verify fixture process state; no unproved PID termination")

def stop_owned(pid, expected):
    # A fixture PID alone is not authority to kill a reused/unrelated process.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        path = executable_path(pid)
        if path is None:
            return "already_exited"
        if path != expected.resolve():
            return "different_executable_not_touched"
        os.kill(pid, sig)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if executable_path(pid) != expected.resolve():
                return "terminated_owned_fixture"
            time.sleep(0.02)
    if executable_path(pid) == expected.resolve():
        raise RuntimeError("owned fixture process did not stop")

def bridge_executable():
    result = command(["cargo", "test", "--offline", "--locked", "--manifest-path", PROJECT / "src-tauri/Cargo.toml", "--features", "native-xpc-fixture", "--no-run", "--message-format=json"])
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item.get("profile", {}).get("test") and item.get("executable"):
            path = Path(item["executable"]).resolve()
            if path.is_relative_to((PROJECT / "src-tauri/target").resolve()):
                return path
    raise RuntimeError("test-only bridge executable not found")

def plist(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(value))

def bundle(root, binaries, bridge, scenario):
    case = root / scenario
    case.mkdir(mode=0o700)
    prefix = "design.cyko.ai-poc.disposable.batch20." + uuid.uuid4().hex
    app = case / "Fixture.app"
    service = app / "Contents/XPCServices/Fixture.xpc"
    config = {"serviceID": prefix + ".service", "clientID": prefix + ".client", "bridgeExecutable": str(bridge), "root": str(case)}
    for target, name, kind, identity in [(service, "Service", "XPC!", config["serviceID"]), (app, "Client", "APPL", config["clientID"])]:
        binary = target / "Contents/MacOS" / name
        binary.parent.mkdir(parents=True)
        shutil.copy2(binaries / name, binary)
        (target / "Contents/Resources").mkdir()
        (target / "Contents/Resources/config.json").write_text(json.dumps(config))
        info = {"CFBundleIdentifier": identity, "CFBundleExecutable": name, "CFBundlePackageType": kind, "CFBundleVersion": "1", "LSMinimumSystemVersion": "13.0"}
        if kind == "XPC!":
            info["XPCService"] = {"RunLoopType": "NSRunLoop", "JoinExistingSession": False}
        plist(target / "Contents/Info.plist", info)
        command(["/usr/bin/codesign", "--force", "--sign", "-", "--identifier", identity, target])
    command(["/usr/bin/codesign", "--verify", "--deep", "--strict", app])
    client = app / "Contents/MacOS/Client"
    if scenario == "invalid-peer":
        command(["/usr/bin/codesign", "--force", "--sign", "-", "--identifier", prefix + ".unapproved", app])
    elif scenario == "unsigned-peer":
        command(["/usr/bin/codesign", "--remove-signature", client])
    return case, client, service / "Contents/MacOS/Service"

def run_case(root, binaries, bridge, scenario):
    case, client, service = bundle(root, binaries, bridge, scenario)
    evidence = {"case": scenario, "passed": False}
    try:
        # Same ordinary user. No open/LaunchServices registration and no inherited provider environment.
        result = subprocess.run([str(client), scenario], capture_output=True, text=True, timeout=20,
                                env={"PATH": "/usr/bin:/bin", "TMPDIR": str(case)})
        lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
        observed = json.loads(lines[-1]) if lines else {"outcome": "ClientExited", "returncode": result.returncode}
        if scenario == "interrupted":
            deadline = time.monotonic() + 2
            while not list(case.glob("cleanup-*.json")) and time.monotonic() < deadline:
                time.sleep(0.02)
            receipts = [json.loads(p.read_text()) for p in case.glob("cleanup-*.json")]
            observed["cleanup_grant_revoked"] = any(r.get("grant_revoked") is True for r in receipts)
        expected = {"valid": "Owned", "malformed": "Malformed", "unsupported": "Unsupported", "foreign-account": "Broker(Denied)", "stale": "Broker(Stale)", "missing-verification": "MissingVerificationRejected"}
        if scenario in expected:
            passed = observed.get("outcome") == expected[scenario]
        else:
            passed = observed.get("outcome") == "NativeError"
        if scenario == "valid":
            passed = passed and observed.get("grant_revoked") is True and observed.get("macos_peer_verified") is False
        if scenario == "interrupted":
            passed = passed and observed.get("initial_authorized") is True and observed.get("cleanup_grant_revoked") is True
        if scenario in ("invalid-peer", "unsigned-peer", "wrong-server", "missing-verification"):
            observed["rust_grant_issued"] = bool(list(case.glob("bridge-*.pid")))
            passed = passed and not observed["rust_grant_issued"]
        evidence.update({"passed": passed, "observed": observed})
        return evidence
    finally:
        cleanup = []
        pidfile = case / "service.pid"
        if pidfile.exists():
            cleanup.append(stop_owned(int(pidfile.read_text()), service))
        for pidfile in case.glob("bridge-*.pid"):
            cleanup.append(stop_owned(int(pidfile.read_text()), bridge))
        evidence["process_cleanup"] = cleanup

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--execute-disposable-xpc", action="store_true")
    args = parser.parse_args()
    if not args.execute_disposable_xpc:
        print("Disabled: explicit --execute-disposable-xpc is required.")
        return 0
    if platform.system() != "Darwin" or os.geteuid() == 0:
        raise SystemExit("Requires unprivileged macOS; no elevation or platform fallback.")
    report = {"batch": 20, "macos": platform.mac_ver()[0], "architecture": platform.machine(), "privileged": False, "production_paths_enabled": False, "keychain_operations": 0, "cases": []}
    report_path = SOURCE / "batch20-results.json"
    report["status"] = "RUNNING"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    try:
        bridge = bridge_executable()
        with tempfile.TemporaryDirectory(prefix="ai-poc-native-xpc-") as directory:
            root = Path(directory)
            root.chmod(0o700)
            binaries = root / "binaries"; binaries.mkdir()
            for name in ("Client", "Service"):
                command(["xcrun", "swiftc", "-swift-version", "5", "-parse-as-library", "-target", platform.machine() + "-apple-macosx13.0", "-module-cache-path", root / "swift-cache", SOURCE / "Common.swift", SOURCE / (name + ".swift"), "-o", binaries / name])
            report["fixture_binary_sha256"] = {name: hashlib.sha256((binaries / name).read_bytes()).hexdigest() for name in ("Client", "Service")}
            for scenario in ("valid", "invalid-peer", "unsigned-peer", "wrong-server", "missing-verification", "malformed", "unsupported", "foreign-account", "stale", "interrupted"):
                outcome = run_case(root, binaries, bridge, scenario)
                report["cases"].append(outcome)
                print(json.dumps(outcome), flush=True)
                if not outcome["passed"]:
                    report["status"] = "BLOCKED_OR_FAILED"
                    break # Never relax code requirements, install services or change production security.
            else:
                report["status"] = "PASSED"
        report["temporary_resources_removed"] = not root.exists()
        report["terminal_status_observations"] = sorted(TERMINAL_STATES)
        (SOURCE / "batch20-results.json").write_text(json.dumps(report, indent=2) + "\n")
        return 0 if report["status"] == "PASSED" else 2
    except Exception as error:
        report["status"] = "FAILED"
        report["failure_type"] = type(error).__name__
        report["fixture_process_cleanup_verified"] = False
        report["temporary_resources_removed"] = "root" not in locals() or not root.exists()
        raise
    finally:
        report["terminal_status_observations"] = sorted(TERMINAL_STATES)
        report_path.write_text(json.dumps(report, indent=2) + "\n")

if __name__ == "__main__":
    raise SystemExit(main())
