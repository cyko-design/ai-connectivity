#!/usr/bin/env python3
"""Reproduce the local synthetic trust index offline. No imports/execution of dependencies.

The constants are reviewed local Batch 34/35 receipts, NOT publisher authentication.
Default --check never writes; --write updates only the reviewable index, never installs.
Future source/dependency changes require explicit review of these pins and the new diff.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent.parent
HOST = ROOT / "sdk-host"
NODE = Path("/private/tmp/quantcrew-tools/node-v22.23.5-darwin-x64/bin/node")
NODE_HASH = "25cc84c694014b6c97991915ce3916c331344d7f8f15f73544ae59c05b0778db"
HOST_HASHES = {
    "host.mjs": "01ac5facb9ed3200b9f556e707c3e90d64383dcff8eb439accd7ffd354d8374a",
    "native-worker.mjs": "3a27ed6490943725d7bbce6258505fd8f78c517961f01a958a4fe269f244abc4",
    "offline-guard.mjs": "90cc486f9a7402ee2d0cefe16e47c16ac81e6973d2b4d6da9837662e4a22c2ab",
    "package.json": "6f08d59ba7489b754c33cfee61d7376f5abd39444a76d9d5f2fd8663e9092c57",
    "package-lock.json": "95b1d75b138709f218d1b88d391a9253594194febb8529c2dd14a909fbc2f4fa",
}
CACHE = Path("/private/tmp/batch27-npm-cache/_cacache/content-v2")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path):
    require(not path.is_symlink() and path.is_file(), f"Not a regular source file: {path}")
    return path.read_bytes()


def build():
    files = {}
    packages = []
    duplicate_members = 0

    def add(path, data):
        nonlocal duplicate_members
        row = {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if path in files:
            require(files[path] == row, f"Conflicting archive entry: {path}")
            duplicate_members += 1
        files[path] = row

    data = regular(NODE)
    require(hashlib.sha256(data).hexdigest() == NODE_HASH, "Node fingerprint mismatch")
    add("node", data)
    for name, digest in HOST_HASHES.items():
        data = regular(HOST / name)
        require(hashlib.sha256(data).hexdigest() == digest, f"Unapproved host file: {name}")
        add("host/" + name, data)
    lock = json.loads(regular(HOST / "package-lock.json"))
    for name, package in lock["packages"].items():
        if not name:
            continue
        algorithm, encoded = package["integrity"].split("-", 1)
        require(algorithm == "sha512", "Unsupported archive hash")
        digest = base64.b64decode(encoded, validate=True).hex()
        archive = CACHE / algorithm / digest[:2] / digest[2:4] / digest[4:]
        require(base64.b64encode(hashlib.sha512(regular(archive)).digest()).decode() == encoded, f"Archive mismatch: {name}")
        packages.append({"path": name, "version": package["version"], "integrity": package["integrity"]})
        with tarfile.open(archive, "r:*") as handle:
            members = handle.getmembers()
            roots = {Path(m.name).parts[0] for m in members if m.isfile()}
            require(len(roots) == 1, "Unexpected archive roots")
            for member in members:
                require(member.isdir() or member.isfile(), "Special archive entry")
                if not member.isfile():
                    continue
                relative = Path(member.name).relative_to(next(iter(roots)))
                require(".." not in relative.parts and not relative.is_absolute(), "Unsafe archive path")
                data = handle.extractfile(member).read()
                require(regular(HOST / name / relative) == data, f"Installed mismatch: {name}/{relative}")
                add("host/" + name + "/" + relative.as_posix(), data)
    require(len(packages) == 123 and len(files) == 16126, "Incomplete approved graph")
    # Source-only npm CLI aliases/installer bookkeeping are never part of the launch layout.
    for path in (HOST / "node_modules").rglob("*"):
        relative = path.relative_to(HOST).as_posix()
        if relative == "node_modules/.package-lock.json" or relative.startswith("node_modules/.bin/"):
            continue
        require(not path.is_symlink(), f"Source symlink: {relative}")
        if path.is_file():
            require("host/" + relative in files, f"Unexpected dependency: {relative}")
    text = '{\n "schemaVersion":1,\n "nodeVersion":"22.23.5",\n "sdkVersion":"1.6.1",\n "packages":[\n'
    text += ",\n".join("  " + json.dumps(p, separators=(",", ":")) for p in sorted(packages, key=lambda p: p["path"]))
    text += '\n ],\n "files":[\n'
    text += ",\n".join("  " + json.dumps(files[p], separators=(",", ":")) for p in sorted(files))
    text += "\n ]\n}\n"
    return text, duplicate_members


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--check", action="store_true")
    choice.add_argument("--write", action="store_true")
    args = parser.parse_args()
    text, duplicates = build()
    destination = HOST / "runtime-manifest.json"
    if args.write:
        destination.write_text(text)
    else:
        require(destination.read_text() == text, "Runtime index differs from approved local artifacts")
    print(f"Verified 123 archives, 16126 unique pinned files; {duplicates} identical duplicate members. No publisher authentication claimed.")
