#!/bin/sh
# Offline, debug-only packaging using existing compilers; never repairs rustup metadata.
set -eu
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] || { echo 'macOS is required.' >&2; exit 1; }
[ "$#" = 0 ] || { echo 'No build overrides are accepted.' >&2; exit 1; }
node --input-type=module -e '
  import { readFileSync } from "node:fs";
  const config = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8"));
  if (config.bundle.macOS.minimumSystemVersion !== "13.0" || config.bundle.macOS.signingIdentity !== "-") throw new Error("Unexpected deployment/signing configuration");
'
# Child-process environment only. Do not inspect/use production signing credentials.
unset APPLE_SIGNING_IDENTITY APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/src-tauri/target"
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vite/bin/vite.js build
for target in x86_64-apple-darwin aarch64-apple-darwin; do
  cargo build --offline --locked --manifest-path src-tauri/Cargo.toml --target "$target" --features pi-sdk-dev-gui,tauri/custom-protocol
done
universal="$CARGO_TARGET_DIR/universal-apple-darwin/debug"
mkdir -p "$universal"
staging=$(mktemp -d "$universal/.synthetic-universal.XXXXXX")
trap 'rm -rf "$staging"' EXIT
trap 'exit 1' HUP INT TERM
lipo -create "$CARGO_TARGET_DIR/x86_64-apple-darwin/debug/quantcrew-ai-connectivity-poc" "$CARGO_TARGET_DIR/aarch64-apple-darwin/debug/quantcrew-ai-connectivity-poc" -output "$staging/quantcrew-ai-connectivity-poc"
lipo "$staging/quantcrew-ai-connectivity-poc" -verify_arch x86_64 arm64
chmod 755 "$staging/quantcrew-ai-connectivity-poc"
mv "$staging/quantcrew-ai-connectivity-poc" "$universal/quantcrew-ai-connectivity-poc"
# Bundle the newly combined executable; this command does not ask rustup for targets.
node node_modules/@tauri-apps/cli/tauri.js bundle --debug --target universal-apple-darwin --features pi-sdk-dev-gui --bundles app
app="$universal/bundle/macos/QuantCrew AI Connectivity POC.app"
binary="$app/Contents/MacOS/quantcrew-ai-connectivity-poc"
lipo "$binary" -verify_arch x86_64 arm64
lipo -archs "$binary"
[ "$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")" = 13.0 ]
codesign --verify --deep --strict "$app"
shasum -a 256 "$binary"
