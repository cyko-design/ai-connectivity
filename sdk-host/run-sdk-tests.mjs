// Shared disposable launcher for SDK and worker contract tests; never renderer-controlled.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const root = dirname(fileURLToPath(import.meta.url));
export function runIsolated(entry = "sdk.integration.test.mjs", input) {
  if (!["sdk.integration.test.mjs", "native-worker.mjs"].includes(entry)) throw new Error("invalid_fixture_entry");
  const isolated = mkdtempSync(join(tmpdir(), "ai-poc-pi-offline-"));
  let child;
  try {
    child = spawnSync(process.execPath, ["--permission", `--allow-fs-read=${root}`, `--allow-fs-read=${isolated}`, `--allow-fs-write=${isolated}`, "--import", join(root, "offline-guard.mjs"), join(root, entry), ...(entry === "native-worker.mjs" ? ["--native-pi-fixture-v1"] : [])], {
      cwd: isolated,
      env: { PATH: dirname(process.execPath), TMPDIR: isolated, PI_CODING_AGENT_DIR: join(isolated, "pi"), PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0", PI_OFFLINE: "1", AI_POC_OFFLINE_DIR: isolated, ...(entry === "native-worker.mjs" ? { AI_POC_NATIVE_BRIDGE: "synthetic-v1" } : {}) },
      input, encoding: "utf8", timeout: 20000, maxBuffer: 1024 * 1024,
    });
  } finally { rmSync(isolated, { recursive: true, force: true }); }
  return { ...child, cleaned: !existsSync(isolated) };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const child = runIsolated();
  process.stdout.write(child.stdout ?? ""); process.stderr.write(child.stderr ?? "");
  if (child.error) process.stderr.write("offline_test_process_failed\n");
  process.exitCode = child.status === 0 && !child.error && child.cleaned ? 0 : 1;
}
