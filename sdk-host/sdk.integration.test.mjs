import { test } from "node:test";
import assert from "node:assert/strict";
assert.ok(process.permission && globalThis.__piOfflineGuard, "run only through run-sdk-tests.mjs");
const { ModelRuntime, VERSION } = await import("@earendil-works/pi-coding-agent");
test("actual package import exposes pinned SDK runtime", () => {
  assert.equal(VERSION, "1.6.1");
  assert.equal(typeof ModelRuntime.create, "function");
  assert.equal(globalThis.__piOfflineGuard.attempts(), 0);
});
const { createSyntheticHost, createOfflinePiRuntime, SPECIALISTS } = await import("./host.mjs");
test("actual ModelRuntime initialisation and five specialists traverse offline SDK auth and streams", async () => {
  const backend = await createOfflinePiRuntime({ enabled: true });
  try {
    const host = createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: backend });
    const s = await host.authenticate({ accountId: "fixture-account", permission: true });
    const result = await host.runFive({ sessionId: s.sessionId, accountId: s.accountId, method: s.method, modelId: "fixture-anthropic-text", runId: "actual-sdk", question: "Synthetic question only", permission: true });
    assert.deepEqual(result.results.map(r => r.specialist), SPECIALISTS);
    assert.ok(result.results.every(r => !r.liveEnabled && r.costMicrousd === null && r.provenance === "synthetic_fixture"));
    const evidence = backend.diagnostics();
    assert.equal(evidence.sdkVersion, "1.6.1");
    assert.equal(evidence.logins, 1); assert.equal(evidence.authResolutions, 5); assert.equal(evidence.streams, 5); assert.equal(evidence.active, 0);
    assert.equal(new Set(evidence.requestIds).size, 5);
    assert.equal(globalThis.__piOfflineGuard.attempts(), 0);
    host.signOut();
  } finally { assert.deepEqual(await backend.dispose(), { credentialRecords: 0 }); }
});
const authRequest = { accountId: "fixture-account", permission: true };
const runRequest = s => ({ sessionId: s.sessionId, accountId: s.accountId, method: s.method, modelId: "fixture-anthropic-text", runId: "sdk-regression", question: "Synthetic question only", permission: true });
test("actual offline runtime stays disabled by default and cannot service another method/account", async () => {
  await assert.rejects(createOfflinePiRuntime(), { code: "disabled" });
  const backend = await createOfflinePiRuntime({ enabled: true });
  try {
    assert.equal(backend.diagnostics().actualModelRuntime, true);
    assert.deepEqual(await backend.getAvailable("anthropic"), []);
    const wrong = createSyntheticHost({ enabled: true, method: "anthropic_api_key", runtime: backend });
    await assert.rejects(wrong.authenticate(authRequest), { code: "session_mismatch" });
    assert.equal(backend.diagnostics().logins, 0);
    const host = createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: backend });
    const s = await host.authenticate(authRequest);
    await assert.rejects(host.runFive({ ...runRequest(s), accountId: "foreign-account" }), { code: "session_mismatch" });
    assert.equal(backend.diagnostics().streams, 0);
    host.signOut();
  } finally { assert.deepEqual(await backend.dispose(), { credentialRecords: 0 }); }
});
test("actual SDK synthetic identity cannot bypass missing plan permission", async () => {
  const backend = await createOfflinePiRuntime({ enabled: true, fault: "no_plan" });
  try {
    const host = createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: backend });
    await assert.rejects(host.authenticate(authRequest), { code: "plan_permission_required" });
    assert.equal(backend.diagnostics().streams, 0);
  } finally { assert.deepEqual(await backend.dispose(), { credentialRecords: 0 }); }
});
test("actual SDK malformed output and error events never become successful model results", async () => {
  for (const fault of ["malformed", "failure"]) {
    const backend = await createOfflinePiRuntime({ enabled: true, fault });
    try {
      const host = createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: backend });
      const s = await host.authenticate(authRequest);
      await assert.rejects(host.runFive(runRequest(s)), { code: "invalid_response" });
      await new Promise(r => setImmediate(r));
      assert.equal(backend.diagnostics().active, 0);
    } finally { assert.deepEqual(await backend.dispose(), { credentialRecords: 0 }); }
  }
});
test("actual SDK cancellation and deadline abort/drain all independent synthetic streams", async () => {
  for (const deadline of [false, true]) {
    const backend = await createOfflinePiRuntime({ enabled: true, fault: "wait" });
    try {
      const host = createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: backend, timeoutMs: deadline ? 50 : 1000 });
      const s = await host.authenticate(authRequest);
      const pending = host.runFive(runRequest(s));
      while (backend.diagnostics().active < 5) await new Promise(r => setImmediate(r));
      if (!deadline) host.cancel();
      await assert.rejects(pending, { code: deadline ? "timeout" : "cancelled" });
      await new Promise(r => setImmediate(r));
      assert.equal(backend.diagnostics().active, 0);
      assert.equal(backend.diagnostics().aborted, 5);
      host.signOut();
      await assert.rejects(host.runFive({ ...runRequest(s), runId: "later" }), { code: "session_mismatch" });
    } finally { assert.deepEqual(await backend.dispose(), { credentialRecords: 0 }); }
  }
});
test("SDK workflow attempted no networking and test process denies filesystem/process escape", async () => {
  assert.equal(globalThis.__piOfflineGuard.attempts(), 0);
  const { readFileSync } = await import("node:fs");
  const { spawnSync } = await import("node:child_process");
  // Manufactured nonexistent path: never inspect a personal directory or credential path.
  assert.throws(() => readFileSync("/ai-poc-synthetic-denied-path"), { code: "ERR_ACCESS_DENIED" });
  assert.throws(() => spawnSync("/ai-poc-synthetic-denied-executable"), { code: "ERR_ACCESS_DENIED" });
  assert.equal(process.permission.has("addons"), false);
  assert.equal(process.permission.has("worker"), false);
  assert.throws(() => fetch("https://synthetic.invalid"), /offline_network_denied/);
  const net = await import("node:net");
  assert.throws(() => net.connect({ host: "synthetic.invalid", port: 443 }), /offline_network_denied/);
  assert.equal(globalThis.__piOfflineGuard.attempts(), 2);
});
