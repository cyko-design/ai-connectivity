import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createSyntheticHost, METHODS, SPECIALISTS, supportedSyntheticRuntime } from "./host.mjs";

function fixture(method = "claude_pi_sdk", options = {}) {
  const route = METHODS[method];
  const calls = [];
  let active = 0;
  let aborted = 0;
  const wait = signal => new Promise((resolve, reject) => {
    active++;
    const finish = () => { active--; signal.removeEventListener("abort", stop); };
    const timer = options.hang ? undefined : setTimeout(() => { finish(); resolve(); }, 5);
    const stop = () => { clearTimeout(timer); finish(); aborted++; reject(new Error("private-diagnostic")); };
    signal.addEventListener("abort", stop, { once: true });
    if (signal.aborted) stop();
  });
  const runtime = {
    async login(provider, kind, interaction) {
      calls.push({ operation: "login", provider, kind });
      if (options.loginHang) await new Promise(resolve => { options.release = resolve; });
      if (options.reject) throw new Error("private-diagnostic");
      if (options.interaction) await interaction.prompt({ type: "secret" });
      return { type: "synthetic_identity", accountId: options.foreign ? "foreign-account" : "fixture-account", provider, authType: kind, planPermission: !options.noPlan, provenance: "synthetic_fixture", ...options.receipt };
    },
    async getAvailable(provider) { return [{ id: `fixture-${route.provider}-text`, provider: options.foreignModel ? "foreign" : provider }]; },
    getModel(provider, id) { return { id, provider }; },
    async completeSimple(model, context, { signal }) {
      const input = JSON.parse(context.messages[0].content);
      calls.push({ operation: "completeSimple", provider: model.provider, method, ...input });
      await wait(signal);
      if (options.failure) throw new Error("private-diagnostic");
      const result = { requestId: input.requestId, specialist: input.specialist, method, summary: "Synthetic specialist result only", provenance: "synthetic_fixture", ...options.result };
      return { role: "assistant", provider: model.provider, model: model.id, stopReason: "stop", content: [{ type: "text", text: options.malformed ?? JSON.stringify(result) }], ...options.response };
    },
  };
  return { host: createSyntheticHost({ enabled: true, method, runtime, timeoutMs: options.timeoutMs ?? 1000 }), runtime, calls, active: () => active, aborted: () => aborted };
}
const auth = host => host.authenticate({ accountId: "fixture-account", permission: true });
const request = (session, changes = {}) => ({ sessionId: session.sessionId, accountId: session.accountId, method: session.method, modelId: `fixture-${METHODS[session.method].provider}-text`, runId: "fixture-run", question: "Synthetic question only", permission: true, ...changes });
const code = value => ({ code: value });

test("disabled default rejects before dependency or runtime access", async () => {
  const runtime = new Proxy({}, { get() { assert.fail("runtime touched"); } });
  await assert.rejects(createSyntheticHost({ runtime }).authenticate({}), code("disabled"));
  await assert.rejects(createSyntheticHost().runFive({}), code("disabled"));
});
test("four independent methods match the existing native/frontend fixture", async () => {
  const catalog = JSON.parse(await readFile(new URL("../fixtures/foundation.json", import.meta.url)));
  assert.deepEqual(catalog.providers.flatMap(p => p.methods.map(m => m.adapter)).sort(), Object.keys(METHODS).sort());
  for (const method of Object.keys(METHODS)) {
    const f = fixture(method);
    const session = await auth(f.host);
    const result = await f.host.runFive(request(session));
    assert.equal(result.method, method);
    assert.equal(result.results.length, 5);
    assert.deepEqual(result.results.map(r => r.specialist), SPECIALISTS);
    assert.equal(new Set(result.results.map(r => r.requestId)).size, 5);
    assert.ok(result.results.every(r => r.costMicrousd === null && r.provenance === "synthetic_fixture" && !r.liveEnabled));
    assert.deepEqual(f.calls[0], { operation: "login", ...{ provider: METHODS[method].provider, kind: METHODS[method].kind } });
    assert.equal(f.calls.filter(c => c.operation === "completeSimple").length, 5);
    assert.equal(f.active(), 0);
  }
});
test("unknown method, unavailable Node or SDK fails without fallback", async () => {
  for (const [config, expected] of [[{ method: "__proto__" }, "invalid_method"], [{ nodeVersion: "22.18.0" }, "runtime_unavailable"], [{ sdkAvailable: false }, "sdk_unavailable"], [{ runtime: null }, "sdk_unavailable"]]) {
    const f = fixture();
    await assert.rejects(createSyntheticHost({ enabled: true, method: "claude_pi_sdk", runtime: f.runtime, ...config }).authenticate({ accountId: "fixture-account", permission: true }), code(expected));
    assert.equal(f.calls.length, 0);
  }
});
test("auth rejects missing consent, invalid identity, foreign account and missing plan grant", async () => {
  for (const [options, expected] of [[{ foreign: true }, "invalid_identity"], [{ noPlan: true }, "plan_permission_required"], [{ receipt: { extra: true } }, "invalid_identity"], [{ reject: true }, "runtime_failure"], [{ interaction: true }, "interaction_disabled"]]) {
    const f = fixture("claude_pi_sdk", options);
    await assert.rejects(auth(f.host), code(expected));
    await assert.rejects(f.host.runFive(request({ sessionId: "unissued", accountId: "fixture-account", method: "claude_pi_sdk" })), code("session_mismatch"));
  }
  const f = fixture();
  await assert.rejects(f.host.authenticate({ accountId: "fixture-account", permission: false }), code("permission_required"));
  await assert.rejects(f.host.authenticate({ accountId: "fixture-account", permission: true, extra: true }), code("invalid_request"));
  assert.equal(f.calls.length, 0);
});
test("method/account/session/model substitution and unexpected requests start zero model calls", async () => {
  const f = fixture(); const s = await auth(f.host);
  for (const [change, expected] of [[{ method: "anthropic_api_key" }, "session_mismatch"], [{ accountId: "foreign-account" }, "session_mismatch"], [{ sessionId: "unissued" }, "session_mismatch"], [{ modelId: "fixture-anthropic_api_key" }, "invalid_model"], [{ permission: false }, "permission_required"], [{ operation: "shell" }, "invalid_request"]]) await assert.rejects(f.host.runFive(request(s, change)), code(expected));
  assert.equal(f.calls.length, 1);
  const other = fixture("anthropic_api_key");
  await auth(other.host);
  await assert.rejects(other.host.runFive(request(s)), code("session_mismatch"));
  assert.equal(other.calls.length, 1);
});
test("malformed, oversized, extra-field, tool and misattributed responses are rejected", async () => {
  for (const options of [{ malformed: "not-json" }, { malformed: "x".repeat(2049) }, { result: { specialist: "foreign" } }, { result: { method: "anthropic_api_key" } }, { result: { extra: true } }, { response: { stopReason: "toolUse" } }, { response: { extra: true } }, { foreignModel: true }]) {
    const f = fixture("claude_pi_sdk", options); const s = await auth(f.host);
    await assert.rejects(f.host.runFive(request(s)), code(options.foreignModel ? "invalid_model" : "invalid_response"));
    assert.equal(f.active(), 0);
  }
});
test("runtime failures are sanitised and never switch to API billing", async () => {
  const f = fixture("claude_pi_sdk", { failure: true }); const s = await auth(f.host);
  await assert.rejects(f.host.runFive(request(s)), e => e.code === "runtime_failure" && !e.message.includes("private-diagnostic"));
  assert.ok(f.calls.every(c => !c.kind || c.kind === "oauth"));
  assert.equal(f.active(), 0);
});
test("pre-cancel starts no auth, inflight cancellation drains all five requests", async () => {
  const pre = fixture(); const signal = AbortSignal.abort();
  await assert.rejects(pre.host.authenticate({ accountId: "fixture-account", permission: true }, signal), code("cancelled"));
  assert.equal(pre.calls.length, 0);
  const f = fixture("claude_pi_sdk", { hang: true }); const s = await auth(f.host);
  const pending = f.host.runFive(request(s));
  while (f.active() < 5) await new Promise(r => setImmediate(r));
  f.host.cancel();
  await assert.rejects(pending, code("cancelled"));
  assert.equal(f.active(), 0); assert.equal(f.aborted(), 5);
});
test("external cancellation, deadline and sign-out invalidate pending execution", async () => {
  for (const action of ["signal", "timeout", "signOut"]) {
    const f = fixture("claude_pi_sdk", { hang: true, timeoutMs: action === "timeout" ? 30 : 1000 });
    const s = await auth(f.host); const c = new AbortController();
    const pending = f.host.runFive(request(s), c.signal);
    while (f.active() < 5) await new Promise(r => setImmediate(r));
    if (action === "signal") c.abort();
    if (action === "signOut") f.host.signOut();
    await assert.rejects(pending, code(action === "timeout" ? "timeout" : "cancelled"));
    assert.equal(f.active(), 0);
    if (action === "signOut") await assert.rejects(f.host.runFive(request(s, { runId: "later" })), code("session_mismatch"));
  }
});
test("cancelled login cannot restore a signed-out session from a late reply", async () => {
  const options = { loginHang: true }; const f = fixture("claude_pi_sdk", options);
  const pending = auth(f.host);
  while (!options.release) await new Promise(r => setImmediate(r));
  f.host.signOut();
  await assert.rejects(pending, code("cancelled"));
  options.release();
  await new Promise(r => setImmediate(r));
  await assert.rejects(f.host.runFive(request({ sessionId: "unissued", accountId: "fixture-account", method: "claude_pi_sdk" })), code("session_mismatch"));
});
test("concurrent auth/run and duplicate run IDs cannot share or replay authority", async () => {
  const f = fixture("claude_pi_sdk", { hang: true });
  const first = auth(f.host);
  await assert.rejects(auth(f.host), code("busy"));
  const s = await first;
  const pending = f.host.runFive(request(s));
  while (f.active() < 5) await new Promise(r => setImmediate(r));
  await assert.rejects(f.host.runFive(request(s, { runId: "other" })), code("busy"));
  f.host.cancel(); await assert.rejects(pending, code("cancelled"));
  await assert.rejects(f.host.runFive(request(s)), code("duplicate_or_exhausted"));
});
test("synthetic host emits no logs or network calls and public results contain only approved fields", async () => {
  const originalFetch = globalThis.fetch; const originalLog = console.log; const originalError = console.error;
  globalThis.fetch = () => assert.fail("network call");
  console.log = console.error = () => assert.fail("diagnostic logging");
  try {
    const f = fixture(); const s = await auth(f.host);
    assert.deepEqual(Object.keys(s).sort(), ["sessionId", "accountId", "method", "status", "provenance", "liveEnabled"].sort());
    const result = await f.host.runFive(request(s));
    assert.deepEqual(Object.keys(result).sort(), ["method", "accountId", "provenance", "results", "liveEnabled"].sort());
    assert.equal(result.liveEnabled, false);
    f.host.signOut();
  } finally { globalThis.fetch = originalFetch; console.log = originalLog; console.error = originalError; }
});
test("runtime admission matches reviewed release lines and minimum SDK engine", () => {
  for (const version of ["22.19.0", "22.23.5", "24.0.0", "24.22.3"]) assert.equal(supportedSyntheticRuntime(version), true);
  for (const version of [undefined, null, 24, "22.18.9", "20.19.0", "23.1.0", "25.0.0", "24.", "24.0", "24.0.0-extra", "24.x", "024.0.0"]) assert.equal(supportedSyntheticRuntime(version), false);
});
test("synchronous model lookup failures are sanitised and cannot start model calls", async () => {
  const f = fixture(); const s = await auth(f.host);
  f.runtime.getModel = () => { throw new Error("private-diagnostic"); };
  await assert.rejects(f.host.runFive(request(s)), e => e.code === "runtime_failure" && !e.message.includes("private-diagnostic"));
  assert.equal(f.calls.length, 1);
  assert.equal(f.active(), 0);
});
test("authentication and run requests are snapshotted before asynchronous runtime work", async () => {
  const f = fixture();
  const authRequest = { accountId: "fixture-account", permission: true };
  const pendingAuth = f.host.authenticate(authRequest);
  authRequest.accountId = "foreign-account";
  const s = await pendingAuth;
  assert.equal(s.accountId, "fixture-account");
  const runRequest = request(s);
  const pendingRun = f.host.runFive(runRequest);
  runRequest.question = "x".repeat(5000);
  runRequest.runId = "altered";
  runRequest.method = "anthropic_api_key";
  const result = await pendingRun;
  assert.equal(result.method, "claude_pi_sdk");
  assert.ok(result.results.every(r => r.requestId.startsWith("fixture-run:")));
  assert.ok(f.calls.filter(c => c.operation === "completeSimple").every(c => c.question === "Synthetic question only"));
});
