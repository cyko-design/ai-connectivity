// One job over private stdin/stdout. No socket, discovery, arbitrary command or persistent session.
import { createSyntheticHost, createOfflinePiRuntime, METHODS } from "./host.mjs";
const exact = (v, keys) => v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join() === [...keys].sort().join();
const id = v => typeof v === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(v);
const base = requestId => ({ version: 1, requestId, state: "failed", code: "invalid_request", authentication: "none", sdkVersion: "1.6.1", provenance: "synthetic_fixture", liveEnabled: false, results: [] });
let requestId = "invalid";
let reply = base(requestId);
let backend;
let validated = false;
try {
  if (process.argv.slice(2).join() !== "--native-pi-fixture-v1" || process.env.AI_POC_NATIVE_BRIDGE !== "synthetic-v1" || !["22.23.5", "24.22.3"].includes(process.versions.node)) throw new Error("disabled");
  const chunks = []; let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length; chunks.push(chunk);
    if (size > 4096) throw new Error("invalid_request");
  }
  const r = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
  if (!exact(r, ["version", "requestId", "adapter", "accountId", "permission", "question", "scenario"]) || r.version !== 1 || !id(r.requestId) || !Object.hasOwn(METHODS, r.adapter) || r.accountId !== "fixture-account" || r.permission !== true || typeof r.question !== "string" || r.question.length < 1 || Buffer.byteLength(r.question) > 1024 || !["success", "malformed", "failure", "wait", "no_plan", "wire_malformed", "wire_extra", "wire_wrong_id", "nonzero", "flood"].includes(r.scenario)) throw new Error("invalid_request");
  validated = true; requestId = r.requestId; reply = base(requestId);
  if (r.scenario === "nonzero") { process.exitCode = 23; }
  else if (r.scenario === "wire_malformed") { process.stdout.write("not-json"); }
  else if (r.scenario === "flood") { process.stdout.write("x".repeat(32768)); }
  else {
    backend = r.adapter === "claude_pi_sdk" ? await createOfflinePiRuntime({ enabled: true, fault: ["wire_extra", "wire_wrong_id"].includes(r.scenario) ? "success" : r.scenario }) : syntheticMethodRuntime(r.adapter);
    const host = createSyntheticHost({ enabled: true, method: r.adapter, runtime: backend });
    const session = await host.authenticate({ accountId: r.accountId, permission: true });
    reply.authentication = "synthetic_identity_and_fixture_permission";
    const result = await host.runFive({ sessionId: session.sessionId, accountId: r.accountId, method: r.adapter, modelId: `fixture-${METHODS[r.adapter].provider}-text`, runId: r.requestId, permission: true, question: r.question });
    const evidence = backend.diagnostics();
    if ((r.adapter === "claude_pi_sdk" && (!evidence.actualModelRuntime || evidence.streams !== 5 || evidence.logins !== 1 || evidence.active !== 0)) || globalThis.__piOfflineGuard.attempts() !== 0) throw new Error("sdk_failure");
    reply = { ...reply, state: "completed", code: "none", results: result.results };
    host.signOut();
    if (r.scenario === "wire_extra") reply.extra = true;
    if (r.scenario === "wire_wrong_id") reply.requestId = "foreign-request";
  }
  // Fault output is deliberately not a valid protocol reply. Never duplicate it with a success.
  if (["wire_malformed", "flood", "nonzero"].includes(r.scenario)) reply = undefined;
} catch (error) {
  reply = { ...base(requestId), code: !validated ? "invalid_request" : error?.code === "plan_permission_required" ? "plan_permission_required" : "sdk_failure" };
} finally {
  if (backend) {
    try { if ((await backend.dispose()).credentialRecords !== 0) throw new Error(); }
    catch { reply = { ...base(requestId), code: "cleanup_failed" }; }
  }
}
if (reply) process.stdout.write(JSON.stringify(reply));

// The three other methods deliberately exercise fixture contracts, not Pi/provider auth.
function syntheticMethodRuntime(method) {
  const route = METHODS[method];
  return {
    async login(provider, authType) { return { type: "synthetic_identity", accountId: "fixture-account", provider, authType, planPermission: true, provenance: "synthetic_fixture" }; },
    async getAvailable(provider) { return [{ provider, id: `fixture-${route.provider}-text` }]; },
    getModel(provider, id) { return { provider, id }; },
    async completeSimple(model, context, { signal }) {
      if (signal.aborted) throw new Error("cancelled");
      const input = JSON.parse(context.messages[0].content);
      return { role: "assistant", provider: model.provider, model: model.id, stopReason: "stop", content: [{ type: "text", text: JSON.stringify({ requestId: input.requestId, specialist: input.specialist, method, summary: "Synthetic specialist result only", provenance: "synthetic_fixture" }) }] };
    },
    diagnostics() { return { actualModelRuntime: false }; },
    async dispose() { return { credentialRecords: 0 }; },
  };
}
