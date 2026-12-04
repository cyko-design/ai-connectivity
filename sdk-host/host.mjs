// Node-only synthetic contract. No SDK import, transport, credential store or live implementation.
import { randomUUID } from "node:crypto";

export const METHODS = Object.freeze({
  openai_api_key: Object.freeze({ provider: "openai", kind: "api_key" }),
  chatgpt_siwc: Object.freeze({ provider: "openai", kind: "oauth" }),
  anthropic_api_key: Object.freeze({ provider: "anthropic", kind: "api_key" }),
  claude_pi_sdk: Object.freeze({ provider: "anthropic", kind: "oauth" }),
});
export const SPECIALISTS = Object.freeze(["market_analyst", "stock_analyst", "news_analyst", "risk_manager", "trade_strategist"]);
class Failure extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = code => { throw new Failure(code); };
const exact = (v, keys) => v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join() === [...keys].sort().join();
const id = v => typeof v === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(v);
const deniedInteraction = () => fail("interaction_disabled");
// Deliberately tested release lines only; matching SDK engines is not SDK validation.
export function supportedSyntheticRuntime(version) {
  if (typeof version !== "string") return false;
  const match = /^(22|24)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(version);
  return Boolean(match && (match[1] === "24" || Number(match[2]) >= 19));
}

// Injection is owner-controlled test code, never a renderer request or executable/plugin selector.
export function createSyntheticHost({ enabled = false, method, runtime, nodeVersion = process.versions.node, sdkAvailable = true, timeoutMs = 1000 } = {}) {
  const route = typeof method === "string" && Object.hasOwn(METHODS, method) ? METHODS[method] : undefined;
  let session;
  let authenticating = false;
  let generation = 0;
  let running = false;
  const controllers = new Set();
  const usedRuns = new Set();
  function ready() {
    if (!enabled) fail("disabled");
    if (!route) fail("invalid_method");
    if (!supportedSyntheticRuntime(nodeVersion)) fail("runtime_unavailable");
    if (!sdkAvailable || !runtime || !["login", "getAvailable", "getModel", "completeSimple"].every(k => typeof runtime[k] === "function")) fail("sdk_unavailable");
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2000) fail("invalid_configuration");
  }
  async function bounded(task, signal, controller = new AbortController()) {
    if (signal?.aborted || controller.signal.aborted) fail("cancelled");
    controllers.add(controller);
    let timer;
    let rejectAbort;
    let timedOut = false;
    const forward = () => controller.abort();
    const abort = () => rejectAbort(new Failure(timedOut ? "timeout" : "cancelled"));
    const aborted = new Promise((_, reject) => { rejectAbort = reject; });
    signal?.addEventListener("abort", forward, { once: true });
    controller.signal.addEventListener("abort", abort, { once: true });
    timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
    try {
      const result = await Promise.race([Promise.resolve().then(() => {
        if (controller.signal.aborted) fail("cancelled");
        return task(controller.signal);
      }), aborted]);
      if (controller.signal.aborted) fail(timedOut ? "timeout" : "cancelled");
      return result;
    } catch (e) {
      // Never relay arbitrary runtime errors, prompts, credentials or diagnostics.
      if (e instanceof Failure) throw e;
      fail("runtime_failure");
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", forward);
      controller.signal.removeEventListener("abort", abort);
      controllers.delete(controller);
    }
  }
  return Object.freeze({
    async authenticate(request, signal) {
      ready();
      if (!exact(request, ["accountId", "permission"]) || !id(request.accountId)) fail("invalid_request");
      if (request.permission !== true) fail("permission_required");
      request = Object.freeze({ ...request });
      if (authenticating || session || running) fail("busy");
      authenticating = true;
      const epoch = ++generation;
      try {
        const receipt = await bounded(s => runtime.login(route.provider, route.kind, { signal: s, prompt: deniedInteraction, notify: deniedInteraction }), signal);
        if (epoch !== generation) fail("cancelled");
        if (!exact(receipt, ["type", "accountId", "provider", "authType", "planPermission", "provenance"]) || receipt.type !== "synthetic_identity" || receipt.accountId !== request.accountId || receipt.provider !== route.provider || receipt.authType !== route.kind || receipt.provenance !== "synthetic_fixture" || typeof receipt.planPermission !== "boolean") fail("invalid_identity");
        if (route.kind === "oauth" && !receipt.planPermission) fail("plan_permission_required");
        session = Object.freeze({ sessionId: randomUUID(), accountId: request.accountId, method, status: "synthetic_ready", provenance: "synthetic_fixture", liveEnabled: false });
        return session;
      } catch (e) {
        if (e instanceof Failure) throw e;
        fail("runtime_failure");
      } finally { authenticating = false; }
    },
    async runFive(request, signal) {
      ready();
      if (!exact(request, ["sessionId", "accountId", "method", "modelId", "runId", "permission", "question"]) || !id(request.runId) || typeof request.question !== "string" || request.question.length < 1 || request.question.length > 1024) fail("invalid_request");
      if (request.permission !== true) fail("permission_required");
      request = Object.freeze({ ...request });
      if (!session || request.sessionId !== session.sessionId || request.accountId !== session.accountId || request.method !== method) fail("session_mismatch");
      if (running) fail("busy");
      if (usedRuns.has(request.runId) || usedRuns.size >= 128) fail("duplicate_or_exhausted");
      if (request.modelId !== `fixture-${route.provider}-text`) fail("invalid_model");
      running = true;
      usedRuns.add(request.runId);
      const epoch = generation;
      const run = new AbortController();
      controllers.add(run);
      try {
        const available = await bounded(s => runtime.getAvailable(route.provider, { signal: s }), signal, run);
        if (!Array.isArray(available) || available.length !== 1 || !exact(available[0], ["id", "provider"]) || available[0].id !== request.modelId || available[0].provider !== route.provider) fail("invalid_model");
        const model = runtime.getModel(route.provider, request.modelId);
        if (!exact(model, ["id", "provider"]) || model.id !== request.modelId || model.provider !== route.provider) fail("invalid_model");
        if (epoch !== generation) fail("cancelled");
        const tasks = SPECIALISTS.map(specialist => bounded(async s => {
          const requestId = `${request.runId}:${specialist}`;
          const raw = await runtime.completeSimple(model, { messages: [{ role: "user", content: JSON.stringify({ requestId, specialist, question: request.question }), timestamp: 0 }] }, { signal: s });
          if (!exact(raw, ["role", "provider", "model", "content", "stopReason"]) || raw.role !== "assistant" || raw.provider !== route.provider || raw.model !== model.id || raw.stopReason !== "stop" || !Array.isArray(raw.content) || raw.content.length !== 1 || !exact(raw.content[0], ["type", "text"]) || raw.content[0].type !== "text" || typeof raw.content[0].text !== "string" || raw.content[0].text.length > 2048) fail("invalid_response");
          let result;
          try { result = JSON.parse(raw.content[0].text); } catch { fail("invalid_response"); }
          if (!exact(result, ["requestId", "specialist", "method", "summary", "provenance"]) || result.requestId !== requestId || result.specialist !== specialist || result.method !== method || result.summary !== "Synthetic specialist result only" || result.provenance !== "synthetic_fixture") fail("invalid_response");
          return Object.freeze({ ...result, costMicrousd: null, liveEnabled: false });
        }, signal, new AbortController()).catch(e => { run.abort(); throw e; }));
        // Propagate a shared failure, cancellation or sign-out to every sibling.
        const abortAll = () => { for (const c of controllers) c.abort(); };
        run.signal.addEventListener("abort", abortAll, { once: true });
        const settled = await Promise.allSettled(tasks);
        run.signal.removeEventListener("abort", abortAll);
        const failed = settled.find(x => x.status === "rejected" && x.reason.code !== "cancelled") ?? settled.find(x => x.status === "rejected");
        if (failed) throw failed.reason;
        if (signal?.aborted || epoch !== generation || run.signal.aborted) fail("cancelled");
        return Object.freeze({ method, accountId: session.accountId, provenance: "synthetic_fixture", results: settled.map(x => x.value), liveEnabled: false });
      } catch (e) {
        if (e instanceof Failure) throw e;
        fail("runtime_failure");
      } finally { run.abort(); controllers.delete(run); running = false; }
    },
    cancel() { for (const controller of controllers) controller.abort(); },
    signOut() { ++generation; session = undefined; for (const controller of controllers) controller.abort(); },
  });
}

// Actual pinned SDK, opt-in only inside the disposable permission-restricted test process.
// The SDK executes auth/catalog/stream orchestration; only its registered provider is synthetic.
export async function createOfflinePiRuntime({ enabled = false, fault = "success" } = {}) {
  if (!enabled) fail("disabled");
  if (!process.permission || !globalThis.__piOfflineGuard || process.env.PI_OFFLINE !== "1" || !process.env.AI_POC_OFFLINE_DIR || process.env.PI_CODING_AGENT_DIR !== `${process.env.AI_POC_OFFLINE_DIR}/pi`) fail("offline_guard_required");
  if (!["success", "malformed", "failure", "wait", "no_plan"].includes(fault)) fail("invalid_configuration");
  const { ModelRuntime, VERSION } = await import("@earendil-works/pi-coding-agent");
  const { InMemoryCredentialStore, InMemoryModelsStore, createAssistantMessageEventStream } = await import("@earendil-works/pi-ai");
  if (VERSION !== "1.6.1") fail("sdk_version_mismatch");
  const providerId = "quantcrew-synthetic-offline";
  const credentials = new InMemoryCredentialStore();
  const runtime = await ModelRuntime.create({ credentials, modelsPath: null, modelsStore: new InMemoryModelsStore(), refreshOnCreate: false, allowModelNetwork: false });
  const model = Object.freeze({ id: "fixture-anthropic-text", name: "Synthetic offline specialist", provider: providerId, api: "openai-completions", baseUrl: "https://synthetic.invalid", reasoning: false, input: ["text"], contextWindow: 4096, maxTokens: 128, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } });
  const stats = { sdkVersion: VERSION, actualModelRuntime: runtime instanceof ModelRuntime, logins: 0, authResolutions: 0, streams: 0, active: 0, aborted: 0, requestIds: [] };
  let disposed = false;
  function scope(provider, kind) {
    if (disposed) fail("disposed");
    if (provider !== "anthropic" || (kind !== undefined && kind !== "oauth")) fail("session_mismatch");
  }
  function stream(selected, context, options) {
    if (selected.provider !== providerId || selected.id !== model.id) fail("invalid_model");
    if (context.tools?.length) fail("invalid_request");
    const input = JSON.parse(context.messages.find(m => m.role === "user").content);
    if (!SPECIALISTS.includes(input.specialist) || !id(input.requestId.split(":")[0])) fail("invalid_request");
    stats.streams++; stats.active++; stats.requestIds.push(input.requestId);
    const output = createAssistantMessageEventStream();
    let completed = false;
    let timer;
    function finish(aborted = false) {
      if (completed) return;
      completed = true; clearTimeout(timer);
      options?.signal?.removeEventListener("abort", abort);
      stats.active--;
      if (aborted) stats.aborted++;
      const message = { role: "assistant", provider: providerId, model: model.id, api: model.api, timestamp: Date.now(), stopReason: aborted ? "aborted" : fault === "failure" ? "error" : "stop", content: [{ type: "text", text: fault === "malformed" ? "not-json" : JSON.stringify({ requestId: input.requestId, specialist: input.specialist, method: "claude_pi_sdk", summary: "Synthetic specialist result only", provenance: "synthetic_fixture" }) }], usage: { input: 3, output: 5, cacheRead: 0, cacheWrite: 0, totalTokens: 8, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } } };
      if (aborted || fault === "failure") output.push({ type: "error", reason: message.stopReason, error: message });
      else output.push({ type: "done", reason: "stop", message });
      output.end();
    }
    const abort = () => finish(true);
    options?.signal?.addEventListener("abort", abort, { once: true });
    if (options?.signal?.aborted) abort();
    else if (fault !== "wait") timer = setTimeout(() => finish(), 5);
    return output;
  }
  runtime.registerNativeProvider({ id: providerId, name: "Synthetic offline provider only", getModels: () => [model], auth: { oauth: {
    name: "Synthetic OAuth-shaped fixture, not Claude sign-in", isSubscription: true,
    async login(interaction) { interaction.signal.throwIfAborted(); stats.logins++; return { type: "oauth", access: `synthetic-${randomUUID()}`, refresh: `synthetic-${randomUUID()}`, expires: Date.now() + 3600000 }; },
    async refresh() { fail("refresh_disabled"); },
    async toAuth(credential) { if (credential.type !== "oauth" || !credential.access.startsWith("synthetic-")) fail("invalid_identity"); stats.authResolutions++; return {}; },
  } }, stream, streamSimple: stream });
  const projection = value => value && value.provider === providerId && value.id === model.id ? { provider: "anthropic", id: model.id } : undefined;
  return Object.freeze({
    async login(provider, kind, interaction) {
      scope(provider, kind);
      await runtime.login(providerId, "oauth", interaction);
      return { type: "synthetic_identity", provider: "anthropic", authType: "oauth", accountId: "fixture-account", planPermission: fault !== "no_plan", provenance: "synthetic_fixture" };
    },
    async getAvailable(provider, options) { scope(provider); return (await runtime.getAvailable(providerId, options)).map(projection); },
    getModel(provider, modelId) { scope(provider); if (modelId !== model.id) fail("invalid_model"); return projection(runtime.getModel(providerId, modelId)); },
    async completeSimple(selected, context, options) {
      scope(selected.provider);
      if (selected.id !== model.id) fail("invalid_model");
      const result = await runtime.completeSimple(runtime.getModel(providerId, model.id), context, options);
      if (result.provider !== providerId || result.model !== model.id || result.api !== model.api || result.stopReason !== "stop") fail("invalid_response");
      // Narrow only this known synthetic provider; never return SDK credentials, diagnostics or usage as an invoice.
      return { role: result.role, provider: "anthropic", model: result.model, stopReason: result.stopReason, content: result.content };
    },
    diagnostics() { return Object.freeze({ ...stats, requestIds: [...stats.requestIds] }); },
    async dispose() { if (stats.active) fail("busy"); await runtime.logout(providerId); await credentials.delete(providerId); disposed = true; return { credentialRecords: (await credentials.list()).length }; },
  });
}
