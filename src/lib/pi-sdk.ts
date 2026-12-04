/** Restricted synthetic native bridge. No executable selection, token or SDK operation crosses IPC. */
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { AuthMethod, ProviderId } from "./providers";
export interface PiFixtureRequest { version: 1; requestId: string; provider: ProviderId; method: AuthMethod; accountId: "fixture-account"; permission: boolean; question: string }
export type PiCode = "none" | "disabled" | "invalid_request" | "unsupported_method" | "permission_required" | "busy" | "duplicate" | "cancelled" | "timeout" | "backend_unavailable" | "invalid_response" | "output_limit" | "plan_permission_required" | "sdk_failure" | "cleanup_failed";
export type PiAdapter = "openai_api_key" | "chatgpt_siwc" | "anthropic_api_key" | "claude_pi_sdk";
export interface PiFixtureReply {
  version: 1; requestId: string; state: "completed" | "failed"; code: PiCode; authentication: "none" | "synthetic_identity_and_fixture_permission"; sdkVersion: "1.6.1"; provenance: "synthetic_fixture"; liveEnabled: false;
  results: { requestId: string; specialist: string; method: PiAdapter; summary: "Synthetic specialist result only"; provenance: "synthetic_fixture"; costMicrousd: null; liveEnabled: false }[];
}
const codes: readonly string[] = ["none","disabled","invalid_request","unsupported_method","permission_required","busy","duplicate","cancelled","timeout","backend_unavailable","invalid_response","output_limit","plan_permission_required","sdk_failure","cleanup_failed"];
const roles = ["market_analyst","stock_analyst","news_analyst","risk_manager","trade_strategist"];
const exact = (value: unknown, keys: string[]): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join() === [...keys].sort().join();
const validId = (value: unknown): value is string => typeof value === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(value);
const invalid = () => new Error("Invalid synthetic native response.");
export function validatePiReply(value: unknown, requestId: string, method: PiAdapter = "claude_pi_sdk"): PiFixtureReply {
  if (!exact(value,["version","requestId","state","code","authentication","sdkVersion","provenance","liveEnabled","results"]) || value.version !== 1 || value.requestId !== requestId || value.sdkVersion !== "1.6.1" || value.provenance !== "synthetic_fixture" || value.liveEnabled !== false || typeof value.code !== "string" || !codes.includes(value.code) || !Array.isArray(value.results)) throw invalid();
  if (value.state === "failed") { if (value.code === "none" || value.authentication !== "none" || value.results.length) throw invalid(); }
  else if (value.state === "completed") {
    if (value.code !== "none" || value.authentication !== "synthetic_identity_and_fixture_permission" || value.results.length !== 5) throw invalid();
    value.results.forEach((r: unknown,i: number) => { if (!exact(r,["requestId","specialist","method","summary","provenance","costMicrousd","liveEnabled"]) || r.requestId !== `${requestId}:${roles[i]}` || r.specialist !== roles[i] || r.method !== method || r.summary !== "Synthetic specialist result only" || r.provenance !== "synthetic_fixture" || r.costMicrousd !== null || r.liveEnabled !== false) throw invalid(); });
  } else throw invalid();
  return value as unknown as PiFixtureReply;
}
export async function runPiFixture(request: PiFixtureRequest): Promise<PiFixtureReply> {
  if (!exact(request,["version","requestId","provider","method","accountId","permission","question"]) || request.version !== 1 || !validId(request.requestId) || !["openai","anthropic"].includes(request.provider) || !["api_key","subscription"].includes(request.method) || request.accountId !== "fixture-account" || typeof request.permission !== "boolean" || typeof request.question !== "string" || request.question.length < 1 || new TextEncoder().encode(request.question).length > 1024) throw new Error("Invalid synthetic native request.");
  if (!isTauri()) throw new Error("Native synthetic bridge unavailable.");
  const requestId = request.requestId;
  const adapter = selectedAdapter(request.provider, request.method);
  let value: unknown;
  try { value = await invoke<unknown>("pi_sdk_fixture_run", { request: { ...request } }); } catch { throw new Error("Native synthetic bridge unavailable."); }
  return validatePiReply(value, requestId, adapter);
}
export async function cancelPiFixture(requestId: string): Promise<PiCode> {
  if (!validId(requestId)) throw new Error("Invalid synthetic request identifier.");
  if (!isTauri()) throw new Error("Native synthetic bridge unavailable.");
  let value: unknown;
  try { value = await invoke<unknown>("pi_sdk_fixture_cancel", { requestId }); } catch { throw new Error("Native synthetic bridge unavailable."); }
  if (typeof value !== "string" || !["cancelled","invalid_request","backend_unavailable"].includes(value)) throw invalid();
  return value as PiCode;
}

export function selectedAdapter(provider: ProviderId, method: AuthMethod): PiAdapter {
  return provider === "openai" ? method === "api_key" ? "openai_api_key" : "chatgpt_siwc" : method === "api_key" ? "anthropic_api_key" : "claude_pi_sdk";
}
export async function piFixtureEnabled(): Promise<boolean> {
  if (!isTauri()) return false;
  try { return (await invoke<unknown>("pi_sdk_fixture_enabled")) === true; } catch { return false; }
}
