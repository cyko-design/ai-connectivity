/** Batch 1 contract. Real transports and credential collection are intentionally absent. */
export type ProviderId = "openai" | "anthropic";
export type AuthMethod = "subscription" | "api_key";
export type BillingSource = "chatgpt_plan" | "provider_api" | "synthetic";
export type Capability = "supported" | "unsupported" | "unverified";
export interface ModelInfo {
  id: string;
  label: string;
  provenance: "synthetic_fixture" | "authenticated_catalog";
  structuredOutput: Capability;
}
export type AdapterId = "openai_api_key" | "chatgpt_siwc" | "anthropic_api_key" | "claude_pi_sdk";
export interface MethodInfo {
  adapter: AdapterId;
  method: AuthMethod;
  eligibility: "conditional" | "documented" | "unsupported_direct" | "blocked_permission";
  reason: string;
}
export interface ProviderInfo {
  provider: ProviderId;
  label: string;
  methods: MethodInfo[];
  models: ModelInfo[];
}
export interface FoundationSnapshot {
  schemaVersion: 1;
  mode: "synthetic_only";
  liveEnabled: false;
  providers: ProviderInfo[];
}
/** Opaque references only. Future credentials remain in native secure storage, never IPC results. */
export interface SessionRef {
  id: string;
  provider: ProviderId;
  method: AuthMethod;
  accountLabel: string;
  billingSource: Exclude<BillingSource, "synthetic">;
}
export type AuthIntent =
  | { method: "subscription" }
  | { method: "api_key"; credentialHandle: string };
export interface InferenceRequest {
  requestId: string;
  session: SessionRef;
  modelId: string;
  input: { role: "user" | "assistant"; text: string }[];
  output: "text" | "json";
  // Provider-specific encoders must reject unsupported parameters rather than silently drop them.
}
export type ProviderEvent =
  | { type: "delta"; requestId: string; text: string }
  | { type: "completed"; requestId: string; usage: Usage }
  | { type: "failed"; requestId: string; error: ProviderFailure }
  | { type: "cancelled"; requestId: string; chargeStatus: "unknown" };
export interface Usage {
  inputTokens: number | null;
  outputTokens: number | null;
  billingSource: BillingSource;
  costMicrousd: number | null; // Unknown is null; token usage is not an invoice.
  provenance: "provider_reported" | "app_calculated" | "synthetic_fixture" | "unavailable";
}
export interface ProviderFailure {
  code: "batch_disabled" | "unsupported_auth" | "auth_required" | "rate_limited" | "usage_limit" | "unavailable" | "cancelled" | "invalid_model";
  retryable: boolean;
  retryAfterMs: number | null;
  requestId: string | null;
  // No raw bodies, tokens, arbitrary provider messages or request content in the public error.
}
/** Every call stays bound to the chosen provider, account and billing path. No automatic fallback. */
export interface ProviderAdapter {
  readonly provider: ProviderId;
  authenticate(intent: AuthIntent): Promise<SessionRef>;
  refresh(session: SessionRef): Promise<SessionRef>;
  signOut(session: SessionRef): Promise<void>;
  listModels(session: SessionRef): Promise<ModelInfo[]>;
  infer(request: InferenceRequest, signal: AbortSignal): AsyncIterable<ProviderEvent>;
  cancel(requestId: string): Promise<void>;
}
export class DisabledOperation extends Error {
  readonly failure: ProviderFailure;
  constructor(code: "batch_disabled" | "unsupported_auth" = "batch_disabled") {
    super(code === "unsupported_auth" ? "Direct Claude subscription sign-in is unavailable." : "Live connections are disabled in this POC.");
    this.failure = { code, retryable: false, retryAfterMs: null, requestId: null };
  }
}
/** Fail closed in native and browser builds: there is no hidden live implementation. */
export class DisabledProvider implements ProviderAdapter {
  constructor(readonly provider: ProviderId) {}
  async authenticate(intent: AuthIntent): Promise<SessionRef> {
    throw new DisabledOperation(this.provider === "anthropic" && intent.method === "subscription" ? "unsupported_auth" : "batch_disabled");
  }
  async refresh(_session: SessionRef): Promise<SessionRef> { throw new DisabledOperation(); }
  async signOut(_session: SessionRef): Promise<void> { throw new DisabledOperation(); }
  async listModels(_session: SessionRef): Promise<ModelInfo[]> { throw new DisabledOperation(); }
  async *infer(_request: InferenceRequest, _signal: AbortSignal): AsyncIterable<ProviderEvent> { throw new DisabledOperation(); }
  async cancel(_requestId: string): Promise<void> { throw new DisabledOperation(); }
}
