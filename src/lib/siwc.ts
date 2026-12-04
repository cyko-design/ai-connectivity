import { invoke, isTauri } from "@tauri-apps/api/core";
export const scenarios = [
  ["success", "Successful synthetic authorisation"],
  ["declined_consent", "Declined consent"],
  ["invalid_state", "Invalid state"],
  ["invalid_nonce", "Invalid nonce"],
  ["expired_registration", "Expired registration"],
  ["missing_plan_permission", "Missing plan permission"],
  ["expired_code", "Expired authorisation code"],
] as const;
export type Scenario = typeof scenarios[number][0];
export const connectionStates = ["disconnected", "awaiting_callback", "exchanging", "identity_only", "plan_authorized", "declined", "failed", "cancelled"] as const;
export type ConnectionState = typeof connectionStates[number];
export const failures = ["invalid_callback", "invalid_state", "invalid_nonce", "invalid_identity", "incomplete_registration", "registration_mismatch", "registration_expired", "code_expired", "attempt_expired", "stale_attempt", "busy", "entropy_unavailable", "unavailable"] as const;
export type Failure = typeof failures[number];
export interface AuthSnapshot {
  schemaVersion: 1;
  provenance: "synthetic_fixture";
  connectionState: ConnectionState;
  attemptId: string | null;
  identity: { displayName: "Synthetic account"; verification: "synthetic_signature_verified" } | null;
  planPermission: "unknown" | "not_granted" | "granted";
  failure: Failure | null;
  realAuthenticationEnabled: false;
  inferenceEnabled: false;
}
export function validateAuthSnapshot(input: unknown): AuthSnapshot {
  const invalid = () => { throw new Error("Invalid synthetic authentication response."); };
  if (!input || typeof input !== "object" || Array.isArray(input)) return invalid();
  const x = input as Record<string, unknown>;
  const keys = ["schemaVersion", "provenance", "connectionState", "attemptId", "identity", "planPermission", "failure", "realAuthenticationEnabled", "inferenceEnabled"];
  if (Object.keys(x).length !== keys.length || Object.keys(x).some(k => !keys.includes(k))) return invalid();
  if (x.schemaVersion !== 1 || x.provenance !== "synthetic_fixture" || x.realAuthenticationEnabled !== false || x.inferenceEnabled !== false || !connectionStates.includes(x.connectionState as ConnectionState)) return invalid();
  const pending = x.connectionState === "awaiting_callback" || x.connectionState === "exchanging";
  const verified = x.connectionState === "identity_only" || x.connectionState === "plan_authorized";
  if (pending ? typeof x.attemptId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(x.attemptId) : x.attemptId !== null) return invalid();
  if (verified) {
    if (!x.identity || typeof x.identity !== "object" || Array.isArray(x.identity)) return invalid();
    const identity = x.identity as Record<string, unknown>;
    if (Object.keys(identity).length !== 2 || identity.displayName !== "Synthetic account" || identity.verification !== "synthetic_signature_verified") return invalid();
  } else if (x.identity !== null) return invalid();
  const expectedPermission = x.connectionState === "plan_authorized" ? "granted" : x.connectionState === "identity_only" ? "not_granted" : "unknown";
  if (x.planPermission !== expectedPermission) return invalid();
  if (x.connectionState === "failed" ? !failures.includes(x.failure as Failure) : x.failure !== null) return invalid();
  return input as AuthSnapshot;
}
// No browser simulation of successful identity. Only the Rust fixture engine can return these states.
async function command(name: string, args?: Record<string, unknown>): Promise<AuthSnapshot> {
  if (!isTauri()) throw new Error("native_required");
  return validateAuthSnapshot(await invoke<unknown>(name, args));
}
export const siwcFixture = {
  status: () => command("siwc_fixture_status"),
  begin: (scenario: Scenario) => command("siwc_fixture_begin", { scenario }),
  advance: (attemptId: string) => command("siwc_fixture_advance", { attemptId }),
  cancel: (attemptId: string) => command("siwc_fixture_cancel", { attemptId }),
  reset: () => command("siwc_fixture_reset"),
};
export const stateLabels: Record<ConnectionState, string> = {
  disconnected: "Not connected",
  awaiting_callback: "Awaiting synthetic callback",
  exchanging: "Exchanging synthetic code",
  identity_only: "Synthetic identity verified · plan permission absent",
  plan_authorized: "Synthetic identity verified · plan permission granted",
  declined: "Synthetic consent declined",
  failed: "Synthetic authorisation failed",
  cancelled: "Synthetic authorisation cancelled",
};
export const failureLabels: Record<Failure, string> = {
  invalid_callback: "The local callback was malformed or rejected. Attempt stopped.",
  invalid_state: "Callback state did not match. Attempt stopped.",
  invalid_nonce: "ID-token nonce did not match. Attempt stopped.",
  invalid_identity: "Synthetic identity could not be verified.",
  incomplete_registration: "Synthetic registration was incomplete.",
  registration_mismatch: "Callback registration did not match the selected account.",
  registration_expired: "Fixture registration was rejected. Reset local fixtures before a new registration.",
  code_expired: "Fixture code expired. Issued registration retained for a fresh attempt.",
  attempt_expired: "Local fixture attempt expired.",
  stale_attempt: "The fixture attempt is no longer active.",
  busy: "A synthetic attempt is already active.",
  entropy_unavailable: "Local secure random generation is unavailable.",
  unavailable: "Local synthetic authentication is unavailable.",
};
