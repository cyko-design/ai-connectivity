import { invoke, isTauri } from "@tauri-apps/api/core";

export type SessionAccount = "alpha" | "beta";
export type SessionSeed = "active" | "expired_access" | "expired_refresh" | "missing_plan" | "revoked";
export type RefreshResult = "success" | "missing_plan" | "transient_failure" | "invalid_grant" | "wrong_account" | "storage_failure";
export type RevokeResult = "confirmed" | "unavailable";
const statuses = ["active", "expired", "refresh_expired", "refreshing", "signed_out", "revoked", "invalid", "recovery_required"] as const;
const outcomes = ["seeded", "refresh_started", "refreshed", "transient_failure", "invalid_grant", "invalid_rotation", "storage_failure", "cancelled", "signed_out", "revocation_unconfirmed", "interrupted"] as const;
const revocations = ["not_requested", "simulated_confirmed", "simulated_unconfirmed"] as const;
const errors = ["unknown_account", "inactive_account", "busy", "stale_operation", "invalid_session", "storage_unavailable", "unavailable"] as const;
export interface SyntheticSession {
  account: SessionAccount;
  label: "Synthetic account A" | "Synthetic account B";
  active: boolean;
  identityVerified: boolean;
  planPermission: "unknown" | "not_granted" | "granted";
  credentialStatus: typeof statuses[number];
  refreshTicketId: string | null;
  revocation: typeof revocations[number];
  lastOutcome: typeof outcomes[number];
}
export interface SessionSnapshot {
  schemaVersion: 1;
  provenance: "synthetic_fixture";
  storageKind: "volatile_test_adapter";
  activeAccount: SessionAccount | null;
  sessions: SyntheticSession[];
  realAuthenticationEnabled: false;
  inferenceEnabled: false;
}
const object = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const exact = (x: Record<string, unknown>, keys: string[]) => Object.keys(x).length === keys.length && Object.keys(x).every(k => keys.includes(k));
const account = (x: unknown): x is SessionAccount => x === "alpha" || x === "beta";
export function validateSessionSnapshot(input: unknown): SessionSnapshot {
  const invalid = (): never => { throw new Error("Invalid synthetic session response."); };
  if (!object(input) || !exact(input, ["schemaVersion", "provenance", "storageKind", "activeAccount", "sessions", "realAuthenticationEnabled", "inferenceEnabled"])) return invalid();
  if (input.schemaVersion !== 1 || input.provenance !== "synthetic_fixture" || input.storageKind !== "volatile_test_adapter" || input.realAuthenticationEnabled !== false || input.inferenceEnabled !== false || (input.activeAccount !== null && !account(input.activeAccount)) || !Array.isArray(input.sessions) || input.sessions.length > 2) return invalid();
  const seen = new Set<SessionAccount>();
  for (const s of input.sessions) {
    if (!object(s) || !exact(s, ["account", "label", "active", "identityVerified", "planPermission", "credentialStatus", "refreshTicketId", "revocation", "lastOutcome"])) return invalid();
    if (!account(s.account) || seen.has(s.account) || s.label !== (s.account === "alpha" ? "Synthetic account A" : "Synthetic account B") || s.active !== (input.activeAccount === s.account) || typeof s.identityVerified !== "boolean" || !statuses.includes(s.credentialStatus as SyntheticSession["credentialStatus"]) || !revocations.includes(s.revocation as SyntheticSession["revocation"]) || !outcomes.includes(s.lastOutcome as SyntheticSession["lastOutcome"])) return invalid();
    seen.add(s.account);
    const verified = ["active", "expired", "refreshing"].includes(s.credentialStatus as string);
    if (s.identityVerified !== verified || (verified ? !["granted", "not_granted"].includes(s.planPermission as string) : s.planPermission !== "unknown")) return invalid();
    // This opaque operation ID is not a token. It can remain pending when credentials expire.
    if (s.refreshTicketId !== null && (typeof s.refreshTicketId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(s.refreshTicketId) || !["refreshing", "refresh_expired", "invalid"].includes(s.credentialStatus as string))) return invalid();
  }
  if (input.activeAccount !== null && !seen.has(input.activeAccount)) return invalid();
  return input as unknown as SessionSnapshot;
}
async function command(name: string, args?: Record<string, unknown>): Promise<SessionSnapshot> {
  if (!isTauri()) throw new Error("native_required");
  let response: unknown;
  try { response = await invoke<unknown>(name, args); }
  catch (error) { throw new Error(typeof error === "string" && errors.includes(error as typeof errors[number]) ? error : "session_unavailable"); }
  return validateSessionSnapshot(response);
}
// Native fixture commands accept fixed account/scenario enums only. No credential transport or live adapter.
export const syntheticSessions = {
  status: () => command("siwc_sessions_status"),
  seed: (account: SessionAccount, kind: SessionSeed) => command("siwc_sessions_seed", { account, kind }),
  switchAccount: (account: SessionAccount) => command("siwc_sessions_switch", { account }),
  beginRefresh: (account: SessionAccount) => command("siwc_sessions_refresh_begin", { account }),
  finishRefresh: (account: SessionAccount, ticketId: string, result: RefreshResult) => command("siwc_sessions_refresh_finish", { account, ticketId, result }),
  cancelRefresh: (account: SessionAccount, ticketId: string) => command("siwc_sessions_refresh_cancel", { account, ticketId }),
  signOut: (account: SessionAccount, result: RevokeResult) => command("siwc_sessions_sign_out", { account, result }),
  restore: () => command("siwc_sessions_restore"),
};
