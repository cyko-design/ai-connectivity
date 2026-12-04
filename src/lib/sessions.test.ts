import { beforeEach, expect, it, vi } from "vitest";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { syntheticSessions, validateSessionSnapshot, type SessionSnapshot, type SyntheticSession } from "./sessions";
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: vi.fn() }));
const idle: SessionSnapshot = { schemaVersion: 1, provenance: "synthetic_fixture", storageKind: "volatile_test_adapter", activeAccount: null, sessions: [], realAuthenticationEnabled: false, inferenceEnabled: false };
const alpha: SyntheticSession = { account: "alpha", label: "Synthetic account A", active: false, identityVerified: true, planPermission: "granted", credentialStatus: "active", refreshTicketId: null, revocation: "not_requested", lastOutcome: "seeded" };
beforeEach(() => { vi.clearAllMocks(); vi.mocked(isTauri).mockReturnValue(true); vi.mocked(invoke).mockResolvedValue(idle); });
it("uses only fixed native fixture actions and opaque operation IDs", async () => {
  const ticketId = "A".repeat(43);
  await syntheticSessions.status(); await syntheticSessions.seed("alpha", "active"); await syntheticSessions.switchAccount("alpha"); await syntheticSessions.beginRefresh("alpha"); await syntheticSessions.finishRefresh("alpha", ticketId, "success"); await syntheticSessions.cancelRefresh("alpha", ticketId); await syntheticSessions.signOut("alpha", "unavailable"); await syntheticSessions.restore();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["siwc_sessions_status", undefined], ["siwc_sessions_seed", { account: "alpha", kind: "active" }], ["siwc_sessions_switch", { account: "alpha" }], ["siwc_sessions_refresh_begin", { account: "alpha" }], ["siwc_sessions_refresh_finish", { account: "alpha", ticketId, result: "success" }], ["siwc_sessions_refresh_cancel", { account: "alpha", ticketId }], ["siwc_sessions_sign_out", { account: "alpha", result: "unavailable" }], ["siwc_sessions_restore", undefined],
  ]);
});
it("cannot fall back to browser authentication", async () => {
  vi.mocked(isTauri).mockReturnValue(false);
  await expect(syntheticSessions.status()).rejects.toThrow("native_required"); expect(invoke).not.toHaveBeenCalled();
});
it("exposes fixed errors and suppresses arbitrary native diagnostics", async () => {
  vi.mocked(invoke).mockRejectedValue("stale_operation");
  await expect(syntheticSessions.status()).rejects.toThrow("stale_operation");
  vi.mocked(invoke).mockRejectedValue(new Error("synthetic-secret-canary"));
  await expect(syntheticSessions.status()).rejects.toThrow(/^session_unavailable$/);
});
it("keeps verified identity, plan permission, selected account and inference separate", () => {
  for (const planPermission of ["granted", "not_granted"] as const) {
    expect(validateSessionSnapshot({ ...idle, sessions: [{ ...alpha, planPermission }] }).inferenceEnabled).toBe(false);
  }
  expect(validateSessionSnapshot({ ...idle, activeAccount: "alpha", sessions: [{ ...alpha, active: true, credentialStatus: "expired" }] }).inferenceEnabled).toBe(false);
});
it.each(["signed_out", "revoked", "invalid", "recovery_required", "refresh_expired"] as const)("accepts unusable %s metadata without granting identity or permission", credentialStatus => {
  expect(validateSessionSnapshot({ ...idle, sessions: [{ ...alpha, credentialStatus, identityVerified: false, planPermission: "unknown" }] }).inferenceEnabled).toBe(false);
});
it("reports unconfirmed revocation with cleared local identity", () => {
  const response = { ...idle, sessions: [{ ...alpha, credentialStatus: "signed_out", identityVerified: false, planPermission: "unknown", revocation: "simulated_unconfirmed", lastOutcome: "revocation_unconfirmed" }] };
  expect(validateSessionSnapshot(response).sessions[0].revocation).toBe("simulated_unconfirmed");
});
it.each([
  { ...idle, inferenceEnabled: true }, { ...idle, realAuthenticationEnabled: true },
  { ...idle, storageKind: "secure_keychain" }, { ...idle, refreshToken: "synthetic-canary" },
  { ...idle, activeAccount: "beta", sessions: [alpha] },
  { ...idle, sessions: [alpha, alpha] },
  { ...idle, sessions: [{ ...alpha, accessToken: "synthetic-canary" }] },
  { ...idle, sessions: [{ ...alpha, account: "real-account" }] },
  { ...idle, sessions: [{ ...alpha, label: "Private email address" }] },
  { ...idle, sessions: [{ ...alpha, active: true }] },
  { ...idle, sessions: [{ ...alpha, credentialStatus: "revoked" }] },
  { ...idle, sessions: [{ ...alpha, planPermission: "unknown" }] },
  { ...idle, sessions: [{ ...alpha, lastOutcome: "arbitrary secret diagnostic" }] },
  { ...idle, sessions: [{ ...alpha, refreshTicketId: "bad" }] },
  { ...idle, sessions: [{ ...alpha, refreshTicketId: "A".repeat(43) }] },
])("rejects malformed, secret-bearing or misleading metadata", response => {
  expect(() => validateSessionSnapshot(response)).toThrow(/^Invalid synthetic session response\.$/);
});
it("accepts an opaque refresh ticket only for pending or newly invalidated credentials", () => {
  expect(validateSessionSnapshot({ ...idle, sessions: [{ ...alpha, credentialStatus: "refreshing", lastOutcome: "refresh_started", refreshTicketId: "A".repeat(43) }] }).inferenceEnabled).toBe(false);
});
