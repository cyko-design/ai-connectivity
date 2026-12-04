import publicSnapshots from "../../fixtures/siwc/public-snapshots.json";
import { beforeEach, expect, it, vi } from "vitest";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { siwcFixture, validateAuthSnapshot, type AuthSnapshot } from "./siwc";
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: vi.fn() }));
const idle: AuthSnapshot = { schemaVersion: 1, provenance: "synthetic_fixture", connectionState: "disconnected", attemptId: null, identity: null, planPermission: "unknown", failure: null, realAuthenticationEnabled: false, inferenceEnabled: false };
beforeEach(() => { vi.clearAllMocks(); vi.mocked(isTauri).mockReturnValue(true); vi.mocked(invoke).mockResolvedValue(idle); });
it("exposes only typed fixture actions without credentials or browser URLs", async () => {
  await siwcFixture.status(); await siwcFixture.begin("success"); await siwcFixture.advance("A".repeat(43)); await siwcFixture.cancel("A".repeat(43)); await siwcFixture.reset();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["siwc_fixture_status", undefined], ["siwc_fixture_begin", { scenario: "success" }], ["siwc_fixture_advance", { attemptId: "A".repeat(43) }], ["siwc_fixture_cancel", { attemptId: "A".repeat(43) }], ["siwc_fixture_reset", undefined],
  ]);
});
it("browser preview cannot synthesize authenticated identity", async () => {
  vi.mocked(isTauri).mockReturnValue(false);
  await expect(siwcFixture.begin("success")).rejects.toThrow("native_required"); expect(invoke).not.toHaveBeenCalled();
});
it("native IPC failure never falls back to an authorised fixture", async () => {
  vi.mocked(invoke).mockRejectedValue(new Error("synthetic-failure"));
  await expect(siwcFixture.status()).rejects.toThrow("synthetic-failure");
});
it.each([
  { ...idle, inferenceEnabled: true },
  { ...idle, realAuthenticationEnabled: true },
  { ...idle, accessToken: "synthetic-secret-canary" },
  { ...idle, callbackUrl: "http://127.0.0.1:1455/auth/callback?state=synthetic-canary" },
  { ...idle, provenance: "real_account" },
  { ...idle, connectionState: "live_connected" },
  { ...idle, planPermission: "granted" },
  { ...idle, connectionState: "awaiting_callback" },
  { ...idle, connectionState: "failed", failure: null },
  { ...idle, connectionState: "failed", failure: "arbitrary-sensitive-diagnostic" },
  { ...idle, identity: { displayName: "Real account", verification: "synthetic_signature_verified" } },
  { ...idle, connectionState: "plan_authorized", planPermission: "granted", identity: { displayName: "Synthetic account", verification: "synthetic_signature_verified", idToken: "canary" } },
])("rejects invalid, leaked or misleading native snapshots", response => {
  expect(() => validateAuthSnapshot(response)).toThrow("Invalid synthetic authentication response.");
});
it("keeps synthetic identity separate from granted plan scope", () => {
  const identity = { displayName: "Synthetic account", verification: "synthetic_signature_verified" } as const;
  expect(validateAuthSnapshot({ ...idle, identity, connectionState: "identity_only", planPermission: "not_granted" }).inferenceEnabled).toBe(false);
  expect(validateAuthSnapshot({ ...idle, identity, connectionState: "plan_authorized", planPermission: "granted" }).inferenceEnabled).toBe(false);
});

it.each(publicSnapshots)("accepts the shared native wire contract: $name", ({ snapshot }) => {
  expect(validateAuthSnapshot(snapshot)).toEqual(snapshot);
});
