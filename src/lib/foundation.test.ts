import { beforeEach, describe, expect, it, vi } from "vitest";
import fixture from "../../fixtures/foundation.json";
import { loadFoundation, validateSnapshot } from "./foundation";
import { invoke, isTauri } from "@tauri-apps/api/core";
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: vi.fn() }));
beforeEach(() => vi.clearAllMocks());
describe("foundation IPC contract", () => {
  it("uses explicit local browser preview without IPC", async () => {
    vi.mocked(isTauri).mockReturnValue(false);
    expect(await loadFoundation()).toEqual(fixture);
    expect(invoke).not.toHaveBeenCalled();
  });
  it("reads native data and accepts key-order differences", async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockResolvedValue(Object.fromEntries(Object.entries(fixture).reverse()));
    expect(await loadFoundation()).toEqual(fixture);
    expect(invoke).toHaveBeenCalledExactlyOnceWith("foundation_snapshot");
  });
  it("never hides native failure behind a fixture fallback", async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockRejectedValue(new Error("synthetic failure"));
    await expect(loadFoundation()).rejects.toThrow("synthetic failure");
  });
  it.each([
    { ...fixture, liveEnabled: true },
    { ...fixture, schemaVersion: 2 },
    { ...fixture, providers: [] },
    { ...fixture, accessToken: "synthetic-canary" },
    { ...fixture, providers: fixture.providers.map(p => ({ ...p, models: [{ ...p.models[0], provenance: "authenticated_catalog" }] })) },
  ])("rejects unsafe or misleading IPC data", value => {
    expect(() => validateSnapshot(value)).toThrow("Invalid synthetic foundation response.");
  });
});
