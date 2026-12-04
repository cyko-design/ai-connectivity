import { invoke, isTauri } from "@tauri-apps/api/core";
import fixture from "../../fixtures/foundation.json";
import type { FoundationSnapshot } from "./providers";

// Strict boundary validation, including nested keys. Never display a live catalog as synthetic.
export function validateSnapshot(value: unknown): FoundationSnapshot {
  const expected = JSON.stringify(fixture);
  // Static Batch 1 contract is exact; later authenticated catalogs need a separate schema.
  const canonical = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canonical);
    if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b)).map(([k, x]) => [k, canonical(x)]));
    return v;
  };
  if (JSON.stringify(canonical(value)) !== JSON.stringify(canonical(JSON.parse(expected)))) throw new Error("Invalid synthetic foundation response.");
  return value as FoundationSnapshot;
}
export async function loadFoundation(): Promise<FoundationSnapshot> {
  // Browser preview explicitly uses the bundled fixture. A native IPC error never falls back.
  return validateSnapshot(isTauri() ? await invoke<unknown>("foundation_snapshot") : structuredClone(fixture));
}
