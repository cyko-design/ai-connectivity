import { describe, expect, it } from "vitest";
import { DisabledProvider, DisabledOperation, type SessionRef } from "./providers";
const session: SessionRef = { id: "fixture-session", provider: "openai", method: "subscription", accountLabel: "Synthetic account", billingSource: "chatgpt_plan" };
describe("disabled provider boundary", () => {
  for (const provider of ["openai", "anthropic"] as const) {
    for (const method of ["subscription", "api_key"] as const) {
      it(`rejects ${provider} ${method} without touching credentials`, async () => {
        const adapter = new DisabledProvider(provider);
        const intent = method === "subscription" ? { method } : { method, credentialHandle: "synthetic-canary" };
        await expect(adapter.authenticate(intent)).rejects.toBeInstanceOf(DisabledOperation);
        await expect(adapter.authenticate(intent)).rejects.not.toThrow("synthetic-canary");
      });
    }
    it(`blocks all live lifecycle operations for ${provider}`, async () => {
      const adapter = new DisabledProvider(provider);
      const selected = { ...session, provider };
      for (const op of [adapter.refresh(selected), adapter.signOut(selected), adapter.listModels(selected), adapter.cancel("synthetic-request")]) await expect(op).rejects.toMatchObject({ failure: { code: "batch_disabled", retryable: false } });
      const events = adapter.infer({ requestId: "synthetic-request", session: selected, modelId: "fixture-model", input: [{ role: "user", text: "Synthetic prompt" }], output: "text" }, new AbortController().signal);
      await expect(events[Symbol.asyncIterator]().next()).rejects.toMatchObject({ failure: { code: "batch_disabled" } });
      expect(adapter.provider).toBe(provider);
    });
  }
  it("distinguishes prohibited Claude auth from later supported methods", async () => {
    await expect(new DisabledProvider("anthropic").authenticate({ method: "subscription" })).rejects.toMatchObject({ failure: { code: "unsupported_auth" } });
  });
});
