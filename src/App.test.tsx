import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "./App";
import { loadFoundation, validateSnapshot } from "@/lib/foundation";
import fixture from "../fixtures/foundation.json";
vi.mock("@/lib/foundation", async importOriginal => ({ ...await importOriginal<typeof import("@/lib/foundation")>(), loadFoundation: vi.fn() }));
beforeEach(() => { vi.clearAllMocks(); vi.mocked(loadFoundation).mockResolvedValue(validateSnapshot(structuredClone(fixture))); });
it("shows fixture provenance and disables real authentication and inference", async () => {
  render(<App />);
  expect(await screen.findByLabelText("Provider")).toHaveValue("openai");
  expect(screen.getByRole("button", { name: "Continue with ChatGPT" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Run connectivity tests" })).toBeDisabled();
  expect(screen.getByText(/No accounts connected/)).toBeVisible();
  expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
});
it("resets fixture model and review on provider or method change and refresh", async () => {
  const user = userEvent.setup(); render(<App />);
  const provider = await screen.findByLabelText("Provider");
  const model = screen.getByLabelText("Synthetic model");
  await user.selectOptions(model, "fixture-openai-text");
  await user.click(screen.getByRole("button", { name: "Review fixture selection" }));
  expect(screen.getByText(/Fixture selection reviewed for OpenAI/)).toBeVisible();
  await user.selectOptions(screen.getByLabelText("Connection method"), "api_key");
  expect(model).toHaveValue("");
  expect(screen.getByRole("button", { name: "Configure API key" })).toBeDisabled();
  await user.selectOptions(provider, "anthropic");
  expect(screen.queryByRole("option", { name: /fixture-openai-text/ })).not.toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Connection method"), "subscription");
  expect(screen.getByRole("button", { name: "Claude subscription unavailable" })).toBeDisabled();
  expect(screen.getByText(/Pi SDK subscription route is required/)).toBeVisible();
  await user.selectOptions(screen.getByLabelText("Synthetic model"), "fixture-anthropic-text");
  await user.click(screen.getByRole("button", { name: "Refresh local fixtures" }));
  await waitFor(() => expect(screen.getByLabelText("Synthetic model")).toHaveValue(""));
  expect(loadFoundation).toHaveBeenCalledTimes(2);
});
it("supports keyboard provider selection and tab focus", async () => {
  const user = userEvent.setup(); render(<App />);
  await screen.findByLabelText("Provider");
  await user.tab(); expect(screen.getByLabelText("Provider")).toHaveFocus();
  await user.tab(); expect(screen.getByLabelText("Connection method")).toHaveFocus();
});
it("sanitises loading errors and allows local retry without a false connected state", async () => {
  vi.mocked(loadFoundation).mockRejectedValueOnce(new Error("synthetic-private-diagnostic"));
  const user = userEvent.setup(); render(<App />);
  expect(await screen.findByRole("alert")).toHaveTextContent("No connection was attempted");
  expect(screen.queryByText(/synthetic-private-diagnostic/)).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Provider")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Retry local check" }));
  expect(await screen.findByLabelText("Provider")).toHaveValue("openai");
});
it("preserves all four selectable methods without activating a host or credential entry", async () => {
  const user = userEvent.setup(); render(<App />);
  await screen.findByLabelText("Provider");
  for (const provider of ["openai", "anthropic"]) {
    await user.selectOptions(screen.getByLabelText("Provider"), provider);
    for (const method of ["api_key", "subscription"]) {
      await user.selectOptions(screen.getByLabelText("Connection method"), method);
      const selected = fixture.providers.find(p => p.provider === provider)?.methods.find(m => m.method === method);
      expect(selected?.adapter).toBe(({ openai_api_key: "openai_api_key", openai_subscription: "chatgpt_siwc", anthropic_api_key: "anthropic_api_key", anthropic_subscription: "claude_pi_sdk" } as Record<string, string>)[`${provider}_${method}`]);
      expect(screen.getByRole("button", { name: method === "api_key" ? "Configure API key" : provider === "openai" ? "Continue with ChatGPT" : "Claude subscription unavailable" })).toBeDisabled();
      expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    }
  }
});
