import { beforeEach, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SyntheticAnalysis } from "./synthetic-analysis";
import { cancelPiFixture, piFixtureEnabled, runPiFixture, selectedAdapter, type PiFixtureReply, type PiFixtureRequest } from "@/lib/pi-sdk";
vi.mock("@/lib/pi-sdk", async original => ({ ...await original<typeof import("@/lib/pi-sdk")>(), piFixtureEnabled: vi.fn(), runPiFixture: vi.fn(), cancelPiFixture: vi.fn() }));
const roles = ["market_analyst", "stock_analyst", "news_analyst", "risk_manager", "trade_strategist"];
function reply(r: PiFixtureRequest): PiFixtureReply { return { version: 1, requestId: r.requestId, state: "completed", code: "none", authentication: "synthetic_identity_and_fixture_permission", sdkVersion: "1.6.1", provenance: "synthetic_fixture", liveEnabled: false, results: roles.map(specialist => ({ requestId: `${r.requestId}:${specialist}`, specialist, method: selectedAdapter(r.provider, r.method), summary: "Synthetic specialist result only", provenance: "synthetic_fixture", costMicrousd: null, liveEnabled: false })) }; }
beforeEach(() => { vi.clearAllMocks(); vi.mocked(piFixtureEnabled).mockResolvedValue(true); vi.mocked(runPiFixture).mockImplementation(async r => reply(r)); vi.mocked(cancelPiFixture).mockResolvedValue("cancelled"); });
const proceed = () => screen.getByRole("button", { name: "Proceed with synthetic analysis" });
async function consent() { const checkbox = screen.getByRole("checkbox"); await waitFor(() => expect(checkbox).toBeEnabled()); await userEvent.click(checkbox); }
it("requires an explicitly enabled native fixture, reviewed model and fresh consent", async () => {
  const { rerender } = render(<SyntheticAnalysis provider="openai" method="api_key" reviewed={false} onBusy={vi.fn()} />);
  expect(proceed()).toBeDisabled(); expect(screen.getByRole("checkbox")).toBeDisabled();
  rerender(<SyntheticAnalysis provider="openai" method="api_key" reviewed onBusy={vi.fn()} />);
  await consent(); expect(proceed()).toBeEnabled(); expect(runPiFixture).not.toHaveBeenCalled();
});
it("keeps the ordinary desktop launch disabled", async () => { vi.mocked(piFixtureEnabled).mockResolvedValue(false); render(<SyntheticAnalysis provider="anthropic" method="subscription" reviewed onBusy={vi.fn()} />); await waitFor(() => expect(piFixtureEnabled).toHaveBeenCalled()); expect(proceed()).toBeDisabled(); expect(screen.getByRole("checkbox")).toBeDisabled(); });
it("sends each of four explicit methods and renders five attributed synthetic results", async () => {
  for (const provider of ["openai", "anthropic"] as const) for (const method of ["api_key", "subscription"] as const) {
    const view = render(<SyntheticAnalysis provider={provider} method={method} reviewed onBusy={vi.fn()} />);
    await consent(); await userEvent.click(proceed());
    const list = await screen.findByRole("list", { name: "Synthetic specialist results" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(5);
    expect(runPiFixture).toHaveBeenLastCalledWith(expect.objectContaining({ provider, method, permission: true, accountId: "fixture-account", question: "Synthetic question only" }));
    for (const role of roles) expect(within(list).getByText(role.replaceAll("_", " "))).toBeVisible();
    expect(proceed()).toBeDisabled(); view.unmount();
  }
  expect(runPiFixture).toHaveBeenCalledTimes(4);
});
it("waits for native cleanup after cancellation and permits a new consented run", async () => {
  let finish!: (value: PiFixtureReply) => void;
  vi.mocked(runPiFixture).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const busy = vi.fn(); render(<SyntheticAnalysis provider="anthropic" method="subscription" reviewed onBusy={busy} />);
  await consent(); await userEvent.click(proceed()); expect(screen.getByRole("status")).toHaveTextContent("Running five");
  await userEvent.click(screen.getByRole("button", { name: "Cancel synthetic analysis" }));
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for native process cleanup"); expect(proceed()).toBeDisabled();
  const r = vi.mocked(runPiFixture).mock.calls[0][0];
  await act(async () => finish({ ...reply(r), state: "failed", code: "cancelled", authentication: "none", results: [] }));
  expect(screen.getByRole("status")).toHaveTextContent("Native process cleanup completed"); expect(busy).toHaveBeenLastCalledWith(false);
  await consent(); await userEvent.click(proceed()); expect(await screen.findByRole("list")).toBeVisible();
});
it("discards late success rather than claiming cancellation succeeded", async () => {
  let finish!: (value: PiFixtureReply) => void;
  vi.mocked(runPiFixture).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  vi.mocked(cancelPiFixture).mockResolvedValue("invalid_request");
  render(<SyntheticAnalysis provider="anthropic" method="subscription" reviewed onBusy={vi.fn()} />);
  await consent(); await userEvent.click(proceed()); await userEvent.click(screen.getByRole("button", { name: "Cancel synthetic analysis" }));
  await act(async () => finish(reply(vi.mocked(runPiFixture).mock.calls[0][0])));
  expect(screen.getByRole("status")).toHaveTextContent("Results discarded"); expect(screen.queryByRole("list")).not.toBeInTheDocument();
});
it("sanitises errors, clears stale results and recovers without method fallback", async () => {
  vi.mocked(runPiFixture).mockRejectedValueOnce(new Error("private-credential-diagnostic"));
  render(<SyntheticAnalysis provider="openai" method="subscription" reviewed onBusy={vi.fn()} />);
  await consent(); await userEvent.click(proceed()); expect(await screen.findByText(/No fallback was attempted/)).toBeVisible(); expect(screen.queryByText(/private-credential/)).not.toBeInTheDocument();
  await consent(); await userEvent.click(proceed()); expect(await screen.findByRole("list")).toBeVisible();
  expect(runPiFixture).toHaveBeenCalledTimes(2);
});
it("unmount cancels the scoped job and late completion cannot populate a replacement view", async () => {
  let finish!: (value: PiFixtureReply) => void;
  vi.mocked(runPiFixture).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const view = render(<SyntheticAnalysis provider="anthropic" method="subscription" reviewed onBusy={vi.fn()} />);
  await consent(); await userEvent.click(proceed()); const r = vi.mocked(runPiFixture).mock.calls[0][0]; view.unmount();
  expect(cancelPiFixture).toHaveBeenCalledWith(r.requestId);
  render(<SyntheticAnalysis provider="openai" method="api_key" reviewed={false} onBusy={vi.fn()} />);
  await act(async () => finish(reply(r))); expect(screen.queryByRole("list")).not.toBeInTheDocument(); expect(proceed()).toBeDisabled();
});
