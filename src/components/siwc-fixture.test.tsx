import { beforeEach, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SiwcFixturePanel } from "./siwc-fixture";
import { siwcFixture, type AuthSnapshot, type Failure } from "@/lib/siwc";
vi.mock("@/lib/siwc", async original => ({ ...await original<typeof import("@/lib/siwc")>(), siwcFixture: { status: vi.fn(), begin: vi.fn(), advance: vi.fn(), cancel: vi.fn(), reset: vi.fn() } }));
const idle: AuthSnapshot = { schemaVersion: 1, provenance: "synthetic_fixture", connectionState: "disconnected", attemptId: null, identity: null, planPermission: "unknown", failure: null, realAuthenticationEnabled: false, inferenceEnabled: false };
const pending: AuthSnapshot = { ...idle, connectionState: "awaiting_callback", attemptId: "A".repeat(43) };
const exchanging: AuthSnapshot = { ...pending, connectionState: "exchanging" };
const authorized: AuthSnapshot = { ...idle, connectionState: "plan_authorized", identity: { displayName: "Synthetic account", verification: "synthetic_signature_verified" }, planPermission: "granted" };
beforeEach(() => { vi.clearAllMocks(); vi.mocked(siwcFixture.status).mockResolvedValue(idle); vi.mocked(siwcFixture.begin).mockResolvedValue(pending); vi.mocked(siwcFixture.reset).mockResolvedValue(idle); });
async function start() {
  const user = userEvent.setup(); render(<SiwcFixturePanel />);
  await screen.findByText("Not connected");
  await user.click(screen.getByRole("button", { name: "Start synthetic authorisation" }));
  await screen.findByText("Awaiting synthetic callback"); return user;
}
it("runs synthetic callback and exchange steps with explicit non-live labels", async () => {
  vi.mocked(siwcFixture.advance).mockResolvedValueOnce(exchanging).mockResolvedValueOnce(authorized);
  const user=await start();
  expect(screen.getByRole("button", { name: "Start synthetic authorisation" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Advance synthetic step" }));
  expect(await screen.findByText("Exchanging synthetic code")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Advance synthetic step" }));
  expect(await screen.findByText("Verified against synthetic fixture key")).toBeVisible();
  expect(screen.getByText("Granted in fixture only")).toBeVisible();
  expect(screen.getByText("Disabled in every fixture state")).toBeVisible();
  expect(screen.getByRole("button", { name: "Advance synthetic step" })).toBeDisabled();
  expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
});
it("displays verified fixture identity without plan-use permission", async () => {
  vi.mocked(siwcFixture.advance).mockResolvedValue({ ...authorized, connectionState: "identity_only", planPermission: "not_granted" });
  const user=await start(); await user.click(screen.getByRole("button",{name:"Advance synthetic step"}));
  expect(await screen.findByText("Not granted")).toBeVisible(); expect(screen.getByText("Verified against synthetic fixture key")).toBeVisible();
  expect(screen.getByText("Disabled in every fixture state")).toBeVisible();
});
it.each(["invalid_callback","invalid_state","invalid_nonce","registration_expired","code_expired"] as Failure[])("displays failure %s without retaining a verified identity", async failure => {
  vi.mocked(siwcFixture.advance).mockResolvedValue({ ...idle, connectionState:"failed",failure });
  const user=await start(); await user.click(screen.getByRole("button",{name:"Advance synthetic step"}));
  expect(await screen.findByText("Synthetic authorisation failed")).toBeVisible();
  expect(screen.getByText("No verified identity")).toBeVisible(); expect(screen.getByText("Not established")).toBeVisible();
});
it("shows declined consent without permission", async () => {
  vi.mocked(siwcFixture.advance).mockResolvedValue({ ...idle, connectionState:"declined" });
  const user=await start(); await user.click(screen.getByRole("button",{name:"Advance synthetic step"}));
  expect(await screen.findByText("Synthetic consent declined")).toBeVisible(); expect(screen.getByText("No verified identity")).toBeVisible();
});
it("cancels and ignores an older asynchronous completion", async () => {
  let complete!: (value: AuthSnapshot) => void;
  vi.mocked(siwcFixture.advance).mockReturnValue(new Promise(resolve => { complete=resolve; }));
  vi.mocked(siwcFixture.cancel).mockResolvedValue({ ...idle,connectionState:"cancelled" });
  const user=await start(); await user.click(screen.getByRole("button",{name:"Advance synthetic step"}));
  await user.click(screen.getByRole("button",{name:"Cancel synthetic attempt"}));
  expect(await screen.findByText("Synthetic authorisation cancelled")).toBeVisible();
  await act(async () => complete(authorized));
  expect(screen.queryByText("Granted in fixture only")).not.toBeInTheDocument();
  expect(screen.getByText("Synthetic authorisation cancelled")).toBeVisible();
});
it("sanitizes operation errors and refreshes from native state", async () => {
  vi.mocked(siwcFixture.advance).mockRejectedValue(new Error("synthetic-token-canary"));
  const user=await start(); await user.click(screen.getByRole("button",{name:"Advance synthetic step"}));
  expect(await screen.findByRole("alert")).toHaveTextContent("local fixture operation failed");
  expect(screen.queryByText(/synthetic-token-canary/)).not.toBeInTheDocument(); expect(screen.queryByText("Awaiting synthetic callback")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button",{name:"Refresh authorisation state"})); expect(await screen.findByText("Not connected")).toBeVisible();
});
it("reset clears result and scenario selection reaches native without secrets", async () => {
  const user=userEvent.setup(); render(<SiwcFixturePanel />); await screen.findByText("Not connected");
  await user.selectOptions(screen.getByLabelText("OAuth fixture"),"missing_plan_permission");
  await user.click(screen.getByRole("button",{name:"Start synthetic authorisation"}));
  expect(siwcFixture.begin).toHaveBeenCalledWith("missing_plan_permission");
  await user.click(screen.getByRole("button",{name:"Reset local fixtures"}));
  expect(await screen.findByText("Not connected")).toBeVisible(); expect(screen.getByText("No verified identity")).toBeVisible();
});
it("browser preview explains native requirement without a success fallback", async () => {
  vi.mocked(siwcFixture.status).mockRejectedValue(new Error("native_required")); render(<SiwcFixturePanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent("require the native POC");
  expect(screen.getByRole("button",{name:"Start synthetic authorisation"})).toBeDisabled();
});
