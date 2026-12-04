import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { cancelPiFixture, piFixtureEnabled, runPiFixture, validatePiReply, type PiFixtureRequest } from "./pi-sdk";
vi.mock("@tauri-apps/api/core",()=>({invoke:vi.fn(),isTauri:vi.fn()}));
const request: PiFixtureRequest = {version:1,requestId:"native-review",provider:"anthropic",method:"subscription",accountId:"fixture-account",permission:true,question:"Synthetic question only"};
const failed = {version:1,requestId:request.requestId,state:"failed",code:"disabled",authentication:"none",sdkVersion:"1.6.1",provenance:"synthetic_fixture",liveEnabled:false,results:[]};
const roles=["market_analyst","stock_analyst","news_analyst","risk_manager","trade_strategist"];
const success={...failed,state:"completed",code:"none",authentication:"synthetic_identity_and_fixture_permission",results:roles.map(specialist=>({requestId:`${request.requestId}:${specialist}`,specialist,method:"claude_pi_sdk",summary:"Synthetic specialist result only",provenance:"synthetic_fixture",costMicrousd:null,liveEnabled:false}))};
beforeEach(()=>{vi.clearAllMocks();vi.mocked(isTauri).mockReturnValue(true);});
describe("restricted native SDK bridge",()=>{
  it("sends only the typed selected-method request and validates five synthetic results",async()=>{vi.mocked(invoke).mockResolvedValue(success);expect(await runPiFixture(request)).toEqual(success);expect(invoke).toHaveBeenCalledExactlyOnceWith("pi_sdk_fixture_run",{request});});
  it("shows disabled status without pretending SDK authentication occurred",async()=>{vi.mocked(invoke).mockResolvedValue(failed);expect(await runPiFixture(request)).toEqual(failed);});
  it("never supplies browser or fixture fallback after missing/failed native IPC",async()=>{vi.mocked(isTauri).mockReturnValue(false);await expect(runPiFixture(request)).rejects.toThrow("Native synthetic bridge unavailable");expect(invoke).not.toHaveBeenCalled();vi.mocked(isTauri).mockReturnValue(true);vi.mocked(invoke).mockRejectedValue(new Error("private-native-diagnostic"));await expect(runPiFixture(request)).rejects.not.toThrow("private-native-diagnostic");expect(invoke).toHaveBeenCalledTimes(1);});
  it("rejects privileged fields and invalid identities before IPC",async()=>{for(const bad of [{...request,executable:"unselected"},{...request,scenario:"wait"},{...request,accessToken:"not-accepted"},{...request,accountId:"foreign"},{...request,question:"x".repeat(1025)}]) await expect(runPiFixture(bad as PiFixtureRequest)).rejects.toThrow("Invalid synthetic native request");expect(invoke).not.toHaveBeenCalled();});
  it("preserves all four explicit combinations without switching method",async()=>{vi.mocked(invoke).mockResolvedValue({...failed,code:"unsupported_method"});for(const provider of ["openai","anthropic"] as const)for(const method of ["api_key","subscription"] as const){await runPiFixture({...request,provider,method});expect(invoke).toHaveBeenLastCalledWith("pi_sdk_fixture_run",{request:{...request,provider,method}});}expect(invoke).toHaveBeenCalledTimes(4);});
  it("rejects unknown fields, real provenance, false identity and misattribution",()=>{for(const bad of [{...success,extra:true},{...success,liveEnabled:true},{...success,requestId:"foreign"},{...success,provenance:"provider_reported"},{...success,authentication:"verified_account"},{...success,results:success.results.slice(1)},{...success,results:success.results.map((r,i)=>i===0?{...r,costMicrousd:0}:r)},{...failed,results:success.results}])expect(()=>validatePiReply(bad,request.requestId)).toThrow("Invalid synthetic native response");});
  it("cancels only the selected request identifier",async()=>{vi.mocked(invoke).mockResolvedValue("cancelled");expect(await cancelPiFixture(request.requestId)).toBe("cancelled");expect(invoke).toHaveBeenCalledExactlyOnceWith("pi_sdk_fixture_cancel",{requestId:request.requestId});});
  it("fails closed for malformed cancellation or backend errors",async()=>{await expect(cancelPiFixture("../unselected")).rejects.toThrow("Invalid synthetic request identifier");expect(invoke).not.toHaveBeenCalled();vi.mocked(invoke).mockResolvedValue("none");await expect(cancelPiFixture(request.requestId)).rejects.toThrow("Invalid synthetic native response");vi.mocked(invoke).mockRejectedValue(new Error("private-native-diagnostic"));await expect(cancelPiFixture(request.requestId)).rejects.not.toThrow("private-native-diagnostic");});
});
it("rejects a completed response belonging to a different method", async () => { vi.mocked(invoke).mockResolvedValue(success); await expect(runPiFixture({...request,provider:"openai",method:"api_key"})).rejects.toThrow("Invalid synthetic native response"); expect(invoke).toHaveBeenCalledTimes(1); });

it("native readiness fails closed without renderer activation or browser fallback", async () => {
  vi.mocked(isTauri).mockReturnValue(false); expect(await piFixtureEnabled()).toBe(false); expect(invoke).not.toHaveBeenCalled();
  vi.mocked(isTauri).mockReturnValue(true);
  for(const value of [undefined, "true", {enabled:true}, false]) { vi.mocked(invoke).mockResolvedValue(value); expect(await piFixtureEnabled()).toBe(false); }
  vi.mocked(invoke).mockRejectedValue(new Error("private-diagnostic")); expect(await piFixtureEnabled()).toBe(false);
  vi.mocked(invoke).mockResolvedValue(true); expect(await piFixtureEnabled()).toBe(true); expect(invoke).toHaveBeenLastCalledWith("pi_sdk_fixture_enabled");
});
it("binds reply validation to the method captured before asynchronous IPC", async () => {
  let finish!: (value:unknown)=>void;
  vi.mocked(invoke).mockImplementationOnce(()=>new Promise(resolve=>{finish=resolve;}));
  const mutable = {...request}; const pending=runPiFixture(mutable); mutable.provider="openai";
  finish(success); expect(await pending).toEqual(success);
  expect(invoke).toHaveBeenCalledWith("pi_sdk_fixture_run",{request});
});
