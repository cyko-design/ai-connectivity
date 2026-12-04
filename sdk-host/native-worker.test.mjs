import { test } from "node:test";
import assert from "node:assert/strict";
import { runIsolated } from "./run-sdk-tests.mjs";
const frame = { version:1, requestId:"worker-contract", adapter:"claude_pi_sdk", accountId:"fixture-account", permission:true, question:"Synthetic question only", scenario:"success" };
function send(input) { const r=runIsolated("native-worker.mjs",input);assert.equal(r.status,0);assert.equal(r.stderr,"");assert.equal(r.cleaned,true);return JSON.parse(r.stdout); }
test("private worker returns five real-SDK synthetic results and no credentials",()=>{
  const r=send(JSON.stringify(frame));assert.equal(r.state,"completed");assert.equal(r.results.length,5);assert.equal(r.sdkVersion,"1.6.1");assert.equal(r.liveEnabled,false);assert.equal(r.authentication,"synthetic_identity_and_fixture_permission");assert.ok(r.results.every(x=>x.costMicrousd===null && x.provenance==="synthetic_fixture"));
});
test("malformed, concatenated, oversized and invalid UTF-8 input cannot authenticate",()=>{
  for(const input of ["not-json",JSON.stringify(frame)+JSON.stringify(frame),"x".repeat(4097),Buffer.from([0xff,0xfe])]){const r=send(input);assert.equal(r.state,"failed");assert.equal(r.code,"invalid_request");assert.equal(r.authentication,"none");assert.deepEqual(r.results,[]);}
});
test("unexpected operations, foreign account, missing permission or extra fields fail closed",()=>{
  for(const changes of [{adapter:"unapproved"},{accountId:"foreign"},{permission:false},{operation:"shell"},{executable:"unselected"},{accessToken:"not-accepted"}]) {const r=send(JSON.stringify({...frame,...changes}));assert.equal(r.code,"invalid_request");assert.deepEqual(r.results,[]);}
});
test("SDK error and missing plan never trigger another method",()=>{
  for(const [scenario,code] of [["failure","sdk_failure"],["no_plan","plan_permission_required"]]){const r=send(JSON.stringify({...frame,scenario}));assert.equal(r.state,"failed");assert.equal(r.code,code);assert.equal(r.authentication,"none");assert.deepEqual(r.results,[]);}
});
test("launcher cannot select another script",()=>{assert.throws(()=>runIsolated("unapproved.mjs"),/invalid_fixture_entry/);});

test("all four methods return their own five synthetic results without fallback",()=>{
  for(const adapter of ["openai_api_key","chatgpt_siwc","anthropic_api_key","claude_pi_sdk"]){const r=send(JSON.stringify({...frame,adapter}));assert.equal(r.state,"completed");assert.equal(r.results.length,5);assert.ok(r.results.every(x=>x.method===adapter));}
});
