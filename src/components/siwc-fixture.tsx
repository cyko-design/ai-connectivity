import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { failureLabels, scenarios, siwcFixture, stateLabels, type AuthSnapshot, type Scenario } from "@/lib/siwc";

export function SiwcFixturePanel() {
  const [snapshot, setSnapshot] = useState<AuthSnapshot | null>(null);
  const [scenario, setScenario] = useState<Scenario>("success");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const sequence = useRef(0);
  async function run(operation: () => Promise<AuthSnapshot>) {
    const revision = ++sequence.current;
    setBusy(true); setError(null);
    try { const result = await operation(); if (sequence.current === revision) setSnapshot(result); }
    catch (cause) {
      if (sequence.current === revision) {
        // Don't retain a previous successful-looking state when the native boundary fails.
        setSnapshot(null);
        setError(cause instanceof Error && cause.message === "native_required"
          ? "Synthetic OAuth checks require the native POC. Browser preview cannot authenticate."
          : "The local fixture operation failed. No real connection or inference was enabled. Refresh to read native state.");
      }
    } finally { if (sequence.current === revision) setBusy(false); }
  }
  useEffect(() => { void run(siwcFixture.status); return () => { sequence.current++; }; }, []);
  const pending = snapshot?.attemptId != null;
  return <Card>
    <CardHeader><CardTitle><h2>OpenAI synthetic authorisation</h2></CardTitle><CardDescription>Native OAuth fixtures use a one-shot loopback callback. No browser is opened and no real account is verified.</CardDescription></CardHeader>
    <CardContent className="space-y-4">
      <label className="block text-sm font-medium">OAuth fixture<select aria-label="OAuth fixture" disabled={busy || pending} className="mt-2 min-h-11 w-full rounded-md border border-input bg-background px-3 py-2 text-sm focus-visible:outline-2 focus-visible:outline-ring disabled:opacity-60" value={scenario} onChange={e => setScenario(e.target.value as Scenario)}>
        {scenarios.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
      </select></label>
      <div className="flex flex-wrap gap-3">
        <Button variant="secondary" disabled={busy || pending || snapshot === null} onClick={() => void run(() => siwcFixture.begin(scenario))}>Start synthetic authorisation</Button>
        <Button variant="outline" disabled={busy || !pending} onClick={() => { if (snapshot?.attemptId) { const id = snapshot.attemptId; void run(() => siwcFixture.advance(id)); } }}>Advance synthetic step</Button>
        <Button variant="outline" disabled={!pending} onClick={() => { if (snapshot?.attemptId) { const id = snapshot.attemptId; void run(() => siwcFixture.cancel(id)); } }}>Cancel synthetic attempt</Button>
        <Button variant="outline" disabled={busy} onClick={() => void run(siwcFixture.reset)}>Reset local fixtures</Button>
        <Button variant="ghost" disabled={busy} onClick={() => void run(siwcFixture.status)}>Refresh authorisation state</Button>
      </div>
      <div aria-live="polite" aria-atomic="true" className="space-y-2 text-sm leading-6">
        {busy && <p>Processing a local fixture…</p>}
        {error && <p role="alert">{error}</p>}
        {snapshot && <>
          <p className="font-medium">{stateLabels[snapshot.connectionState]}</p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
            <dt className="text-muted-foreground">Identity</dt><dd>{snapshot.identity ? "Verified against synthetic fixture key" : "No verified identity"}</dd>
            <dt className="text-muted-foreground">ChatGPT plan permission</dt><dd>{snapshot.planPermission === "granted" ? "Granted in fixture only" : snapshot.planPermission === "not_granted" ? "Not granted" : "Not established"}</dd>
            <dt className="text-muted-foreground">Real authentication</dt><dd>Disabled</dd>
            <dt className="text-muted-foreground">Inference</dt><dd>Disabled in every fixture state</dd>
          </dl>
          {snapshot.failure && <p>{failureLabels[snapshot.failure]}</p>}
        </>}
      </div>
      <p className="text-sm text-muted-foreground">Fixture success is not permission to use a subscription. Real sign-in and inference require separate approval.</p>
    </CardContent>
  </Card>;
}
