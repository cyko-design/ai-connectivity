import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cancelPiFixture, piFixtureEnabled, runPiFixture, selectedAdapter, type PiFixtureReply } from "@/lib/pi-sdk";
import type { AuthMethod, ProviderId } from "@/lib/providers";

export function SyntheticAnalysis({ provider, method, reviewed, onBusy }: { provider: ProviderId; method: AuthMethod; reviewed: boolean; onBusy: (busy: boolean) => void }) {
  const [enabled, setEnabled] = useState(false);
  const [consent, setConsent] = useState(false);
  const [phase, setPhase] = useState("idle");
  const [message, setMessage] = useState("Development launch required. Production analysis remains disabled.");
  const [results, setResults] = useState<PiFixtureReply["results"]>([]);
  const active = useRef<string | null>(null);
  const mounted = useRef(true);
  const cancelRequested = useRef(false);
  useEffect(() => {
    mounted.current = true;
    void piFixtureEnabled().then(value => { if (mounted.current) { setEnabled(value); if (value) setMessage("Ready for synthetic analysis. Review the fixture model and confirm below."); } });
    return () => { mounted.current = false; if (active.current) void cancelPiFixture(active.current).catch(() => {}); };
  }, []);
  async function run() {
    if (!enabled || !reviewed || !consent || active.current) return;
    const requestId = `gui-${crypto.randomUUID()}`;
    active.current = requestId; cancelRequested.current = false;
    setResults([]); setPhase("running"); setMessage("Running five independent synthetic specialists…"); onBusy(true);
    try {
      const reply = await runPiFixture({ version: 1, requestId, provider, method, accountId: "fixture-account", permission: true, question: "Synthetic question only" });
      if (!mounted.current || active.current !== requestId) return;
      if (reply.code === "cancelled") { setPhase("cancelled"); setMessage("Synthetic run cancelled. Native process cleanup completed."); }
      else if (cancelRequested.current) { setPhase("error"); setMessage("The run ended before cancellation was confirmed. Results discarded."); }
      else if (reply.state === "completed") { setResults(reply.results); setPhase("success"); setMessage("Five synthetic specialists completed. These are fixtures, not research."); }
      else { setPhase("error"); setMessage(`Synthetic run failed (${reply.code}). No provider connection was attempted.`); }
    } catch { if (mounted.current) { setPhase("error"); setMessage("Synthetic response unavailable or invalid. No fallback was attempted."); } }
    finally { active.current = null; if (mounted.current) { setConsent(false); onBusy(false); } }
  }
  async function cancel() {
    const id = active.current;
    if (!id || cancelRequested.current) return;
    cancelRequested.current = true; setPhase("cancelling"); setMessage("Cancellation requested. Waiting for native process cleanup…");
    try { await cancelPiFixture(id); }
    catch { if (mounted.current && active.current === id) setMessage("Cancellation could not be confirmed. Waiting for the bounded native run to end…"); }
  }
  const busy = phase === "running" || phase === "cancelling";
  return <Card aria-label="Synthetic analysis"><CardHeader><CardTitle><h2>Synthetic analysis · development only</h2></CardTitle><CardDescription>No real authentication, spending or inference. Production execution stays disabled.</CardDescription></CardHeader>
    <CardContent className="space-y-4">
      <p className="text-sm">Selected fixture route: <strong>{selectedAdapter(provider, method)}</strong>. {provider === "anthropic" && method === "subscription" ? "Exercises Pi SDK 1.6.1 with an offline synthetic provider." : "Exercises the selected method’s synthetic contract; no provider SDK authentication."}</p>
      <label className="flex items-start gap-3 text-sm leading-6"><input type="checkbox" className="mt-1 accent-primary" disabled={!enabled || !reviewed || busy} checked={consent} onChange={e => setConsent(e.target.checked)} />I authorise this synthetic run only. Outputs are fixtures and do not authorise use of a subscription plan.</label>
      <div className="flex flex-wrap gap-3"><Button disabled={!enabled || !reviewed || !consent || busy} onClick={() => void run()}>Proceed with synthetic analysis</Button><Button variant="outline" disabled={!busy || phase === "cancelling"} onClick={() => void cancel()}>Cancel synthetic analysis</Button></div>
      <p role="status" aria-label="Synthetic analysis status" aria-live="polite" className="text-sm text-muted-foreground">{message}</p>
      {results.length > 0 && <ul aria-label="Synthetic specialist results" className="space-y-3">{results.map(result => <li key={result.requestId} className="rounded-md border p-3 text-sm"><strong>{result.specialist.replaceAll("_", " ")}</strong><p>{result.summary} · {result.method}</p></li>)}</ul>}
    </CardContent></Card>;
}
