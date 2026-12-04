import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SyntheticAnalysis } from "@/components/synthetic-analysis";
import { SiwcFixturePanel } from "@/components/siwc-fixture";
import { loadFoundation } from "@/lib/foundation";
import type { AuthMethod, FoundationSnapshot, ProviderId } from "@/lib/providers";

const selectStyle = "mt-2 w-full rounded-md border border-input bg-background px-3 py-2 text-sm focus-visible:outline-2 focus-visible:outline-ring disabled:opacity-60";
export default function App() {
  const [data, setData] = useState<FoundationSnapshot | null>(null);
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [providerId, setProvider] = useState<ProviderId>("openai");
  const [method, setMethod] = useState<AuthMethod>("subscription");
  const [modelId, setModel] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const [analysisBusy, setAnalysisBusy] = useState(false);
  const [refreshId, setRefreshId] = useState(0);
  async function refresh() {
    setRefreshId(id => id + 1); setLoading(true); setError(false); setReviewed(false); setModel(""); setData(null);
    try { setData(await loadFoundation()); } catch { setError(true); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); }, []);
  const provider = data?.providers.find(p => p.provider === providerId);
  const auth = provider?.methods.find(m => m.method === method);
  return <main className="mx-auto max-w-4xl space-y-6 px-6 py-10 sm:px-10">
    <header className="space-y-3">
      <p className="text-sm text-muted-foreground">QuantCrew · Standalone development utility</p>
      <div className="flex flex-wrap items-center gap-3"><h1 className="text-2xl font-semibold tracking-tight">AI Connectivity POC</h1><Badge variant="secondary">SIWC fixtures</Badge></div>
      <p className="max-w-2xl text-sm leading-6 text-muted-foreground">Review connection options and the provider interface. Account sign-in and live inference remain disabled.</p>
    </header>
    <aside className="rounded-lg border bg-muted/40 p-4 text-sm leading-6" aria-label="Synthetic mode">
      <strong>Synthetic fixtures only.</strong> No accounts connected, credentials collected or provider requests made. Model choices below are examples, not your account’s available models.
    </aside>
    {loading && <p role="status">Loading local fixtures…</p>}
    {error && <div role="alert" className="space-y-3 rounded-lg border p-4"><p>The local foundation could not be loaded. No connection was attempted.</p><Button onClick={() => void refresh()}>Retry local check</Button></div>}
    {provider && <>
      <Card><CardHeader><CardTitle><h2>Connection</h2></CardTitle><CardDescription>Choose a provider and review the documented connection path.</CardDescription></CardHeader>
        <CardContent className="space-y-5">
          <div className="grid gap-5 sm:grid-cols-2">
            <label className="text-sm font-medium">Provider<select disabled={analysisBusy} aria-label="Provider" className={selectStyle} value={providerId} onChange={e => { setProvider(e.target.value as ProviderId); setModel(""); setReviewed(false); }}>
              {data?.providers.map(p => <option key={p.provider} value={p.provider}>{p.label}</option>)}
            </select></label>
            <label className="text-sm font-medium">Connection method<select disabled={analysisBusy} aria-label="Connection method" aria-describedby="method-note" className={selectStyle} value={method} onChange={e => { setMethod(e.target.value as AuthMethod); setModel(""); setReviewed(false); }}>
              <option value="subscription">Use existing subscription</option><option value="api_key">Use API key</option>
            </select></label>
          </div>
          <p id="method-note" className="text-sm leading-6 text-muted-foreground">{auth?.reason}</p>
          <div className="flex flex-wrap items-center gap-3"><Button disabled aria-describedby="disabled-note">{method === "api_key" ? "Configure API key" : providerId === "openai" ? "Continue with ChatGPT" : "Claude subscription unavailable"}</Button><p id="disabled-note" className="text-sm text-muted-foreground">Live authentication is disabled.</p></div>
          <p className="text-sm text-muted-foreground">No automatic switch to API billing.</p>
        </CardContent>
      </Card>
      {providerId === "openai" && method === "subscription" && <SiwcFixturePanel />}
      <Card><CardHeader><CardTitle><h2>Model selection</h2></CardTitle><CardDescription>Preview only. A future connection must retrieve models for the selected account and billing method.</CardDescription></CardHeader>
        <CardContent className="space-y-4"><label className="text-sm font-medium">Synthetic model<select disabled={analysisBusy} aria-label="Synthetic model" className={selectStyle} value={modelId} onChange={e => { setModel(e.target.value); setReviewed(false); }}><option value="">Select a fixture model</option>{provider.models.map(m => <option value={m.id} key={m.id}>{m.label} · {m.id}</option>)}</select></label>
          <div className="flex flex-wrap gap-3"><Button variant="secondary" disabled={!modelId || analysisBusy} onClick={() => setReviewed(true)}>Review fixture selection</Button><Button variant="outline" disabled={analysisBusy} onClick={() => void refresh()}>Refresh local fixtures</Button><Button disabled>Run connectivity tests</Button></div>
          <p role="status" className="text-sm text-muted-foreground">{reviewed ? `Fixture selection reviewed for ${provider.label}. No authentication or inference occurred.` : "Awaiting fixture selection. Live connectivity validation is reserved for a later batch."}</p>
        </CardContent>
      </Card>
      <SyntheticAnalysis key={`${providerId}-${method}-${modelId}-${reviewed}-${refreshId}`} provider={providerId} method={method} reviewed={reviewed} onBusy={setAnalysisBusy} />
    </>}
    <footer className="border-t pt-4 text-sm text-muted-foreground">Universal 2 macOS foundation · OpenAI and Anthropic · No brokerage integration</footer>
  </main>;
}
